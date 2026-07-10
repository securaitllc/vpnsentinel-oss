using Microsoft.AspNetCore.Http.Features;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;
using VpnSentinel.Feed;
using VpnSentinel.Intel;
using VpnSentinel.Sources;

namespace VpnSentinel.Api;

/// <summary>Operational endpoints: on-demand FortiAnalyzer harvest + bulk IP import.</summary>
public static class OpsEndpoints
{
    public static void MapOps(this IEndpointRouteBuilder app)
    {
        var grp = app.MapGroup("/api").RequireAuthorization();

        // ?days=N backfills N days (FAZ retention permitting) instead of Harvest.LookbackMinutes. Ingest dedups on SourceEventId, so re-running is safe.
        grp.MapPost("/harvest/run", async (int? days,
            IEnumerable<IOffenderSource> sources, IngestService ingest, FeedService feed,
            IOptions<SentinelOptions> opt, HarvestProgress progress, CancellationToken ct) =>
        {
            var lookbackMinutes = days is > 0 ? days.Value * 24 * 60 : opt.Value.Harvest.LookbackMinutes;
            var since = DateTime.UtcNow.AddMinutes(-lookbackMinutes);
            progress.Begin(days is > 0 ? days.Value : Math.Max(1, lookbackMinutes / 1440));
            try
            {
                int total = 0;
                var perSource = new List<object>();
                foreach (var s in sources.Where(s => s.Enabled))
                {
                    progress.Report(s.Name, phase: "searching");
                    var result = await s.FetchAsync(since, ct);
                    progress.Report(s.Name, percent: 100, rowsFetched: result.Count, phase: "ingesting");
                    var hs = s.Name == "Email" ? HarvestSource.Email : HarvestSource.FortiAnalyzer;
                    var added = await ingest.IngestAsync(result.Logins, hs, ct);
                    total += added;
                    perSource.Add(new { source = s.Name, fetched = result.Count, added, complete = result.Complete });
                }
                await feed.WriteStaticFileAsync(ct);
                progress.Complete(perSource.Count == 0
                    ? "No sources enabled."
                    : $"Harvest complete — {total} new failures.");
                return Results.Ok(new { totalAdded = total, lookbackMinutes, sinceUtc = since, sources = perSource,
                    note = perSource.Count == 0 ? "No sources enabled — set Harvest.EnableFortiAnalyzer." : null });
            }
            catch (Exception ex)
            {
                progress.Fail(ex.Message);
                // Return JSON; rethrow gives the dashboard an unparseable HTML 500.
                return Results.Problem(detail: ex.Message, title: "Harvest failed", statusCode: 500);
            }
        }).RequireAuthorization(p => p.RequireRole("Admin", "Analyst"));

        // In-memory snapshot, no DB — cheap to poll during a long backfill.
        grp.MapGet("/harvest/progress", (HarvestProgress progress) => Results.Json(progress.Snapshot()));

        // Surfaces last-harvest success so a FAZ outage shows as an alarm, not "no attacks".
        grp.MapGet("/harvest/health", (IEnumerable<IOffenderSource> sources, HarvestHealth health) =>
        {
            var faz = sources.FirstOrDefault(s => s.Name == "FortiAnalyzer");
            var s = health.Snapshot("FortiAnalyzer");
            return Results.Json(new
            {
                enabled = faz?.Enabled ?? false,
                kind = s.Kind.ToString(),
                lastSuccessUtc = s.LastSuccessUtc,
                lastAttemptUtc = s.LastAttemptUtc,
                consecutiveFailures = s.ConsecutiveFailures,
                lastRows = s.LastRows,
                lastError = s.LastError
            });
        });

        // READ-ONLY FAZ diagnostic: dumps what the live harvest query actually returns from FortiAnalyzer
        // (raw start + status responses, total rows, per-firewall breakdown, event-time span). Ingests
        // nothing. Use ?hours=N (default 24). Admin only. This is how we pinpoint live-harvest under-collection.
        grp.MapGet("/faz-diagnose", async (int? hours, IEnumerable<IOffenderSource> sources, CancellationToken ct) =>
        {
            var faz = sources.OfType<FortiAnalyzerSource>().FirstOrDefault();
            if (faz is null) return Results.Json(new { ok = false, error = "FortiAnalyzer source not registered." });
            return Results.Json(await faz.DiagnoseAsync(hours ?? 24, ct));
        }).RequireAuthorization(p => p.RequireRole("Admin"));

        // READ-ONLY: does this FAZ honor an absolute start/end time-range? (needed to slice the harvest under
        // the ~250k scanned-logs cap). Admin only.
        grp.MapGet("/faz-abstest", async (IEnumerable<IOffenderSource> sources, CancellationToken ct) =>
        {
            var faz = sources.OfType<FortiAnalyzerSource>().FirstOrDefault();
            if (faz is null) return Results.Json(new { ok = false, error = "FortiAnalyzer source not registered." });
            return Results.Json(await faz.ProbeAbsoluteWindowAsync(ct));
        }).RequireAuthorization(p => p.RequireRole("Admin"));

        grp.MapGet("/enrich/quota", async (IpEnrichmentService enrich, CancellationToken ct) =>
            Results.Json(await enrich.QuotaStatusAsync(ct)));

        // On-demand ASN/country lookup. ?force=true re-queues already-enriched-but-blank IPs (clears EnrichedAtUtc, skips the recheck cooldown); private IPs left alone.
        grp.MapPost("/enrich/run", async (bool? force,
            IpEnrichmentService enrich, SentinelDbContext db, IOptions<SentinelOptions> opt,
            CancellationToken ct) =>
        {
            var o = opt.Value.Enrichment;
            int requeued = 0;
            if (force == true)
                // Re-queue only offenders missing data (no ASN, or no country and non-private).
                requeued = await db.Offenders
                    .Where(x => x.EnrichedAtUtc != null
                        && ((x.AsnNumber == null && x.AsnName == null)
                            || (x.CountryCode == null && x.AsnName != "private")))
                    .ExecuteUpdateAsync(s => s.SetProperty(x => x.EnrichedAtUtc, (DateTime?)null), ct);

            // ASN/owner/country come from ip-api (free), not the budgeted AbuseIPDB provider.

            var enriched = await enrich.EnrichAsnsAsync(o.BatchMax, ct, o.RecheckBlankAfterHours);
            return Results.Ok(new { requeued, enriched, batchMax = o.BatchMax, provider = "ipapi" });
        }).RequireAuthorization(p => p.RequireRole("Admin", "Analyst"));

        // Bulk import IP list, one per line: ip[,failures[,country[,asn[,firewall]]]].
        // ?asBlocked=true&days=180 -> active 6-month block, FirstSeen backdated `days`.
        grp.MapPost("/import", async (HttpRequest req, bool? asBlocked, int? days,
            SentinelDbContext db, IOptions<SentinelOptions> opt, FeedService feed,
            MaintenanceService maint, ILoggerFactory lf, CancellationToken ct) =>
        {
            using var reader = new StreamReader(req.Body);
            var text = await reader.ReadToEndAsync(ct);
            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            var now = DateTime.UtcNow;
            // days omitted/0 -> backdate == now (FirstSeen today).
            var backdate = now.AddDays(-Math.Abs(days ?? 0));
            int created = 0, updated = 0, blocked = 0, skipped = 0, duplicates = 0;

            // Collapse in-file dupes per IP: max failures, first non-empty country/asn/fw.
            var parsed = new Dictionary<string, ImportRow>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in lines)
            {
                if (raw.Length == 0 || raw[0] == '#') continue;
                var parts = raw.Split(',', StringSplitOptions.TrimEntries);
                var ip = NormalizeIpEntry(parts[0]);
                if (ip is null) { skipped++; continue; }

                int failures = parts.Length > 1 && int.TryParse(parts[1], out var fc) ? fc : 1;
                string? country = parts.Length > 2 && parts[2].Length > 0 ? parts[2] : null;
                string? asn = parts.Length > 3 && parts[3].Length > 0 ? parts[3] : null;
                string? firewall = parts.Length > 4 && parts[4].Length > 0 ? parts[4] : null;

                if (parsed.TryGetValue(ip, out var dup))
                {
                    duplicates++;
                    dup.Failures = Math.Max(dup.Failures, failures);
                    dup.Country ??= country;
                    dup.Asn ??= asn;
                    dup.Firewall ??= firewall;
                }
                else parsed[ip] = new ImportRow(ip, failures, country, asn, firewall);
            }

            // Chunked to stay under SQLite's bound-parameter limit.
            var ips = parsed.Keys.ToList();
            var resolved = new Dictionary<string, Offender>(StringComparer.OrdinalIgnoreCase);
            const int chunk = 500;
            for (int i = 0; i < ips.Count; i += chunk)
            {
                var slice = ips.GetRange(i, Math.Min(chunk, ips.Count - i));
                foreach (var o in await db.Offenders.Where(o => slice.Contains(o.IpAddress)).ToListAsync(ct))
                    resolved[o.IpAddress] = o;
            }

            // AutoDetect off so 51K Adds isn't O(n²).
            db.ChangeTracker.AutoDetectChangesEnabled = false;
            foreach (var r in parsed.Values)
            {
                if (resolved.TryGetValue(r.Ip, out var o)) updated++;
                else
                {
                    o = new Offender { IpAddress = r.Ip, FirstSeenUtc = backdate, LastSeenUtc = now,
                        Status = OffenderStatus.Watching };
                    db.Offenders.Add(o);
                    resolved[r.Ip] = o;
                    created++;
                }
                o.TotalFailures = Math.Max(o.TotalFailures, r.Failures);
                if (backdate < o.FirstSeenUtc) o.FirstSeenUtc = backdate;
                if (r.Country != null) o.CountryCode = r.Country;
                if (r.Asn != null) o.AsnNumber = r.Asn;
                if (r.Firewall != null) o.Firewalls = r.Firewall;
            }
            db.ChangeTracker.DetectChanges();
            await db.SaveChangesAsync(ct);   // assigns Ids to the new offenders

            if (asBlocked == true)
            {
                var ids = resolved.Values.Select(o => o.Id).Where(id => id > 0).Distinct().ToList();
                var withActiveBlock = new HashSet<int>();
                for (int i = 0; i < ids.Count; i += chunk)
                {
                    var slice = ids.GetRange(i, Math.Min(chunk, ids.Count - i));
                    foreach (var id in await db.IpBlocks
                        .Where(b => slice.Contains(b.OffenderId) &&
                            (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
                        .Select(b => b.OffenderId).ToListAsync(ct))
                        withActiveBlock.Add(id);
                }

                var expires = now.AddMonths(opt.Value.BlockPolicy.BlockDurationMonths);
                foreach (var (ip, o) in resolved)
                {
                    if (withActiveBlock.Contains(o.Id)) continue;
                    db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = ip,
                        BlockedAtUtc = backdate, ExpiresAtUtc = expires,
                        Status = BlockStatus.Active, Reason = "imported from existing list" });
                    o.Status = OffenderStatus.Blocked;
                    blocked++;
                }
                db.ChangeTracker.DetectChanges();
                await db.SaveChangesAsync(ct);
                await feed.WriteStaticFileAsync(ct);
            }

            // Non-destructive optimize after the bulk write (checkpoint + ANALYZE + gated VACUUM). Best-effort:
            // rows are committed, so a busy-DB optimize failure must not fail the import.
            string? optimizeNote = null;
            try { await maint.OptimizeAsync(ct); optimizeNote = "DB optimized after import."; }
            catch (Exception ex)
            {
                lf.CreateLogger("ListImport").LogWarning(ex, "Post-import optimize skipped (non-fatal)");
                optimizeNote = "Imported OK — post-import optimize skipped (DB busy).";
            }

            return Results.Ok(new
            {
                created, updated, blocked, skipped, duplicates,
                distinct = parsed.Count, totalLines = lines.Length, optimizeNote
            });
        }).RequireAuthorization(p => p.RequireRole("Admin", "Analyst"));

        // Import raw FAZ key=value log lines. Timestamps from each log; dedups on FAZ log id.
        grp.MapPost("/import/fortilog", async (HttpRequest req, bool? compact, IngestService ingest,
            MaintenanceService maint, ILoggerFactory lf, CancellationToken ct) =>
        {
            // Raw-log exports can exceed Kestrel's 30 MB body cap.
            var sizeFeature = req.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (sizeFeature is { IsReadOnly: false }) sizeFeature.MaxRequestBodySize = null;

            using var reader = new StreamReader(req.Body);
            var text = await reader.ReadToEndAsync(ct);
            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            // One pass: login-failure lines → FailedLogin; VPN-alert/probe lines → ProbeObservation.
            var parsed = new List<FailedLogin>(lines.Length);
            var probes = new List<ProbeObservation>();
            int skipped = 0;
            foreach (var line in lines)
            {
                var fl = FortiRawLogParser.Parse(line);
                if (fl is not null) { parsed.Add(fl); continue; }
                var pe = FortiRawLogParser.ParseProbe(line);
                if (pe is not null) probes.Add(pe); else skipped++;
            }

            int added = 0, probesAdded = 0;
            const int batch = 500;   // dedup IN(...) must stay under SQLite's parameter limit
            for (int i = 0; i < parsed.Count; i += batch)
            {
                ct.ThrowIfCancellationRequested();
                var slice = parsed.GetRange(i, Math.Min(batch, parsed.Count - i));
                added += await ingest.IngestAsync(slice, HarvestSource.FortiAnalyzer, ct);
            }
            for (int i = 0; i < probes.Count; i += batch)
            {
                ct.ThrowIfCancellationRequested();
                var slice = probes.GetRange(i, Math.Min(batch, probes.Count - i));
                probesAdded += await ingest.IngestProbesAsync(slice, HarvestSource.FortiAnalyzer, ct);
            }

            // Best-effort: rows are already committed; VACUUM may not get its lock while the DB is
            // busy, so a compaction failure must not fail the import. compact=false on non-final
            // chunks so a chunked upload VACUUMs once, not per chunk.
            int removedDuplicates = 0; long bytesFreed = 0; string? compactNote = null;
            if (compact != false)
            {
                try
                {
                    var c = await maint.CompactAsync(ct);
                    removedDuplicates = c.RemovedDuplicates; bytesFreed = c.BytesFreed;
                    compactNote = $"Compacted: removed {removedDuplicates} duplicate rows, freed {bytesFreed / 1024} KB.";
                }
                catch (Exception ex)
                {
                    lf.CreateLogger("FortilogImport").LogWarning(ex, "Post-import compaction skipped (non-fatal)");
                    compactNote = "Imported OK — post-import compaction was skipped (DB busy); run \"Compact now\" later.";
                }
            }

            return Results.Ok(new
            {
                totalLines = lines.Length, parsed = parsed.Count, skipped, added,
                probesParsed = probes.Count, probesAdded,
                removedDuplicates, bytesFreed,
                note = (parsed.Count == 0 && probes.Count == 0)
                    ? "No VPN login-failure or alert/probe lines found (each line needs remip/srcip + an action containing 'fail' or 'alert')."
                    : compactNote
            });
        }).RequireAuthorization(p => p.RequireRole("Admin", "Analyst"));
    }

    private sealed class ImportRow
    {
        public string Ip { get; }
        public int Failures { get; set; }
        public string? Country { get; set; }
        public string? Asn { get; set; }
        public string? Firewall { get; set; }
        public ImportRow(string ip, int failures, string? country, string? asn, string? firewall)
            => (Ip, Failures, Country, Asn, Firewall) = (ip, failures, country, asn, firewall);
    }

    // Normalize an IP or CIDR for storage (null if invalid). Host routes (/32, /128) and bare
    // IPs collapse to the plain IP to dedupe; broader subnets keep CIDR so the feed blocks the net.
    private static string? NormalizeIpEntry(string token)
    {
        token = token.Trim().TrimStart('﻿').Trim();
        if (token.Length == 0) return null;

        var slash = token.IndexOf('/');
        if (slash < 0)
            return System.Net.IPAddress.TryParse(token, out _) ? token : null;

        var addrPart = token[..slash];
        var prefixPart = token[(slash + 1)..];
        if (!System.Net.IPAddress.TryParse(addrPart, out var addr)) return null;
        if (!int.TryParse(prefixPart, out var prefix)) return null;

        var maxPrefix = addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
        if (prefix < 0 || prefix > maxPrefix) return null;

        return prefix == maxPrefix ? addrPart : token;
    }
}
