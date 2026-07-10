using System.Net;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using VpnSentinel.Auth;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;
using VpnSentinel.Feed;
using VpnSentinel.Intel;

namespace VpnSentinel.Api;

public record NoteRequest(string? Notes, string? Tags);

/// <summary>Per-IP drilldown detail + manual block/unblock/allowlist actions + abuse contact.</summary>
public static class OffenderEndpoints
{
    public static void MapOffenders(this IEndpointRouteBuilder app)
    {
        var grp = app.MapGroup("/api/offenders").RequireAuthorization();
        // Actions require write access; Viewer is read-only (403).
        var act = app.MapGroup("/api/offenders").RequireAuthorization(p => p.RequireRole(Roles.Admin, Roles.Analyst));

        // Detail JSON. Registered on both /{ip} (normal IPs) and /detail?ip= (CIDR offenders, whose '/'
        // can't live in a path segment). Same body, two routes.
        async Task<IResult> DetailAsync(string ip, SentinelDbContext db, CancellationToken ct)
        {
            var o = await db.Offenders.AsNoTracking().FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is null) return Results.NotFound();

            var failures = await db.LoginFailures.AsNoTracking()
                .Where(f => f.OffenderId == o.Id)
                .OrderByDescending(f => f.TimestampUtc).Take(200)
                .Select(f => new { f.TimestampUtc, f.Username, f.FirewallName, source = f.Source.ToString(), protocol = f.Protocol.ToString() })
                .ToListAsync(ct);

            var blocks = await db.IpBlocks.AsNoTracking()
                .Where(b => b.OffenderId == o.Id)
                .OrderByDescending(b => b.BlockedAtUtc)
                .Select(b => new { b.BlockedAtUtc, b.ExpiresAtUtc, status = b.Status.ToString(),
                    b.Reason, b.UnblockedAtUtc, b.UnblockedBy })
                .ToListAsync(ct);

            var intel = await db.ThreatIntel.AsNoTracking()
                .Where(t => t.IpAddress == ip)
                .OrderByDescending(t => t.CheckedAtUtc).Take(5)
                .Select(t => new { t.Source, t.PulseCount, t.IsClean, t.CheckedAtUtc })
                .ToListAsync(ct);

            var probes = await db.ProbeEvents.AsNoTracking()
                .Where(e => e.OffenderId == o.Id)
                .OrderByDescending(e => e.TimestampUtc).Take(200)
                .Select(e => new { e.TimestampUtc, e.TargetIp, e.TargetPort, e.Protocol,
                    e.Signature, e.Severity, e.Action, e.FirewallName, e.RawMessage, source = e.Source.ToString() })
                .ToListAsync(ct);

            return Results.Json(new
            {
                o.IpAddress, status = o.Status.ToString(), source = o.Source.ToString(),
                o.TotalFailures, o.DistinctDays,
                o.CountryCode, asn = o.AsnNumber, asnName = o.AsnName, firewalls = o.Firewalls,
                vpnProtocols = o.VpnProtocols,
                riskScore = o.RiskScore, riskBand = RiskScorer.Band(o.RiskScore),
                notes = o.Notes, tags = o.Tags, isWatched = o.IsWatched,
                abuseEmail = o.AbuseEmail, firstSeen = o.FirstSeenUtc, lastSeen = o.LastSeenUtc,
                isAnonymizer = o.IsAnonymizer, anonymizerKind = o.AnonymizerKind,
                abuseConfidence = o.AbuseConfidence, hostname = o.Hostname,
                hostnameCheckedAtUtc = o.HostnameCheckedAtUtc,
                fraudScore = o.FraudScore, confidenceScore = o.ConfidenceScore,
                sourcesHit = o.SourcesHit, classification = o.Classification,
                connectionType = o.ConnectionType,
                abuseVelocity = o.AbuseVelocity, isp = o.Isp, region = o.Region, city = o.City,
                isProxy = o.IsProxy, isVpn = o.IsVpn, isTor = o.IsTor,
                recentAbuse = o.RecentAbuse, botStatus = o.BotStatus, isMobile = o.IsMobile,
                enrichedAt = o.EnrichedAtUtc,
                probeCount = o.ProbeCount, distinctPortsProbed = o.DistinctPortsProbed,
                lastProbeAt = o.LastProbeAtUtc, probedPorts = o.ProbedPorts, probeSignatures = o.ProbeSignatures,
                failures, blocks, intel, probes
            });
        }
        grp.MapGet("/{ip}", DetailAsync);
        grp.MapGet("/detail", DetailAsync);

        // Preview an untracked IP without persisting; caches the enriched result 15 min so /add reuses it.
        act.MapPost("/{ip}/lookup", async (string ip, SentinelDbContext db, IpEnrichmentService enrich,
            IMemoryCache cache, CancellationToken ct) =>
        {
            // IOC values can arrive port-suffixed (e.g. "91.245.255.27:8443"); block/track the bare IP.
            if (IpUtil.BareIp(ip) is not { } bare)
                return Results.Json(new { ok = false, error = "Not a valid IP address." });
            ip = bare;

            // Already tracked → UI opens the real detail panel.
            if (await db.Offenders.AsNoTracking().AnyAsync(x => x.IpAddress == ip, ct))
                return Results.Json(new { ok = true, tracked = true, ip });

            var onAllowlist = (await AllowlistMatcher.LoadAsync(db, ct)).IsAllowlisted(ip);
            var o = await enrich.EnrichPreviewAsync(ip, ct);
            if (o is null)
            {
                // Enrichment yielded nothing; still let the analyst add the bare IP and say why.
                var quota = await enrich.QuotaStatusAsync(ct);
                o = new Offender { IpAddress = ip, Source = HarvestSource.Manual,
                    Status = OffenderStatus.Watching, FirstSeenUtc = DateTime.UtcNow, LastSeenUtc = DateTime.UtcNow };
                cache.Set(PreviewKey(ip), o, TimeSpan.FromMinutes(15));
                return Results.Json(PreviewJson(o, enriched: false,
                    note: quota.LookupBlocked
                        ? $"Reputation lookup {quota.LookupReason} — paused. You can still add the IP."
                        : "Reputation lookup returned nothing (provider miss or not configured). You can still add the IP.",
                    whitelisted: onAllowlist));
            }

            cache.Set(PreviewKey(ip), o, TimeSpan.FromMinutes(15));
            return Results.Json(PreviewJson(o, enriched: true, note: null, whitelisted: onAllowlist));
        });

        // Commit a previewed IP. Reuses the cached preview to avoid a second lookup; idempotent.
        act.MapPost("/{ip}/add", async (string ip, bool? watch, string? status, SentinelDbContext db, IpEnrichmentService enrich,
            IMemoryCache cache, HttpContext http, CancellationToken ct) =>
        {
            // Tolerate a port-suffixed indicator (C2 endpoints often carry a port) — store/block the bare IP.
            if (IpUtil.BareIp(ip) is not { } bare)
                return Results.Json(new { ok = false, error = "Not a valid IP address." });
            ip = bare;

            if (await db.Offenders.AsNoTracking().AnyAsync(x => x.IpAddress == ip, ct))
                return Results.Json(new { ok = true, ip, added = false, enriched = true });

            // status=allowlisted = save the enrichment but keep the IP allowlisted (never blocked). Otherwise
            // it's tracked as a Watching offender — and TRACKING an allowlisted IP (the 'gone rogue' case)
            // requires an Administrator, so a trusted CISA/DHS scanner can't be casually flipped into a target.
            var keepAllowlisted = string.Equals(status, "allowlisted", StringComparison.OrdinalIgnoreCase);
            var onAllowlist = (await AllowlistMatcher.LoadAsync(db, ct)).IsAllowlisted(ip);
            if (onAllowlist && !keepAllowlisted && !http.User.IsInRole(Roles.Admin))
                return Results.Json(new { ok = false, error = "This IP is allowlisted — only an Administrator can add it to offenders." });
            var newStatus = keepAllowlisted ? OffenderStatus.Allowlisted : OffenderStatus.Watching;

            var who = http.User.Identity?.Name ?? "unknown";
            bool enriched;

            if (cache.TryGetValue(PreviewKey(ip), out Offender? preview) && preview is not null)
            {
                // Copy the cached preview's enriched fields onto a FRESH entity — never attach the shared
                // cached instance to this scoped context (a concurrent add would attach it twice).
                var o = new Offender
                {
                    IpAddress = ip, Source = HarvestSource.Manual, Status = newStatus,
                    FirstSeenUtc = preview.FirstSeenUtc, LastSeenUtc = preview.LastSeenUtc,
                    Notes = keepAllowlisted ? $"Enrichment saved by {who} (allowlisted)." : $"Added manually via lookup by {who}.",
                    CountryCode = preview.CountryCode, Asn = preview.Asn, AsnNumber = preview.AsnNumber,
                    AsnName = preview.AsnName, Isp = preview.Isp, Region = preview.Region, City = preview.City,
                    Hostname = preview.Hostname, HostnameCheckedAtUtc = preview.HostnameCheckedAtUtc,
                    FraudScore = preview.FraudScore, ConfidenceScore = preview.ConfidenceScore,
                    SourcesHit = preview.SourcesHit, Classification = preview.Classification,
                    ConnectionType = preview.ConnectionType, AbuseVelocity = preview.AbuseVelocity,
                    IsProxy = preview.IsProxy, IsVpn = preview.IsVpn, IsTor = preview.IsTor,
                    RecentAbuse = preview.RecentAbuse, BotStatus = preview.BotStatus, IsMobile = preview.IsMobile,
                    IsAnonymizer = preview.IsAnonymizer, AnonymizerKind = preview.AnonymizerKind,
                    AbuseConfidence = preview.AbuseConfidence, AbuseEmail = preview.AbuseEmail,
                    RiskScore = preview.RiskScore, EnrichedAtUtc = preview.EnrichedAtUtc,
                    IsWatched = watch == true
                };
                db.Offenders.Add(o);
                try { await db.SaveChangesAsync(ct); }
                catch (DbUpdateException) { return Results.Json(new { ok = true, ip, added = false, enriched = true }); }
                cache.Remove(PreviewKey(ip));
                enriched = o.EnrichedAtUtc is not null;
            }
            else
            {
                // Preview expired — create and enrich now.
                var now = DateTime.UtcNow;
                db.Offenders.Add(new Offender
                {
                    IpAddress = ip, Source = HarvestSource.Manual, Status = newStatus,
                    FirstSeenUtc = now, LastSeenUtc = now, IsWatched = watch == true,
                    Notes = keepAllowlisted ? $"Enrichment saved by {who} (allowlisted)." : $"Added manually via lookup by {who}."
                });
                await db.SaveChangesAsync(ct);
                enriched = await enrich.EnrichOneAsync(ip, ct) is not null;
            }

            return Results.Json(new { ok = true, ip, added = true, enriched });
        });

        // Report to AbuseIPDB. ?categories defaults to 18 (Brute-Force).
        act.MapPost("/{ip}/report", async (string ip, string? categories, SentinelDbContext db,
            AbuseIpdbClient abuseIpdb, CancellationToken ct) =>
        {
            var o = await db.Offenders.AsNoTracking().FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is null) return Results.NotFound();
            if (!await abuseIpdb.ConfiguredAsync(ct))
                return Results.Json(new { ok = false, error = "AbuseIPDB not configured — set the API key on the Admin page." });

            var cats = string.IsNullOrWhiteSpace(categories) ? "18" : categories.Trim();
            var comment = $"Repeated failed SSL-VPN authentication attempts (brute force): " +
                          $"{o.TotalFailures} failures across {o.DistinctDays} day(s). Auto-blocked by VPN Sentinel.";
            var score = await abuseIpdb.ReportAsync(ip, cats, comment, ct);
            return score is null
                ? Results.Json(new { ok = false, error = "AbuseIPDB report failed (rate limit, already reported recently, or bad key)." })
                : Results.Json(new { ok = true, ip, abuseConfidenceScore = score, categories = cats });
        });

        // On-demand enrichment: one lookup, bypasses the daily auto-cap but respects the monthly ceiling.
        act.MapPost("/{ip}/enrich", async (string ip, IpEnrichmentService enrich, CancellationToken ct) =>
        {
            var o = await enrich.EnrichOneAsync(ip, ct);
            if (o is null)
            {
                // Distinguish a quota/cooldown block from a generic failure.
                var quota = await enrich.QuotaStatusAsync(ct);
                return Results.Json(new
                {
                    ok = false,
                    error = quota.LookupBlocked
                        ? $"Reputation lookup {quota.LookupReason} — paused."
                        : (quota.LookupReason ?? "IP unknown or the reputation lookup failed."),
                    quota = new { blocked = quota.LookupBlocked, availableAtUtc = quota.LookupAvailableAtUtc, reason = quota.LookupReason }
                });
            }
            return Results.Json(new
            {
                ok = true, ip = o.IpAddress,
                fraudScore = o.FraudScore, confidenceScore = o.ConfidenceScore,
                sourcesHit = o.SourcesHit, classification = o.Classification,
                riskScore = o.RiskScore, riskBand = RiskScorer.Band(o.RiskScore),
                countryCode = o.CountryCode, region = o.Region, city = o.City,
                asn = o.AsnNumber, asnName = o.AsnName, isp = o.Isp, hostname = o.Hostname,
                connectionType = o.ConnectionType, abuseVelocity = o.AbuseVelocity,
                isProxy = o.IsProxy, isVpn = o.IsVpn, isTor = o.IsTor,
                recentAbuse = o.RecentAbuse, botStatus = o.BotStatus, isMobile = o.IsMobile,
                isAnonymizer = o.IsAnonymizer, anonymizerKind = o.AnonymizerKind,
                enrichedAt = o.EnrichedAtUtc
            });
        });

        act.MapPost("/{ip}/note", async (string ip, NoteRequest req, SentinelDbContext db, CancellationToken ct) =>
        {
            var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is null) return Results.NotFound();
            o.Notes = req.Notes;
            o.Tags = req.Tags;
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { ip, o.Notes, o.Tags });
        });

        act.MapPost("/{ip}/watch", async (string ip, SentinelDbContext db, CancellationToken ct) =>
        {
            var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is null) return Results.NotFound();
            o.IsWatched = !o.IsWatched;
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { ip, isWatched = o.IsWatched });
        });

        // Abuse contact (RDAP) + reverse-DNS hostname + AbuseIPDB score.
        grp.MapGet("/{ip}/abuse", async (string ip, SentinelDbContext db,
            AbuseContactService abuse, AbuseIpdbClient abuseIpdb, CancellationToken ct) =>
        {
            // SSRF guard: {ip} feeds Dns.GetHostEntryAsync below — require a literal IP, not a hostname.
            if (!IPAddress.TryParse(ip, out _))
                return Results.BadRequest(new { error = "Enter a valid IP address." });

            var info = await abuse.LookupAsync(ip, ct);

            string? hostname = null;
            try { hostname = (await Dns.GetHostEntryAsync(ip, ct)).HostName; } catch { /* no PTR */ }

            var aip = await abuseIpdb.CheckAsync(ip, ct);

            var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is not null)
            {
                if (info.AbuseEmail is not null) { o.AbuseEmail = info.AbuseEmail; o.AbuseCheckedAtUtc = DateTime.UtcNow; }
                // Record that PTR ran so the UI distinguishes "no PTR" from "not checked".
                o.HostnameCheckedAtUtc = DateTime.UtcNow;
                if (hostname is not null) o.Hostname = hostname;
                if (aip is not null)
                {
                    o.AbuseConfidence = aip.Confidence;
                    // AbuseIPDB usage/ISP beat ip-api's (often blank ASN, junk "net" ISP).
                    if (!string.IsNullOrWhiteSpace(aip.Usage)) o.ConnectionType = aip.Usage;
                    if (!string.IsNullOrWhiteSpace(aip.Isp)) o.Isp = aip.Isp;
                    // 50 = AbuseIPDB "likely abusive". Only ever set true, never clear a provider flag.
                    if (aip.Confidence >= 50) o.RecentAbuse = true;
                    if (aip.IsTor) o.IsTor = true;
                    if (aip.IsTor && !o.IsAnonymizer) { o.IsAnonymizer = true; o.AnonymizerKind = "Tor exit"; }
                    else if (aip.Usage?.Contains("VPN", StringComparison.OrdinalIgnoreCase) == true
                             && o.AnonymizerKind == null)
                    { o.IsAnonymizer = true; o.AnonymizerKind = "VPN"; }
                    // Plain hosting/Data Center is not an anonymizer (already in ConnectionType).
                }
                await db.SaveChangesAsync(ct);
            }

            return Results.Json(new
            {
                info.AbuseEmail, info.RdapUrl, info.ReportLinks,
                hostname,
                abuseIpdb = aip is null ? null : new { aip.Confidence, aip.TotalReports, aip.IsTor, aip.Usage, aip.Isp },
                isAnonymizer = o?.IsAnonymizer ?? false, anonymizerKind = o?.AnonymizerKind
            });
        });

        act.MapPost("/{ip}/block", async (string ip, string? reason, SentinelDbContext db,
            IOptions<SentinelOptions> opt, FeedService feed, HttpContext http, CancellationToken ct) =>
        {
            var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is null) return Results.NotFound();
            if (await BlockGuard.IsProtectedAsync(db, ip, ct))
                return Results.Json(new { ok = false, error = "Refused: private/reserved IP — never blocked." });

            var now = DateTime.UtcNow;
            var who = http.User.Identity?.Name ?? "unknown";
            var why = string.IsNullOrWhiteSpace(reason) ? "manual" : reason.Trim();
            db.IpBlocks.Add(new IpBlock
            {
                OffenderId = o.Id, IpAddress = ip, BlockedAtUtc = now,
                ExpiresAtUtc = now.AddMonths(opt.Value.BlockPolicy.BlockDurationMonths),
                Status = BlockStatus.Active, Reason = $"{why} block by {who}"
            });
            o.Status = OffenderStatus.Blocked;
            db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Append, IpAddress = ip,
                User = who, TimestampUtc = now, Detail = $"manual block (6mo) — {why}" });
            await db.SaveChangesAsync(ct);
            await feed.WriteStaticFileAsync(ct);
            return Results.Ok(new { ip, status = "Blocked" });
        });

        act.MapPost("/{ip}/unblock", async (string ip, SentinelDbContext db,
            FeedService feed, HttpContext http, CancellationToken ct) =>
        {
            var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is null) return Results.NotFound();

            var who = http.User.Identity?.Name ?? "unknown";
            var now = DateTime.UtcNow;
            var active = await db.IpBlocks
                .Where(b => b.OffenderId == o.Id &&
                            (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
                .ToListAsync(ct);
            foreach (var b in active)
            {
                b.Status = BlockStatus.Cleared;
                b.UnblockedAtUtc = now;
                b.UnblockedBy = $"manual:{who}";
            }
            o.Status = OffenderStatus.Cleared;
            db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Remove, IpAddress = ip,
                User = who, TimestampUtc = now, Detail = "manual unblock" });
            await db.SaveChangesAsync(ct);
            await feed.WriteStaticFileAsync(ct);
            return Results.Ok(new { ip, status = "Cleared" });
        });

        // Allowlist: never block this IP again.
        act.MapPost("/{ip}/allowlist", async (string ip, SentinelDbContext db,
            FeedService feed, HttpContext http, CancellationToken ct) =>
        {
            // Normalize/validate to a bare IP (like /lookup + /add). A port-suffixed or junk value would
            // otherwise be stored verbatim and never match AllowlistMatcher's canonical IP — silently
            // breaking the "never block this IP again" guarantee.
            if (IpUtil.BareIp(ip) is not { } bare)
                return Results.Json(new { ok = false, error = "Not a valid IP address." });
            ip = bare;
            var who = http.User.Identity?.Name ?? "unknown";
            var now = DateTime.UtcNow;

            if (!await db.Allowlist.AnyAsync(a => a.IpOrCidr == ip, ct))
                db.Allowlist.Add(new AllowlistEntry { IpOrCidr = ip, Reason = "manual",
                    AddedBy = who, AddedAtUtc = now });

            var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is not null)
            {
                o.Status = OffenderStatus.Allowlisted;
                var active = await db.IpBlocks
                    .Where(b => b.OffenderId == o.Id &&
                                (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
                    .ToListAsync(ct);
                foreach (var b in active)
                { b.Status = BlockStatus.Cleared; b.UnblockedAtUtc = now; b.UnblockedBy = $"allowlist:{who}"; }
            }
            db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Remove, IpAddress = ip,
                User = who, TimestampUtc = now, Detail = "manual allowlist (ticket)" });
            await db.SaveChangesAsync(ct);
            await feed.WriteStaticFileAsync(ct);
            return Results.Ok(new { ip, status = "Allowlisted" });
        });
    }

    private static string PreviewKey(string ip) => $"ip-preview:{ip}";

    // Detached preview in the same shape as GET /{ip} (empty failures/blocks/intel).
    private static object PreviewJson(Offender o, bool enriched, string? note, bool whitelisted = false) => new
    {
        ok = true,
        preview = true,
        enriched,
        note,
        whitelisted,
        o.IpAddress, status = o.Status.ToString(), source = o.Source.ToString(),
        o.TotalFailures, o.DistinctDays,
        o.CountryCode, asn = o.AsnNumber, asnName = o.AsnName, firewalls = o.Firewalls,
        riskScore = o.RiskScore, riskBand = RiskScorer.Band(o.RiskScore),
        notes = o.Notes, tags = o.Tags, isWatched = o.IsWatched,
        abuseEmail = o.AbuseEmail, firstSeen = o.FirstSeenUtc, lastSeen = o.LastSeenUtc,
        isAnonymizer = o.IsAnonymizer, anonymizerKind = o.AnonymizerKind,
        abuseConfidence = o.AbuseConfidence, hostname = o.Hostname,
        hostnameCheckedAtUtc = o.HostnameCheckedAtUtc,
        fraudScore = o.FraudScore, confidenceScore = o.ConfidenceScore,
        sourcesHit = o.SourcesHit, classification = o.Classification,
        connectionType = o.ConnectionType,
        abuseVelocity = o.AbuseVelocity, isp = o.Isp, region = o.Region, city = o.City,
        isProxy = o.IsProxy, isVpn = o.IsVpn, isTor = o.IsTor,
        recentAbuse = o.RecentAbuse, botStatus = o.BotStatus, isMobile = o.IsMobile,
        enrichedAt = o.EnrichedAtUtc,
        failures = Array.Empty<object>(), blocks = Array.Empty<object>(), intel = Array.Empty<object>()

    };
}
