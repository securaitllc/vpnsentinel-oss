using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Feed;
using VpnSentinel.Intel;

namespace VpnSentinel.Engine;

/// <summary>Background "Import IP list" job (CSV-ish ip[,failures,country,asn,firewall]). Singleton,
/// one job at a time, per-batch DI scope — so a large paste imports server-side while the user
/// navigates away, with a progress balloon following them.</summary>
public class ListImportService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<ListImportService> _log;
    private readonly object _lock = new();
    private ListImportJob? _job;
    private int _seq;

    private const int Batch = 500;   // SQLite bound-parameter guard for the dedup IN(...)
    private const int FullEnrichMax = 50;   // <= this many imported → full per-IP enrich; more → free bulk

    public ListImportService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime, ILogger<ListImportService> log)
        => (_scopes, _lifetime, _log) = (scopes, lifetime, log);

    public ListImportJob? Current { get { lock (_lock) return _job; } }

    /// <summary>Begin a background list import. Throws if one is already running.</summary>
    public ListImportJob Start(string text, bool asBlocked, int days)
    {
        lock (_lock)
        {
            if (_job is { Status: ImportStatus.Running })
                throw new InvalidOperationException("A list import is already running.");

            // Parse + collapse in-file dupes per IP up front (cheap; gives an accurate total).
            var rows = new Dictionary<string, ImportRow>(StringComparer.OrdinalIgnoreCase);
            int skipped = 0, duplicates = 0;
            foreach (var raw in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (raw.Length == 0 || raw[0] == '#') continue;
                var parts = raw.Split(',', StringSplitOptions.TrimEntries);
                var ip = NormalizeIp(parts[0]);
                if (ip is null) { skipped++; continue; }
                int failures = parts.Length > 1 && int.TryParse(parts[1], out var fc) ? fc : 1;
                string? country = parts.Length > 2 && parts[2].Length > 0 ? parts[2] : null;
                string? asn = parts.Length > 3 && parts[3].Length > 0 ? parts[3] : null;
                string? fw = parts.Length > 4 && parts[4].Length > 0 ? parts[4] : null;
                if (rows.TryGetValue(ip, out var d)) { duplicates++; d.Failures = Math.Max(d.Failures, failures); d.Country ??= country; d.Asn ??= asn; d.Firewall ??= fw; }
                else rows[ip] = new ImportRow(ip, failures, country, asn, fw);
            }

            var job = new ListImportJob
            {
                Id = "lst-" + (++_seq), Status = ImportStatus.Running,
                Total = rows.Count, Skipped = skipped, Duplicates = duplicates,
            };
            _job = job;
            _ = Task.Run(() => RunAsync(job, rows.Values.ToList(), asBlocked, Math.Abs(days), _lifetime.ApplicationStopping));
            return job;
        }
    }

    private async Task RunAsync(ListImportJob job, List<ImportRow> rows, bool asBlocked, int days, CancellationToken ct)
    {
        try
        {
            var now = DateTime.UtcNow;
            var backdate = now.AddDays(-days);
            var blockIds = new List<int>();

            for (int i = 0; i < rows.Count; i += Batch)
            {
                ct.ThrowIfCancellationRequested();
                var slice = rows.GetRange(i, Math.Min(Batch, rows.Count - i));
                using var scope = _scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();

                var ips = slice.Select(r => r.Ip).ToList();
                var existing = await db.Offenders.Where(o => ips.Contains(o.IpAddress))
                    .ToDictionaryAsync(o => o.IpAddress, StringComparer.OrdinalIgnoreCase, ct);

                int created = 0, updated = 0;
                foreach (var r in slice)
                {
                    if (!existing.TryGetValue(r.Ip, out var o))
                    {
                        o = new Offender { IpAddress = r.Ip, FirstSeenUtc = backdate, LastSeenUtc = now, Status = OffenderStatus.Watching };
                        db.Offenders.Add(o); existing[r.Ip] = o; created++;
                    }
                    else updated++;
                    o.TotalFailures = Math.Max(o.TotalFailures, r.Failures);
                    if (backdate < o.FirstSeenUtc) o.FirstSeenUtc = backdate;
                    if (r.Country != null) o.CountryCode = r.Country;
                    if (r.Asn != null) o.AsnNumber = r.Asn;
                    if (r.Firewall != null) o.Firewalls = r.Firewall;
                }
                await db.SaveChangesAsync(ct);
                if (asBlocked) blockIds.AddRange(existing.Values.Select(o => o.Id).Where(id => id > 0));

                lock (_lock) { job.Created += created; job.Updated += updated; job.Done += slice.Count; }
            }

            if (asBlocked && blockIds.Count > 0)
            {
                using var scope = _scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();
                var opt = scope.ServiceProvider.GetRequiredService<IOptions<SentinelOptions>>().Value;
                var expires = now.AddMonths(opt.BlockPolicy.BlockDurationMonths);
                int blocked = 0;
                foreach (var ids in blockIds.Distinct().Chunk(Batch))
                {
                    ct.ThrowIfCancellationRequested();
                    var active = (await db.IpBlocks.Where(b => ids.Contains(b.OffenderId) &&
                            (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
                        .Select(b => b.OffenderId).ToListAsync(ct)).ToHashSet();
                    var offs = await db.Offenders.Where(o => ids.Contains(o.Id)).ToListAsync(ct);
                    foreach (var o in offs)
                    {
                        if (active.Contains(o.Id)) continue;
                        db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = o.IpAddress,
                            BlockedAtUtc = backdate, ExpiresAtUtc = expires, Status = BlockStatus.Active,
                            Reason = "imported from existing list" });
                        o.Status = OffenderStatus.Blocked; blocked++;
                    }
                    await db.SaveChangesAsync(ct);
                    lock (_lock) job.Blocked = blocked;   // running total (blocked accumulates across chunks)
                }
                await scope.ServiceProvider.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);
            }

            // Pull IP info. Small batch → full per-IP enrich (like "Enrich now", may use the
            // reputation budget). Big batch → free bulk (ip-api geo/ASN/ISP); reputation
            // follows from the free background workers.

            var importedIps = rows.Select(r => r.Ip).ToList();
            using (var scope = _scopes.CreateScope())
            {
                var enrich = scope.ServiceProvider.GetRequiredService<IpEnrichmentService>();
                if (importedIps.Count <= FullEnrichMax)
                {
                    foreach (var ip in importedIps)
                    {
                        ct.ThrowIfCancellationRequested();
                        if (await enrich.EnrichOneAsync(ip, ct) is not null) lock (_lock) job.Enriched++;
                    }
                }
                else
                {
                    var n = await enrich.EnrichListFreeAsync(importedIps, ct);
                    lock (_lock) job.Enriched = n;
                }
            }

            lock (_lock) { job.Status = ImportStatus.Done; job.FinishedAtUtc = DateTime.UtcNow; }
            _log.LogInformation("List import {Id} done: {Created} created, {Updated} updated, {Blocked} blocked, {Skipped} skipped, {Enriched} enriched.",
                job.Id, job.Created, job.Updated, job.Blocked, job.Skipped, job.Enriched);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            lock (_lock) { job.Status = ImportStatus.Error; job.Error = "Cancelled (server shutdown)."; job.FinishedAtUtc = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "List import {Id} failed.", job.Id);
            lock (_lock) { job.Status = ImportStatus.Error; job.Error = ex.Message; job.FinishedAtUtc = DateTime.UtcNow; }
        }
    }

    private static string? NormalizeIp(string s) =>
        System.Net.IPAddress.TryParse(s.Trim(), out var a) ? a.ToString() : null;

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
}

public class ListImportJob
{
    public string Id { get; set; } = "";
    public ImportStatus Status { get; set; }
    public int Total { get; set; }
    public int Done { get; set; }
    public int Created { get; set; }
    public int Updated { get; set; }
    public int Blocked { get; set; }
    public int Skipped { get; set; }
    public int Duplicates { get; set; }
    public int Enriched { get; set; }
    public string? Error { get; set; }
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;
    public DateTime? FinishedAtUtc { get; set; }
}
