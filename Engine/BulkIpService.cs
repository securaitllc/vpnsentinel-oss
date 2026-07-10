using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Feed;

namespace VpnSentinel.Engine;

public enum BulkMode { Allowlist, Block }

/// <summary>Background bulk allow/block from an uploaded IP/CIDR file. One job at a time; runs server-side so
/// the user can navigate away; the progress balloon polls /status. Idempotent.</summary>
public class BulkIpService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<BulkIpService> _log;
    private readonly object _lock = new();
    private BulkIpJob? _job;
    private int _seq;
    private const int Batch = 500;

    public BulkIpService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime, ILogger<BulkIpService> log)
    { _scopes = scopes; _lifetime = lifetime; _log = log; }

    public BulkIpJob? Current { get { lock (_lock) return _job; } }

    public BulkIpJob Start(string filePath, BulkMode mode, string who, string? reason = null)
    {
        lock (_lock)
        {
            if (_job is { Status: BulkStatus.Running })
                throw new InvalidOperationException("A bulk allow/block job is already running.");
            var job = new BulkIpJob { Id = "bulk-" + (++_seq), Mode = mode, Status = BulkStatus.Running };
            _job = job;
            var r = string.IsNullOrWhiteSpace(reason) ? "bulk allowlist upload" : reason.Trim();
            _ = Task.Run(() => RunAsync(job, filePath, who, r, _lifetime.ApplicationStopping));
            return job;
        }
    }

    // Parse the file into distinct IP/CIDR tokens (skip blanks and #/; comments). Block mode keeps single IPs
    // and CIDR; allowlist keeps both too.
    private static List<string> Parse(string path)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            // tolerate "ip,extra,fields" (CSV) — take the first token
            var tok = line.Split(new[] { ',', ' ', '\t' }, 2, StringSplitOptions.TrimEntries)[0];
            if (tok.Length == 0) continue;
            string norm;
            if (tok.Contains('/'))
            {
                // A /32 (IPv4) or /128 (IPv6) is a single host — store it as a bare IP so it looks up per-IP.
                var p = tok.Split('/');
                norm = (p.Length == 2 && (p[1] == "32" || p[1] == "128")) ? (IpUtil.BareIp(p[0]) ?? p[0]) : tok;
            }
            else norm = IpUtil.BareIp(tok) ?? tok;
            if (seen.Add(norm)) list.Add(norm);
        }
        return list;
    }

    private async Task RunAsync(BulkIpJob job, string filePath, string who, string reason, CancellationToken ct)
    {
        try
        {
            var entries = Parse(filePath);
            lock (_lock) job.Total = entries.Count;
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();
            var feed = scope.ServiceProvider.GetRequiredService<FeedService>();
            var now = DateTime.UtcNow;

            if (job.Mode == BulkMode.Allowlist)
                await RunAllowlistAsync(job, db, entries, who, reason, now, ct);
            else
            {
                var months = scope.ServiceProvider.GetRequiredService<IOptions<SentinelOptions>>().Value.BlockPolicy.BlockDurationMonths;
                await RunBlockAsync(job, db, entries, now, months, ct);
            }

            await feed.WriteStaticFileAsync(ct);
            lock (_lock) { job.Status = BulkStatus.Done; job.FinishedAtUtc = DateTime.UtcNow; }
            _log.LogInformation("Bulk {Mode} {Id} done: {Added} added, {Unblocked} unblocked, {Skipped} skipped of {Total}.",
                job.Mode, job.Id, job.Added, job.Unblocked, job.Skipped, job.Total);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            lock (_lock) { job.Status = BulkStatus.Error; job.Error = "Cancelled (server shutdown)."; job.FinishedAtUtc = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Bulk {Mode} {Id} failed.", job.Mode, job.Id);
            lock (_lock) { job.Status = BulkStatus.Error; job.Error = ex.Message; job.FinishedAtUtc = DateTime.UtcNow; }
        }
    }

    // Add each entry to the allowlist (dedup) and release any active block on a matching offender — these IPs
    // must NEVER be blocked (e.g. CISA/DHS scanners).
    private async Task RunAllowlistAsync(BulkIpJob job, SentinelDbContext db, List<string> entries, string who, string reason, DateTime now, CancellationToken ct)
    {
        int added = 0, unblocked = 0;
        for (int i = 0; i < entries.Count; i += Batch)
        {
            var slice = entries.GetRange(i, Math.Min(Batch, entries.Count - i));
            // Upsert: add new entries, refresh the reason on ones already on the list (so re-uploading fixes it).
            var byIp = (await db.Allowlist.Where(a => slice.Contains(a.IpOrCidr)).ToListAsync(ct))
                .ToDictionary(a => a.IpOrCidr, StringComparer.OrdinalIgnoreCase);
            foreach (var e in slice)
            {
                if (byIp.TryGetValue(e, out var ex)) ex.Reason = reason;   // refresh reason
                else db.Allowlist.Add(new AllowlistEntry { IpOrCidr = e, Reason = reason, AddedBy = who, AddedAtUtc = now });
                added++;
            }
            // Release active blocks + mark offenders allowlisted for exact-IP matches in this slice.
            var offenders = await db.Offenders.Where(o => slice.Contains(o.IpAddress)).ToListAsync(ct);
            foreach (var o in offenders)
            {
                o.Status = OffenderStatus.Allowlisted;
                var active = await db.IpBlocks.Where(b => b.OffenderId == o.Id &&
                    (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)).ToListAsync(ct);
                foreach (var b in active) { b.Status = BlockStatus.Cleared; b.UnblockedAtUtc = now; b.UnblockedBy = $"allowlist:{who}"; unblocked++; }
            }
            await db.SaveChangesAsync(ct);
            lock (_lock) { job.Added = added; job.Unblocked = unblocked; job.Processed = Math.Min(i + Batch, entries.Count); }
        }
    }

    // Block each entry (skip allowlisted, private/reserved, and already-active). They enter the feed.
    private async Task RunBlockAsync(BulkIpJob job, SentinelDbContext db, List<string> entries, DateTime now, int months, CancellationToken ct)
    {
        var allow = await AllowlistMatcher.LoadAsync(db, ct);
        var expires = now.AddMonths(months);
        int added = 0, skipped = 0;
        db.ChangeTracker.AutoDetectChangesEnabled = false;
        for (int i = 0; i < entries.Count; i += Batch)
        {
            var slice = entries.GetRange(i, Math.Min(Batch, entries.Count - i));
            var byIp = (await db.Offenders.Where(o => slice.Contains(o.IpAddress)).ToListAsync(ct))
                .ToDictionary(o => o.IpAddress, StringComparer.OrdinalIgnoreCase);
            foreach (var e in slice)
            {
                if (allow.IsAllowlisted(e) || IsPrivate(e)) { skipped++; continue; }
                if (!byIp.ContainsKey(e))
                {
                    var o = new Offender { IpAddress = e, FirstSeenUtc = now, LastSeenUtc = now, Status = OffenderStatus.Watching, Source = HarvestSource.Manual };
                    db.Offenders.Add(o); byIp[e] = o;
                }
            }
            db.ChangeTracker.DetectChanges();
            await db.SaveChangesAsync(ct);

            var ids = byIp.Values.Select(o => o.Id).Where(id => id > 0).ToList();
            var hasActive = new HashSet<int>(await db.IpBlocks
                .Where(b => ids.Contains(b.OffenderId) && (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
                .Select(b => b.OffenderId).ToListAsync(ct));
            foreach (var e in slice)
            {
                if (allow.IsAllowlisted(e) || IsPrivate(e) || !byIp.TryGetValue(e, out var o)) continue;
                if (hasActive.Contains(o.Id)) { skipped++; continue; }
                db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = e, BlockedAtUtc = now, ExpiresAtUtc = expires,
                    Status = BlockStatus.Active, Reason = "bulk blacklist upload" });
                o.Status = OffenderStatus.Blocked; added++;
            }
            db.ChangeTracker.DetectChanges();
            await db.SaveChangesAsync(ct);
            lock (_lock) { job.Added = added; job.Skipped = skipped; job.Processed = Math.Min(i + Batch, entries.Count); }
        }
        db.ChangeTracker.AutoDetectChangesEnabled = true;
    }

    private static bool IsPrivate(string ipOrCidr)
    {
        var ip = ipOrCidr.Contains('/') ? ipOrCidr.Split('/')[0] : ipOrCidr;
        return System.Net.IPAddress.TryParse(ip, out var a) && IpUtil.IsPrivateOrReserved(a);
    }
}

public enum BulkStatus { Running, Done, Error }

public class BulkIpJob
{
    public string Id { get; set; } = "";
    public BulkMode Mode { get; set; }
    public BulkStatus Status { get; set; }
    public int Total { get; set; }
    public int Processed { get; set; }
    public int Added { get; set; }
    public int Unblocked { get; set; }
    public int Skipped { get; set; }
    public string? Error { get; set; }
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;
    public DateTime? FinishedAtUtc { get; set; }
}
