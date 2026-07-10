using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;
using VpnSentinel.Feed;
using VpnSentinel.Intel;
using VpnSentinel.Sources;

namespace VpnSentinel.Hosted;

/// <summary>Base timer loop that resolves scoped services per tick.</summary>
public abstract class TimerWorker : BackgroundService
{
    protected readonly IServiceScopeFactory Scopes;
    protected readonly ILogger Log;
    protected abstract TimeSpan Interval { get; }
    protected abstract string WorkerName { get; }

    protected TimerWorker(IServiceScopeFactory scopes, ILogger log)
    {
        Scopes = scopes;
        Log = log;
    }

    protected abstract Task TickAsync(IServiceProvider sp, CancellationToken ct);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        Log.LogInformation("{Worker} starting, interval {Interval}", WorkerName, Interval);
        do
        {
            try
            {
                using var scope = Scopes.CreateScope();
                await TickAsync(scope.ServiceProvider, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break; // shutdown
            }
            catch (OperationCanceledException ex)
            {
                // Inner-timeout cancel (not shutdown); transient, keep the worker alive.
                Log.LogWarning(ex, "{Worker} tick canceled (transient, not shutdown)", WorkerName);
            }
            catch (Exception ex)
            {
                Log.LogError(ex, "{Worker} tick failed", WorkerName);
            }
        } while (await DelayNextAsync(ct));
    }

    // Re-reads Interval each cycle so a schedule change applies without restart. 1s floor stops hot-loop.
    private async Task<bool> DelayNextAsync(CancellationToken ct)
    {
        var delay = Interval;
        if (delay < TimeSpan.FromSeconds(1)) delay = TimeSpan.FromSeconds(1);
        try
        {
            await Task.Delay(delay, ct);
            return !ct.IsCancellationRequested;
        }
        catch (OperationCanceledException)
        {
            return false; // shutdown
        }
    }
}

/// <summary>Harvest from all enabled sources, ingest, then refresh the static feed file.</summary>
public class HarvestWorker : TimerWorker
{
    private readonly RuntimeSettings _rt;
    protected override TimeSpan Interval => TimeSpan.FromMinutes(Math.Max(1, _rt.Harvest().IntervalMinutes));
    protected override string WorkerName => "HarvestWorker";

    public HarvestWorker(IServiceScopeFactory scopes, RuntimeSettings rt,
        ILogger<HarvestWorker> log) : base(scopes, log) => _rt = rt;

    private const string HighWaterKey = "Harvest.HighWaterUtc";

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
    {
        var opt = _rt.Harvest();
        var now = DateTime.UtcNow;
        var db = sp.GetRequiredService<SentinelDbContext>();

        // Resume from the high-water mark to back-fill outage gaps; always cover the lookback window
        // (re-fetched rows dedup), cap catch-up at MaxCatchupHours so a long outage isn't one giant query.
        var since = now.AddMinutes(-opt.LookbackMinutes);
        var hw = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == HighWaterKey, ct);
        if (!string.IsNullOrEmpty(hw?.Value) &&
            DateTime.TryParse(hw.Value, null, System.Globalization.DateTimeStyles.RoundtripKind, out var last))
        {
            var resume = last.ToUniversalTime().AddMinutes(-opt.LookbackMinutes); // overlap for boundary logs
            if (resume < since) since = resume;
        }
        var floor = now.AddHours(-Math.Max(1, opt.MaxCatchupHours));
        if (since < floor) since = floor;

        var sources = sp.GetServices<IOffenderSource>().Where(s => s.Enabled);
        var ingest = sp.GetRequiredService<IngestService>();
        // Only advance the high-water mark if EVERY source fully covered the window. A partial/failed
        // fetch (e.g. a FAZ search that timed out) leaves the mark where it is, so next tick re-queries
        // the same window — otherwise the uncovered span becomes a permanent gap.
        bool allComplete = true;
        foreach (var source in sources)
        {
            // Isolate each source so one failure doesn't abort the tick or block the high-water advance.
            try
            {
                var result = await source.FetchAsync(since, ct);
                var hs = source.Name == "Email" ? HarvestSource.Email : HarvestSource.FortiAnalyzer;
                await ingest.IngestAsync(result.Logins, hs, ct);
                if (!result.Complete) allComplete = false;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw; // shutdown
            }
            catch (Exception ex)
            {
                allComplete = false; // don't skip past a window a thrown source never covered
                Log.LogError(ex, "Harvest source {Source} failed; continuing with other sources", source.Name);
            }
        }

        // Port-scan / probe harvest from FortiAnalyzer, independent of the login high-water (ingest dedups
        // overlap). No-op unless Probe.Enabled. Failure here never blocks the login high-water advance.
        var fazProbe = sp.GetServices<IOffenderSource>().OfType<FortiAnalyzerSource>().FirstOrDefault();
        if (fazProbe is not null)
        {
            try
            {
                var probeResult = await fazProbe.FetchProbesAsync(since, ct);
                if (probeResult.Count > 0)
                    await ingest.IngestProbesAsync(probeResult.Probes, HarvestSource.FortiAnalyzer, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { Log.LogError(ex, "Probe harvest failed; continuing."); }
        }

        // Advance high-water only on a fully-covered tick; the resume-minus-lookback logic above then
        // re-fetches (and dedups) any overlap. A partial tick keeps retrying until the window completes.
        if (allComplete)
        {
            var row = await db.Settings.FirstOrDefaultAsync(s => s.Key == HighWaterKey, ct);
            if (row is null) db.Settings.Add(new AppSetting { Key = HighWaterKey, Value = now.ToString("o") });
            else row.Value = now.ToString("o");
            await db.SaveChangesAsync(ct);
        }
        else
        {
            Log.LogWarning("HarvestWorker: a source returned a partial window — high-water held at its " +
                "previous mark so the uncovered span is retried next tick.");
        }

        await sp.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);
    }
}

/// <summary>Promote repeat offenders to 6-month blocks, then republish the feed.</summary>
public class BlockEvaluationWorker : TimerWorker
{
    private readonly RuntimeSettings _rt;
    protected override TimeSpan Interval => TimeSpan.FromMinutes(Math.Max(1, _rt.BlockEvalIntervalMinutes));
    protected override string WorkerName => "BlockEvaluationWorker";

    public BlockEvaluationWorker(IServiceScopeFactory scopes, RuntimeSettings rt,
        ILogger<BlockEvaluationWorker> log) : base(scopes, log) => _rt = rt;

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
    {
        var created = await sp.GetRequiredService<BlockEngine>().EvaluateAsync(ct);
        if (created > 0)
            await sp.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);
    }
}

/// <summary>Verify blocks against AbuseIPDB; unblock clean, extend dirty, flag expired-dirty.</summary>
public class ReviewWorker : TimerWorker
{
    private readonly RuntimeSettings _rt;
    protected override TimeSpan Interval => TimeSpan.FromHours(Math.Max(1, _rt.Review().IntervalHours));
    protected override string WorkerName => "ReviewWorker";

    public ReviewWorker(IServiceScopeFactory scopes, RuntimeSettings rt,
        ILogger<ReviewWorker> log) : base(scopes, log) => _rt = rt;

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
    {
        var (cleared, extended, pending) = await sp.GetRequiredService<ReviewService>().RunAsync(ct);
        if (cleared > 0) // removals must reach the feed
            await sp.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);
        Log.LogInformation("Review done: {C} cleared, {E} extended, {P} pending",
            cleared, extended, pending);
    }
}

/// <summary>Resolve ASN / AS-name / country for offenders that lack it.</summary>
public class EnrichmentWorker : TimerWorker
{
    private readonly RuntimeSettings _rt;
    protected override TimeSpan Interval => TimeSpan.FromMinutes(Math.Max(1, _rt.Enrichment().IntervalMinutes));
    protected override string WorkerName => "EnrichmentWorker";

    public EnrichmentWorker(IServiceScopeFactory scopes, RuntimeSettings rt,
        ILogger<EnrichmentWorker> log) : base(scopes, log) => _rt = rt;

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
    {
        var opt = _rt.Enrichment();
        await sp.GetRequiredService<IpEnrichmentService>()
            .EnrichMissingAsync(opt.BatchMax, ct, opt.RecheckBlankAfterHours);
    }
}

/// <summary>Heartbeat that republishes the feed file on a configurable interval
/// (manual/auto block changes still publish immediately via on-change writes).</summary>
public class FeedPublishWorker : TimerWorker
{
    private readonly RuntimeSettings _rt;
    protected override TimeSpan Interval => TimeSpan.FromMinutes(Math.Max(1, _rt.Feed().PublishIntervalMinutes));
    protected override string WorkerName => "FeedPublishWorker";

    public FeedPublishWorker(IServiceScopeFactory scopes, RuntimeSettings rt,
        ILogger<FeedPublishWorker> log) : base(scopes, log) => _rt = rt;

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
        => await sp.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);
}

/// <summary>Prunes raw login-failure rows past retention. Offender/block records kept (they are the long-term DB).</summary>
public class RetentionWorker : TimerWorker
{
    private readonly RuntimeSettings _rt;
    protected override TimeSpan Interval => TimeSpan.FromHours(Math.Max(1, _rt.Retention().CleanupIntervalHours));
    protected override string WorkerName => "RetentionWorker";

    public RetentionWorker(IServiceScopeFactory scopes, RuntimeSettings rt,
        ILogger<RetentionWorker> log) : base(scopes, log) => _rt = rt;

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
    {
        var db = sp.GetRequiredService<SentinelDbContext>();

        // Probe events get their own (shorter) retention, independent of login-failure pruning.
        var probeDays = _rt.Probe().RetentionDays;
        if (probeDays > 0)
        {
            var probeCutoff = DateTime.UtcNow.AddDays(-probeDays);
            var prunedProbes = await db.ProbeEvents.Where(e => e.TimestampUtc < probeCutoff).ExecuteDeleteAsync(ct);
            if (prunedProbes > 0)
                Log.LogInformation("Retention: pruned {N} probe events older than {Days}d", prunedProbes, probeDays);
        }

        var days = _rt.Retention().RawFailureDays;
        if (days <= 0) return; // login-failure pruning disabled
        var cutoff = DateTime.UtcNow.AddDays(-days);
        var removed = await db.LoginFailures.Where(f => f.TimestampUtc < cutoff).ExecuteDeleteAsync(ct);
        if (removed > 0)
        {
            Log.LogInformation("Retention: pruned {N} raw failures older than {Days}d", removed, days);
            // Deletes free pages but don't shrink the file. VACUUM rewrites the WHOLE DB and takes a write
            // lock the entire time — running it after every prune stalls ingestion. Only VACUUM when the
            // freelist is genuinely large (≈ >200 MB at 4 KB pages); otherwise leave pages for reuse.
            try
            {
                long freePages = 0;
                var conn = db.Database.GetDbConnection();
                if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);
                await using (var pc = conn.CreateCommand())
                { pc.CommandText = "PRAGMA freelist_count;"; freePages = Convert.ToInt64(await pc.ExecuteScalarAsync(ct) ?? 0L); }
                if (freePages > 50000)   // ~200 MB of reclaimable space before a (locking) full VACUUM is worth it
                {
                    await db.Database.ExecuteSqlRawAsync("VACUUM", ct);
                    Log.LogInformation("Retention: VACUUM reclaimed {Pages} free pages (~{MB} MB).", freePages, freePages * 4 / 1024);
                }
                else
                {
                    Log.LogInformation("Retention: {Pages} free pages held for reuse (VACUUM skipped — below threshold).", freePages);
                }
            }
            catch (Exception ex) { Log.LogWarning(ex, "Retention VACUUM check failed (non-fatal)."); }
        }
    }
}

/// <summary>Daily DB compact at 00:00 UTC: the same full compaction as the Maintenance "Compact" button —
/// dedup failed-login rows by natural key, recompute every offender's counters, clear the now-unused source
/// log ids, then VACUUM to reclaim disk. Runs at midnight UTC (low traffic) since VACUUM takes a write lock.
/// Retention pruning runs in its own worker (RetentionWorker).</summary>
public class DbMaintenanceWorker : BackgroundService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<DbMaintenanceWorker> _log;
    public DbMaintenanceWorker(IServiceScopeFactory scopes, ILogger<DbMaintenanceWorker> log)
        => (_scopes, _log) = (scopes, log);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        _log.LogInformation("DbMaintenanceWorker starting; daily compact at 00:00 UTC.");
        while (!ct.IsCancellationRequested)
        {
            var now = DateTime.UtcNow;
            var next = now.Date.AddDays(1);                      // next 00:00 UTC
            _log.LogInformation("Next DB compact scheduled for {Next:yyyy-MM-dd HH:mm} UTC.", next);
            try { await Task.Delay(next - now, ct); }
            catch (OperationCanceledException) { break; }
            try
            {
                using var scope = _scopes.CreateScope();
                var r = await scope.ServiceProvider.GetRequiredService<MaintenanceService>().CompactAsync(ct, gateVacuum: true);
                _log.LogInformation("Daily DB compact complete: removed {Dupes} dup(s), recomputed {Off} offender(s), freed {KB} KB.",
                    r.RemovedDuplicates, r.OffendersRecomputed, r.BytesFreed / 1024);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { _log.LogWarning(ex, "Daily DB compact failed (non-fatal)."); }
        }
    }
}

/// <summary>Re-applies the remembered authorized-scanner domains (allowlist-by-domain) every 6h so IPs a
/// scanner rotates to stay never-blocked, without an admin re-running it by hand. No-op if none are saved.</summary>
public class ScannerAllowlistWorker : TimerWorker
{
    protected override TimeSpan Interval => TimeSpan.FromHours(6);
    protected override string WorkerName => "ScannerAllowlistWorker";
    public ScannerAllowlistWorker(IServiceScopeFactory scopes, ILogger<ScannerAllowlistWorker> log) : base(scopes, log) { }

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
    {
        var db = sp.GetRequiredService<SentinelDbContext>();
        foreach (var d in await ScannerAllowlistService.LoadDomainsAsync(db, ct))
        {
            var r = await ScannerAllowlistService.ApplyAsync(sp, d, "scanner-worker", ct);
            if (r.Allowlisted > 0 || r.Unblocked > 0)
                Log.LogInformation("Scanner allowlist {Domain}: +{A} allowlisted, {U} unblocked.", d, r.Allowlisted, r.Unblocked);
        }
    }
}

/// <summary>Tags offenders that are Tor exit / VPN / proxy egress nodes.</summary>
public class AnonymizerWorker : TimerWorker
{
    private readonly AnonymizerOptions _opt;
    protected override TimeSpan Interval => TimeSpan.FromMinutes(15);
    protected override string WorkerName => "AnonymizerWorker";

    public AnonymizerWorker(IServiceScopeFactory scopes, IOptions<SentinelOptions> opt,
        ILogger<AnonymizerWorker> log) : base(scopes, log) => _opt = opt.Value.Anonymizer;

    protected override async Task TickAsync(IServiceProvider sp, CancellationToken ct)
    {
        if (!_opt.Enabled) return;
        var db = sp.GetRequiredService<SentinelDbContext>();
        var svc = sp.GetRequiredService<AnonymizerService>();
        // AnonymizerKind: null = unchecked, "" = checked-clean, else = the kind.
        var pending = await db.Offenders.Where(o => o.AnonymizerKind == null)
            .OrderByDescending(o => o.LastSeenUtc).Take(500).ToListAsync(ct);
        if (pending.Count == 0) return;
        foreach (var o in pending)
        {
            var kind = await svc.KindAsync(o.IpAddress, ct);
            o.AnonymizerKind = kind ?? "";
            o.IsAnonymizer = kind != null;
            // Public list is authoritative for Tor exits; reflect it even if the reputation provider missed it.
            if (kind == "Tor exit") o.IsTor = true;
        }
        await db.SaveChangesAsync(ct);
        Log.LogInformation("Anonymizer: tagged {N} offenders", pending.Count);
    }
}

/// <summary>One-shot background builder for the dashboard aggregate indexes. Idempotent; runs after boot.</summary>
public class IndexBuilderWorker : BackgroundService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<IndexBuilderWorker> _log;
    public IndexBuilderWorker(IServiceScopeFactory scopes, ILogger<IndexBuilderWorker> log)
        => (_scopes, _log) = (scopes, log);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(4), ct); // let startup settle
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();
            foreach (var sql in new[]
            {
                // GROUP-column, then TimestampUtc, then IpAddress: lets the time-filtered aggregates seek per group.
                "CREATE INDEX IF NOT EXISTS IX_LF_Firewall_Ts_Ip ON LoginFailures(FirewallName, TimestampUtc, IpAddress);",
                "CREATE INDEX IF NOT EXISTS IX_LF_User_Ts_Ip ON LoginFailures(Username, TimestampUtc, IpAddress);",
                "CREATE INDEX IF NOT EXISTS IX_LF_Offender_Ts ON LoginFailures(OffenderId, TimestampUtc);",
                // Drop superseded + redundant single-col indexes (covered by the composites' leftmost col).
                "DROP INDEX IF EXISTS IX_LF_Firewall_Ip;",
                "DROP INDEX IF EXISTS IX_LF_User_Ip;",
                "DROP INDEX IF EXISTS IX_LF_Ts_Offender;",
                "DROP INDEX IF EXISTS IX_LoginFailures_FirewallName;",
                "DROP INDEX IF EXISTS IX_LoginFailures_Username;",
                // FK index on OffenderId is covered by IX_LF_Offender_Ts (OffenderId is its leftmost col).
                // DbSchemaGuard is told to NOT recreate it (superseded set), so this drop is permanent.
                "DROP INDEX IF EXISTS IX_LoginFailures_OffenderId;",
                // Old duplicate Offender indexes (superseded by the EF-model IX_Offenders_* with the same columns).
                "DROP INDEX IF EXISTS IX_Off_LastSeen;",
                "DROP INDEX IF EXISTS IX_Off_Asn;",
                "DROP INDEX IF EXISTS IX_Off_Cc;",
            })
                await db.Database.ExecuteSqlRawAsync(sql, ct);
            _log.LogInformation("Dashboard range-aware aggregate indexes ensured.");
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { _log.LogWarning(ex, "Index builder failed (non-fatal)."); }

        // Fast search: FTS5 (trigram = substring) over offenders + a distinct-username dictionary,
        // both kept fresh by triggers. Best-effort — if FTS5 is unavailable, /api/search falls back to a scan.
        try
        {
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();
            foreach (var sql in new[]
            {
                "CREATE VIRTUAL TABLE IF NOT EXISTS OffenderSearch USING fts5(ip, asn, asnname, isp, firewalls, tokenize='trigram');",
                "CREATE TRIGGER IF NOT EXISTS trg_offsearch_ai AFTER INSERT ON Offenders BEGIN INSERT INTO OffenderSearch(rowid, ip, asn, asnname, isp, firewalls) VALUES(new.Id, new.IpAddress, new.AsnNumber, new.AsnName, new.Isp, new.Firewalls); END;",
                "CREATE TRIGGER IF NOT EXISTS trg_offsearch_ad AFTER DELETE ON Offenders BEGIN DELETE FROM OffenderSearch WHERE rowid = old.Id; END;",
                "CREATE TRIGGER IF NOT EXISTS trg_offsearch_au AFTER UPDATE ON Offenders BEGIN DELETE FROM OffenderSearch WHERE rowid = old.Id; INSERT INTO OffenderSearch(rowid, ip, asn, asnname, isp, firewalls) VALUES(new.Id, new.IpAddress, new.AsnNumber, new.AsnName, new.Isp, new.Firewalls); END;",
                "CREATE TABLE IF NOT EXISTS UsernameDict (name TEXT PRIMARY KEY) WITHOUT ROWID;",
                "CREATE TRIGGER IF NOT EXISTS trg_userdict_ai AFTER INSERT ON LoginFailures WHEN new.Username IS NOT NULL BEGIN INSERT OR IGNORE INTO UsernameDict(name) VALUES(new.Username); END;",
            })
                await db.Database.ExecuteSqlRawAsync(sql, ct);

            if (await ScalarLongAsync(db, "SELECT count(*) FROM OffenderSearch", ct) == 0)
                await db.Database.ExecuteSqlRawAsync(
                    "INSERT INTO OffenderSearch(rowid, ip, asn, asnname, isp, firewalls) " +
                    "SELECT Id, IpAddress, AsnNumber, AsnName, Isp, Firewalls FROM Offenders;", ct);
            if (await ScalarLongAsync(db, "SELECT count(*) FROM UsernameDict", ct) == 0)
                await db.Database.ExecuteSqlRawAsync(
                    "INSERT OR IGNORE INTO UsernameDict(name) SELECT DISTINCT Username FROM LoginFailures WHERE Username IS NOT NULL;", ct);

            await db.Database.ExecuteSqlRawAsync("ANALYZE;", ct);
            _log.LogInformation("Search indexes ready (FTS5 offenders + username dictionary).");
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { _log.LogWarning(ex, "Search index unavailable (FTS5); /api/search falls back to scan."); }
    }

    private static async Task<long> ScalarLongAsync(SentinelDbContext db, string sql, CancellationToken ct)
    {
        var conn = db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        var o = await cmd.ExecuteScalarAsync(ct);
        return o is null or DBNull ? 0 : Convert.ToInt64(o);
    }
}

/// <summary>Fills CC/ASN via free ip-api, independent of the reputation budget. Paced under ip-api's batch limit.</summary>
public class GeoBackfillWorker : BackgroundService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<GeoBackfillWorker> _log;
    public GeoBackfillWorker(IServiceScopeFactory scopes, ILogger<GeoBackfillWorker> log)
        => (_scopes, _log) = (scopes, log);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Wait(TimeSpan.FromSeconds(8), ct);     // let startup settle
        while (!ct.IsCancellationRequested)
        {
            int processed = 0;
            try
            {
                using var scope = _scopes.CreateScope();
                processed = await scope.ServiceProvider.GetRequiredService<IpEnrichmentService>()
                    .BackfillGeoAsync(100, ct);

            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { _log.LogWarning(ex, "Geo backfill batch failed"); await Wait(TimeSpan.FromSeconds(30), ct); continue; }

            // ~12 batches/min (under ip-api's 15/min cap) on backlog; idle when clear.
            await Wait(processed > 0 ? TimeSpan.FromSeconds(5) : TimeSpan.FromMinutes(5), ct);
        }
    }

    private static async Task Wait(TimeSpan d, CancellationToken ct)
    { try { await Task.Delay(d, ct); } catch (OperationCanceledException) { } }
}
