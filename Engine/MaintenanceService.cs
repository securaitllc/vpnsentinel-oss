using Microsoft.EntityFrameworkCore;
using VpnSentinel.Data;

namespace VpnSentinel.Engine;

public record CompactResult(
    int RemovedDuplicates, int ClearedLogIds, int OffendersRecomputed,
    long BytesBefore, long BytesAfter)
{
    public long BytesFreed => Math.Max(0, BytesBefore - BytesAfter);
}

/// <summary>SQLite housekeeping: dedup failures, recompute aggregates, VACUUM.</summary>
public class MaintenanceService
{
    private readonly SentinelDbContext _db;
    private readonly ILogger<MaintenanceService> _log;

    public MaintenanceService(SentinelDbContext db, ILogger<MaintenanceService> log)
    {
        _db = db;
        _log = log;
    }

    public async Task<CompactResult> CompactAsync(CancellationToken ct, bool gateVacuum = false)
    {
        var before = await DbSizeBytesAsync(ct);

        // Drop dup failures by natural key, keep lowest Id. SQLite groups NULLs, so null user/fw dedup.
        var removed = await _db.Database.ExecuteSqlRawAsync(
            """
            DELETE FROM LoginFailures
            WHERE Id NOT IN (
                SELECT MIN(Id) FROM LoginFailures
                GROUP BY IpAddress, TimestampUtc, Username, FirewallName
            )
            """, ct);

        var recomputed = await RecomputeOffenderAggregatesAsync(ct);

        // Clear log id; dedup no longer needs it.
        var cleared = await _db.Database.ExecuteSqlRawAsync(
            "UPDATE LoginFailures SET SourceEventId = NULL WHERE SourceEventId IS NOT NULL", ct);

        // VACUUM rewrites the whole file and holds an exclusive write lock for the duration. On the nightly
        // schedule, gate it on the freelist so a low-churn night doesn't take a long lock and stall midnight
        // ingestion; the manual "Compact now" button always VACUUMs (gateVacuum=false).
        if (!gateVacuum)
            await _db.Database.ExecuteSqlRawAsync("VACUUM", ct);
        else
        {
            var conn = _db.Database.GetDbConnection();
            if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);
            long freePages;
            await using (var fc = conn.CreateCommand())
            { fc.CommandText = "PRAGMA freelist_count;"; freePages = Convert.ToInt64(await fc.ExecuteScalarAsync(ct) ?? 0L); }
            if (freePages > 50000)   // ≈200 MB reclaimable at 4 KB pages before a long locking VACUUM is worth it
                await _db.Database.ExecuteSqlRawAsync("VACUUM", ct);
            else
                _log.LogInformation("Nightly compact: {Pages} free pages — VACUUM skipped (dedup + recompute still ran).", freePages);
        }

        var after = await DbSizeBytesAsync(ct);
        var result = new CompactResult(removed, cleared, recomputed, before, after);
        _log.LogInformation(
            "Compact: removed {Dupes} duplicate failures, cleared {Ids} log ids, recomputed {Off} offenders, freed {KB} KB",
            removed, cleared, recomputed, result.BytesFreed / 1024);
        return result;
    }

    /// <summary>Non-destructive DB optimize (no row/data changes): WAL checkpoint(TRUNCATE), ANALYZE,
    /// PRAGMA optimize, and a freelist-gated VACUUM (only when ≳200 MB is reclaimable, since VACUUM takes a
    /// full write lock). Safe to run after a bulk import and on the daily schedule. Returns freelist pages seen.
    /// Unlike <see cref="CompactAsync"/> this never touches LoginFailures / SourceEventId, so dedup keys survive.</summary>
    public async Task<long> OptimizeAsync(CancellationToken ct)
    {
        var conn = _db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);

        long freePages;
        await using (var c = conn.CreateCommand())
        { c.CommandText = "PRAGMA freelist_count;"; freePages = Convert.ToInt64(await c.ExecuteScalarAsync(ct) ?? 0L); }

        await _db.Database.ExecuteSqlRawAsync("PRAGMA wal_checkpoint(TRUNCATE);", ct);
        await _db.Database.ExecuteSqlRawAsync("ANALYZE;", ct);
        await _db.Database.ExecuteSqlRawAsync("PRAGMA optimize;", ct);
        if (freePages > 50000)
        {
            await _db.Database.ExecuteSqlRawAsync("VACUUM", ct);
            _log.LogInformation("Optimize: VACUUM reclaimed {Pages} free pages (~{MB} MB).", freePages, freePages * 4 / 1024);
        }
        else
        {
            _log.LogInformation("Optimize: checkpoint + ANALYZE done; {Pages} free pages held for reuse (VACUUM skipped).", freePages);
        }
        return freePages;
    }

    /// <summary>Recompute abuse/bot flags from stored reputation fields, no API calls. Only turns flags ON.</summary>
    public async Task<(int changed, int scanned)> RecomputeThreatFlagsAsync(CancellationToken ct)
    {
        var offenders = await _db.Offenders
            .Where(o => o.FraudScore != null || o.Classification != null || o.Tags != null)
            .ToListAsync(ct);
        int changed = 0;
        foreach (var o in offenders)
        {
            var (before, beforeBot) = (o.RecentAbuse, o.BotStatus);

            var cats = (o.Tags ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (DeriveMalicious(o.Classification, cats, o.FraudScore ?? 0, o.SourcesHit ?? 0)) o.RecentAbuse = true;
            if (DeriveBot(o.Classification, cats)) o.BotStatus = true;

            if (o.RecentAbuse != before || o.BotStatus != beforeBot) changed++;
        }
        await _db.SaveChangesAsync(ct);
        _log.LogInformation("Recompute threat flags: {Changed}/{Scanned} offenders updated (no API calls)",
            changed, offenders.Count);
        return (changed, offenders.Count);
    }

    // Recompute aggregates from failure rows. Offenders with no rows (blocklist-only) untouched.
    private async Task<int> RecomputeOffenderAggregatesAsync(CancellationToken ct)
    {
        // SQLite can't translate DateTime.Date grouping; group in memory.
        var rows = await _db.LoginFailures.AsNoTracking()
            .Select(f => new { f.OffenderId, f.TimestampUtc, f.FirewallName })
            .ToListAsync(ct);
        var byOffender = rows.GroupBy(r => r.OffenderId)
            .ToDictionary(g => g.Key, g => g.ToList());

        var offenders = await _db.Offenders.ToListAsync(ct);
        int n = 0;
        foreach (var o in offenders)
        {
            if (!byOffender.TryGetValue(o.Id, out var fs) || fs.Count == 0) continue; // keep blocklist-only rows
            o.TotalFailures = fs.Count;
            o.FirstSeenUtc = fs.Min(x => x.TimestampUtc);
            o.LastSeenUtc = fs.Max(x => x.TimestampUtc);
            o.DistinctDays = fs.Select(x => x.TimestampUtc.Date).Distinct().Count();
            o.Firewalls = MergeFirewalls(fs.Select(x => x.FirewallName));
            n++;
        }
        await _db.SaveChangesAsync(ct);
        return n;
    }

    // Reputation-flag derivation from stored classification/tags/score (no API calls).
    private static readonly string[] MaliciousKeywords =
    {
        "malware", "phish", "spam", "scan", "botnet", "attack", "abuse", "c2", "command",
        "exploit", "brute", "fraud", "malicious", "ransom", "trojan", "compromis", "threat",
        "blacklist", "spyware", "worm", "ddos", "stalker"
    };
    private static readonly string[] BotKeywords = { "bot", "scanner", "crawler", "automated", "scraper" };

    private static bool MatchesAny(string? classification, IEnumerable<string> categories, string[] keywords)
    {
        bool has(string kw) => (classification?.Contains(kw, StringComparison.OrdinalIgnoreCase) ?? false)
            || categories.Any(c => c.Contains(kw, StringComparison.OrdinalIgnoreCase));
        return keywords.Any(has);
    }

    private static bool DeriveMalicious(string? classification, IEnumerable<string> categories, int riskScore, int sourcesHit)
        => MatchesAny(classification, categories, MaliciousKeywords) || (sourcesHit > 0 && riskScore >= 25);

    private static bool DeriveBot(string? classification, IEnumerable<string> categories)
        => MatchesAny(classification, categories, BotKeywords);

    private static string? MergeFirewalls(IEnumerable<string?> names)

    {
        var set = names.Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s!.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return set.Count == 0 ? null : string.Join(", ", set.OrderBy(x => x));
    }

    private async Task<long> DbSizeBytesAsync(CancellationToken ct)
    {
        var conn = _db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA page_count;";
        var pages = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
        cmd.CommandText = "PRAGMA page_size;";
        var pageSize = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
        return pages * pageSize;
    }
}
