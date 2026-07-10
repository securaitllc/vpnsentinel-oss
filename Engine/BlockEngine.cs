using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;

namespace VpnSentinel.Engine;

/// <summary>Promotes watched offenders to a 6-month block: enough failures over enough distinct days, not allowlisted.</summary>
public class BlockEngine
{
    private readonly SentinelDbContext _db;
    private readonly BlockPolicyOptions _policy;
    private readonly RuntimeSettings _runtime;
    private readonly ILogger<BlockEngine> _log;

    public BlockEngine(SentinelDbContext db, IOptions<SentinelOptions> opt, RuntimeSettings runtime,
        ILogger<BlockEngine> log)
    {
        _db = db;
        _policy = opt.Value.BlockPolicy;
        _runtime = runtime;
        _log = log;
    }

    /// <summary>Effective policy: appsettings defaults overlaid with runtime "BlockPolicy.*" overrides.</summary>
    public static async Task<BlockPolicyOptions> ResolvePolicyAsync(
        SentinelDbContext db, BlockPolicyOptions def, CancellationToken ct)
    {
        var keys = new[]
        {
            "BlockPolicy.MinTotalFailures", "BlockPolicy.MinDistinctDays", "BlockPolicy.EvaluationWindowDays",
            "BlockPolicy.BlockDurationMonths", "BlockPolicy.MinLifetimeFailures",
            "BlockPolicy.MinDistinctFirewalls",
            "BlockPolicy.FastLane.Enabled", "BlockPolicy.FastLane.BurstFailures",
            "BlockPolicy.FastLane.WindowMinutes", "BlockPolicy.FastLane.BlockHours"
        };
        var rows = await db.Settings.AsNoTracking().Where(s => keys.Contains(s.Key))
            .ToDictionaryAsync(s => s.Key, s => s.Value, ct);
        int I(string k, int d) => rows.TryGetValue(k, out var v) && int.TryParse(v, out var n) ? n : d;
        bool B(string k, bool d) => rows.TryGetValue(k, out var v) ? v == "true" : d;
        return new BlockPolicyOptions
        {
            MinTotalFailures = I("BlockPolicy.MinTotalFailures", def.MinTotalFailures),
            MinDistinctDays = I("BlockPolicy.MinDistinctDays", def.MinDistinctDays),
            EvaluationWindowDays = I("BlockPolicy.EvaluationWindowDays", def.EvaluationWindowDays),
            BlockDurationMonths = I("BlockPolicy.BlockDurationMonths", def.BlockDurationMonths),
            EvaluationIntervalMinutes = def.EvaluationIntervalMinutes,
            MinLifetimeFailures = I("BlockPolicy.MinLifetimeFailures", def.MinLifetimeFailures),
            MinDistinctFirewalls = I("BlockPolicy.MinDistinctFirewalls", def.MinDistinctFirewalls),
            FastLane = new FastLaneOptions
            {
                Enabled = B("BlockPolicy.FastLane.Enabled", def.FastLane.Enabled),
                BurstFailures = I("BlockPolicy.FastLane.BurstFailures", def.FastLane.BurstFailures),
                WindowMinutes = I("BlockPolicy.FastLane.WindowMinutes", def.FastLane.WindowMinutes),
                BlockHours = I("BlockPolicy.FastLane.BlockHours", def.FastLane.BlockHours),
            }
        };
    }

    public readonly record struct BlockDecision(bool Block, string Reason);

    /// <summary>Pure repeat-offender block decision for one offender's aggregates. Kept pure (no DB/clock) so
    /// ReviewPolicyChecks can prove the MAIN mechanism never regresses. Three independent lanes, any one blocks:
    /// <list type="bullet">
    /// <item><b>Volume</b> — always-on: windowFailures >= MinTotalFailures blocks on the count ALONE. The
    /// operator-set threshold is authoritative; distinct-days must never veto a clear volume hit.</item>
    /// <item><b>Persistence</b> — a lower-volume IP that keeps coming back over >= MinDistinctDays distinct days
    /// (with at least half the volume floor) is still hostile.</item>
    /// <item><b>Lifetime</b> / <b>Firewall-spread</b> — optional all-time / cross-estate lanes.</item>
    /// </list></summary>
    public static BlockDecision Decide(
        int windowFailures, int windowDistinctDays, int totalFailures, int distinctFirewalls, BlockPolicyOptions p)
    {
        var meetsVolume = windowFailures >= p.MinTotalFailures;
        var meetsPersistence = p.MinDistinctDays > 0
            && windowDistinctDays >= p.MinDistinctDays
            && windowFailures >= Math.Max(1, p.MinTotalFailures / 2);
        var meetsWindow = meetsVolume || meetsPersistence;
        var meetsLifetime = p.MinLifetimeFailures > 0 && totalFailures >= p.MinLifetimeFailures;
        var meetsFirewallSpread = p.MinDistinctFirewalls > 0 && distinctFirewalls >= p.MinDistinctFirewalls;

        if (!meetsWindow && !meetsLifetime && !meetsFirewallSpread)
            return new BlockDecision(false, "");

        var reason = meetsWindow
            ? $"{windowFailures} failures over {windowDistinctDays} days (window {p.EvaluationWindowDays}d)"
            : meetsLifetime
                ? $"{totalFailures} lifetime failures (≥{p.MinLifetimeFailures})"
                : $"sprayed {distinctFirewalls} firewalls (≥{p.MinDistinctFirewalls})";
        return new BlockDecision(true, reason);
    }

    /// <summary>Returns the number of new blocks created.</summary>
    public async Task<int> EvaluateAsync(CancellationToken ct)
    {
        var p = await ResolvePolicyAsync(_db, _policy, ct);
        var allow = await AllowlistMatcher.LoadAsync(_db, ct);
        var windowStart = DateTime.UtcNow.AddDays(-p.EvaluationWindowDays);

        // Watching OR PendingReview: a re-offender whose old block expired (PendingReview, not yet verified
        // clean) that racks up fresh failures must be re-blocked — the main mechanism can't skip it.
        var candidates = await _db.Offenders
            .Where(o => o.Status == OffenderStatus.Watching || o.Status == OffenderStatus.PendingReview)
            .ToListAsync(ct);

        int created = 0;

        foreach (var o in candidates)
        {
            if (allow.IsAllowlisted(o.IpAddress))
            {
                o.Status = OffenderStatus.Allowlisted;
                _log.LogInformation("Skipping allowlisted IP {Ip}", o.IpAddress);
                continue;
            }

            var windowFailures = await _db.LoginFailures
                .CountAsync(f => f.OffenderId == o.Id && f.TimestampUtc >= windowStart, ct);

            // Distinct days within the window, not lifetime: stale old days + fresh burst must not satisfy the rule.
            // SQLite can't translate DateTime.Date grouping; group in memory.
            var windowDistinctDays = (await _db.LoginFailures
                    .Where(f => f.OffenderId == o.Id && f.TimestampUtc >= windowStart)
                    .Select(f => f.TimestampUtc)
                    .ToListAsync(ct))
                .Select(t => t.Date)
                .Distinct()
                .Count();

            var distinctFirewalls = (o.Firewalls ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length;

            var decision = Decide(windowFailures, windowDistinctDays, o.TotalFailures, distinctFirewalls, p);
            if (!decision.Block) continue;

            var now = DateTime.UtcNow;
            var block = new IpBlock
            {
                OffenderId = o.Id,
                IpAddress = o.IpAddress,
                BlockedAtUtc = now,
                ExpiresAtUtc = now.AddMonths(p.BlockDurationMonths),
                Status = BlockStatus.Active,
                Reason = decision.Reason
            };
            _db.IpBlocks.Add(block);
            o.Status = OffenderStatus.Blocked;

            _db.FeedAudit.Add(new FeedAudit
            {
                Action = FeedAction.Append,
                IpAddress = o.IpAddress,
                TimestampUtc = now,
                Detail = block.Reason
            });

            created++;
            _log.LogWarning("BLOCK {Ip} until {Expiry:u} — {Reason}",
                o.IpAddress, block.ExpiresAtUtc, block.Reason);
        }

        await _db.SaveChangesAsync(ct);

        created += await EvaluateFastLaneAsync(p, allow, ct);
        created += await EvaluateProbeScannersAsync(p, allow, ct);
        await ExpireFastLaneAsync(ct);
        await RescoreAsync(ct);
        return created;
    }

    // Probe lane: block an IP that hammers the VPN portal (high SSL-VPN-alert volume) or scans many distinct
    // ports inside the window — a confirmed scanner/prober, independent of login failures. Volume is the
    // attacker signal for portless SSL-VPN alerts (a single legit close-notify is low-volume). Full-term block.
    private async Task<int> EvaluateProbeScannersAsync(BlockPolicyOptions p, AllowlistMatcher allow, CancellationToken ct)
    {
        var probe = _runtime.Probe();
        if (!probe.AutoBlock || (probe.MinEventsToBlock <= 0 && probe.MinPortsToBlock <= 0)) return 0;

        var now = DateTime.UtcNow;
        var windowStart = now.AddMinutes(-Math.Max(1, probe.WindowMinutes));
        int created = 0;

        // Only IPs with probe activity inside the window are candidates (LastProbeAtUtc is the cheap gate).
        var scanners = await _db.Offenders
            .Where(o => (o.Status == OffenderStatus.Watching || o.Status == OffenderStatus.PendingReview)
                        && o.LastProbeAtUtc >= windowStart)
            .ToListAsync(ct);

        foreach (var o in scanners)
        {
            if (allow.IsAllowlisted(o.IpAddress)) { o.Status = OffenderStatus.Allowlisted; continue; }

            var eventCount = await _db.ProbeEvents
                .CountAsync(e => e.OffenderId == o.Id && e.TimestampUtc >= windowStart, ct);
            var distinctPorts = await _db.ProbeEvents
                .Where(e => e.OffenderId == o.Id && e.TimestampUtc >= windowStart && e.TargetPort != null)
                .Select(e => e.TargetPort).Distinct().CountAsync(ct);

            var byVolume = probe.MinEventsToBlock > 0 && eventCount >= probe.MinEventsToBlock;
            var byPorts = probe.MinPortsToBlock > 0 && distinctPorts >= probe.MinPortsToBlock;
            if (!byVolume && !byPorts) continue;

            var sig = (o.ProbeSignatures ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .FirstOrDefault();
            var reason = (byPorts
                    ? $"port-scan: {distinctPorts} ports in {probe.WindowMinutes}m"
                    : $"VPN-probe: {eventCount} alerts in {probe.WindowMinutes}m")
                + (sig is null ? "" : $" (sig: {sig})");

            _db.IpBlocks.Add(new IpBlock
            {
                OffenderId = o.Id, IpAddress = o.IpAddress, BlockedAtUtc = now,
                ExpiresAtUtc = now.AddMonths(p.BlockDurationMonths), Status = BlockStatus.Active, Reason = reason
            });
            o.Status = OffenderStatus.Blocked;
            _db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Append, IpAddress = o.IpAddress,
                TimestampUtc = now, Detail = reason });
            created++;
            _log.LogWarning("PROBE BLOCK {Ip} for {Months}mo — {Reason}", o.IpAddress, p.BlockDurationMonths, reason);
        }
        await _db.SaveChangesAsync(ct);
        return created;
    }

    // Fast lane: short-TTL block for a burst in a short window; catches credential stuffing before the 6-month rule.
    private async Task<int> EvaluateFastLaneAsync(BlockPolicyOptions p, AllowlistMatcher allow, CancellationToken ct)
    {
        var fl = p.FastLane;
        if (!fl.Enabled) return 0;

        var now = DateTime.UtcNow;
        var windowStart = now.AddMinutes(-fl.WindowMinutes);
        int created = 0;

        var watching = await _db.Offenders
            .Where(o => o.Status == OffenderStatus.Watching || o.Status == OffenderStatus.PendingReview)
            .ToListAsync(ct);
        foreach (var o in watching)
        {
            if (allow.IsAllowlisted(o.IpAddress)) continue;
            var burst = await _db.LoginFailures
                .CountAsync(f => f.OffenderId == o.Id && f.TimestampUtc >= windowStart, ct);
            if (burst < fl.BurstFailures) continue;

            // A burst this size is a password spray — block for the full term, not a short TTL.
            // Reviewed 14 days before expiry; unblocked only if reputation is clean AND risk is low.
            _db.IpBlocks.Add(new IpBlock
            {
                OffenderId = o.Id, IpAddress = o.IpAddress, BlockedAtUtc = now,
                ExpiresAtUtc = now.AddMonths(p.BlockDurationMonths), Status = BlockStatus.Active,
                IsFastLane = true, Reason = $"fast-lane spray: {burst} failures in {fl.WindowMinutes}m"
            });
            o.Status = OffenderStatus.Blocked;
            _db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Append, IpAddress = o.IpAddress,
                TimestampUtc = now, Detail = $"fast-lane burst ({burst}/{fl.WindowMinutes}m)" });
            created++;
            _log.LogWarning("FAST-LANE BLOCK {Ip} for {Months}mo (spray: {Burst} in {Win}m)",
                o.IpAddress, p.BlockDurationMonths, burst, fl.WindowMinutes);
        }
        await _db.SaveChangesAsync(ct);
        return created;
    }

    // Expire fast-lane blocks past TTL; return IP to Watching (no review needed) unlike long-term blocks.
    private async Task ExpireFastLaneAsync(CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var expired = await _db.IpBlocks
            .Where(b => b.IsFastLane && b.Status == BlockStatus.Active && b.ExpiresAtUtc <= now)
            .ToListAsync(ct);
        foreach (var b in expired)
        {
            b.Status = BlockStatus.Expired;
            var hasOther = await _db.IpBlocks.AnyAsync(x => x.OffenderId == b.OffenderId &&
                x.Id != b.Id && (x.Status == BlockStatus.Active || x.Status == BlockStatus.Extended), ct);
            if (!hasOther)
            {
                var o = await _db.Offenders.FirstAsync(x => x.Id == b.OffenderId, ct);
                if (o.Status == OffenderStatus.Blocked) o.Status = OffenderStatus.Watching;
            }
        }
        if (expired.Count > 0) await _db.SaveChangesAsync(ct);
    }

    private async Task RescoreAsync(CancellationToken ct)
    {
        var all = await _db.Offenders.ToListAsync(ct);
        foreach (var o in all) o.RiskScore = RiskScorer.Score(o);
        await _db.SaveChangesAsync(ct);
    }
}
