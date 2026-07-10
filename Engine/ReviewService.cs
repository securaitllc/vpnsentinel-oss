using Microsoft.EntityFrameworkCore;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Intel;

namespace VpnSentinel.Engine;

/// <summary>Re-checks expiring/expired blocks against AbuseIPDB: unblock only when explicitly clean, else extend or flag.</summary>
public class ReviewService
{
    private readonly SentinelDbContext _db;
    private readonly ReviewOptions _opt;
    private readonly AbuseIpdbClient _abuse;
    private readonly ILogger<ReviewService> _log;

    public ReviewService(
        SentinelDbContext db,
        RuntimeSettings runtime,
        AbuseIpdbClient abuse,
        ILogger<ReviewService> log)
    {
        _db = db;
        _opt = runtime.Review();
        _abuse = abuse;
        _log = log;
    }

    public async Task<(int cleared, int extended, int pending)> RunAsync(CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var reviewHorizon = now.AddDays(_opt.DaysBeforeExpiryToReview);

        var due = await _db.IpBlocks
            .Where(b => b.Status == BlockStatus.Active &&
                        (b.ExpiresAtUtc <= reviewHorizon)) // expiring soon OR already expired
            .ToListAsync(ct);

        int cleared = 0, extended = 0, pending = 0;

        foreach (var block in due)
        {
            var offender = await _db.Offenders.FirstAsync(o => o.Id == block.OffenderId, ct);

            // Sole reputation signal: AbuseIPDB. A null result (no key / error / rate-limit) means the
            // reputation was NOT refreshed this cycle, so it is treated as "not clean" — never trust a
            // stale prior score to release a proven attacker, and keep blocked when in doubt.
            var check = await _abuse.CheckAsync(block.IpAddress, ct);
            bool reputationClean = false;
            if (check is not null)
            {
                offender.AbuseConfidence = check.Confidence;
                if (check.Confidence >= _opt.MaxAbuseConfidenceToUnblock) offender.RecentAbuse = true;

                var intel = new ThreatIntel
                {
                    IpAddress = block.IpAddress,
                    Source = "AbuseIPDB",
                    PulseCount = check.Confidence,
                    IsClean = check.Confidence < _opt.MaxAbuseConfidenceToUnblock,
                    CheckedAtUtc = now,
                    RawJson = null
                };
                _db.ThreatIntel.Add(intel);
                await _db.SaveChangesAsync(ct);
                block.LastThreatIntelId = intel.Id;

                reputationClean = ReviewPolicy.AbuseClean(offender, _opt);
            }

            var clean = ReviewPolicy.MayUnblock(reputationClean, block, offender, _opt);

            if (ReviewPolicy.ShouldAutoUnblock(reputationClean, block, offender, _opt))
            {
                block.Status = BlockStatus.Cleared;
                block.UnblockedAtUtc = now;
                block.UnblockedBy = "auto-review:clean";
                offender.Status = OffenderStatus.Cleared;
                _db.FeedAudit.Add(new FeedAudit
                {
                    Action = FeedAction.Remove, IpAddress = block.IpAddress,
                    TimestampUtc = now, Detail = "AbuseIPDB clean, low risk — unblocked"
                });
                cleared++;
                _log.LogInformation("CLEARED {Ip} (AbuseIPDB clean, low risk)", block.IpAddress);
            }
            else if (clean)
            {
                // Clean enough to unblock, but auto-unblock is OFF — keep it blocked and flag a human.
                block.ExpiresAtUtc = now.AddMonths(6);   // stay in the feed until a human decides
                block.IsFastLane = false;
                offender.Status = OffenderStatus.PendingReview;
                pending++;
                _log.LogInformation("FLAGGED {Ip} (clean, but auto-unblock disabled — kept blocked for human review)",
                    block.IpAddress);
            }
            else if (block.ExpiresAtUtc <= now)
            {
                // Expired but not provably safe: keep blocked, flag for a human.
                block.Status = BlockStatus.Expired;
                offender.Status = OffenderStatus.PendingReview;
                pending++;
                _log.LogWarning("PENDING REVIEW {Ip} (expired, not clean — reputationClean={Rep}, " +
                    "fastLane={FL}, risk={Risk})",
                    block.IpAddress, reputationClean, block.IsFastLane, offender.RiskScore);
            }
            else
            {
                // Not yet expired and not provably safe: keep blocked for the full term; promote a
                // burst block to durable so it stops short-TTL re-review.
                block.ExpiresAtUtc = now.AddMonths(6);
                block.IsFastLane = false;
                block.Status = BlockStatus.Extended;
                offender.Status = OffenderStatus.Blocked;
                extended++;
                _log.LogInformation("KEPT BLOCKED {Ip} (+6mo — reputationClean={Rep}, " +
                    "fastLane={FL}, risk={Risk})", block.IpAddress, reputationClean,
                    block.IsFastLane, offender.RiskScore);
            }
        }

        await _db.SaveChangesAsync(ct);
        return (cleared, extended, pending);
    }
}
