using VpnSentinel.Config;
using VpnSentinel.Domain;

namespace VpnSentinel.Engine;

/// <summary>Pure decisions for the auto-review. Kept separate from ReviewService so the rules
/// can be unit-tested without a DB or network.</summary>
public static class ReviewPolicy
{
    /// <summary>May a clean reputation auto-unblock this IP?
    /// No when the IP's OWN behavior proves it hostile — a fast-lane burst block (active password
    /// spray) or a high activity RiskScore. A "clean" reputation is frequently just "not catalogued yet",
    /// so it must not override behavioral evidence and let a confirmed attacker back in.</summary>
    public static bool CleanMayUnblock(IpBlock block, Offender offender, ReviewOptions opt)
    {
        if (block.IsFastLane) return false;                          // burst spray = confirmed hostile
        if (offender.RiskScore >= opt.MinRiskToTrustClean) return false;
        return true;
    }

    /// <summary>Final unblock decision at review. Unblock ONLY when every signal agrees the IP is safe:
    /// AbuseIPDB reputation clean AND no behavioral evidence of attack. Any dirty/unknown signal
    /// keeps it blocked — a confirmed password sprayer stays blocked.</summary>
    public static bool MayUnblock(bool reputationClean, IpBlock block, Offender offender, ReviewOptions opt)
        => reputationClean && CleanMayUnblock(block, offender, opt);

    /// <summary>Does the auto-review actually unblock? Only when the IP is clean enough to unblock AND
    /// the operator has enabled auto-unblock. With AutoUnblockOnClean=false the review never unblocks
    /// on its own — a clean IP is flagged for a human instead.</summary>
    public static bool ShouldAutoUnblock(bool reputationClean, IpBlock block, Offender offender, ReviewOptions opt)
        => opt.AutoUnblockOnClean && MayUnblock(reputationClean, block, offender, opt);

    /// <summary>Is the offender's stored AbuseIPDB reputation clean? Unknown (null confidence, never
    /// enriched) is NOT clean — we can't confirm safe, so we don't unblock.</summary>
    public static bool AbuseClean(Offender offender, ReviewOptions opt)
        => !offender.RecentAbuse && offender.AbuseConfidence is { } s && s < opt.MaxAbuseConfidenceToUnblock;
}
