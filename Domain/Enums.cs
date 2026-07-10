namespace VpnSentinel.Domain;

/// <summary>Lifecycle state of a tracked source IP.</summary>
public enum OffenderStatus
{
    Watching = 0,   // seen, below block threshold
    Blocked = 1,    // active 6-month block, present in feed
    PendingReview = 2, // block expired but not yet verified clean
    Cleared = 3,    // verified clean, removed from feed

    Allowlisted = 4 // explicitly never block
}

/// <summary>State of a single block record.</summary>
public enum BlockStatus
{
    Active = 0,
    Expired = 1,        // past ExpiresAt, awaiting review
    Cleared = 2,        // verified clean, unblocked
    Extended = 3        // re-verified dirty, expiry pushed out
}

/// <summary>Where an offender observation came from.</summary>
public enum HarvestSource
{
    FortiAnalyzer = 0,
    Email = 1,
    Manual = 2,
    PortScan = 3   // offender first seen via a port-scan / probe (IPS/anomaly), not a login failure
}

/// <summary>Which VPN a failed login hit. Unknown = couldn't tell (legacy rows / email source).</summary>
public enum VpnProtocol
{
    Unknown = 0,
    SslVpn = 1,
    IPsec = 2
}

public static class VpnProtocolExtensions
{
    /// <summary>Display label, or null for Unknown (so it's omitted from summaries).</summary>
    public static string? Label(this VpnProtocol p) => p switch
    {
        VpnProtocol.SslVpn => "SSL-VPN",
        VpnProtocol.IPsec => "IPsec",
        _ => null
    };
}

/// <summary>Audit actions — feed changes plus auth events in one shared log.</summary>
public enum FeedAction
{
    Append = 0,
    Remove = 1,
    Regenerate = 2,
    Archive = 3,
    LoginSuccess = 4,
    LoginFailure = 5,
    Logout = 6,
    PasswordChange = 7
}
