using System.ComponentModel.DataAnnotations;

namespace VpnSentinel.Domain;

/// <summary>A unique source IP we are tracking, with aggregate counters.</summary>
public class Offender
{
    public int Id { get; set; }

    [MaxLength(45)] // IPv6-safe
    public string IpAddress { get; set; } = string.Empty;

    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }

    /// <summary>Total failed-login observations across all time.</summary>
    public int TotalFailures { get; set; }

    /// <summary>Distinct calendar days (UTC) on which this IP appeared.</summary>
    public int DistinctDays { get; set; }

    public OffenderStatus Status { get; set; } = OffenderStatus.Watching;

    [MaxLength(8)]  public string? CountryCode { get; set; }
    [MaxLength(64)] public string? Asn { get; set; }

    // Comma-separated FortiGate devnames this IP hit.
    [MaxLength(512)] public string? Firewalls { get; set; }

    /// <summary>Autonomous System number, e.g. "AS13335".</summary>
    [MaxLength(16)]  public string? AsnNumber { get; set; }
    /// <summary>AS org name, e.g. "CLOUDFLARENET".</summary>
    [MaxLength(128)] public string? AsnName { get; set; }
    /// <summary>When ASN enrichment last ran for this IP (null = never).</summary>
    public DateTime? EnrichedAtUtc { get; set; }

    /// <summary>Cached abuse-report email from RDAP (null = not looked up).</summary>
    [MaxLength(256)] public string? AbuseEmail { get; set; }
    public DateTime? AbuseCheckedAtUtc { get; set; }

    /// <summary>True if this IP is a known Tor exit / VPN / proxy egress node.</summary>
    public bool IsAnonymizer { get; set; }
    /// <summary>Kind of anonymizer, e.g. "Tor exit".</summary>
    [MaxLength(32)] public string? AnonymizerKind { get; set; }

    /// <summary>AbuseIPDB confidence-of-abuse score 0-100 (null = not looked up).</summary>
    public int? AbuseConfidence { get; set; }
    /// <summary>Reverse-DNS hostname (null = not looked up / none).</summary>
    [MaxLength(256)] public string? Hostname { get; set; }
    // null=never checked; distinguishes "no PTR" from "not checked yet".
    public DateTime? HostnameCheckedAtUtc { get; set; }

    // Provider reputation (AbuseIPDB / ip-api); null = not looked up.
    /// <summary>Aggregated risk score 0-100.</summary>
    public int? FraudScore { get; set; }
    /// <summary>Reputation confidence 0-100.</summary>
    public int? ConfidenceScore { get; set; }
    /// <summary>How many sources flagged this IP.</summary>
    public int? SourcesHit { get; set; }
    /// <summary>Primary threat classification, e.g. "malware", "proxy", "scanner".</summary>
    [MaxLength(64)] public string? Classification { get; set; }
    /// <summary>Connection type, e.g. "Residential", "Data Center", "Mobile" (ip-api).</summary>
    [MaxLength(32)] public string? ConnectionType { get; set; }
    /// <summary>Risk level / abuse cadence: "low" / "medium" / "high" / "critical".</summary>
    [MaxLength(16)] public string? AbuseVelocity { get; set; }
    /// <summary>ISP name (distinct from the AS org name).</summary>
    [MaxLength(128)] public string? Isp { get; set; }
    /// <summary>Geo region/state.</summary>
    [MaxLength(96)] public string? Region { get; set; }
    /// <summary>Geo city.</summary>
    [MaxLength(96)] public string? City { get; set; }
    /// <summary>Open/anonymizing proxy egress.</summary>
    public bool IsProxy { get; set; }
    /// <summary>VPN egress.</summary>
    public bool IsVpn { get; set; }
    /// <summary>Tor exit/relay.</summary>
    public bool IsTor { get; set; }
    /// <summary>Flagged malicious / recent abuse by aggregated sources.</summary>
    public bool RecentAbuse { get; set; }
    /// <summary>Associated with automated/bot traffic.</summary>
    public bool BotStatus { get; set; }
    /// <summary>Mobile carrier network.</summary>
    public bool IsMobile { get; set; }

    /// <summary>0-100 composite risk.</summary>
    public int RiskScore { get; set; }
    /// <summary>Analyst free-text notes.</summary>
    [MaxLength(2000)] public string? Notes { get; set; }
    /// <summary>Comma-separated analyst tags.</summary>
    [MaxLength(256)] public string? Tags { get; set; }
    /// <summary>On the analyst watchlist / favorites.</summary>
    public bool IsWatched { get; set; }

    /// <summary>When a review-needed email was last sent for this IP (null = not yet notified).</summary>
    public DateTime? ReviewNotifiedAtUtc { get; set; }

    // How this IP entered; Manual = added via lookup, no real failure events.
    public HarvestSource Source { get; set; } = HarvestSource.FortiAnalyzer;

    // Comma-separated VPN protocols this IP hit (e.g. "SSL-VPN,IPsec"). Summarized from its failures.
    [MaxLength(32)] public string? VpnProtocols { get; set; }

    // ── Port-scan / probe activity (rolled up from ProbeEvents so the block rule + UI don't rescan the
    //    probe table). Counters are lifetime; windowed checks read ProbeEvents directly.
    /// <summary>Total scan/probe events recorded for this IP.</summary>
    public int ProbeCount { get; set; }
    /// <summary>Distinct destination ports this IP has probed (lifetime).</summary>
    public int DistinctPortsProbed { get; set; }
    /// <summary>Most recent probe/scan event time (null = never probed).</summary>
    public DateTime? LastProbeAtUtc { get; set; }
    /// <summary>Sample of ports probed, comma-separated (capped).</summary>
    [MaxLength(512)] public string? ProbedPorts { get; set; }
    /// <summary>Distinct IPS/anomaly signatures seen, comma-separated.</summary>
    [MaxLength(512)] public string? ProbeSignatures { get; set; }

    public ICollection<LoginFailure> Failures { get; set; } = new List<LoginFailure>();
    public ICollection<IpBlock> Blocks { get; set; } = new List<IpBlock>();
}

/// <summary>A single raw failed SSL-VPN login event.</summary>
public class LoginFailure
{
    public int Id { get; set; }

    public int OffenderId { get; set; }
    public Offender? Offender { get; set; }

    [MaxLength(45)] public string IpAddress { get; set; } = string.Empty;

    /// <summary>Targeted username. PII — consider hashing.</summary>
    [MaxLength(256)] public string? Username { get; set; }

    public DateTime TimestampUtc { get; set; }

    public HarvestSource Source { get; set; }

    /// <summary>Which VPN this failure hit (SSL-VPN / IPsec / Unknown).</summary>
    public VpnProtocol Protocol { get; set; }

    /// <summary>FortiGate device name that logged this failure (FortiAnalyzer "devname").</summary>
    [MaxLength(128)] public string? FirewallName { get; set; }

    /// <summary>Source dedup key (e.g. FortiAnalyzer log id) to avoid double-counting.</summary>
    [MaxLength(128)] public string? SourceEventId { get; set; }
}

/// <summary>A single port-scan / probe observation (FortiGate IPS/anomaly log). Lean + short-retention:
/// the Offender carries the rolled-up counters; these rows are the evidence for investigation and the
/// windowed scan block rule, pruned on Probe.RetentionDays (default 14).</summary>
public class ProbeEvent
{
    public int Id { get; set; }

    public int OffenderId { get; set; }
    public Offender? Offender { get; set; }

    [MaxLength(45)] public string IpAddress { get; set; } = string.Empty;

    public DateTime TimestampUtc { get; set; }

    public HarvestSource Source { get; set; }

    /// <summary>Target / victim IP (FortiGate "dstip").</summary>
    [MaxLength(45)] public string? TargetIp { get; set; }
    /// <summary>Probed destination port (FortiGate "dstport").</summary>
    public int? TargetPort { get; set; }
    /// <summary>Transport protocol: "tcp" / "udp" / "icmp".</summary>
    [MaxLength(16)] public string? Protocol { get; set; }

    /// <summary>IPS/anomaly signature or attack name, e.g. "tcp.port.scan".</summary>
    [MaxLength(128)] public string? Signature { get; set; }
    /// <summary>Severity / crlevel from the log (e.g. "critical", "high").</summary>
    [MaxLength(32)] public string? Severity { get; set; }
    /// <summary>FortiGate action taken (e.g. "detected", "dropped", "clear_session").</summary>
    [MaxLength(32)] public string? Action { get; set; }

    /// <summary>FortiGate device name that logged it (FortiAnalyzer "devname").</summary>
    [MaxLength(128)] public string? FirewallName { get; set; }

    /// <summary>Source dedup key (FAZ id / pushed id) — never double-count one event.</summary>
    [MaxLength(128)] public string? SourceEventId { get; set; }

    /// <summary>Raw log message / description, kept for analyst investigation.</summary>
    [MaxLength(1024)] public string? RawMessage { get; set; }
}

/// <summary>A block applied to an offender for a fixed duration.</summary>
public class IpBlock
{
    public int Id { get; set; }

    public int OffenderId { get; set; }
    public Offender? Offender { get; set; }

    [MaxLength(45)] public string IpAddress { get; set; } = string.Empty;

    public DateTime BlockedAtUtc { get; set; }
    public DateTime ExpiresAtUtc { get; set; }

    public BlockStatus Status { get; set; } = BlockStatus.Active;

    [MaxLength(256)] public string Reason { get; set; } = string.Empty;

    public DateTime? UnblockedAtUtc { get; set; }
    [MaxLength(128)] public string? UnblockedBy { get; set; }
    public int? LastThreatIntelId { get; set; }

    /// <summary>True = short-TTL fast-lane burst block; false = long-term (6-month) block.</summary>
    public bool IsFastLane { get; set; }
}

/// <summary>Cached reputation lookup for an IP (AbuseIPDB).</summary>
public class ThreatIntel
{
    public int Id { get; set; }

    [MaxLength(45)] public string IpAddress { get; set; } = string.Empty;

    [MaxLength(32)] public string Source { get; set; } = "AbuseIPDB";


    public int PulseCount { get; set; }
    public bool IsClean { get; set; }
    public DateTime CheckedAtUtc { get; set; }

    /// <summary>Raw provider JSON for audit / later re-scoring.</summary>
    public string? RawJson { get; set; }
}

/// <summary>An IP or CIDR that must never be blocked.</summary>
public class AllowlistEntry
{
    public int Id { get; set; }

    [MaxLength(64)] public string IpOrCidr { get; set; } = string.Empty;
    [MaxLength(256)] public string Reason { get; set; } = string.Empty;
    [MaxLength(128)] public string AddedBy { get; set; } = "system";
    public DateTime AddedAtUtc { get; set; }
}

/// <summary>A dashboard user account. Role is "Admin" or "Analyst".</summary>
public class AppUser
{
    public int Id { get; set; }
    [MaxLength(64)]  public string Username { get; set; } = string.Empty;
    [MaxLength(512)] public string PasswordHash { get; set; } = string.Empty;
    [MaxLength(16)]  public string Role { get; set; } = "Analyst";
    [MaxLength(64)]  public string? FirstName { get; set; }
    [MaxLength(64)]  public string? LastName { get; set; }
    /// <summary>Corporate email — used for review-notification opt-in later.</summary>
    [MaxLength(256)] public string? Email { get; set; }
    /// <summary>Opt-in to emails when new IPs need review.</summary>
    public bool ReceiveReviewEmails { get; set; }
    public bool IsActive { get; set; } = true;
    public DateTime CreatedAtUtc { get; set; }
    public DateTime? LastLoginUtc { get; set; }
    /// <summary>Forces a password change on next login (e.g. seeded admin).</summary>
    public bool MustChangePassword { get; set; }
    /// <summary>Per-user dashboard prefs (panel order, top-N, theme) as JSON.</summary>
    public string? Prefs { get; set; }
}

/// <summary>Runtime key-value app settings (e.g. threat-feed-import on/off toggle).</summary>
public class AppSetting
{
    public int Id { get; set; }
    [MaxLength(64)] public string Key { get; set; } = string.Empty;
    [MaxLength(2000)] public string? Value { get; set; }
}

/// <summary>Append-only audit of every change to the published feed.</summary>
public class FeedAudit
{
    public int Id { get; set; }
    public FeedAction Action { get; set; }
    [MaxLength(45)] public string? IpAddress { get; set; }
    /// <summary>Who performed the change — a username, or "system" for automated actions.</summary>
    [MaxLength(64)] public string User { get; set; } = "system";
    public DateTime TimestampUtc { get; set; }
    public int EntryCount { get; set; }
    [MaxLength(64)] public string? FeedHash { get; set; }
    [MaxLength(512)] public string? Detail { get; set; }
}
