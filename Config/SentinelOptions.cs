namespace VpnSentinel.Config;

/// <summary>Binding of the "Sentinel" appsettings section.</summary>
public class SentinelOptions
{
    public const string SectionName = "Sentinel";

    /// <summary>"SslVpn" or "IPsec" — drives the FortiAnalyzer log filter.</summary>
    public string VpnType { get; set; } = "SslVpn";

    public HarvestOptions Harvest { get; set; } = new();
    public BlockPolicyOptions BlockPolicy { get; set; } = new();
    public ReviewOptions Review { get; set; } = new();
    public FeedOptions Feed { get; set; } = new();
    public FortiAnalyzerOptions FortiAnalyzer { get; set; } = new();
    public EnrichmentOptions Enrichment { get; set; } = new();
    public AuthOptions Auth { get; set; } = new();
    public RetentionOptions Retention { get; set; } = new();
    public NotificationOptions Notification { get; set; } = new();
    public AbuseIpdbOptions AbuseIpdb { get; set; } = new();
    public AnonymizerOptions Anonymizer { get; set; } = new();
    public ThreatFeedImportOptions ThreatFeedImport { get; set; } = new();
    public ProbeOptions Probe { get; set; } = new();
}

/// <summary>SSL-VPN alert / port-probe ingestion + auto-block. Pulls FortiGate VPN-alert (and IPS/anomaly)
/// logs from FortiAnalyzer and/or accepts pushed events at POST /api/ingest/probe, then blocks IPs that
/// hammer the VPN portal (high alert volume) or scan many ports. Runtime overrides via "Probe.*" AppSettings.</summary>
public class ProbeOptions
{
    /// <summary>Master switch for PULLING probe logs from FortiAnalyzer. The push endpoint works regardless.</summary>
    public bool Enabled { get; set; } = false;
    /// <summary>FAZ logview logtype. SSL-VPN alerts live under "event" (type=event subtype=vpn); IPS port-scan
    /// signatures live under "attack" on some FortiOS. Default targets the SSL-VPN alerts.</summary>
    public string FazLogType { get; set; } = "event";
    /// <summary>FAZ search filter selecting probe rows. Default = SSL-VPN alert events (attackers probing the
    /// portal: malformed TLS, vuln scans). Tune per FortiOS; validate with the probe diagnostic.</summary>
    public string FazFilter { get; set; } = "subtype=vpn and action=\"ssl-alert\"";
    /// <summary>Auto-block an IP raising at least this many probe/alert events inside the window — a single IP
    /// hammering the VPN portal is a scanner (one legit close-notify is low-volume). 0 = never block on volume.</summary>
    public int MinEventsToBlock { get; set; } = 40;
    /// <summary>Auto-block an IP probing at least this many DISTINCT ports inside the window (true port scans
    /// that carry a dstport). 0 = never block on port spread.</summary>
    public int MinPortsToBlock { get; set; } = 15;
    /// <summary>Sliding window (minutes) for the volume / distinct-port counts.</summary>
    public int WindowMinutes { get; set; } = 60;
    /// <summary>Apply the probe auto-block rule (off = ingest + surface only; a human decides).</summary>
    public bool AutoBlock { get; set; } = true;
    /// <summary>Prune ProbeEvents older than this many days — separate from (and shorter than) login-failure retention.</summary>
    public int RetentionDays { get; set; } = 14;
}

/// <summary>AbuseIPDB reputation — the sole external reputation provider. Free tier needs an API key. No key => no-op.</summary>
public class AbuseIpdbOptions
{
    public bool Enabled { get; set; } = true;        // no-op if ApiKey blank
    public string ApiKey { get; set; } = string.Empty;
    public string BaseUrl { get; set; } = "https://api.abuseipdb.com/api/v2";
    public int MaxAgeDays { get; set; } = 90;
    /// <summary>Max auto-enrichment checks per UTC day.</summary>
    public int DailyCap { get; set; } = 1000;
    /// <summary>Skip re-lookup if enriched more recently than this many days.</summary>
    public int RecheckDays { get; set; } = 30;
}


/// <summary>Tor exit / VPN / proxy tagging. Tor exit list is free, no key.</summary>
public class AnonymizerOptions
{
    public bool Enabled { get; set; } = true;
    /// <summary>Optional override URL, tried before <see cref="TorExitListUrls"/>. Blank default: torproject.org lists are often filtered.</summary>
    public string TorExitListUrl { get; set; } = string.Empty;
    /// <summary>Tor exit-node mirrors tried in order; avoid torproject.org.</summary>
    public string[] TorExitListUrls { get; set; } =
    {
        "https://iplists.firehol.org/files/tor_exits.ipset",
        "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst",
    };
    public int RefreshHours { get; set; } = 6;
}

/// <summary>Auto-import public IP blocklists and auto-deny. OFF by default — big blast radius.</summary>
public class ThreatFeedImportOptions
{
    public bool Enabled { get; set; } = false;
    public int IntervalHours { get; set; } = 12;
    /// <summary>Public blocklist URLs (one IP/CIDR per line, '#' comments).</summary>
    public string[] Sources { get; set; } =
    {
        "https://iplists.firehol.org/files/firehol_level1.netset",
        "https://www.spamhaus.org/drop/drop.txt",
    };
    /// <summary>Safety cap on entries per run.</summary>
    public int MaxPerRun { get; set; } = 5000;
}

public class NotificationOptions
{
    public bool Enabled { get; set; } = true;
    public int IntervalMinutes { get; set; } = 60;
    /// <summary>Base URL for dashboard links in emails.</summary>
    public string DashboardUrl { get; set; } = "http://localhost:5000";
}

public class RetentionOptions
{
    /// <summary>Prune raw login-failure rows older than this. Offenders + blocks are never auto-pruned. 0 = disable.</summary>
    public int RawFailureDays { get; set; } = 365;
    public int CleanupIntervalHours { get; set; } = 24;
}

public class AuthOptions
{
    /// <summary>Seeded on first run if no users exist. Change immediately after.</summary>
    public string DefaultAdminUser { get; set; } = "admin";
    public string DefaultAdminPassword { get; set; } = "ChangeMe!2026";
    /// <summary>Cookie lifetime in hours.</summary>
    public int SessionHours { get; set; } = 8;
}

public class EnrichmentOptions
{
    /// <summary>"abuseipdb" (AbuseIPDB reputation + ip-api geo) or "ipapi" (free geo/ASN only). Runtime override: AppSetting "Enrichment.Provider".</summary>
    public string Provider { get; set; } = "abuseipdb";
    public int IntervalMinutes { get; set; } = 10;
    /// <summary>Max offenders per pass (also bounded by the AbuseIPDB daily budget).</summary>
    public int BatchMax { get; set; } = 100;
    /// <summary>Re-check offenders still missing ASN this many hours after last attempt. 0 disables.</summary>
    public int RecheckBlankAfterHours { get; set; } = 24;
}

public class HarvestOptions
{
    public int IntervalMinutes { get; set; } = 5;
    public int LookbackMinutes { get; set; } = 30;
    public bool EnableFortiAnalyzer { get; set; } = true;
    /// <summary>Cap on auto-catch-up from the last high-water mark; older gaps need manual Backfill.</summary>
    public int MaxCatchupHours { get; set; } = 48;
}

public class BlockPolicyOptions
{
    /// <summary>Total failures across the window required to block.</summary>
    public int MinTotalFailures { get; set; } = 25;
    /// <summary>Distinct days the IP must appear on to count as "keeps showing up".</summary>
    public int MinDistinctDays { get; set; } = 2;
    public int EvaluationWindowDays { get; set; } = 30;
    public int BlockDurationMonths { get; set; } = 6;
    public int EvaluationIntervalMinutes { get; set; } = 10;
    /// <summary>Block any IP whose all-time failure count reaches this, ignoring the window. 0 = disabled.</summary>
    public int MinLifetimeFailures { get; set; } = 0;
    /// <summary>Block any IP seen attacking at least this many DISTINCT firewalls — one IP spraying across
    /// the estate is a confirmed coordinated attacker regardless of per-firewall volume. 0 = disabled.</summary>
    public int MinDistinctFirewalls { get; set; } = 0;
    public FastLaneOptions FastLane { get; set; } = new();
}

/// <summary>Short-lived auto-block for high-rate bursts, independent of the repeat-offender lane.</summary>
public class FastLaneOptions
{
    public bool Enabled { get; set; } = true;
    /// <summary>Failures within the window that trigger a fast-lane block.</summary>
    public int BurstFailures { get; set; } = 20;
    public int WindowMinutes { get; set; } = 60;
    /// <summary>How long the fast-lane block lasts.</summary>
    public int BlockHours { get; set; } = 24;
}

public class ReviewOptions
{
    public int IntervalHours { get; set; } = 12;
    public int DaysBeforeExpiryToReview { get; set; } = 14;
    /// <summary>Activity RiskScore at/above which a clean reputation is NOT trusted to auto-unblock
    /// (the IP's own behavior proves it hostile). Fast-lane burst blocks are never auto-cleared
    /// regardless of this value.</summary>
    public int MinRiskToTrustClean { get; set; } = 50;
    /// <summary>AbuseIPDB confidence score at/above which the IP counts as still dirty at review,
    /// so it is NOT unblocked. RecentAbuse=true is dirty regardless.</summary>
    public int MaxAbuseConfidenceToUnblock { get; set; } = 25;
    /// <summary>When true, the auto-review unblocks an IP that comes back clean (AbuseIPDB clean,
    /// low risk). When false, it NEVER auto-unblocks — a clean IP is flagged PendingReview for a
    /// human instead. Lets an operator keep a human in the loop on every release.</summary>
    public bool AutoUnblockOnClean { get; set; } = true;
}

public class FeedOptions
{
    public bool RegenerateOnChangeOnly { get; set; } = true;
    /// <summary>Heartbeat re-publish cadence; manual actions still write on-change immediately.</summary>
    public int PublishIntervalMinutes { get; set; } = 5;
    public string FeedFilePath { get; set; } = "feed/blocklist.txt";
    /// <summary>Extra atomic-write mirror paths (e.g. IIS web root); each has independent change detection.</summary>
    public string[] MirrorFilePaths { get; set; } = Array.Empty<string>();
    public int MaxEntries { get; set; } = 200000;
    public string ArchiveDirectory { get; set; } = "feed/archive";
    public bool ArchiveDaily { get; set; } = true;
    // OFF: FortiGates pull /feed/blocklist.txt live. ON also writes a static copy (e.g. IIS web root).
    public bool WriteStaticFile { get; set; } = false;
    /// <summary>Drop IPv6 addresses from the published feed (the FortiGate object doesn't handle them here).</summary>
    public bool ExcludeIpv6 { get; set; } = false;
    /// <summary>Public address the FortiGate connectors pull the feeds from (e.g. https://blklst.corp.com:8443).
    /// Used only to render copyable feed URLs in the UI; blank = use the address the admin reached the app on.</summary>
    public string PublicBaseUrl { get; set; } = "";
}

public class FortiAnalyzerOptions
{
    public string BaseUrl { get; set; } = string.Empty;
    public string Adom { get; set; } = "root";
    public string ApiUser { get; set; } = string.Empty;
    public string ApiKey { get; set; } = string.Empty;
    public bool Insecure { get; set; } = false;
    /// <summary>logview "device" (required by FAZ). "All_FortiGate" = all; or a specific devid/devname.</summary>
    public string DeviceId { get; set; } = "All_FortiGate";
    /// <summary>Max wait for a logsearch to reach 100% before paging; too short under-counts wide backfills.
    /// A partial (timed-out) search no longer advances the high-water mark, so an under-sized value retries
    /// rather than losing data — but a higher ceiling lets busy days finish in one tick.</summary>
    public int SearchTimeoutSeconds { get; set; } = 900;
}

