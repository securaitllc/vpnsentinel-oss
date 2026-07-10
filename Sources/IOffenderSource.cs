using VpnSentinel.Domain;

namespace VpnSentinel.Sources;

/// <summary>A normalized, source-agnostic failed-login observation.</summary>
public record FailedLogin(
    string IpAddress,
    DateTime TimestampUtc,
    string? Username,
    string? SourceEventId,
    string? FirewallName = null,
    VpnProtocol Protocol = VpnProtocol.Unknown);

/// <summary>A normalized port-scan / probe observation (FortiGate IPS/anomaly), source-agnostic.</summary>
public record ProbeObservation(
    string IpAddress,
    DateTime TimestampUtc,
    string? SourceEventId,
    string? FirewallName = null,
    string? TargetIp = null,
    int? TargetPort = null,
    string? Protocol = null,
    string? Signature = null,
    string? Severity = null,
    string? Action = null,
    string? RawMessage = null);

/// <summary>Result of one probe harvest fetch. <see cref="Complete"/> false = window not fully covered
/// (high-water must be held), same contract as <see cref="HarvestResult"/>.</summary>
public record ProbeHarvestResult(IReadOnlyList<ProbeObservation> Probes, bool Complete)
{
    public int Count => Probes.Count;
    public static readonly ProbeHarvestResult Empty = new(Array.Empty<ProbeObservation>(), true);
}

/// <summary>Result of one harvest fetch. <see cref="Complete"/> is false when the source could not
/// retrieve the full window (e.g. a FAZ search timed out and only partial pages were read) — the
/// caller must then NOT advance its high-water mark past this window, or the gap becomes permanent.</summary>
public record HarvestResult(IReadOnlyList<FailedLogin> Logins, bool Complete)
{
    public int Count => Logins.Count;
    public static readonly HarvestResult Empty = new(Array.Empty<FailedLogin>(), true);
}

/// <summary>Pluggable harvest source (FortiAnalyzer, syslog, …).</summary>
public interface IOffenderSource
{
    string Name { get; }
    bool Enabled { get; }

    Task<HarvestResult> FetchAsync(DateTime sinceUtc, CancellationToken ct);
}
