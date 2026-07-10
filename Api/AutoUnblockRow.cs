namespace VpnSentinel.Api;

/// <summary>One IP that was auto-unblocked as clean despite behavioral evidence — for the

/// Analyst review list and the Admin CSV export. Serializes camelCase (web JSON defaults).</summary>
public record AutoUnblockRow(
    string Ip,
    System.DateTime? UnblockedAt,
    bool WasFastLane,
    int RiskScore,
    int TotalFailures,
    int DistinctDays,
    string? VpnProtocols,
    string CurrentStatus,
    System.DateTime BlockedAt,
    string Reason);
