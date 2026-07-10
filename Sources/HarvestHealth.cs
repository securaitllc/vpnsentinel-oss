namespace VpnSentinel.Sources;

public enum HarvestStatusKind { Unknown, Ok, Unreachable, AuthFailed, QueryError }

public sealed class HarvestHealthSnapshot
{
    public HarvestStatusKind Kind { get; init; }
    public DateTime? LastSuccessUtc { get; init; }
    public DateTime? LastAttemptUtc { get; init; }
    public int ConsecutiveFailures { get; init; }
    public int LastRows { get; init; }
    public string? LastError { get; init; }
}

/// <summary>Thread-safe per-source harvest outcome (singleton). Per-process: Unknown until first tick after restart.</summary>
public sealed class HarvestHealth
{
    private sealed class State
    {
        public HarvestStatusKind Kind;
        public DateTime? LastSuccessUtc;
        public DateTime? LastAttemptUtc;
        public int ConsecutiveFailures;
        public int LastRows;
        public string? LastError;
    }

    private readonly object _lock = new();
    private readonly Dictionary<string, State> _map = new(StringComparer.OrdinalIgnoreCase);

    public void RecordSuccess(string source, int rows)
    {
        lock (_lock)
        {
            var s = GetOrAdd(source);
            s.Kind = HarvestStatusKind.Ok;
            s.LastSuccessUtc = s.LastAttemptUtc = DateTime.UtcNow;
            s.ConsecutiveFailures = 0;
            s.LastRows = rows;
            s.LastError = null;
        }
    }

    public void RecordFailure(string source, HarvestStatusKind kind, string error)
    {
        lock (_lock)
        {
            var s = GetOrAdd(source);
            s.Kind = kind;
            s.LastAttemptUtc = DateTime.UtcNow;
            s.ConsecutiveFailures++;
            s.LastError = error;
        }
    }

    public HarvestHealthSnapshot Snapshot(string source)
    {
        lock (_lock)
        {
            if (!_map.TryGetValue(source, out var s))
                return new HarvestHealthSnapshot { Kind = HarvestStatusKind.Unknown };
            return new HarvestHealthSnapshot
            {
                Kind = s.Kind,
                LastSuccessUtc = s.LastSuccessUtc,
                LastAttemptUtc = s.LastAttemptUtc,
                ConsecutiveFailures = s.ConsecutiveFailures,
                LastRows = s.LastRows,
                LastError = s.LastError,
            };
        }
    }

    private State GetOrAdd(string source)
    {
        if (!_map.TryGetValue(source, out var s)) _map[source] = s = new State();
        return s;
    }
}
