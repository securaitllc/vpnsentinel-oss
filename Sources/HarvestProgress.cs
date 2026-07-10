namespace VpnSentinel.Sources;

/// <summary>In-memory progress of the most recent harvest (singleton). Read via GET /api/harvest/progress.</summary>
// Only the manual harvest toggles Running; background timer runs update counters but leave Running false.
public class HarvestProgress
{
    private readonly object _lock = new();

    public bool Running { get; private set; }
    public string Phase { get; private set; } = "idle";   // searching | paging | ingesting | done | error
    public int Percent { get; private set; }              // FAZ search completion 0-100
    public int RowsFetched { get; private set; }
    public string? Source { get; private set; }
    public string? Message { get; private set; }
    public DateTime StartedUtc { get; private set; }
    public DateTime UpdatedUtc { get; private set; }

    public void Begin(int days)
    {
        lock (_lock)
        {
            Running = true; Phase = "searching"; Percent = 0; RowsFetched = 0;
            Source = null; Message = $"Backfilling {days} day(s)…";
            StartedUtc = DateTime.UtcNow; UpdatedUtc = StartedUtc;
        }
    }

    /// <summary>Mid-harvest update; null args leave that field unchanged.</summary>
    public void Report(string? source = null, int? percent = null, int? rowsFetched = null, string? phase = null)
    {
        lock (_lock)
        {
            if (source is not null) Source = source;
            if (percent.HasValue) Percent = Math.Clamp(percent.Value, 0, 100);
            if (rowsFetched.HasValue) RowsFetched = rowsFetched.Value;
            if (phase is not null) Phase = phase;
            UpdatedUtc = DateTime.UtcNow;
        }
    }

    public void Complete(string message)
    {
        lock (_lock) { Running = false; Phase = "done"; Percent = 100; Message = message; UpdatedUtc = DateTime.UtcNow; }
    }

    public void Fail(string message)
    {
        lock (_lock) { Running = false; Phase = "error"; Message = message; UpdatedUtc = DateTime.UtcNow; }
    }

    public object Snapshot()
    {
        lock (_lock)
        {
            return new
            {
                running = Running, phase = Phase, percent = Percent, rowsFetched = RowsFetched,
                source = Source, message = Message, startedUtc = StartedUtc, updatedUtc = UpdatedUtc
            };
        }
    }
}
