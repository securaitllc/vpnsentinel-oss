using VpnSentinel.Data;

namespace VpnSentinel.Engine;

/// <summary>Background block-list consolidation. Runs BlocklistConsolidator against a given input file
/// (the firewall list on the server, or an uploaded one) in a fresh DI scope, so big lists don't block the
/// request and the progress balloon can poll. One job at a time.</summary>
public class ConsolidationService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<ConsolidationService> _log;
    private readonly object _lock = new();
    private ConsolidationJob? _job;
    private int _seq;

    public ConsolidationService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime, ILogger<ConsolidationService> log)
    {
        _scopes = scopes; _lifetime = lifetime; _log = log;
    }

    public ConsolidationJob? Current { get { lock (_lock) return _job; } }

    /// <summary>Begin consolidating <paramref name="inputPath"/>. <paramref name="sourceName"/> is shown in the UI.</summary>
    public ConsolidationJob Start(string inputPath, string sourceName)
    {
        lock (_lock)
        {
            if (_job is { Status: ConsolidationStatus.Running })
                throw new InvalidOperationException("A consolidation is already running.");
            var job = new ConsolidationJob { Id = "cons-" + (++_seq), Status = ConsolidationStatus.Running, Source = sourceName };
            _job = job;
            _ = Task.Run(() => RunAsync(job, inputPath, _lifetime.ApplicationStopping));
            return job;
        }
    }

    private async Task RunAsync(ConsolidationJob job, string inputPath, CancellationToken ct)
    {
        try
        {
            var outDir = Path.Combine("App_Data", "consolidation");
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();
            var r = await BlocklistConsolidator.RunAsync(db, inputPath, outDir, ct);
            lock (_lock)
            {
                job.Status = ConsolidationStatus.Done;
                job.OldEntries = r.OldEntries; job.OldRanges = r.OldRanges; job.LiveRanges = r.LiveRanges;
                job.DeadRangesForReview = r.DeadRangesForReview; job.OldSingleKept = r.OldSingleKept;
                job.OldSingleReview = r.OldSingleReview; job.Ipv6OrBadRanges = r.Ipv6OrBadRanges;
                job.ConfirmedAttackerIps = r.ConfirmedAttackerIps; job.ConsolidatedTotal = r.ConsolidatedTotal;
                job.FinishedAtUtc = DateTime.UtcNow;
            }
            _log.LogInformation("Consolidation {Id} done: {Total} confirmed IPs from {Src}.", job.Id, job.ConsolidatedTotal, job.Source);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            lock (_lock) { job.Status = ConsolidationStatus.Error; job.Error = "Cancelled (server shutdown)."; job.FinishedAtUtc = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Consolidation {Id} failed.", job.Id);
            lock (_lock) { job.Status = ConsolidationStatus.Error; job.Error = ex.Message; job.FinishedAtUtc = DateTime.UtcNow; }
        }
    }
}

public enum ConsolidationStatus { Running, Done, Error }

public class ConsolidationJob
{
    public string Id { get; set; } = "";
    public ConsolidationStatus Status { get; set; }
    public string Source { get; set; } = "";
    public int OldEntries { get; set; }
    public int OldRanges { get; set; }
    public int LiveRanges { get; set; }
    public int DeadRangesForReview { get; set; }
    public int OldSingleKept { get; set; }
    public int OldSingleReview { get; set; }
    public int Ipv6OrBadRanges { get; set; }
    public int ConfirmedAttackerIps { get; set; }
    public int ConsolidatedTotal { get; set; }
    public string? Error { get; set; }
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;
    public DateTime? FinishedAtUtc { get; set; }
}
