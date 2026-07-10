using VpnSentinel.Domain;
using VpnSentinel.Feed;
using VpnSentinel.Sources;

namespace VpnSentinel.Engine;

/// <summary>Background FortiAnalyzer backfill. Walks the requested range one DAY at a time (newest first),
/// ingesting each day as it goes so memory stays bounded and the progress balloon can show day-by-day. One
/// job at a time; survives page navigation (runs server-side); observes ApplicationStopping.</summary>
public class BackfillService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<BackfillService> _log;
    private readonly object _lock = new();
    private BackfillJob? _job;
    private int _seq;

    private const int IngestBatch = 500;

    public BackfillService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime, ILogger<BackfillService> log)
    {
        _scopes = scopes; _lifetime = lifetime; _log = log;
    }

    public BackfillJob? Current { get { lock (_lock) return _job; } }

    /// <summary>Begin a background backfill of the last <paramref name="days"/> days. Throws if one is running.</summary>
    public BackfillJob Start(int days)
    {
        lock (_lock)
        {
            if (_job is { Status: BackfillStatus.Running })
                throw new InvalidOperationException("A backfill is already running.");
            days = Math.Clamp(days, 1, 90);
            var job = new BackfillJob { Id = "bf-" + (++_seq), Days = days, Status = BackfillStatus.Running };
            _job = job;
            _ = Task.Run(() => RunAsync(job, _lifetime.ApplicationStopping));
            return job;
        }
    }

    private async Task RunAsync(BackfillJob job, CancellationToken ct)
    {
        try
        {
            var now = DateTime.UtcNow;
            using var scope = _scopes.CreateScope();
            var sp = scope.ServiceProvider;
            var faz = sp.GetServices<IOffenderSource>().OfType<FortiAnalyzerSource>().FirstOrDefault();
            if (faz is null || !faz.Enabled)
                throw new InvalidOperationException("FortiAnalyzer source is not enabled — configure it under Admin → FortiAnalyzer first.");

            var ingest = sp.GetRequiredService<IngestService>();
            int totalAdded = 0;

            // Newest day first, so recent history appears immediately.
            for (int d = 0; d < job.Days && !ct.IsCancellationRequested; d++)
            {
                var sliceUntil = now.AddDays(-d);
                var sliceSince = now.AddDays(-(d + 1));

                var result = await faz.FetchRangeAsync(sliceSince, sliceUntil, ct);
                var logins = result.Logins as List<FailedLogin> ?? result.Logins.ToList();
                int added = 0;
                for (int b = 0; b < logins.Count; b += IngestBatch)
                {
                    var slice = logins.GetRange(b, Math.Min(IngestBatch, logins.Count - b));
                    added += await ingest.IngestAsync(slice, HarvestSource.FortiAnalyzer, ct, recomputeDistinctDays: false);
                }
                totalAdded += added;
                lock (_lock) { job.DaysDone = d + 1; job.Fetched += result.Count; job.Added = totalAdded; }
                if (!result.Complete) lock (_lock) job.HadPartialDay = true;
            }

            // DistinctDays was deferred per slice; recompute once for all offenders, then republish the feed.
            using (var s2 = _scopes.CreateScope())
            {
                await s2.ServiceProvider.GetRequiredService<IngestService>().RecomputeDistinctDaysForAllAsync(ct);
                await s2.ServiceProvider.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);
            }

            lock (_lock) { job.Status = BackfillStatus.Done; job.FinishedAtUtc = DateTime.UtcNow; }
            _log.LogInformation("Backfill {Id} done: {Added} new of {Fetched} fetched over {Days} day(s).",
                job.Id, job.Added, job.Fetched, job.Days);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            lock (_lock) { job.Status = BackfillStatus.Error; job.Error = "Cancelled (server shutdown)."; job.FinishedAtUtc = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Backfill {Id} failed.", job.Id);
            lock (_lock) { job.Status = BackfillStatus.Error; job.Error = ex.Message; job.FinishedAtUtc = DateTime.UtcNow; }
        }
    }
}

public enum BackfillStatus { Running, Done, Error }

/// <summary>Live state of a background backfill, polled by the progress balloon.</summary>
public class BackfillJob
{
    public string Id { get; set; } = "";
    public BackfillStatus Status { get; set; }
    public int Days { get; set; }
    public int DaysDone { get; set; }
    public int Fetched { get; set; }     // rows pulled from FAZ
    public int Added { get; set; }       // new rows inserted (rest were already on file)
    public bool HadPartialDay { get; set; }
    public string? Error { get; set; }
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;
    public DateTime? FinishedAtUtc { get; set; }
}
