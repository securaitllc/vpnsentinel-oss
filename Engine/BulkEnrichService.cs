using VpnSentinel.Domain;
using VpnSentinel.Intel;

namespace VpnSentinel.Engine;

/// <summary>Background bulk enrich across selected IPs. Singleton (one job at a time); per-IP DI scope; stops on quota.</summary>
public class BulkEnrichService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<BulkEnrichService> _log;
    // Lets a fire-and-forget run observe ApplicationStopping instead of running with a torn-down DbContext.
    private readonly IHostApplicationLifetime _lifetime;
    private readonly object _lock = new();
    private EnrichJob? _job;
    private int _seq;

    private const int DelayMs = 800;   // pacing under the provider 429 limit
    private const int MaxIps = 500;    // backstop against "select all" torching the monthly quota

    public BulkEnrichService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime, ILogger<BulkEnrichService> log)
    {
        _scopes = scopes;
        _lifetime = lifetime;
        _log = log;
    }

    /// <summary>Current/last job, or null.</summary>
    public EnrichJob? Current { get { lock (_lock) return _job; } }

    /// <summary>Begin a background bulk enrichment. Throws if one is already running.</summary>
    public EnrichJob Start(IReadOnlyList<string> ips)
    {
        lock (_lock)
        {
            if (_job is { Status: EnrichStatus.Running })
                throw new InvalidOperationException("A bulk enrichment is already running.");

            var list = ips.Where(s => !string.IsNullOrWhiteSpace(s))
                          .Select(s => s.Trim())
                          .Distinct(StringComparer.OrdinalIgnoreCase)
                          .Take(MaxIps)
                          .ToArray();
            var job = new EnrichJob { Id = "enr-" + (++_seq), Status = EnrichStatus.Running, Total = list.Length };
            _job = job;
            // Fire-and-forget; ApplicationStopping cancels in-flight lookups on shutdown.
            _ = Task.Run(() => RunAsync(job, list, _lifetime.ApplicationStopping));
            return job;
        }
    }

    private async Task RunAsync(EnrichJob job, string[] ips, CancellationToken ct)
    {
        try
        {
            for (int i = 0; i < ips.Length; i++)
            {
                using var scope = _scopes.CreateScope();
                var enrich = scope.ServiceProvider.GetRequiredService<IpEnrichmentService>();

                Offender? o = null;
                try { o = await enrich.EnrichOneAsync(ips[i], ct); }
                catch (Exception ex) { _log.LogDebug(ex, "Bulk enrich {Ip} threw.", ips[i]); }

                if (o is not null)
                    lock (_lock) job.Done++;
                else
                {
                    lock (_lock) job.Failed++;
                    // Stop on quota/cooldown — the rest would all fail too.
                    var q = await enrich.QuotaStatusAsync(ct);
                    if (q.LookupBlocked)
                    {
                        lock (_lock) { job.Blocked = true; job.Note = q.LookupReason; }
                        break;
                    }
                }

                lock (_lock) job.Processed = i + 1;
                if (i + 1 < ips.Length) await Task.Delay(DelayMs, ct);
            }

            lock (_lock) { job.Status = EnrichStatus.Done; job.FinishedAtUtc = DateTime.UtcNow; }
            _log.LogInformation("Bulk enrich {Id} done: {Done} enriched, {Failed} failed of {Total}{Blocked}.",
                job.Id, job.Done, job.Failed, job.Total, job.Blocked ? " (quota reached)" : "");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Host shutting down — a clean stop, not a job failure.
            lock (_lock) { job.Status = EnrichStatus.Error; job.Error = "Cancelled (server shutdown)."; job.FinishedAtUtc = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Bulk enrich {Id} failed.", job.Id);
            lock (_lock) { job.Status = EnrichStatus.Error; job.Error = ex.Message; job.FinishedAtUtc = DateTime.UtcNow; }
        }
    }
}

public enum EnrichStatus { Running, Done, Error }

/// <summary>Live state of a bulk-enrichment job, polled by the UI.</summary>
public class EnrichJob
{
    public string Id { get; set; } = "";
    public EnrichStatus Status { get; set; }
    public int Total { get; set; }
    public int Processed { get; set; }
    public int Done { get; set; }     // enriched OK
    public int Failed { get; set; }   // unknown IP / lookup failed
    public bool Blocked { get; set; } // stopped early on quota
    public string? Note { get; set; }
    public string? Error { get; set; }
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;
    public DateTime? FinishedAtUtc { get; set; }
}
