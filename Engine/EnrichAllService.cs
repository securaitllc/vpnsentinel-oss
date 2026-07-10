using VpnSentinel.Config;
using VpnSentinel.Intel;

namespace VpnSentinel.Engine;

/// <summary>Background "enrich everything" pass. Phase 1: free ip-api geo for ALL offenders missing CC/ASN
/// (country, region, city, ISP, ASN, rDNS, proxy/hosting/mobile). Phase 2: AbuseIPDB reputation, budgeted.
/// Loops each until nothing is left.
/// One job at a time; runs server-side so the user can navigate away; the balloon polls /status.</summary>

public class EnrichAllService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<EnrichAllService> _log;
    private readonly object _lock = new();
    private EnrichAllJob? _job;
    private int _seq;

    public EnrichAllService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime, ILogger<EnrichAllService> log)
    { _scopes = scopes; _lifetime = lifetime; _log = log; }

    public EnrichAllJob? Current { get { lock (_lock) return _job; } }

    /// <summary>Start a background pass. geoOnly = CC/ASN backfill only (skip the reputation phase).</summary>
    public EnrichAllJob Start(bool geoOnly = false)
    {
        lock (_lock)
        {
            if (_job is { Status: EnrichAllStatus.Running })
                throw new InvalidOperationException("An enrich pass is already running.");
            var job = new EnrichAllJob { Id = "enr-" + (++_seq), Status = EnrichAllStatus.Running, Phase = "geo", GeoOnly = geoOnly };
            _job = job;
            _ = Task.Run(() => RunAsync(job, _lifetime.ApplicationStopping));
            return job;
        }
    }

    private async Task RunAsync(EnrichAllJob job, CancellationToken ct)
    {
        try
        {
            using var scope = _scopes.CreateScope();
            var enrich = scope.ServiceProvider.GetRequiredService<IpEnrichmentService>();
            var e = scope.ServiceProvider.GetRequiredService<RuntimeSettings>().Enrichment();

            // Phase 1 — free geo/ASN/CC for everyone missing it (ip-api: ~15 batches/min, 100/batch).
            for (int guard = 0; !ct.IsCancellationRequested && guard < 200_000; guard++)
            {
                var n = await enrich.BackfillGeoAsync(100, ct);
                lock (_lock) job.GeoEnriched += n;
                if (n == 0) break;
                await Task.Delay(4000, ct);   // stay under ip-api's batch rate limit
            }

            // Phase 2 — free bulk reputation (no-op + breaks immediately if no provider key is configured).
            // Skipped for a geo-only (CC/ASN) backfill.
            if (!job.GeoOnly)
            {
                lock (_lock) job.Phase = "reputation";
                for (int guard = 0; !ct.IsCancellationRequested && guard < 200_000; guard++)
                {
                    var n = await enrich.EnrichMissingAsync(Math.Max(50, e.BatchMax), ct, e.RecheckBlankAfterHours);
                    lock (_lock) job.RepEnriched += n;
                    if (n == 0) break;
                    await Task.Delay(4000, ct);
                }
            }

            lock (_lock) { job.Status = EnrichAllStatus.Done; job.FinishedAtUtc = DateTime.UtcNow; }
            _log.LogInformation("Enrich-all {Id} done: {Geo} geo, {Rep} reputation.", job.Id, job.GeoEnriched, job.RepEnriched);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            lock (_lock) { job.Status = EnrichAllStatus.Error; job.Error = "Cancelled (server shutdown)."; job.FinishedAtUtc = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Enrich-all {Id} failed.", job.Id);
            lock (_lock) { job.Status = EnrichAllStatus.Error; job.Error = ex.Message; job.FinishedAtUtc = DateTime.UtcNow; }
        }
    }
}

public enum EnrichAllStatus { Running, Done, Error }

public class EnrichAllJob
{
    public string Id { get; set; } = "";
    public EnrichAllStatus Status { get; set; }
    public string Phase { get; set; } = "geo";   // geo | reputation
    public bool GeoOnly { get; set; }             // CC/ASN backfill only (no reputation phase)
    public int GeoEnriched { get; set; }
    public int RepEnriched { get; set; }
    public string? Error { get; set; }
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;
    public DateTime? FinishedAtUtc { get; set; }
}
