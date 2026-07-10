using VpnSentinel.Domain;
using VpnSentinel.Sources;

namespace VpnSentinel.Engine;

/// <summary>Background FortiAnalyzer raw-log import. Singleton (one job at a time); per-chunk DI scope.</summary>
public class RawImportService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<RawImportService> _log;
    // Lets the detached import observe ApplicationStopping so shutdown doesn't tear down the DbContext.
    private readonly IHostApplicationLifetime _lifetime;
    private readonly object _lock = new();
    private ImportJob? _job;
    private int _seq;

    private const int ChunkLines = 8000;
    private const int IngestBatch = 500;   // SQLite param-limit guard for the dedup IN(...)

    public RawImportService(IServiceScopeFactory scopes, IHostApplicationLifetime lifetime, ILogger<RawImportService> log)
    {
        _scopes = scopes;
        _lifetime = lifetime;
        _log = log;
    }

    /// <summary>Current/last job, or null.</summary>
    public ImportJob? Current { get { lock (_lock) return _job; } }

    /// <summary>Begin a background import. Throws if one is already running.</summary>
    public ImportJob Start(string text)
    {
        lock (_lock)
        {
            if (_job is { Status: ImportStatus.Running })
                throw new InvalidOperationException("An import is already running.");

            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var job = new ImportJob
            {
                Id = "imp-" + (++_seq),
                Status = ImportStatus.Running,
                TotalLines = lines.Length,
                TotalChunks = Math.Max(1, (lines.Length + ChunkLines - 1) / ChunkLines),
            };
            _job = job;
            // Fire-and-forget; ApplicationStopping cancels in-flight ingest/compaction on shutdown.
            _ = Task.Run(() => RunAsync(job, lines, _lifetime.ApplicationStopping));
            return job;
        }
    }

    private async Task RunAsync(ImportJob job, string[] lines, CancellationToken ct)
    {
        try
        {
            // IPs whose login failures were seen this run — drives the SCOPED DistinctDays recompute at the
            // end (recomputing all offenders held a whole-table write lock long enough to freeze the server).
            var touchedIps = new HashSet<string>(StringComparer.Ordinal);

            for (int i = 0; i < lines.Length; i += ChunkLines)
            {
                var count = Math.Min(ChunkLines, lines.Length - i);

                var parsed = new List<FailedLogin>(count);
                var probes = new List<ProbeObservation>();
                int skipped = 0;
                for (int k = i; k < i + count; k++)
                {
                    var fl = FortiRawLogParser.Parse(lines[k]);
                    if (fl is not null) { parsed.Add(fl); continue; }
                    // Not a login failure — try the VPN-alert / probe shape before counting it skipped.
                    var pe = FortiRawLogParser.ParseProbe(lines[k]);
                    if (pe is not null) probes.Add(pe); else skipped++;
                }

                foreach (var fl in parsed) touchedIps.Add(fl.IpAddress);

                int added = 0, probesAdded = 0;
                using (var scope = _scopes.CreateScope())
                {
                    var ingest = scope.ServiceProvider.GetRequiredService<IngestService>();
                    for (int b = 0; b < parsed.Count; b += IngestBatch)
                    {
                        var slice = parsed.GetRange(b, Math.Min(IngestBatch, parsed.Count - b));
                        // Defer DistinctDays recompute — done once at the end, not per 500-row slice.
                        added += await ingest.IngestAsync(slice, HarvestSource.FortiAnalyzer, ct,
                            recomputeDistinctDays: false);
                    }
                    for (int b = 0; b < probes.Count; b += IngestBatch)
                    {
                        var slice = probes.GetRange(b, Math.Min(IngestBatch, probes.Count - b));
                        probesAdded += await ingest.IngestProbesAsync(slice, HarvestSource.FortiAnalyzer, ct);
                    }
                }

                lock (_lock)
                {
                    job.DoneChunks++;
                    job.Parsed += parsed.Count;
                    job.Skipped += skipped;
                    job.Added += added;
                    job.ProbesParsed += probes.Count;
                    job.ProbesAdded += probesAdded;
                }
            }

            // Nothing new landed (e.g. re-importing already-stored logs to compare) — skip ALL heavy
            // maintenance. The old code unconditionally recomputed every offender AND ran a full VACUUM
            // here, which rewrote the whole DB under an exclusive lock and froze the server for minutes.
            int addedThisRun, probesThisRun;
            lock (_lock) { addedThisRun = job.Added; probesThisRun = job.ProbesAdded; }
            if (addedThisRun == 0 && probesThisRun == 0)
            {
                _log.LogInformation("Background import {Id}: 0 new rows — skipped recompute + compaction.", job.Id);
            }
            else
            {
                // DistinctDays was deferred per-batch; recompute now — but ONLY for the IPs this import
                // touched, not the whole 128k-row table.
                if (addedThisRun > 0 && touchedIps.Count > 0)
                {
                    using var scope = _scopes.CreateScope();
                    var ingest = scope.ServiceProvider.GetRequiredService<IngestService>();
                    await ingest.RecomputeDistinctDaysForAsync(touchedIps.ToList(), ct);
                }

                // Compact once at the end. gateVacuum:true = only VACUUM when ≳200 MB is actually reclaimable
                // (matches nightly), so a routine import never triggers a whole-file rewrite + long lock.
                using (var scope = _scopes.CreateScope())
                {
                    var maint = scope.ServiceProvider.GetRequiredService<MaintenanceService>();
                    try
                    {
                        var c = await maint.CompactAsync(ct, gateVacuum: true);
                        lock (_lock) { job.RemovedDuplicates = c.RemovedDuplicates; job.BytesFreed = c.BytesFreed; }
                    }
                    catch (Exception ex)
                    {
                        _log.LogWarning(ex, "Background import: post-import compaction skipped (DB busy).");
                        lock (_lock) job.Note = "compaction skipped (DB busy) — run \"Compact now\" later";
                    }
                }
            }

            lock (_lock) { job.Status = ImportStatus.Done; job.FinishedAtUtc = DateTime.UtcNow; }
            _log.LogInformation("Background import {Id} done: {Added} new of {Parsed} parsed ({Skipped} non-VPN), {Lines} lines.",
                job.Id, job.Added, job.Parsed, job.Skipped, job.TotalLines);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Host shutting down — a clean stop, not a job failure.
            lock (_lock) { job.Status = ImportStatus.Error; job.Error = "Cancelled (server shutdown)."; job.FinishedAtUtc = DateTime.UtcNow; }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "Background import {Id} failed.", job.Id);
            lock (_lock) { job.Status = ImportStatus.Error; job.Error = ex.Message; job.FinishedAtUtc = DateTime.UtcNow; }
        }
    }
}

public enum ImportStatus { Running, Done, Error }

/// <summary>Live state of a raw-log import, polled by the UI. Counts are cumulative.</summary>
public class ImportJob
{
    public string Id { get; set; } = "";
    public ImportStatus Status { get; set; }
    public int TotalChunks { get; set; }
    public int DoneChunks { get; set; }
    public int TotalLines { get; set; }
    public int Parsed { get; set; }       // VPN login-failure events
    public int Skipped { get; set; }      // lines that were neither a failure nor a probe
    public int Added { get; set; }        // new events inserted (parsed - added = duplicates)
    public int ProbesParsed { get; set; } // VPN alert / probe events
    public int ProbesAdded { get; set; }  // new probe rows inserted
    public int RemovedDuplicates { get; set; }
    public long BytesFreed { get; set; }
    public string? Note { get; set; }
    public string? Error { get; set; }
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;
    public DateTime? FinishedAtUtc { get; set; }
}
