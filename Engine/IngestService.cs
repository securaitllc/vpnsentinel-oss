using Microsoft.EntityFrameworkCore;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Sources;

namespace VpnSentinel.Engine;

/// <summary>Persists failed logins: dedups by natural key, upserts the Offender aggregate.</summary>
public class IngestService
{
    private readonly SentinelDbContext _db;
    private readonly ILogger<IngestService> _log;

    public IngestService(SentinelDbContext db, ILogger<IngestService> log)
    {
        _db = db;
        _log = log;
    }

    /// <summary>Dedup key: IP + timestamp + user + firewall. Ticks so it's DateTimeKind-agnostic.</summary>
    public static string NaturalKey(string ip, DateTime ts, string? user, string? fw)
        => string.Concat(ip, "|", ts.Ticks.ToString(), "|", user ?? "", "|", fw ?? "");

    public async Task<int> IngestAsync(
        IReadOnlyList<FailedLogin> logins, HarvestSource source, CancellationToken ct,
        bool recomputeDistinctDays = true)
    {
        if (logins.Count == 0) return 0;

        // Skip already-stored events (idempotent re-harvest). Chunk to stay under SQLite's param limit.
        var incomingIps = logins.Select(l => l.IpAddress).Distinct().ToList();
        var existingNat = new HashSet<string>();
        const int paramChunk = 400;
        for (int i = 0; i < incomingIps.Count; i += paramChunk)
        {
            var slice = incomingIps.GetRange(i, Math.Min(paramChunk, incomingIps.Count - i));
            var rows = await _db.LoginFailures.AsNoTracking()
                .Where(f => slice.Contains(f.IpAddress))
                .Select(f => new { f.IpAddress, f.TimestampUtc, f.Username, f.FirewallName })
                .ToListAsync(ct);
            foreach (var r in rows)
                existingNat.Add(NaturalKey(r.IpAddress, r.TimestampUtc, r.Username, r.FirewallName));
        }

        // Primary dedup is the unique source event id (FAZ "id"): two genuinely-distinct attempts in the
        // SAME second from one IP/user/firewall share a natural key but have different event ids, so
        // natural-key-only dedup silently merged them. Load the event ids already stored for these events.
        var incomingIds = logins.Where(l => l.SourceEventId is not null)
            .Select(l => l.SourceEventId!).Distinct().ToList();
        var existingIds = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < incomingIds.Count; i += paramChunk)
        {
            var slice = incomingIds.GetRange(i, Math.Min(paramChunk, incomingIds.Count - i));
            var ids = await _db.LoginFailures.AsNoTracking()
                .Where(f => f.SourceEventId != null && slice.Contains(f.SourceEventId))
                .Select(f => f.SourceEventId!)
                .ToListAsync(ct);
            foreach (var id in ids) existingIds.Add(id);
        }

        int added = 0;
        // Dedup within the batch: by event id when present (keeps same-second distinct events),
        // else by natural key (sources with no event id).
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var seenNat = new HashSet<string>();
        // Reuse one entity per IP across the batch; lets us save once at the end.
        var offenderByIp = new Dictionary<string, Offender>(StringComparer.Ordinal);
        // Held until offender Ids exist (new offenders need an Id before we can set the FK).
        var pendingFailures = new List<(Offender Offender, LoginFailure Failure)>();

        foreach (var l in logins)
        {
            var key = NaturalKey(l.IpAddress, l.TimestampUtc, l.Username, l.FirewallName);
            if (l.SourceEventId is { } eid)
            {
                // Unique-event dedup: skip only if this exact event is already stored or seen this batch.
                if (existingIds.Contains(eid) || !seenIds.Add(eid)) continue;
                // Don't re-insert an event already present as a legacy row (those have a null event id,
                // so the id check above can't catch them); match those by natural key. Note we do NOT
                // skip on a natural key seen *within this batch* — that's exactly the same-second
                // collapse we're fixing, and distinct event ids make these rows legitimately different.
                if (existingNat.Contains(key)) continue;
            }
            else
            {
                // No event id (e.g. a source that can't supply one): fall back to natural-key dedup.
                if (existingNat.Contains(key) || !seenNat.Add(key)) continue;
            }

            if (!offenderByIp.TryGetValue(l.IpAddress, out var offender))
            {
                offender = await _db.Offenders.FirstOrDefaultAsync(o => o.IpAddress == l.IpAddress, ct);
                if (offender is null)
                {
                    offender = new Offender
                    {
                        IpAddress = l.IpAddress,
                        FirstSeenUtc = l.TimestampUtc,
                        LastSeenUtc = l.TimestampUtc,
                        Status = OffenderStatus.Watching
                    };
                    _db.Offenders.Add(offender);
                }
                offenderByIp[l.IpAddress] = offender;
            }

            offender.TotalFailures++;
            if (l.TimestampUtc > offender.LastSeenUtc) offender.LastSeenUtc = l.TimestampUtc;
            if (l.TimestampUtc < offender.FirstSeenUtc) offender.FirstSeenUtc = l.TimestampUtc;
            offender.Firewalls = MergeFirewall(offender.Firewalls, l.FirewallName);
            offender.VpnProtocols = MergeCsv(offender.VpnProtocols, l.Protocol.Label());

            pendingFailures.Add((offender, new LoginFailure
            {
                IpAddress = l.IpAddress,
                Username = l.Username,
                TimestampUtc = l.TimestampUtc,
                Source = source,
                Protocol = l.Protocol,
                FirewallName = l.FirewallName,
                SourceEventId = l.SourceEventId   // unique FAZ id — the dedup key; never collapse distinct events
            }));
            added++;
        }

        // Save assigns Ids. A concurrent ingest can insert the same IP (unique index); on conflict, merge.
        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex)
        {
            _log.LogWarning(ex, "Ingest: offender insert conflict (concurrent ingest); reloading and merging.");
            await MergeConflictingOffendersAsync(offenderByIp, ct);
        }

        foreach (var (offender, failure) in pendingFailures)
        {
            // Resolve through the map: on a merge conflict it was repointed to the committed winner,
            // so the tuple's offender may be the detached loser (Id 0). The map always has the live one.
            var target = offenderByIp.TryGetValue(failure.IpAddress, out var o) ? o : offender;
            failure.OffenderId = target.Id;
            _db.LoginFailures.Add(failure);
        }
        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex)
        {
            // A concurrent ingest (manual import overlapping the timer harvest) may have inserted some of
            // these event ids first — the unique SourceEventId index then rejects the whole batch. Drop the
            // now-duplicate rows and retry so the rest still land.
            _log.LogWarning(ex, "Ingest: failure insert conflict on SourceEventId; dropping duplicates and retrying.");
            var added2 = _db.ChangeTracker.Entries<LoginFailure>()
                .Where(e => e.State == EntityState.Added && e.Entity.SourceEventId != null)
                .Select(e => e.Entity).ToList();
            var ids = added2.Select(f => f.SourceEventId!).Distinct().ToList();
            var nowExisting = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < ids.Count; i += paramChunk)
            {
                var slice = ids.GetRange(i, Math.Min(paramChunk, ids.Count - i));
                foreach (var id in await _db.LoginFailures.AsNoTracking()
                             .Where(f => f.SourceEventId != null && slice.Contains(f.SourceEventId))
                             .Select(f => f.SourceEventId!).ToListAsync(ct))
                    nowExisting.Add(id);
            }
            foreach (var f in added2.Where(f => nowExisting.Contains(f.SourceEventId!)))
            {
                _db.Entry(f).State = EntityState.Detached;
                added--;
            }
            await _db.SaveChangesAsync(ct);
        }

        // Per-batch by default (the live harvester ingests tiny batches). A bulk import passes false and
        // calls RecomputeDistinctDaysForAllAsync once at the end — recomputing per 500-row slice reloads
        // every touched offender's full history each time and dominates the import wall-clock.
        if (recomputeDistinctDays)
            await RecomputeDistinctDaysAsync(incomingIps, ct);

        _log.LogInformation("Ingest: {Added} new failures from {Source}", added, source);
        return added;
    }

    /// <summary>Probe dedup key: IP + timestamp + signature + target port + firewall.</summary>
    public static string ProbeNaturalKey(string ip, DateTime ts, string? sig, int? port, string? fw)
        => string.Concat(ip, "|", ts.Ticks.ToString(), "|", sig ?? "", "|", port?.ToString() ?? "", "|", fw ?? "");

    /// <summary>Persists port-scan / probe observations: dedups by SourceEventId (natural-key fallback),
    /// upserts the Offender probe rollup (count, ports, signatures, last-seen). Mirrors <see cref="IngestAsync"/>.
    /// Returns the number of new probe rows stored.</summary>
    public async Task<int> IngestProbesAsync(
        IReadOnlyList<ProbeObservation> probes, HarvestSource source, CancellationToken ct)
    {
        if (probes.Count == 0) return 0;
        const int paramChunk = 400;

        // Already-stored events: by source event id (primary) and by natural key (legacy / id-less rows).
        var incomingIds = probes.Where(p => p.SourceEventId is not null)
            .Select(p => p.SourceEventId!).Distinct().ToList();
        var existingIds = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < incomingIds.Count; i += paramChunk)
        {
            var slice = incomingIds.GetRange(i, Math.Min(paramChunk, incomingIds.Count - i));
            foreach (var id in await _db.ProbeEvents.AsNoTracking()
                         .Where(e => e.SourceEventId != null && slice.Contains(e.SourceEventId))
                         .Select(e => e.SourceEventId!).ToListAsync(ct))
                existingIds.Add(id);
        }

        var incomingIps = probes.Select(p => p.IpAddress).Distinct().ToList();
        var existingNat = new HashSet<string>();
        for (int i = 0; i < incomingIps.Count; i += paramChunk)
        {
            var slice = incomingIps.GetRange(i, Math.Min(paramChunk, incomingIps.Count - i));
            var rows = await _db.ProbeEvents.AsNoTracking()
                .Where(e => slice.Contains(e.IpAddress))
                .Select(e => new { e.IpAddress, e.TimestampUtc, e.Signature, e.TargetPort, e.FirewallName })
                .ToListAsync(ct);
            foreach (var r in rows)
                existingNat.Add(ProbeNaturalKey(r.IpAddress, r.TimestampUtc, r.Signature, r.TargetPort, r.FirewallName));
        }

        int added = 0;
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        var seenNat = new HashSet<string>();
        var offenderByIp = new Dictionary<string, Offender>(StringComparer.Ordinal);
        var pending = new List<(Offender Offender, ProbeEvent Event)>();

        foreach (var p in probes)
        {
            var key = ProbeNaturalKey(p.IpAddress, p.TimestampUtc, p.Signature, p.TargetPort, p.FirewallName);
            if (p.SourceEventId is { } eid)
            {
                if (existingIds.Contains(eid) || !seenIds.Add(eid)) continue;
                if (existingNat.Contains(key)) continue;
            }
            else
            {
                if (existingNat.Contains(key) || !seenNat.Add(key)) continue;
            }

            if (!offenderByIp.TryGetValue(p.IpAddress, out var offender))
            {
                offender = await _db.Offenders.FirstOrDefaultAsync(o => o.IpAddress == p.IpAddress, ct);
                if (offender is null)
                {
                    offender = new Offender
                    {
                        IpAddress = p.IpAddress,
                        FirstSeenUtc = p.TimestampUtc,
                        LastSeenUtc = p.TimestampUtc,
                        Status = OffenderStatus.Watching,
                        Source = HarvestSource.PortScan   // first seen via a scan, not a login failure
                    };
                    _db.Offenders.Add(offender);
                }
                offenderByIp[p.IpAddress] = offender;
            }

            offender.ProbeCount++;
            if (p.TimestampUtc > offender.LastSeenUtc) offender.LastSeenUtc = p.TimestampUtc;
            if (p.TimestampUtc < offender.FirstSeenUtc) offender.FirstSeenUtc = p.TimestampUtc;
            if (offender.LastProbeAtUtc is null || p.TimestampUtc > offender.LastProbeAtUtc)
                offender.LastProbeAtUtc = p.TimestampUtc;
            offender.Firewalls = MergeCsv(offender.Firewalls, p.FirewallName);
            offender.ProbeSignatures = MergeCsv(offender.ProbeSignatures, p.Signature, 512);
            if (p.TargetPort is int port)
                offender.ProbedPorts = MergePort(offender.ProbedPorts, port, 512);

            pending.Add((offender, new ProbeEvent
            {
                IpAddress = p.IpAddress,
                TimestampUtc = p.TimestampUtc,
                Source = source,
                TargetIp = p.TargetIp,
                TargetPort = p.TargetPort,
                Protocol = p.Protocol,
                Signature = p.Signature,
                Severity = p.Severity,
                Action = p.Action,
                FirewallName = p.FirewallName,
                SourceEventId = p.SourceEventId,
                RawMessage = p.RawMessage
            }));
            added++;
        }

        try { await _db.SaveChangesAsync(ct); }
        catch (DbUpdateException ex)
        {
            _log.LogWarning(ex, "Probe ingest: offender insert conflict (concurrent ingest); reloading and merging.");
            await MergeConflictingOffendersAsync(offenderByIp, ct);
        }

        foreach (var (offender, ev) in pending)
        {
            var target = offenderByIp.TryGetValue(ev.IpAddress, out var o) ? o : offender;
            ev.OffenderId = target.Id;
            _db.ProbeEvents.Add(ev);
        }
        try { await _db.SaveChangesAsync(ct); }
        catch (DbUpdateException ex)
        {
            _log.LogWarning(ex, "Probe ingest: event insert conflict on SourceEventId; dropping duplicates and retrying.");
            var addedRows = _db.ChangeTracker.Entries<ProbeEvent>()
                .Where(e => e.State == EntityState.Added && e.Entity.SourceEventId != null)
                .Select(e => e.Entity).ToList();
            var ids = addedRows.Select(e => e.SourceEventId!).Distinct().ToList();
            var nowExisting = new HashSet<string>(StringComparer.Ordinal);
            for (int i = 0; i < ids.Count; i += paramChunk)
            {
                var slice = ids.GetRange(i, Math.Min(paramChunk, ids.Count - i));
                foreach (var id in await _db.ProbeEvents.AsNoTracking()
                             .Where(e => e.SourceEventId != null && slice.Contains(e.SourceEventId))
                             .Select(e => e.SourceEventId!).ToListAsync(ct))
                    nowExisting.Add(id);
            }
            foreach (var e in addedRows.Where(e => nowExisting.Contains(e.SourceEventId!)))
            {
                _db.Entry(e).State = EntityState.Detached;
                added--;
            }
            await _db.SaveChangesAsync(ct);
        }

        await RecomputeDistinctPortsAsync(incomingIps, ct);
        _log.LogInformation("Probe ingest: {Added} new scan/probe events from {Source}", added, source);
        return added;
    }

    // Distinct ports per offender, computed in SQL (one statement over the touched IPs).
    private async Task RecomputeDistinctPortsAsync(IReadOnlyList<string> ips, CancellationToken ct)
    {
        foreach (var ip in ips)
        {
            var offender = await _db.Offenders.FirstOrDefaultAsync(o => o.IpAddress == ip, ct);
            if (offender is null) continue;
            offender.DistinctPortsProbed = await _db.ProbeEvents
                .Where(e => e.OffenderId == offender.Id && e.TargetPort != null)
                .Select(e => e.TargetPort).Distinct().CountAsync(ct);
        }
        await _db.SaveChangesAsync(ct);
    }

    // Add a numeric port to a numerically-sorted, de-duplicated CSV, capped at maxLen chars.
    private static string? MergePort(string? existing, int port, int maxLen)
    {
        var set = (existing ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => int.TryParse(s, out var n) ? n : -1).Where(n => n >= 0).ToHashSet();
        set.Add(port);
        var csv = string.Join(", ", set.OrderBy(n => n));
        return csv.Length <= maxLen ? csv : csv[..maxLen];
    }

    /// <summary>Bulk recompute of DistinctDays for every offender in one set-based UPDATE. Call once after a
    /// bulk import (which passes recomputeDistinctDays:false to IngestAsync) instead of per batch.</summary>
    public async Task RecomputeDistinctDaysForAllAsync(CancellationToken ct)
    {
        // SQLite can't translate DateTime.Date grouping through EF, so do it in SQL: distinct yyyy-MM-dd
        // prefixes of TimestampUtc per offender. One statement over the whole table.
        await _db.Database.ExecuteSqlRawAsync(
            "UPDATE Offenders SET DistinctDays = COALESCE((" +
            "  SELECT COUNT(DISTINCT substr(f.TimestampUtc, 1, 10)) FROM LoginFailures f" +
            "  WHERE f.OffenderId = Offenders.Id), 0)", ct);
    }

    /// <summary>Scoped DistinctDays recompute — only the offenders whose IPs this import touched, as a
    /// set-based UPDATE per param-limited slice. Unlike <see cref="RecomputeDistinctDaysForAllAsync"/> this
    /// does NOT rewrite all 128k+ offender rows under a long write lock, so a routine import stays cheap.</summary>
    public async Task RecomputeDistinctDaysForAsync(IReadOnlyList<string> ips, CancellationToken ct)
    {
        var list = ips.Distinct().ToList();
        const int paramChunk = 400;   // stay under SQLite's variable limit for the IN(...) list
        for (int i = 0; i < list.Count; i += paramChunk)
        {
            var slice = list.GetRange(i, Math.Min(paramChunk, list.Count - i));
            var names = new string[slice.Count];
            var ps = new object[slice.Count];
            for (int j = 0; j < slice.Count; j++) { names[j] = "@p" + j; ps[j] = slice[j]; }
            await _db.Database.ExecuteSqlRawAsync(
                "UPDATE Offenders SET DistinctDays = COALESCE((" +
                "  SELECT COUNT(DISTINCT substr(f.TimestampUtc, 1, 10)) FROM LoginFailures f" +
                "  WHERE f.OffenderId = Offenders.Id), 0) WHERE Offenders.IpAddress IN (" +
                string.Join(",", names) + ")", ps, ct);
        }
    }

    // Resolve concurrent-insert conflict on Offender.IpAddress: detach our copy, fold our deltas into
    // the committed winner, re-point the map so pending failures attach to it.
    private async Task MergeConflictingOffendersAsync(Dictionary<string, Offender> offenderByIp, CancellationToken ct)
    {
        foreach (var ip in offenderByIp.Keys.ToList())
        {
            var ours = offenderByIp[ip];
            if (_db.Entry(ours).State != EntityState.Added) continue; // pre-existing rows are fine

            _db.Entry(ours).State = EntityState.Detached;
            var winner = await _db.Offenders.FirstOrDefaultAsync(o => o.IpAddress == ip, ct);
            if (winner is null)
            {
                // Conflict was elsewhere — re-add our copy so it isn't lost.
                _db.Offenders.Add(ours);
                continue;
            }

            winner.TotalFailures += ours.TotalFailures;
            if (ours.LastSeenUtc > winner.LastSeenUtc) winner.LastSeenUtc = ours.LastSeenUtc;
            if (ours.FirstSeenUtc < winner.FirstSeenUtc) winner.FirstSeenUtc = ours.FirstSeenUtc;
            // Firewalls is a CSV; MergeFirewall adds one at a time.
            foreach (var fw in (ours.Firewalls ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                winner.Firewalls = MergeFirewall(winner.Firewalls, fw);
            foreach (var p in (ours.VpnProtocols ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                winner.VpnProtocols = MergeCsv(winner.VpnProtocols, p);
            offenderByIp[ip] = winner;
        }
        await _db.SaveChangesAsync(ct);
    }

    private static string? MergeFirewall(string? existing, string? fw) => MergeCsv(existing, fw);

    // Add a value to a sorted, de-duplicated CSV (case-insensitive). Null/blank is a no-op.
    private static string? MergeCsv(string? existing, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return existing;
        var set = (existing ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        set.Add(value.Trim());
        return string.Join(", ", set.OrderBy(x => x));
    }

    // CSV merge capped at maxLen chars (keeps the rollup column inside its MaxLength).
    private static string? MergeCsv(string? existing, string? value, int maxLen)
    {
        var merged = MergeCsv(existing, value);
        return merged is { Length: var n } && n > maxLen ? merged[..maxLen] : merged;
    }

    private async Task RecomputeDistinctDaysAsync(IEnumerable<string> ips, CancellationToken ct)
    {
        foreach (var ip in ips)
        {
            var offender = await _db.Offenders.FirstOrDefaultAsync(o => o.IpAddress == ip, ct);
            if (offender is null) continue;

            // SQLite can't translate DateTime.Date grouping; group in memory.
            var days = (await _db.LoginFailures
                    .Where(f => f.OffenderId == offender.Id)
                    .Select(f => f.TimestampUtc)
                    .ToListAsync(ct))
                .Select(t => t.Date)
                .Distinct()
                .Count();

            offender.DistinctDays = days;
        }
        await _db.SaveChangesAsync(ct);
    }
}
