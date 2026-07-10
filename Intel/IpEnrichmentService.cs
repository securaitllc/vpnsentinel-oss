using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;

using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;

namespace VpnSentinel.Intel;

/// <summary>Rate-limit / quota snapshot for the active enrichment provider.</summary>
public record QuotaStatus(
    string Provider, bool Configured, bool Enabled,
    int UsedToday, int DailyCap, int UsedMonth, int MonthlyCap,
    DateTime? CooldownUntilUtc, DateTime DailyResetUtc, DateTime MonthlyResetUtc,
    bool Blocked, DateTime? AvailableAtUtc, string? Reason,
    bool LookupBlocked, DateTime? LookupAvailableAtUtc, string? LookupReason);

/// <summary>
/// Resolves geo/ASN/reputation for offender IPs via the active provider:
///   - "abuseipdb": AbuseIPDB reputation (confidence/ISP/usage) + ip-api geo/ASN, budgeted by a daily cap.
///   - "ipapi": batched, no key, unlimited; geo+ASN+proxy/hosting/mobile only.
/// Provider chosen on Admin page (AppSetting "Enrichment.Provider"). Private IPs marked "private", no lookup.
/// </summary>
public class IpEnrichmentService
{
    private readonly SentinelDbContext _db;
    private readonly AbuseIpdbClient _abuse;
    private readonly IpApiClient _ipapi;
    private readonly AbuseIpdbOptions _opt;
    private readonly EnrichmentOptions _enrich;
    private readonly ILogger<IpEnrichmentService> _log;

    public IpEnrichmentService(SentinelDbContext db, AbuseIpdbClient abuse, IpApiClient ipapi,
        RuntimeSettings runtime, IOptions<SentinelOptions> opt, ILogger<IpEnrichmentService> log)
    {
        _db = db;
        _abuse = abuse;
        _ipapi = ipapi;
        _opt = opt.Value.AbuseIpdb;
        _enrich = runtime.Enrichment();
        _log = log;
    }

    /// <summary>Fill missing ASN/geo via ip-api only (free), regardless of active provider. Never gated by the
    /// reputation budget. Backs "Enrich ASNs now".</summary>
    public Task<int> EnrichAsnsAsync(int max, CancellationToken ct, int recheckAfterHours = 24)
        => EnrichMissingViaIpApiAsync(max, ct, recheckAfterHours);

    /// <summary>Free bulk enrichment for a SPECIFIC set of IPs (used by large imports): ip-api batch
    /// (geo / ASN / ISP / connection / proxy / mobile), no reputation lookups. Reputation is filled later
    /// by the free background workers. Paced under ip-api's ~15 req/min batch limit.
    /// Returns how many offenders were updated.</summary>
    public async Task<int> EnrichListFreeAsync(IReadOnlyList<string> ips, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        int enriched = 0; bool first = true;
        foreach (var chunk in ips.Distinct(StringComparer.OrdinalIgnoreCase).Chunk(100))
        {
            ct.ThrowIfCancellationRequested();
            if (!first) await Task.Delay(4000, ct);   // ip-api batch: ~15 requests/minute
            first = false;

            var publicOnes = chunk.Where(IsPublic).ToList();
            var map = publicOnes.Count > 0 ? await _ipapi.LookupBatchAsync(publicOnes, ct) : null;

            var offs = await _db.Offenders.Where(o => chunk.Contains(o.IpAddress)).ToListAsync(ct);
            foreach (var o in offs)
            {
                if (!IsPublic(o.IpAddress)) { o.AsnName = "private"; o.EnrichedAtUtc = now; enriched++; continue; }
                if (map is not null && map.TryGetValue(o.IpAddress, out var g)) { MapGeoOnto(o, g, now); enriched++; }
            }
            await _db.SaveChangesAsync(ct);
            _db.ChangeTracker.Clear();   // keep the context small across many chunks (large imports)
        }
        return enriched;
    }

    /// <summary>Fill missing CC/ASN for up to batchMax (≤100) offenders via free ip-api. Does NOT stamp
    /// EnrichedAtUtc, so the budgeted reputation pass still runs on them later. Returns rows processed.</summary>
    public async Task<int> BackfillGeoAsync(int batchMax, CancellationToken ct)
    {
        var pending = await _db.Offenders
            .Where(o => (o.AsnNumber == null || o.CountryCode == null)
                     && (o.AsnName == null || o.AsnName != "private"))
            .OrderByDescending(o => o.LastSeenUtc)
            .Take(Math.Clamp(batchMax, 1, 100))
            .ToListAsync(ct);
        if (pending.Count == 0) return 0;

        var publicOnes = pending.Where(o => IsPublic(o.IpAddress)).ToList();
        foreach (var priv in pending.Except(publicOnes)) priv.AsnName = "private"; // don't re-query

        if (publicOnes.Count > 0)
        {
            var map = await _ipapi.LookupBatchAsync(publicOnes.Select(o => o.IpAddress).ToList(), ct);
            if (map is not null)
                foreach (var o in publicOnes)
                {
                    if (!map.TryGetValue(o.IpAddress, out var g)) continue;
                    o.CountryCode = g.CountryCode ?? o.CountryCode;
                    if (string.IsNullOrWhiteSpace(o.Region)) o.Region = g.Region;
                    if (string.IsNullOrWhiteSpace(o.City)) o.City = g.City;
                    if (string.IsNullOrWhiteSpace(o.Isp)) o.Isp = g.Isp;
                    o.AsnNumber = g.AsnNumber ?? o.AsnNumber;
                    o.AsnName = g.AsName ?? o.AsnName;
                    if (g.AsnNumber is not null) o.Asn = $"{g.AsnNumber} {g.AsName}".Trim();
                    // Positive signal only; absence never inferred as "Residential".
                    if (g.Hosting) o.ConnectionType = "Data Center";
                    else if (g.Mobile) o.ConnectionType = "Mobile";
                    o.IsMobile = o.IsMobile || g.Mobile;
                    o.IsProxy = o.IsProxy || g.Proxy;
                    o.RiskScore = RiskScorer.Score(o);
                    // No EnrichedAtUtc: keep eligible for budgeted reputation.
                }
        }
        await _db.SaveChangesAsync(ct);
        return pending.Count;
    }

    public async Task<int> EnrichMissingAsync(int max, CancellationToken ct, int recheckAfterHours = 24)
    {
        return await ResolveProviderAsync(ct) == "ipapi"
            ? await EnrichMissingViaIpApiAsync(max, ct, recheckAfterHours)
            : await EnrichMissingViaAbuseAsync(max, ct, recheckAfterHours);
    }

    /// <summary>AbuseIPDB path: single /check per IP (reputation) + ip-api geo, budgeted by a daily cap,
    /// worst offenders first.</summary>
    private async Task<int> EnrichMissingViaAbuseAsync(int max, CancellationToken ct, int recheckAfterHours)
    {
        if (!await _abuse.ConfiguredAsync(ct))
        {
            _log.LogInformation("Enrichment: AbuseIPDB not configured (no API key / disabled) — skipping.");
            return 0;
        }

        var now = DateTime.UtcNow;
        var dailyCap = await ResolveDailyCapAsync(ct);
        var (dailyKey, monthlyKey) = UsageKeys(now);
        var usedToday = await GetUsageAsync(dailyKey, ct);
        var budget = dailyCap - usedToday;
        if (budget <= 0)
        {
            _log.LogInformation("Enrichment: AbuseIPDB daily budget exhausted (today {Today}/{DailyCap}).",
                usedToday, dailyCap);
            return 0;
        }

        var take = Math.Min(max, budget);
        var pending = await PendingAsync(take, recheckAfterHours, ct, highValueOnly: true);
        if (pending.Count == 0) return 0;

        var publicOnes = pending.Where(o => IsPublic(o.IpAddress)).ToList();
        foreach (var priv in pending.Except(publicOnes))
        {
            priv.AsnName = "private";
            priv.EnrichedAtUtc = now;
        }

        int enriched = 0, spent = 0;
        foreach (var o in publicOnes)
        {
            ct.ThrowIfCancellationRequested();
            if (usedToday + spent >= dailyCap) break;

            var r = await _abuse.CheckAsync(o.IpAddress, ct);
            spent++;
            if (r is not null)
            {
                MapAbuseOnto(o, r, now);
                // Overlay geo/ASN/rDNS from ip-api so the panel isn't blank.
                try
                {
                    var geo = await _ipapi.LookupBatchAsync(new List<string> { o.IpAddress }, ct);
                    if (geo is not null && geo.TryGetValue(o.IpAddress, out var g)) MapGeoOnto(o, g, now);
                }
                catch { /* ip-api best-effort; reputation already saved */ }
                enriched++;
            }
            await _db.SaveChangesAsync(ct);
            await Task.Delay(600, ct);   // pace under the AbuseIPDB per-second/day limits
        }

        await BumpUsageAsync(dailyKey, monthlyKey, spent, ct);
        await _db.SaveChangesAsync(ct);
        _log.LogInformation("Enrichment (AbuseIPDB): {Enriched} IPs resolved, {Spent} checks spent " +
            "(today {Today}/{DailyCap}).", enriched, spent, usedToday + spent, dailyCap);
        return enriched;
    }

    /// <summary>ip-api path: batched, no key, no budget; enrich the whole pending set.</summary>
    private async Task<int> EnrichMissingViaIpApiAsync(int max, CancellationToken ct, int recheckAfterHours)
    {
        var now = DateTime.UtcNow;
        var pending = await PendingAsync(max, recheckAfterHours, ct);
        if (pending.Count == 0) return 0;

        var publicOnes = pending.Where(o => IsPublic(o.IpAddress)).ToList();
        foreach (var priv in pending.Except(publicOnes))
        {
            priv.AsnName = "private";
            priv.EnrichedAtUtc = now;
        }

        int enriched = 0;
        foreach (var chunk in Chunk(publicOnes, 100))
        {
            ct.ThrowIfCancellationRequested();
            var map = await _ipapi.LookupBatchAsync(chunk.Select(o => o.IpAddress).ToList(), ct);
            if (map is null) break; // transient: leave the rest for next pass

            foreach (var o in chunk)
            {
                if (!map.TryGetValue(o.IpAddress, out var info)) continue;
                MapIpApiOnto(o, info, now);
                // Count only rows with usable data, so status='fail' rows stay eligible for retry.
                if (info.CountryCode != null || info.AsnNumber != null || info.AsName != null) enriched++;
            }
            await _db.SaveChangesAsync(ct);
        }

        await _db.SaveChangesAsync(ct);
        _log.LogInformation("Enrichment (ip-api): {Enriched}/{Total} IPs resolved", enriched, pending.Count);
        return enriched;
    }

    /// <summary>On-demand single-IP enrichment via the active provider. Null if unavailable.</summary>
    public async Task<Offender?> EnrichOneAsync(string ip, CancellationToken ct)
    {
        var o = await _db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
        if (o is null) return null;

        var now = DateTime.UtcNow;
        if (!await PopulateAsync(o, ip, now, ct)) return null;
        await _db.SaveChangesAsync(ct);
        return o;
    }

    /// <summary>Enrich an IP without persisting it (lookup-before-add flow). Returns a detached
    /// <see cref="Offender"/>, or null.</summary>
    public async Task<Offender?> EnrichPreviewAsync(string ip, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var o = new Offender
        {
            IpAddress = ip,
            Source = HarvestSource.Manual,
            Status = OffenderStatus.Watching,
            FirstSeenUtc = now,
            LastSeenUtc = now
        };
        var ok = await PopulateAsync(o, ip, now, ct);
        await _db.SaveChangesAsync(ct);   // o is detached; only a usage bump persists
        return ok ? o : null;
    }

    /// <summary>Enrichment core: fetch from the active provider, map onto o, no SaveChanges. False on no
    /// usable result; a private IP counts as success (marked "private").</summary>
    private async Task<bool> PopulateAsync(Offender o, string ip, DateTime now, CancellationToken ct)
    {
        if (!IsPublic(ip))
        {
            o.AsnName = "private";
            o.EnrichedAtUtc = now;
            return true;
        }

        if (await ResolveProviderAsync(ct) == "ipapi")
        {
            var map = await _ipapi.LookupBatchAsync(new List<string> { ip }, ct);
            var hit = map is not null && map.TryGetValue(ip, out var info);
            if (hit) MapIpApiOnto(o, map![ip], now);
            return hit;
        }

        // AbuseIPDB reputation (single lookup) + ip-api geo overlay.
        bool repHit = false;
        if (await _abuse.ConfiguredAsync(ct))
        {
            var r = await _abuse.CheckAsync(ip, ct);
            if (r is not null)
            {
                var (dailyKey, monthlyKey) = UsageKeys(now);
                await BumpUsageAsync(dailyKey, monthlyKey, 1, ct);
                MapAbuseOnto(o, r, now);
                repHit = true;
            }
        }

        bool geoHit = false;
        try
        {
            var geo = await _ipapi.LookupBatchAsync(new List<string> { ip }, ct);
            if (geo is not null && geo.TryGetValue(ip, out var g)) { MapGeoOnto(o, g, now); geoHit = true; }
        }
        catch { /* ip-api best-effort */ }

        return repHit || geoHit;
    }

    /// <summary>Newest-first offenders needing enrichment (both provider paths).</summary>
    /// <param name="highValueOnly">When true (budgeted reputation pass), restrict to IPs worth paying
    /// for — Blocked/PendingReview/watched or >= ReputationMinFailures — worst first. ip-api passes false.</param>
    private async Task<List<Offender>> PendingAsync(int max, int recheckAfterHours, CancellationToken ct,
        bool highValueOnly = false)
    {
        var recheckCutoff = recheckAfterHours > 0
            ? DateTime.UtcNow.AddHours(-recheckAfterHours) : (DateTime?)null;
        var q = _db.Offenders
            .Where(o => o.EnrichedAtUtc == null
                || (recheckCutoff != null && o.AsnNumber == null && o.AsnName == null
                    && o.EnrichedAtUtc < recheckCutoff));

        if (highValueOnly)
        {
            var minFails = await ResolveReputationMinFailuresAsync(ct);
            q = q.Where(o => o.Status == OffenderStatus.Blocked
                || o.Status == OffenderStatus.PendingReview
                || o.IsWatched
                || o.TotalFailures >= minFails);
            // Worst offenders first so the budget lands on the heaviest attackers.
            return await q.OrderByDescending(o => o.TotalFailures).ThenByDescending(o => o.LastSeenUtc)
                .Take(max).ToListAsync(ct);
        }

        return await q.OrderByDescending(o => o.LastSeenUtc).Take(max).ToListAsync(ct);
    }

    /// <summary>Today's reputation budget usage for the Admin status display.</summary>
    public async Task<(int usedToday, int usedMonth, int dailyCap, int monthlyCap)> UsageAsync(CancellationToken ct)
    {
        var (dailyKey, monthlyKey) = UsageKeys(DateTime.UtcNow);
        var dailyCap = await ResolveDailyCapAsync(ct);
        return (await GetUsageAsync(dailyKey, ct), await GetUsageAsync(monthlyKey, ct),
                dailyCap, dailyCap * 31);
    }

    /// <summary>Rate-limit/quota state for the active provider. ip-api is never blocked; AbuseIPDB is blocked
    /// once the daily cap is spent.</summary>
    public async Task<QuotaStatus> QuotaStatusAsync(CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var dailyReset = DateTime.SpecifyKind(now.Date.AddDays(1), DateTimeKind.Utc);   // next UTC midnight
        var monthlyReset = new DateTime(now.Year, now.Month, 1, 0, 0, 0, DateTimeKind.Utc).AddMonths(1);

        if (await ResolveProviderAsync(ct) == "ipapi")
            return new QuotaStatus("ipapi", Configured: true, Enabled: true, 0, 0, 0, 0,
                CooldownUntilUtc: null, dailyReset, monthlyReset,
                Blocked: false, AvailableAtUtc: null, Reason: "ip-api — free, no daily quota",
                LookupBlocked: false, LookupAvailableAtUtc: null, LookupReason: null);

        var configured = await _abuse.ConfiguredAsync(ct);
        var (usedToday, usedMonth, dailyCap, monthlyCap) = await UsageAsync(ct);

        bool blocked = false; DateTime? availableAt = null; string? reason = null;
        if (!configured) reason = "not configured";
        else if (usedToday >= dailyCap) { blocked = true; availableAt = dailyReset; reason = "daily quota reached"; }

        // Single lookup is blocked only when not configured or the daily cap is spent.
        bool lookupBlocked = false; DateTime? lookupAt = null; string? lookupReason = null;
        if (!configured) lookupReason = "AbuseIPDB not configured";
        else if (usedToday >= dailyCap) { lookupBlocked = true; lookupAt = dailyReset; lookupReason = "daily quota reached"; }

        return new QuotaStatus("abuseipdb", configured, configured, usedToday, dailyCap, usedMonth, monthlyCap,
            null, dailyReset, monthlyReset, blocked, availableAt, reason,
            lookupBlocked, lookupAt, lookupReason);
    }

    /// <summary>Map an AbuseIPDB reputation result onto the offender.</summary>
    private void MapAbuseOnto(Offender o, AbuseIpdbResult r, DateTime now)
    {
        o.EnrichedAtUtc = now;
        o.AbuseConfidence = r.Confidence;
        o.FraudScore = r.Confidence;
        o.SourcesHit = r.TotalReports > 0 ? 1 : 0;
        // 50 = AbuseIPDB "likely abusive". Only ever set flags true, never clear a provider flag.
        if (r.Confidence >= 50)
        {
            o.RecentAbuse = true;
            if (string.IsNullOrWhiteSpace(o.Classification)) o.Classification = "abusive (AbuseIPDB)";
        }
        if (!string.IsNullOrWhiteSpace(r.Usage)) o.ConnectionType = r.Usage;
        if (!string.IsNullOrWhiteSpace(r.Isp)) o.Isp = r.Isp;
        if (r.IsTor) { o.IsTor = true; o.IsAnonymizer = true; o.AnonymizerKind = "Tor exit"; }
        else if (r.Usage?.Contains("VPN", StringComparison.OrdinalIgnoreCase) == true && o.AnonymizerKind == null)
        { o.IsAnonymizer = true; o.AnonymizerKind = "VPN"; }
        o.RiskScore = RiskScorer.Score(o);
    }

    /// <summary>Map an ip-api geo/ASN result onto the offender. No reputation signals.</summary>
    private void MapGeoOnto(Offender o, IpApiInfo g, DateTime now)
    {
        o.EnrichedAtUtc = now;
        o.CountryCode = g.CountryCode ?? o.CountryCode;
        o.Region = g.Region;
        o.City = g.City;
        o.Isp = g.Isp;
        o.AsnNumber = g.AsnNumber ?? o.AsnNumber;
        o.AsnName = g.AsName ?? o.AsnName;
        o.Asn = g.AsnNumber is not null ? $"{g.AsnNumber} {g.AsName}".Trim() : o.Asn;
        if (!string.IsNullOrWhiteSpace(g.Reverse)) o.Hostname = g.Reverse;
        // Positive signal only; never infer "Residential" from absent ip-api flags.
        if (g.Hosting) o.ConnectionType = "Data Center";
        else if (g.Mobile) o.ConnectionType = "Mobile";
        else if (g.Proxy) o.ConnectionType = "Proxy";
        o.IsMobile = g.Mobile;
        o.IsProxy = o.IsProxy || g.Proxy;

        if (o.IsTor) { o.IsAnonymizer = true; o.AnonymizerKind = "Tor exit"; }
        else if (o.IsVpn) { o.IsAnonymizer = true; o.AnonymizerKind = "VPN"; }
        else if (o.IsProxy) { o.IsAnonymizer = true; o.AnonymizerKind = "Proxy"; }

        o.RiskScore = RiskScorer.Score(o);
    }

    /// <summary>Map an ip-api result. No fraud/VPN/Tor/bot signals; those fields keep prior values.</summary>
    private void MapIpApiOnto(Offender o, IpApiInfo r, DateTime now)
    {
        // status='fail' rows are all-null; only stamp EnrichedAtUtc with usable data so failures stay retryable.
        bool hasData = r.CountryCode != null || r.AsnNumber != null || r.AsName != null;
        if (!hasData) return;

        o.EnrichedAtUtc = now;
        o.CountryCode = r.CountryCode ?? o.CountryCode;
        o.Region = r.Region;
        o.City = r.City;
        o.Isp = r.Isp;
        o.AsnName = r.AsName ?? o.AsnName;
        o.AsnNumber = r.AsnNumber ?? o.AsnNumber;
        o.Asn = r.AsnNumber is not null ? $"{r.AsnNumber} {r.AsName}".Trim() : o.Asn;
        if (!string.IsNullOrWhiteSpace(r.Reverse)) o.Hostname = r.Reverse;
        // Positive signal only; never infer "Residential" from absent flags.
        if (r.Hosting) o.ConnectionType = "Data Center";
        else if (r.Mobile) o.ConnectionType = "Mobile";
        else if (r.Proxy) o.ConnectionType = "Proxy";
        o.IsProxy = r.Proxy;
        o.IsMobile = r.Mobile;
        if (r.Proxy && !o.IsTor && !o.IsVpn)
        {
            o.IsAnonymizer = true;
            o.AnonymizerKind ??= "Proxy";
        }
        o.RiskScore = RiskScorer.Score(o);
    }

    /// <summary>Reputation threshold: AppSetting "Enrichment.ReputationMinFailures" overrides config. 0 = enrich all.</summary>
    public async Task<int> ResolveReputationMinFailuresAsync(CancellationToken ct)
    {
        var s = await _db.Settings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Key == "Enrichment.ReputationMinFailures", ct);
        if (!string.IsNullOrWhiteSpace(s?.Value) && int.TryParse(s!.Value, out var v))
            return Math.Max(0, v);
        return 10;
    }

    /// <summary>Daily ceiling: AppSetting "AbuseIpdb.DailyCap" overrides config. Throttles the background pass
    /// only; on-demand lookups bypass it.</summary>
    public async Task<int> ResolveDailyCapAsync(CancellationToken ct)
    {
        var s = await _db.Settings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Key == "AbuseIpdb.DailyCap", ct);
        if (!string.IsNullOrWhiteSpace(s?.Value) && int.TryParse(s!.Value, out var v))
            return Math.Max(0, v);
        return Math.Max(0, _opt.DailyCap);
    }

    /// <summary>Active provider: AppSetting "Enrichment.Provider" overrides config; "abuseipdb" or "ipapi".</summary>
    private async Task<string> ResolveProviderAsync(CancellationToken ct)
    {
        var s = await _db.Settings.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Key == "Enrichment.Provider", ct);
        var p = (string.IsNullOrWhiteSpace(s?.Value) ? _enrich.Provider : s!.Value!)
            .Trim().ToLowerInvariant();
        return p is "ipapi" or "ip-api" ? "ipapi" : "abuseipdb";
    }

    private static IEnumerable<List<T>> Chunk<T>(List<T> src, int size)
    {
        for (int i = 0; i < src.Count; i += size)
            yield return src.GetRange(i, Math.Min(size, src.Count - i));
    }

    private static (string daily, string monthly) UsageKeys(DateTime utc) =>
        ($"AbuseIpdb.Usage.{utc:yyyyMMdd}", $"AbuseIpdb.Usage.{utc:yyyyMM}");

    private async Task<int> GetUsageAsync(string key, CancellationToken ct)
    {
        var s = await _db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Key == key, ct);
        return int.TryParse(s?.Value, out var n) ? n : 0;
    }

    private async Task BumpUsageAsync(string dailyKey, string monthlyKey, int by, CancellationToken ct)
    {
        if (by <= 0) return;
        foreach (var key in new[] { dailyKey, monthlyKey })
        {
            var s = await _db.Settings.FirstOrDefaultAsync(x => x.Key == key, ct);
            if (s is null) _db.Settings.Add(new AppSetting { Key = key, Value = by.ToString() });
            else s.Value = ((int.TryParse(s.Value, out var n) ? n : 0) + by).ToString();
        }
    }

    // Use the canonical SSRF gate (covers IPv6 private/link-local/ULA + IPv4-mapped IPv6) instead of a
    // hand-rolled IPv4-only check that treated all IPv6 as public.
    private static bool IsPublic(string ip) =>
        IPAddress.TryParse(ip, out var a) && !VpnSentinel.IpUtil.IsPrivateOrReserved(a);
}
