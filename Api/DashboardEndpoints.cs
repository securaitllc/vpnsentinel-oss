using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;

namespace VpnSentinel.Api;

/// <summary>JSON endpoints backing the dashboard UI; time-filterable via range token or from/to.</summary>
public static class DashboardEndpoints
{
    public static void MapDashboard(this IEndpointRouteBuilder app)
    {
        var grp = app.MapGroup("").RequireAuthorization();

        grp.MapGet("/api/stats", async (string? range, string? from, string? to,
            IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            await EndpointCache.JsonAsync(cache, $"stats|{Esc(range)}|{Esc(from)}|{Esc(to)}|{TimeBucket(from, to)}", async () =>
        {
            var (f, _) = Ranges.Resolve(range, from, to);
            var q = db.Offenders.AsNoTracking().Where(o => f == null || o.LastSeenUtc >= f);
            var all = db.Offenders.AsNoTracking();   // all-time, for the "of N total" hint
            return new
            {
                range = range ?? "custom",
                total = await q.CountAsync(ct),
                watching = await q.CountAsync(o => o.Status == OffenderStatus.Watching, ct),
                blocked = await q.CountAsync(o => o.Status == OffenderStatus.Blocked, ct),
                pendingReview = await q.CountAsync(o => o.Status == OffenderStatus.PendingReview, ct),
                cleared = await q.CountAsync(o => o.Status == OffenderStatus.Cleared, ct),
                activeBlocks = await db.IpBlocks.CountAsync(
                    b => (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)
                         && b.ExpiresAtUtc > DateTime.UtcNow, ct),
                allowlisted = await db.Allowlist.CountAsync(ct),   // whitelist entries (not time-scoped)
                failedLogins = await db.LoginFailures.CountAsync(x => f == null || x.TimestampUtc >= f, ct),  // SSL-VPN failures in the window
                highRisk = await q.CountAsync(o => o.RiskScore >= 70, ct),   // offenders worth attention (range-scoped)
                new24h = await all.CountAsync(o => o.FirstSeenUtc >= DateTime.UtcNow.AddDays(-1), ct),  // first seen in the last 24h (fixed window)
                all = new
                {
                    total = await all.CountAsync(ct),
                    watching = await all.CountAsync(o => o.Status == OffenderStatus.Watching, ct),
                    blocked = await all.CountAsync(o => o.Status == OffenderStatus.Blocked, ct),
                    pendingReview = await all.CountAsync(o => o.Status == OffenderStatus.PendingReview, ct),
                    cleared = await all.CountAsync(o => o.Status == OffenderStatus.Cleared, ct),
                }
            };
        }));

        grp.MapGet("/api/offenders", async (
            string? range, string? from, string? to, string? asn, string? cc, string? isp, string? firewall,
            string? status, bool? watched, int? minRisk, int? newHours, int? minFailures, string? sort, int? limit,
            SentinelDbContext db, CancellationToken ct) =>
        {
            var (f, _) = Ranges.Resolve(range, from, to);
            var q = db.Offenders.AsNoTracking().Where(o => f == null || o.LastSeenUtc >= f);

            if (!string.IsNullOrWhiteSpace(asn)) q = q.Where(o => o.AsnNumber == asn);
            if (!string.IsNullOrWhiteSpace(cc)) q = q.Where(o => o.CountryCode == cc);
            if (!string.IsNullOrWhiteSpace(isp)) q = q.Where(o => (o.Isp ?? o.AsnName) == isp);
            if (!string.IsNullOrWhiteSpace(firewall)) q = q.Where(o => o.Firewalls != null && o.Firewalls.Contains(firewall));
            if (watched == true) q = q.Where(o => o.IsWatched);
            if (!string.IsNullOrWhiteSpace(status) &&
                Enum.TryParse<OffenderStatus>(status, true, out var st))
                q = q.Where(o => o.Status == st);
            // High-risk card drill: offenders at/above a risk threshold.
            if (minRisk is > 0) q = q.Where(o => o.RiskScore >= minRisk);
            // "Latest offenders" feed: exclude threat-feed CIDR imports (0 failures) so the newest
            // REAL observed attackers surface instead of bulk feed rows.
            if (minFailures is > 0) q = q.Where(o => o.TotalFailures >= minFailures);
            // New-in-window drill (e.g. New 24h card): first seen within the last N hours.
            if (newHours is > 0)
            {
                var since = DateTime.UtcNow.AddHours(-newHours.Value);
                q = q.Where(o => o.FirstSeenUtc >= since);
            }

            // sort=recent → newest offenders first (by first seen); default → risk then volume.
            var ordered = sort == "recent"
                ? q.OrderByDescending(o => o.FirstSeenUtc)
                : q.OrderByDescending(o => o.RiskScore).ThenByDescending(o => o.TotalFailures);

            var rows = await ordered
                .Take(limit is > 0 and <= 5000 ? limit.Value : 1000)
                .Select(o => new
                {
                    o.IpAddress, status = o.Status.ToString(), o.TotalFailures, o.DistinctDays,
                    o.CountryCode, asn = o.AsnNumber, asnName = o.AsnName, firewalls = o.Firewalls,
                    vpnProtocols = o.VpnProtocols,
                    riskScore = o.RiskScore, tags = o.Tags, isWatched = o.IsWatched,
                    isAnonymizer = o.IsAnonymizer, anonymizerKind = o.AnonymizerKind,
                    abuseConfidence = o.AbuseConfidence,
                    // Infra flags drive the IP icons.
                    isProxy = o.IsProxy, isVpn = o.IsVpn, isTor = o.IsTor,
                    recentAbuse = o.RecentAbuse, botStatus = o.BotStatus, isMobile = o.IsMobile,
                    firstSeen = o.FirstSeenUtc, lastSeen = o.LastSeenUtc
                })
                .ToListAsync(ct);
            return Results.Json(rows);
        });

        // Latest raw activity: most recent failed-login / SSL-VPN events (newest first). Optional
        // protocol (SslVpn / IPsec) and source (FortiAnalyzer / PortScan / …) filters. TimestampUtc is
        // indexed so this stays fast even over millions of rows. Each row joins its offender for
        // country / risk / status so the report row is clickable straight through to IP detail.
        grp.MapGet("/api/recent-events", async (
            string? protocol, string? source, int? limit, SentinelDbContext db, CancellationToken ct) =>
        {
            var take = limit is > 0 and <= 500 ? limit.Value : 100;
            var q = db.LoginFailures.AsNoTracking().AsQueryable();
            if (!string.IsNullOrWhiteSpace(protocol) &&
                Enum.TryParse<VpnProtocol>(protocol, true, out var proto))
                q = q.Where(x => x.Protocol == proto);
            if (!string.IsNullOrWhiteSpace(source) &&
                Enum.TryParse<HarvestSource>(source, true, out var src))
                q = q.Where(x => x.Source == src);

            var rows = await q.OrderByDescending(x => x.TimestampUtc).Take(take)
                .Join(db.Offenders, x => x.OffenderId, o => o.Id, (x, o) => new
                {
                    x.IpAddress, x.Username, x.TimestampUtc, x.Protocol, x.Source, x.FirewallName,
                    o.CountryCode, o.RiskScore, o.Status,
                    o.IsProxy, o.IsVpn, o.IsTor, o.RecentAbuse, o.BotStatus, o.IsMobile
                })
                .ToListAsync(ct);

            return Results.Json(rows.Select(r => new
            {
                ipAddress = r.IpAddress, username = r.Username, timestampUtc = r.TimestampUtc,
                protocol = r.Protocol.Label() ?? "Unknown", source = r.Source.ToString(),
                firewall = r.FirewallName, countryCode = r.CountryCode, riskScore = r.RiskScore,
                status = r.Status.ToString(),
                isProxy = r.IsProxy, isVpn = r.IsVpn, isTor = r.IsTor,
                recentAbuse = r.RecentAbuse, botStatus = r.BotStatus, isMobile = r.IsMobile
            }));
        });

        // IP lookup: whitelisted, actively blocked, and/or a tracked offender?
        grp.MapGet("/api/lookup", async (string? ip, SentinelDbContext db, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(ip) || !System.Net.IPAddress.TryParse(ip.Trim(), out _))
                return Results.BadRequest(new { error = "Enter a valid IP address." });
            ip = ip.Trim();

            var allow = await AllowlistMatcher.LoadAsync(db, ct);
            var allowMatch = allow.Match(ip);
            // The matched allowlist entry's reason/who/when (so a search shows WHY it's whitelisted).
            var allowEntry = allowMatch is null ? null : await db.Allowlist.AsNoTracking()
                .Where(a => a.IpOrCidr == allowMatch)
                .Select(a => new { a.Reason, a.AddedBy, a.AddedAtUtc })
                .FirstOrDefaultAsync(ct);

            var o = await db.Offenders.AsNoTracking().FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            object? offender = o is null ? null : new
            {
                o.IpAddress, status = o.Status.ToString(), o.RiskScore, o.CountryCode,
                asn = o.AsnNumber, asnName = o.AsnName, firewalls = o.Firewalls,
                o.TotalFailures, o.DistinctDays, lastSeen = o.LastSeenUtc
            };

            var now = DateTime.UtcNow;
            var block = o is null ? null : await db.IpBlocks.AsNoTracking()
                .Where(b => b.OffenderId == o.Id &&
                    (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended) && b.ExpiresAtUtc > now)
                .OrderByDescending(b => b.ExpiresAtUtc)
                .Select(b => new { b.ExpiresAtUtc, b.Reason, b.IsFastLane })
                .FirstOrDefaultAsync(ct);

            return Results.Json(new
            {
                ip,
                whitelisted = allowMatch != null,
                whitelistMatch = allowMatch,
                whitelistReason = allowEntry?.Reason,
                whitelistBy = allowEntry?.AddedBy,
                whitelistAtUtc = allowEntry?.AddedAtUtc,
                blacklisted = block != null,
                block,
                isOffender = o != null,
                offender
            });
        });

        // Free-text search for non-IP terms (country/ASN/firewall/username). IPs use /api/lookup.
        grp.MapGet("/api/search", async (string? q, SentinelDbContext db, CancellationToken ct) =>
        {
            var term = (q ?? "").Trim();
            if (term.Length < 2)
                return Results.Json(new { query = term, offenders = Array.Empty<object>(),
                    usernames = Array.Empty<object>(), note = "Enter at least 2 characters." });

            var t = term.ToLowerInvariant();
            var allowSubstring = term.Length >= 3;   // firewall + username matching needs >=3 chars

            // Fast path: trigram FTS over offenders (>=3 chars). Falls back to a scan if FTS is absent.
            List<int>? ftsIds = null;
            if (allowSubstring)
                try
                {
                    var match = "\"" + t.Replace("\"", "\"\"") + "\"";
                    ftsIds = await db.Database.SqlQueryRaw<int>(
                        "SELECT rowid AS Value FROM OffenderSearch WHERE OffenderSearch MATCH {0} LIMIT 1000", match)
                        .ToListAsync(ct);
                }
                catch { ftsIds = null; }

            var offQ = ftsIds != null
                ? db.Offenders.AsNoTracking().Where(o => ftsIds.Contains(o.Id))
                : db.Offenders.AsNoTracking().Where(o =>
                    o.IpAddress.ToLower().Contains(t) ||
                    (o.CountryCode != null && o.CountryCode.ToLower() == t) ||
                    (o.AsnNumber != null && o.AsnNumber.ToLower().Contains(t)) ||
                    (o.AsnName != null && o.AsnName.ToLower().Contains(t)) ||
                    (allowSubstring && o.Isp != null && o.Isp.ToLower().Contains(t)) ||
                    (allowSubstring && o.Firewalls != null && o.Firewalls.ToLower().Contains(t)));

            var offenders = await offQ
                .OrderByDescending(o => o.RiskScore).ThenByDescending(o => o.TotalFailures)
                .Take(200)
                .Select(o => new
                {
                    o.IpAddress, status = o.Status.ToString(), o.CountryCode,
                    asn = o.AsnNumber, asnName = o.AsnName, isp = o.Isp, firewalls = o.Firewalls,
                    vpnProtocols = o.VpnProtocols,
                    o.TotalFailures, riskScore = o.RiskScore, lastSeen = o.LastSeenUtc,
                    isProxy = o.IsProxy, isVpn = o.IsVpn, isTor = o.IsTor,
                    recentAbuse = o.RecentAbuse, botStatus = o.BotStatus, isMobile = o.IsMobile
                })
                .ToListAsync(ct);

            // Username search: hit the small UsernameDict (fast LIKE) for matches, then aggregate just those
            // via the Username index — instead of a Contains() scan over every LoginFailure row.
            List<string>? dictNames = null;
            if (allowSubstring)
                try
                {
                    var like = "%" + t.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%";
                    dictNames = await db.Database.SqlQueryRaw<string>(
                        "SELECT name AS Value FROM UsernameDict WHERE name LIKE {0} ESCAPE '\\' LIMIT 200", like)
                        .ToListAsync(ct);
                }
                catch { dictNames = null; }

            var usernamesQ = !allowSubstring ? null
                : dictNames != null
                    ? db.LoginFailures.AsNoTracking().Where(f => dictNames.Contains(f.Username))
                    : db.LoginFailures.AsNoTracking().Where(f => f.Username != null && f.Username.ToLower().Contains(t));

            var usernames = usernamesQ == null ? new()
                : await usernamesQ
                    .GroupBy(f => f.Username)
                    .Select(g => new
                    {
                        username = g.Key,
                        attempts = g.Count(),
                        distinctIps = g.Select(x => x.IpAddress).Distinct().Count()
                    })
                    .OrderByDescending(x => x.attempts).Take(50).ToListAsync(ct);

            return Results.Json(new { query = term, offenders, usernames });
        });

        grp.MapGet("/api/asns", async (string? range, string? from, string? to,
            IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            await EndpointCache.JsonAsync(cache, $"asns|{Esc(range)}|{Esc(from)}|{Esc(to)}|{TimeBucket(from, to)}", async () =>
        {
            var (f, _) = Ranges.Resolve(range, from, to);
            return await db.Offenders.AsNoTracking()
                .Where(o => (f == null || o.LastSeenUtc >= f) && o.AsnNumber != null)
                .GroupBy(o => new { o.AsnNumber, o.AsnName })
                .Select(g => new
                {
                    asn = g.Key.AsnNumber, asnName = g.Key.AsnName,
                    ips = g.Count(), failures = g.Sum(o => o.TotalFailures)
                })
                .OrderByDescending(x => x.failures).Take(50)
                .ToListAsync(ct);
        }));

        grp.MapGet("/api/countries", async (string? range, string? from, string? to,
            IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            await EndpointCache.JsonAsync(cache, $"cc|{Esc(range)}|{Esc(from)}|{Esc(to)}|{TimeBucket(from, to)}", async () =>
        {
            // Aggregate failures per offender in SQL, roll up to country in memory. Avoids a
            // COUNT(DISTINCT IpAddress) full scan over the large failures table. One offender = one IP.
            var (f, t) = Ranges.Resolve(range, from, to);
            var perOffender = await db.LoginFailures.AsNoTracking()
                .Where(x => (f == null || x.TimestampUtc >= f) && x.TimestampUtc <= t)
                .GroupBy(x => x.OffenderId)
                .Select(g => new { oid = g.Key, failures = g.Count() })
                .ToListAsync(ct);
            var ccById = await db.Offenders.AsNoTracking()
                .Where(o => o.CountryCode != null)
                .Select(o => new { o.Id, o.CountryCode })
                .ToDictionaryAsync(o => o.Id, o => o.CountryCode!, ct);

            var agg = new Dictionary<string, (long failures, int ips)>();
            foreach (var po in perOffender)
            {
                if (!ccById.TryGetValue(po.oid, out var cc)) continue;
                agg.TryGetValue(cc, out var cur);
                agg[cc] = (cur.failures + po.failures, cur.ips + 1);
            }
            var rows = agg
                .Select(kv => new { cc = kv.Key, ips = kv.Value.ips, failures = kv.Value.failures })
                .OrderByDescending(x => x.failures)
                .ToList();
            return rows;
        }));

        // Top ISPs by failures. Same pattern as /api/countries; falls back to AS org name.
        grp.MapGet("/api/isps", async (string? range, string? from, string? to,
            IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            await EndpointCache.JsonAsync(cache, $"isp|{Esc(range)}|{Esc(from)}|{Esc(to)}|{TimeBucket(from, to)}", async () =>
        {
            var (f, t) = Ranges.Resolve(range, from, to);
            var perOffender = await db.LoginFailures.AsNoTracking()
                .Where(x => (f == null || x.TimestampUtc >= f) && x.TimestampUtc <= t)
                .GroupBy(x => x.OffenderId)
                .Select(g => new { oid = g.Key, failures = g.Count() })
                .ToListAsync(ct);
            var ispById = (await db.Offenders.AsNoTracking()
                    .Select(o => new { o.Id, isp = o.Isp ?? o.AsnName })
                    .ToListAsync(ct))
                .Where(o => !string.IsNullOrEmpty(o.isp))
                .ToDictionary(o => o.Id, o => o.isp!);

            var agg = new Dictionary<string, (long failures, int ips)>();
            foreach (var po in perOffender)
            {
                if (!ispById.TryGetValue(po.oid, out var isp)) continue;
                agg.TryGetValue(isp, out var cur);
                agg[isp] = (cur.failures + po.failures, cur.ips + 1);
            }
            return agg
                .Select(kv => new { isp = kv.Key, ips = kv.Value.ips, failures = kv.Value.failures })
                .OrderByDescending(x => x.failures)
                .ToList();
        }));

        grp.MapGet("/api/timeseries", async (
            string? range, string? from, string? to, string? asn, string? status,
            IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            await EndpointCache.JsonAsync(cache, $"ts|{Esc(range)}|{Esc(from)}|{Esc(to)}|{Esc(asn)}|{Esc(status)}|{TimeBucket(from, to)}", async () =>
        {
            var (rf, rt) = Ranges.Resolve(range, from, to);
            var fromUtc = rf ?? DateTime.UtcNow.AddDays(-30);

            var fq = db.LoginFailures.AsNoTracking()
                .Where(x => x.TimestampUtc >= fromUtc && x.TimestampUtc <= rt);

            if (!string.IsNullOrWhiteSpace(asn) || !string.IsNullOrWhiteSpace(status))
            {
                var oq = db.Offenders.AsQueryable();
                if (!string.IsNullOrWhiteSpace(asn)) oq = oq.Where(o => o.AsnNumber == asn);
                if (!string.IsNullOrWhiteSpace(status) &&
                    Enum.TryParse<OffenderStatus>(status, true, out var st))
                    oq = oq.Where(o => o.Status == st);
                var ids = oq.Select(o => o.Id);
                fq = fq.Where(x => ids.Contains(x.OffenderId));
            }

            var bucket = BucketSize(fromUtc, rt);
            // Day+ buckets: group by DATE in SQL to avoid pulling every timestamp. Sub-day spans
            // are small, so the in-memory path is cheap.
            List<(DateTime t, int count)> raw;
            if (bucket >= TimeSpan.FromDays(1))
            {
                var daily = await fq.GroupBy(x => x.TimestampUtc.Date)
                    .Select(g => new { d = g.Key, c = g.Count() }).ToListAsync(ct);
                raw = daily.Select(x => (x.d, x.c)).ToList();
            }
            else
            {
                var stamps = await fq.Select(x => x.TimestampUtc).ToListAsync(ct);
                raw = stamps.Select(s => (s, 1)).ToList();
            }
            // Re-floor onto the bucket grid and zero-fill so the chart shows the full span.
            var byBucket = raw.GroupBy(x => Floor(x.t, bucket)).ToDictionary(g => g.Key, g => g.Sum(x => x.count));
            var points = new List<object>();
            for (var c = Floor(fromUtc, bucket); c <= rt; c = c.Add(bucket))
                points.Add(new { t = c, count = byBucket.TryGetValue(c, out var n) ? n : 0 });

            return (object)new { bucketMinutes = (int)bucket.TotalMinutes, points };
        }));

        // Which firewalls take the most failed-login hits.
        grp.MapGet("/api/firewalls", async (string? range, string? from, string? to, string? asn, string? status,
            IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            await EndpointCache.JsonAsync(cache, $"fw|{Esc(range)}|{Esc(from)}|{Esc(to)}|{Esc(asn)}|{Esc(status)}|{TimeBucket(from, to)}", async () =>
        {
            var (f, _) = Ranges.Resolve(range, from, to);
            var fq = db.LoginFailures.AsNoTracking().Where(x => f == null || x.TimestampUtc >= f);

            if (!string.IsNullOrWhiteSpace(asn) || !string.IsNullOrWhiteSpace(status))
            {
                var oq = db.Offenders.AsQueryable();
                if (!string.IsNullOrWhiteSpace(asn)) oq = oq.Where(o => o.AsnNumber == asn);
                if (!string.IsNullOrWhiteSpace(status) &&
                    Enum.TryParse<OffenderStatus>(status, true, out var st))
                    oq = oq.Where(o => o.Status == st);
                var ids = oq.Select(o => o.Id);
                fq = fq.Where(x => ids.Contains(x.OffenderId));
            }

            var rows = await fq
                .GroupBy(x => x.FirewallName)
                .Select(g => new
                {
                    firewall = g.Key,
                    attempts = g.Count(),
                    distinctIps = g.Select(x => x.IpAddress).Distinct().Count()
                })
                .OrderByDescending(x => x.attempts).Take(50)
                .ToListAsync(ct);

            return (object)rows.Select(r => new
            {
                firewall = string.IsNullOrEmpty(r.firewall) ? "unknown" : r.firewall,
                r.attempts, r.distinctIps
            }).ToList();
        }));
    }

    // Time-relative requests have a moving right edge; without this the trailing bucket froze for
    // the TTL. Append a coarse time bucket so the key rolls forward. Absolute ranges stay stable.
    // Escape cache-key parts so a stray '|' in a param can't collide two distinct requests.
    private static string Esc(string? s) => Uri.EscapeDataString(s ?? "");

    private static string TimeBucket(string? from, string? to)
    {
        if (!string.IsNullOrWhiteSpace(from) && !string.IsNullOrWhiteSpace(to)) return "";
        var ttlSecs = 35;
        var bucket = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / ttlSecs;
        return bucket.ToString();
    }

    private static TimeSpan BucketSize(DateTime from, DateTime to)
    {
        var span = to - from;
        if (span <= TimeSpan.FromMinutes(30)) return TimeSpan.FromMinutes(1);
        if (span <= TimeSpan.FromHours(2)) return TimeSpan.FromMinutes(5);
        if (span <= TimeSpan.FromHours(48)) return TimeSpan.FromHours(1);
        if (span <= TimeSpan.FromDays(31)) return TimeSpan.FromDays(1);
        return TimeSpan.FromDays(7);
    }

    private static DateTime Floor(DateTime t, TimeSpan size)
    {
        var ticks = t.Ticks - (t.Ticks % size.Ticks);
        return new DateTime(ticks, DateTimeKind.Utc);
    }
}
