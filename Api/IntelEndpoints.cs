using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using VpnSentinel.Data;

namespace VpnSentinel.Api;

/// <summary>Detection-intelligence endpoints: spike trends, username targeting, anomalies, audit.</summary>
public static class IntelEndpoints
{
    public static void MapIntel(this IEndpointRouteBuilder app)
    {
        var grp = app.MapGroup("/api").RequireAuthorization();

        // ASN + country spikes: current window vs previous equal window.
        grp.MapGet("/trends", async (string? range, IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            // Escape so a '|' in a value can't collide cache keys.
            await EndpointCache.JsonAsync(cache, $"trends|{Uri.EscapeDataString(range ?? "")}", async () =>
        {
            var now = DateTime.UtcNow;
            var span = WindowSpan(range);
            var curStart = now - span;
            var prevStart = now - span - span;

            // Aggregate both windows in SQL to avoid pulling raw failures into memory.
            var baseQ = db.LoginFailures.AsNoTracking()
                .Where(f => f.TimestampUtc >= prevStart)
                .Join(db.Offenders, f => f.OffenderId, o => o.Id,
                    (f, o) => new { f.TimestampUtc, o.AsnNumber, o.AsnName, o.CountryCode });

            var asnAgg = await baseQ.Where(x => x.AsnNumber != null)
                .GroupBy(x => new { x.AsnNumber, x.AsnName })
                .Select(g => new
                {
                    key = g.Key.AsnNumber!, label = g.Key.AsnName ?? "",
                    current = g.Count(r => r.TimestampUtc >= curStart),
                    previous = g.Count(r => r.TimestampUtc < curStart),
                }).ToListAsync(ct);

            var ccAgg = await baseQ.Where(x => x.CountryCode != null)
                .GroupBy(x => x.CountryCode)
                .Select(g => new
                {
                    key = g.Key!, label = g.Key!,
                    current = g.Count(r => r.TimestampUtc >= curStart),
                    previous = g.Count(r => r.TimestampUtc < curStart),
                }).ToListAsync(ct);

            List<object> Rank(IEnumerable<(string Key, string Label, int Cur, int Prev)> rows) =>
                rows.Select(x => new
                    {
                        key = x.Key, label = x.Label, current = x.Cur, previous = x.Prev,
                        deltaPct = x.Prev == 0 ? (x.Cur > 0 ? 100 : 0)
                                   : (int)Math.Round((x.Cur - x.Prev) * 100.0 / x.Prev),
                    })
                    .Where(x => x.current >= 3 && x.deltaPct >= 25)
                    .OrderByDescending(x => x.deltaPct).ThenByDescending(x => x.current)
                    .Take(12).Cast<object>().ToList();

            return (object)new
            {
                window = range ?? "7d",
                asns = Rank(asnAgg.Select(a => (a.key, a.label, a.current, a.previous))),
                countries = Rank(ccAgg.Select(a => (a.key, a.label, a.current, a.previous))),
            };
        }));

        // Username targeting (spray = one user hit by many distinct IPs). Optional asn/cc scope.
        grp.MapGet("/usernames", async (string? range, string? asn, string? cc, string? sort, int? limit,
            IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            // Escape so a '|' in a value can't collide cache keys.
            await EndpointCache.JsonAsync(cache, $"users|{Uri.EscapeDataString(range ?? "")}|{Uri.EscapeDataString(asn ?? "")}|{Uri.EscapeDataString(cc ?? "")}|{Uri.EscapeDataString(sort ?? "")}|{limit}", async () =>
        {
            var (f, _) = Ranges.Resolve(range, null, null);
            var fq = db.LoginFailures.AsNoTracking()
                .Where(x => (f == null || x.TimestampUtc >= f) && x.Username != null);

            if (!string.IsNullOrWhiteSpace(asn) || !string.IsNullOrWhiteSpace(cc))
            {
                var oq = db.Offenders.AsQueryable();
                if (!string.IsNullOrWhiteSpace(asn)) oq = oq.Where(o => o.AsnNumber == asn);
                if (!string.IsNullOrWhiteSpace(cc)) oq = oq.Where(o => o.CountryCode == cc);
                var ids = oq.Select(o => o.Id);
                fq = fq.Where(x => ids.Contains(x.OffenderId));
            }

            var grouped = fq
                .GroupBy(x => x.Username)
                .Select(g => new
                {
                    username = g.Key,
                    attempts = g.Count(),
                    distinctIps = g.Select(x => x.IpAddress).Distinct().Count(),
                    lastSeen = g.Max(x => x.TimestampUtc)
                });

            // sort=recent → most recently active accounts first (who's hammering us NOW);
            // default → widest spray (targeted by the most distinct IPs) then volume.
            var ordered = sort == "recent"
                ? grouped.OrderByDescending(x => x.lastSeen)
                : grouped.OrderByDescending(x => x.distinctIps).ThenByDescending(x => x.attempts);

            var rows = await ordered
                .Take(limit is > 0 and <= 500 ? limit.Value : 25).ToListAsync(ct);

            return (object)rows.Select(r => new { r.username, r.attempts, r.distinctIps,
                lastSeen = r.lastSeen, spray = r.distinctIps >= 5 }).ToList();
        }));

        // Drilldown for one account: which IPs, firewalls, countries hit it.
        grp.MapGet("/usernames/detail", async (string? u, string? range,
            SentinelDbContext db, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(u)) return Results.BadRequest(new { error = "username required" });
            var (f, _) = Ranges.Resolve(range, null, null);

            var fails = await db.LoginFailures.AsNoTracking()
                .Where(x => x.Username == u && (f == null || x.TimestampUtc >= f))
                .Join(db.Offenders, x => x.OffenderId, o => o.Id, (x, o) => new
                {
                    x.IpAddress, x.TimestampUtc, x.FirewallName, x.Source,
                    o.CountryCode, o.RiskScore, o.Status, o.AsnNumber, o.AsnName,
                    // Infra flags drive the IP icons.
                    o.IsProxy, o.IsVpn, o.IsTor, o.RecentAbuse, o.BotStatus, o.IsMobile,
                    o.IsAnonymizer, o.AnonymizerKind
                })
                .ToListAsync(ct);

            if (fails.Count == 0)
                return Results.Json(new { username = u, attempts = 0, distinctIps = 0, spray = false,
                    firstSeen = (DateTime?)null, lastSeen = (DateTime?)null,
                    ips = Array.Empty<object>(), firewalls = Array.Empty<object>(),
                    countries = Array.Empty<object>(), recent = Array.Empty<object>() });

            var ips = fails.GroupBy(x => x.IpAddress)
                .Select(g => new { ip = g.Key, attempts = g.Count(),
                    countryCode = g.First().CountryCode, riskScore = g.Max(x => x.RiskScore),
                    status = g.First().Status.ToString(), asn = g.First().AsnNumber, asnName = g.First().AsnName,
                    isProxy = g.First().IsProxy, isVpn = g.First().IsVpn, isTor = g.First().IsTor,
                    recentAbuse = g.First().RecentAbuse, botStatus = g.First().BotStatus, isMobile = g.First().IsMobile,
                    isAnonymizer = g.First().IsAnonymizer, anonymizerKind = g.First().AnonymizerKind })
                .OrderByDescending(x => x.attempts).ToList();
            var firewalls = fails.GroupBy(x => x.FirewallName ?? "unknown")
                .Select(g => new { firewall = g.Key, attempts = g.Count() })
                .OrderByDescending(x => x.attempts).ToList();
            var countries = fails.Where(x => x.CountryCode != null).GroupBy(x => x.CountryCode!)
                .Select(g => new { cc = g.Key, attempts = g.Count() })
                .OrderByDescending(x => x.attempts).ToList();
            var recent = fails.OrderByDescending(x => x.TimestampUtc).Take(20)
                .Select(x => new { timestampUtc = x.TimestampUtc, ipAddress = x.IpAddress,
                    firewallName = x.FirewallName, source = x.Source.ToString() }).ToList();

            return Results.Json(new
            {
                username = u, attempts = fails.Count, distinctIps = ips.Count, spray = ips.Count >= 5,
                firstSeen = fails.Min(x => x.TimestampUtc), lastSeen = fails.Max(x => x.TimestampUtc),
                ips, firewalls, countries, recent
            });
        });

        // Standalone targeted-accounts list (the "view all & export" surface). Optional username
        // substring filter (q) is the lever for picking real company accounts out of the spray
        // noise — the table holds 100k+ distinct usernames, so the unfiltered view is the top
        // most-sprayed and `q` finds a specific person. All-time (ignores the dashboard date filter).
        grp.MapGet("/usernames/full", async (string? q, int? limit, IMemoryCache cache, SentinelDbContext db, CancellationToken ct) =>
            await EndpointCache.JsonAsync(cache, $"usersfull|{Uri.EscapeDataString(q ?? "")}|{limit}", async () =>
                (object)await TargetedAccountsAsync(db, q, limit is > 0 and <= 500 ? limit.Value : 200, ct)));

        // Impossible travel: a username failing from >=2 countries.
        grp.MapGet("/anomalies", async (string? range, SentinelDbContext db, CancellationToken ct) =>
        {
            var (f, _) = Ranges.Resolve(range, null, null);
            var data = await db.LoginFailures.AsNoTracking()
                .Where(x => (f == null || x.TimestampUtc >= f) && x.Username != null)
                .Join(db.Offenders, x => x.OffenderId, o => o.Id,
                    (x, o) => new { x.Username, x.TimestampUtc, o.CountryCode })
                .Where(x => x.CountryCode != null)
                .ToListAsync(ct);

            var anomalies = data
                .GroupBy(x => x.Username)
                .Select(g => new
                {
                    username = g.Key,
                    countries = g.Select(x => x.CountryCode!).Distinct().OrderBy(c => c).ToList(),
                    attempts = g.Count()
                })
                .Where(x => x.countries.Count >= 2)
                .OrderByDescending(x => x.countries.Count).ThenByDescending(x => x.attempts)
                .Take(20).ToList();

            return Results.Json(anomalies);
        });

        // Audit log: who blocked/allowlisted/changed the feed, when.
        grp.MapGet("/audit", async (int? limit, string? from, string? to, SentinelDbContext db, CancellationToken ct) =>
        {
            // Optional datetime window (from/to accept "yyyy-MM-dd HH:mm"); null from = all time.
            var (f, t) = Ranges.Resolve(null, from, to);
            var q = db.FeedAudit.AsNoTracking()
                .Where(a => (f == null || a.TimestampUtc >= f) && a.TimestampUtc <= t);
            return Results.Json(await q
                .OrderByDescending(a => a.TimestampUtc)
                .Take(limit is > 0 and <= 2000 ? limit.Value : 300)
                .Select(a => new { a.TimestampUtc, action = a.Action.ToString(), a.IpAddress,
                    a.User, a.EntryCount, a.Detail })
                .ToListAsync(ct));
        });
    }

    public record AccountRow(string Username, int Attempts, int DistinctIps, int DistinctFirewalls,
        int DistinctCountries, bool Spray, string? TopIp, string? TopFirewall,
        DateTime FirstSeen, DateTime LastSeen);

    /// <summary>Most-targeted accounts with each account's top source IP + top firewall. Ordered by
    /// spray breadth (distinct IPs) then volume; optional username substring filter. Hard-capped at
    /// <paramref name="take"/> rows — top-IP/firewall are computed ONLY for that bounded subset, so
    /// the cost stays predictable even though the table holds 100k+ (mostly sprayed) usernames.
    /// All-time on purpose: real company accounts often show up rarely and a date filter would hide them.</summary>
    public static async Task<List<AccountRow>> TargetedAccountsAsync(
        SentinelDbContext db, string? q, int take, CancellationToken ct)
    {
        var fq = db.LoginFailures.AsNoTracking().Where(x => x.Username != null);
        if (!string.IsNullOrWhiteSpace(q))
        {
            var like = $"%{q.Trim()}%";
            fq = fq.Where(x => EF.Functions.Like(x.Username!, like));
        }

        // Base aggregates per username — pure SQL, never materializes raw rows.
        var baseRows = await fq
            .Join(db.Offenders, x => x.OffenderId, o => o.Id,
                (x, o) => new { x.Username, x.IpAddress, x.FirewallName, x.TimestampUtc, o.CountryCode })
            .GroupBy(x => x.Username!)
            .Select(g => new
            {
                username = g.Key,
                attempts = g.Count(),
                distinctIps = g.Select(x => x.IpAddress).Distinct().Count(),
                distinctFirewalls = g.Select(x => x.FirewallName).Distinct().Count(),
                distinctCountries = g.Select(x => x.CountryCode).Distinct().Count(),  // COUNT(DISTINCT) ignores NULLs
                firstSeen = g.Min(x => x.TimestampUtc),
                lastSeen = g.Max(x => x.TimestampUtc),
            })
            .OrderByDescending(x => x.distinctIps).ThenByDescending(x => x.attempts)
            .Take(take)
            .ToListAsync(ct);

        if (baseRows.Count == 0) return new List<AccountRow>();
        var names = baseRows.Select(b => b.username).ToList();
        var sub = fq.Where(x => names.Contains(x.Username));

        // Top source IP per displayed account (reduce per-IP counts to the single busiest IP).
        var topIp = (await sub
            .GroupBy(x => new { x.Username, x.IpAddress })
            .Select(g => new { g.Key.Username, g.Key.IpAddress, c = g.Count() })
            .ToListAsync(ct))
            .GroupBy(x => x.Username!)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.c).First().IpAddress);

        // Top firewall per displayed account (few distinct firewalls, so this stays tiny).
        var topFw = (await sub.Where(x => x.FirewallName != null)
            .GroupBy(x => new { x.Username, x.FirewallName })
            .Select(g => new { g.Key.Username, g.Key.FirewallName, c = g.Count() })
            .ToListAsync(ct))
            .GroupBy(x => x.Username!)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.c).First().FirewallName);

        return baseRows.Select(b => new AccountRow(
            b.username, b.attempts, b.distinctIps, b.distinctFirewalls, b.distinctCountries,
            b.distinctIps >= 5,
            topIp.GetValueOrDefault(b.username),
            topFw.GetValueOrDefault(b.username),
            b.firstSeen, b.lastSeen)).ToList();
    }

    private static TimeSpan WindowSpan(string? range) => range?.ToLowerInvariant() switch
    {
        "5m" => TimeSpan.FromMinutes(5),
        "15m" => TimeSpan.FromMinutes(15),
        "30m" => TimeSpan.FromMinutes(30),
        "1h" => TimeSpan.FromHours(1),
        "8h" => TimeSpan.FromHours(8),
        "12h" => TimeSpan.FromHours(12),
        "24h" or "day" => TimeSpan.FromDays(1),
        "7d" or "week" => TimeSpan.FromDays(7),
        "30d" or "month" => TimeSpan.FromDays(30),
        "1y" or "year" => TimeSpan.FromDays(365),
        _ => TimeSpan.FromDays(7),
    };
}
