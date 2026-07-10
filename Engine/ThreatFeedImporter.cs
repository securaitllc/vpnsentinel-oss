using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Feed;
using VpnSentinel.Intel;

namespace VpnSentinel.Engine;

/// <summary>Imports one public threat feed: fetch → parse unique IPs → block (skip allowlisted/already
/// blocked) → free-bulk enrich the new ones. Reused by the worker (scheduled) and the "run now" endpoint.</summary>
public static class ThreatFeedImporter
{
    public record Result(int Imported, int Total, int Skipped, bool Reachable, string? Error,
        int Domains = 0, int DomainsAdded = 0, string Action = "block");

    public static async Task<Result> ImportAsync(IServiceProvider sp, ThreatFeed feed, int maxPerRun, CancellationToken ct, string? actor = null)
    {
        var db = sp.GetRequiredService<SentinelDbContext>();
        var now = DateTime.UtcNow;
        var action = string.Equals(feed.Action, "allow", StringComparison.OrdinalIgnoreCase) ? "allow" : "block";

        var (ips, domains, total, error) = await FetchEntriesAsync(sp, feed.Url, maxPerRun, ct);
        if (error is not null) return new Result(0, 0, 0, false, error, Action: action);

        if (action == "allow")
            return await ImportAllowAsync(db, feed, ips, domains, total, actor, now, ct);

        // ── Block: IPs/CIDRs → blocklist; domains are detected but skipped (domain blocking is off). ──
        var months = sp.GetRequiredService<IOptions<SentinelOptions>>().Value.BlockPolicy.BlockDurationMonths;
        var allow = (await db.Allowlist.AsNoTracking().Select(a => a.IpOrCidr).ToListAsync(ct))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var candidates = ips.Where(ip => !allow.Contains(ip)).ToList();

        // Attribute the block to the admin who triggered a manual run; the scheduled worker passes no actor.
        var reason = BlockReason(feed.Name, actor);
        var blockedNow = new List<string>();
        const int batch = 500;
        for (int i = 0; i < candidates.Count; i += batch)
        {
            ct.ThrowIfCancellationRequested();
            var slice = candidates.GetRange(i, Math.Min(batch, candidates.Count - i));

            // Phase 1: upsert offenders (assigns Ids on save).
            var existing = await db.Offenders.Where(o => slice.Contains(o.IpAddress))
                .ToDictionaryAsync(o => o.IpAddress, StringComparer.OrdinalIgnoreCase, ct);
            foreach (var ip in slice)
            {
                if (!existing.TryGetValue(ip, out var o))
                {
                    o = new Offender { IpAddress = ip, FirstSeenUtc = now, LastSeenUtc = now,
                        Status = OffenderStatus.Blocked, Tags = "threat-feed" };
                    db.Offenders.Add(o); existing[ip] = o;
                }
                else if (o.Status != OffenderStatus.Allowlisted)
                {
                    o.Status = OffenderStatus.Blocked;
                    o.Tags = MergeTag(o.Tags, "threat-feed");
                }
            }
            await db.SaveChangesAsync(ct);

            // Phase 2: block those not already actively blocked (dedup).
            var ids = existing.Where(kv => kv.Value.Status != OffenderStatus.Allowlisted).Select(kv => kv.Value.Id).ToList();
            var active = (await db.IpBlocks.Where(b => ids.Contains(b.OffenderId) &&
                    (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
                .Select(b => b.OffenderId).ToListAsync(ct)).ToHashSet();
            foreach (var ip in slice)
            {
                if (!existing.TryGetValue(ip, out var o) || o.Status == OffenderStatus.Allowlisted) continue;
                if (active.Contains(o.Id)) continue;   // already blocked — no duplicate
                db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = ip, BlockedAtUtc = now,
                    ExpiresAtUtc = now.AddMonths(months), Status = BlockStatus.Active, Reason = reason });
                blockedNow.Add(ip);
            }
            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
        }

        if (blockedNow.Count > 0)
        {
            await sp.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);
            // Same free-bulk enrichment as the IP-list import (ip-api geo/ASN/ISP). Single IPs only —
            // a CIDR range isn't a host ip-api can resolve, so skip those (they still block fine).
            var enrichIps = blockedNow.Where(s => !s.Contains('/')).ToList();
            if (enrichIps.Count > 0)
                try { await sp.GetRequiredService<IpEnrichmentService>().EnrichListFreeAsync(enrichIps, ct); }
                catch (Exception) { /* enrichment is best-effort; the blocks are already in place */ }
        }
        // Total = all entries in the feed; Imported = newly blocked; Skipped = already-blocked/allowlisted.
        // Domains = how many domains the feed carried (skipped — domain blocking is off).
        return new Result(blockedNow.Count, total, ips.Count - blockedNow.Count, true, null,
            Domains: domains.Count, DomainsAdded: 0, Action: "block");
    }

    // Allow: IPs/CIDRs → IP allowlist. Domains carried by the feed are skipped (no domain lists in this edition).
    private static async Task<Result> ImportAllowAsync(SentinelDbContext db, ThreatFeed feed,
        HashSet<string> ips, HashSet<string> domains, int total, string? actor, DateTime now, CancellationToken ct)
    {
        var by = string.IsNullOrWhiteSpace(actor) ? "threat-feed" : actor!;
        var reason = string.IsNullOrWhiteSpace(actor) ? $"threat-feed: {feed.Name}" : $"threat-feed: {feed.Name} (added by {actor})";

        var existingIp = (await db.Allowlist.AsNoTracking().Select(a => a.IpOrCidr).ToListAsync(ct))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        int ipsAdded = 0;
        foreach (var ip in ips)
            if (existingIp.Add(ip)) { db.Allowlist.Add(new AllowlistEntry { IpOrCidr = ip, Reason = reason, AddedBy = by, AddedAtUtc = now }); ipsAdded++; }

        await db.SaveChangesAsync(ct);
        // IP allowlist feed (/feed/allowlist-ip.txt) is served live from the DB — no file write.
        // Domains carried by the feed are skipped: domain allow/blocklists aren't part of this edition.
        return new Result(ipsAdded, total, (ips.Count - ipsAdded) + domains.Count, true, null,
            Domains: domains.Count, DomainsAdded: 0, Action: "allow");
    }

    /// <summary>Fetch + classify every entry: IPs/CIDRs and domains, deduped. Same tolerant line handling as
    /// FetchIpsAsync (plain lists, inline comments, JSON-lines), but a token that isn't an IP/CIDR is tried as
    /// a domain. Caps the combined count at maxPerRun.</summary>
    public static async Task<(HashSet<string> Ips, HashSet<string> Domains, int Total, string? Error)> FetchEntriesAsync(
        IServiceProvider sp, string url, int maxPerRun, CancellationToken ct)
    {
        var http = sp.GetRequiredService<IHttpClientFactory>().CreateClient("ThreatFeedImport");
        http.Timeout = TimeSpan.FromSeconds(30);
        url = NormalizeUrl(url);
        if (!await VpnSentinel.IpUtil.IsSafePublicHttpUrlAsync(url, ct))
            return (new(StringComparer.OrdinalIgnoreCase), new(StringComparer.OrdinalIgnoreCase), 0,
                "Refused: feed URL must be a public http(s) address.");
        string text;
        try { text = await http.GetStringAsync(url, ct); }
        catch (Exception ex) { return (new(StringComparer.OrdinalIgnoreCase), new(StringComparer.OrdinalIgnoreCase), 0, ex.Message); }

        var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int total = 0;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#' || line[0] == ';' || line.StartsWith("//")) continue;
            var token = line[0] == '{' ? ExtractJsonEntry(line)
                                       : line.Split(new[] { ' ', '\t', ';', ',' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            var (kind, val) = ClassifyEntry(token);
            if (kind == "ip") { total++; ips.Add(val!); }
            else if (kind == "domain") { total++; domains.Add(val!); }
            if (ips.Count + domains.Count >= maxPerRun) break;
        }
        return (ips, domains, total, null);
    }

    /// <summary>Classify a feed token: an IP/CIDR ("ip"), a domain ("domain"), or neither ("none"). Pure +
    /// deterministic so the detection is unit-testable without a network fetch.</summary>
    public static (string Kind, string? Value) ClassifyEntry(string? token)
    {
        var ip = NormalizeEntry(token);
        if (ip is not null) return ("ip", ip);
        var dom = NormalizeDomain(token);
        return dom is not null ? ("domain", dom) : ("none", null);
    }

    /// <summary>Validate/normalize a token as a domain (or wildcard "*.example.com"). Strips scheme/port/path.
    /// Null if it is not a plausible domain.</summary>
    private static string? NormalizeDomain(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        var s = token.Trim().Trim('"', ',', '\'').ToLowerInvariant().TrimEnd('.');
        if (s.Contains("://")) s = s.Split("://", 2)[1];
        s = s.Split('/', 2)[0].Split(':', 2)[0];
        var bare = s.StartsWith("*.") ? s[2..] : s;
        if (bare.Length is 0 or > 253 || !bare.Contains('.')) return null;
        return Regex.IsMatch(bare, @"^(?=.{1,253}$)([a-z0-9](-?[a-z0-9])*\.)+[a-z]{2,63}$") ? s : null;
    }

    /// <summary>Block reason for a threat-feed import. A manual run records the operator so the IP detail
    /// shows who added it; the scheduled worker passes no actor and stays anonymous.</summary>
    public static string BlockReason(string feedName, string? actor) =>
        string.IsNullOrWhiteSpace(actor)
            ? $"threat-feed: {feedName}"
            : $"threat-feed: {feedName} (run by {actor})";

    /// <summary>GitHub web ("/blob/") URLs serve HTML, not the file. Rewrite to raw.githubusercontent.com.</summary>
    public static string NormalizeUrl(string url)
    {
        var m = Regex.Match(url.Trim(), @"^https?://github\.com/([^/]+/[^/]+)/blob/(.+)$", RegexOptions.IgnoreCase);
        return m.Success ? $"https://raw.githubusercontent.com/{m.Groups[1].Value}/{m.Groups[2].Value}" : url.Trim();
    }

    /// <summary>Dry-run: how many of these IPs would be NEW blocks (not allowlisted, not already active).</summary>
    public static async Task<int> CountNewAsync(SentinelDbContext db, IReadOnlyCollection<string> ips, CancellationToken ct)
    {
        var allow = (await db.Allowlist.AsNoTracking().Select(a => a.IpOrCidr).ToListAsync(ct))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var cand = ips.Where(ip => !allow.Contains(ip)).ToList();
        int already = 0;
        for (int i = 0; i < cand.Count; i += 500)
        {
            var slice = cand.GetRange(i, Math.Min(500, cand.Count - i));
            already += await db.IpBlocks.Where(b => slice.Contains(b.IpAddress) &&
                (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
                .Select(b => b.IpAddress).Distinct().CountAsync(ct);
        }
        return cand.Count - already;
    }

    /// <summary>Fetch + parse unique IPs and CIDRs. Tolerates the common feed shapes: plain lists, inline
    /// comments (#, ;, //), Spamhaus DROP ("1.2.3.0/24 ; SBL123"), and JSON-lines ({"cidr":"1.2.3.0/24"}).
    /// CIDRs are kept verbatim — FortiGate threat-feed objects consume subnets natively.</summary>
    public static async Task<(HashSet<string> Ips, int Total, string? Error)> FetchIpsAsync(
        IServiceProvider sp, string url, int maxPerRun, CancellationToken ct)
    {
        var http = sp.GetRequiredService<IHttpClientFactory>().CreateClient("ThreatFeedImport");
        http.Timeout = TimeSpan.FromSeconds(30);
        url = NormalizeUrl(url);   // github /blob/ → raw
        // SSRF guard: a feed URL is operator-supplied; refuse non-http(s) and any host that resolves to an
        // internal/loopback/link-local/metadata address before we ever issue the request.
        if (!await VpnSentinel.IpUtil.IsSafePublicHttpUrlAsync(url, ct))
            return (new(StringComparer.OrdinalIgnoreCase), 0, "Refused: feed URL must be a public http(s) address.");
        string text;
        try { text = await http.GetStringAsync(url, ct); }
        catch (Exception ex) { return (new(StringComparer.OrdinalIgnoreCase), 0, ex.Message); }

        var ips = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int total = 0;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#' || line[0] == ';' || line.StartsWith("//")) continue;

            // JSON-lines feeds (e.g. newer Spamhaus, abuse.ch): pull the IP/CIDR field out of the object.
            var token = line[0] == '{' ? ExtractJsonEntry(line)
                                       : line.Split(new[] { ' ', '\t', ';', ',' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            var entry = NormalizeEntry(token);
            if (entry is null) continue;
            total++;
            if (ips.Add(entry) && ips.Count >= maxPerRun) break;
        }
        return (ips, total, null);
    }

    /// <summary>Validate/normalize one token as a single IP or a CIDR (IPv4 or IPv6). Null if neither.</summary>
    private static string? NormalizeEntry(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        var tok = token.Trim().Trim('"', ',', '\'');
        if (tok.Length == 0) return null;

        var slash = tok.IndexOf('/');
        if (slash < 0)
            return IPAddress.TryParse(tok, out var ip) ? ip.ToString() : null;

        // CIDR: valid network + a prefix in range for the address family.
        if (!IPAddress.TryParse(tok[..slash], out var net)) return null;
        if (!int.TryParse(tok[(slash + 1)..], out var prefix)) return null;
        var maxBits = net.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        if (prefix < 0 || prefix > maxBits) return null;
        return $"{net}/{prefix}";
    }

    /// <summary>Pull the first IP/CIDR-ish field from a JSON object line.</summary>
    private static string? ExtractJsonEntry(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
            foreach (var key in new[] { "cidr", "ip", "ip_address", "network", "address", "value", "subnet" })
                if (doc.RootElement.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String)
                    return v.GetString();
        }
        catch { /* not valid JSON — ignore */ }
        return null;
    }

    private static string MergeTag(string? tags, string tag)
    {
        var set = (tags ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        set.Add(tag);
        return string.Join(",", set);
    }
}
