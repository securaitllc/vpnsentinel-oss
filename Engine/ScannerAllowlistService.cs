using System.Net;
using Microsoft.EntityFrameworkCore;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Feed;

namespace VpnSentinel.Engine;

public record ScannerAllowResult(string Domain, int ForwardIps, int RdnsMatched, int Allowlisted, int Unblocked,
    string[] Sample, string? Error);

/// <summary>Allowlist an authorized scanner / vendor by DOMAIN. A scanner probes from its own infrastructure,
/// so the reliable signal is REVERSE DNS: offender IPs whose PTR belongs to the domain (e.g. *.watchtowr.com)
/// are their actual probing IPs. We match those (stored rDNS + a bounded live-PTR sweep of active blocks),
/// plus the domain's own A/AAAA records, then add every match to the never-block IP allowlist and clear any
/// active block. Re-runnable (scanners rotate IPs).</summary>
public static class ScannerAllowlistService
{
    public const string DomainsKey = "ScannerAllow.Domains";

    /// <summary>The authorized-scanner domains (re-applied periodically so rotated IPs stay allowlisted).</summary>
    public static async Task<List<string>> LoadDomainsAsync(SentinelDbContext db, CancellationToken ct)
    {
        var raw = await db.Settings.AsNoTracking().Where(s => s.Key == DomainsKey).Select(s => s.Value).FirstOrDefaultAsync(ct);
        if (string.IsNullOrWhiteSpace(raw)) return new();
        try { return System.Text.Json.JsonSerializer.Deserialize<List<string>>(raw) ?? new(); } catch { return new(); }
    }

    public static async Task SaveDomainsAsync(SentinelDbContext db, List<string> domains, CancellationToken ct)
    {
        var norm = domains.Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => d.Length > 0 && d.Contains('.')).Distinct().ToList();
        var json = System.Text.Json.JsonSerializer.Serialize(norm);
        var row = await db.Settings.FirstOrDefaultAsync(s => s.Key == DomainsKey, ct);
        if (row is null) db.Settings.Add(new AppSetting { Key = DomainsKey, Value = json }); else row.Value = json;
        await db.SaveChangesAsync(ct);
    }

    /// <summary>True when host == domain or is a subdomain of it (case-insensitive, trailing dot tolerated).</summary>
    public static bool HostMatchesDomain(string? host, string domain)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        domain = domain.Trim().TrimEnd('.').ToLowerInvariant();
        return host == domain || host.EndsWith("." + domain);
    }

    /// <summary>Forward-confirmed reverse DNS: the PTR host must itself forward-resolve back to the same IP.
    /// Defeats PTR spoofing — an attacker can set their IP's PTR to *.watchtowr.com but can't make
    /// watchtowr.com's forward DNS point back to their IP.</summary>
    private static async Task<bool> ForwardConfirmsAsync(string ip, string host, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        try
        {
            foreach (var a in await Dns.GetHostAddressesAsync(host, ct))
            {
                var s = a.IsIPv4MappedToIPv6 ? a.MapToIPv4().ToString() : a.ToString();
                if (string.Equals(s, ip, StringComparison.OrdinalIgnoreCase)) return true;
            }
        }
        catch { /* host unresolvable → not confirmed */ }
        return false;
    }

    public static async Task<ScannerAllowResult> ApplyAsync(IServiceProvider sp, string domainRaw, string actor, CancellationToken ct)
    {
        var domain = (domainRaw ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (domain.Length == 0 || !domain.Contains('.'))
            return new ScannerAllowResult(domainRaw ?? "", 0, 0, 0, 0, Array.Empty<string>(), "Enter a valid domain.");

        var db = sp.GetRequiredService<SentinelDbContext>();
        var now = DateTime.UtcNow;
        var by = string.IsNullOrWhiteSpace(actor) ? "scanner" : actor;
        var reason = $"scanner: {domain}" + (string.IsNullOrWhiteSpace(actor) ? "" : $" (by {actor})");

        // Candidate (ip -> reverse-DNS host) pairs from stored rDNS + a bounded live-PTR sweep of recent
        // active blocks. EVERY candidate is then forward-confirmed (FCrDNS) before we trust it.
        var rdnsCandidates = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var x in await db.Offenders.AsNoTracking()
            .Where(o => o.Hostname != null && (o.Hostname == domain || EF.Functions.Like(o.Hostname, "%." + domain)))
            .Select(o => new { o.IpAddress, o.Hostname }).ToListAsync(ct))
            rdnsCandidates[x.IpAddress] = x.Hostname!;

        // Newest blocks first — an actively-probing scanner's IPs are the most recent, so they're checked
        // even when there are more un-enriched blocks than the cap.
        var pending = (await db.IpBlocks.AsNoTracking()
            .Where(b => b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)
            .Join(db.Offenders, b => b.OffenderId, o => o.Id,
                (b, o) => new { o.IpAddress, o.HostnameCheckedAtUtc, b.BlockedAtUtc })
            .Where(x => x.HostnameCheckedAtUtc == null)
            .OrderByDescending(x => x.BlockedAtUtc)
            .Select(x => x.IpAddress).Take(1500).ToListAsync(ct))
            .Distinct().ToList();
        var sem = new SemaphoreSlim(25);
        foreach (var kv in (await Task.WhenAll(pending.Select(async ip =>
        {
            await sem.WaitAsync(ct);
            try
            {
                if (!IPAddress.TryParse(ip, out _)) return default;
                var entry = await Dns.GetHostEntryAsync(ip, ct);   // reverse (PTR) lookup
                return HostMatchesDomain(entry.HostName, domain) ? new KeyValuePair<string, string>(ip, entry.HostName) : default;
            }
            catch { return default; }
            finally { sem.Release(); }
        }))).Where(kv => kv.Key != null))
            rdnsCandidates[kv.Key] = kv.Value;

        // FCrDNS: trust a candidate ONLY if its PTR host forward-resolves back to the same IP. A blocked
        // attacker who sets their PTR to *.watchtowr.com (which they don't control forward DNS for) fails
        // this, so a proven attacker can't auto-unblock themselves. NOTE: the website's own A/AAAA records
        // are deliberately NOT allowlisted (often shared CDN/SaaS fronts) — only confirmed scanner IPs are.
        var sem2 = new SemaphoreSlim(25);
        var confirmed = (await Task.WhenAll(rdnsCandidates.Select(async kv =>
        {
            await sem2.WaitAsync(ct);
            try { return await ForwardConfirmsAsync(kv.Key, kv.Value, ct) ? kv.Key : null; }
            finally { sem2.Release(); }
        }))).Where(x => x != null).Select(x => x!).ToHashSet(StringComparer.OrdinalIgnoreCase);

        int forwardCount = 0;
        try { forwardCount = (await Dns.GetHostAddressesAsync(domain, ct)).Count(a => !VpnSentinel.IpUtil.IsPrivateOrReserved(a)); }
        catch { /* domain unresolvable — reporting only */ }

        var existing = (await db.Allowlist.Select(a => a.IpOrCidr).ToListAsync(ct)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        int allowed = 0, unblocked = 0;
        foreach (var ip in confirmed)
        {
            if (existing.Add(ip)) { db.Allowlist.Add(new AllowlistEntry { IpOrCidr = ip, Reason = reason, AddedBy = by, AddedAtUtc = now }); allowed++; }
            var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
            if (o is not null)
            {
                o.Status = OffenderStatus.Allowlisted;
                foreach (var b in await db.IpBlocks.Where(b => b.OffenderId == o.Id &&
                             (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)).ToListAsync(ct))
                { b.Status = BlockStatus.Cleared; b.UnblockedAtUtc = now; b.UnblockedBy = $"scanner-allow:{by}"; unblocked++; }
            }
        }
        await db.SaveChangesAsync(ct);
        if (allowed > 0 || unblocked > 0)
            await sp.GetRequiredService<FeedService>().WriteStaticFileAsync(ct);

        return new ScannerAllowResult(domain, forwardCount, confirmed.Count, allowed, unblocked,
            confirmed.Take(20).ToArray(), null);
    }
}
