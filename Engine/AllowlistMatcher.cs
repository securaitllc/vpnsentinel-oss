using System.Net;
using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using VpnSentinel.Data;

namespace VpnSentinel.Engine;

/// <summary>Matches an IP against allowlist entries (exact IP or CIDR). Loaded fresh per pass.</summary>
public class AllowlistMatcher
{
    private readonly List<(IPAddress net, int prefix, string source)> _cidrs = new();
    private readonly HashSet<string> _exact = new(StringComparer.OrdinalIgnoreCase);

    public static async Task<AllowlistMatcher> LoadAsync(SentinelDbContext db, CancellationToken ct)
    {
        var m = new AllowlistMatcher();
        var rows = await db.Allowlist.AsNoTracking().Select(a => a.IpOrCidr).ToListAsync(ct);
        foreach (var entry in rows)
        {
            if (entry.Contains('/') && TryParseCidr(entry, out var net, out var prefix))
                m._cidrs.Add((net, prefix, entry.Trim()));
            else
                // Store canonical form so a differently-formatted equal IP still matches.
                m._exact.Add(IPAddress.TryParse(entry.Trim(), out var ea) ? ea.ToString() : entry.Trim());
        }
        return m;
    }

    public bool IsAllowlisted(string ip) => Match(ip) is not null;

    /// <summary>Returns the allowlist entry (exact IP or CIDR) that matches, or null.</summary>
    public string? Match(string ip)
    {
        if (_exact.Contains(ip)) return ip;
        if (!IPAddress.TryParse(ip, out var addr)) return null;
        var canon = addr.ToString();
        if (canon != ip && _exact.Contains(canon)) return canon;

        foreach (var (net, prefix, source) in _cidrs)
            if (addr.AddressFamily == net.AddressFamily && InSubnet(addr, net, prefix))
                return source;

        return null;
    }

    private static bool TryParseCidr(string cidr, out IPAddress net, out int prefix)
    {
        net = IPAddress.None; prefix = 0;
        var parts = cidr.Split('/');
        if (parts.Length != 2) return false;
        if (!IPAddress.TryParse(parts[0], out net!)) return false;
        if (!int.TryParse(parts[1], out prefix)) return false;
        // Range-check the prefix per family — an out-of-range prefix (e.g. /33 or /-1) would otherwise index
        // past the address bytes (IndexOutOfRange → 500 on the live feed) or yield a match-everything mask.
        var max = net.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
        return prefix >= 0 && prefix <= max;
    }

    private static bool InSubnet(IPAddress addr, IPAddress net, int prefix)
    {
        var a = addr.GetAddressBytes();
        var n = net.GetAddressBytes();
        if (a.Length != n.Length) return false;

        int fullBytes = prefix / 8;
        int remBits = prefix % 8;

        for (int i = 0; i < fullBytes; i++)
            if (a[i] != n[i]) return false;

        if (remBits == 0) return true;
        int mask = (byte)(0xFF << (8 - remBits));
        return (a[fullBytes] & mask) == (n[fullBytes] & mask);
    }
}
