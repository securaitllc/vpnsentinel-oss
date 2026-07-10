using System.Net;
using System.Net.Sockets;

namespace VpnSentinel;

/// <summary>Extract the bare IP from a possibly port-suffixed indicator. Some indicators carry a
/// port (e.g. "91.245.255.27:8443" or "[2001:db8::1]:443"); FortiGate blocks IPs, not endpoints, and our IP
/// columns + validators expect a literal. Returns the IP literal, or null if the token isn't an IP.</summary>
public static class IpUtil
{
    public static string? BareIp(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        token = token.Trim();
        // .NET parses a bare IP (v4/v6) AND the "[ipv6]:port" form, yielding the address either way.
        if (IPAddress.TryParse(token, out var direct)) return direct.ToString();
        var c = token.IndexOf(':');                                    // ipv4:port (exactly one colon)
        if (c > 0 && token.IndexOf(':', c + 1) < 0
            && IPAddress.TryParse(token[..c], out var v4)
            && v4.AddressFamily == AddressFamily.InterNetwork) return v4.ToString();
        return null;
    }

    /// <summary>Collapse dual-stack socket noise to a clean address for audit/display. An IPv4-mapped IPv6
    /// (::ffff:1.2.3.4 — what HttpContext.Connection.RemoteIpAddress yields for an IPv4 client on a dual-stack
    /// listener) becomes plain IPv4; IPv6 loopback (::1) becomes 127.0.0.1. A genuine IPv6 client is returned
    /// unchanged. Null/blank or unparseable input is passed through untouched.</summary>
    public static string? NormalizeClientIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return ip;
        return IPAddress.TryParse(ip.Trim(), out var p) ? NormalizeClientIp(p) : ip;
    }

    public static string NormalizeClientIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) return ip.MapToIPv4().ToString();   // ::ffff:1.2.3.4 → 1.2.3.4
        if (ip.Equals(IPAddress.IPv6Loopback)) return "127.0.0.1";     // ::1 → 127.0.0.1
        return ip.ToString();
    }

    /// <summary>True for loopback / private / link-local / CGNAT / unspecified / ULA addresses — i.e. anything
    /// an outbound fetch should never be allowed to reach (SSRF to internal services / cloud metadata).</summary>
    public static bool IsPrivateOrReserved(IPAddress ip)
    {
        // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) so the IPv4 rules below apply — otherwise a mapped
        // private/metadata address (e.g. ::ffff:169.254.169.254) sails past the InterNetwork branch as "public".
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return true;   // 0.0.0.0 / ::
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return b[0] == 0 || b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)          // link-local incl. 169.254.169.254 metadata
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127); // CGNAT 100.64/10
        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (b[0] & 0xfe) == 0xfc; // fe80::/10, fc00::/7 ULA
    }

    /// <summary>SSRF guard for user-supplied fetch URLs: require http/https and verify EVERY resolved address
    /// is public (defeats hostnames that resolve to internal IPs / rebinding). Returns false on any failure.</summary>
    public static async Task<bool> IsSafePublicHttpUrlAsync(string? url, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return false;
        if (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps) return false;
        try
        {
            var ips = await System.Net.Dns.GetHostAddressesAsync(u.Host, ct);
            return ips.Length > 0 && !ips.Any(IsPrivateOrReserved);
        }
        catch { return false; }
    }
}
