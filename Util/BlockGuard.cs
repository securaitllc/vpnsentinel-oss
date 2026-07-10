using System.Net;
using VpnSentinel.Data;

namespace VpnSentinel;

/// <summary>Central "must never be blocked" check used by the manual block endpoints. The feed builder
/// (FeedService.GetActiveBlockIpsAsync) enforces the same rule at publish time as the hard guarantee, so
/// auto-block paths can't leak these either — this just gives the operator immediate feedback.</summary>
public static class BlockGuard
{
    /// <summary>True if the IP is private/reserved/link-local/metadata.</summary>
    public static Task<bool> IsProtectedAsync(SentinelDbContext db, string ip, CancellationToken ct)
    {
        var addr = ip.Contains('/') ? ip[..ip.IndexOf('/')] : ip;
        var isPrivate = IPAddress.TryParse(addr, out var p) && IpUtil.IsPrivateOrReserved(p);
        return Task.FromResult(isPrivate);
    }
}
