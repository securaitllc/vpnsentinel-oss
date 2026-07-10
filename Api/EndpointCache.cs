using Microsoft.Extensions.Caching.Memory;

namespace VpnSentinel.Api;

/// <summary>Short-TTL cache for expensive dashboard aggregates. Stats/offenders stay uncached.</summary>
public static class EndpointCache
{
    // Comfortably above the 30s live-refresh interval so several auto-refreshes reuse the cached aggregate
    // (these multi-day rollups over ~1.2M login-failure rows cost ~1-2s to recompute; they barely change
    // minute-to-minute). The live offender table is uncached, so current data still shows immediately.
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(120);

    public static async Task<IResult> JsonAsync(IMemoryCache cache, string key, Func<Task<object>> compute)
    {
        if (cache.TryGetValue(key, out object? cached) && cached is not null)
            return Results.Json(cached);
        var result = await compute();
        cache.Set(key, result, Ttl);
        return Results.Json(result);
    }
}
