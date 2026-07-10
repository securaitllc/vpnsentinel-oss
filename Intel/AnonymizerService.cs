using System.Net;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;

namespace VpnSentinel.Intel;

/// <summary>Tags Tor exit nodes from a cached public list, refreshed on an interval. Singleton.</summary>
public class AnonymizerService
{
    private readonly IHttpClientFactory _f;
    private readonly AnonymizerOptions _opt;
    private readonly ILogger<AnonymizerService> _log;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private HashSet<string> _torExits = new();
    private DateTime _loadedUtc = DateTime.MinValue;

    public AnonymizerService(IHttpClientFactory f, IOptions<SentinelOptions> opt,
        ILogger<AnonymizerService> log)
    {
        _f = f; _opt = opt.Value.Anonymizer; _log = log;
    }

    /// <summary>Returns the anonymizer kind for an IP, or null if none / disabled.</summary>
    public async Task<string?> KindAsync(string ip, CancellationToken ct)
    {
        if (!_opt.Enabled) return null;
        await EnsureLoadedAsync(ct);
        return _torExits.Contains(ip) ? "Tor exit" : null;
    }

    private async Task EnsureLoadedAsync(CancellationToken ct)
    {
        if (_torExits.Count > 0 && (DateTime.UtcNow - _loadedUtc).TotalHours < _opt.RefreshHours) return;
        await _gate.WaitAsync(ct);
        try
        {
            if (_torExits.Count > 0 && (DateTime.UtcNow - _loadedUtc).TotalHours < _opt.RefreshHours) return;
            var http = _f.CreateClient(nameof(AnonymizerService));
            http.Timeout = TimeSpan.FromSeconds(20);

            // Each mirror in turn; a failed source falls through to the next.
            foreach (var url in EffectiveUrls())
            {
                try
                {
                    var text = await http.GetStringAsync(url, ct);
                    // Mirrors decorate lines ("ExitAddress 1.2.3.4 …"); extract the first token that parses as an IP.
                    var set = text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Where(l => !l.StartsWith('#') && !l.StartsWith(';'))
                        .Select(l => l.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)
                                      .FirstOrDefault(tok => IPAddress.TryParse(tok, out _)))
                        .Where(ipTok => ipTok is not null)
                        .Select(ipTok => ipTok!)
                        .ToHashSet();
                    if (set.Count > 0)
                    {
                        _torExits = set; _loadedUtc = DateTime.UtcNow;
                        _log.LogInformation("Tor exit list loaded: {N} nodes from {Url}", set.Count, url);
                        return;
                    }
                    _log.LogWarning("Tor exit list at {Url} returned no entries; trying next source", url);
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Tor exit list fetch failed at {Url}; trying next source", url);
                }
            }
            _log.LogWarning("All Tor exit list sources failed; keeping {N} cached nodes", _torExits.Count);
        }
        finally { _gate.Release(); }
    }

    /// <summary>Override URL first (if configured), then the default mirror list, in order.</summary>
    private IEnumerable<string> EffectiveUrls()
    {
        if (!string.IsNullOrWhiteSpace(_opt.TorExitListUrl)) yield return _opt.TorExitListUrl;
        foreach (var u in _opt.TorExitListUrls)
            if (!string.IsNullOrWhiteSpace(u)) yield return u;
    }
}
