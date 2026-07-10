using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Security;

namespace VpnSentinel.Intel;

public record AbuseIpdbResult(int Confidence, int TotalReports, bool IsTor, string? Usage, string? Isp);

/// <summary>AbuseIPDB check + report. Runtime AppSettings override appsettings. No key/disabled = no-op.</summary>
public class AbuseIpdbClient
{
    private readonly IHttpClientFactory _f;
    private readonly SentinelDbContext _db;
    private readonly AbuseIpdbOptions _opt;
    private readonly SecretProtector _secrets;
    private readonly ILogger<AbuseIpdbClient> _log;

    public AbuseIpdbClient(IHttpClientFactory f, SentinelDbContext db, IOptions<SentinelOptions> opt,
        SecretProtector secrets, ILogger<AbuseIpdbClient> log)
    {
        _f = f; _db = db; _opt = opt.Value.AbuseIpdb; _secrets = secrets; _log = log;
    }

    public async Task<AbuseIpdbResult?> CheckAsync(string ip, CancellationToken ct)
    {
        var (key, enabled) = await ResolveKeyAsync(ct);
        if (!enabled || string.IsNullOrWhiteSpace(key)) return null;
        try
        {
            var http = _f.CreateClient(nameof(AbuseIpdbClient));
            var url = $"{_opt.BaseUrl}/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays={_opt.MaxAgeDays}";
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Add("Key", key);
            req.Headers.Add("Accept", "application/json");
            using var resp = await http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) { _log.LogWarning("AbuseIPDB {Code} for {Ip}", resp.StatusCode, ip); return null; }

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStreamAsync(ct));
            if (!doc.RootElement.TryGetProperty("data", out var d))
            { _log.LogWarning("AbuseIPDB check for {Ip}: response had no 'data' object", ip); return null; }
            int gi(string k) => d.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;
            string? gs(string k) => d.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            bool gb(string k) => d.TryGetProperty(k, out var v) && (v.ValueKind == JsonValueKind.True);
            return new AbuseIpdbResult(gi("abuseConfidenceScore"), gi("totalReports"), gb("isTor"), gs("usageType"), gs("isp"));
        }
        catch (Exception ex) { _log.LogWarning(ex, "AbuseIPDB check failed for {Ip}", ip); return null; }
    }

    /// <summary>Report an abusive IP. <paramref name="categories"/> is the AbuseIPDB category CSV
    /// (e.g. "18,22"). Returns the updated confidence score, or null on failure.</summary>
    public async Task<int?> ReportAsync(string ip, string categories, string comment, CancellationToken ct)
    {
        var (key, enabled) = await ResolveKeyAsync(ct);
        if (!enabled || string.IsNullOrWhiteSpace(key)) return null;
        try
        {
            var http = _f.CreateClient(nameof(AbuseIpdbClient));
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{_opt.BaseUrl}/report");
            req.Headers.Add("Key", key);
            req.Headers.Add("Accept", "application/json");
            req.Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["ip"] = ip,
                ["categories"] = categories,
                ["comment"] = comment.Length > 1024 ? comment[..1024] : comment
            });
            using var resp = await http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
            {
                _log.LogWarning("AbuseIPDB report {Code} for {Ip}", resp.StatusCode, ip);
                return null;
            }
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStreamAsync(ct));
            if (!doc.RootElement.TryGetProperty("data", out var d))
            { _log.LogWarning("AbuseIPDB report for {Ip}: response had no 'data' object", ip); return null; }
            return d.TryGetProperty("abuseConfidenceScore", out var v) && v.ValueKind == JsonValueKind.Number
                ? v.GetInt32() : 0;
        }
        catch (Exception ex) { _log.LogWarning(ex, "AbuseIPDB report failed for {Ip}", ip); return null; }
    }

    /// <summary>Whether AbuseIPDB is usable now (key set + enabled).</summary>
    public async Task<bool> ConfiguredAsync(CancellationToken ct)
    {
        var (key, enabled) = await ResolveKeyAsync(ct);
        return enabled && !string.IsNullOrWhiteSpace(key);
    }

    /// <summary>Runtime AppSettings override appsettings, so Admin-page key wins without a restart.</summary>
    private async Task<(string key, bool enabled)> ResolveKeyAsync(CancellationToken ct)
    {
        var rows = await _db.Settings.AsNoTracking()
            .Where(s => s.Key == "AbuseIpdb.ApiKey" || s.Key == "AbuseIpdb.Enabled")
            .ToListAsync(ct);
        var key = rows.FirstOrDefault(s => s.Key == "AbuseIpdb.ApiKey")?.Value;
        var enabledRaw = rows.FirstOrDefault(s => s.Key == "AbuseIpdb.Enabled")?.Value;
        var enabled = enabledRaw is null ? _opt.Enabled : enabledRaw == "true";
        // Runtime key is encrypted at rest; appsettings fallback is plaintext.
        return (string.IsNullOrWhiteSpace(key) ? _opt.ApiKey : _secrets.Unprotect(key) ?? "", enabled);
    }
}
