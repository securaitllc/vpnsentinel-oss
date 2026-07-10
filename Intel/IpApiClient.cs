using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace VpnSentinel.Intel;

/// <summary>ip-api.com result row: geo + ASN + proxy/hosting/mobile. No fraud/VPN/Tor/bot signals.</summary>
public record IpApiInfo(
    string? CountryCode, string? Region, string? City, string? Isp,
    string? AsnNumber, string? AsName, string? Reverse,
    bool Proxy, bool Hosting, bool Mobile);

/// <summary>ip-api.com batch enrichment (POST /batch, 100 IPs/req, ~15 req/min, no key). Null on transient failure.</summary>
public class IpApiClient
{
    private readonly IHttpClientFactory _f;
    private readonly ILogger<IpApiClient> _log;
    private const string BatchUrl =
        "http://ip-api.com/batch?fields=query,status,countryCode,region,regionName,city,isp,org,as,asname,reverse,proxy,hosting,mobile";

    public IpApiClient(IHttpClientFactory f, ILogger<IpApiClient> log) { _f = f; _log = log; }

    /// <summary>Look up up to 100 IPs. Null on transient failure (offline / rate-limited / non-2xx).</summary>
    public async Task<Dictionary<string, IpApiInfo>?> LookupBatchAsync(List<string> ips, CancellationToken ct)
    {
        try
        {
            var http = _f.CreateClient(nameof(IpApiClient));
            var body = JsonSerializer.Serialize(ips);
            using var content = new StringContent(body, Encoding.UTF8, "application/json");
            using var resp = await http.PostAsync(BatchUrl, content, ct);
            if (resp.StatusCode == System.Net.HttpStatusCode.TooManyRequests)
            {
                _log.LogWarning("ip-api rate limit hit (HTTP 429); backing off.");
                return null;
            }
            resp.EnsureSuccessStatusCode();

            var result = new Dictionary<string, IpApiInfo>(StringComparer.OrdinalIgnoreCase);
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStreamAsync(ct));
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                var query = Str(item, "query");
                if (query is null) continue;
                if (Str(item, "status") != "success")
                {
                    result[query] = new IpApiInfo(null, null, null, null, null, null, null, false, false, false);
                    continue;
                }
                var asRaw = Str(item, "as");   // "AS13335 Cloudflare, Inc."
                var asNum = string.IsNullOrWhiteSpace(asRaw) ? null : asRaw!.Split(' ', 2)[0];
                result[query] = new IpApiInfo(
                    CountryCode: Str(item, "countryCode"),
                    Region: Str(item, "regionName") ?? Str(item, "region"),
                    City: Str(item, "city"),
                    Isp: Str(item, "isp"),
                    AsnNumber: asNum,
                    // Don't fall back to isp: ip-api returns junk isp values (e.g. "net").
                    AsName: Str(item, "asname") ?? Str(item, "org"),
                    Reverse: Str(item, "reverse"),
                    Proxy: Bool(item, "proxy"),
                    Hosting: Bool(item, "hosting"),
                    Mobile: Bool(item, "mobile"));
            }
            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            _log.LogWarning("ip-api batch lookup failed ({Reason}); will retry later", ex.Message);
            return null;
        }
    }

    private static string? Str(JsonElement e, string p) =>
        e.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.String
            && v.GetString() is { Length: > 0 } s ? s : null;

    private static bool Bool(JsonElement e, string p) =>
        e.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.True;
}
