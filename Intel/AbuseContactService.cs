using System.Text.Json;

namespace VpnSentinel.Intel;

public record AbuseInfo(string? AbuseEmail, string RdapUrl, IReadOnlyList<AbuseLink> ReportLinks);
public record AbuseLink(string Label, string Url);

/// <summary>Resolves an IP's abuse-report email via RDAP (rdap.org redirects to the RIR), plus report links.</summary>
public class AbuseContactService
{
    private readonly HttpClient _http;
    private readonly ILogger<AbuseContactService> _log;

    public AbuseContactService(IHttpClientFactory f, ILogger<AbuseContactService> log)
    {
        _http = f.CreateClient(nameof(AbuseContactService));
        _log = log;
    }

    public async Task<AbuseInfo> LookupAsync(string ip, CancellationToken ct)
    {
        var rdapUrl = $"https://rdap.org/ip/{ip}";
        string? email = null;
        try
        {
            using var resp = await _http.GetAsync(rdapUrl, ct);
            if (resp.IsSuccessStatusCode)
            {
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStreamAsync(ct));
                email = FindAbuseEmail(doc.RootElement);
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "RDAP abuse lookup failed for {Ip}", ip);
        }

        var links = new List<AbuseLink>
        {
            new("AbuseIPDB", $"https://www.abuseipdb.com/report?ip={ip}"),
            new("Spamhaus lookup", $"https://check.spamhaus.org/results?query={ip}"),
            new("RDAP record", rdapUrl),
        };
        return new AbuseInfo(email, rdapUrl, links);
    }

    /// <summary>Recursively scan RDAP entities for an abuse-role vCard email.</summary>
    private static string? FindAbuseEmail(JsonElement root)
    {
        if (!root.TryGetProperty("entities", out var entities)) return null;
        return ScanEntities(entities);
    }

    private static string? ScanEntities(JsonElement entities)
    {
        if (entities.ValueKind != JsonValueKind.Array) return null;
        foreach (var ent in entities.EnumerateArray())
        {
            var isAbuse = ent.TryGetProperty("roles", out var roles) &&
                          roles.ValueKind == JsonValueKind.Array &&
                          roles.EnumerateArray().Any(r => r.GetString() == "abuse");

            if (isAbuse)
            {
                var email = VCardEmail(ent);
                if (email is not null) return email;
            }

            // RDAP nests org -> abuse contact.
            if (ent.TryGetProperty("entities", out var nested))
            {
                var email = ScanEntities(nested);
                if (email is not null) return email;
            }
        }
        return null;
    }

    private static string? VCardEmail(JsonElement entity)
    {
        // vcardArray = [ "vcard", [ ["version",...], ["email", {}, "text", "abuse@x"] ... ] ]
        if (!entity.TryGetProperty("vcardArray", out var vca) || vca.ValueKind != JsonValueKind.Array
            || vca.GetArrayLength() < 2) return null;
        var props = vca[1];
        if (props.ValueKind != JsonValueKind.Array) return null;
        foreach (var p in props.EnumerateArray())
        {
            if (p.ValueKind == JsonValueKind.Array && p.GetArrayLength() >= 4 &&
                p[0].GetString() == "email")
                return p[3].GetString();
        }
        return null;
    }
}
