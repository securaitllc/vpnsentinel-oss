using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using VpnSentinel.Domain;

namespace VpnSentinel.Sources;

// Parses pasted/uploaded FortiGate raw log lines (key=value) into FailedLogin records.
// Times come from the log; the FAZ "id" is the dedup key so re-imports don't double-count.
public static class FortiRawLogParser
{
    // Null unless the line is a VPN login failure with a source IP.
    public static FailedLogin? Parse(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return null;
        var kv = ParseKeyValues(line);

        var ip = Get(kv, "remip") ?? Get(kv, "srcip");
        if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out _)) return null;

        // SSL-VPN = action ssl-login-fail; IPsec = action negotiate + status failure. Match both.
        var action = Get(kv, "action") ?? "";
        var status = Get(kv, "status") ?? "";
        var isFailure = action.Contains("fail", StringComparison.OrdinalIgnoreCase)
            || (action.Equals("negotiate", StringComparison.OrdinalIgnoreCase)
                && status.Equals("failure", StringComparison.OrdinalIgnoreCase));
        if (!isFailure) return null;

        var ts = ResolveTime(kv);
        var user = Get(kv, "user");
        var fw = Get(kv, "devname");

        // Dedup key off the FAZ log id; fall back to a stable time field, else hash the line.
        // Never use ts.Ticks here — it's "now" when no time parsed, so re-imports would double-count.
        var id = Get(kv, "id") ?? Get(kv, "logid");
        if (string.IsNullOrWhiteSpace(id))
        {
            var stableTime = Get(kv, "eventtime") ?? Get(kv, "itime_t");
            id = stableTime is not null
                ? $"{stableTime}:{ip}:{user}"
                : $"raw:{StableHash(line)}";
        }

        var proto = action.Contains("ssl", StringComparison.OrdinalIgnoreCase) ? VpnProtocol.SslVpn
                  : action.Equals("negotiate", StringComparison.OrdinalIgnoreCase) ? VpnProtocol.IPsec
                  : VpnProtocol.Unknown;
        return new FailedLogin(ip, ts, user, $"faz:{id}", fw, proto);
    }

    // Null unless the line is a VPN alert / probe (e.g. action=ssl-alert) with a source IP. These are
    // attackers hitting the VPN portal (not login failures) → routed to ProbeEvents, not LoginFailures.
    public static ProbeObservation? ParseProbe(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return null;
        var kv = ParseKeyValues(line);

        var ip = Get(kv, "remip") ?? Get(kv, "srcip");
        if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out _)) return null;

        // Probe = a VPN alert; login failures (action contains "fail") are handled by Parse() above.
        var action = Get(kv, "action") ?? "";
        if (!action.Contains("alert", StringComparison.OrdinalIgnoreCase)) return null;

        var ts = ResolveTime(kv);
        var fw = Get(kv, "devname");
        int? dstport = int.TryParse(Get(kv, "dstport"), out var dp) ? dp : null;
        var proto = Get(kv, "proto") ?? Get(kv, "service") ?? Get(kv, "tunneltype");
        var sig = Get(kv, "attack") ?? Get(kv, "logdesc") ?? action;
        var sev = Get(kv, "crlevel") ?? Get(kv, "severity") ?? Get(kv, "level");
        var raw = string.Join(" · ", new[]
        {
            UrlDecode(Get(kv, "msg")),
            Get(kv, "desc"),
            Get(kv, "reason") is { } rs ? $"reason={rs}" : null,
        }.Where(s => !string.IsNullOrWhiteSpace(s)));
        if (string.IsNullOrWhiteSpace(raw)) raw = Get(kv, "logdesc");

        // Same dedup-key scheme as Parse(), prefixed faz-scan: to match the FAZ probe pull.
        var id = Get(kv, "id") ?? Get(kv, "logid");
        if (string.IsNullOrWhiteSpace(id))
        {
            var stable = Get(kv, "eventtime") ?? Get(kv, "itime_t");
            id = stable is not null ? $"{stable}:{ip}:{action}" : $"raw:{StableHash(line)}";
        }
        return new ProbeObservation(ip, ts, $"faz-scan:{id}", fw,
            Get(kv, "dstip"), dstport, proto, sig, sev, action, raw);
    }

    private static string? UrlDecode(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return s;
        try { return Uri.UnescapeDataString(s); } catch { return s; }
    }

    // Split a space-separated key=value line. Quoted values keep their spaces; first key wins.
    private static Dictionary<string, string> ParseKeyValues(string line)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int i = 0, n = line.Length;
        while (i < n)
        {
            // Skip leading whitespace between pairs.
            while (i < n && char.IsWhiteSpace(line[i])) i++;
            if (i >= n) break;

            // Read the key up to '=' (stop at whitespace — a bare token with no '=' is skipped).
            int keyStart = i;
            while (i < n && line[i] != '=' && !char.IsWhiteSpace(line[i])) i++;
            if (i >= n || line[i] != '=' || i == keyStart)
            {
                // Not a key=value token; skip to next whitespace and continue.
                while (i < n && !char.IsWhiteSpace(line[i])) i++;
                continue;
            }
            var key = line[keyStart..i];
            i++; // consume '='

            // Read the value: quoted values span (spaces included) until the closing quote.
            string value;
            if (i < n && line[i] == '"')
            {
                i++; // consume opening quote
                int valStart = i;
                while (i < n && line[i] != '"') i++;
                value = line[valStart..i];
                if (i < n) i++; // consume closing quote
            }
            else
            {
                // Unquoted value runs until the next "key=" token — FortiGate leaves multi-word values
                // unquoted (logdesc=SSL VPN alert, desc=close notify), so stopping at the first space
                // would truncate them. Single-token values are unaffected (next token is a key=).
                int valStart = i;
                while (i < n)
                {
                    if (char.IsWhiteSpace(line[i]) && StartsKeyValue(line, i)) break;
                    i++;
                }
                value = line[valStart..i].TrimEnd();
            }

            if (!dict.ContainsKey(key))                     // first occurrence wins
                dict[key] = value;
        }
        return dict;
    }

    // True if, skipping spaces from index j, the text begins a new "key=" token.
    private static bool StartsKeyValue(string s, int j)
    {
        while (j < s.Length && s[j] == ' ') j++;
        int start = j;
        while (j < s.Length && (char.IsLetterOrDigit(s[j]) || s[j] is '_' or '-' or '.')) j++;
        return j > start && j < s.Length && s[j] == '=';
    }

    // Hex SHA256 — stable, so an identical re-imported line dedups.
    private static string StableHash(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    private static DateTime ResolveTime(Dictionary<string, string> kv)
    {
        // itime_t: UTC epoch seconds — best source.
        if (long.TryParse(Get(kv, "itime_t"), out var s) && s > 0)
            return DateTimeOffset.FromUnixTimeSeconds(s).UtcDateTime;

        // eventtime: high-res epoch (ns/µs/ms) — scale down to seconds.
        if (long.TryParse(Get(kv, "eventtime"), out var ns) && ns > 0)
        {
            while (ns >= 1_000_000_000_000L) ns /= 1000;
            return DateTimeOffset.FromUnixTimeSeconds(ns).UtcDateTime;
        }

        // date+time is device-local; apply tz to get UTC.
        var date = Get(kv, "date");
        if (!string.IsNullOrWhiteSpace(date))
        {
            var combo = $"{date} {Get(kv, "time") ?? "00:00:00"}".Trim();
            if (TryTzOffset(Get(kv, "tz"), out var off) &&
                DateTime.TryParse(combo, CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
                return new DateTimeOffset(local, off).UtcDateTime;
            if (DateTime.TryParse(combo, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
                return dt;
        }
        return DateTime.UtcNow;
    }

    private static bool TryTzOffset(string? tz, out TimeSpan offset)
    {
        offset = TimeSpan.Zero;
        if (string.IsNullOrWhiteSpace(tz)) return false;
        tz = tz.Trim();
        int sign = 1;
        if (tz[0] is '+' or '-') { sign = tz[0] == '-' ? -1 : 1; tz = tz[1..]; }
        tz = tz.Replace(":", "");
        if (tz.Length is < 1 or > 4 || !int.TryParse(tz, out var n)) return false;
        int hours = tz.Length <= 2 ? n : n / 100;
        int mins = tz.Length <= 2 ? 0 : n % 100;
        if (hours > 14 || mins > 59) return false;
        offset = new TimeSpan(sign * hours, sign * mins, 0);
        return true;
    }

    private static string? Get(Dictionary<string, string> kv, string key) =>
        kv.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : null;
}
