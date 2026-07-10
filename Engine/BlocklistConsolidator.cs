using System.Net;
using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using VpnSentinel;
using VpnSentinel.Data;
using VpnSentinel.Domain;

namespace VpnSentinel.Engine;

/// <summary>
/// Consolidates the firewall's hand-maintained block list (App_Data/CurrentIPBlockList.txt) with Sentinel's
/// own confirmed attackers into ONE surgical list of real attacker IPs — no whole-network blocking, and
/// nothing unblocked on a guess.
///
/// The old firewall list is almost entirely CIDR ranges (wholesale "block the neighborhood"). We do NOT
/// carry those ranges forward. Instead each range is vetted by free cross-reference: does Sentinel have a
/// confirmed attacker living inside it?
///   • Range with ≥1 confirmed attacker inside  → LIVE — those specific IPs are already in the new list;
///     the broad range is retired (we block the proven hosts, not the neighbourhood).
///   • Range with zero confirmed attackers       → REVIEW — held for a human; never auto-dropped, because
///     "Sentinel hasn't seen it" ≠ "safe" (the firewall may have blocked a known-bad ASN we can't see).
/// The consolidated list is therefore confirmed attacker IPs (Sentinel-blocked ∪ any evidence-backed old
/// single IP) — individual hosts only.
/// </summary>
public static class BlocklistConsolidator
{
    public record Result(
        int OldEntries, int OldRanges, int LiveRanges, int DeadRangesForReview,
        int OldSingleKept, int OldSingleReview, int Ipv6OrBadRanges,
        int ConfirmedAttackerIps, int ConsolidatedTotal, string OutputDir);

    private static bool HasEvidence(int totalFailures, OffenderStatus status,
        int? abuseConfidence, int? fraudScore)
        => totalFailures > 0
        || status is OffenderStatus.Blocked or OffenderStatus.PendingReview
        || abuseConfidence >= 50
        || fraudScore >= 50;

    // IPv4 dotted-quad -> big-endian uint. Null for non-IPv4.
    private static uint? ToUintV4(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a) || a.AddressFamily != AddressFamily.InterNetwork) return null;
        var b = a.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    // "1.2.3.0/24" -> inclusive [start,end] as uints. False for IPv6 / malformed.
    private static bool TryCidrV4(string cidr, out uint start, out uint end)
    {
        start = end = 0;
        var slash = cidr.IndexOf('/');
        if (slash < 0) return false;
        if (ToUintV4(cidr[..slash]) is not { } baseAddr) return false;
        if (!int.TryParse(cidr[(slash + 1)..], out var prefix) || prefix < 0 || prefix > 32) return false;
        uint mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
        start = baseAddr & mask;
        end = start | ~mask;
        return true;
    }

    public static async Task<Result> RunAsync(SentinelDbContext db, string oldListPath, string outputDir, CancellationToken ct)
    {
        if (!File.Exists(oldListPath))
            throw new FileNotFoundException($"Old block list not found at {oldListPath}. Drop the firewall export there and retry.");

        var offenders = await db.Offenders.AsNoTracking()
            .Select(o => new { o.IpAddress, o.TotalFailures, o.Status, o.AbuseConfidence, o.FraudScore })
            .ToListAsync(ct);

        // Evidence-backed offender SINGLE IPs (IPv4), sorted numerically — used to find which attackers fall
        // INSIDE the uploaded list's ranges. CIDR-form offenders (threat-feed imports) are skipped.
        var ev = new List<(uint u, string ip)>(offenders.Count);
        var evidence = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var o in offenders)
        {
            var confirmed = HasEvidence(o.TotalFailures, o.Status, o.AbuseConfidence, o.FraudScore);

            evidence[o.IpAddress] = confirmed;
            if (confirmed && !o.IpAddress.Contains('/') && ToUintV4(o.IpAddress) is { } u) ev.Add((u, o.IpAddress));
        }
        ev.Sort((a, b) => a.u.CompareTo(b.u));
        var evUints = ev.Select(x => x.u).ToArray();

        // First index whose uint >= start.
        int LowerBound(uint start)
        {
            int lo = 0, hi = evUints.Length;
            while (lo < hi) { int mid = (lo + hi) >> 1; if (evUints[mid] < start) lo = mid + 1; else hi = mid; }
            return lo;
        }

        // Confirmed = ONLY the attackers the UPLOADED list covers: its evidence-backed single IPs + the
        // specific attacker hosts that fall inside its live ranges. NOT the whole offender set.
        var confirmedIps = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var liveRanges = new List<string>();          // uploaded range that contains ≥1 confirmed attacker
        var deadRanges = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);  // review: no confirmed activity
        var ipv6OrBad = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var singleReview = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        int oldEntries = 0, oldRanges = 0, oldSingleKept = 0;

        foreach (var raw in File.ReadLines(oldListPath))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            oldEntries++;

            if (line.Contains('/'))
            {
                oldRanges++;
                if (!TryCidrV4(line, out var start, out var end)) { ipv6OrBad.Add(line); continue; }
                bool any = false;
                for (int i = LowerBound(start); i < evUints.Length && evUints[i] <= end; i++)
                {
                    confirmedIps.Add(ev[i].ip);   // a confirmed attacker living inside this uploaded range
                    any = true;
                }
                if (any) liveRanges.Add(line); else deadRanges.Add(line);   // dead = no confirmed activity → review
                continue;
            }

            var ip = IpUtil.BareIp(line);
            if (ip is null) { ipv6OrBad.Add(line); continue; }
            if (evidence.TryGetValue(ip, out var e) && e) { confirmedIps.Add(ip); oldSingleKept++; }
            else singleReview.Add(ip);
        }

        Directory.CreateDirectory(outputDir);
        var stamp = DateTime.UtcNow.ToString("u");

        await File.WriteAllTextAsync(Path.Combine(outputDir, "consolidated-blocklist.txt"),
            $"# VPN Sentinel consolidated block list — confirmed attacker IPs FROM THE UPLOADED LIST only, {stamp}\n" +
            $"# {confirmedIps.Count} individual hosts (evidence-backed single IPs + attacker hosts inside the list's live ranges)\n" +
            string.Join('\n', confirmedIps) + "\n", ct);

        await File.WriteAllTextAsync(Path.Combine(outputDir, "live-ranges.txt"),
            $"# LIVE old ranges — still contain ≥1 confirmed attacker ({liveRanges.Count}); {stamp}\n" +
            "# Retired in favour of the specific IPs (already in the consolidated list) — we do NOT block the whole range.\n" +
            string.Join('\n', liveRanges.OrderBy(x => x, StringComparer.Ordinal)) + "\n", ct);

        await File.WriteAllTextAsync(Path.Combine(outputDir, "review-candidates.txt"),
            $"# REVIEW — old ranges with NO confirmed Sentinel attacker inside ({deadRanges.Count}) " +
            $"+ old single IPs never seen attack ({singleReview.Count}); {stamp}\n" +
            "# Held, NOT blocked and NOT unblocked. Vet before retiring — the firewall may have blocked a bad ASN we can't see.\n" +
            "## Ranges:\n" + string.Join('\n', deadRanges) +
            "\n## Single IPs:\n" + string.Join('\n', singleReview) + "\n", ct);

        if (ipv6OrBad.Count > 0)
            await File.WriteAllTextAsync(Path.Combine(outputDir, "ipv6-or-unparsed.txt"),
                $"# IPv6 ranges / unparsed old-list entries ({ipv6OrBad.Count}) — review manually; {stamp}\n" +
                string.Join('\n', ipv6OrBad) + "\n", ct);

        return new Result(oldEntries, oldRanges, liveRanges.Count, deadRanges.Count,
            oldSingleKept, singleReview.Count, ipv6OrBad.Count,
            confirmedIps.Count, confirmedIps.Count, outputDir);
    }
}
