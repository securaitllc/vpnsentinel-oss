using Microsoft.EntityFrameworkCore;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;

namespace VpnSentinel.Api;

/// <summary>Generates demo offenders so the dashboard isn't empty in dev/eval. Not for production.</summary>
public static class DemoData
{
    private static readonly (string Asn, string Name, string Cc, string Abuse)[] Asns =
    {
        ("AS13335", "CLOUDFLARENET", "US", "abuse@cloudflare.com"),
        ("AS4837", "CHINA169-BACKBONE", "CN", "abuse@chinaunicom.cn"),
        ("AS9009", "M247", "GB", "abuse@m247.com"),
        ("AS14061", "DIGITALOCEAN-ASN", "US", "abuse@digitalocean.com"),
        ("AS16509", "AMAZON-02", "US", "abuse@amazonaws.com"),
        ("AS49505", "SELECTEL", "RU", "abuse@selectel.ru"),
        ("AS24940", "HETZNER-AS", "DE", "abuse@hetzner.com"),
        ("AS45102", "ALIBABA-CN-NET", "CN", "abuse@list.alibaba-inc.com"),
        ("AS3462", "HINET", "TW", "abuse@hinet.net"),
        ("AS8075", "MICROSOFT-CORP", "US", "abuse@microsoft.com"),
        ("AS20473", "AS-VULTR", "US", "abuse@vultr.com"),
        ("AS134963", "FPT-TELECOM", "VN", "abuse@fpt.vn"),
    };

    private static readonly Dictionary<string, (string Region, string City)> DemoGeo = new()
    {
        ["US"] = ("Virginia", "Ashburn"), ["CN"] = ("Beijing", "Beijing"),
        ["GB"] = ("England", "London"),   ["RU"] = ("Moscow", "Moscow"),
        ["DE"] = ("Bavaria", "Nuremberg"),["TW"] = ("Taipei", "Taipei"),
        ["VN"] = ("Hanoi", "Hanoi"),
    };

    public static async Task<object> SeedAsync(
        SentinelDbContext db, int count, int blockMonths, CancellationToken ct)
    {
        var rnd = new Random(2026);
        var now = DateTime.UtcNow;
        var firewalls = new[] { "FW-HQ-01", "FW-DC-01", "FW-Branch-NYC", "FW-Branch-LON", "FW-DR-01" };
        int created = 0, failures = 0, blocks = 0;

        for (int i = 0; i < count; i++)
        {
            var ip = $"{rnd.Next(11, 223)}.{rnd.Next(0, 255)}.{rnd.Next(0, 255)}.{rnd.Next(1, 254)}";
            if (await db.Offenders.AnyAsync(o => o.IpAddress == ip, ct)) continue;

            var asn = Asns[rnd.Next(Asns.Length)];
            var spreadDays = rnd.Next(0, 365);
            var first = now.AddDays(-spreadDays).AddHours(-rnd.Next(0, 24));
            var failCount = rnd.Next(1, 90);

            var o = new Offender
            {
                IpAddress = ip, FirstSeenUtc = first, LastSeenUtc = first,
                AsnNumber = asn.Asn, AsnName = asn.Name, Asn = $"{asn.Asn} {asn.Name}",
                CountryCode = asn.Cc, EnrichedAtUtc = now,
                AbuseEmail = rnd.Next(0, 3) == 0 ? asn.Abuse : null,
                AbuseCheckedAtUtc = rnd.Next(0, 3) == 0 ? now : null,
            };
            db.Offenders.Add(o);
            await db.SaveChangesAsync(ct);

            var primaryFw = firewalls[rnd.Next(firewalls.Length)];
            var fwSet = new HashSet<string> { primaryFw };
            var days = new HashSet<DateTime>();
            for (int f = 0; f < failCount; f++)
            {
                var ts = first.AddMinutes(rnd.Next(0, Math.Max(1, spreadDays) * 24 * 60 + 60));
                if (ts > now) ts = now;
                days.Add(ts.Date);
                if (ts > o.LastSeenUtc) o.LastSeenUtc = ts;
                var fw = rnd.Next(0, 6) == 0 ? firewalls[rnd.Next(firewalls.Length)] : primaryFw;
                fwSet.Add(fw);
                db.LoginFailures.Add(new LoginFailure
                {
                    OffenderId = o.Id, IpAddress = ip, Username = $"svc_{rnd.Next(1, 40)}",
                    TimestampUtc = ts, Source = HarvestSource.Manual, FirewallName = fw,
                    SourceEventId = $"demo-{ip}-{f}"
                });
                failures++;
            }
            o.TotalFailures = failCount;
            o.DistinctDays = days.Count;
            o.Firewalls = string.Join(", ", fwSet.OrderBy(x => x));
            o.RiskScore = RiskScorer.Score(o);

            // Synthetic IPQS-style reputation to populate the IP-detail layout in demo mode.
            var dataCenters = new HashSet<string> { "DIGITALOCEAN-ASN", "AMAZON-02", "HETZNER-AS",
                "AS-VULTR", "M247", "SELECTEL" };
            bool isDc = dataCenters.Contains(asn.Name);
            o.ConnectionType = isDc ? "Data Center"
                : (asn.Name is "CLOUDFLARENET" or "MICROSOFT-CORP" ? "Corporate" : "Residential");
            o.Isp = asn.Name;
            o.Region = DemoGeo.TryGetValue(asn.Cc, out var g) ? g.Region : null;
            o.City = DemoGeo.TryGetValue(asn.Cc, out g) ? g.City : null;
            int fraud = Math.Clamp((isDc ? 55 : 15) + failCount / 2 + rnd.Next(0, 20), 0, 100);
            o.FraudScore = fraud;
            o.RecentAbuse = failCount >= 30;
            o.BotStatus = isDc && failCount >= 40;
            o.IsMobile = false;
            o.AbuseVelocity = failCount >= 50 ? "high" : failCount >= 20 ? "medium" : "low";
            var anonRoll = rnd.Next(0, 100);
            if (isDc && anonRoll < 12) { o.IsTor = true; o.IsAnonymizer = true; o.AnonymizerKind = "Tor exit"; }
            else if (isDc && anonRoll < 35) { o.IsVpn = true; o.IsAnonymizer = true; o.AnonymizerKind = "VPN"; }
            else if (anonRoll < 8) { o.IsProxy = true; o.IsAnonymizer = true; o.AnonymizerKind = "Proxy"; }
            o.AbuseConfidence = o.RiskScore >= 60 ? Math.Clamp(fraud - rnd.Next(0, 15), 0, 100) : null;

            if (rnd.Next(0, 5) == 0) { o.IsWatched = true; o.Tags = "watch,recurring"; }
            if (rnd.Next(0, 6) == 0) o.Notes = "Flagged during demo review — monitor for re-offense.";
            if (o.RiskScore >= 75) o.Tags = (o.Tags == null ? "" : o.Tags + ",") + "high-risk";

            // Spread across the lifecycle so every status has data.
            var roll = rnd.Next(0, 100);
            var qualifies = failCount >= 25 && days.Count >= 2;
            if (roll < 6) // allowlisted
            {
                o.Status = OffenderStatus.Allowlisted;
                if (!await db.Allowlist.AnyAsync(a => a.IpOrCidr == ip, ct))
                    db.Allowlist.Add(new AllowlistEntry { IpOrCidr = ip, Reason = "demo allowlist",
                        AddedBy = "demo", AddedAtUtc = now });
            }
            else if (qualifies && roll < 70) // active block (some fast-lane)
            {
                o.Status = OffenderStatus.Blocked;
                var fast = rnd.Next(0, 4) == 0;
                db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = ip,
                    BlockedAtUtc = fast ? now.AddHours(-2) : first,
                    ExpiresAtUtc = fast ? now.AddHours(22) : now.AddMonths(blockMonths),
                    Status = BlockStatus.Active, IsFastLane = fast,
                    Reason = fast ? $"fast-lane: {failCount} failures in 60m"
                                  : $"{failCount} failures over {days.Count} days" });
                blocks++;
            }
            else if (qualifies && roll < 82) // expired, pending human review
            {
                o.Status = OffenderStatus.PendingReview;
                db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = ip,
                    BlockedAtUtc = first.AddMonths(-blockMonths), ExpiresAtUtc = now.AddDays(-3),
                    Status = BlockStatus.Expired, Reason = "block expired, still dirty" });
            }
            else if (qualifies && roll < 90) // verified clean, cleared
            {
                o.Status = OffenderStatus.Cleared;
                db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = ip,
                    BlockedAtUtc = first, ExpiresAtUtc = now.AddMonths(blockMonths),
                    Status = BlockStatus.Cleared, UnblockedAtUtc = now, UnblockedBy = "auto-review:clean",
                    Reason = "verified clean" });

            }
            else o.Status = OffenderStatus.Watching;

            await db.SaveChangesAsync(ct);
            created++;
        }

        return new { seededOffenders = created, failures, blocks };
    }
}
