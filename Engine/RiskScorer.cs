using VpnSentinel.Domain;

namespace VpnSentinel.Engine;

/// <summary>Composite 0-100 risk score from volume, persistence, ASN type, and geo. Pure function.</summary>
public static class RiskScorer
{
    // Hosting / VPS / bulletproof ASNs commonly used for abuse.
    private static readonly HashSet<string> HighRiskAsns = new(StringComparer.OrdinalIgnoreCase)
    {
        "AS14061", "AS16509", "AS24940", "AS20473", "AS49505", "AS9009", "AS14618", "AS45102",
        "AS134963", "AS208046", "AS210644", "AS3462",
    };

    private static readonly HashSet<string> HighRiskCc = new(StringComparer.OrdinalIgnoreCase)
    {
        "CN", "RU", "VN", "BR", "IN", "IR", "KP", "NG", "UA",
    };

    public static int Score(Offender o)
    {
        double vol = Math.Min(40, o.TotalFailures * 0.5);          // up to 40
        double persist = Math.Min(25, o.DistinctDays * 3.2);       // up to 25
        double asn = (o.AsnNumber != null && HighRiskAsns.Contains(o.AsnNumber)) ? 20 : 5;
        double geo = (o.CountryCode != null && HighRiskCc.Contains(o.CountryCode)) ? 15 : 4;

        return (int)Math.Round(Math.Min(100, vol + persist + asn + geo));
    }

    public static string Band(int score) =>
        score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";
}
