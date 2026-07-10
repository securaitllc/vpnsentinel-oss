using System.Globalization;

namespace VpnSentinel.Api;

/// <summary>Resolves a time window from either a range token or explicit from/to dates.</summary>
public static class Ranges
{
    /// <summary>Returns (fromUtc, toUtc). fromUtc null = all time.</summary>
    public static (DateTime? From, DateTime To) Resolve(string? range, string? from, string? to)
    {
        var toUtc = ParseUtc(to) ?? DateTime.UtcNow;

        if (ParseUtc(from) is { } f)
            return (f, toUtc);

        DateTime? fromUtc = range?.ToLowerInvariant() switch
        {
            "5m" => toUtc.AddMinutes(-5),
            "15m" => toUtc.AddMinutes(-15),
            "30m" => toUtc.AddMinutes(-30),
            "1h" => toUtc.AddHours(-1),
            "8h" => toUtc.AddHours(-8),
            "12h" => toUtc.AddHours(-12),
            "24h" or "day" => toUtc.AddDays(-1),
            "7d" or "week" => toUtc.AddDays(-7),
            "30d" or "month" => toUtc.AddDays(-30),
            "1y" or "year" => toUtc.AddYears(-1),
            _ => null
        };
        return (fromUtc, toUtc);
    }

    private static DateTime? ParseUtc(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        if (DateTime.TryParse(s, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var dt))
            return dt;
        return null;
    }
}
