using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using VpnSentinel.Data;
using VpnSentinel.Domain;

namespace VpnSentinel.Engine;

/// <summary>A managed public threat feed (config). Stored as JSON in AppSettings — no new table,
/// so it deploys to the live DB with no migration.
/// Action = "block" (default — IPs → blocklist) or "allow" (IPs → IP allowlist; domains skipped).
/// Domains are only routed under "allow"; with "block" they're detected and skipped (domain blocking is off).
/// Old stored feeds with no Action deserialize to null → treated as "block".</summary>
public record ThreatFeed(string Name, string Url, int IntervalHours = 24, bool Enabled = true, string? Action = "block");

/// <summary>Per-feed runtime state (last run, reachability, last count). Kept separate from config
/// so the worker and the admin page never clobber each other's writes.</summary>
public class ThreatFeedStatus
{
    public DateTime? LastRunUtc { get; set; }
    public bool Reachable { get; set; }
    public int Count { get; set; }    // new blocked this run
    public int Total { get; set; }    // unique IPs in the feed
    public string? Error { get; set; }
}

/// <summary>Load/save the threat-feed list + status from AppSettings (2000-char Value cap → keep the
/// list small; the UI/endpoint caps it).</summary>
public static class ThreatFeedStore
{
    public const string FeedsKey = "ThreatFeedImport.Feeds";
    public const string StatusKey = "ThreatFeedImport.Status";
    public const string EnabledKey = "ThreatFeedImport.Enabled";
    public const int MaxFeeds = 15;
    private static readonly JsonSerializerOptions J = new(JsonSerializerDefaults.Web);

    public static async Task<List<ThreatFeed>> LoadFeedsAsync(SentinelDbContext db, CancellationToken ct)
    {
        var s = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Key == FeedsKey, ct);
        if (string.IsNullOrWhiteSpace(s?.Value)) return new();
        try { return JsonSerializer.Deserialize<List<ThreatFeed>>(s.Value, J) ?? new(); } catch { return new(); }
    }

    public static async Task SaveFeedsAsync(SentinelDbContext db, List<ThreatFeed> feeds, CancellationToken ct)
    {
        await UpsertAsync(db, FeedsKey, JsonSerializer.Serialize(feeds, J), ct);
        await db.SaveChangesAsync(ct);
    }

    public static async Task<Dictionary<string, ThreatFeedStatus>> LoadStatusAsync(SentinelDbContext db, CancellationToken ct)
    {
        var s = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Key == StatusKey, ct);
        if (string.IsNullOrWhiteSpace(s?.Value)) return new();
        try { return JsonSerializer.Deserialize<Dictionary<string, ThreatFeedStatus>>(s.Value, J) ?? new(); } catch { return new(); }
    }

    public static async Task SaveStatusAsync(SentinelDbContext db, Dictionary<string, ThreatFeedStatus> status, CancellationToken ct)
    {
        await UpsertAsync(db, StatusKey, JsonSerializer.Serialize(status, J), ct);
        await db.SaveChangesAsync(ct);
    }

    private static async Task UpsertAsync(SentinelDbContext db, string key, string value, CancellationToken ct)
    {
        var s = await db.Settings.FirstOrDefaultAsync(x => x.Key == key, ct);
        if (s is null) db.Settings.Add(new AppSetting { Key = key, Value = value }); else s.Value = value;
    }
}
