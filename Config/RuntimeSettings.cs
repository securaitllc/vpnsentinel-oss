using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using VpnSentinel.Auth;
using VpnSentinel.Data;
using VpnSentinel.Security;

namespace VpnSentinel.Config;

/// <summary>Resolves config as runtime AppSetting (if present) → appsettings default. Secrets decrypted only in memory.
/// The AppSettings snapshot is cached (15s TTL); <see cref="Invalidate"/> drops it so an Admin Save applies immediately.</summary>
public sealed class RuntimeSettings
{
    private readonly IServiceScopeFactory _scopes;
    private readonly SecretProtector _secrets;
    private readonly SentinelOptions _def;

    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(15);
    private readonly object _lock = new();
    private Dictionary<string, string?> _cache = new(StringComparer.Ordinal);
    private DateTime _loadedUtc = DateTime.MinValue;

    public RuntimeSettings(IServiceScopeFactory scopes, SecretProtector secrets, IOptions<SentinelOptions> opt)
    {
        _scopes = scopes;
        _secrets = secrets;
        _def = opt.Value;
    }

    /// <summary>Force the next read to reload from the DB.</summary>
    public void Invalidate()
    {
        lock (_lock) _loadedUtc = DateTime.MinValue;
    }

    private Dictionary<string, string?> Snapshot()
    {
        lock (_lock)
        {
            if (DateTime.UtcNow - _loadedUtc < Ttl) return _cache;
            try
            {
                using var scope = _scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();
                _cache = db.Settings.AsNoTracking().ToDictionary(s => s.Key, s => s.Value, StringComparer.Ordinal);
                _loadedUtc = DateTime.UtcNow;
            }
            catch
            {
                // DB unavailable (e.g. early startup): fall back to last snapshot, don't stamp _loadedUtc so we retry soon.
            }
            return _cache;
        }
    }

    private string? Raw(string key) => Snapshot().TryGetValue(key, out var v) ? v : null;
    private string Str(string key, string def) { var v = Raw(key); return string.IsNullOrWhiteSpace(v) ? def : v.Trim(); }
    private int Int(string key, int def) => int.TryParse(Raw(key), out var n) ? n : def;
    private bool Bool(string key, bool def)
    {
        var v = Raw(key)?.Trim();
        if (string.IsNullOrEmpty(v)) return def;
        return v.Equals("true", StringComparison.OrdinalIgnoreCase) || v == "1"
            || v.Equals("yes", StringComparison.OrdinalIgnoreCase);
    }
    private string Secret(string key, string def)
    {
        var v = Raw(key);
        return string.IsNullOrWhiteSpace(v) ? def : (_secrets.Unprotect(v) ?? def);
    }
    /// <summary>string[] from a delimited AppSetting. No row → default; empty row → empty array (lets admin clear a list).</summary>
    private string[] Strs(string key, string[] def)
    {
        var v = Raw(key);
        if (v is null) return def;
        return v.Split(new[] { '\n', '\r', ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    /// <summary>"SslVpn" / "IPsec" — drives the FortiAnalyzer log filter.</summary>
    public string VpnType => Str(Keys.VpnType, _def.VpnType);

    /// <summary>True only when harvesting is enabled and a base URL is configured.</summary>
    public bool FortiAnalyzerEnabled =>
        Bool(Keys.Faz.Enabled, _def.Harvest.EnableFortiAnalyzer) &&
        !string.IsNullOrWhiteSpace(Str(Keys.Faz.BaseUrl, _def.FortiAnalyzer.BaseUrl));

    /// <summary>Effective FortiAnalyzer options (decrypted API key).</summary>
    public FortiAnalyzerOptions FortiAnalyzer()
    {
        var d = _def.FortiAnalyzer;
        return new FortiAnalyzerOptions
        {
            BaseUrl = Str(Keys.Faz.BaseUrl, d.BaseUrl),
            Adom = Str(Keys.Faz.Adom, d.Adom),
            ApiUser = Str(Keys.Faz.ApiUser, d.ApiUser),
            ApiKey = Secret(Keys.Faz.ApiKey, d.ApiKey),
            Insecure = Bool(Keys.Faz.Insecure, d.Insecure),
            DeviceId = Str(Keys.Faz.DeviceId, d.DeviceId),
            SearchTimeoutSeconds = Int(Keys.Faz.SearchTimeoutSeconds, d.SearchTimeoutSeconds),
        };
    }

    public HarvestOptions Harvest()
    {
        var d = _def.Harvest;
        return new HarvestOptions
        {
            IntervalMinutes = Int(Keys.Harvest.IntervalMinutes, d.IntervalMinutes),
            LookbackMinutes = Int(Keys.Harvest.LookbackMinutes, d.LookbackMinutes),
            EnableFortiAnalyzer = Bool(Keys.Faz.Enabled, d.EnableFortiAnalyzer),
            MaxCatchupHours = Int(Keys.Harvest.MaxCatchupHours, d.MaxCatchupHours),
        };
    }

    public int BlockEvalIntervalMinutes => Int(Keys.Block.EvalIntervalMinutes, _def.BlockPolicy.EvaluationIntervalMinutes);

    /// <summary>Effective port-scan / probe options.</summary>
    public ProbeOptions Probe()
    {
        var d = _def.Probe;
        return new ProbeOptions
        {
            Enabled = Bool(Keys.Probe.Enabled, d.Enabled),
            FazLogType = Str(Keys.Probe.FazLogType, d.FazLogType),
            FazFilter = Str(Keys.Probe.FazFilter, d.FazFilter),
            MinEventsToBlock = Int(Keys.Probe.MinEventsToBlock, d.MinEventsToBlock),
            MinPortsToBlock = Int(Keys.Probe.MinPortsToBlock, d.MinPortsToBlock),
            WindowMinutes = Int(Keys.Probe.WindowMinutes, d.WindowMinutes),
            AutoBlock = Bool(Keys.Probe.AutoBlock, d.AutoBlock),
            RetentionDays = Int(Keys.Probe.RetentionDays, d.RetentionDays),
        };
    }

    /// <summary>Shared secret for POST /api/ingest/probe (decrypted). Blank = push ingestion disabled (closed by default).</summary>
    public string ProbeIngestToken => Secret(Keys.Probe.IngestToken, "");

    public ReviewOptions Review()
    {
        var d = _def.Review;
        return new ReviewOptions
        {
            IntervalHours = Int(Keys.Review.IntervalHours, d.IntervalHours),
            DaysBeforeExpiryToReview = Int(Keys.Review.DaysBeforeExpiry, d.DaysBeforeExpiryToReview),
            MinRiskToTrustClean = d.MinRiskToTrustClean,
            MaxAbuseConfidenceToUnblock = d.MaxAbuseConfidenceToUnblock,
            AutoUnblockOnClean = Bool(Keys.Review.AutoUnblockOnClean, d.AutoUnblockOnClean),
        };
    }

    public EnrichmentOptions Enrichment()
    {
        var d = _def.Enrichment;
        return new EnrichmentOptions
        {
            Provider = d.Provider,   // active provider resolved separately
            IntervalMinutes = Int(Keys.Enrich.IntervalMinutes, d.IntervalMinutes),
            BatchMax = Int(Keys.Enrich.BatchMax, d.BatchMax),
            RecheckBlankAfterHours = Int(Keys.Enrich.RecheckBlankAfterHours, d.RecheckBlankAfterHours),
        };
    }

    public RetentionOptions Retention()
    {
        var d = _def.Retention;
        return new RetentionOptions
        {
            RawFailureDays = Int(Keys.Retention.RawFailureDays, d.RawFailureDays),
            CleanupIntervalHours = Int(Keys.Retention.CleanupIntervalHours, d.CleanupIntervalHours),
        };
    }

    public NotificationOptions Notification()
    {
        var d = _def.Notification;
        return new NotificationOptions
        {
            Enabled = Bool(Keys.Notif.Enabled, d.Enabled),
            IntervalMinutes = Int(Keys.Notif.IntervalMinutes, d.IntervalMinutes),
            DashboardUrl = Str(Keys.Notif.DashboardUrl, d.DashboardUrl),
        };
    }

    public FeedOptions Feed()
    {
        var d = _def.Feed;
        return new FeedOptions
        {
            RegenerateOnChangeOnly = Bool(Keys.Feed.RegenerateOnChangeOnly, d.RegenerateOnChangeOnly),
            PublishIntervalMinutes = Int(Keys.Feed.PublishIntervalMinutes, d.PublishIntervalMinutes),
            FeedFilePath = Str(Keys.Feed.FeedFilePath, d.FeedFilePath),
            MirrorFilePaths = Strs(Keys.Feed.MirrorFilePaths, d.MirrorFilePaths),
            MaxEntries = Int(Keys.Feed.MaxEntries, d.MaxEntries),
            ArchiveDirectory = Str(Keys.Feed.ArchiveDirectory, d.ArchiveDirectory),
            ArchiveDaily = Bool(Keys.Feed.ArchiveDaily, d.ArchiveDaily),
            WriteStaticFile = Bool(Keys.Feed.WriteStaticFile, d.WriteStaticFile),
            ExcludeIpv6 = Bool(Keys.Feed.ExcludeIpv6, d.ExcludeIpv6),
            PublicBaseUrl = Str(Keys.Feed.PublicBaseUrl, d.PublicBaseUrl),
        };
    }

    /// <summary>Canonical AppSetting keys for runtime-editable config.</summary>

    public static class Keys
    {
        public const string VpnType = "VpnType";

        public static class Faz
        {
            public const string Enabled = "Harvest.EnableFortiAnalyzer";
            public const string BaseUrl = "FortiAnalyzer.BaseUrl";
            public const string Adom = "FortiAnalyzer.Adom";
            public const string ApiUser = "FortiAnalyzer.ApiUser";
            public const string ApiKey = "FortiAnalyzer.ApiKey";          // encrypted at rest
            public const string Insecure = "FortiAnalyzer.Insecure";
            public const string DeviceId = "FortiAnalyzer.DeviceId";
            public const string SearchTimeoutSeconds = "FortiAnalyzer.SearchTimeoutSeconds";
        }

        public static class Harvest
        {
            public const string IntervalMinutes = "Harvest.IntervalMinutes";
            public const string LookbackMinutes = "Harvest.LookbackMinutes";
            public const string MaxCatchupHours = "Harvest.MaxCatchupHours";
        }

        public static class Block
        {
            public const string EvalIntervalMinutes = "BlockPolicy.EvaluationIntervalMinutes";
        }

        public static class Probe
        {
            public const string Enabled = "Probe.Enabled";
            public const string FazLogType = "Probe.FazLogType";
            public const string FazFilter = "Probe.FazFilter";
            public const string MinEventsToBlock = "Probe.MinEventsToBlock";
            public const string MinPortsToBlock = "Probe.MinPortsToBlock";
            public const string WindowMinutes = "Probe.WindowMinutes";
            public const string AutoBlock = "Probe.AutoBlock";
            public const string RetentionDays = "Probe.RetentionDays";
            public const string IngestToken = "Probe.IngestToken";          // encrypted at rest
        }

        public static class Review
        {
            public const string IntervalHours = "Review.IntervalHours";
            public const string DaysBeforeExpiry = "Review.DaysBeforeExpiryToReview";
            public const string AutoUnblockOnClean = "Review.AutoUnblockOnClean";
        }

        public static class Enrich
        {
            public const string IntervalMinutes = "Enrichment.IntervalMinutes";
            public const string BatchMax = "Enrichment.BatchMax";
            public const string RecheckBlankAfterHours = "Enrichment.RecheckBlankAfterHours";
        }

        public static class Retention
        {
            public const string RawFailureDays = "Retention.RawFailureDays";
            public const string CleanupIntervalHours = "Retention.CleanupIntervalHours";
        }

        public static class Notif
        {
            public const string Enabled = "Notification.Enabled";
            public const string IntervalMinutes = "Notification.IntervalMinutes";
            public const string DashboardUrl = "Notification.DashboardUrl";
        }

        public static class Feed
        {
            public const string RegenerateOnChangeOnly = "Feed.RegenerateOnChangeOnly";
            public const string PublishIntervalMinutes = "Feed.PublishIntervalMinutes";
            public const string FeedFilePath = "Feed.FeedFilePath";
            public const string MirrorFilePaths = "Feed.MirrorFilePaths";
            public const string MaxEntries = "Feed.MaxEntries";
            public const string ArchiveDirectory = "Feed.ArchiveDirectory";
            public const string ArchiveDaily = "Feed.ArchiveDaily";
            public const string WriteStaticFile = "Feed.WriteStaticFile";
            public const string ExcludeIpv6 = "Feed.ExcludeIpv6";
            public const string PublicBaseUrl = "Feed.PublicBaseUrl";
        }

    }
}

