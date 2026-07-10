using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;

namespace VpnSentinel.Feed;

/// <summary>Builds and publishes the FortiGate threat feed (newline IP list): GetFeedTextAsync (live endpoint) and
/// WriteStaticFileAsync (atomic file for IIS). Archival is daily + on-change.</summary>
public class FeedService
{
    private readonly SentinelDbContext _db;
    private readonly FeedOptions _opt;
    private readonly ILogger<FeedService> _log;
    private readonly string _feedPath;
    private readonly string _archiveDir;
    private readonly IReadOnlyList<string> _targets;

    // Last published count this process; -1 = none yet. Guards against a transient empty read overwriting
    // a non-empty feed. Static so it survives the per-tick scoped instances.
    private static int _lastPublishedEntryCount = -1;
    // Serializes publishing across the (scoped) instances different workers resolve, so the
    // empty-feed guard's read-check-write and the file move can't interleave.
    private static readonly SemaphoreSlim _publishGate = new(1, 1);

    public FeedService(SentinelDbContext db, RuntimeSettings runtime, ILogger<FeedService> log)
    {
        _db = db;
        _opt = runtime.Feed();   // resolved per scope/tick
        _log = log;
        _feedPath = SafeLocalPath(_opt.FeedFilePath, "App_Data/feed/blocklist.txt");
        _archiveDir = SafeLocalPath(_opt.ArchiveDirectory, "App_Data/feed/archive");

        // Primary + mirrors, deduped so we never write the same path twice.
        var targets = new List<string> { _feedPath };
        foreach (var mirror in _opt.MirrorFilePaths ?? Array.Empty<string>())
        {
            var resolved = ResolveMirror(mirror);
            if (resolved is not null &&
                !targets.Any(t => string.Equals(t, resolved, StringComparison.OrdinalIgnoreCase)))
                targets.Add(resolved);
        }
        _targets = targets;
    }

    // Skip (null) a Windows-style mirror path on non-Windows, else it becomes a junk file in the working dir.
    private string? ResolveMirror(string configured)
    {
        if (string.IsNullOrWhiteSpace(configured)) return null;
        if (OperatingSystem.IsWindows()) return configured;
        var looksWindows = configured.Contains('\\') ||
                           (configured.Length >= 2 && configured[1] == ':');
        if (looksWindows)
        {
            _log.LogWarning("Mirror feed path '{Configured}' is Windows-style on a non-Windows " +
                            "host; skipping that mirror.", configured);
            return null;
        }
        return configured;
    }

    // Remap a Windows-style path to a local fallback on non-Windows (else it becomes a junk file that breaks MSBuild globbing).
    private string SafeLocalPath(string configured, string fallback)
    {
        if (OperatingSystem.IsWindows()) return configured;
        var looksWindows = configured.Contains('\\') ||
                           (configured.Length >= 2 && configured[1] == ':');
        if (!looksWindows) return configured;
        _log.LogWarning("Feed path '{Configured}' is Windows-style on a non-Windows host; " +
                        "using local fallback '{Fallback}'.", configured, fallback);
        return fallback;
    }

    /// <summary>The active block IPs, allowlist-filtered, capped, deduped, in stable append order.</summary>
    public async Task<IReadOnlyList<string>> GetActiveBlockIpsAsync(CancellationToken ct)
    {
        var allow = await AllowlistMatcher.LoadAsync(_db, ct);
        // Private/reserved/link-local/metadata addresses must never be published either.
        static bool IsPrivate(string s)
        {
            var addr = s.Contains('/') ? s[..s.IndexOf('/')] : s;
            return IPAddress.TryParse(addr, out var ip) && IpUtil.IsPrivateOrReserved(ip);
        }
        var now = DateTime.UtcNow;

        // Order by first-blocked time (then Id) so existing entries never shift. Do NOT sort by IP string.
        var ordered = await _db.IpBlocks
            .Where(b => (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)
                        && b.ExpiresAtUtc > now)
            .GroupBy(b => b.IpAddress)
            .Select(g => new
            {
                Ip = g.Key,
                FirstBlockedAtUtc = g.Min(b => b.BlockedAtUtc),
                FirstId = g.Min(b => b.Id)
            })
            .OrderBy(x => x.FirstBlockedAtUtc)
            .ThenBy(x => x.FirstId)
            .Select(x => x.Ip)
            .ToListAsync(ct);

        // Defense in depth: allowlist filter again at publish time. Optionally drop IPv6 (colon = IPv6,
        // never IPv4) when the deployment's FortiGate object can't consume v6.
        var filtered = ordered.Where(ip => !allow.IsAllowlisted(ip))
                              .Where(ip => !IsPrivate(ip))               // never block private/reserved IPs
                              .Where(ip => !_opt.ExcludeIpv6 || !ip.Contains(':'))
                              .Take(_opt.MaxEntries)
                              .ToList();

        if (ordered.Count > _opt.MaxEntries)
            _log.LogWarning("Feed truncated to MaxEntries={Max} ({Total} active blocks)",
                _opt.MaxEntries, ordered.Count);

        return filtered;
    }

    public async Task<string> GetFeedTextAsync(CancellationToken ct)
    {
        var ips = await GetActiveBlockIpsAsync(ct);
        var sb = new StringBuilder();
        sb.Append("# VPN Login Sentinel | FortiGate threat feed\n");
        sb.Append($"# generated {DateTime.UtcNow:u} | entries {ips.Count}\n");
        foreach (var ip in ips) sb.Append(ip).Append('\n');
        return sb.ToString();
    }

    /// <summary>Atomically writes the static feed if content changed. True if (re)written.</summary>
    public async Task<bool> WriteStaticFileAsync(CancellationToken ct)
    {
        if (!_opt.WriteStaticFile) return false;

        await _publishGate.WaitAsync(ct);
        try
        {
        // A transient DB failure here must not crash the caller — skip this round. Real cancellation still honored.
        string text;
        try
        {
            text = await GetFeedTextAsync(ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Feed publish skipped: could not read the active block set");
            return false;
        }
        // Hash IP lines only, not the volatile "# generated" header, else change detection never matches.
        var newHash = ContentHash(text);

        // Empty result after a prior non-empty publish is almost certainly a transient read — refuse to
        // overwrite and un-block everything. First-run zero is allowed (_lastPublishedEntryCount stays -1).
        var newEntryCount = text.Split('\n').Count(l => l.Length > 0 && !l.StartsWith('#'));
        if (newEntryCount == 0 && _lastPublishedEntryCount > 0)
        {
            _log.LogWarning("Feed publish skipped: computed 0 entries but {Prev} were previously " +
                "published this process — refusing to overwrite a non-empty feed with an empty one " +
                "(likely a transient block-set read).", _lastPublishedEntryCount);
            return false;
        }

        // One unwritable target must not stop the others — log and continue.
        var wroteAny = false;
        foreach (var path in _targets)
        {
            try
            {
                if (await WriteTargetAsync(path, text, newHash, ct))
                {
                    wroteAny = true;
                    _log.LogInformation("Feed published to {Path}", path);
                }
            }
            catch (Exception ex)
            {
                _log.LogError(ex, "Failed to publish feed to {Path}", path);
            }
        }

        if (!wroteAny) return false;

        var entryCount = newEntryCount;
        _db.FeedAudit.Add(new FeedAudit
        {
            Action = FeedAction.Regenerate,
            TimestampUtc = DateTime.UtcNow,
            EntryCount = entryCount,
            FeedHash = newHash,
            Detail = "atomic static-file publish"
        });
        await _db.SaveChangesAsync(ct);

        if (_opt.ArchiveDaily) await ArchiveDailyAsync(text, ct);

        _lastPublishedEntryCount = entryCount;

        _log.LogInformation("Feed published: {Count} entries, hash {Hash}", entryCount, newHash[..8]);
        return true;
        }
        finally { _publishGate.Release(); }
    }

    /// <summary>Atomically writes one target, with per-target change detection. True if (re)written.</summary>
    private async Task<bool> WriteTargetAsync(string path, string text, string newHash, CancellationToken ct)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        // Skip the write if content is identical.
        if (_opt.RegenerateOnChangeOnly && File.Exists(path))
        {
            var current = await File.ReadAllTextAsync(path, ct);
            if (ContentHash(current) == newHash)
                return false;
        }

        // Atomic write so FortiGate never polls a half-written file.
        var tmp = path + ".tmp";
        await File.WriteAllTextAsync(tmp, text, new UTF8Encoding(false), ct);
        File.Move(tmp, path, overwrite: true);
        return true;
    }

    /// <summary>One snapshot per UTC day; subsequent same-day writes overwrite it.</summary>
    private async Task ArchiveDailyAsync(string text, CancellationToken ct)
    {
        Directory.CreateDirectory(_archiveDir);
        var name = $"blocklist-{DateTime.UtcNow:yyyyMMdd}.txt";
        var archivePath = Path.Combine(_archiveDir, name);

        var existed = File.Exists(archivePath);
        await File.WriteAllTextAsync(archivePath, text, new UTF8Encoding(false), ct);

        if (!existed)
        {
            _db.FeedAudit.Add(new FeedAudit
            {
                Action = FeedAction.Archive,
                TimestampUtc = DateTime.UtcNow,
                Detail = name
            });
            await _db.SaveChangesAsync(ct);
        }
    }

    private static string Sha256(string s)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(s));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>Hash of IP lines only, ignoring the volatile "# generated" header.</summary>
    private static string ContentHash(string text) =>
        Sha256(string.Join('\n', text.Split('\n').Where(l => l.Length > 0 && !l.StartsWith('#'))));
}
