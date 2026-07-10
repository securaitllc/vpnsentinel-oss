using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using VpnSentinel.Config;
using VpnSentinel.Domain;

namespace VpnSentinel.Sources;

public class FortiAnalyzerSource : IOffenderSource
{
    private readonly RuntimeSettings _runtime;
    private readonly HttpClient _http;
    private readonly ILogger<FortiAnalyzerSource> _log;
    private readonly HarvestProgress _progress;
    private readonly HarvestHealth _health;

    // Resolved per FetchAsync (runtime overlay → appsettings); API key decrypted only in memory.
    private FortiAnalyzerOptions _opt = new();
    private string _vpnType = "SslVpn";
    private bool _sampleLogged;   // one-shot per harvest: log the first row's fields/timestamp for diagnostics

    public string Name => "FortiAnalyzer";

    public bool Enabled => _runtime.FortiAnalyzerEnabled;

    public FortiAnalyzerSource(
        RuntimeSettings runtime,
        IHttpClientFactory httpFactory,
        ILogger<FortiAnalyzerSource> log,
        HarvestProgress progress,
        HarvestHealth health)
    {
        _runtime = runtime;
        _http = httpFactory.CreateClient(nameof(FortiAnalyzerSource));
        _log = log;
        _progress = progress;
        _health = health;
    }

    // FortiOS varies the IPsec failure signature across releases — confirm field/action values for your version.
    private const string SslFilter   = "subtype=vpn and action=\"ssl-login-fail\"";
    private const string IPsecFilter = "subtype=vpn and action=\"negotiate\" and status=\"failure\"";

    // VpnType=SslVpn (default) | IPsec | Both. Both ORs the filters; some FAZ versions reject grouped OR.
    private string VpnFilter => _vpnType.ToLowerInvariant() switch
    {
        "ipsec" => IPsecFilter,
        "both"  => $"subtype=vpn and (action=\"ssl-login-fail\" or (action=\"negotiate\" and status=\"failure\"))",
        _       => SslFilter,
    };

    public Task<HarvestResult> FetchAsync(DateTime sinceUtc, CancellationToken ct)
        => FetchRangeAsync(sinceUtc, DateTime.UtcNow, ct);

    /// <summary>Harvest a bounded [sinceUtc, untilUtc] range by walking absolute epoch windows backward from
    /// untilUtc to sinceUtc — each window under FAZ's ~250k scan cap. Used live (until = now) and by the
    /// day-by-day background backfill (which ingests each slice as it goes).</summary>
    public async Task<HarvestResult> FetchRangeAsync(DateTime sinceUtc, DateTime untilUtc, CancellationToken ct)
    {
        _opt = _runtime.FortiAnalyzer();
        _vpnType = _runtime.VpnType;
        if (!Enabled || string.IsNullOrWhiteSpace(_opt.BaseUrl)) return HarvestResult.Empty;

        try
        {
            // This FAZ ignores last-n-hours (it always scans the most-recent ~250k logs ≈ ~1.5h) but honors an
            // ABSOLUTE epoch start/end EXACTLY (verified). One search can't scan past ~250k logs, so we WALK the
            // range backwards: query [since, windowEnd], drain it fully, then move windowEnd down to the OLDEST
            // event we got and repeat — until we reach `since`. Each step stays under the scan cap, so nothing is
            // ever truncated regardless of volume or how far back we go.
            var now = DateTime.UtcNow;
            if (untilUtc > now) untilUtc = now;
            if (sinceUtc >= untilUtc) return HarvestResult.Empty;
            var minSince = now.AddDays(-90);                 // FAZ retention ceiling; don't query absurd ranges
            if (sinceUtc < minSince) sinceUtc = minSince;

            _sampleLogged = false;
            var results = new List<FailedLogin>();
            bool complete = true;
            var deadline = now.AddSeconds(Math.Max(60, _opt.SearchTimeoutSeconds));
            var windowEnd = untilUtc;
            int guard = 0;
            while (windowEnd > sinceUtc.AddMinutes(1) && !ct.IsCancellationRequested)
            {
                if (DateTime.UtcNow >= deadline || ++guard > 2000)
                {
                    complete = false;
                    _log.LogWarning("FortiAnalyzer: harvest hit its time/step limit at {Rows} rows (still at {End:u} > since {Since:u}) — partial; high-water held.",
                        results.Count, windowEnd, sinceUtc);
                    break;
                }

                var (rows, minTs, windowOk) = await DrainWindowAsync(sinceUtc, windowEnd, ct);
                if (!windowOk) complete = false;
                results.AddRange(rows);
                _progress.Report(Name, 100, results.Count, "paging");

                if (rows.Count == 0 || minTs is null) break;          // nothing left in [since, windowEnd]
                if (minTs.Value <= sinceUtc.AddMinutes(1)) break;     // reached the start → fully covered
                if (minTs.Value >= windowEnd) break;                  // no backward progress (safety)
                windowEnd = minTs.Value;                              // next: the older part [since, minTs]
            }

            _log.LogInformation("FortiAnalyzer: harvested {Count} failed logins {Since:u}..{Until:u} in {Steps} window(s) ({State})",
                results.Count, sinceUtc, untilUtc, guard, complete ? "complete" : "partial — retried next tick");
            if (complete) _health.RecordSuccess(Name, results.Count);
            else _health.RecordFailure(Name, HarvestStatusKind.QueryError,
                $"Partial harvest ({results.Count} rows) — high-water held, window retried.");
            return new HarvestResult(results, complete);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw; // host shutdown, not a FAZ failure
        }
        catch (Exception ex)
        {
            var (kind, msg) = Classify(ex);
            _health.RecordFailure(Name, kind, msg);
            _log.LogError(ex, "FortiAnalyzer harvest failed ({Kind}): {Msg}", kind, msg);
            return new HarvestResult(Array.Empty<FailedLogin>(), false);
        }
    }

    // ─────────────────────────── Port-scan / probe pull ───────────────────────────
    // FortiGate IPS / DoS-anomaly logs (scans, probes). Mirrors the failed-login walk but with a
    // configurable filter + logtype (FortiOS varies where scan signatures land), reusing the same
    // JSON-RPC plumbing, backward-window walk, and timestamp parsing. VALIDATE the filter/logtype against
    // a live FAZ with DiagnoseProbesAsync before relying on the pull — defaults target DoS anomaly rows.
    private string _probeFilter = "subtype=vpn and action=\"ssl-alert\"";
    private string _probeLogType = "event";

    /// <summary>Pull scan/probe events in [sinceUtc, now], walking windows backward like the login harvest.
    /// No-op (Empty) unless Probe.Enabled and a FAZ URL are set.</summary>
    public async Task<ProbeHarvestResult> FetchProbesAsync(DateTime sinceUtc, CancellationToken ct)
    {
        _opt = _runtime.FortiAnalyzer();
        var pr = _runtime.Probe();
        _probeFilter = pr.FazFilter;
        _probeLogType = pr.FazLogType;
        if (!pr.Enabled || string.IsNullOrWhiteSpace(_opt.BaseUrl)) return ProbeHarvestResult.Empty;

        try
        {
            var now = DateTime.UtcNow;
            var untilUtc = now;
            if (sinceUtc >= untilUtc) return ProbeHarvestResult.Empty;
            var minSince = now.AddDays(-90);
            if (sinceUtc < minSince) sinceUtc = minSince;

            var results = new List<ProbeObservation>();
            bool complete = true;
            var deadline = now.AddSeconds(Math.Max(60, _opt.SearchTimeoutSeconds));
            var windowEnd = untilUtc;
            int guard = 0;
            while (windowEnd > sinceUtc.AddMinutes(1) && !ct.IsCancellationRequested)
            {
                if (DateTime.UtcNow >= deadline || ++guard > 2000)
                {
                    complete = false;
                    _log.LogWarning("FortiAnalyzer: probe harvest hit its time/step limit at {Rows} rows — partial; high-water held.", results.Count);
                    break;
                }
                var (rows, minTs, windowOk) = await DrainProbeWindowAsync(sinceUtc, windowEnd, ct);
                if (!windowOk) complete = false;
                results.AddRange(rows);
                if (rows.Count == 0 || minTs is null) break;
                if (minTs.Value <= sinceUtc.AddMinutes(1)) break;
                if (minTs.Value >= windowEnd) break;
                windowEnd = minTs.Value;
            }
            _log.LogInformation("FortiAnalyzer: harvested {Count} scan/probe events {Since:u}..{Until:u} ({State})",
                results.Count, sinceUtc, untilUtc, complete ? "complete" : "partial — retried next tick");
            if (complete) _health.RecordSuccess("FortiAnalyzer-Scan", results.Count);
            else _health.RecordFailure("FortiAnalyzer-Scan", HarvestStatusKind.QueryError,
                $"Partial probe harvest ({results.Count} rows) — high-water held.");
            return new ProbeHarvestResult(results, complete);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            var (kind, msg) = Classify(ex);
            _health.RecordFailure("FortiAnalyzer-Scan", kind, msg);
            _log.LogError(ex, "FortiAnalyzer probe harvest failed ({Kind}): {Msg}", kind, msg);
            return new ProbeHarvestResult(Array.Empty<ProbeObservation>(), false);
        }
    }

    private async Task<(List<ProbeObservation> rows, DateTime? minTs, bool complete)> DrainProbeWindowAsync(
        DateTime startUtc, DateTime endUtc, CancellationToken ct)
    {
        var rows = new List<ProbeObservation>();
        DateTime? minTs = null;
        var startParams = new Dictionary<string, object?>
        {
            ["url"] = $"/logview/adom/{_opt.Adom}/logsearch",
            ["apiver"] = 3,
            ["device"] = new[] { new Dictionary<string, object?> { ["devid"] = _opt.DeviceId } },
            ["filter"] = _probeFilter,
            ["logtype"] = _probeLogType,
            ["time-order"] = "desc",
            ["time-range"] = new Dictionary<string, object?>
            {
                ["start"] = new DateTimeOffset(startUtc, TimeSpan.Zero).ToUnixTimeSeconds(),
                ["end"] = new DateTimeOffset(endUtc, TimeSpan.Zero).ToUnixTimeSeconds(),
            },
        };
        using var startResp = await PostAsync(new { jsonrpc = "2.0", method = "add", @params = new[] { startParams }, id = 1 }, ct);
        var startResult = GetResult(startResp, "probe logsearch start");
        if (!TryGetTid(startResult, out var tid)) return (rows, null, false);

        const int pageSize = 1000;
        int offset = 0, emptyStreak = 0;
        const int emptyStreakDone = 16;
        var deadline = DateTime.UtcNow.AddSeconds(90);
        while (!ct.IsCancellationRequested)
        {
            if (DateTime.UtcNow >= deadline) return (rows, minTs, false);
            using var pageResp = await PostAsync(GetPageBody(tid, offset, pageSize), ct);
            var result = GetResult(pageResp, "probe logsearch fetch");
            int got = result.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array
                ? data.GetArrayLength() : 0;
            if (got == 0) { if (++emptyStreak >= emptyStreakDone) break; await Task.Delay(500, ct); continue; }
            emptyStreak = 0;
            foreach (var row in data.EnumerateArray())
            {
                var probe = ParseProbeRow(row);
                if (probe is null) continue;
                if (minTs is null || probe.TimestampUtc < minTs) minTs = probe.TimestampUtc;
                rows.Add(probe);
            }
            offset += got;
        }
        return (rows, minTs, true);
    }

    /// <summary>Map a FAZ probe row → ProbeObservation. Handles both SSL-VPN alert events (type=event
    /// subtype=vpn action=ssl-alert: attacker in "remip", no dstport, signature in logdesc/action, alert in
    /// reason/desc/msg) and IPS/anomaly port-scan rows (srcip + dstport + attack). Defensive on field names.</summary>
    private ProbeObservation? ParseProbeRow(JsonElement row)
    {
        // SSL-VPN alerts carry the attacker in "remip"; IPS/scan rows use "srcip".
        var ip = GetStr(row, "srcip") ?? GetStr(row, "remip");
        if (string.IsNullOrWhiteSpace(ip)) return null;
        var ts = ParseFazTime(row, out _);
        var fw = GetStr(row, "devname");
        var dstip = GetStr(row, "dstip");
        int? dstport = int.TryParse(GetStr(row, "dstport"), out var dp) ? dp : null;
        var proto = GetStr(row, "proto") ?? GetStr(row, "service") ?? GetStr(row, "tunneltype");
        // Signature: IPS attack name when present, else the VPN-alert descriptor (logdesc / action).
        var sig = GetStr(row, "attack") ?? GetStr(row, "attackname") ?? GetStr(row, "signature")
                  ?? GetStr(row, "logdesc") ?? GetStr(row, "action") ?? GetStr(row, "eventtype");
        var sev = GetStr(row, "crlevel") ?? GetStr(row, "severity") ?? GetStr(row, "level");
        var action = GetStr(row, "action");
        // Human-readable evidence for investigation: decoded msg + the specific alert (desc) + reason.
        var raw = string.Join(" · ", new[]
        {
            UrlDecode(GetStr(row, "msg")),
            GetStr(row, "desc"),
            GetStr(row, "reason") is { } rs ? $"reason={rs}" : null,
        }.Where(s => !string.IsNullOrWhiteSpace(s)));
        if (string.IsNullOrWhiteSpace(raw)) raw = GetStr(row, "logdesc");

        var id = GetStr(row, "id") ?? GetStr(row, "logid");
        if (string.IsNullOrWhiteSpace(id))
        {
            var hires = GetStr(row, "eventtime") ?? GetStr(row, "itime_t") ?? GetStr(row, "itime")
                        ?? $"{GetStr(row, "date")}T{GetStr(row, "time")}";
            if (string.IsNullOrWhiteSpace(hires) || hires == "T") hires = "raw:" + RowHash(row);
            id = $"{hires}:{ip}:{sig}:{dstport}:{fw}";
        }
        id = $"faz-scan:{id}";
        return new ProbeObservation(ip, ts, id, fw, dstip, dstport, proto, sig, sev, action, raw);
    }

    private static string? UrlDecode(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return s;
        try { return Uri.UnescapeDataString(s); } catch { return s; }
    }

    /// <summary>READ-ONLY: run the probe query (last N hours) and report what FAZ returns — raw start, total
    /// rows, parsed-probe count, sample parsed probes, field names. Ingests nothing. Validates filter/logtype.</summary>
    public async Task<object> DiagnoseProbesAsync(int hours, CancellationToken ct)
    {
        _opt = _runtime.FortiAnalyzer();
        var pr = _runtime.Probe();
        _probeFilter = pr.FazFilter; _probeLogType = pr.FazLogType;
        if (string.IsNullOrWhiteSpace(_opt.BaseUrl)) return new { ok = false, error = "No FortiAnalyzer URL configured." };
        if (string.IsNullOrWhiteSpace(_opt.ApiKey)) return new { ok = false, error = "No FortiAnalyzer API key configured." };
        static string Trunc(string s, int n = 2000) => s.Length > n ? s[..n] + "…(truncated)" : s;
        var lookbackHours = Math.Clamp(hours, 1, 24 * 90);
        try
        {
            var startParams = new Dictionary<string, object?>
            {
                ["url"] = $"/logview/adom/{_opt.Adom}/logsearch",
                ["apiver"] = 3,
                ["device"] = new[] { new Dictionary<string, object?> { ["devid"] = _opt.DeviceId } },
                ["filter"] = _probeFilter,
                ["logtype"] = _probeLogType,
                ["time-order"] = "desc",
                ["time-range"] = new Dictionary<string, object?> { ["last-n-hours"] = lookbackHours },
            };
            using var startResp = await PostAsync(new { jsonrpc = "2.0", method = "add", @params = new[] { startParams }, id = 1 }, ct);
            var startResult = GetResult(startResp, "probe logsearch start");
            var rawStart = Trunc(startResult.GetRawText());
            if (!TryGetTid(startResult, out var tid))
                return new { ok = false, stage = "start", error = "No 'tid' in start response.", rawStart,
                    config = new { _opt.Adom, _opt.DeviceId, filter = _probeFilter, logtype = _probeLogType, lookbackHours } };

            const int pageSize = 1000;
            int offset = 0, totalRows = 0, parsed = 0, emptyRetries = 0;
            string? sampleFields = null;
            var samples = new List<object>();
            DateTime? minTs = null, maxTs = null;
            var drainDeadline = DateTime.UtcNow.AddSeconds(20);
            while (!ct.IsCancellationRequested && totalRows < 20000 && DateTime.UtcNow < drainDeadline)
            {
                using var pageResp = await PostAsync(GetPageBody(tid, offset, pageSize), ct);
                var result = GetResult(pageResp, "probe logsearch fetch");
                int got = result.TryGetProperty("data", out var rows) && rows.ValueKind == JsonValueKind.Array ? rows.GetArrayLength() : 0;
                if (got == 0) { if (++emptyRetries >= 16) break; await Task.Delay(500, ct); continue; }
                emptyRetries = 0;
                foreach (var row in rows.EnumerateArray())
                {
                    totalRows++;
                    sampleFields ??= string.Join(", ", row.EnumerateObject().Select(p => p.Name));
                    var probe = ParseProbeRow(row);
                    if (probe is null) continue;
                    parsed++;
                    if (minTs is null || probe.TimestampUtc < minTs) minTs = probe.TimestampUtc;
                    if (maxTs is null || probe.TimestampUtc > maxTs) maxTs = probe.TimestampUtc;
                    if (samples.Count < 10) samples.Add(new { probe.IpAddress, probe.TargetIp, probe.TargetPort,
                        probe.Protocol, probe.Signature, probe.Severity, probe.Action, ts = probe.TimestampUtc, fw = probe.FirewallName });
                }
                offset += got;
            }
            return new
            {
                ok = true,
                config = new { _opt.Adom, _opt.DeviceId, filter = _probeFilter, logtype = _probeLogType, lookbackHours },
                tid, rawStart, totalRows, parsedProbes = parsed, sampleFields,
                minEventTimeUtc = minTs, maxEventTimeUtc = maxTs, samples
            };
        }
        catch (Exception ex)
        {
            var (kind, msg) = Classify(ex);
            return new { ok = false, error = $"{kind}: {msg}", lookbackHours };
        }
    }

    /// <summary>Drains one ABSOLUTE [startUtc, endUtc] window via an epoch-second logsearch, paging until the
    /// result set is genuinely exhausted (a page that stays empty across ~8s of retries — also rides FAZ's
    /// post-100% materialization lag). Returns the parsed rows, the OLDEST event time seen (drives the caller's
    /// backward walk), and whether it completed (false = per-window deadline hit). The window must be narrow
    /// enough to stay under FAZ's ~250k scanned-logs cap; the caller guarantees that by walking windowEnd down.</summary>
    private async Task<(List<FailedLogin> rows, DateTime? minTs, bool complete)> DrainWindowAsync(
        DateTime startUtc, DateTime endUtc, CancellationToken ct)
    {
        var rows = new List<FailedLogin>();
        DateTime? minTs = null;

        var startParams = new Dictionary<string, object?>
        {
            ["url"] = $"/logview/adom/{_opt.Adom}/logsearch",
            ["apiver"] = 3,
            ["device"] = new[] { new Dictionary<string, object?> { ["devid"] = _opt.DeviceId } },
            ["filter"] = VpnFilter,
            ["logtype"] = "event",
            ["time-order"] = "desc",
            ["time-range"] = new Dictionary<string, object?>
            {
                ["start"] = new DateTimeOffset(startUtc, TimeSpan.Zero).ToUnixTimeSeconds(),
                ["end"] = new DateTimeOffset(endUtc, TimeSpan.Zero).ToUnixTimeSeconds(),
            },
        };
        using var startResp = await PostAsync(new { jsonrpc = "2.0", method = "add", @params = new[] { startParams }, id = 1 }, ct);
        var startResult = GetResult(startResp, "logsearch start");
        if (!TryGetTid(startResult, out var tid))
        {
            _log.LogError("FortiAnalyzer logsearch start returned no usable 'tid'. Raw: {Raw}",
                startResult.GetRawText() is { Length: > 1000 } r ? r[..1000] + "…" : startResult.GetRawText());
            return (rows, null, false);
        }

        const int pageSize = 1000;
        int offset = 0, emptyStreak = 0;
        const int emptyStreakDone = 16;   // 16 × 500ms = 8s sustained empty = window drained (rides materialization)
        var deadline = DateTime.UtcNow.AddSeconds(90);   // per-window cap; the outer walk has the overall budget
        while (!ct.IsCancellationRequested)
        {
            if (DateTime.UtcNow >= deadline) return (rows, minTs, false);
            using var pageResp = await PostAsync(GetPageBody(tid, offset, pageSize), ct);
            var result = GetResult(pageResp, "logsearch fetch");
            int got = result.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array
                ? data.GetArrayLength() : 0;
            if (got == 0)
            {
                if (++emptyStreak >= emptyStreakDone) break;   // result set fully materialized + drained
                await Task.Delay(500, ct);
                continue;
            }
            emptyStreak = 0;

            foreach (var row in data.EnumerateArray())
            {
                var ip = GetStr(row, "srcip") ?? GetStr(row, "remip");
                if (string.IsNullOrWhiteSpace(ip)) continue;

                var user = GetStr(row, "user");
                var ts = ParseFazTime(row, out var tsParsed);
                var fw = GetStr(row, "devname");
                if (minTs is null || ts < minTs) minTs = ts;

                if (!_sampleLogged)
                {
                    _sampleLogged = true;
                    var fields = string.Join(", ", row.EnumerateObject().Select(p => p.Name));
                    if (tsParsed) _log.LogInformation("FortiAnalyzer sample row → timestamp {Ts:u}. Fields: [{Fields}]", ts, fields);
                    else _log.LogWarning("FortiAnalyzer: NO recognized timestamp field — events stamped harvest-time. Fields: [{Fields}]", fields);
                }

                // FAZ rows often lack id/logid; synthesize a stable key, else re-harvests double-count.
                var id = GetStr(row, "id") ?? GetStr(row, "logid");
                if (string.IsNullOrWhiteSpace(id))
                {
                    var hires = GetStr(row, "eventtime") ?? GetStr(row, "itime_t") ?? GetStr(row, "itime")
                                ?? $"{GetStr(row, "date")}T{GetStr(row, "time")}";
                    if (string.IsNullOrWhiteSpace(hires) || hires == "T") hires = "raw:" + RowHash(row);
                    id = $"{hires}:{ip}:{user}:{fw}";
                }
                // Prefix to match the raw-paste parser so the same event harvested vs imported dedups to one row.
                id = $"faz:{id}";

                var act = (GetStr(row, "action") ?? "").ToLowerInvariant();
                var proto = act.Contains("ssl") ? VpnProtocol.SslVpn
                          : act.Contains("negotiate") ? VpnProtocol.IPsec
                          : VpnProtocol.Unknown;
                rows.Add(new FailedLogin(ip, ts, user, id, fw, proto));
            }
            offset += got;                                 // advance by what FAZ ACTUALLY returned
        }
        return (rows, minTs, true);
    }

    /// <summary>READ-ONLY diagnostic: runs the exact harvest query for the last N hours and reports what FAZ
    /// actually returns — the raw start + status responses (so we can see where/whether "percentage" or a
    /// completion field lives), total rows paged, per-firewall breakdown, and the event-time span. Ingests
    /// nothing. This is how we pinpoint why the live harvest under-collects vs a raw export.</summary>
    public async Task<object> DiagnoseAsync(int hours, CancellationToken ct)
    {
        _opt = _runtime.FortiAnalyzer();
        _vpnType = _runtime.VpnType;
        if (string.IsNullOrWhiteSpace(_opt.BaseUrl)) return new { ok = false, error = "No FortiAnalyzer URL configured." };
        if (string.IsNullOrWhiteSpace(_opt.ApiKey)) return new { ok = false, error = "No FortiAnalyzer API key configured." };

        static string Trunc(string s, int n = 2000) => s.Length > n ? s[..n] + "…(truncated)" : s;
        var lookbackHours = Math.Clamp(hours, 1, 24 * 90);

        try
        {
            var startParams = new Dictionary<string, object?>
            {
                ["url"] = $"/logview/adom/{_opt.Adom}/logsearch",
                ["apiver"] = 3,
                ["device"] = new[] { new Dictionary<string, object?> { ["devid"] = _opt.DeviceId } },
                ["filter"] = VpnFilter,
                ["logtype"] = "event",
                ["time-order"] = "desc",
                ["time-range"] = new Dictionary<string, object?> { ["last-n-hours"] = lookbackHours },
            };
            using var startResp = await PostAsync(new { jsonrpc = "2.0", method = "add", @params = new[] { startParams }, id = 1 }, ct);
            var startResult = GetResult(startResp, "logsearch start");
            var rawStart = Trunc(startResult.GetRawText());
            if (!TryGetTid(startResult, out var tid))
                return new { ok = false, stage = "start", error = "No 'tid' in start response.", rawStart,
                    config = new { _opt.Adom, _opt.DeviceId, filter = VpnFilter, lookbackHours } };

            // Wait briefly for the search to report 100%, capturing a couple of raw status responses.
            var statusSamples = new List<object>();
            for (int i = 0; i < 3; i++)
            {
                using var probe = await PostAsync(GetPageBody(tid, 0, 1), ct);
                var pr = GetResult(probe, "logsearch wait");
                statusSamples.Add(new { sample = i, atMs = i * 600, raw = Trunc(pr.GetRawText(), 1000) });
                if (ReadLong(pr, "percentage") is >= 100) break;
                await Task.Delay(600, ct);
            }

            // Drain ALL pages (page by actual returned count until empty/total) — same logic the live harvest
            // now uses, so re-running this after the fix should show totalRows ≈ total-count.
            const int pageSize = 1000;
            int offset = 0, totalRows = 0, withIp = 0, pages = 0;
            long expectedTotal = 0;
            var byDevice = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            DateTime? minTs = null, maxTs = null;
            string? sampleFields = null;
            // BOUNDED drain — this is a fast health check, not a full harvest. Cap at a few thousand rows /
            // ~12s so the request always returns quickly. totalRows climbing well past 100 confirms paging
            // is fixed; the live harvest / backfill button do the full drain.
            int emptyRetries = 0;
            const int rowCap = 30000;
            var drainDeadline = DateTime.UtcNow.AddSeconds(25);   // hard cap so the request can't hang the browser
            while (!ct.IsCancellationRequested && totalRows < rowCap && DateTime.UtcNow < drainDeadline)
            {
                using var pageResp = await PostAsync(GetPageBody(tid, offset, pageSize), ct);
                var result = GetResult(pageResp, "logsearch fetch");
                if (ReadLong(result, "total-count") is { } tc) expectedTotal = tc;
                int got = result.TryGetProperty("data", out var rows) && rows.ValueKind == JsonValueKind.Array
                    ? rows.GetArrayLength() : 0;
                if (got == 0)
                {
                    if (++emptyRetries >= 16) break;          // 8s sustained empty = drained (total-count not trusted)
                    await Task.Delay(500, ct);
                    continue;
                }
                emptyRetries = 0;
                pages++;
                foreach (var row in rows.EnumerateArray())
                {
                    totalRows++;
                    sampleFields ??= string.Join(", ", row.EnumerateObject().Select(p => p.Name));
                    var ip = GetStr(row, "srcip") ?? GetStr(row, "remip");
                    if (!string.IsNullOrWhiteSpace(ip)) withIp++;
                    var fw = GetStr(row, "devname") ?? "(none)";
                    byDevice[fw] = byDevice.TryGetValue(fw, out var c) ? c + 1 : 1;
                    var ts = ParseFazTime(row, out _);
                    if (minTs is null || ts < minTs) minTs = ts;
                    if (maxTs is null || ts > maxTs) maxTs = ts;
                }
                offset += got;
            }

            return new
            {
                ok = true,
                config = new { _opt.Adom, _opt.DeviceId, filter = VpnFilter, lookbackHours, _opt.SearchTimeoutSeconds },
                tid,
                rawStart,
                statusSamples,
                paging = new
                {
                    pages, totalRows, fazTotalCount = expectedTotal, drainCappedForDiagnostic = totalRows >= rowCap,
                    rowsWithIp = withIp, distinctFirewalls = byDevice.Count,
                    perFirewall = byDevice.OrderByDescending(kv => kv.Value).Take(40).ToDictionary(kv => kv.Key, kv => kv.Value),
                    minEventTimeUtc = minTs, maxEventTimeUtc = maxTs, sampleFields
                }
            };
        }
        catch (Exception ex)
        {
            var (kind, msg) = Classify(ex);
            return new { ok = false, error = $"{kind}: {msg}", lookbackHours };
        }
    }

    /// <summary>READ-ONLY: probe whether this FAZ honors an ABSOLUTE start/end time-range (needed to slice the
    /// harvest under the ~250k scanned-logs cap). Queries a 30-min window 2h ago two ways (epoch + UTC string)
    /// and reports how many rows came back and their actual time span, so we can see which format works and in
    /// what timezone. Ingests nothing.</summary>
    public async Task<object> ProbeAbsoluteWindowAsync(CancellationToken ct)
    {
        _opt = _runtime.FortiAnalyzer();
        _vpnType = _runtime.VpnType;
        if (string.IsNullOrWhiteSpace(_opt.BaseUrl) || string.IsNullOrWhiteSpace(_opt.ApiKey))
            return new { ok = false, error = "FortiAnalyzer URL/key not configured." };

        var winEnd = DateTime.UtcNow.AddHours(-2);
        var winStart = winEnd.AddMinutes(-30);
        static string Trunc(string s, int n = 700) => s.Length > n ? s[..n] + "…" : s;

        async Task<object> Try(string fmt, object start, object end)
        {
            try
            {
                var p = new Dictionary<string, object?>
                {
                    ["url"] = $"/logview/adom/{_opt.Adom}/logsearch",
                    ["apiver"] = 3,
                    ["device"] = new[] { new Dictionary<string, object?> { ["devid"] = _opt.DeviceId } },
                    ["filter"] = VpnFilter,
                    ["logtype"] = "event",
                    ["time-order"] = "desc",
                    ["time-range"] = new Dictionary<string, object?> { ["start"] = start, ["end"] = end },
                };
                using var sr = await PostAsync(new { jsonrpc = "2.0", method = "add", @params = new[] { p }, id = 1 }, ct);
                var res = GetResult(sr, "abstest start");
                if (!TryGetTid(res, out var atid))
                    return new { fmt, ok = false, error = "no tid", rawStart = Trunc(res.GetRawText()) };

                int offset = 0, n = 0, empties = 0; DateTime? mn = null, mx = null;
                var dl = DateTime.UtcNow.AddSeconds(8);
                while (DateTime.UtcNow < dl && n < 3000)
                {
                    using var pr = await PostAsync(GetPageBody(atid, offset, 1000), ct);
                    var rr = GetResult(pr, "abstest page");
                    int g = rr.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.Array ? d.GetArrayLength() : 0;
                    if (g == 0) { if (++empties >= 8) break; await Task.Delay(500, ct); continue; }
                    empties = 0;
                    foreach (var row in d.EnumerateArray()) { n++; var t = ParseFazTime(row, out _); if (mn is null || t < mn) mn = t; if (mx is null || t > mx) mx = t; }
                    offset += g;
                }
                return new { fmt, ok = true, start, end, rows = n, minEventTimeUtc = mn, maxEventTimeUtc = mx };
            }
            catch (Exception ex) { return new { fmt, ok = false, error = ex.Message }; }
        }

        return new
        {
            ok = true,
            requestedWindowUtc = new { start = winStart, end = winEnd },
            note = "If a format returns rows whose min/max event time fall inside the requested UTC window, that format works; if shifted by a fixed number of hours, it's a timezone offset I'll correct.",
            tests = new[]
            {
                await Try("epoch-seconds", new DateTimeOffset(winStart, TimeSpan.Zero).ToUnixTimeSeconds(),
                                            new DateTimeOffset(winEnd, TimeSpan.Zero).ToUnixTimeSeconds()),
                await Try("utc-string", winStart.ToString("yyyy-MM-dd HH:mm:ss"), winEnd.ToString("yyyy-MM-dd HH:mm:ss")),
            }
        };
    }

    /// <summary>Map a harvest exception to a health status + reason.</summary>
    private static (HarvestStatusKind kind, string msg) Classify(Exception ex) => ex switch
    {
        HttpRequestException h when h.StatusCode is System.Net.HttpStatusCode.Unauthorized
                                                 or System.Net.HttpStatusCode.Forbidden
            => (HarvestStatusKind.AuthFailed,
                $"HTTP {(int)h.StatusCode!} — API key rejected or Sentinel's IP isn't a trusted host."),
        HttpRequestException h
            => (HarvestStatusKind.Unreachable,
                h.StatusCode is { } sc ? $"HTTP {(int)sc} from FortiAnalyzer." : $"Cannot reach FortiAnalyzer: {h.Message}"),
        TaskCanceledException or OperationCanceledException
            => (HarvestStatusKind.Unreachable, "Connection to FortiAnalyzer timed out."),
        InvalidOperationException io when LooksLikeAuth(io.Message)
            => (HarvestStatusKind.AuthFailed, io.Message),
        InvalidOperationException io
            => (HarvestStatusKind.QueryError, io.Message),
        _ => (HarvestStatusKind.Unreachable, ex.Message),
    };

    private static bool LooksLikeAuth(string m) =>
        m.Contains("permission", StringComparison.OrdinalIgnoreCase) ||
        m.Contains("session", StringComparison.OrdinalIgnoreCase) ||
        m.Contains("token", StringComparison.OrdinalIgnoreCase) ||
        m.Contains("-11");

    /// <summary>Returns the "result" object, surfacing a JSON-RPC error or inner status.code != 0 as an exception.</summary>
    private static JsonElement GetResult(JsonDocument doc, string op)
    {
        var root = doc.RootElement;
        if (root.TryGetProperty("error", out var err))
        {
            var ecode = err.TryGetProperty("code", out var ec) ? ec.GetRawText() : "?";
            var msg = err.TryGetProperty("message", out var em) ? em.GetString() : "(no message)";
            throw new InvalidOperationException($"FortiAnalyzer {op} failed: error code={ecode}, message=\"{msg}\".");
        }
        if (!root.TryGetProperty("result", out var result))
        {
            var raw = root.GetRawText();
            throw new InvalidOperationException(
                $"FortiAnalyzer {op}: no result. Raw: {(raw.Length > 1500 ? raw[..1500] + "…" : raw)}");
        }
        // logview inner status: non-zero code is a search error.
        if (result.ValueKind == JsonValueKind.Object &&
            result.TryGetProperty("status", out var status) &&
            status.TryGetProperty("code", out var code) &&
            code.TryGetInt32(out var c) && c != 0)
        {
            var msg = status.TryGetProperty("message", out var m) ? m.GetString() : "(no message)";
            throw new InvalidOperationException($"FortiAnalyzer {op} failed: status code={c}, message=\"{msg}\".");
        }
        return result;
    }

    /// <summary>Reads the task id ("tid" may be number or numeric string). False when absent/unparseable.</summary>
    private static bool TryGetTid(JsonElement result, out long tid)
    {
        tid = 0;
        if (result.ValueKind != JsonValueKind.Object || !result.TryGetProperty("tid", out var v))
            return false;
        return v.ValueKind switch
        {
            JsonValueKind.Number => v.TryGetInt64(out tid),
            JsonValueKind.String => long.TryParse(v.GetString(), out tid),
            _ => false
        };
    }

    private object GetPageBody(long tid, int offset, int limit) => new
    {
        jsonrpc = "2.0",
        method = "get",
        @params = new[]
        {
            new { url = $"/logview/adom/{_opt.Adom}/logsearch/{tid}", apiver = 3, offset, limit }
        },
        id = 2
    };

    private async Task<JsonDocument> PostAsync(object body, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(body);
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_opt.BaseUrl.TrimEnd('/')}/jsonrpc")
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        // API key is a bearer token (FAZ 7.2.2+). Set per-request so an Admin-page key change applies immediately.
        if (!string.IsNullOrWhiteSpace(_opt.ApiKey))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _opt.ApiKey);
        using var resp = await _http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        var stream = await resp.Content.ReadAsStreamAsync(ct);
        return await JsonDocument.ParseAsync(stream, cancellationToken: ct);
    }

    /// <summary>Admin-page "Test connection": start a 1-hour logsearch and confirm a tid comes back. Ingests nothing.</summary>
    public async Task<(bool ok, string detail)> TestConnectionAsync(CancellationToken ct)
    {
        _opt = _runtime.FortiAnalyzer();
        _vpnType = _runtime.VpnType;
        if (string.IsNullOrWhiteSpace(_opt.BaseUrl))
            return (false, "No FortiAnalyzer URL is configured.");
        if (string.IsNullOrWhiteSpace(_opt.ApiKey))
            return (false, "No FortiAnalyzer API key is configured.");
        try
        {
            var startParams = new Dictionary<string, object?>
            {
                ["url"] = $"/logview/adom/{_opt.Adom}/logsearch",
                ["apiver"] = 3,
                ["device"] = new[] { new Dictionary<string, object?> { ["devid"] = _opt.DeviceId } },
                ["filter"] = VpnFilter,
                ["logtype"] = "event",
                ["time-order"] = "desc",
                ["time-range"] = new Dictionary<string, object?> { ["last-n-hours"] = 1 },
            };
            var body = new { jsonrpc = "2.0", method = "add", @params = new[] { startParams }, id = 1 };
            using var resp = await PostAsync(body, ct);
            var result = GetResult(resp, "logsearch start");
            if (!TryGetTid(result, out var tid))
                return (false, "FortiAnalyzer accepted the request but returned no usable 'tid'.");
            return (true, $"Connected to FortiAnalyzer at {_opt.BaseUrl} (ADOM {_opt.Adom}, device {_opt.DeviceId}). Search task #{tid} accepted.");
        }
        catch (Exception ex)
        {
            var (kind, msg) = Classify(ex);
            return (false, $"{kind}: {msg}");
        }
    }

    // Reads a field as string whether FAZ returns string or number (id/logid come back as large ints).
    // Stable short hash of the raw row JSON, so an identical re-harvested row dedups.
    private static string RowHash(JsonElement row) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            Encoding.UTF8.GetBytes(row.GetRawText())))[..16].ToLowerInvariant();

    private static string? GetStr(JsonElement row, string prop)
    {
        if (!row.TryGetProperty(prop, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString(),
            JsonValueKind.Number => v.GetRawText(),
            _ => null
        };
    }

    // Reads a long whether FAZ returns it as a JSON number or a numeric string. Null if absent/unparseable.
    private static long? ReadLong(JsonElement obj, string prop)
    {
        if (!obj.TryGetProperty(prop, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n)) return n;
        if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), out var s)) return s;
        return null;
    }

    /// <summary>Resolve a FAZ row's event time across its many timestamp field shapes; parsed=false means none matched (fell back to now).</summary>
    private static DateTime ParseFazTime(JsonElement row, out bool parsed)
    {
        parsed = true;

        // Epoch fields (s/ms/µs/ns normalized). Excludes "tz" — that's an offset, not a time.
        foreach (var f in new[] { "itime_t", "eventtime", "itime", "timestamp", "time_t" })
            if (TryEpochSeconds(row, f, out var ep)) return ep;

        // date+time pair, device-local with offset in "tz"; no tz => assume UTC.
        var date = GetStr(row, "date");
        if (!string.IsNullOrWhiteSpace(date))
        {
            var time = GetStr(row, "time") ?? "00:00:00";
            var combo = $"{date} {time}".Trim();
            // Parse known shapes with InvariantCulture so dd/MM vs MM/dd can't silently misparse.
            string[] comboFormats = { "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd H:mm:ss", "yyyy-MM-dd" };
            if (TryTzOffset(GetStr(row, "tz"), out var off) &&
                (DateTime.TryParseExact(combo, comboFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var local) ||
                 DateTime.TryParse(combo, CultureInfo.InvariantCulture, DateTimeStyles.None, out local)))
                return new DateTimeOffset(local, off).UtcDateTime;
            if (DateTime.TryParseExact(combo, comboFormats, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dtp) ||
                DateTime.TryParse(combo, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out dtp))
                return dtp;
        }

        // Full datetime string fallback.
        foreach (var f in new[] { "itime", "eventtime", "timestamp" })
        {
            var s = GetStr(row, f);
            if (!string.IsNullOrWhiteSpace(s) && DateTime.TryParse(s, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
                return dt;
        }

        parsed = false;
        return DateTime.UtcNow;
    }

    /// <summary>Parse a tz offset like "+0200"/"+02:00". False when absent/unrecognized (caller assumes UTC).</summary>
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

    /// <summary>Reads an epoch field, normalizing ms/µs/ns down to seconds, then to UTC.</summary>
    private static bool TryEpochSeconds(JsonElement row, string prop, out DateTime utc)
    {
        utc = default;
        if (!row.TryGetProperty(prop, out var v)) return false;

        long raw;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out raw)) { }
        else if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), out raw)) { }
        else return false;
        if (raw <= 0) return false;

        // Strip ms/µs/ns precision down to seconds.
        while (raw >= 1_000_000_000_000L) raw /= 1000;
        utc = DateTimeOffset.FromUnixTimeSeconds(raw).UtcDateTime;
        return true;
    }
}
