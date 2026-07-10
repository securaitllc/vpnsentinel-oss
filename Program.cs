using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CsvHelper;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.ResponseCompression;
using VpnSentinel;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using VpnSentinel.Api;
using VpnSentinel.Auth;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;
using VpnSentinel.Engine;
using VpnSentinel.Feed;
using VpnSentinel.Hosted;
using VpnSentinel.Intel;
using VpnSentinel.Sources;

var builder = WebApplication.CreateBuilder(args);

builder.Host.UseWindowsService();

// HTTPS endpoint is bound here (not via Urls) so a missing/expired cert can NEVER stop the service:
// HTTP from Urls always comes up; HTTPS is added only if the configured cert loads, else we log and skip.
// Config: "Https": { "Port": 8443, "CertSubject": "...", "Store": "My", "Location": "LocalMachine" }.
string? httpsBindWarning = null;
builder.WebHost.ConfigureKestrel((ctx, options) =>
{
    var https = ctx.Configuration.GetSection("Https");
    var port = https.GetValue<int?>("Port");
    var subject = https["CertSubject"];
    if (port is not > 0 || string.IsNullOrWhiteSpace(subject)) return;   // HTTPS not configured — http-only

    var cert = VpnSentinel.Security.CertLoader.FromStore(
        subject,
        https["Store"] ?? "My",
        https["Location"] ?? "LocalMachine",
        out httpsBindWarning);
    if (cert is not null)
        options.ListenAnyIP(port.Value, lo => lo.UseHttps(cert));
    else if (https.GetValue<bool>("RequireHttps"))
        // HTTPS-only deployment: no HTTP fallback. Fail CLOSED rather than silently binding a default
        // (insecure) port — the operator must fix the cert and restart.
        throw new InvalidOperationException(
            $"HTTPS is required (Https:RequireHttps=true) but certificate '{subject}' could not be loaded from " +
            $"{(https["Location"] ?? "LocalMachine")}\\{(https["Store"] ?? "My")}: {httpsBindWarning}. " +
            "No HTTP fallback is configured — restore the certificate and restart.");
    // cert null + not RequireHttps (e.g. dev) → no HTTPS bind here; the app uses its configured Urls.
});

// Don't let an unhandled worker fault kill the process (default behavior is StopHost).
builder.Services.Configure<HostOptions>(o =>
    o.BackgroundServiceExceptionBehavior = BackgroundServiceExceptionBehavior.Ignore);

builder.Services.Configure<SentinelOptions>(
    builder.Configuration.GetSection(SentinelOptions.SectionName));

// Anchor relative SQLite path to content root; otherwise each launch context (console/service/IIS) opens a different file.
var rawConn = builder.Configuration.GetConnectionString("Sentinel")
    ?? "Data Source=App_Data/sentinel.db";
var csb = new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder(rawConn);
if (!string.IsNullOrEmpty(csb.DataSource) && !Path.IsPathRooted(csb.DataSource))
    csb.DataSource = Path.Combine(builder.Environment.ContentRootPath, csb.DataSource);
var sentinelConn = csb.ToString();

builder.Services.AddDbContext<SentinelDbContext>(o =>
    o.UseSqlite(sentinelConn)
     .AddInterceptors(new VpnSentinel.Data.SqlitePragmaInterceptor()));

// Backs at-rest encryption of stored API keys; on Windows the key ring is DPAPI-bound to this machine.
var dpKeysDir = Path.Combine(builder.Environment.ContentRootPath, "App_Data", "keys");
Directory.CreateDirectory(dpKeysDir);
var dataProtection = builder.Services.AddDataProtection()
    .SetApplicationName("VpnSentinel")
    .PersistKeysToFileSystem(new DirectoryInfo(dpKeysDir));
if (OperatingSystem.IsWindows())
    dataProtection.ProtectKeysWithDpapi();
builder.Services.AddSingleton<VpnSentinel.Security.SecretProtector>();
// Overlays AppSettings table on appsettings.json so Admin-page changes apply without restart.
builder.Services.AddSingleton<RuntimeSettings>();

builder.Services.AddHttpClient();
// Threat-feed fetches use operator-supplied URLs. Disable auto-redirect so a 302 can't bounce the request to
// an internal/metadata address after the original host already passed the IsSafePublicHttpUrlAsync SSRF check.
builder.Services.AddHttpClient("ThreatFeedImport")
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
builder.Services.AddMemoryCache();

builder.Services.AddHttpClient(nameof(FortiAnalyzerSource))
    .ConfigurePrimaryHttpMessageHandler((serviceProvider) =>
    {
        var handler = new HttpClientHandler();
        var runtime = serviceProvider.GetRequiredService<RuntimeSettings>();
        // Read the Insecure toggle per-handshake so the Admin-page setting applies without restart.
        handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) =>
            runtime.FortiAnalyzer().Insecure || errors == System.Net.Security.SslPolicyErrors.None;
        return handler;
    });

// Short timeouts: a slow/throttled lookup must not stall the enrichment tick (default 100s).
builder.Services.AddHttpClient(nameof(IpApiClient), c =>
{
    c.Timeout = TimeSpan.FromSeconds(20);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("VpnSentinel/1.0 (+ip-enrichment)");
});
builder.Services.AddHttpClient(nameof(AbuseIpdbClient), c =>
{
    c.Timeout = TimeSpan.FromSeconds(20);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("VpnSentinel/1.0 (+ip-reputation)");
});
// rdap.org/some RIRs 403 requests with no User-Agent (.NET sends none by default), so a UA is required.
builder.Services.AddHttpClient(nameof(VpnSentinel.Intel.AbuseContactService), c =>
{
    c.Timeout = TimeSpan.FromSeconds(15);
    c.DefaultRequestHeaders.UserAgent.ParseAdd("VpnSentinel/1.0 (+abuse-contact-lookup)");
    c.DefaultRequestHeaders.Accept.ParseAdd("application/rdap+json");
    c.DefaultRequestHeaders.Accept.ParseAdd("application/json");
});


// HarvestWorker fans out over all enabled IOffenderSource registrations.
builder.Services.AddScoped<IOffenderSource, FortiAnalyzerSource>();

builder.Services.AddScoped<IpApiClient>();
builder.Services.AddScoped<IpEnrichmentService>();
builder.Services.AddScoped<AbuseContactService>();
builder.Services.AddScoped<AbuseIpdbClient>();
builder.Services.AddSingleton<AnonymizerService>();
builder.Services.AddSingleton<VpnSentinel.Sources.HarvestProgress>();
builder.Services.AddSingleton<VpnSentinel.Sources.HarvestHealth>();
builder.Services.AddScoped<IngestService>();
builder.Services.AddScoped<MaintenanceService>();
// Singleton: owns one in-flight import job.
builder.Services.AddSingleton<RawImportService>();
builder.Services.AddSingleton<BackfillService>();
builder.Services.AddSingleton<ConsolidationService>();
builder.Services.AddSingleton<BulkIpService>();
builder.Services.AddSingleton<EnrichAllService>();
builder.Services.AddSingleton<ListImportService>();
builder.Services.AddSingleton<BulkEnrichService>();
builder.Services.AddScoped<BlockEngine>();
builder.Services.AddScoped<ReviewService>();
builder.Services.AddScoped<FeedService>();
builder.Services.AddScoped<UserService>();
builder.Services.AddScoped<VpnSentinel.Reports.ReportService>();

QuestPDF.Settings.License = QuestPDF.Infrastructure.LicenseType.Community;

builder.Services.AddHostedService<HarvestWorker>();
builder.Services.AddHostedService<BlockEvaluationWorker>();
builder.Services.AddHostedService<ReviewWorker>();
builder.Services.AddHostedService<EnrichmentWorker>();
builder.Services.AddHostedService<FeedPublishWorker>();
builder.Services.AddHostedService<RetentionWorker>();
builder.Services.AddHostedService<DbMaintenanceWorker>();
builder.Services.AddHostedService<ScannerAllowlistWorker>();
builder.Services.AddHostedService<AnonymizerWorker>();
builder.Services.AddHostedService<IndexBuilderWorker>();
builder.Services.AddHostedService<GeoBackfillWorker>();

// Cookie auth; APIs answer 401 (no redirect) so the SPA can react.

var authOpt = builder.Configuration.GetSection(SentinelOptions.SectionName)
    .GetSection("Auth").Get<AuthOptions>() ?? new AuthOptions();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "VpnSentinel.Auth";
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Lax;
        // Production is HTTPS-only → mark the session cookie Secure so it's never sent in cleartext.
        // Development runs over HTTP (loopback), so keep SameAsRequest there or the dev login cookie won't set.
        o.Cookie.SecurePolicy = builder.Environment.IsProduction()
            ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
        o.ExpireTimeSpan = TimeSpan.FromHours(authOpt.SessionHours);
        o.SlidingExpiration = true;
        o.LoginPath = "/login";
        o.Events.OnRedirectToLogin = ctx =>
        {
            if (ctx.Request.Path.StartsWithSegments("/api"))
            { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return Task.CompletedTask; }
            ctx.Response.Redirect(ctx.RedirectUri); return Task.CompletedTask;
        };
        o.Events.OnRedirectToAccessDenied = ctx =>
        {
            if (ctx.Request.Path.StartsWithSegments("/api"))
            { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return Task.CompletedTask; }
            ctx.Response.Redirect(ctx.RedirectUri); return Task.CompletedTask;
        };
    });

builder.Services.AddAuthorization();

// Response compression: the static bundle (app.js ~115KB, styles.css ~74KB) is served `no-store`, so it
// re-downloads on every navigation. gzip/brotli cut that ~70-80% over the wire. Brotli at Fastest keeps
// per-request CPU bounded (files recompress each time since they're not cached); gzip stays Optimal.
builder.Services.AddResponseCompression(o =>
{
    o.EnableForHttps = true;
    o.Providers.Add<BrotliCompressionProvider>();
    o.Providers.Add<GzipCompressionProvider>();
    o.MimeTypes = ResponseCompressionDefaults.MimeTypes.Concat(
        new[] { "application/json", "image/svg+xml", "text/javascript" });
});
builder.Services.Configure<BrotliCompressionProviderOptions>(o => o.Level = CompressionLevel.Fastest);
builder.Services.Configure<GzipCompressionProviderOptions>(o => o.Level = CompressionLevel.Optimal);

var app = builder.Build();

// Version for startup log + /api/version.
var appVersion = Assembly.GetEntryAssembly()?
    .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
    ?? "unknown";
app.Logger.LogInformation("VPN Sentinel starting — version {Version}, environment {Environment}.",
    appVersion, app.Environment.EnvironmentName);

// Surface a skipped HTTPS binding loudly — the app is up on HTTP, but TLS is off until the cert is fixed.
if (httpsBindWarning is not null)
    app.Logger.LogWarning("HTTPS endpoint NOT bound — serving HTTP only. {Reason}", httpsBindWarning);

// For production, switch to EF migrations (see README).
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<SentinelDbContext>();
    // SQLite won't create the parent directory for the data file.
    var dbPath = db.Database.GetDbConnection().DataSource;
    var dbDir = Path.GetDirectoryName(Path.GetFullPath(dbPath));
    if (!string.IsNullOrEmpty(dbDir)) Directory.CreateDirectory(dbDir);
    db.Database.EnsureCreated();

    // EnsureCreated doesn't migrate an existing DB; create missing tables, then add missing columns/indexes (non-destructive).
    await DbSchemaGuard.EnsureTablesAsync(db, app.Logger);
    await DbSchemaGuard.EnsureColumnsAsync(db, app.Logger);
    await DbSchemaGuard.EnsureIndexesAsync(db, app.Logger);

    // One-time relabel "unknown" -> "unclassified" on old rows. Idempotent.
    try
    {
        var stale = await db.Offenders
            .Where(o => o.Classification == "unknown" || (o.Tags != null && o.Tags.Contains("unknown")))
            .ToListAsync();
        foreach (var o in stale)
        {
            if (string.Equals(o.Classification, "unknown", StringComparison.OrdinalIgnoreCase))
                o.Classification = "unclassified";
            if (!string.IsNullOrEmpty(o.Tags))
                o.Tags = string.Join(",", o.Tags
                    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(t => t.Equals("unknown", StringComparison.OrdinalIgnoreCase) ? "unclassified" : t)
                    .Distinct(StringComparer.OrdinalIgnoreCase));
        }
        if (stale.Count > 0)
        {
            await db.SaveChangesAsync();
            app.Logger.LogInformation("Relabeled 'unknown' → 'unclassified' on {Count} offender(s).", stale.Count);
        }
    }
    catch (Exception ex) { app.Logger.LogWarning(ex, "Unknown→unclassified relabel skipped (non-fatal)."); }

    // Truncate any oversized stale WAL left by bulk imports; a large WAL slows every read.
    try
    {
        await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;");
        await db.Database.ExecuteSqlRawAsync("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    catch (Exception ex) { app.Logger.LogWarning(ex, "Startup WAL checkpoint failed (non-fatal)."); }

    // One-time: re-save any plaintext API keys encrypted. Idempotent.
    try
    {
        var secrets = scope.ServiceProvider.GetRequiredService<VpnSentinel.Security.SecretProtector>();
        var secretKeys = new[] { "AbuseIpdb.ApiKey" };
        var secretRows = await db.Settings
            .Where(s => secretKeys.Contains(s.Key) && s.Value != null && s.Value != "")
            .ToListAsync();
        int encrypted = 0;
        foreach (var r in secretRows)
            if (!secrets.IsProtected(r.Value)) { r.Value = secrets.Protect(r.Value); encrypted++; }
        if (encrypted > 0)
        {
            await db.SaveChangesAsync();
            app.Logger.LogWarning("Encrypted {N} previously-plaintext API secret(s) at rest.", encrypted);
        }
    }
    catch (Exception ex) { app.Logger.LogWarning(ex, "Secret encryption migration failed (non-fatal)."); }

    // Env-aware default so a Production deploy can't silently expose demo seed/reset; explicit value wins.
    var devEnabled = builder.Configuration.GetValue("Sentinel:Dev:Enabled", !app.Environment.IsProduction());

    await scope.ServiceProvider.GetRequiredService<UserService>().SeedAdminAsync();

    var autoSeed = builder.Configuration.GetValue("Sentinel:Dev:AutoSeed", true);
    if (devEnabled && autoSeed && !await db.Offenders.AnyAsync())
    {
        var months = scope.ServiceProvider.GetRequiredService<IOptions<SentinelOptions>>()
            .Value.BlockPolicy.BlockDurationMonths;
        await DemoData.SeedAsync(db, 140, months, CancellationToken.None);
        await scope.ServiceProvider.GetRequiredService<FeedService>().WriteStaticFileAsync(CancellationToken.None);
    }
}

// Compress before anything writes a body (must precede static files + endpoints).
app.UseResponseCompression();

// Friendly error page for browser navigations (404 / 403 / 400 / 5xx). Scoped to non-/api requests
// so API calls keep returning JSON / bare status codes; the original status code is preserved.
app.UseWhen(ctx => !ctx.Request.Path.StartsWithSegments("/api"), branch =>
    branch.UseStatusCodePagesWithReExecute("/error", "?code={0}"));

// Baseline response hardening: nosniff + drop the deprecated X-XSS-Protection header.
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers.Remove("X-XSS-Protection");
    await next();
});

// Clean URLs: hide the ".html" extension everywhere. (1) Redirect any "*.html" hit to its extensionless
// form (so the bare .html never lingers in the address bar); (2) serve an extensionless page URL from the
// matching wwwroot/<name>.html via an internal rewrite (no redirect). API/feed/vendor paths are untouched —
// they either start with /api etc. or have a real extension, so neither branch fires.
{
    var webRoot = app.Environment.WebRootPath
        ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot");
    app.Use(async (ctx, next) =>
    {
        var path = ctx.Request.Path.Value ?? "";
        if (path.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
        {
            var clean = path[..^5];                                  // strip ".html"
            if (clean.Equals("/index", StringComparison.OrdinalIgnoreCase)) clean = "/";
            // Only ever redirect to a same-site absolute path. A protocol-relative (//evil.com) or
            // backslash (/\evil.com) value would be an open redirect once the browser resolves it.
            if (clean.Length == 0 || clean[0] != '/' || clean.StartsWith("//") || clean.StartsWith("/\\"))
            {
                ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                return;
            }
            ctx.Response.Redirect(clean + ctx.Request.QueryString.Value, permanent: false);
            return;
        }
        if (path.Length > 1 && !Path.HasExtension(path))
        {
            var rel = path.TrimStart('/').Replace('/', Path.DirectorySeparatorChar) + ".html";
            if (File.Exists(Path.Combine(webRoot, rel)))
                ctx.Request.Path = path + ".html";                  // internal rewrite; URL stays clean
        }
        await next();
    });
}

app.UseDefaultFiles();
app.UseStaticFiles(new StaticFileOptions
{
    OnPrepareResponse = ctx =>
    {
        // Vendored third-party libs under /vendor/ are immutable (version-pinned) — cache them hard so
        // they don't re-download on every navigation. The app's own assets stay no-store so a UI update
        // is never masked by a stale cached asset.
        if (ctx.Context.Request.Path.StartsWithSegments("/vendor"))
        {
            ctx.Context.Response.Headers["Cache-Control"] = "public, max-age=31536000, immutable";
            ctx.Context.Response.Headers.Remove("Pragma");
        }
        else
        {
            ctx.Context.Response.Headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
            ctx.Context.Response.Headers["Pragma"] = "no-cache";
        }
    }
});

app.UseAuthentication();
app.UseAuthorization();

// Server-side enforcement of MustChangePassword: while the session carries the must_change_pw marker,
// block every protected API except the ones needed to change the password / sign out. This makes the
// "force password change" control real — it can't be skipped by ignoring the client-side form.
app.Use(async (ctx, next) =>
{
    if (ctx.User?.Identity?.IsAuthenticated == true && ctx.User.HasClaim("must_change_pw", "true")
        && ctx.Request.Path.StartsWithSegments("/api")
        && !ctx.Request.Path.StartsWithSegments("/api/auth/change-password")
        && !ctx.Request.Path.StartsWithSegments("/api/auth/logout")
        && !ctx.Request.Path.StartsWithSegments("/api/auth/me"))
    {
        ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
        await ctx.Response.WriteAsJsonAsync(new { error = "Password change required before continuing." });
        return;
    }
    await next();
});

// Client-gone cancellations: return 499 instead of bubbling to a 500.
app.Use(async (ctx, next) =>
{
    try { await next(); }
    catch (OperationCanceledException)
    {
        if (!ctx.Response.HasStarted) ctx.Response.StatusCode = 499; // client closed request
        // Response already sent: abort so a truncated body isn't framed as a successful 200.
        else if (ctx.RequestAborted.IsCancellationRequested) ctx.Abort();
    }
});

app.MapAuth();
app.MapDashboard();
app.MapOffenders();
app.MapAdmin();
app.MapOps();
app.MapIntel();

// Demo seed/reset helpers — env-aware default: off in Production.
if (builder.Configuration.GetValue("Sentinel:Dev:Enabled", !app.Environment.IsProduction()))
    app.MapDev();

// Anonymous so the login footer / health checks can read version before auth.
app.MapGet("/api/version", () => Results.Json(new { version = appVersion, environment = app.Environment.EnvironmentName }));

// FortiGate external connector points here. Served live from the DB (no file race).
app.MapGet("/feed/blocklist.txt", async (FeedService feed, CancellationToken ct) =>
{
    var text = await feed.GetFeedTextAsync(ct);
    return Results.Text(text, "text/plain");
});

// Allowlist feeds — plaintext, one entry per line (FortiGate external-connector format). Pulled unauthenticated,
// same as /feed/blocklist.txt; FortiGate ignores the leading '#' header line.
app.MapGet("/feed/allowlist-ip.txt", async (SentinelDbContext db, CancellationToken ct) =>
{
    var ips = await db.Allowlist.AsNoTracking().OrderBy(a => a.IpOrCidr).Select(a => a.IpOrCidr).ToListAsync(ct);
    var sb = new System.Text.StringBuilder();
    sb.Append("# VPN Sentinel — IP allowlist (never-block) — ").Append(ips.Count)
      .Append(ips.Count == 1 ? " entry — " : " entries — ").Append(DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss")).Append("Z\n");
    foreach (var ip in ips) sb.Append(ip).Append('\n');
    return Results.Text(sb.ToString(), "text/plain");
});

// ── Port-scan / probe push ingestion (machine-to-machine: FortiGate automation / a syslog→HTTP shim). ──
// Token-auth via the X-Ingest-Token header (shared secret set in Admin → Probe ingestion). Closed by
// default: no token configured ⇒ 503. Body: a JSON array of probe objects, or { "events": [ ... ] }.
// Each event: ip (required); optional ts (ISO), id, firewall, targetIp, targetPort, protocol, signature,
// severity, action, message. Field aliases (srcip/dstip/dstport/proto/attack/crlevel/msg…) are accepted.
app.MapPost("/api/ingest/probe", async (HttpRequest req, RuntimeSettings runtime,
    IngestService ingest, ILoggerFactory lf, CancellationToken ct) =>
{
    var log = lf.CreateLogger("ProbeIngest");
    var configured = runtime.ProbeIngestToken;
    if (string.IsNullOrWhiteSpace(configured))
        return Results.Json(new { ok = false, error = "Probe push ingestion is not enabled (no ingest token set)." },
            statusCode: StatusCodes.Status503ServiceUnavailable);

    var supplied = req.Headers["X-Ingest-Token"].ToString();
    var authed = !string.IsNullOrEmpty(supplied) &&
        System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
            System.Text.Encoding.UTF8.GetBytes(supplied), System.Text.Encoding.UTF8.GetBytes(configured));
    if (!authed)
        return Results.Json(new { ok = false, error = "Invalid ingest token." }, statusCode: StatusCodes.Status401Unauthorized);

    JsonElement root;
    try
    {
        using var doc = await JsonDocument.ParseAsync(req.Body, cancellationToken: ct);
        root = doc.RootElement.Clone();
    }
    catch
    {
        return Results.BadRequest(new { ok = false, error = "Body must be JSON: an array of probe events, or { events: [...] }." });
    }

    var arr = root;
    if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("events", out var ev)) arr = ev;
    if (arr.ValueKind != JsonValueKind.Array)
        return Results.BadRequest(new { ok = false, error = "Expected a JSON array of probe events." });

    static string? S(JsonElement o, params string[] names)
    {
        foreach (var n in names)
            if (o.TryGetProperty(n, out var v))
                return v.ValueKind switch
                {
                    JsonValueKind.String => v.GetString(),
                    JsonValueKind.Number => v.GetRawText(),
                    _ => null
                };
        return null;
    }
    static int? Iv(JsonElement o, params string[] names)
    {
        foreach (var n in names)
            if (o.TryGetProperty(n, out var v))
            {
                if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i)) return i;
                if (v.ValueKind == JsonValueKind.String && int.TryParse(v.GetString(), out var s)) return s;
            }
        return null;
    }
    static DateTime Ts(JsonElement o)
    {
        var s = S(o, "ts", "timestamp", "eventtime");
        return DateTime.TryParse(s, null,
            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
            out var dt) ? dt : DateTime.UtcNow;
    }

    var probes = new List<ProbeObservation>();
    foreach (var e in arr.EnumerateArray())
    {
        if (e.ValueKind != JsonValueKind.Object) continue;
        var ip = S(e, "ip", "srcip", "ipAddress");
        if (string.IsNullOrWhiteSpace(ip) || !System.Net.IPAddress.TryParse(ip.Trim(), out _)) continue;
        probes.Add(new ProbeObservation(
            ip.Trim(), Ts(e), S(e, "id", "sourceEventId", "logid"),
            S(e, "firewall", "devname", "firewallName"),
            S(e, "targetIp", "dstip"),
            Iv(e, "targetPort", "dstport", "port"),
            S(e, "protocol", "proto"),
            S(e, "signature", "attack", "attackname", "sig"),
            S(e, "severity", "crlevel", "level"),
            S(e, "action"),
            S(e, "message", "msg", "raw", "rawMessage")));
    }
    if (probes.Count == 0) return Results.Json(new { ok = true, received = 0, added = 0 });

    var added = await ingest.IngestProbesAsync(probes, HarvestSource.PortScan, ct);
    log.LogInformation("Probe push: {Recv} received, {Added} new", probes.Count, added);
    return Results.Json(new { ok = true, received = probes.Count, added });
});

// CSV export of the filtered search (same params as /api/offenders).
app.MapGet("/export/offenders.csv", async (
    string? range, string? from, string? to, string? asn, string? status,
    SentinelDbContext db, CancellationToken ct) =>
{
    var (f, _) = Ranges.Resolve(range, from, to);
    var q = db.Offenders.AsNoTracking().Where(o => f == null || o.LastSeenUtc >= f);
    if (!string.IsNullOrWhiteSpace(asn)) q = q.Where(o => o.AsnNumber == asn);
    if (!string.IsNullOrWhiteSpace(status) && Enum.TryParse<OffenderStatus>(status, true, out var st))
        q = q.Where(o => o.Status == st);

    var rows = await q.OrderByDescending(o => o.TotalFailures)
        .Select(o => new
        {
            o.IpAddress, Status = o.Status.ToString(), o.RiskScore, o.TotalFailures, o.DistinctDays,
            o.CountryCode, Asn = o.AsnNumber, AsnName = o.AsnName, Firewalls = o.Firewalls,
            o.AbuseEmail, o.FirstSeenUtc, o.LastSeenUtc
        })
        .ToListAsync(ct);

    using var mem = new MemoryStream();
    await using (var writer = new StreamWriter(mem, leaveOpen: true))
    using (var csv = new CsvWriter(writer, CultureInfo.InvariantCulture))
    {
        csv.Context.TypeConverterCache.AddConverter<string>(new CsvInjectionGuard());
        await csv.WriteRecordsAsync(rows, ct);
    }
    return Results.File(mem.ToArray(), "text/csv", "offenders.csv");
}).RequireAuthorization();

// Targeted accounts (most-attacked usernames) with each account's top source IP + top firewall.
// Optional q = username substring filter so an analyst can export just the real company accounts.
app.MapGet("/export/usernames.csv", async (string? q, int? limit, SentinelDbContext db, CancellationToken ct) =>
{
    var rows = await VpnSentinel.Api.IntelEndpoints.TargetedAccountsAsync(
        db, q, limit is > 0 and <= 1000 ? limit.Value : 500, ct);
    using var mem = new MemoryStream();
    await using (var writer = new StreamWriter(mem, leaveOpen: true))
    using (var csv = new CsvWriter(writer, CultureInfo.InvariantCulture))
    {
        csv.Context.TypeConverterCache.AddConverter<string>(new CsvInjectionGuard());
        await csv.WriteRecordsAsync(rows, ct);
    }
    return Results.File(mem.ToArray(), "text/csv", "targeted-accounts.csv");
}).RequireAuthorization();

// IPs auto-unblocked as clean that the behavioral policy would now KEEP blocked
// (fast-lane burst or RiskScore >= MinRiskToTrustClean) — i.e. past mistakes to review.
static IQueryable<AutoUnblockRow> AutoUnblockSuspects(SentinelDbContext db, int minRisk) =>
    db.IpBlocks.AsNoTracking()
        .Where(b => b.UnblockedBy == "auto-review:clean")
        .Join(db.Offenders.AsNoTracking(), b => b.OffenderId, o => o.Id, (b, o) => new { b, o })
        .Where(x => x.b.IsFastLane || x.o.RiskScore >= minRisk)
        .OrderByDescending(x => x.b.UnblockedAtUtc)
        .Select(x => new AutoUnblockRow(
            x.b.IpAddress, x.b.UnblockedAtUtc, x.b.IsFastLane,
            x.o.RiskScore, x.o.TotalFailures, x.o.DistinctDays,
            x.o.VpnProtocols, x.o.Status.ToString(), x.b.BlockedAtUtc, x.b.Reason));

// View — Analyst+.
app.MapGet("/api/review/auto-unblocks", async (SentinelDbContext db, RuntimeSettings runtime, CancellationToken ct) =>
    Results.Json(await AutoUnblockSuspects(db, runtime.Review().MinRiskToTrustClean).ToListAsync(ct)))
    .RequireAuthorization(p => p.RequireRole(Roles.Admin, Roles.Analyst));

// Export — Admin only.
app.MapGet("/api/review/auto-unblocks/export.csv", async (SentinelDbContext db, RuntimeSettings runtime, CancellationToken ct) =>
{
    var rows = await AutoUnblockSuspects(db, runtime.Review().MinRiskToTrustClean).ToListAsync(ct);
    using var mem = new MemoryStream();
    await using (var writer = new StreamWriter(mem, leaveOpen: true))
    using (var csv = new CsvWriter(writer, CultureInfo.InvariantCulture))
    {
        csv.Context.TypeConverterCache.AddConverter<string>(new CsvInjectionGuard());
        await csv.WriteRecordsAsync(rows, ct);
    }
    return Results.File(mem.ToArray(), "text/csv", "auto-unblocks.csv");
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Paginated allowlist (whitelist) view + search by IP / reason / who. Any signed-in user.
app.MapGet("/api/allowlist", async (string? q, int? offset, int? limit, SentinelDbContext db, CancellationToken ct) =>
{
    var query = db.Allowlist.AsNoTracking();
    if (!string.IsNullOrWhiteSpace(q))
    {
        var s = q.Trim();
        query = query.Where(a => a.IpOrCidr.Contains(s) || a.Reason.Contains(s) || a.AddedBy.Contains(s));
    }
    var total = await query.CountAsync(ct);
    int off = Math.Max(0, offset ?? 0), lim = Math.Clamp(limit ?? 100, 1, 1000);
    var items = await query.OrderByDescending(a => a.AddedAtUtc).Skip(off).Take(lim)
        .Select(a => new { a.Id, a.IpOrCidr, a.Reason, a.AddedBy, a.AddedAtUtc }).ToListAsync(ct);
    return Results.Json(new { total, offset = off, limit = lim, items });
}).RequireAuthorization();

// Remove an allowlist entry by id; republish the feed so the IP can be blocked again. Admin/Analyst.
app.MapDelete("/api/admin/allowlist/{id:int}", async (int id, SentinelDbContext db, FeedService feed, CancellationToken ct) =>
{
    var e = await db.Allowlist.FindAsync(new object?[] { id }, ct);
    if (e is null) return Results.NotFound();
    db.Allowlist.Remove(e);
    await db.SaveChangesAsync(ct);
    await feed.WriteStaticFileAsync(ct);
    return Results.Ok(new { removed = id });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin, Roles.Analyst));

// Investigate an allowlisted IP: offender record + active-block state + AbuseIPDB reputation.
app.MapGet("/api/admin/allowlist/investigate", async (string ip, SentinelDbContext db,
    AbuseIpdbClient abuse, CancellationToken ct) =>
{
    ip = (ip ?? "").Trim();
    if (!System.Net.IPAddress.TryParse(ip, out _)) return Results.BadRequest(new { error = "Enter a single IP (CIDR ranges can't be investigated per-host)." });
    var o = await db.Offenders.AsNoTracking().FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
    var blocked = await db.IpBlocks.AsNoTracking().AnyAsync(b => b.IpAddress == ip &&
        (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended) && b.ExpiresAtUtc > DateTime.UtcNow, ct);
    AbuseIpdbResult? abuseRes = null; try { abuseRes = await abuse.CheckAsync(ip, ct); } catch { /* best-effort */ }
    return Results.Json(new
    {
        ip,
        offender = o is null ? null : new { status = o.Status.ToString(), o.TotalFailures, o.RiskScore, o.CountryCode, o.AsnNumber, o.AsnName, o.FirstSeenUtc, o.LastSeenUtc },
        blocked,
        abuse = abuseRes is null ? null : new { abuseRes.Confidence, abuseRes.TotalReports, abuseRes.IsTor, abuseRes.Usage, abuseRes.Isp },
    });
}).RequireAuthorization();


// Quick allowlist: clears active blocks and republishes the feed.
app.MapPost("/api/allowlist", async (
    AllowlistEntry entry, SentinelDbContext db, FeedService feed, HttpContext http, CancellationToken ct) =>
{
    var who = http.User.Identity?.Name ?? "unknown";
    var now = DateTime.UtcNow;
    // Validate before storing — an unvalidated/malformed CIDR reaches AllowlistMatcher on every feed pull.
    var rawEntry = (entry.IpOrCidr ?? "").Trim();
    if (!IsValidIpOrCidr(rawEntry))
        return Results.BadRequest(new { error = "Enter a valid IP address or CIDR (e.g. 203.0.113.7 or 198.51.100.0/24)." });
    entry.IpOrCidr = rawEntry;
    entry.AddedAtUtc = now;
    entry.AddedBy = who;
    if (!await db.Allowlist.AnyAsync(a => a.IpOrCidr == entry.IpOrCidr, ct))
        db.Allowlist.Add(entry);

    var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == entry.IpOrCidr, ct);
    if (o is not null)
    {
        o.Status = OffenderStatus.Allowlisted;
        var active = await db.IpBlocks.Where(b => b.OffenderId == o.Id &&
            (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)).ToListAsync(ct);
        foreach (var b in active)
        { b.Status = BlockStatus.Cleared; b.UnblockedAtUtc = now; b.UnblockedBy = $"allowlist:{who}"; }
    }
    db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Remove, IpAddress = entry.IpOrCidr,
        User = who, TimestampUtc = now, Detail = "quick allowlist (ticket)" });
    await db.SaveChangesAsync(ct);
    await feed.WriteStaticFileAsync(ct);
    return Results.Ok(new { entry.IpOrCidr, status = "Allowlisted" });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin, Roles.Analyst));

// Allowlist an authorized scanner / vendor by DOMAIN: resolve A/AAAA AND match offender IPs whose reverse
// DNS belongs to the domain (incl. a bounded live-PTR sweep of active blocks) → add to the never-block IP
// allowlist + clear active blocks. Remembers the domain so a worker re-applies it as the scanner rotates IPs.
app.MapPost("/api/admin/allowlist/by-domain", async (string? domain, HttpContext http, IServiceProvider sp, SentinelDbContext db, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(domain)) return Results.BadRequest(new { error = "domain required." });
    var who = http.User.Identity?.Name ?? "unknown";
    var r = await ScannerAllowlistService.ApplyAsync(sp, domain, who, ct);
    if (r.Error is not null) return Results.Json(new { ok = false, error = r.Error });
    var domains = await ScannerAllowlistService.LoadDomainsAsync(db, ct);
    if (!domains.Contains(r.Domain, StringComparer.OrdinalIgnoreCase)) { domains.Add(r.Domain); await ScannerAllowlistService.SaveDomainsAsync(db, domains, ct); }
    return Results.Json(new { ok = true, domain = r.Domain, forwardIps = r.ForwardIps, rdnsMatched = r.RdnsMatched,
        allowlisted = r.Allowlisted, unblocked = r.Unblocked, sample = r.Sample });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Manage the remembered scanner domains (re-applied periodically + on demand to catch rotated IPs).
app.MapGet("/api/admin/scanner-domains", async (SentinelDbContext db, CancellationToken ct) =>
    Results.Json(new { domains = await ScannerAllowlistService.LoadDomainsAsync(db, ct) }))
    .RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapPost("/api/admin/scanner-domains/apply-all", async (HttpContext http, IServiceProvider sp, SentinelDbContext db, CancellationToken ct) =>
{
    var who = http.User.Identity?.Name ?? "unknown";
    var domains = await ScannerAllowlistService.LoadDomainsAsync(db, ct);
    var results = new List<object>();
    foreach (var d in domains)
    {
        using var scope = sp.CreateScope();
        var r = await ScannerAllowlistService.ApplyAsync(scope.ServiceProvider, d, who, ct);
        results.Add(new { domain = r.Domain, allowlisted = r.Allowlisted, unblocked = r.Unblocked, rdnsMatched = r.RdnsMatched, error = r.Error });
    }
    return Results.Json(new { ok = true, domains = domains.Count, results });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapDelete("/api/admin/scanner-domains", async (string? domain, SentinelDbContext db, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(domain)) return Results.BadRequest(new { error = "domain required." });
    var d = domain.Trim().TrimEnd('.').ToLowerInvariant();
    var domains = await ScannerAllowlistService.LoadDomainsAsync(db, ct);
    domains.RemoveAll(x => string.Equals(x, d, StringComparison.OrdinalIgnoreCase));
    await ScannerAllowlistService.SaveDomainsAsync(db, domains, ct);
    return Results.Json(new { ok = true });   // existing allowlist entries are kept; this only stops auto re-apply
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));


// Fast deny: block an arbitrary IP now (creating the offender if untracked) and publish.
app.MapPost("/api/deny", async (
    DenyRequest req, SentinelDbContext db, IOptions<SentinelOptions> opt,
    FeedService feed, HttpContext http, CancellationToken ct) =>
{
    var ip = (req.Ip ?? "").Trim();
    if (string.IsNullOrWhiteSpace(ip) || !System.Net.IPAddress.TryParse(ip, out _))
        return Results.BadRequest(new { error = "Enter a valid IP address." });
    if (await db.Allowlist.AnyAsync(a => a.IpOrCidr == ip, ct))
        return Results.BadRequest(new { error = "That IP is allowlisted — remove it from the allowlist first." });
    if (await BlockGuard.IsProtectedAsync(db, ip, ct))
        return Results.BadRequest(new { error = "Refused: private/reserved IP — never blocked." });

    var who = http.User.Identity?.Name ?? "unknown";
    var now = DateTime.UtcNow;

    var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
    if (o is null)
    {
        o = new Offender { IpAddress = ip, FirstSeenUtc = now, LastSeenUtc = now,
            TotalFailures = 0, DistinctDays = 0, Status = OffenderStatus.Blocked };
        db.Offenders.Add(o);
        await db.SaveChangesAsync(ct);   // assign Id before referencing on the block
    }
    else o.Status = OffenderStatus.Blocked;

    db.IpBlocks.Add(new IpBlock
    {
        OffenderId = o.Id, IpAddress = ip, BlockedAtUtc = now,
        ExpiresAtUtc = now.AddMonths(opt.Value.BlockPolicy.BlockDurationMonths),
        Status = BlockStatus.Active,
        Reason = string.IsNullOrWhiteSpace(req.Reason) ? $"fast deny by {who}" : req.Reason.Trim()
    });
    db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Append, IpAddress = ip,
        User = who, TimestampUtc = now,
        Detail = string.IsNullOrWhiteSpace(req.Reason) ? "fast deny (manual)" : $"fast deny (manual): {req.Reason.Trim()}" });
    await db.SaveChangesAsync(ct);
    await feed.WriteStaticFileAsync(ct);
    return Results.Ok(new { ip, status = "Blocked" });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin, Roles.Analyst));

// Bulk block/unblock/allowlist/deny/watch over many IPs. Analyst+.
app.MapPost("/api/offenders/bulk", async (
    BulkRequest req, SentinelDbContext db, IOptions<SentinelOptions> opt,
    FeedService feed, HttpContext http, CancellationToken ct) =>
{
    if (req.Ips is null || req.Ips.Length == 0) return Results.BadRequest(new { error = "No IPs." });
    var who = http.User.Identity?.Name ?? "unknown";
    var now = DateTime.UtcNow;
    var months = opt.Value.BlockPolicy.BlockDurationMonths;
    int done = 0;
    foreach (var ipRaw in req.Ips.Distinct())
    {
        var ip = ipRaw.Trim();
        if (!System.Net.IPAddress.TryParse(ip, out _)) continue;
        var o = await db.Offenders.FirstOrDefaultAsync(x => x.IpAddress == ip, ct);
        switch (req.Action)
        {
            case "block":
            case "deny":
                // Use the Offender navigation (not o.Id) so new offender + block commit atomically in one SaveChanges.
                if (o is null) { o = new Offender { IpAddress = ip, FirstSeenUtc = now, LastSeenUtc = now, Status = OffenderStatus.Blocked }; db.Offenders.Add(o); }
                else o.Status = OffenderStatus.Blocked;
                db.IpBlocks.Add(new IpBlock { Offender = o, IpAddress = ip, BlockedAtUtc = now, ExpiresAtUtc = now.AddMonths(months), Status = BlockStatus.Active, Reason = $"{(string.IsNullOrWhiteSpace(req.Reason) ? "bulk" : req.Reason)} block by {who}" });
                db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Append, IpAddress = ip, User = who, TimestampUtc = now, Detail = "bulk block" });
                done++; break;
            case "unblock":
                if (o is null) break;
                var active = await db.IpBlocks.Where(b => b.OffenderId == o.Id && (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)).ToListAsync(ct);
                foreach (var b in active) { b.Status = BlockStatus.Cleared; b.UnblockedAtUtc = now; b.UnblockedBy = $"bulk:{who}"; }
                o.Status = OffenderStatus.Cleared;
                db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Remove, IpAddress = ip, User = who, TimestampUtc = now, Detail = "bulk unblock" });
                done++; break;
            case "allowlist":
                if (!await db.Allowlist.AnyAsync(a => a.IpOrCidr == ip, ct)) db.Allowlist.Add(new AllowlistEntry { IpOrCidr = ip, Reason = "bulk", AddedBy = who, AddedAtUtc = now });
                if (o is not null) { o.Status = OffenderStatus.Allowlisted; var ab = await db.IpBlocks.Where(b => b.OffenderId == o.Id && (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended)).ToListAsync(ct); foreach (var b in ab) { b.Status = BlockStatus.Cleared; b.UnblockedAtUtc = now; b.UnblockedBy = $"allowlist:{who}"; } }
                db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Remove, IpAddress = ip, User = who, TimestampUtc = now, Detail = "bulk allowlist" });
                done++; break;
            case "watch":
                if (o is null) break; o.IsWatched = true; done++; break;
            default: return Results.BadRequest(new { error = "Unknown action." });
        }
    }
    await db.SaveChangesAsync(ct);
    await feed.WriteStaticFileAsync(ct);
    return Results.Ok(new { done, action = req.Action });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin, Roles.Analyst));

// Per-user dashboard prefs saved server-side.
app.MapGet("/api/prefs", async (SentinelDbContext db, HttpContext http, CancellationToken ct) =>
{
    var name = http.User.Identity?.Name;
    var u = await db.Users.AsNoTracking().FirstOrDefaultAsync(x => x.Username == name, ct);
    return Results.Content(u?.Prefs ?? "{}", "application/json");
}).RequireAuthorization();

app.MapPut("/api/prefs", async (SentinelDbContext db, HttpContext http, CancellationToken ct) =>
{
    var name = http.User.Identity?.Name;
    var u = await db.Users.FirstOrDefaultAsync(x => x.Username == name, ct);
    if (u is null) return Results.Unauthorized();
    using var reader = new StreamReader(http.Request.Body);
    var body = await reader.ReadToEndAsync(ct);
    if (body.Length > 8000) return Results.BadRequest(new { error = "Prefs too large." });
    u.Prefs = body;
    await db.SaveChangesAsync(ct);
    return Results.Ok();
}).RequireAuthorization();

// Threat-feed-import on/off toggle (Admin). Default OFF.
app.MapGet("/api/admin/threatfeed", async (SentinelDbContext db, IOptions<SentinelOptions> opt, CancellationToken ct) =>
{
    var s = await db.Settings.AsNoTracking().FirstOrDefaultAsync(x => x.Key == ThreatFeedStore.EnabledKey, ct);
    var enabled = s is null ? opt.Value.ThreatFeedImport.Enabled : s.Value == "true";
    var feeds = await ThreatFeedStore.LoadFeedsAsync(db, ct);
    if (feeds.Count == 0)   // seed the UI with the legacy configured sources
        feeds = opt.Value.ThreatFeedImport.Sources
            .Select(u => new ThreatFeed(new Uri(u).Host, u, opt.Value.ThreatFeedImport.IntervalHours, true)).ToList();
    var status = await ThreatFeedStore.LoadStatusAsync(db, ct);
    return Results.Json(new
    {
        enabled, maxFeeds = ThreatFeedStore.MaxFeeds,
        feeds = feeds.Select(f => new
        {
            f.Name, f.Url, f.IntervalHours, f.Enabled,
            action = string.IsNullOrWhiteSpace(f.Action) ? "block" : f.Action!.ToLowerInvariant(),
            lastRunUtc = status.GetValueOrDefault(f.Url)?.LastRunUtc,
            reachable = status.GetValueOrDefault(f.Url)?.Reachable ?? false,
            count = status.GetValueOrDefault(f.Url)?.Count ?? 0,
            total = status.GetValueOrDefault(f.Url)?.Total ?? 0,
            error = status.GetValueOrDefault(f.Url)?.Error
        })
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapPut("/api/admin/threatfeed", async (ThreatFeedConfigRequest req, SentinelDbContext db, CancellationToken ct) =>
{
    var s = await db.Settings.FirstOrDefaultAsync(x => x.Key == ThreatFeedStore.EnabledKey, ct);
    if (s is null) db.Settings.Add(new AppSetting { Key = ThreatFeedStore.EnabledKey, Value = req.Enabled ? "true" : "false" });
    else s.Value = req.Enabled ? "true" : "false";
    await db.SaveChangesAsync(ct);

    if (req.Feeds is not null)
    {
        var feeds = new List<ThreatFeed>();
        foreach (var f in req.Feeds)
        {
            if (string.IsNullOrWhiteSpace(f.Url) || !Uri.TryCreate(f.Url, UriKind.Absolute, out _)) continue;
            if (feeds.Count >= ThreatFeedStore.MaxFeeds) break;
            var url = ThreatFeedImporter.NormalizeUrl(f.Url);   // github /blob/ → raw
            var name = string.IsNullOrWhiteSpace(f.Name) ? new Uri(url).Host : f.Name!.Trim();
            var action = string.Equals(f.Action, "allow", StringComparison.OrdinalIgnoreCase) ? "allow" : "block";
            feeds.Add(new ThreatFeed(name, url, Math.Clamp(f.IntervalHours ?? 24, 1, 168), f.Enabled ?? true, action));
        }
        await ThreatFeedStore.SaveFeedsAsync(db, feeds, ct);
    }
    return Results.Ok(new { ok = true });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Reachability + IP-count probe for a feed URL (green/red dot in the UI).
app.MapGet("/api/admin/threatfeed/test", async (string? url, IServiceProvider sp, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out _))
        return Results.Json(new { reachable = false, error = "Enter a valid URL." });
    var (ips, domains, _, error) = await ThreatFeedImporter.FetchEntriesAsync(sp, url, int.MaxValue, ct);
    if (error is not null) return Results.Json(new { reachable = false, error });
    var db = sp.GetRequiredService<SentinelDbContext>();
    var newCount = await ThreatFeedImporter.CountNewAsync(db, ips, ct);
    // ips/domains = what the feed actually contains; newCount = NEW IP blocks if action=block (dry run).
    return Results.Json(new { reachable = true, total = ips.Count + domains.Count, ips = ips.Count, domains = domains.Count,
        newCount, normalizedUrl = ThreatFeedImporter.NormalizeUrl(url) });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Force an import NOW (bypasses each feed's interval gate). ?url= runs one feed; omit to run all enabled.
app.MapPost("/api/admin/threatfeed/run", async (string? url, HttpContext http, IServiceProvider sp, IOptions<SentinelOptions> opt, CancellationToken ct) =>
{
    // Manual run — attribute the blocks (and the audit row) to the admin who clicked, so the IP detail
    // shows "(run by <user>)" instead of an anonymous import. The scheduled worker passes no actor.
    var who = http.User.Identity?.Name ?? "unknown";
    var db = sp.GetRequiredService<SentinelDbContext>();
    var feeds = await ThreatFeedStore.LoadFeedsAsync(db, ct);
    if (!string.IsNullOrWhiteSpace(url))
    {
        var norm = ThreatFeedImporter.NormalizeUrl(url);
        feeds = feeds.Where(f => f.Url == url || ThreatFeedImporter.NormalizeUrl(f.Url) == norm).ToList();
    }
    else feeds = feeds.Where(f => f.Enabled).ToList();
    if (feeds.Count == 0) return Results.Json(new { ok = false, error = "No matching/enabled feed." });

    int imported = 0, total = 0, blocked = 0, allowed = 0, domainsAdded = 0, domainsSkipped = 0;
    var errors = new List<string>();
    foreach (var feed in feeds)
    {
        ct.ThrowIfCancellationRequested();
        var r = await ThreatFeedImporter.ImportAsync(sp, feed, opt.Value.ThreatFeedImport.MaxPerRun, ct, who);
        imported += r.Imported; total += r.Total;
        if (r.Action == "allow") { allowed += r.Imported; domainsAdded += r.DomainsAdded; }
        else { blocked += r.Imported; domainsSkipped += r.Domains; }
        if (r.Error is not null) errors.Add($"{feed.Name}: {r.Error}");
    }
    if (imported > 0 || domainsAdded > 0)
        db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Append, User = who, TimestampUtc = DateTime.UtcNow,
            EntryCount = imported + domainsAdded,
            Detail = $"Manual threat-feed run: blocked {blocked} IP(s), allowlisted {allowed} IP(s) + {domainsAdded} domain(s) from {feeds.Count} feed(s)" });
    await db.SaveChangesAsync(ct);
    return Results.Json(new { ok = true, feeds = feeds.Count, imported, total, blocked, allowed, domainsAdded, domainsSkipped, errors });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// FortiAnalyzer connection (Admin). API key encrypted at rest, never returned (only whether set + source).
app.MapGet("/api/admin/fortianalyzer", async (SentinelDbContext db, IOptions<SentinelOptions> opt,
    RuntimeSettings runtime, CancellationToken ct) =>
{
    var faz = runtime.FortiAnalyzer();
    var rows = await db.Settings.AsNoTracking()
        .Where(s => s.Key == RuntimeSettings.Keys.Faz.ApiKey || s.Key == RuntimeSettings.Keys.Faz.Enabled)
        .ToListAsync(ct);
    var keyRow = rows.FirstOrDefault(s => s.Key == RuntimeSettings.Keys.Faz.ApiKey)?.Value;
    var enabledRow = rows.FirstOrDefault(s => s.Key == RuntimeSettings.Keys.Faz.Enabled)?.Value;
    return Results.Json(new
    {
        baseUrl = faz.BaseUrl,
        adom = faz.Adom,
        apiUser = faz.ApiUser,
        deviceId = faz.DeviceId,
        insecure = faz.Insecure,
        searchTimeoutSeconds = faz.SearchTimeoutSeconds,
        vpnType = runtime.VpnType,
        enabled = enabledRow is null ? opt.Value.Harvest.EnableFortiAnalyzer : enabledRow == "true",
        keyConfigured = !string.IsNullOrWhiteSpace(faz.ApiKey),
        keySource = !string.IsNullOrWhiteSpace(keyRow) ? "runtime"
            : (!string.IsNullOrWhiteSpace(opt.Value.FortiAnalyzer.ApiKey) ? "appsettings" : "none"),
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapPut("/api/admin/fortianalyzer", async (FortiAnalyzerConfigRequest req, SentinelDbContext db,
    VpnSentinel.Security.SecretProtector secrets, RuntimeSettings runtime, CancellationToken ct) =>
{
    async Task SetAsync(string k, string? v)
    {
        var s = await db.Settings.FirstOrDefaultAsync(x => x.Key == k, ct);
        if (s is null) db.Settings.Add(new AppSetting { Key = k, Value = v });
        else s.Value = v;
    }
    if (req.BaseUrl is not null) await SetAsync(RuntimeSettings.Keys.Faz.BaseUrl, req.BaseUrl.Trim());
    if (req.Adom is not null) await SetAsync(RuntimeSettings.Keys.Faz.Adom, req.Adom.Trim());
    if (req.ApiUser is not null) await SetAsync(RuntimeSettings.Keys.Faz.ApiUser, req.ApiUser.Trim());
    if (req.DeviceId is not null) await SetAsync(RuntimeSettings.Keys.Faz.DeviceId, req.DeviceId.Trim());
    if (req.VpnType is not null)
    {
        // Normalize to a supported mode; unexpected falls back to SslVpn. "Both" harvests SSL-VPN + IPsec.
        var t = req.VpnType.Trim();
        var vt = t.Equals("IPsec", StringComparison.OrdinalIgnoreCase) ? "IPsec"
               : t.Equals("Both", StringComparison.OrdinalIgnoreCase) ? "Both"
               : "SslVpn";
        await SetAsync(RuntimeSettings.Keys.VpnType, vt);
    }
    if (req.Insecure is bool insec) await SetAsync(RuntimeSettings.Keys.Faz.Insecure, insec ? "true" : "false");
    if (req.Enabled is bool en) await SetAsync(RuntimeSettings.Keys.Faz.Enabled, en ? "true" : "false");
    if (req.SearchTimeoutSeconds is int sto) await SetAsync(RuntimeSettings.Keys.Faz.SearchTimeoutSeconds, Math.Max(30, sto).ToString());
    // Blank key = keep stored value. Encrypted at rest.
    if (!string.IsNullOrWhiteSpace(req.ApiKey)) await SetAsync(RuntimeSettings.Keys.Faz.ApiKey, secrets.Protect(req.ApiKey.Trim()));
    await db.SaveChangesAsync(ct);
    runtime.Invalidate();
    return Results.Ok(new { saved = true, keyUpdated = !string.IsNullOrWhiteSpace(req.ApiKey) });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Live FortiAnalyzer connection test (Admin): tiny logsearch with the stored creds.
app.MapPost("/api/admin/fortianalyzer/test", async (IEnumerable<IOffenderSource> sources, CancellationToken ct) =>
{
    var faz = sources.OfType<FortiAnalyzerSource>().FirstOrDefault();
    if (faz is null) return Results.Json(new { ok = false, detail = "FortiAnalyzer source not registered." });
    var (ok, detail) = await faz.TestConnectionAsync(ct);
    return Results.Json(new { ok, detail });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// ── Port-scan / probe ingestion config (Admin) ──
app.MapGet("/api/admin/probe-config", (RuntimeSettings runtime) =>
{
    var pr = runtime.Probe();
    return Results.Json(new
    {
        enabled = pr.Enabled, fazLogType = pr.FazLogType, fazFilter = pr.FazFilter,
        minEventsToBlock = pr.MinEventsToBlock, minPortsToBlock = pr.MinPortsToBlock,
        windowMinutes = pr.WindowMinutes, autoBlock = pr.AutoBlock, retentionDays = pr.RetentionDays,
        ingestTokenConfigured = !string.IsNullOrWhiteSpace(runtime.ProbeIngestToken),
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapPut("/api/admin/probe-config", async (ProbeConfigRequest req, SentinelDbContext db,
    VpnSentinel.Security.SecretProtector secrets, RuntimeSettings runtime, CancellationToken ct) =>
{
    async Task SetAsync(string k, string? v)
    {
        var s = await db.Settings.FirstOrDefaultAsync(x => x.Key == k, ct);
        if (s is null) db.Settings.Add(new AppSetting { Key = k, Value = v }); else s.Value = v;
    }
    if (req.Enabled is bool en) await SetAsync(RuntimeSettings.Keys.Probe.Enabled, en ? "true" : "false");
    if (req.FazLogType is not null) await SetAsync(RuntimeSettings.Keys.Probe.FazLogType, req.FazLogType.Trim());
    if (req.FazFilter is not null) await SetAsync(RuntimeSettings.Keys.Probe.FazFilter, req.FazFilter.Trim());
    if (req.MinEventsToBlock is int me) await SetAsync(RuntimeSettings.Keys.Probe.MinEventsToBlock, Math.Max(0, me).ToString());
    if (req.MinPortsToBlock is int mp) await SetAsync(RuntimeSettings.Keys.Probe.MinPortsToBlock, Math.Max(0, mp).ToString());
    if (req.WindowMinutes is int wm) await SetAsync(RuntimeSettings.Keys.Probe.WindowMinutes, Math.Max(1, wm).ToString());
    if (req.AutoBlock is bool ab) await SetAsync(RuntimeSettings.Keys.Probe.AutoBlock, ab ? "true" : "false");
    if (req.RetentionDays is int rd) await SetAsync(RuntimeSettings.Keys.Probe.RetentionDays, Math.Max(1, rd).ToString());
    // Blank token = keep stored value. Encrypted at rest.
    if (!string.IsNullOrWhiteSpace(req.IngestToken))
        await SetAsync(RuntimeSettings.Keys.Probe.IngestToken, secrets.Protect(req.IngestToken.Trim()));
    await db.SaveChangesAsync(ct);
    runtime.Invalidate();
    return Results.Ok(new { saved = true, tokenUpdated = !string.IsNullOrWhiteSpace(req.IngestToken) });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Read-only probe-query diagnostic (Admin): validate the FAZ filter/logtype against live data. Ingests nothing.
app.MapPost("/api/admin/probe/diagnose", async (int? hours, IEnumerable<IOffenderSource> sources, CancellationToken ct) =>
{
    var faz = sources.OfType<FortiAnalyzerSource>().FirstOrDefault();
    if (faz is null) return Results.Json(new { ok = false, error = "FortiAnalyzer source not registered." });
    return Results.Json(await faz.DiagnoseProbesAsync(hours ?? 24, ct));
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));


// Feed output (Admin): threat-feed file path + dashboard URL for notification emails.
app.MapGet("/api/admin/feed", (RuntimeSettings runtime) =>
{
    var f = runtime.Feed(); var n = runtime.Notification();
    return Results.Json(new
    {
        feedFilePath = f.FeedFilePath,
        mirrorFilePaths = string.Join("\n", f.MirrorFilePaths ?? Array.Empty<string>()),
        maxEntries = f.MaxEntries,
        archiveDirectory = f.ArchiveDirectory,
        archiveDaily = f.ArchiveDaily,
        writeStaticFile = f.WriteStaticFile,
        excludeIpv6 = f.ExcludeIpv6,
        regenerateOnChangeOnly = f.RegenerateOnChangeOnly,
        dashboardUrl = n.DashboardUrl,
        publicBaseUrl = f.PublicBaseUrl,
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Public base URL the FortiGate connectors pull from — any signed-in user (drives the dashboard feed URLs).
// Two bases for the dashboard feed list: copyBase = what FortiGate connectors pull (Public feed base URL);
// viewBase = where an admin can open/view the feed in a browser (Dashboard URL / the app's own address).
app.MapGet("/api/feed-info", (RuntimeSettings runtime) =>
    Results.Json(new
    {
        baseUrl = runtime.Feed().PublicBaseUrl ?? "",          // back-compat
        copyBase = runtime.Feed().PublicBaseUrl ?? "",         // FortiGate connector URL (Copy)
        viewBase = runtime.Notification().DashboardUrl ?? "",  // app address (Open)
    })).RequireAuthorization();

app.MapPut("/api/admin/feed", async (FeedConfigRequest req, SentinelDbContext db,
    RuntimeSettings runtime, CancellationToken ct) =>
{
    async Task Set(string k, string? v)
    {
        var s = await db.Settings.FirstOrDefaultAsync(x => x.Key == k, ct);
        if (s is null) db.Settings.Add(new AppSetting { Key = k, Value = v }); else s.Value = v;
    }
    if (req.FeedFilePath is not null) await Set(RuntimeSettings.Keys.Feed.FeedFilePath, req.FeedFilePath.Trim());
    if (req.MirrorFilePaths is not null) await Set(RuntimeSettings.Keys.Feed.MirrorFilePaths, req.MirrorFilePaths.Trim());
    if (req.ArchiveDirectory is not null) await Set(RuntimeSettings.Keys.Feed.ArchiveDirectory, req.ArchiveDirectory.Trim());
    if (req.MaxEntries is int me) await Set(RuntimeSettings.Keys.Feed.MaxEntries, Math.Max(1, me).ToString());
    if (req.ArchiveDaily is bool ad) await Set(RuntimeSettings.Keys.Feed.ArchiveDaily, ad ? "true" : "false");
    if (req.WriteStaticFile is bool ws) await Set(RuntimeSettings.Keys.Feed.WriteStaticFile, ws ? "true" : "false");
    if (req.ExcludeIpv6 is bool x6) await Set(RuntimeSettings.Keys.Feed.ExcludeIpv6, x6 ? "true" : "false");
    if (req.RegenerateOnChangeOnly is bool rc) await Set(RuntimeSettings.Keys.Feed.RegenerateOnChangeOnly, rc ? "true" : "false");
    if (req.PublicBaseUrl is not null) await Set(RuntimeSettings.Keys.Feed.PublicBaseUrl, req.PublicBaseUrl.Trim().TrimEnd('/'));
    if (req.DashboardUrl is not null) await Set(RuntimeSettings.Keys.Notif.DashboardUrl, req.DashboardUrl.Trim());
    await db.SaveChangesAsync(ct);
    runtime.Invalidate();
    return Results.Ok(new { saved = true });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// AbuseIPDB config (Admin). Key never returned to the browser — only whether set.
app.MapGet("/api/admin/abuseipdb", async (SentinelDbContext db, IOptions<SentinelOptions> opt, CancellationToken ct) =>
{
    var rows = await db.Settings.AsNoTracking()
        .Where(s => s.Key == "AbuseIpdb.ApiKey" || s.Key == "AbuseIpdb.Enabled").ToListAsync(ct);
    var key = rows.FirstOrDefault(s => s.Key == "AbuseIpdb.ApiKey")?.Value;
    var enabledRaw = rows.FirstOrDefault(s => s.Key == "AbuseIpdb.Enabled")?.Value;
    var effectiveKey = string.IsNullOrWhiteSpace(key) ? opt.Value.AbuseIpdb.ApiKey : key;
    return Results.Json(new
    {
        configured = !string.IsNullOrWhiteSpace(effectiveKey),
        keySource = !string.IsNullOrWhiteSpace(key) ? "runtime"
            : (!string.IsNullOrWhiteSpace(opt.Value.AbuseIpdb.ApiKey) ? "appsettings" : "none"),
        enabled = enabledRaw is null ? opt.Value.AbuseIpdb.Enabled : enabledRaw == "true"
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapPut("/api/admin/abuseipdb", async (AbuseIpdbConfigRequest req, SentinelDbContext db,
    VpnSentinel.Security.SecretProtector secrets, CancellationToken ct) =>
{
    async Task SetAsync(string k, string? v)
    {
        var s = await db.Settings.FirstOrDefaultAsync(x => x.Key == k, ct);
        if (s is null) db.Settings.Add(new AppSetting { Key = k, Value = v });
        else s.Value = v;
    }
    // Blank key = keep stored value. Encrypted at rest.
    if (!string.IsNullOrWhiteSpace(req.ApiKey)) await SetAsync("AbuseIpdb.ApiKey", secrets.Protect(req.ApiKey.Trim()));
    await SetAsync("AbuseIpdb.Enabled", req.Enabled ? "true" : "false");
    await db.SaveChangesAsync(ct);
    return Results.Ok(new { saved = true, enabled = req.Enabled, keyUpdated = !string.IsNullOrWhiteSpace(req.ApiKey) });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// On-demand compaction (Admin): dedup failures, recompute aggregates, clear log ids, VACUUM.
app.MapPost("/api/admin/maintenance/compact", async (MaintenanceService maint, CancellationToken ct) =>
{
    var r = await maint.CompactAsync(ct);
    return Results.Json(new
    {
        removedDuplicates = r.RemovedDuplicates,
        clearedLogIds = r.ClearedLogIds,
        offendersRecomputed = r.OffendersRecomputed,
        bytesBefore = r.BytesBefore,
        bytesAfter = r.BytesAfter,
        bytesFreed = r.BytesFreed
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Recompute threat flags from stored reputation data (no API calls); fixes IPs enriched before the logic landed.
app.MapPost("/api/admin/maintenance/recompute-flags", async (MaintenanceService maint, CancellationToken ct) =>
{
    var (changed, scanned) = await maint.RecomputeThreatFlagsAsync(ct);
    return Results.Json(new { changed, scanned });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// One-click consistent DB snapshot (VACUUM INTO) — a clean single-file backup of committed state with no downtime,
// written to App_Data so it rides along with the live DB. The safe thing to grab before server maintenance.
app.MapPost("/api/admin/maintenance/backup", async (SentinelDbContext db, IHostEnvironment env, CancellationToken ct) =>
{
    var dir = Path.Combine(env.ContentRootPath, "App_Data");
    Directory.CreateDirectory(dir);
    var fileName = $"sentinel-backup-{DateTime.UtcNow:yyyyMMdd-HHmmss}.db";
    var full = Path.Combine(dir, fileName);
    // Destination is server-constructed (no user input); VACUUM INTO needs a string literal, so escape quotes.
    var escaped = full.Replace("'", "''");
    try
    {
        await db.Database.ExecuteSqlRawAsync($"VACUUM INTO '{escaped}'", ct);
        var size = new FileInfo(full).Length;
        return Results.Json(new { ok = true, file = fileName, path = full, bytes = size });
    }
    catch (Exception ex) { return Results.Json(new { ok = false, error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));


// Manual nudge: force a few free ip-api geo batches now and report how many offenders still lack CC/ASN.
app.MapPost("/api/admin/enrich/backfill-geo", async (IpEnrichmentService enrich, SentinelDbContext db, CancellationToken ct) =>
{
    int processed = 0;
    for (int i = 0; i < 5; i++)
    {
        var n = await enrich.BackfillGeoAsync(100, ct);
        processed += n;
        if (n == 0) break;
        if (i < 4) await Task.Delay(4000, ct);   // pace under ip-api's batch rate limit
    }
    var remaining = await db.Offenders.CountAsync(o =>
        (o.AsnNumber == null || o.CountryCode == null) && (o.AsnName == null || o.AsnName != "private"), ct);
    return Results.Json(new { processed, remaining });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Enrich EVERYTHING server-side (Admin): free geo/ASN/CC for all, then free bulk reputation. Background — the
// balloon polls /status; the user can navigate away. Idempotent (only fills what's missing).
app.MapPost("/api/admin/enrich/all/start", (EnrichAllService svc) =>
{
    try { var j = svc.Start(); return Results.Json(new { ok = true, jobId = j.Id }); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// CC/ASN-only backfill (Admin): same background loop, geo phase only — fills every IP missing CC/ASN in chunks.
app.MapPost("/api/admin/enrich/geo-all/start", (EnrichAllService svc) =>
{
    try { var j = svc.Start(geoOnly: true); return Results.Json(new { ok = true, jobId = j.Id }); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));
app.MapGet("/api/admin/enrich/all/status", (EnrichAllService svc) =>
{
    var j = svc.Current;
    if (j is null) return Results.Json(new { status = (string?)null });
    return Results.Json(new
    {
        id = j.Id, status = j.Status.ToString().ToLowerInvariant(), phase = j.Phase, geoOnly = j.GeoOnly,
        geoEnriched = j.GeoEnriched, repEnriched = j.RepEnriched, error = j.Error, finishedAtUtc = j.FinishedAtUtc
    });
}).RequireAuthorization();

// Bulk reputation pass now (Admin) over the next batch. Uses free /bulk/check, not the monthly single-lookup quota.
app.MapPost("/api/admin/enrich/reputation", async (IpEnrichmentService enrich, RuntimeSettings runtime, CancellationToken ct) =>
{
    var e = runtime.Enrichment();
    var enriched = await enrich.EnrichMissingAsync(e.BatchMax, ct, e.RecheckBlankAfterHours);
    return Results.Json(new { enriched, batchMax = e.BatchMax });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Database size + per-table row counts (Admin). freelist_count is only deleted pages, not what Compact frees.
app.MapGet("/api/admin/db-stats", async (SentinelDbContext db, CancellationToken ct) =>
{
    var conn = db.Database.GetDbConnection();
    if (conn.State != System.Data.ConnectionState.Open) await conn.OpenAsync(ct);
    async Task<long> Pragma(string p)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA {p};";
        var o = await cmd.ExecuteScalarAsync(ct);
        return o is null or DBNull ? 0 : Convert.ToInt64(o);
    }
    long pageSize = await Pragma("page_size"), freelist = await Pragma("freelist_count");
    // Use the real file size, not page math: this connection's WAL snapshot lags after a VACUUM on another connection.
    long sizeBytes;
    try { var dbFile = Path.GetFullPath(conn.DataSource); sizeBytes = File.Exists(dbFile) ? new FileInfo(dbFile).Length : 0; }
    catch { sizeBytes = 0; }
    if (sizeBytes <= 0) sizeBytes = (await Pragma("page_count")) * pageSize;   // fallback
    var tables = new
    {
        loginFailures = await db.LoginFailures.CountAsync(ct),
        offenders = await db.Offenders.CountAsync(ct),
        ipBlocks = await db.IpBlocks.CountAsync(ct),
        threatIntel = await db.ThreatIntel.CountAsync(ct),
        feedAudit = await db.FeedAudit.CountAsync(ct),
        allowlist = await db.Allowlist.CountAsync(ct),
        users = await db.Users.CountAsync(ct),
        settings = await db.Settings.CountAsync(ct),
    };
    var oldest = await db.LoginFailures.OrderBy(x => x.TimestampUtc)
        .Select(x => (DateTime?)x.TimestampUtc).FirstOrDefaultAsync(ct);
    return Results.Json(new
    {
        sizeBytes,
        reclaimableBytes = freelist * pageSize,
        oldestFailureUtc = oldest,
        tables,
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Background raw-log import (Admin): hand text to the importer and return immediately.
app.MapPost("/api/import/fortilog/start", async (HttpRequest req, RawImportService importer, CancellationToken ct) =>
{
    // Raw-log exports exceed Kestrel's default 30 MB body cap; lift it for this request.
    var sizeFeature = req.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>();
    if (sizeFeature is { IsReadOnly: false }) sizeFeature.MaxRequestBodySize = null;

    using var reader = new StreamReader(req.Body);
    var text = await reader.ReadToEndAsync(ct);
    if (string.IsNullOrWhiteSpace(text))
        return Results.BadRequest(new { error = "Nothing to import — paste lines or choose a file." });
    try
    {
        var job = importer.Start(text);
        return Results.Json(new { jobId = job.Id, status = job.Status.ToString(),
            totalLines = job.TotalLines, totalChunks = job.TotalChunks });
    }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Live progress for the current/last import (any signed-in user). Returns {status:null} when none ran.
app.MapGet("/api/import/fortilog/status", (RawImportService importer) =>
{
    var j = importer.Current;
    if (j is null) return Results.Json(new { status = (string?)null });
    return Results.Json(new
    {
        id = j.Id, status = j.Status.ToString().ToLowerInvariant(),
        doneChunks = j.DoneChunks, totalChunks = j.TotalChunks, totalLines = j.TotalLines,
        parsed = j.Parsed, skipped = j.Skipped, added = j.Added,
        probesParsed = j.ProbesParsed, probesAdded = j.ProbesAdded,
        duplicates = Math.Max(0, j.Parsed - j.Added),   // lines already on file
        removedDuplicates = j.RemovedDuplicates, bytesFreed = j.BytesFreed,
        note = j.Note, error = j.Error,
        finishedAtUtc = j.FinishedAtUtc
    });
}).RequireAuthorization();

// Background FortiAnalyzer backfill (Admin): walks the last N days server-side, day by day, so the user can
// navigate away. Idempotent (dedups on FAZ id). Returns immediately; poll /backfill/status for the balloon.
app.MapPost("/api/harvest/backfill/start", (int? days, BackfillService backfill) =>
{
    try
    {
        var job = backfill.Start(days ?? 1);
        return Results.Json(new { jobId = job.Id, status = job.Status.ToString().ToLowerInvariant(), days = job.Days });
    }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Live progress for the current/last backfill (any signed-in user). {status:null} when none ran.
app.MapGet("/api/harvest/backfill/status", (BackfillService backfill) =>
{
    var j = backfill.Current;
    if (j is null) return Results.Json(new { status = (string?)null });
    return Results.Json(new
    {
        id = j.Id, status = j.Status.ToString().ToLowerInvariant(),
        days = j.Days, daysDone = j.DaysDone, fetched = j.Fetched, added = j.Added,
        hadPartialDay = j.HadPartialDay, error = j.Error, finishedAtUtc = j.FinishedAtUtc
    });
}).RequireAuthorization();

// Background "Import IP list" — server-side, one job at a time. Start: Admin. Status: any signed-in user
// (so the progress balloon follows across navigation).
app.MapPost("/api/import/list/start", async (HttpRequest req, bool? asBlocked, int? days,
    ListImportService importer, CancellationToken ct) =>
{
    var sizeFeature = req.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>();
    if (sizeFeature is { IsReadOnly: false }) sizeFeature.MaxRequestBodySize = null;
    using var reader = new StreamReader(req.Body);
    var text = await reader.ReadToEndAsync(ct);
    if (string.IsNullOrWhiteSpace(text))
        return Results.BadRequest(new { error = "Nothing to import — paste IPs or choose a file." });
    try
    {
        var job = importer.Start(text, asBlocked == true, days ?? 0);
        return Results.Json(new { jobId = job.Id, status = job.Status.ToString(), total = job.Total });
    }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapGet("/api/import/list/status", (ListImportService importer) =>
{
    var j = importer.Current;
    if (j is null) return Results.Json(new { status = (string?)null });
    return Results.Json(new
    {
        id = j.Id, status = j.Status.ToString().ToLowerInvariant(),
        total = j.Total, done = j.Done, created = j.Created, updated = j.Updated,
        blocked = j.Blocked, skipped = j.Skipped, duplicates = j.Duplicates, enriched = j.Enriched,
        error = j.Error, finishedAtUtc = j.FinishedAtUtc
    });
}).RequireAuthorization();

// Background bulk enrich over selected IPs (Admin/Analyst). One job at a time.
app.MapPost("/api/offenders/enrich-bulk/start", (BulkEnrichRequest req, BulkEnrichService bulk) =>
{
    var ips = req.Ips ?? Array.Empty<string>();
    if (ips.Length == 0) return Results.BadRequest(new { error = "No IPs selected." });
    try
    {
        var job = bulk.Start(ips);
        return Results.Json(new { jobId = job.Id, total = job.Total });
    }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin, Roles.Analyst));

// Live progress for the current/last bulk enrichment (any signed-in user). Returns {status:null} when none ran.
app.MapGet("/api/offenders/enrich-bulk/status", (BulkEnrichService bulk) =>
{
    var j = bulk.Current;
    if (j is null) return Results.Json(new { status = (string?)null });
    return Results.Json(new
    {
        id = j.Id, status = j.Status.ToString().ToLowerInvariant(),
        total = j.Total, processed = j.Processed, done = j.Done, failed = j.Failed,
        blocked = j.Blocked, note = j.Note, error = j.Error, finishedAtUtc = j.FinishedAtUtc
    });
}).RequireAuthorization();

// Auto-block thresholds (Admin). Apply on the next evaluation.
app.MapGet("/api/admin/blockpolicy", async (SentinelDbContext db, IOptions<SentinelOptions> opt, CancellationToken ct) =>
{
    var p = await BlockEngine.ResolvePolicyAsync(db, opt.Value.BlockPolicy, ct);
    return Results.Json(new
    {
        minTotalFailures = p.MinTotalFailures,
        minDistinctDays = p.MinDistinctDays,
        evaluationWindowDays = p.EvaluationWindowDays,
        blockDurationMonths = p.BlockDurationMonths,
        minLifetimeFailures = p.MinLifetimeFailures,
        minDistinctFirewalls = p.MinDistinctFirewalls,
        fastLaneEnabled = p.FastLane.Enabled,
        fastLaneBurstFailures = p.FastLane.BurstFailures,
        fastLaneWindowMinutes = p.FastLane.WindowMinutes,
        fastLaneBlockHours = p.FastLane.BlockHours
    });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

app.MapPut("/api/admin/blockpolicy", async (BlockPolicyConfigRequest req, SentinelDbContext db, CancellationToken ct) =>
{
    async Task SetAsync(string k, string v)
    {
        var s = await db.Settings.FirstOrDefaultAsync(x => x.Key == k, ct);
        if (s is null) db.Settings.Add(new AppSetting { Key = k, Value = v });
        else s.Value = v;
    }
    if (req.MinTotalFailures is int a) await SetAsync("BlockPolicy.MinTotalFailures", a.ToString());
    if (req.MinDistinctDays is int b) await SetAsync("BlockPolicy.MinDistinctDays", b.ToString());
    if (req.EvaluationWindowDays is int c) await SetAsync("BlockPolicy.EvaluationWindowDays", c.ToString());
    if (req.BlockDurationMonths is int d) await SetAsync("BlockPolicy.BlockDurationMonths", d.ToString());
    if (req.MinLifetimeFailures is int e) await SetAsync("BlockPolicy.MinLifetimeFailures", e.ToString());
    if (req.MinDistinctFirewalls is int mf) await SetAsync("BlockPolicy.MinDistinctFirewalls", mf.ToString());
    if (req.FastLaneEnabled is bool f) await SetAsync("BlockPolicy.FastLane.Enabled", f ? "true" : "false");
    if (req.FastLaneBurstFailures is int g) await SetAsync("BlockPolicy.FastLane.BurstFailures", g.ToString());
    if (req.FastLaneWindowMinutes is int h) await SetAsync("BlockPolicy.FastLane.WindowMinutes", h.ToString());
    if (req.FastLaneBlockHours is int i) await SetAsync("BlockPolicy.FastLane.BlockHours", i.ToString());
    await db.SaveChangesAsync(ct);
    return Results.Ok(new { saved = true });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Bulk block sweep (Admin): block every Watching offender whose all-time failures meet the threshold.
// Catches imported history the windowed auto-blocker ignores.
app.MapPost("/api/admin/block-sweep", async (int? minFailures, SentinelDbContext db,
    FeedService feed, IOptions<SentinelOptions> opt, CancellationToken ct) =>
{
    var threshold = Math.Max(1, minFailures ?? 25);
    var allow = await AllowlistMatcher.LoadAsync(db, ct);
    var now = DateTime.UtcNow;
    var expires = now.AddMonths(opt.Value.BlockPolicy.BlockDurationMonths);

    var candidates = await db.Offenders
        .Where(o => o.Status == OffenderStatus.Watching && o.TotalFailures >= threshold)
        .ToListAsync(ct);

    int blocked = 0, skippedAllowlisted = 0;
    db.ChangeTracker.AutoDetectChangesEnabled = false;
    foreach (var o in candidates)
    {
        if (allow.IsAllowlisted(o.IpAddress)) { o.Status = OffenderStatus.Allowlisted; skippedAllowlisted++; continue; }
        db.IpBlocks.Add(new IpBlock
        {
            OffenderId = o.Id, IpAddress = o.IpAddress, BlockedAtUtc = now, ExpiresAtUtc = expires,
            Status = BlockStatus.Active, Reason = $"bulk sweep: {o.TotalFailures} lifetime failures (≥{threshold})"
        });
        o.Status = OffenderStatus.Blocked;
        db.FeedAudit.Add(new FeedAudit { Action = FeedAction.Append, IpAddress = o.IpAddress,
            TimestampUtc = now, Detail = $"bulk sweep (≥{threshold} failures)" });
        blocked++;
    }
    db.ChangeTracker.DetectChanges();
    try
    {
        await db.SaveChangesAsync(ct);
        if (blocked > 0) await feed.WriteStaticFileAsync(ct);
    }
    catch (Exception ex)
    {
        var msg = ex.Message + " " + ex.InnerException?.Message;
        if (msg.Contains("locked", StringComparison.OrdinalIgnoreCase) ||
            msg.Contains("busy", StringComparison.OrdinalIgnoreCase))
            // Write-locked past busy_timeout — almost always an import/compaction VACUUM holding the exclusive
            // lock. Actionable 503 instead of a raw 500; the sweep is safe to retry once maintenance finishes.
            return Results.Json(
                new { error = "Database is busy (an import or compaction is running). Wait for it to finish, then retry." },
                statusCode: StatusCodes.Status503ServiceUnavailable);
        // Any other failure (e.g. the feed-file write failing on the server): surface the actual reason to the
        // Admin caller instead of a bodyless 500 the UI can only render as "500", so the real cause is visible.
        app.Logger.LogError(ex, "block-sweep failed after preparing {Blocked} blocks (threshold {Threshold}).", blocked, threshold);
        return Results.Json(
            new { error = "Sweep failed: " + (ex.InnerException?.Message ?? ex.Message) },
            statusCode: StatusCodes.Status500InternalServerError);
    }
    return Results.Ok(new { blocked, skippedAllowlisted, threshold, candidates = candidates.Count });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Consolidate a block list with Sentinel's confirmed attackers — runs server-side in the background (the
// progress balloon polls /status). Free cross-ref only; never auto-drops — unknowns go to a review file.
// Start against the firewall list already on the server:
app.MapPost("/api/admin/consolidate/start", (ConsolidationService cons) =>
{
    var oldList = Path.Combine("App_Data", "CurrentIPBlockList.txt");
    if (!File.Exists(oldList))
        return Results.Json(new { ok = false, error = "No App_Data/CurrentIPBlockList.txt on the server — upload a list instead." });
    try { var j = cons.Start(oldList, "firewall list (server)"); return Results.Json(new { ok = true, jobId = j.Id }); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Upload a block list (streamed) and consolidate it.
app.MapPost("/api/admin/consolidate/upload", async (HttpRequest req, ConsolidationService cons, CancellationToken ct) =>
{
    var sizeFeature = req.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>();
    if (sizeFeature is { IsReadOnly: false }) sizeFeature.MaxRequestBodySize = null;

    var dir = Path.Combine("App_Data", "consolidation");
    Directory.CreateDirectory(dir);
    var saved = Path.Combine(dir, "uploaded-input.txt");
    await using (var fs = File.Create(saved)) await req.Body.CopyToAsync(fs, ct);   // stream to disk, no buffering
    if (new FileInfo(saved).Length == 0)
        return Results.BadRequest(new { error = "Uploaded file was empty." });
    try { var j = cons.Start(saved, "uploaded list"); return Results.Json(new { ok = true, jobId = j.Id }); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Live progress for the current/last consolidation (balloon poll). {status:null} when none ran.
app.MapGet("/api/admin/consolidate/status", (ConsolidationService cons) =>
{
    var j = cons.Current;
    if (j is null) return Results.Json(new { status = (string?)null });
    return Results.Json(new
    {
        id = j.Id, status = j.Status.ToString().ToLowerInvariant(), source = j.Source,
        oldEntries = j.OldEntries, oldRanges = j.OldRanges, liveRanges = j.LiveRanges,
        deadRangesForReview = j.DeadRangesForReview, oldSingleKept = j.OldSingleKept,
        oldSingleReview = j.OldSingleReview, ipv6OrBadRanges = j.Ipv6OrBadRanges,
        confirmedAttackerIps = j.ConfirmedAttackerIps, consolidatedTotal = j.ConsolidatedTotal,
        error = j.Error, finishedAtUtc = j.FinishedAtUtc
    });
}).RequireAuthorization();

// Download a consolidation output (consolidated | review | cidr).
app.MapGet("/api/admin/consolidate/download", (string which) =>
{
    var name = which switch
    {
        "consolidated" => "consolidated-blocklist.txt",
        "review" => "review-candidates.txt",
        "live" => "live-ranges.txt",
        "ipv6" => "ipv6-or-unparsed.txt",
        _ => null
    };
    if (name is null) return Results.BadRequest(new { error = "which must be consolidated|review|live|ipv6" });
    var path = Path.GetFullPath(Path.Combine("App_Data", "consolidation", name));
    return File.Exists(path)
        ? Results.File(File.OpenRead(path), "text/plain", name)   // absolute physical path, not a virtual one
        : Results.NotFound(new { error = "Run the consolidation first." });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Paginated review of the last consolidation's confirmed attacker IPs, joined with offender details.
app.MapGet("/api/admin/consolidate/list", async (int? offset, int? limit, SentinelDbContext db, CancellationToken ct) =>
{
    var path = Path.GetFullPath(Path.Combine("App_Data", "consolidation", "consolidated-blocklist.txt"));
    if (!File.Exists(path)) return Results.Json(new { total = 0, offset = 0, limit = 0, items = Array.Empty<object>() });
    var ips = (await File.ReadAllLinesAsync(path, ct)).Where(l => l.Length > 0 && l[0] != '#').ToList();
    int off = Math.Max(0, offset ?? 0), lim = Math.Clamp(limit ?? 50, 1, 500);
    var page = ips.Skip(off).Take(lim).ToList();
    var details = await db.Offenders.AsNoTracking().Where(o => page.Contains(o.IpAddress))
        .Select(o => new { o.IpAddress, o.RiskScore, o.TotalFailures, o.CountryCode, o.Firewalls, status = o.Status.ToString() })
        .ToListAsync(ct);
    var map = details.ToDictionary(d => d.IpAddress, StringComparer.OrdinalIgnoreCase);
    var items = page.Select(ip => map.TryGetValue(ip, out var d)
        ? (object)d
        : new { IpAddress = ip, RiskScore = 0, TotalFailures = 0, CountryCode = (string?)null, Firewalls = (string?)null, status = "—" });
    return Results.Json(new { total = ips.Count, offset = off, limit = lim, items });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Block every confirmed IP from the last consolidation -> they enter the FortiGate feed. Skips allowlisted
// and already-active blocks. Idempotent.
app.MapPost("/api/admin/consolidate/block", async (SentinelDbContext db, FeedService feed, IOptions<SentinelOptions> opt, CancellationToken ct) =>
{
    var path = Path.GetFullPath(Path.Combine("App_Data", "consolidation", "consolidated-blocklist.txt"));
    if (!File.Exists(path)) return Results.Json(new { ok = false, error = "Run a consolidation first." });
    var ips = (await File.ReadAllLinesAsync(path, ct)).Where(l => l.Length > 0 && l[0] != '#').Distinct().ToList();
    var allow = await AllowlistMatcher.LoadAsync(db, ct);
    var now = DateTime.UtcNow;
    var expires = now.AddMonths(opt.Value.BlockPolicy.BlockDurationMonths);
    int blocked = 0, skipped = 0;
    const int chunk = 400;
    db.ChangeTracker.AutoDetectChangesEnabled = false;
    for (int i = 0; i < ips.Count; i += chunk)
    {
        var slice = ips.GetRange(i, Math.Min(chunk, ips.Count - i));
        var byIp = (await db.Offenders.Where(o => slice.Contains(o.IpAddress)).ToListAsync(ct))
            .ToDictionary(o => o.IpAddress, StringComparer.OrdinalIgnoreCase);
        foreach (var ip in slice)
        {
            if (allow.IsAllowlisted(ip)) continue;
            if (!byIp.ContainsKey(ip))
            {
                var o = new Offender { IpAddress = ip, FirstSeenUtc = now, LastSeenUtc = now, Status = OffenderStatus.Watching, Source = HarvestSource.Manual };
                db.Offenders.Add(o); byIp[ip] = o;
            }
        }
        db.ChangeTracker.DetectChanges();
        await db.SaveChangesAsync(ct);   // assign Ids

        var ids = byIp.Values.Select(o => o.Id).Where(id => id > 0).ToList();
        var hasActive = new HashSet<int>(await db.IpBlocks
            .Where(b => ids.Contains(b.OffenderId) && (b.Status == BlockStatus.Active || b.Status == BlockStatus.Extended))
            .Select(b => b.OffenderId).ToListAsync(ct));
        foreach (var ip in slice)
        {
            if (allow.IsAllowlisted(ip) || !byIp.TryGetValue(ip, out var o)) { skipped++; continue; }
            if (hasActive.Contains(o.Id)) { skipped++; continue; }
            db.IpBlocks.Add(new IpBlock { OffenderId = o.Id, IpAddress = ip, BlockedAtUtc = now, ExpiresAtUtc = expires,
                Status = BlockStatus.Active, Reason = "consolidated block list (reviewed)" });
            o.Status = OffenderStatus.Blocked; blocked++;
        }
        db.ChangeTracker.DetectChanges();
        await db.SaveChangesAsync(ct);
    }
    db.ChangeTracker.AutoDetectChangesEnabled = true;
    await feed.WriteStaticFileAsync(ct);
    return Results.Json(new { ok = true, blocked, skipped, total = ips.Count });
}).RequireAuthorization(p => p.RequireRole(Roles.Admin));

// Bulk allow / block from an uploaded IP/CIDR file — streamed to disk, then processed server-side in the
// background (balloon polls /status). Allowlist = never block (clears any active block); Block = add to feed.
static async Task<IResult> StartBulkIp(HttpRequest req, BulkIpService bulk, BulkMode mode, string fileName, string? reason, HttpContext http, CancellationToken ct)
{
    var size = req.HttpContext.Features.Get<IHttpMaxRequestBodySizeFeature>();
    if (size is { IsReadOnly: false }) size.MaxRequestBodySize = null;
    var dir = Path.Combine("App_Data", "bulk");
    Directory.CreateDirectory(dir);
    var saved = Path.Combine(dir, fileName);
    await using (var fs = File.Create(saved)) await req.Body.CopyToAsync(fs, ct);
    if (new FileInfo(saved).Length == 0) return Results.BadRequest(new { error = "Uploaded file was empty." });
    try { var j = bulk.Start(saved, mode, http.User.Identity?.Name ?? "bulk", reason); return Results.Json(new { ok = true, jobId = j.Id }); }
    catch (InvalidOperationException ex) { return Results.Conflict(new { error = ex.Message }); }
}
app.MapPost("/api/admin/bulkip/allowlist", (HttpRequest req, BulkIpService bulk, string? reason, HttpContext http, CancellationToken ct) =>
    StartBulkIp(req, bulk, BulkMode.Allowlist, "allowlist-upload.txt", reason, http, ct)).RequireAuthorization(p => p.RequireRole(Roles.Admin));
app.MapPost("/api/admin/bulkip/block", (HttpRequest req, BulkIpService bulk, HttpContext http, CancellationToken ct) =>
    StartBulkIp(req, bulk, BulkMode.Block, "block-upload.txt", null, http, ct)).RequireAuthorization(p => p.RequireRole(Roles.Admin));
app.MapGet("/api/admin/bulkip/status", (BulkIpService bulk) =>
{
    var j = bulk.Current;
    if (j is null) return Results.Json(new { status = (string?)null });
    return Results.Json(new
    {
        id = j.Id, mode = j.Mode.ToString().ToLowerInvariant(), status = j.Status.ToString().ToLowerInvariant(),
        total = j.Total, processed = j.Processed, added = j.Added, unblocked = j.Unblocked, skipped = j.Skipped,
        error = j.Error, finishedAtUtc = j.FinishedAtUtc
    });
}).RequireAuthorization();

app.MapGet("/report/management.pdf", async (
    string? range, VpnSentinel.Reports.ReportService report, CancellationToken ct) =>
{
    var bytes = await report.BuildAsync(range, DateTime.UtcNow, ct);
    return Results.File(bytes, "application/pdf", $"vpn-sentinel-report-{DateTime.UtcNow:yyyyMMdd-HHmm}.pdf");
}).RequireAuthorization();


app.MapGet("/health", () => Results.Ok("ok"));

app.Run();

// Valid single IP, or a CIDR with an in-range prefix for its family. Used to gate /api/allowlist input.
static bool IsValidIpOrCidr(string? s)
{
    if (string.IsNullOrWhiteSpace(s)) return false;
    var slash = s.IndexOf('/');
    if (slash < 0) return System.Net.IPAddress.TryParse(s, out _);
    if (!System.Net.IPAddress.TryParse(s[..slash], out var net)) return false;
    if (!int.TryParse(s[(slash + 1)..], out var p)) return false;
    var max = net.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
    return p >= 0 && p <= max;
}


record DenyRequest(string? Ip, string? Reason);
record BulkRequest(string[]? Ips, string Action, string? Reason);
record ThreatFeedConfigRequest(bool Enabled, List<ThreatFeedItem>? Feeds);
record ThreatFeedItem(string? Name, string? Url, int? IntervalHours, bool? Enabled, string? Action);

// Config request DTOs below: every field optional, null = leave unchanged; blank secrets keep the stored value.
record FortiAnalyzerConfigRequest(string? BaseUrl, string? Adom, string? ApiUser, string? ApiKey,
    string? DeviceId, string? VpnType, bool? Insecure, bool? Enabled, int? SearchTimeoutSeconds);
record ProbeConfigRequest(bool? Enabled, string? FazLogType, string? FazFilter, int? MinEventsToBlock,
    int? MinPortsToBlock, int? WindowMinutes, bool? AutoBlock, int? RetentionDays, string? IngestToken);

// MirrorFilePaths = newline/comma list.
record FeedConfigRequest(
    string? FeedFilePath, string? MirrorFilePaths, int? MaxEntries, string? ArchiveDirectory,
    bool? ArchiveDaily, bool? WriteStaticFile, bool? RegenerateOnChangeOnly, string? DashboardUrl,
    bool? ExcludeIpv6, string? PublicBaseUrl);

record BulkEnrichRequest(string[]? Ips);

// Blank ApiKey = keep existing.
record AbuseIpdbConfigRequest(string? ApiKey, bool Enabled);
// Every field optional, null = leave unchanged.
record BlockPolicyConfigRequest(
    int? MinTotalFailures, int? MinDistinctDays, int? EvaluationWindowDays, int? BlockDurationMonths,
    int? MinLifetimeFailures, int? MinDistinctFirewalls, bool? FastLaneEnabled, int? FastLaneBurstFailures,
    int? FastLaneWindowMinutes, int? FastLaneBlockHours);
