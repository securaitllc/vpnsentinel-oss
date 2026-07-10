using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Auth;
using VpnSentinel.Config;
using VpnSentinel.Data;

namespace VpnSentinel.Api;

/// <summary>Dev-mode seed/reset. Mapped only when Sentinel:Dev:Enabled; Admin-only.</summary>
public static class DevEndpoints
{
    public static void MapDev(this IEndpointRouteBuilder app)
    {
        var grp = app.MapGroup("/api/dev").RequireAuthorization(p => p.RequireRole(Roles.Admin));

        grp.MapPost("/seed", async (
            int? count, SentinelDbContext db, IOptions<SentinelOptions> opt, CancellationToken ct) =>
        {
            var n = count is > 0 and <= 2000 ? count.Value : 140;
            var result = await DemoData.SeedAsync(db, n, opt.Value.BlockPolicy.BlockDurationMonths, ct);
            return Results.Ok(result);
        });

        grp.MapPost("/reset", async (SentinelDbContext db, CancellationToken ct) =>
        {
            await db.LoginFailures.ExecuteDeleteAsync(ct);
            await db.IpBlocks.ExecuteDeleteAsync(ct);
            await db.Allowlist.ExecuteDeleteAsync(ct);
            // FeedAudit + ThreatIntel key off IP (no FK cascade), so clear them too.
            await db.FeedAudit.ExecuteDeleteAsync(ct);
            await db.ThreatIntel.ExecuteDeleteAsync(ct);
            await db.Offenders.ExecuteDeleteAsync(ct);
            return Results.Ok(new { reset = true });
        });
    }
}
