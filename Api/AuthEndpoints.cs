using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using VpnSentinel.Auth;
using VpnSentinel.Data;
using VpnSentinel.Domain;

namespace VpnSentinel.Api;

public record LoginRequest(string Username, string Password);
public record ChangePasswordRequest(string NewPassword);

public static class AuthEndpoints
{
    public static void MapAuth(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/auth/login", async (
            LoginRequest req, UserService users, SentinelDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var user = await users.ValidateAsync(req.Username, req.Password, ct);
            if (user is null)
            {
                await AuditAsync(db, FeedAction.LoginFailure, req.Username ?? "(none)", http,
                    "Failed sign-in — invalid username or password.", ct);
                return Results.Unauthorized();
            }

            var claims = new List<Claim>
            {
                new(ClaimTypes.Name, user.Username),
                new(ClaimTypes.Role, user.Role),
            };
            // Carry a must-change marker on the session; a middleware blocks all protected APIs until the
            // password is rotated, so the control can't be bypassed by ignoring the client-side form.
            if (user.MustChangePassword) claims.Add(new Claim("must_change_pw", "true"));
            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
                new ClaimsPrincipal(identity),
                new AuthenticationProperties { IsPersistent = true });

            await AuditAsync(db, FeedAction.LoginSuccess, user.Username, http, $"Signed in as {user.Role}.", ct);
            return Results.Ok(new { user.Username, user.Role, user.MustChangePassword });
        });

        app.MapPost("/api/auth/logout", async (SentinelDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var name = http.User.Identity?.Name ?? "unknown";
            await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            await AuditAsync(db, FeedAction.Logout, name, http, "Signed out.", ct);
            return Results.Ok();
        }).RequireAuthorization();

        app.MapGet("/api/auth/me", (HttpContext http, IConfiguration config) =>
        {
            if (http.User.Identity?.IsAuthenticated != true) return Results.Unauthorized();
            return Results.Ok(new
            {
                username = http.User.Identity!.Name,
                role = http.User.FindFirstValue(ClaimTypes.Role),
                // Drives the dev-only "Seed demo data" block.
                devEnabled = config.GetValue("Sentinel:Dev:Enabled", false)
            });
        });

        app.MapPost("/api/auth/change-password", async (
            ChangePasswordRequest req, UserService users, SentinelDbContext db, HttpContext http, CancellationToken ct) =>
        {
            var name = http.User.Identity?.Name;
            if (string.IsNullOrEmpty(name)) return Results.Unauthorized();
            if (string.IsNullOrWhiteSpace(req.NewPassword) || req.NewPassword.Length < 10)
                return Results.BadRequest(new { error = "Password must be at least 10 characters." });
            await users.SetPasswordAsync(name, req.NewPassword, ct);
            // Re-issue the cookie WITHOUT the must_change_pw marker so the now-rotated session is fully usable.
            var role = http.User.FindFirstValue(ClaimTypes.Role) ?? Roles.Analyst;
            var fresh = new ClaimsIdentity(new[] { new Claim(ClaimTypes.Name, name), new Claim(ClaimTypes.Role, role) },
                CookieAuthenticationDefaults.AuthenticationScheme);
            await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
                new ClaimsPrincipal(fresh), new AuthenticationProperties { IsPersistent = true });
            await AuditAsync(db, FeedAction.PasswordChange, name, http, "Changed account password.", ct);
            return Results.Ok();
        }).RequireAuthorization();
    }

    // Record an auth event in FeedAudit. Best-effort — never block or fail a sign-in.
    internal static async Task AuditAsync(SentinelDbContext db, FeedAction action, string user,

        HttpContext http, string detail, CancellationToken ct)
    {
        try
        {
            var ua = http.Request.Headers.UserAgent.ToString();
            if (ua.Length > 200) ua = ua[..200];
            db.FeedAudit.Add(new FeedAudit
            {
                Action = action,
                User = string.IsNullOrWhiteSpace(user) ? "(none)" : user,
                IpAddress = ClientIp(http),
                TimestampUtc = DateTime.UtcNow,
                Detail = string.IsNullOrEmpty(ua) ? detail : $"{detail} | {ua}"
            });
            await db.SaveChangesAsync(ct);
        }
        catch { /* auditing is best-effort — never break authentication on a logging failure */ }
    }

    // Client IP from XFF first hop, else socket peer. XFF is client-supplied — advisory only, not a control.
    // Normalize so the audit shows a clean address, not dual-stack noise (::ffff:1.2.3.4 → 1.2.3.4, ::1 → 127.0.0.1).
    private static string? ClientIp(HttpContext http)
    {
        var xff = http.Request.Headers["X-Forwarded-For"].ToString();
        if (!string.IsNullOrWhiteSpace(xff))
        {
            var first = xff.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(first)) return VpnSentinel.IpUtil.NormalizeClientIp(first);
        }
        var peer = http.Connection.RemoteIpAddress;
        return peer is null ? null : VpnSentinel.IpUtil.NormalizeClientIp(peer);
    }
}
