using Microsoft.EntityFrameworkCore;
using VpnSentinel.Auth;
using VpnSentinel.Data;

namespace VpnSentinel.Api;

public record CreateUserRequest(string Username, string Password, string Role,
    string? FirstName, string? LastName, string? Email, bool ReceiveReviewEmails);
public record UpdateUserRequest(string? FirstName, string? LastName, string? Email,
    bool ReceiveReviewEmails, string? Role);
public record ResetPasswordRequest(string Password, bool MustChange);
public record SetActiveRequest(bool Active);

/// <summary>User-management endpoints. All require the Admin role.</summary>
public static class AdminEndpoints
{
    public static void MapAdmin(this IEndpointRouteBuilder app)
    {
        var grp = app.MapGroup("/api/admin").RequireAuthorization(p => p.RequireRole(Roles.Admin));

        grp.MapGet("/users", async (SentinelDbContext db, CancellationToken ct) =>
            Results.Json(await db.Users.AsNoTracking()
                .OrderBy(u => u.Username)
                .Select(u => new { u.Id, u.Username, u.Role, u.FirstName, u.LastName, u.Email,
                    u.ReceiveReviewEmails, u.IsActive, u.MustChangePassword, u.CreatedAtUtc, u.LastLoginUtc })
                .ToListAsync(ct)));

        grp.MapPost("/users", async (CreateUserRequest req, UserService users, SentinelDbContext db,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Username) || (req.Password?.Length ?? 0) < 10)
                return Results.BadRequest(new { error = "Username required; password >= 10 chars." });
            if (!string.IsNullOrWhiteSpace(req.Email) && !req.Email.Contains('@'))
                return Results.BadRequest(new { error = "Invalid email address." });
            if (await db.Users.AnyAsync(u => u.Username == req.Username, ct))
                return Results.Conflict(new { error = "Username already exists." });
            var u = await users.CreateAsync(req.Username, req.Password!, req.Role,
                req.FirstName, req.LastName, req.Email, req.ReceiveReviewEmails, ct);
            return Results.Created($"/api/admin/users/{u.Id}", new { u.Id, u.Username, u.Role });
        });

        grp.MapPut("/users/{id:int}", async (int id, UpdateUserRequest req, SentinelDbContext db,
            CancellationToken ct) =>
        {
            var u = await db.Users.FindAsync(new object[] { id }, ct);
            if (u is null) return Results.NotFound();
            if (!string.IsNullOrWhiteSpace(req.Email) && !req.Email.Contains('@'))
                return Results.BadRequest(new { error = "Invalid email address." });
            u.FirstName = req.FirstName;
            u.LastName = req.LastName;
            u.Email = req.Email;
            u.ReceiveReviewEmails = req.ReceiveReviewEmails;
            if (req.Role is Roles.Admin or Roles.Analyst or Roles.Viewer)
            {
                // Don't demote the last active admin — it would lock everyone out of admin.
                if (u.Role == Roles.Admin && req.Role != Roles.Admin && u.IsActive &&
                    await db.Users.CountAsync(x => x.Role == Roles.Admin && x.IsActive, ct) <= 1)
                    return Results.BadRequest(new { error = "Cannot change the role of the last active admin." });
                u.Role = req.Role;
            }
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { u.Id, u.Username, u.FirstName, u.LastName, u.Email,
                u.ReceiveReviewEmails, u.Role });
        });

        grp.MapPost("/users/{id:int}/password", async (int id, ResetPasswordRequest req,
            UserService users, CancellationToken ct) =>
        {
            if ((req.Password?.Length ?? 0) < 10)
                return Results.BadRequest(new { error = "Password must be at least 10 characters." });
            return await users.SetPasswordByIdAsync(id, req.Password!, req.MustChange, ct)
                ? Results.Ok(new { ok = true }) : Results.NotFound();
        });

        // Can't suspend the last active admin.
        grp.MapPost("/users/{id:int}/active", async (int id, SetActiveRequest req,
            SentinelDbContext db, CancellationToken ct) =>
        {
            var u = await db.Users.FindAsync(new object[] { id }, ct);
            if (u is null) return Results.NotFound();
            if (!req.Active && u.Role == Roles.Admin &&
                await db.Users.CountAsync(x => x.Role == Roles.Admin && x.IsActive, ct) <= 1)
                return Results.BadRequest(new { error = "Cannot suspend the last active admin." });
            u.IsActive = req.Active;
            await db.SaveChangesAsync(ct);
            return Results.Ok(new { ok = true, active = u.IsActive });
        });

        grp.MapPost("/users/{id:int}/disable", async (int id, SentinelDbContext db, CancellationToken ct) =>
        {
            var u = await db.Users.FindAsync(new object[] { id }, ct);
            if (u is null) return Results.NotFound();
            if (u.Role == Roles.Admin &&
                await db.Users.CountAsync(x => x.Role == Roles.Admin && x.IsActive, ct) <= 1)
                return Results.BadRequest(new { error = "Cannot disable the last active admin." });
            u.IsActive = false;
            await db.SaveChangesAsync(ct);
            return Results.Ok();
        });

        grp.MapDelete("/users/{id:int}", async (int id, SentinelDbContext db, CancellationToken ct) =>
        {
            var u = await db.Users.FindAsync(new object[] { id }, ct);
            if (u is null) return Results.NotFound();
            if (await db.Users.CountAsync(x => x.Role == Roles.Admin && x.IsActive, ct) <= 1
                && u.Role == Roles.Admin)
                return Results.BadRequest(new { error = "Cannot delete the last active admin." });
            db.Users.Remove(u);
            await db.SaveChangesAsync(ct);
            return Results.Ok();
        });
    }
}
