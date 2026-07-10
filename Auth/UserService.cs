using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using VpnSentinel.Config;
using VpnSentinel.Data;
using VpnSentinel.Domain;

namespace VpnSentinel.Auth;

public static class Roles
{
    public const string Admin = "Admin";
    public const string Analyst = "Analyst";
    public const string Viewer = "Viewer";   // read-only: view dashboard, no actions

    public static readonly string[] All = { Admin, Analyst, Viewer };
    public static string Normalize(string? r) => All.Contains(r) ? r! : Analyst;
}

/// <summary>User management: PBKDF2 password hashing, validation, admin seeding.</summary>
public class UserService
{
    private readonly SentinelDbContext _db;
    private readonly AuthOptions _opt;
    private readonly ILogger<UserService> _log;
    private readonly PasswordHasher<AppUser> _hasher = new();

    public UserService(SentinelDbContext db, IOptions<SentinelOptions> opt, ILogger<UserService> log)
    {
        _db = db;
        _opt = opt.Value.Auth;
        _log = log;
    }

    /// <summary>Create the default admin if the users table is empty.</summary>
    public async Task SeedAdminAsync(CancellationToken ct = default)
    {
        // Default admin password is a compile-time constant — exploitable until changed. Warn on every
        // startup while any admin still has MustChangePassword set.
        if (await _db.Users.AnyAsync(ct))
        {
            var defaultAdminPending = await _db.Users
                .AnyAsync(u => u.Role == Roles.Admin && u.MustChangePassword, ct);
            if (defaultAdminPending)
                _log.LogWarning(
                    "SECURITY: an admin account still has the default password (MustChangePassword=true). " +
                    "CHANGE IT IMMEDIATELY — the default is publicly known and exploitable until changed.");
            return;
        }
        var admin = new AppUser
        {
            Username = _opt.DefaultAdminUser,
            Role = Roles.Admin,
            CreatedAtUtc = DateTime.UtcNow,
            MustChangePassword = true
        };
        // If the operator didn't set a unique DefaultAdminPassword (left blank or the publicly-committed
        // default), generate a random one-time password per deployment so there's no shared known default.
        // It's logged once; MustChangePassword forces a rotation at first login.
        var configured = _opt.DefaultAdminPassword;
        var generated = string.IsNullOrWhiteSpace(configured) || configured == "ChangeMe!2026";
        var password = generated ? GenerateStrongPassword() : configured;
        admin.PasswordHash = _hasher.HashPassword(admin, password);
        _db.Users.Add(admin);
        await _db.SaveChangesAsync(ct);
        if (generated)
            _log.LogWarning("Seeded admin '{User}' with a GENERATED one-time password: {Pwd}  —  sign in and " +
                "change it immediately (required on first login). Logged only at first seed.", admin.Username, password);
        else
            _log.LogWarning("Seeded admin '{User}' from the configured DefaultAdminPassword. CHANGE IT immediately.", admin.Username);
    }

    // Cryptographically-random password from an unambiguous character set (no 0/O/1/l/I).
    private static string GenerateStrongPassword()
    {
        const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*?-_";
        var sb = new System.Text.StringBuilder(20);
        for (int i = 0; i < 20; i++)
            sb.Append(chars[System.Security.Cryptography.RandomNumberGenerator.GetInt32(chars.Length)]);
        return sb.ToString();
    }

    /// <summary>Validate credentials. Returns the user on success, else null.</summary>
    public async Task<AppUser?> ValidateAsync(string username, string password, CancellationToken ct)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username && u.IsActive, ct);
        if (user is null) return null;

        var result = _hasher.VerifyHashedPassword(user, user.PasswordHash, password);
        if (result == PasswordVerificationResult.Failed) return null;

        if (result == PasswordVerificationResult.SuccessRehashNeeded)
            user.PasswordHash = _hasher.HashPassword(user, password);

        user.LastLoginUtc = DateTime.UtcNow;
        await _db.SaveChangesAsync(ct);
        return user;
    }

    public async Task<AppUser> CreateAsync(string username, string password, string role,
        string? firstName, string? lastName, string? email, bool receiveReviewEmails, CancellationToken ct)
    {
        var user = new AppUser
        {
            Username = username,
            Role = Roles.Normalize(role),
            FirstName = firstName, LastName = lastName, Email = email,
            ReceiveReviewEmails = receiveReviewEmails,
            CreatedAtUtc = DateTime.UtcNow,
            MustChangePassword = true
        };
        user.PasswordHash = _hasher.HashPassword(user, password);
        _db.Users.Add(user);
        await _db.SaveChangesAsync(ct);
        return user;
    }

    public async Task<bool> SetPasswordAsync(string username, string newPassword, CancellationToken ct)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == username, ct);
        if (user is null) return false;
        user.PasswordHash = _hasher.HashPassword(user, newPassword);
        user.MustChangePassword = false;
        await _db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>Admin reset by user id. <paramref name="mustChange"/> forces a change on next login.</summary>
    public async Task<bool> SetPasswordByIdAsync(int id, string newPassword, bool mustChange, CancellationToken ct)
    {
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == id, ct);
        if (user is null) return false;
        user.PasswordHash = _hasher.HashPassword(user, newPassword);
        user.MustChangePassword = mustChange;
        await _db.SaveChangesAsync(ct);
        return true;
    }
}
