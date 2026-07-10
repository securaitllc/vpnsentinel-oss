using Microsoft.AspNetCore.DataProtection;

namespace VpnSentinel.Security;

/// <summary>Encrypts stored API keys via ASP.NET Data Protection so the SQLite file holds no
/// plaintext. Values are tagged with <see cref="Prefix"/> so legacy plaintext rows still read.</summary>
public sealed class SecretProtector
{
    public const string Prefix = "enc:v1:";
    private readonly IDataProtector _protector;

    public SecretProtector(IDataProtectionProvider provider)
        => _protector = provider.CreateProtector("VpnSentinel.Secrets.v1");

    public bool IsProtected(string? value) =>
        value is not null && value.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>Encrypt a secret. Null/blank and already-encrypted pass through.</summary>
    public string? Protect(string? plaintext)
    {
        if (string.IsNullOrWhiteSpace(plaintext) || IsProtected(plaintext)) return plaintext;
        return Prefix + _protector.Protect(plaintext);
    }

    /// <summary>Decrypt a stored secret. Legacy plaintext returns as-is; undecryptable returns null.</summary>
    public string? Unprotect(string? stored)
    {
        if (string.IsNullOrWhiteSpace(stored) || !IsProtected(stored)) return stored;
        try { return _protector.Unprotect(stored[Prefix.Length..]); }
        catch { return null; }
    }
}
