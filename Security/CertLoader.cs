using System.Security.Cryptography.X509Certificates;

namespace VpnSentinel.Security;

/// <summary>Loads the HTTPS server certificate from the Windows certificate store by subject (CN), without
/// ever throwing into Kestrel startup. A missing/expired/private-key-less cert returns null with a reason
/// instead of crashing the service — the app then serves HTTP only until the cert is fixed.</summary>
public static class CertLoader
{
    public static X509Certificate2? FromStore(string subject, string storeName, string location, out string? warning)
    {
        warning = null;
        try
        {
            if (!Enum.TryParse<StoreName>(storeName, ignoreCase: true, out var sn)) sn = StoreName.My;
            if (!Enum.TryParse<StoreLocation>(location, ignoreCase: true, out var sl)) sl = StoreLocation.LocalMachine;

            using var store = new X509Store(sn, sl);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            // validOnly:false — internal-CA certs may not chain to a trusted root on this box yet; we only
            // need a usable key pair for TLS, not full chain validation.
            var matches = store.Certificates.Find(X509FindType.FindBySubjectName, subject, validOnly: false);
            if (matches.Count == 0)
            {
                warning = $"No certificate with subject '{subject}' found in {sl}\\{sn}. " +
                          "Install the cert (with its private key) or remove the Https config to silence this.";
                return null;
            }

            var now = DateTime.Now;
            // Prefer a cert that is in-date AND has a usable private key; newest valid-from wins.
            var usable = matches.Cast<X509Certificate2>()
                .Where(c => c.HasPrivateKey && c.NotBefore <= now && c.NotAfter > now)
                .OrderByDescending(c => c.NotBefore)
                .FirstOrDefault();
            if (usable is not null) return usable;

            var noKey = matches.Cast<X509Certificate2>().Any(c => !c.HasPrivateKey);
            var expired = matches.Cast<X509Certificate2>().Any(c => c.NotAfter <= now);
            warning = $"Certificate '{subject}' found but not usable" +
                      (noKey ? " (no private key — grant the service account read access to the key)" : "") +
                      (expired ? " (expired)" : "") + ".";
            return null;
        }
        catch (Exception ex)
        {
            warning = $"Loading certificate '{subject}' from {location}\\{storeName} failed: {ex.Message}";
            return null;
        }
    }
}
