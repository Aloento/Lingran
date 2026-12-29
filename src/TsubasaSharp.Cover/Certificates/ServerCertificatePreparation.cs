using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Cover.Certificates;

/// <summary>Re-imports the leaf as a PFX so Kestrel/Schannel can use its key on Windows and other platforms.</summary>
internal static class ServerCertificatePreparation
{
    public static bool TryPrepare(X509Certificate2 certificate, out X509Certificate2? prepared, out string? error)
    {
        prepared = null;
        error = null;
        byte[]? pfx = null;
        try
        {
            if (!certificate.HasPrivateKey)
            {
                error = "The loaded certificate does not include a private key.";
                return false;
            }
            pfx = certificate.Export(X509ContentType.Pkcs12);
            // macOS rejects EphemeralKeySet with PlatformNotSupportedException; Windows Schannel
            // cannot use ephemeral server credentials. Keep ephemeral keys only where supported.
            X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
                (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet :
                 OperatingSystem.IsLinux() ? X509KeyStorageFlags.EphemeralKeySet :
                 X509KeyStorageFlags.DefaultKeySet);
            prepared = X509CertificateLoader.LoadPkcs12(pfx, null, flags);
            if (!prepared.HasPrivateKey)
            {
                prepared.Dispose();
                prepared = null;
                error = "The certificate private key could not be imported for TLS.";
                return false;
            }
            return true;
        }
        catch (CryptographicException)
        {
            error = "The certificate private key must be accessible for TLS on this platform.";
            return false;
        }
        finally
        {
            if (pfx is not null) CryptographicOperations.ZeroMemory(pfx);
        }
    }
}
