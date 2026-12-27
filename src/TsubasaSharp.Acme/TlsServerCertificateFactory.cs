using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Acme;

/// <summary>
/// Creates certificate objects whose private keys can be used as TLS server credentials on all
/// supported platforms. Windows Schannel rejects ephemeral keys for server authentication, so
/// on Windows the certificate is round-tripped through an in-memory PKCS#12 with a temporary
/// user key-store entry. The entry is not persisted after the returned certificate is disposed
/// (no PersistKeySet flag) and the transient PKCS#12 bytes are zeroed after loading.
/// </summary>
internal static class TlsServerCertificateFactory
{
    public static X509Certificate2 AttachPrivateKey(X509Certificate2 publicCertificate, ECDsa privateKey)
    {
        X509Certificate2 withKey = publicCertificate.CopyWithPrivateKey(privateKey);
        try
        {
            return MakeServerCredential(withKey);
        }
        catch
        {
            withKey.Dispose();
            throw;
        }
    }

    public static X509Certificate2 MakeServerCredential(X509Certificate2 certificateWithKey)
    {
        ArgumentNullException.ThrowIfNull(certificateWithKey);
        if (!certificateWithKey.HasPrivateKey)
        {
            throw new CryptographicException("A TLS server certificate must have a private key.");
        }

        if (!OperatingSystem.IsWindows())
        {
            return certificateWithKey;
        }

        byte[] pkcs12;
        try
        {
            pkcs12 = certificateWithKey.Export(X509ContentType.Pkcs12);
        }
        finally
        {
            certificateWithKey.Dispose();
        }

        try
        {
            // UserKeySet asks Windows for a key container; omitting PersistKeySet lets the
            // certificate disposes its temporary key when the certificate object is disposed.
            return X509CertificateLoader.LoadPkcs12(pkcs12, password: null, X509KeyStorageFlags.UserKeySet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs12);
        }
    }
}
