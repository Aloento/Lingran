using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Diagnostics.Host.Tests;

/// <summary>Ephemeral, non-installed test PKI used only for local loopback TLS handshakes.</summary>
internal static class TestCertificates
{
    private const string RootName = "Tsubasa Diagnostics Host Ephemeral Test Root";
    private static readonly Oid ServerAuthentication = new("1.3.6.1.5.5.7.3.1");

    public static X509Certificate2 CreateRoot(DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=" + RootName, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(notBefore, notAfter);
    }

    public static X509Certificate2 CreateServerCertificate(
        X509Certificate2 issuer, string dnsName, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=" + dnsName, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { ServerAuthentication }, false));
        var alternateNames = new SubjectAlternativeNameBuilder();
        alternateNames.AddDnsName(dnsName);
        request.CertificateExtensions.Add(alternateNames.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var serial = new byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] = (byte)((serial[0] & 0x7f) | 0x01);
        using var issued = request.Create(issuer, notBefore.UtcDateTime, notAfter.UtcDateTime, serial);
        using var withKey = issued.CopyWithPrivateKey(key);
        var pfx = withKey.Export(X509ContentType.Pfx);
        // macOS rejects EphemeralKeySet; Windows Schannel needs a user key container.
        X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
            (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet :
             OperatingSystem.IsLinux() ? X509KeyStorageFlags.EphemeralKeySet :
             X509KeyStorageFlags.DefaultKeySet);
        return X509CertificateLoader.LoadPkcs12(pfx, null, flags);
    }

    public static X509Certificate2 PublicOnly(X509Certificate2 certificate) =>
        X509CertificateLoader.LoadCertificate(certificate.RawData);
}
