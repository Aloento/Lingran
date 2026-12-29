using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.Cover.Tests;

/// <summary>Ephemeral, synthetic PKI generated at test runtime. No private key material is committed.</summary>
internal static class TestCertificates
{
    public static X509Certificate2 CreateSelfSigned(string dnsName = "cover.example", DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null)
    {
        var now = DateTimeOffset.UtcNow;
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(new X500DistinguishedName("CN=" + dnsName), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var alternativeNames = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(dnsName, out var address)) alternativeNames.AddIpAddress(address);
        else alternativeNames.AddDnsName(dnsName);
        request.CertificateExtensions.Add(alternativeNames.Build());
        return request.CreateSelfSigned((notBefore ?? now.AddHours(-1)).UtcDateTime, (notAfter ?? now.AddDays(30)).UtcDateTime);
    }

    /// <summary>Re-imports a certificate as PFX so Schannel can use its private key on Windows.</summary>
    public static X509Certificate2 PrepareForServer(X509Certificate2 certificate)
    {
        var pfx = certificate.Export(X509ContentType.Pkcs12);
        try
        {
            // macOS rejects EphemeralKeySet; Windows Schannel needs a user key container.
            X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
                (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet :
                 OperatingSystem.IsLinux() ? X509KeyStorageFlags.EphemeralKeySet :
                 X509KeyStorageFlags.DefaultKeySet);
            return X509CertificateLoader.LoadPkcs12(pfx, null, flags);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfx);
        }
    }

    public static byte[] ExportPfx(X509Certificate2 leaf, IEnumerable<X509Certificate2>? chain = null, string? password = null)
    {
        var collection = new X509Certificate2Collection { leaf };
        var publicCopies = new List<X509Certificate2>();
        try
        {
            if (chain is not null)
            {
                foreach (var certificate in chain)
                {
                    // A chain entry is public material; strip any private key the synthetic issuer still holds.
                    var copy = X509CertificateLoader.LoadCertificate(certificate.RawData);
                    publicCopies.Add(copy);
                    collection.Add(copy);
                }
            }
            return (password is null ? collection.Export(X509ContentType.Pkcs12) : collection.Export(X509ContentType.Pkcs12, password)) ?? [];
        }
        finally
        {
            foreach (var copy in publicCopies) copy.Dispose();
        }
    }
}

/// <summary>A synthetic issuing authority whose private key lives only in memory for one test.</summary>
internal sealed class TestCertificateAuthority : IDisposable
{
    private readonly RSA _key;

    private TestCertificateAuthority(RSA key, X509Certificate2 certificate, string name)
    {
        _key = key;
        Certificate = certificate;
        Name = name;
    }

    public X509Certificate2 Certificate { get; }
    public string Name { get; }

    public static TestCertificateAuthority CreateRoot(string? name = null, int validityDays = 90)
    {
        // A fresh CA key needs a fresh subject. Windows chain caches can otherwise reuse an
        // earlier same-named root while SslStreamCertificateContext builds the offline chain.
        name ??= "Tsubasa Cover Test Root " + Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var key = RSA.Create(2048);
        var request = new CertificateRequest(new X500DistinguishedName("CN=" + name), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(validityDays));
        return new TestCertificateAuthority(key, certificate, name);
    }

    public TestCertificateAuthority CreateIntermediate(string? name = null, int validityDays = 60)
    {
        name ??= "Tsubasa Cover Test Intermediate " + Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var key = RSA.Create(2048);
        var request = new CertificateRequest(new X500DistinguishedName("CN=" + name), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using var publicOnly = request.Create(Certificate, now.AddHours(-1), now.AddDays(validityDays), CreateSerial());
        var withKey = publicOnly.CopyWithPrivateKey(key);
        return new TestCertificateAuthority(key, withKey, name);
    }

    public IssuedTestCertificate IssueLeaf(IEnumerable<string> dnsNames, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, string? commonName = null)
    {
        var now = DateTimeOffset.UtcNow;
        var names = dnsNames.ToArray();
        if (names.Length == 0) throw new ArgumentException("At least one SAN name is required.", nameof(dnsNames));
        var key = RSA.Create(2048);
        try
        {
            var request = new CertificateRequest(new X500DistinguishedName("CN=" + (commonName ?? names[0])), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            var alternativeNames = new SubjectAlternativeNameBuilder();
            foreach (var name in names)
            {
                if (IPAddress.TryParse(name, out var address)) alternativeNames.AddIpAddress(address);
                else alternativeNames.AddDnsName(name);
            }
            request.CertificateExtensions.Add(alternativeNames.Build());
            using var publicOnly = request.Create(Certificate, (notBefore ?? now.AddHours(-1)).UtcDateTime, (notAfter ?? now.AddDays(30)).UtcDateTime, CreateSerial());
            var withKey = publicOnly.CopyWithPrivateKey(key);
            return new IssuedTestCertificate(withKey, key);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static byte[] CreateSerial()
    {
        var serial = new byte[12];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial.All(b => b == 0)) serial[^1] = 1;
        return serial;
    }

    public void Dispose()
    {
        Certificate.Dispose();
        _key.Dispose();
    }
}

internal sealed class IssuedTestCertificate : IDisposable
{
    private readonly RSA _key;

    public IssuedTestCertificate(X509Certificate2 certificate, RSA key)
    {
        Certificate = certificate;
        _key = key;
        CertificatePem = certificate.ExportCertificatePem();
        PrivateKeyPem = key.ExportPkcs8PrivateKeyPem();
    }

    public X509Certificate2 Certificate { get; }
    public string CertificatePem { get; }
    public string PrivateKeyPem { get; }

    public string ExportEncryptedPrivateKeyPem(string password)
        => _key.ExportEncryptedPkcs8PrivateKeyPem(password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 10_000));

    public void Dispose()
    {
        Certificate.Dispose();
        _key.Dispose();
    }
}
