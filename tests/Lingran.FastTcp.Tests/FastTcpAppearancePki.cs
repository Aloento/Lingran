using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Tests;

/// <summary>Ephemeral self-signed PKI for the FastTcp v2 appearance TLS tests only; not a production trust anchor.</summary>
internal sealed class FastTcpTestPki : IDisposable
{
    private readonly ECDsa _rootKey;
    private readonly X509Certificate2 _rootWithKey;
    public X509Certificate2 Root { get; }
    public X509Certificate2 Leaf { get; }

    public FastTcpTestPki(string hostname = "localhost")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=FastTCP Test Root", _rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        _rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-30), now.AddDays(365));
        Root = X509CertificateLoader.LoadCertificate(_rootWithKey.Export(X509ContentType.Cert));
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(hostname);
        leafRequest.CertificateExtensions.Add(names.Build());
        var usages = new OidCollection { new Oid(StreamCoreTlsProtocol.ServerAuthOid) };
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = leafRequest.Create(_rootWithKey, now.AddMinutes(-5), now.AddDays(30), serial);
        using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        Leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
        _rootWithKey.Dispose();
        _rootKey.Dispose();
    }
}

