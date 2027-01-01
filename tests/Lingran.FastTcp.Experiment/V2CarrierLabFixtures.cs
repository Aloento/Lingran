using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Experiment;

/// <summary>Ephemeral lab PKI and bearer token generated at runtime; files are written only to the operator-supplied
/// temporary fixture directory and never to the repository. TEST LAB ONLY: certificates are self-signed for localhost.</summary>
internal sealed class V2CarrierLabFixtures : IDisposable
{
    private readonly ECDsa _rootKey;
    private readonly X509Certificate2 _rootWithKey;
    public X509Certificate2 Root { get; }
    public X509Certificate2 Leaf { get; }
    public BearerTokenService Tokens { get; }
    public string BearerToken { get; }
    public byte[] AdmissionKey { get; }

    private V2CarrierLabFixtures(ECDsa rootKey, X509Certificate2 rootWithKey, X509Certificate2 root, X509Certificate2 leaf, BearerTokenService tokens, string bearerToken, byte[] admissionKey)
    { _rootKey = rootKey; _rootWithKey = rootWithKey; Root = root; Leaf = leaf; Tokens = tokens; BearerToken = bearerToken; AdmissionKey = admissionKey; }

    public static V2CarrierLabFixtures Create(string hostname = "localhost")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=FastTCP Carrier Lab Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-30), now.AddDays(365));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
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
        using X509Certificate2 leafPublic = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(30), serial);
        using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = tokens.IssueAsync("fasttcp-v2-lab", TimeSpan.FromDays(1)).AsTask().GetAwaiter().GetResult();
        string bearer = issued.RevealSecret();
        byte[] admission = RandomNumberGenerator.GetBytes(32);
        return new V2CarrierLabFixtures(rootKey, rootWithKey, root, leaf, tokens, bearer, admission);
    }

    public void WriteClientFixtures(string directory)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "root.cer"), Root.ExportCertificatePem());
        File.WriteAllText(Path.Combine(directory, "token.txt"), BearerToken);
        File.WriteAllText(Path.Combine(directory, "admission.key"), Convert.ToHexString(AdmissionKey));
        Console.WriteLine("FASTTCP V2 CARRIER FIXTURES WRITTEN " + directory);
    }

    public static (X509Certificate2 Root, string Token, byte[] AdmissionKey) ReadClientFixtures(string directory)
    {
        X509Certificate2 root = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(directory, "root.cer")));
        string token = File.ReadAllText(Path.Combine(directory, "token.txt")).Trim();
        byte[] key = Convert.FromHexString(File.ReadAllText(Path.Combine(directory, "admission.key")).Trim());
        return (root, token, key);
    }

    public void Dispose()
    {
        Leaf.Dispose(); Root.Dispose(); _rootWithKey.Dispose(); _rootKey.Dispose();
    }
}
