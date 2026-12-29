using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.MsQuic.Tests;

/// <summary>Synthetic test CA and leaf certificate generated in-memory per run. Not a production trust anchor.</summary>
internal sealed class SyntheticCertFixture : IDisposable
{
    public const string Hostname = "localhost";
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Leaf { get; init; }
    public required string LeafSha256 { get; init; }
    public required string RootSha256 { get; init; }

    public static SyntheticCertFixture Create()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq = new CertificateRequest("CN=WTX TS1 Synthetic Test Root", rootKey, HashAlgorithmName.SHA256);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using X509Certificate2 rootWithKey = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(14));
        X509Certificate2 rootPublic = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafReq = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Hostname);
        leafReq.CertificateExtensions.Add(san.Build());
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = leafReq.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(2), serial);
        using X509Certificate2 leafWithKeyRaw = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKeyRaw.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return new SyntheticCertFixture
        {
            Root = rootPublic,
            Leaf = leaf,
            LeafSha256 = Convert.ToHexString(SHA256.HashData(leaf.RawData)),
            RootSha256 = Convert.ToHexString(SHA256.HashData(rootPublic.RawData)),
        };
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
    }
}

/// <summary>Validates a server leaf using only the generated synthetic root, exact leaf hash, SAN hostname and serverAuth EKU.</summary>
internal sealed class StrictCertificateValidator
{
    private readonly X509Certificate2 _root;
    private readonly byte[] _expectedLeafSha256;
    private readonly string _expectedHost;
    private int _calls;
    private int _accepted;
    public string LastDetail { get; private set; } = "(no call)";
    public SslPolicyErrors LastProvidedErrors { get; private set; }
    public int Calls => Volatile.Read(ref _calls);
    public int Accepted => Volatile.Read(ref _accepted);

    public StrictCertificateValidator(X509Certificate2 root, X509Certificate2 leaf, string expectedHost = SyntheticCertFixture.Hostname)
    {
        _root = root;
        _expectedLeafSha256 = SHA256.HashData(leaf.RawData);
        _expectedHost = expectedHost;
    }

    public bool Callback(object? sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        Interlocked.Increment(ref _calls);
        SslPolicyErrors provided = errors;
        string detail = Validate(certificate as X509Certificate2, provided, chain);
        LastProvidedErrors = provided;
        LastDetail = detail;
        if (detail.StartsWith("PASS", StringComparison.Ordinal)) Interlocked.Increment(ref _accepted);
        return detail.StartsWith("PASS", StringComparison.Ordinal);
    }

    /// <summary>Returns a PASS/REJECT detail string. Used both by the live callback and negative self-tests.</summary>
    public string Validate(X509Certificate2? leaf, SslPolicyErrors providedErrors, X509Chain? presented = null, string? hostOverride = null)
    {
        string host = hostOverride ?? _expectedHost;
        if (leaf is null) return "REJECT leaf-missing";
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_root);
        chain.ChainPolicy.ExtraStore.Add(_root);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = DateTime.UtcNow;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        if (presented is not null)
        {
            foreach (X509ChainElement element in presented.ChainElements)
            {
                if (!ReferenceEquals(element.Certificate, leaf)) chain.ChainPolicy.ExtraStore.Add(element.Certificate);
            }
        }
        bool built = chain.Build(leaf);
        byte[] actualHash = SHA256.HashData(leaf.RawData);
        bool hashOk = CryptographicOperations.FixedTimeEquals(actualHash, _expectedLeafSha256);
        bool hostOk = leaf.MatchesHostname(host);
        bool nameErrorOk = (providedErrors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
        string statuses = string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()));
        string detail = $"{(built && hashOk && hostOk && nameErrorOk ? "PASS" : "REJECT")} chainOk={built} leafSha256Ok={hashOk} hostnameOk={hostOk} providedNameOk={nameErrorOk} host={host} chainStatuses=[{statuses}]";
        if (!built)
        {
            string parts = string.Join("; ", chain.ChainStatus.Select(s => $"{s.Status}:{s.StatusInformation.Trim()}"));
            detail += " chainDetail=[" + parts + "]";
        }
        return detail;
    }
}
