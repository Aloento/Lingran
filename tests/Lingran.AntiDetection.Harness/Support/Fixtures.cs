using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.Cover.Certificates;
using Lingran.Exit;
using Lingran.TlsTcp;

namespace Lingran.AntiDetection.Harness;

internal sealed class TestPki : IDisposable
{
    public const string Host = "cover.example";

    private TestPki(X509Certificate2 leaf, X509Certificate2 root, byte[] pfx, byte[] leafRaw)
    {
        Leaf = leaf;
        Root = root;
        Pfx = pfx;
        LeafRaw = leafRaw;
    }

    public X509Certificate2 Leaf { get; }
    public X509Certificate2 Root { get; }
    public byte[] Pfx { get; }
    public byte[] LeafRaw { get; }
    public string ConfiguredLeafSha256 => Convert.ToHexStringLower(SHA256.HashData(LeafRaw));

    public static TestPki Create()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest(new X500DistinguishedName("CN=Anti Detection Harness Root " + Guid.NewGuid().ToString("N")), rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        using RSA leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest(new X500DistinguishedName("CN=" + Host), leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Host);
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        leafRequest.CertificateExtensions.Add(san.Build());
        byte[] serial = new byte[12];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial.All(value => value == 0)) serial[^1] = 1;
        using X509Certificate2 publicLeaf = leafRequest.Create(rootWithKey, now.AddHours(-1), now.AddDays(7), serial);
        using X509Certificate2 leafWithKey = publicLeaf.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12) ?? throw new InvalidOperationException("PFX export failed.");
        X509Certificate2 leaf = LoadPfx(pfx);
        return new TestPki(leaf, root, pfx, leafWithKey.RawData);
    }

    private static X509Certificate2 LoadPfx(byte[] pfx)
    {
        X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
            (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet);
        return X509CertificateLoader.LoadPkcs12(pfx, null, flags);
    }

    public EphemeralPfxCertificateSource CreateSource() => new(Pfx, Root.RawData);

    public TlsTcpServerCertificate CreateServerCertificate() => new()
    {
        Certificate = Leaf,
        IntermediateCertificates = [Root],
    };

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
    }
}

internal sealed class EphemeralPfxCertificateSource(byte[] pfx, byte[] rootRaw) : ICertificateSource
{
    public string Name => "anti-detection-harness-ephemeral";
    public CertificateSourceKind Kind => CertificateSourceKind.Other;

    public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
            (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, null, flags);
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootRaw);
        return ValueTask.FromResult(CertificateLoadResult.Success(leaf, new X509Certificate2Collection { root }));
    }

    public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await Task.CompletedTask.ConfigureAwait(false);
        yield break;
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

internal sealed class CountingDenyAuthorizer : ITcpExitAuthorizer
{
    private int _calls;
    public int Calls => Volatile.Read(ref _calls);

    public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(false);
    }
}

internal sealed class UnusedExitConnector : ITcpExitConnector
{
    private int _calls;
    public int Calls => Volatile.Read(ref _calls);

    public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        throw new InvalidOperationException("The probe unexpectedly reached the exit connector.");
    }
}
