using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;
using TsubasaSharp.MsQuic.Hosting;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class MobileNativeFactAttribute : FactAttribute
{
    public const string EnableEnvironmentVariable = "TSUBASHARP_MSQUIC_INTEGRATION";

    public MobileNativeFactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal))
        {
            Skip = "Native QUIC-L3/1 MsQuic loopback test. Set " + EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<staged MsQuic 2.6.5 OpenSSL library>.";
        }
    }
}

[CollectionDefinition("Mobile native MsQuic loopback", DisableParallelization = true)]
public sealed class MobileNativeCollection
{
    public const string Name = "Mobile native MsQuic loopback";
}

internal sealed class MobileSyntheticCertificate : IDisposable
{
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Leaf { get; init; }

    public static MobileSyntheticCertificate Create(string hostname)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Mobile L3 Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(14));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(hostname);
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(2), serial);
        using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return new MobileSyntheticCertificate { Root = root, Leaf = leaf };
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
    }
}

[Collection(MobileNativeCollection.Name)]
public sealed class L3QuicTunClientNativeTests
{
    private const string Hostname = "l3.test";

    private sealed class NativeHarness : IAsyncDisposable
    {
        private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(10);
        private readonly MobileSyntheticCertificate _certificates;
        private readonly IssuedBearerToken _issued;

        private NativeHarness(MobileSyntheticCertificate certificates, IssuedBearerToken issued, L3QuicServer server, L3QuicTunClient client)
        {
            _certificates = certificates;
            _issued = issued;
            Server = server;
            Client = client;
        }

        public L3QuicServer Server { get; }
        public L3QuicTunClient Client { get; }

        public static async Task<NativeHarness> StartAsync(CancellationToken cancellationToken)
        {
            MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create(Hostname);
            var store = new InMemoryBearerTokenStore();
            var tokens = new BearerTokenService(store);
            IssuedBearerToken issued = await tokens.IssueAsync("mobile-loopback", TimeSpan.FromHours(1), cancellationToken).ConfigureAwait(false);
            try
            {
                MsQuicHostRuntime.EnsureSupported();
                L3QuicServer server = await L3QuicServer.StartAsync(new L3QuicServerOptions
                {
                    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    ServerCertificate = certificates.Leaf,
                    Authenticator = tokens,
                    Policy = L3PolicyTable.Create([]),
                    LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All) with { Mtu = 1400 },
                    HandshakeTimeout = TimeSpan.FromSeconds(5),
                    AuthenticationTimeout = TimeSpan.FromSeconds(5),
                    OfferToConfirmTimeout = TimeSpan.FromSeconds(5),
                    IdleTimeout = TimeSpan.FromSeconds(30),
                    ShutdownTimeout = TimeSpan.FromSeconds(3),
                }, cancellationToken).ConfigureAwait(false);
                var options = new L3QuicClientOptions
                {
                    RemoteEndPoint = server.LocalEndPoint,
                    ServerName = Hostname,
                    TrustRoots = [certificates.Root],
                    BearerToken = issued.RevealSecret(),
                    OfferedFamilies = L3AddressFamilies.All,
                    RequestedMtu = 1400,
                    HandshakeTimeout = TimeSpan.FromSeconds(5),
                    AuthenticationTimeout = TimeSpan.FromSeconds(5),
                    ControlTimeout = TimeSpan.FromSeconds(5),
                    ShutdownTimeout = TimeSpan.FromSeconds(2),
                    IdleTimeout = TimeSpan.FromSeconds(30),
                };
                return new NativeHarness(certificates, issued, server, new L3QuicTunClient(options));
            }
            catch
            {
                issued.Dispose();
                certificates.Dispose();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync().ConfigureAwait(false);
            await Server.DisposeAsync().ConfigureAwait(false);
            _issued.Dispose();
            _certificates.Dispose();
        }
    }

    private static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout, CancellationToken cancellationToken)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (condition()) return true;
            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }
        return condition();
    }

    [MobileNativeFact]
    public async Task Real_session_runs_before_confirm_tun_installation_through_mobile_adapter_and_stops_cleanly()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using NativeHarness harness = await NativeHarness.StartAsync(timeout.Token);
        L3MemoryTun? boundTun = null;
        L3LeaseSnapshot offered = default;
        int callbackCalls = 0;
        int reservedDuringCallback = -1;
        int activeDuringCallback = -1;
        int planMtu = -1;

        async ValueTask<IL3TunDevice> Establish(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            callbackCalls++;
            offered = lease;
            reservedDuringCallback = harness.Server.ReservedLeaseCount;
            activeDuringCallback = harness.Server.ActiveLeaseCount;
            VpnTunnelPlan plan = VpnTunnelPlan.Create(lease);
            planMtu = plan.Mtu;
            boundTun = new L3MemoryTun("client-tun", plan.Mtu);
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            return boundTun;
        }

        await harness.Client.StartAsync(Establish, timeout.Token);

        Assert.Equal(1, callbackCalls);
        Assert.Equal(L3LeaseState.Reserved, offered.State);
        Assert.Equal(1, reservedDuringCallback);
        Assert.Equal(0, activeDuringCallback);
        Assert.Equal(1400, offered.Mtu);
        Assert.Equal(1400, planMtu);
        Assert.Equal(L3AddressFamilies.All, offered.FamilyMask);
        Assert.NotNull(boundTun);
        Assert.Equal(L3TunClientState.Running, harness.Client.Status.State);
        Assert.True(await WaitUntilAsync(() => harness.Server.ActiveLeaseCount == 1 && harness.Server.ReservedLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));

        await harness.Client.StopAsync(timeout.Token);

        Assert.Equal(L3TunClientState.Stopped, harness.Client.Status.State);
        Assert.True(boundTun!.IsClosed);
        Assert.True(await WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ActiveLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }

    [MobileNativeFact]
    public async Task Real_session_host_tun_failure_before_confirm_faults_adapter_and_releases_reservation()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using NativeHarness harness = await NativeHarness.StartAsync(timeout.Token);
        int callbackCalls = 0;
        int reservedDuringCallback = -1;
        int activeDuringCallback = -1;

        L3QuicException error = await Assert.ThrowsAsync<L3QuicException>(async () =>
            await harness.Client.StartAsync((lease, cancellationToken) =>
            {
                callbackCalls++;
                reservedDuringCallback = harness.Server.ReservedLeaseCount;
                activeDuringCallback = harness.Server.ActiveLeaseCount;
                throw new InvalidOperationException("TUN establish refused by host.");
            }, timeout.Token));

        Assert.Equal(L3QuicFailureKind.TunnelUnavailable, error.Kind);
        Assert.Equal(1, callbackCalls);
        Assert.Equal(1, reservedDuringCallback);
        Assert.Equal(0, activeDuringCallback);
        Assert.Equal(L3TunClientState.Faulted, harness.Client.Status.State);
        Assert.True(await WaitUntilAsync(() => harness.Server.LeaseCount == 0 && harness.Server.ReservedLeaseCount == 0, TimeSpan.FromSeconds(5), timeout.Token));
    }
}
