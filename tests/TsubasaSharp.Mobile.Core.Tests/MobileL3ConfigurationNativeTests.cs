using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.Auth;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.Core.L3;
using TsubasaSharp.Mobile.Core.Tun;
using TsubasaSharp.MsQuic.Hosting;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

[Collection(MobileNativeCollection.Name)]
public sealed class MobileL3ConfigurationNativeTests
{
    private const string Hostname = "l3.test";
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(35);

    private sealed class ConfigDirectory : IDisposable
    {
        public string Root { get; } = Path.Combine(Path.GetTempPath(), "tsubasa-mobile-l3-native-" + Guid.NewGuid().ToString("N"));

        public ConfigDirectory() => Directory.CreateDirectory(Root);

        public void Write(string relativePath, string content)
        {
            string path = Path.Combine(Root, relativePath.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }

        public void Dispose()
        {
            try { Directory.Delete(Root, recursive: true); } catch (Exception) { }
        }
    }

    private sealed class RealServer : IAsyncDisposable
    {
        private RealServer(MobileSyntheticCertificate certificates, IssuedBearerToken issued, L3QuicServer server)
        {
            Certificates = certificates;
            Issued = issued;
            Server = server;
        }

        public MobileSyntheticCertificate Certificates { get; }
        public IssuedBearerToken Issued { get; }
        public L3QuicServer Server { get; }

        public static async Task<RealServer> StartAsync(CancellationToken cancellationToken)
        {
            MobileSyntheticCertificate certificates = MobileSyntheticCertificate.Create(Hostname);
            var store = new InMemoryBearerTokenStore();
            var tokens = new BearerTokenService(store);
            IssuedBearerToken issued = await tokens.IssueAsync("mobile-config-loopback", TimeSpan.FromHours(1), cancellationToken).ConfigureAwait(false);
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
                return new RealServer(certificates, issued, server);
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
            await Server.DisposeAsync().ConfigureAwait(false);
            Issued.Dispose();
            Certificates.Dispose();
        }
    }

    private static string CertificatePem(X509Certificate2 certificate) =>
        PemEncoding.WriteString("CERTIFICATE", certificate.RawData) + "\n";

    private static string ClientJson(int port) =>
        "{\n" +
        "  \"version\": 1,\n" +
        "  \"nodes\": [{\n" +
        "    \"id\": \"edge-a\", \"name\": \"Edge A\",\n" +
        "    \"endpoint\": \"https://127.0.0.1:" + port + "/ts1\", \"serverName\": \"" + Hostname + "\",\n" +
        "    \"credential\": { \"kind\": \"file\", \"name\": \"l3-token.txt\" }\n" +
        "  }],\n" +
        "  \"pools\": [{ \"id\": \"primary\", \"members\": [\"edge-a\"], \"selector\": \"auto\" }],\n" +
        "  \"policy\": { \"defaultPool\": \"primary\" },\n" +
        "  \"l3\": { \"nodeId\": \"edge-a\", \"port\": " + port + ", \"capture\": { \"mode\": \"full\" }, \"requestedMtu\": 1400 }\n" +
        "}";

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
    public async Task Loaded_config_file_drives_real_l3_session_with_full_capture_and_releases_lease_on_stop()
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        await using RealServer server = await RealServer.StartAsync(timeout.Token);
        using var dir = new ConfigDirectory();
        int port = server.Server.LocalEndPoint.Port;
        dir.Write("client.json", ClientJson(port));
        dir.Write("trust-roots.pem", CertificatePem(server.Certificates.Root));
        dir.Write("secrets/l3-token.txt", server.Issued.RevealSecret() + "\n");

        MobileL3LoadResult loaded = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, timeout.Token);
        Assert.True(loaded.IsValid, string.Join(" | ", loaded.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message)));
        using MobileL3ClientConfiguration config = loaded.Configuration!;
        Assert.Equal(VpnCaptureMode.Full, config.CapturePlan.Mode);
        Assert.Equal(port, config.RemoteEndPoint.Port);
        Assert.Equal(IPAddress.Parse("127.0.0.1"), config.RemoteEndPoint.Address);
        Assert.Equal(Hostname, config.ClientOptions.ServerName);
        Assert.Equal(L3AddressFamilies.All, config.ClientOptions.OfferedFamilies);
        Assert.Equal((ushort)1400, config.ClientOptions.RequestedMtu);

        await using var client = new L3QuicTunClient(() => config.ClientOptions);
        int callbackCalls = 0;
        int reservedDuringCallback = -1;
        int activeDuringCallback = -1;
        L3LeaseSnapshot offered = default;
        VpnTunnelPlan? plan = null;
        L3MemoryTun? boundTun = null;

        async ValueTask<IL3TunDevice> Establish(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            callbackCalls++;
            offered = lease;
            reservedDuringCallback = server.Server.ReservedLeaseCount;
            activeDuringCallback = server.Server.ActiveLeaseCount;
            plan = VpnTunnelPlan.Create(lease, config.CapturePlan);
            boundTun = new L3MemoryTun("mobile-tun", plan.Mtu);
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            return boundTun;
        }

        await client.StartAsync(Establish, timeout.Token);

        Assert.Equal(1, callbackCalls);
        Assert.Equal(L3LeaseState.Reserved, offered.State);
        Assert.Equal(1, reservedDuringCallback);
        Assert.Equal(0, activeDuringCallback);
        Assert.Equal(L3AddressFamilies.All, offered.FamilyMask);
        Assert.Equal(1400, offered.Mtu);
        Assert.NotNull(plan);
        Assert.Equal(1400, plan!.Mtu);
        Assert.True(plan.CaptureIpv4);
        Assert.True(plan.CaptureIpv6);
        Assert.True(plan.ConfigureDnsServer);
        Assert.Equal(IPAddress.Parse("192.0.2.53"), plan.DnsServer);
        Assert.Equal(["0.0.0.0/0", "::/0"], plan.Routes.Select(r => r.Cidr).ToArray());
        Assert.NotNull(boundTun);
        Assert.Equal(L3TunClientState.Running, client.Status.State);
        Assert.True(await WaitUntilAsync(() => server.Server.ActiveLeaseCount == 1 && server.Server.ReservedLeaseCount == 0, IoTimeout, timeout.Token));

        await client.StopAsync(timeout.Token);

        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.True(boundTun!.IsClosed);
        Assert.True(await WaitUntilAsync(() => server.Server.LeaseCount == 0 && server.Server.ActiveLeaseCount == 0, IoTimeout, timeout.Token));
    }

    [MobileNativeFact]
    public async Task Wrong_file_token_is_rejected_by_real_server_without_establishing_a_tun()
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        await using RealServer server = await RealServer.StartAsync(timeout.Token);
        using var dir = new ConfigDirectory();
        int port = server.Server.LocalEndPoint.Port;
        dir.Write("client.json", ClientJson(port));
        dir.Write("trust-roots.pem", CertificatePem(server.Certificates.Root));
        // Deterministically change the first base64url character to a different valid character so the
        // token stays canonical and 43 characters long but never matches the issued token.
        string issuedToken = server.Issued.RevealSecret();
        char replacement = issuedToken[0] == 'A' ? 'B' : 'A';
        string wrongToken = replacement + issuedToken[1..];
        Assert.NotEqual(issuedToken, wrongToken);
        Assert.True(BearerTokenFormat.IsWellFormed(wrongToken));
        dir.Write("secrets/l3-token.txt", wrongToken + "\n");

        MobileL3LoadResult loaded = await MobileL3ConfigurationLoader.LoadFromDirectoryAsync(dir.Root, timeout.Token);
        Assert.True(loaded.IsValid, string.Join(" | ", loaded.Diagnostics.Select(d => d.Code + "@" + d.Path + ": " + d.Message)));
        using MobileL3ClientConfiguration config = loaded.Configuration!;
        await using var client = new L3QuicTunClient(() => config.ClientOptions);
        int callbackCalls = 0;

        async ValueTask<IL3TunDevice> Establish(L3LeaseSnapshot lease, CancellationToken cancellationToken)
        {
            callbackCalls++;
            await Task.Yield();
            throw new InvalidOperationException("The TUN must not be established for a rejected token.");
        }

        await Assert.ThrowsAsync<L3QuicException>(async () => await client.StartAsync(Establish, timeout.Token));

        Assert.Equal(0, callbackCalls);
        Assert.Equal(L3TunClientState.Faulted, client.Status.State);
        Assert.True(await WaitUntilAsync(() => server.Server.LeaseCount == 0 && server.Server.ReservedLeaseCount == 0 && server.Server.ActiveLeaseCount == 0, IoTimeout, timeout.Token));
    }
}
