using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;

namespace Lingran.ServerHost.Tests;

public sealed class ServerHostDatagramWiringTests
{
    private sealed class UdpEchoServer : IAsyncDisposable
    {
        private readonly UdpClient _server = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public UdpEchoServer()
        {
            _loop = Task.Run(LoopAsync);
        }

        public int Port => ((IPEndPoint)_server.Client.LocalEndPoint!).Port;

        private async Task LoopAsync()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    UdpReceiveResult received = await _server.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                    await _server.SendAsync(received.Buffer.AsMemory(), received.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException) { }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _server.Dispose();
            try { await _loop.ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private static (int First, int Second) ReserveTwoLoopbackTcpPorts()
    {
        using var first = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var second = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        first.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        second.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return (((IPEndPoint)first.LocalEndPoint!).Port, ((IPEndPoint)second.LocalEndPoint!).Port);
    }

    private static async Task<(string Store, string Bearer)> CreateStoreAsync(TestDirectory workspace)
    {
        string store = workspace.PathOf("tokens");
        var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await service.IssueAsync("tls-tcp-datagram-wiring", TimeSpan.FromMinutes(10));
        return (store, issued.RevealSecret());
    }

    [Fact]
    public async Task Configured_carriers_share_the_exit_allowlist_and_real_udp_and_icmp_connectors()
    {
        using var workspace = new TestDirectory();
        (string store, _) = await CreateStoreAsync(workspace);
        JsonObject streamCoreDocument = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443, 5353);
        ServerConfig streamCoreConfig = HostConfigJson.Parse(streamCoreDocument);
        StreamCoreConfiguredSettings streamCore = await StreamCoreServerConfiguration.CreateAsync(
            streamCoreConfig, new ServerHostOptions(), CancellationToken.None);
        Assert.True(streamCore.Succeeded, HostConfigJson.Describe(streamCore.Diagnostics));
        Assert.IsType<UdpExitAllowlistAuthorizer>(streamCore.Settings!.UdpAuthorizer);
        Assert.Same(streamCore.Settings.UdpAuthorizer, streamCore.Settings.IcmpAuthorizer);
        Assert.IsType<SocketUdpExitConnector>(streamCore.Settings.UdpConnector);
        Assert.IsType<SystemIcmpExitConnector>(streamCore.Settings.IcmpConnector);

        streamCoreDocument["quicStream"]!["profile"] = "tlsTcp";
        ServerConfig tlsTcpConfig = HostConfigJson.Parse(streamCoreDocument);
        TlsTcpConfiguredSettings tlsTcp = await TlsTcpServerConfiguration.CreateAsync(
            tlsTcpConfig, new ServerHostOptions(), CancellationToken.None);
        Assert.True(tlsTcp.Succeeded, HostConfigJson.Describe(tlsTcp.Diagnostics));
        Assert.IsType<UdpExitAllowlistAuthorizer>(tlsTcp.Settings!.UdpAuthorizer);
        Assert.Same(tlsTcp.Settings.UdpAuthorizer, tlsTcp.Settings.IcmpAuthorizer);
        Assert.IsType<SocketUdpExitConnector>(tlsTcp.Settings.UdpConnector);
        Assert.IsType<SystemIcmpExitConnector>(tlsTcp.Settings.IcmpConnector);
    }

    [Fact]
    public async Task ServerHost_TlsTcp_Relays_Real_Udp_Through_The_Configured_Exit_Allowlist()
    {
        using var workspace = new TestDirectory();
        await using var udpEcho = new UdpEchoServer();
        (string store, string bearer) = await CreateStoreAsync(workspace);
        using var authority = TestCertificateAuthority.CreateRoot();
        using IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
        (int coverPort, int tlsPort) = ReserveTwoLoopbackTcpPorts();
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: coverPort), store, "127.0.0.1", tlsPort, udpEcho.Port);
        JsonObject quic = document["quicStream"]!.AsObject();
        quic["profile"] = "tlsTcp";
        quic["maxConcurrentSessions"] = 2;
        quic["maxConcurrentFlowsPerConnection"] = 8;
        quic["maxConcurrentFlows"] = 8;
        document["certificate"] = new JsonObject
        {
            ["kind"] = "manualPem",
            ["certificate"] = HostConfigJson.PathReference(pki.CertificatePath),
            ["privateKey"] = HostConfigJson.PathReference(pki.KeyPath),
        };
        ServerConfig config = HostConfigJson.Parse(document);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using TlsTcpServerHost host = await TlsTcpServerHost.StartAsync(
            config, new ServerHostOptions { AllowExternalCertificateFiles = true }, cts.Token);
        var session = new TlsTcpExitSession("node-tls-datagram", new Uri($"https://127.0.0.1:{tlsPort}"), HostConfigJson.Domain,
            LingranCredential.FromToken("node-tls-datagram", bearer), new TlsTcpClientOptions
            {
                TrustRoots = [authority.Certificate],
                StreamFactory = PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                FlowReceiveWindowBytes = 64 * 1024,
                MaxConcurrentFlows = 8,
            });
        await using (session)
        {
            await session.StartAsync(cts.Token);
            Assert.Equal(ClientRuntimeState.Connected, session.State);
            Assert.True(session.IsUdpEnabled);
            Assert.True(session.IsIcmpEnabled);
            await using IEntryUdpFlow flow = await session.OpenUdpExitAsync(
                new UdpExitRequest(IPAddress.Loopback, udpEcho.Port), cts.Token);
            byte[] probe = RandomNumberGenerator.GetBytes(1200);
            await flow.SendAsync(probe, cts.Token);
            EntryDatagram? reply = await flow.ReceiveAsync(cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
            Assert.NotNull(reply);
            Assert.Equal(probe, reply!.Value.Payload.ToArray());
            await flow.DisposeAsync();
            await using IEntryIcmpFlow icmp = await session.OpenIcmpExitAsync(
                new IcmpExitRequest(IPAddress.Loopback), cts.Token);
            byte[] ping = RandomNumberGenerator.GetBytes(64);
            ReadOnlyMemory<byte>? pong = await icmp.EchoAsync(ping, cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
            Assert.NotNull(pong);
            Assert.Equal(ping, pong!.Value.ToArray());
            TlsTcpServerStats stats = host.GetStats();
            Assert.True(stats.FlowsOpened >= 1);
        }
    }
}
