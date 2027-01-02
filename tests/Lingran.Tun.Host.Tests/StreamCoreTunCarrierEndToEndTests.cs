// privacy-scan: allow-file ip.private reason="Synthetic documentation/private TUN fixtures and loopback echo services; not deployed hosts"
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Client.Net;
using Lingran.ClientHost;
using ClientHostService = Lingran.ClientHost.ClientHost;
using Lingran.Config;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.ServerHost;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Carrier;
using Lingran.StreamCore.Security;

namespace Lingran.Tun.Host.Tests;

/// <summary>
/// Real StreamCore TLS+admission server and native UDP/ICMP client exit behind the shared ProxyTunHost,
/// VpnHood TCP stack, ProxyUdpTransport and ProxyIcmpEchoTransport. TCP/UDP echo endpoints are real local
/// sockets on a private address of this machine; ICMP reaches the OS echo responder for that same address.
/// </summary>
public sealed class StreamCoreTunCarrierEndToEndTests
{
    [Fact]
    public async Task StreamCore_carries_tcp_udp_and_icmp_from_tun_through_client_host_and_fails_closed_without_exit()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        using TestCertificatePair pki = TunCarrierPki.Create();
        using var workspace = new TempTestDirectory();
        await using var tcpEcho = new TcpEchoService();
        await using var udpEcho = new UdpEchoService();
        (string certificatePath, string keyPath) = TunCarrierServerFiles.WritePem(workspace, pki);
        string store = workspace.PathOf("tokens");
        Directory.CreateDirectory(store);
        var bearerService = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await bearerService.IssueAsync("tun-carrier-streamcore", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        var allow = new JsonArray
        {
                new JsonObject { ["cidr"] = TunCarrierLocalAddress.Resolve().ToString() + "/32", ["ports"] = new JsonArray(tcpEcho.Port, udpEcho.Port) },
        };
        var document = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray("cover.example"),
            ["listeners"] = new JsonArray(new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 }),
            ["certificate"] = new JsonObject
            {
                ["kind"] = "manualPem",
                ["certificate"] = new JsonObject { ["path"] = certificatePath },
                ["privateKey"] = new JsonObject { ["path"] = keyPath },
            },
            ["cover"] = new JsonObject { ["mode"] = "welcome", ["welcome"] = new JsonObject { ["brandName"] = "TUN Carrier E2E" } },
            ["quicStream"] = new JsonObject
            {
                ["bind"] = "127.0.0.1",
                ["port"] = 443,
                ["profile"] = "streamCore",
                ["tlsBackend"] = "portable",
                ["tokenStoreDirectory"] = store,
                ["allow"] = allow,
            },
        };
        ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(document.ToJsonString());
        if (!parsed.IsValid) throw new InvalidOperationException("StreamCore config rejected: " + string.Join("; ", parsed.Diagnostics.Select(static d => d.ToString())));
        await using StreamCoreServerHost serverHost = await StreamCoreServerHost.StartAsync(
            parsed.GetDocumentOrThrow(),
            new ServerHostOptions { AllowExternalCertificateFiles = true, UseEphemeralPortsForTesting = true },
            cts.Token);

        using LingranCredential credential = LingranCredential.FromToken(
            TunCarrierClientHostFactory.NodeId, bearer, "tun-carrier-e2e", DateTimeOffset.UtcNow.AddMinutes(10));
        var clientOptions = new StreamCoreClientOptions
        {
            TrustRoots = [pki.Root],
            HandshakeTimeout = TimeSpan.FromSeconds(20),
            AdmissionTimeout = TimeSpan.FromSeconds(20),
            TlsBackend = StreamCoreTlsBackend.Portable,
            DatagramSendQueueCapacity = 2048,
            DatagramReceiveQueueCapacity = 2048,
            IcmpEchoTimeout = TimeSpan.FromSeconds(5),
            MaxPendingIcmpEchoes = 16,
        };
        var endpoint = new Uri("https://127.0.0.1:" + serverHost.TunnelEndpoint.Port.ToString(System.Globalization.CultureInfo.InvariantCulture) + "/");
        var session = new StreamCoreExitSession(
            TunCarrierClientHostFactory.NodeId, endpoint, "cover.example", credential, clientOptions);
        (ClientHostService clientHost, ClientHostSecrets secrets) = await TunCarrierClientHostFactory.CreateAsync(session, cancellationToken: cts.Token);
        using var secretsLifetime = secrets;
        try
        {
            await clientHost.StartAsync(cts.Token);
            if (session.State != ClientRuntimeState.Connected)
                throw new InvalidOperationException("StreamCore exit did not connect: " + session.State);
            await using var harness = await ProxyTunCarrierHarness.StartAsync(clientHost, cts.Token);
            TimeSpan timeout = TimeSpan.FromSeconds(15);
            ProxyTunHost host = harness.Host;

            byte[] tcpPayload = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("streamcore-tcp-echo-", 40)));
            byte[] tcpReply = await harness.TcpEchoAsync(41001, tcpEcho.Port, tcpPayload, timeout);
            Assert.Equal(tcpPayload, tcpReply);
            await ProxyTunCarrierHarness.WaitUntilAsync(() =>
            {
                Lingran.TcpStack.TcpTerminatorStatistics tcp = host.Status.Tcp!.Value;
                return tcp.AcceptedConnections == 1 && tcp.BytesClientToUpstream == tcpPayload.Length
                    && tcp.BytesUpstreamToClient == tcpPayload.Length && tcp.EmittedPacketsQueued == tcp.EmittedPacketsWritten
                    && host.Status.Pipeline!.Value.TcpDelegated >= 1 && host.Status.TcpAdapter!.FlowsOpened == 1;
            }, timeout, () => "StreamCore TCP counters: " + host.Status.Tcp + " pipeline=" + host.Status.Pipeline);
            Assert.Equal(1, tcpEcho.Accepted);
            Assert.Equal(tcpPayload.Length, tcpEcho.BytesReceived);
            Assert.Equal(tcpPayload.Length, tcpEcho.BytesSent);
            ClientHostTrafficSnapshot tcpTraffic = clientHost.CaptureTraffic();
            Assert.Equal(1, tcpTraffic.TotalConnections);
            Assert.True(tcpTraffic.UploadedBytes >= tcpPayload.Length);
            Assert.True(tcpTraffic.DownloadedBytes >= tcpPayload.Length);
            Assert.Equal(0, tcpTraffic.ActiveFlows);

            byte[] udpPayload = Enumerable.Range(0, 1000).Select(static i => (byte)((i * 37 + 11) & 0xFF)).ToArray();
            byte[] udpReply = await harness.UdpEchoAsync(41002, udpEcho.Port, udpPayload, timeout);
            Assert.Equal(udpPayload, udpReply);
            await ProxyTunCarrierHarness.WaitUntilAsync(() =>
            {
                ProxyUdpTransportSnapshot udp = host.Status.Udp!;
                return udp.FlowsOpened == 1 && udp.OutboundDatagrams == 1 && udp.InboundDatagrams == 1
                    && udp.OutboundBytes == udpPayload.Length && udp.InboundBytes == udpPayload.Length
                    && host.Status.Nat!.Value.InboundDatagrams == 1 && host.Status.Pipeline!.Value.UdpForwarded == 1;
            }, timeout, () => "StreamCore UDP counters: " + host.Status.Udp + " nat=" + host.Status.Nat);
            Assert.Equal(1, udpEcho.Received);
            Assert.Equal(udpPayload.Length, udpEcho.BytesReceived);
            Assert.Equal(udpPayload.Length, udpEcho.BytesSent);

            byte[] icmpPayload = Encoding.ASCII.GetBytes("streamcore-icmp-echo-payload-0123456789");
            byte[] icmpReply = await harness.IcmpEchoAsync(0x4242, 7, icmpPayload, timeout);
            Assert.Equal(icmpPayload, icmpReply);
            await ProxyTunCarrierHarness.WaitUntilAsync(() =>
            {
                ProxyIcmpTransportSnapshot icmp = host.Status.Icmp!;
                return icmp.Requests == 1 && icmp.Replies == 1 && icmp.FlowsDisposed == 1 && icmp.ActiveEchoes == 0
                    && host.Status.Pipeline!.Value.IcmpEchoRequests == 1 && host.Status.Pipeline!.Value.IcmpReplied == 1;
            }, timeout, () => "StreamCore ICMP counters: " + host.Status.Icmp + " pipeline=" + host.Status.Pipeline);

            StreamCoreDatagramStats datagramStats = session.GetDatagramStats();
            Assert.True(datagramStats.AssociationsOpened >= 2);
            Assert.True(datagramStats.DatagramsSent >= 1);
            Assert.True(datagramStats.DatagramsReceived >= 1);
            Assert.True(datagramStats.EchoRequests >= 1);
            Assert.True(datagramStats.EchoReplies >= 1);
            Assert.Equal(0, datagramStats.SendFailures);
            Assert.Equal(0, datagramStats.DroppedAuthenticationFailed);
            Assert.Equal(0, datagramStats.DroppedMalformed);
            Assert.Equal(0, datagramStats.DroppedOversized);
            Assert.Equal(0, datagramStats.EchoTimeouts);
            StreamCoreUdpServerStats serverStats = serverHost.GetStats();
            Assert.True(serverStats.SessionsAccepted >= 1);
            Assert.True(serverStats.RxDatagrams > 0);
            Assert.True(serverStats.TxDatagrams > 0);
            Assert.Equal(0, serverStats.SessionsFaulted);
            PipelineSnapshot pipeline = host.Status.Pipeline!.Value;
            Assert.Equal(0, pipeline.Dropped);
            Assert.Equal(0, pipeline.TcpFailed);
            Assert.Equal(0, pipeline.TransportFailed);

            await harness.AssertNoDirectFallbackAsync(session, tcpEcho, udpEcho, tcpEcho.Port, udpEcho.Port, timeout);

            await harness.DisposeAsync();
            // Disposing ProxyTunHost releases the shared UDP transport's flow; the echo ICMP flow was already released per request.
            await ProxyTunCarrierHarness.WaitUntilAsync(() =>
            {
                StreamCoreDatagramStats closed = session.GetDatagramStats();
                return closed.AssociationsClosed >= closed.AssociationsOpened && closed.AssociationsOpened >= 2;
            }, timeout, () => "StreamCore association cleanup: " + session.GetDatagramStats());
            Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
            Assert.Null(host.Status.LastErrorCode);
            Assert.Null(host.Status.Pipeline);
            Assert.True(harness.Device.Disposed);
            Assert.Empty(harness.Backend.State);
            ProxyUdpTransportSnapshot finalUdp = host.Status.Udp!;
            Assert.Equal(0, finalUdp.ActiveFlows);
            Assert.Equal(finalUdp.FlowsOpened, finalUdp.FlowsClosed);
            Assert.Equal(0, host.Status.Icmp!.ActiveEchoes);
            Assert.Equal(0, clientHost.CaptureTraffic().ActiveFlows);
        }
        finally
        {
            await clientHost.DisposeAsync();
        }
        await ProxyTunCarrierHarness.WaitUntilAsync(() => serverHost.GetStats().ActiveSessions == 0, TimeSpan.FromSeconds(10),
            () => "StreamCore active sessions: " + serverHost.GetStats().ActiveSessions);
        Assert.Equal(0, serverHost.GetStats().SessionsFaulted);
    }
}
