// privacy-scan: allow-file ip.private reason="Synthetic documentation/private TUN fixtures and loopback echo services; not deployed hosts"
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using Lingran.Auth;
using Lingran.Client.Net;
using Lingran.ClientHost;
using Lingran.Config;
using ClientHostService = Lingran.ClientHost.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Datagram;
using Lingran.FastTcp.Raw;
using Lingran.Nodes;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.Tun.Host.Tests;

/// <summary>
/// Real FastTCP raw carrier over an in-memory packet wire: shared admitted TunnelCore session for TCP, native
/// FastTCP datagram associations for UDP/ICMP, all behind the shared ProxyTunHost and real ClientHost exit.
/// </summary>
public sealed class FastTcpRawTunCarrierEndToEndTests
{
    private static readonly IPEndPoint ServerEndPoint = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientAddress = IPAddress.Parse("10.77.0.1");

    private sealed class IssueBootstrapHandler(FastTcpBootstrapTokenAuthority authority, int targetPort) : HttpMessageHandler
    {
        private int _requests;
        public int Requests => Volatile.Read(ref _requests);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            FastTcpBootstrapTokenIssueResult issued = authority.Issue(ClientAddress, targetPort);
            string json = $$"""{"token":"{{issued.Ticket!.Token}}","expiresAt":"{{issued.Ticket.ExpiresAt:O}}","targetPort":{{targetPort}}}""";
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
            return Task.FromResult(response);
        }
    }

    private sealed class HoldingCoverBackend : IFastTcpCoverBackend
    {
        public ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
            => ValueTask.FromResult<IFastTcpCoverConnection>(new HoldingConnection());

        private sealed class HoldingConnection : IFastTcpCoverConnection
        {
            public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken); } catch (OperationCanceledException) { }
                return 0;
            }
            public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class AllowAllTcpExitAuthorizer : ITcpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(true);
        }
    }

    private sealed class AllowAllUdpExitAuthorizer : IUdpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(true);
        }
    }

    private sealed class AllowAllIcmpExitAuthorizer : IIcmpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(true);
        }
    }

    [Fact]
    public async Task FastTcpRaw_carries_tcp_udp_and_icmp_from_tun_through_client_host_and_fails_closed_without_exit()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        using TestCertificatePair pki = TunCarrierPki.Create();
        await using var tcpEcho = new TcpEchoService();
        await using var udpEcho = new UdpEchoService();
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore());
        using IssuedBearerToken issued = await tokens.IssueAsync("tun-carrier-fasttcp", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var coverBackend = new HoldingCoverBackend();
        FastTcpAppearanceServerOptions serverAppearance = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerEndPoint, admissionKey, coverBackend, FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
        // Mirrors the production LossyWan raw profile (also used by ServerHost defaults). The shared
        // TunnelCore session carries TCP; native FastTCP datagram associations carry UDP and ICMP.
        ProtocolConfig BuildProtocol(int symbolBytes)
        {
            var defaults = new ProtocolConfig();
            return new ProtocolConfig
            {
                K = 64,
                SymbolBytes = symbolBytes,
                MtuBytes = 1500,
                RateControlMode = RateControlMode.Bbr,
                InitialRateMbps = 100.0,
                AdaptiveMidLossMaxBaseRows = Math.Min(20, defaults.AdaptiveMaxBaseParityRows),
                AdaptiveBlockFailureTarget = 0.02,
                AdaptiveInitialLossEstimate = 0.05,
                AdaptiveLossEwmaAlpha = 0.10,
                AdaptivePartialBlockParityScaling = true,
                AdaptiveParitySuppressCongestionExpansion = false,
                BbrStartupRateGuardMbps = 0.0,
                BbrIgnoreCongestedLossBaseline = true,
            };
        }
        ProtocolConfig serverProtocol = serverAppearance.CreateSessionProtocolConfig(BuildProtocol);
        var network = new InMemoryFastTcpPacketNetwork();
        await using var listener = new FastTcpRawListener(network.CreateDevice(ServerEndPoint.Address), serverAppearance, protocolConfig: serverProtocol);
        await using var datagramServer = new FastTcpDatagramServer(serverAppearance, new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new AllowAllUdpExitAuthorizer(),
            UdpConnector = new SocketUdpExitConnector(),
            IcmpAuthorizer = new AllowAllIcmpExitAuthorizer(),
            IcmpConnector = new SystemIcmpExitConnector(TimeSpan.FromSeconds(5)),
            IdleTimeout = TimeSpan.FromSeconds(2),
            IcmpEchoTimeout = TimeSpan.FromSeconds(5),
            ConnectTimeout = TimeSpan.FromSeconds(10),
        });
        listener.Server.NativeDatagramHandler = datagramServer.Accept;
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf,
            Authenticator = tokens,
            ProtocolConfig = serverProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };
        var tunnelServers = new ConcurrentBag<TunnelSessionServer>();
        using var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
        Exception? acceptFailure = null;
        Task acceptLoop = Task.Run(async () =>
        {
            try
            {
                while (!acceptCts.IsCancellationRequested)
                {
                    FastTcpRawTlsServerSession accepted = await listener.AcceptTlsAsync(serverTlsOptions, acceptCts.Token);
                    var server = new TunnelSessionServer(new TunnelEstablishedServerOptions
                    {
                        Authorizer = new AllowAllTcpExitAuthorizer(),
                        Connector = new SocketTcpExitConnector(),
                        MuxOptions = TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(),
                        MaxConcurrentSessions = 4,
                        MaxConcurrentFlows = 32,
                        RelayBufferSize = 4096,
                        ConnectTimeout = TimeSpan.FromSeconds(10),
                    });
                    if (!server.TryStartAdmittedSession(accepted.Session))
                    {
                        await server.DisposeAsync();
                        await accepted.DisposeAsync();
                        throw new InvalidOperationException("The shared tunnel server refused the admitted FastTCP raw session.");
                    }
                    tunnelServers.Add(server);
                }
            }
            catch (OperationCanceledException) when (acceptCts.IsCancellationRequested)
            {
            }
            catch (Exception exception)
            {
                acceptFailure = exception;
            }
        });

        var handler = new IssueBootstrapHandler(authority, ServerEndPoint.Port);
        var bootstrapOptions = new ClientHostFastTcpBootstrapOptions
        {
            CoverBaseUri = new Uri("https://cover.test/"),
            BearerToken = bearer,
            TargetPort = ServerEndPoint.Port,
            HttpHandler = handler,
            LocalAddress = ClientAddress,
            ServerEndPoint = ServerEndPoint,
            AdmissionKey = admissionKey,
            OsTemplate = FastTcpAppearanceOsTemplate.Linux,
        };
        var rawOptions = new FastTcpRawExitOptions
        {
            NodeId = TunCarrierClientHostFactory.NodeId,
            ServerName = "localhost",
            TrustRoots = [pki.Root],
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => network.CreateDevice(ClientAddress) },
            TlsBackend = StreamCoreTlsBackend.Portable,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
            ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
        };
        var session = new FastTcpRawExitSession(TunCarrierClientHostFactory.NodeId, rawOptions);
        ClientHostService? clientHost = null;
        try
        {
            (clientHost, ClientHostSecrets secrets) = await TunCarrierClientHostFactory.CreateAsync(session, bootstrapOptions, cts.Token);
            using var secretsLifetime = secrets;
            try
            {
                await clientHost.StartAsync(cts.Token);
                if (session.State != ClientRuntimeState.Connected)
                    throw new InvalidOperationException("FastTCP raw exit did not connect: " + session.State + " acceptFailure=" + acceptFailure);
                Assert.True(session.IsUdpEnabled);
                Assert.True(session.IsIcmpEnabled);
                Assert.Equal(ServerEndPoint, session.ConnectedRemoteEndPoint);
                Assert.True(handler.Requests >= 1);
                // The control session acquires a bootstrap token; the native datagram appearance
                // redeems it lazily when the first UDP/ICMP association opens (after the TCP flow below).
                Assert.Equal(1, authority.OutstandingTokenCount);
                await using var harness = await ProxyTunCarrierHarness.StartAsync(clientHost, cts.Token);
                TimeSpan timeout = TimeSpan.FromSeconds(15);
                ProxyTunHost host = harness.Host;

                byte[] tcpPayload = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Repeat("fasttcp-tcp-echo-", 45)));
                byte[] tcpReply = await harness.TcpEchoAsync(43001, tcpEcho.Port, tcpPayload, timeout);
                Assert.Equal(tcpPayload, tcpReply);
                await ProxyTunCarrierHarness.WaitUntilAsync(() =>
                {
                    Lingran.TcpStack.TcpTerminatorStatistics tcp = host.Status.Tcp!.Value;
                    return tcp.AcceptedConnections == 1 && tcp.BytesClientToUpstream == tcpPayload.Length
                        && tcp.BytesUpstreamToClient == tcpPayload.Length && tcp.EmittedPacketsQueued == tcp.EmittedPacketsWritten
                        && host.Status.Pipeline!.Value.TcpDelegated >= 1 && host.Status.TcpAdapter!.FlowsOpened == 1;
                }, timeout, () => "FastTcpRaw TCP counters: " + host.Status.Tcp + " pipeline=" + host.Status.Pipeline);
                Assert.Equal(1, tcpEcho.Accepted);
                Assert.Equal(tcpPayload.Length, tcpEcho.BytesReceived);
                Assert.Equal(tcpPayload.Length, tcpEcho.BytesSent);
                ClientHostTrafficSnapshot tcpTraffic = clientHost.CaptureTraffic();
                Assert.Equal(1, tcpTraffic.TotalConnections);
                Assert.True(tcpTraffic.UploadedBytes >= tcpPayload.Length);
                Assert.True(tcpTraffic.DownloadedBytes >= tcpPayload.Length);
                Assert.Equal(0, tcpTraffic.ActiveFlows);
                await ProxyTunCarrierHarness.WaitUntilAsync(() =>
                    tunnelServers.Sum(static server => server.GetStats().ActiveFlows) == 0
                    && tunnelServers.Sum(static server => server.GetStats().FlowsOpened) >= 1,
                    timeout, () => "FastTcpRaw tunnel server flows: " + string.Join(",", tunnelServers.Select(static server => server.GetStats().FlowsOpened + "/" + server.GetStats().ActiveFlows)));

                byte[] udpPayload = Enumerable.Range(0, 1000).Select(static i => (byte)((i * 29 + 3) & 0xFF)).ToArray();
                byte[] udpReply = await harness.UdpEchoAsync(43002, udpEcho.Port, udpPayload, timeout);
                Assert.Equal(udpPayload, udpReply);
                await ProxyTunCarrierHarness.WaitUntilAsync(() =>
                {
                    ProxyUdpTransportSnapshot udp = host.Status.Udp!;
                    return udp.FlowsOpened == 1 && udp.OutboundDatagrams == 1 && udp.InboundDatagrams == 1
                        && udp.OutboundBytes == udpPayload.Length && udp.InboundBytes == udpPayload.Length
                        && host.Status.Nat!.Value.InboundDatagrams == 1 && host.Status.Pipeline!.Value.UdpForwarded == 1;
                }, timeout, () => "FastTcpRaw UDP counters: " + host.Status.Udp + " nat=" + host.Status.Nat);
                Assert.Equal(1, udpEcho.Received);
                Assert.Equal(udpPayload.Length, udpEcho.BytesReceived);
                Assert.Equal(udpPayload.Length, udpEcho.BytesSent);

                byte[] icmpPayload = Encoding.ASCII.GetBytes("fasttcp-icmp-echo-payload-0123456789");
                byte[] icmpReply = await harness.IcmpEchoAsync(0x4545, 13, icmpPayload, timeout);
                Assert.Equal(icmpPayload, icmpReply);
                await ProxyTunCarrierHarness.WaitUntilAsync(() =>
                {
                    ProxyIcmpTransportSnapshot icmp = host.Status.Icmp!;
                    return icmp.Requests == 1 && icmp.Replies == 1 && icmp.FlowsDisposed == 1 && icmp.ActiveEchoes == 0
                        && host.Status.Pipeline!.Value.IcmpEchoRequests == 1 && host.Status.Pipeline!.Value.IcmpReplied == 1;
                }, timeout, () => "FastTcpRaw ICMP counters: " + host.Status.Icmp + " pipeline=" + host.Status.Pipeline);

                await ProxyTunCarrierHarness.WaitUntilAsync(() =>
                {
                    FastTcpDatagramServerStats stats = datagramServer.GetStats();
                    return stats.UdpAssociationsOpened == 1 && stats.IcmpAssociationsOpened == 1
                        && stats.DatagramsFromClient >= 1 && stats.DatagramsFromExit >= 1;
                }, timeout, () => "FastTcpRaw datagram stats: " + datagramServer.GetStats());
                FastTcpDatagramServerStats datagramStats = datagramServer.GetStats();
                Assert.True(datagramStats.AcceptedSessions >= 1);
                Assert.Equal(0, datagramStats.DroppedAuthentication);
                Assert.Equal(0, datagramStats.DroppedMalformed);
                Assert.Equal(0, datagramStats.DroppedReplay);
                Assert.Equal(0, datagramStats.DroppedOversized);
                Assert.Equal(0, datagramStats.FailedOpens);
                Assert.True(listener.Appearance.AcceptedSessions >= 2);
                Assert.True(listener.Appearance.BootstrapTokensAccepted >= 1);
                Assert.Equal(0, listener.Appearance.CoverBackendConnections);
                Assert.Equal(0, listener.Appearance.CoverResponses);
                PipelineSnapshot pipeline = host.Status.Pipeline!.Value;
                Assert.Equal(0, pipeline.Dropped);
                Assert.Equal(0, pipeline.TcpFailed);
                Assert.Equal(0, pipeline.TransportFailed);

                await harness.AssertNoDirectFallbackAsync(session, tcpEcho, udpEcho, tcpEcho.Port, udpEcho.Port, timeout);
                await ProxyTunCarrierHarness.WaitUntilAsync(() =>
                {
                    FastTcpDatagramServerStats closed = datagramServer.GetStats();
                    return closed.ActiveAssociations == 0 && closed.ActiveSessions == 0;
                }, timeout, () => "FastTcpRaw datagram cleanup: " + datagramServer.GetStats());

                await harness.DisposeAsync();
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
                await ProxyTunCarrierHarness.WaitUntilAsync(() =>
                    tunnelServers.Sum(static server => server.GetStats().ActiveSessions) == 0,
                    timeout, () => "FastTcpRaw tunnel session cleanup");
            }
            finally
            {
                await clientHost.DisposeAsync();
            }
        }
        finally
        {
            acceptCts.Cancel();
            try { await acceptLoop.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            foreach (TunnelSessionServer server in tunnelServers)
            {
                try { await server.DisposeAsync(); } catch (Exception) { }
            }
        }
        if (acceptFailure is not null) throw new InvalidOperationException("FastTcpRaw accept loop failed.", acceptFailure);
        Assert.True(handler.Requests >= 1);
        Assert.True(authority.RedeemedTokenCount >= 1);
    }
}
