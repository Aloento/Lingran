using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;

namespace Lingran.ServerHost.Tests;

public sealed class FastTcpRawServerHostTests
{
    private sealed class LoopbackEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptTask;

        internal LoopbackEchoServer()
        {
            _listener.Start();
            _acceptTask = Task.Run(AcceptLoopAsync);
        }

        internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
                catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException) { break; }
                _ = Task.Run(() => EchoAsync(client));
            }
        }

        private static async Task EchoAsync(TcpClient client)
        {
            using (client)
            {
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[8192];
                try
                {
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer).ConfigureAwait(false);
                        if (read == 0) break;
                        await stream.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
                        await stream.FlushAsync().ConfigureAwait(false);
                    }
                    client.Client.Shutdown(SocketShutdown.Send);
                }
                catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException) { }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch (Exception) { }
            try { await _acceptTask.ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private static int ReserveLoopbackPort(SocketType type, ProtocolType protocol)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, type, protocol);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private static JsonObject RawDocument(string store, int exitPort, TestPkiFiles pki, int coverPort, int rawPort)
    {
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: coverPort), store, "127.0.0.1", rawPort, exitPort);
        JsonObject quic = document["quicStream"]!.AsObject();
        quic["profile"] = "streamCore";
        quic["tcpFallback"] = false;
        quic["tlsBackend"] = "portable";
        quic["maxConcurrentFlows"] = 16;
        document["certificate"] = new JsonObject
        {
            ["kind"] = "manualPem",
            ["certificate"] = HostConfigJson.PathReference(pki.CertificatePath),
            ["privateKey"] = HostConfigJson.PathReference(pki.KeyPath),
        };
        return document;
    }

    private sealed class IssueRawBootstrapHandler(FastTcpBootstrapTokenAuthority authority, int targetPort) : HttpMessageHandler
    {
        private int _requests;
        public int Requests => Volatile.Read(ref _requests);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            FastTcpBootstrapTokenIssueResult issued = authority.Issue(IPAddress.Parse("127.0.0.2"), targetPort);
            string json = $"{{\"token\":\"{issued.Ticket!.Token}\",\"expiresAt\":\"{issued.Ticket.ExpiresAt:O}\",\"targetPort\":{targetPort}}}";
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json"),
            };
            return Task.FromResult(response);
        }
    }

    [Fact]
    public async Task RawServerHost_LossyWanProfile_UsesSharedTunnelMux_AndRelaysMultipleFlowsExact()
    {
        using var workspace = new TestDirectory();
        await using var echo = new LoopbackEchoServer();
        string store = workspace.PathOf("tokens");
        var bearerStore = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(bearerStore);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-raw-lossy-host", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        using var authority = TestCertificateAuthority.CreateRoot();
        using IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
        int coverPort = ReserveLoopbackPort(SocketType.Stream, ProtocolType.Tcp);
        int rawPort = ReserveLoopbackPort(SocketType.Dgram, ProtocolType.Udp);
        ServerConfig config = HostConfigJson.Parse(RawDocument(store, echo.Port, pki, coverPort, rawPort));
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var bootstrapAuthority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        (InMemoryFastTcpPacketNetwork network, InMemoryFastTcpPacketDevice clientDevice, InMemoryFastTcpPacketDevice serverDevice) = await CreateDevices();
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions
            {
                Authority = bootstrapAuthority,
                TargetPort = rawPort,
            },
            FastTcpRaw = new ServerHostFastTcpRawOptions
            {
                Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => serverDevice },
                AdmissionKey = admissionKey,
                Authority = bootstrapAuthority,
                ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
            },
        };
        await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);
        Assert.True(host.IsFastTcpRawEnabled);
        Assert.NotNull(host.FastTcpRaw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var handler = new IssueRawBootstrapHandler(bootstrapAuthority, rawPort);
        var bootstrap = new ClientHostFastTcpBootstrapOptions
        {
            CoverBaseUri = new Uri("https://cover.test/"),
            BearerToken = bearer,
            TargetPort = rawPort,
            HttpHandler = handler,
            LocalAddress = IPAddress.Parse("127.0.0.2"),
            ServerEndPoint = new IPEndPoint(IPAddress.Loopback, rawPort),
            AdmissionKey = admissionKey,
        };
        ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, cts.Token);
        await using var rawExit = new FastTcpRawExitSession("node-raw-lossy", new FastTcpRawExitOptions
        {
            NodeId = "node-raw-lossy",
            ServerName = HostConfigJson.Domain,
            TrustRoots = [authority.Certificate],
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => clientDevice },
            TlsBackend = StreamCoreTlsBackend.Portable,
            HandshakeTimeout = TimeSpan.FromSeconds(15),
            AdmissionTimeout = TimeSpan.FromSeconds(15),
            ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
        });
        await rawExit.ConfigureFastTcpAsync(context, cts.Token);
        await rawExit.StartAsync(cts.Token);
        for (int flowIndex = 0; flowIndex < 2; flowIndex++)
        {
            IEntryTcpFlow flow = await rawExit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), cts.Token);
            try
            {
                byte[] payload = RandomNumberGenerator.GetBytes(64 * 1024 + 123);
                await flow.WriteAsync(payload, cts.Token);
                byte[] echoed = new byte[payload.Length];
                int got = 0;
                while (got < echoed.Length)
                {
                    int read = await flow.ReadAsync(echoed.AsMemory(got), cts.Token);
                    if (read <= 0) throw new IOException("flow ended before echo completed");
                    got += read;
                }
                Assert.Equal(payload, echoed);
            }
            finally { await flow.DisposeAsync(); }
        }
        FastTcpRawServerRuntime runtime = host.FastTcpRaw!;
        Assert.Equal(1, runtime.AcceptedSessions);
        Assert.Equal(1, bootstrapAuthority.RedeemedTokenCount);
        Assert.Equal(1, runtime.Listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, runtime.Listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(1, runtime.Listener.Appearance.AcceptedSessions);
        Assert.Equal(0, runtime.Listener.Appearance.CoverBackendConnections);
        Assert.Equal(1, handler.Requests);
        Assert.Null(host.FastTcpRaw!.LastAcceptError);
        await host.DisposeAsync();
    }

    private static async Task<(InMemoryFastTcpPacketNetwork Network, InMemoryFastTcpPacketDevice Client, InMemoryFastTcpPacketDevice Server)> CreateDevices()
    {
        var network = new InMemoryFastTcpPacketNetwork();
        InMemoryFastTcpPacketDevice client = network.CreateDevice(IPAddress.Parse("127.0.0.2"));
        InMemoryFastTcpPacketDevice server = network.CreateDevice(IPAddress.Loopback);
        await Task.CompletedTask;
        return (network, client, server);
    }

    [Fact]
    public async Task RawServerHost_AdmitsBootstrapToken_RelaysTcpExit_AndKeepsReplayOnCover()
    {
        using var workspace = new TestDirectory();
        await using var echo = new LoopbackEchoServer();
        string store = workspace.PathOf("tokens");
        var bearerStore = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(bearerStore);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-raw-host", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        using var authority = TestCertificateAuthority.CreateRoot();
        using IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
        int coverPort = ReserveLoopbackPort(SocketType.Stream, ProtocolType.Tcp);
        int rawPort = ReserveLoopbackPort(SocketType.Dgram, ProtocolType.Udp);
        ServerConfig config = HostConfigJson.Parse(RawDocument(store, echo.Port, pki, coverPort, rawPort));
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var bootstrapAuthority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FastTcpBootstrapTokenIssueResult ticket = bootstrapAuthority.Issue(IPAddress.Parse("127.0.0.2"), rawPort);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, ticket.Status);
        (InMemoryFastTcpPacketNetwork network, InMemoryFastTcpPacketDevice clientDevice, InMemoryFastTcpPacketDevice serverDevice) = await CreateDevices();
        // Deliberately omit FastTcpBootstrap: the raw listener must auto-mount its bootstrap authority on the
        // real Cover front door using the configured quicStream bearer credential store.
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            FastTcpRaw = new ServerHostFastTcpRawOptions
            {
                Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => serverDevice },
                AdmissionKey = admissionKey,
                Authority = bootstrapAuthority,
            },
        };
        await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);
        Assert.True(host.IsFastTcpRawEnabled);
        Assert.NotNull(host.FastTcpRaw);
        ServerHostFastTcpBootstrapOptions autoBootstrap = Assert.IsType<ServerHostFastTcpBootstrapOptions>(host.Host.Options.FastTcpBootstrap);
        Assert.Same(bootstrapAuthority, autoBootstrap.Authority);
        Assert.Equal(rawPort, autoBootstrap.TargetPort);
        Assert.Equal("/api/fasttcp/bootstrap", autoBootstrap.Path);
        Assert.NotNull(autoBootstrap.BearerTokenStore);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));

        var serverRawEndPoint = new IPEndPoint(IPAddress.Loopback, rawPort);
        FastTcpAppearanceClientOptions clientAppearance = FastTcpAppearancePublicProfile.CreateClientOptions(
            IPAddress.Parse("127.0.0.2"), serverRawEndPoint, admissionKey, FastTcpAppearanceOsTemplate.Linux,
            bootstrapToken: ticket.Ticket!.Token);
        ProtocolConfig clientProtocol = clientAppearance.CreateSessionProtocolConfig(symbolBytes => new ProtocolConfig
        {
            K = 64, SymbolBytes = symbolBytes, MtuBytes = 1500,
        });
        await using var carrier = new FastTcpRawCarrier(clientDevice, clientAppearance);
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = HostConfigJson.Domain,
            TrustRoots = new X509Certificate2Collection { authority.Certificate },
            BearerToken = bearer,
            ProtocolConfig = clientProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(15),
            AdmissionTimeout = TimeSpan.FromSeconds(15),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };

        FastTcpRawServerRuntime debugRuntime = host.FastTcpRaw!;
        FastTcpRawTlsClientSession connectedTls;
        try { connectedTls = await carrier.ConnectTlsAsync(clientTlsOptions, localPort: 40001, cts.Token); }
        catch (Exception exception)
        {
            throw new InvalidOperationException($"debug clientRecv={carrier.PacketsReceived} clientSent={carrier.PacketsSent} serverRecv={debugRuntime.Listener.PacketsReceived} serverSent={debugRuntime.Listener.PacketsSent} acceptErr={debugRuntime.LastAcceptError} pumpErr={debugRuntime.Listener.LastPumpError} unknownResets={debugRuntime.Listener.Appearance.UnknownResets}", exception);
        }
        await using (FastTcpRawTlsClientSession tls = connectedTls)
        {
            Assert.Equal(System.Security.Authentication.SslProtocols.Tls13, tls.Session.SslProtocol);
            await tls.Session.WriteAsync(TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, echo.Port)), cts.Token);
            await tls.Session.FlushAsync(cts.Token);
            byte[] statusBytes = new byte[2];
            await ReadExactAsync(tls.Session, statusBytes, cts.Token);
            Assert.True(TcpExitProtocol.TryDecodeResponse(statusBytes, out TcpExitStatus status, out TcpExitProtocolError decodeError));
            Assert.Equal(TcpExitProtocolError.None, decodeError);
            Assert.Equal(TcpExitStatus.Success, status);
            byte[] payload = RandomNumberGenerator.GetBytes(9000);
            await tls.Session.WriteAsync(payload, cts.Token);
            await tls.Session.FlushAsync(cts.Token);
            byte[] echoed = new byte[payload.Length];
            await ReadExactAsync(tls.Session, echoed, cts.Token);
            Assert.Equal(payload, echoed);
        }

        FastTcpRawServerRuntime runtime = host.FastTcpRaw!;
        Assert.Equal(1, runtime.AcceptedSessions);
        Assert.Equal(1, bootstrapAuthority.RedeemedTokenCount);
        Assert.Equal(1, runtime.Listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, runtime.Listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(1, runtime.Listener.Appearance.AcceptedSessions);
        Assert.Equal(0, runtime.Listener.Appearance.CoverBackendConnections);
        Assert.True(carrier.PacketsSent > 0 && carrier.PacketsReceived > 0);
        Assert.True(runtime.Listener.PacketsSent > 0 && runtime.Listener.PacketsReceived > 0);
        Assert.True(network.RoutedPackets > 0);

        // Replaying the same short-lived token on a second flow must never open a TcpExit session: the
        // appearance server routes that flow to the real Kestrel cover backend and keeps the session count.
        await using var replayCarrier = new FastTcpRawCarrier(clientDevice, clientAppearance);
        FastTcpAppearanceSessionTransport replayTransport = await replayCarrier.ConnectAsync(40002, cts.Token);
        byte[] httpProbe = System.Text.Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n");
        await replayTransport.SendAsync(httpProbe, cts.Token);
        DateTime deadline = DateTime.UtcNow.AddSeconds(10);
        while ((runtime.Listener.Appearance.CoverBackendConnections == 0 || runtime.Listener.Appearance.BootstrapTokenRejections == 0)
            && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10, cts.Token);
        }
        Assert.Equal(1, bootstrapAuthority.RedeemedTokenCount);
        Assert.Equal(1, runtime.Listener.Appearance.BootstrapTokensAccepted);
        Assert.True(runtime.Listener.Appearance.BootstrapTokenRejections >= 1);
        Assert.True(runtime.Listener.Appearance.CoverBackendConnections >= 1);
        Assert.Equal(1, runtime.Listener.Appearance.AcceptedSessions);
        Assert.Equal(0, runtime.Listener.Appearance.CoverResponses);
        Assert.Equal(1, runtime.AcceptedSessions);
        await replayTransport.DisposeAsync();
        await replayCarrier.DisposeAsync();
        Assert.Null(host.FastTcpRaw!.LastAcceptError);
        await host.DisposeAsync();
        Assert.True(network.DroppedPackets >= 0);
    }

    [Fact]
    public async Task RawServerHost_RejectsRawOptsForNonStreamCoreOrTcpFallbackBeforeBinding()
    {
        using var workspace = new TestDirectory();
        string store = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(store);
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var bootstrap = new ServerHostFastTcpBootstrapOptions { Authority = authority, TargetPort = 4443 };
        var raw = new ServerHostFastTcpRawOptions
        {
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => new InMemoryFastTcpPacketNetwork().CreateDevice(IPAddress.Loopback) },
            AdmissionKey = admissionKey,
            Authority = authority,
        };
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443, 443);
        document["quicStream"]!["profile"] = "streamCore";
        document["quicStream"]!["tcpFallback"] = true;
        ServerConfig config = HostConfigJson.Parse(document);
        var options = new ServerHostOptions { FastTcpBootstrap = bootstrap, FastTcpRaw = raw };
        InvalidOperationException fallbackConflict = await Assert.ThrowsAsync<InvalidOperationException>(
            () => StreamCoreServerHost.StartAsync(config, options));
        Assert.Contains(HostErrorCodes.FastTcpRawOptionsInvalid, fallbackConflict.Message, StringComparison.Ordinal);
        Assert.Contains("tcpFallback=false", fallbackConflict.Message, StringComparison.Ordinal);

        ServerConfig nonStreamCore = config with { QuicStream = config.QuicStream! with { Profile = QuicStreamProfile.TlsTcp } };
        ServerHostCreateResult created = await ServerHost.CreateAsync(nonStreamCore, options);
        Assert.False(created.Succeeded);
        Assert.Contains(created.Diagnostics, item => item.Code == HostErrorCodes.FastTcpRawOptionsInvalid);
    }

    private sealed class AllowAllUdpPolicy : IUdpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private sealed class AllowAllIcmpPolicy : IIcmpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private sealed class HostFakeUdpConnector : IUdpExitConnector
    {
        public int ConnectCount;

        public ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref ConnectCount);
            return ValueTask.FromResult<IUdpExitConnection>(new Connection());
        }

        private sealed class Connection : IUdpExitConnection
        {
            private readonly Channel<byte[]> _toClient = Channel.CreateUnbounded<byte[]>();
            public EndPoint LocalEndPoint { get; } = new IPEndPoint(IPAddress.Loopback, 46000);

            public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
            {
                _toClient.Writer.TryWrite(datagram.ToArray());
                return ValueTask.CompletedTask;
            }

            public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                byte[] payload;
                try { payload = await _toClient.Reader.ReadAsync(cancellationToken).ConfigureAwait(false); }
                catch (ChannelClosedException) { throw new OperationCanceledException("closed"); }
                if (payload.Length > buffer.Length) return new UdpExitReceiveResult(0, true);
                payload.CopyTo(buffer);
                return new UdpExitReceiveResult(payload.Length, false);
            }

            public ValueTask DisposeAsync()
            {
                _toClient.Writer.TryComplete();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class HostFakeIcmpConnector : IIcmpExitConnector
    {
        public int ConnectCount;

        public ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref ConnectCount);
            return ValueTask.FromResult<IIcmpExitConnection>(new Connection());
        }

        private sealed class Connection : IIcmpExitConnection
        {
            public ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
                => ValueTask.FromResult(new IcmpEchoReply(true, payload.ToArray()));
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private static async Task WaitForHostConditionAsync(Func<bool> condition, string because, int timeoutMs = 5000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("Condition was not met: " + because);
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    private static async Task<(StreamCoreServerHost Host, FastTcpRawServerRuntime Runtime, FastTcpRawExitSession Exit, ClientHostFastTcpBootstrapContext Context, CancellationTokenSource Cts, IssuedBearerToken Issued, IssuedTestCertificate Leaf, TestCertificateAuthority Authority, TestDirectory Workspace)> StartDatagramHostAsync(
        IUdpExitAuthorizer? udpAuthorizer = null, IUdpExitConnector? udpConnector = null,
        IIcmpExitAuthorizer? icmpAuthorizer = null, IIcmpExitConnector? icmpConnector = null,
        IIcmpExitConnector? hostIcmpOverride = null)
    {
        var workspace = new TestDirectory();
        await using var echo = new LoopbackEchoServer();
        string store = workspace.PathOf("tokens");
        var bearerStore = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(bearerStore);
        IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-raw-datagram-host", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        TestCertificateAuthority authority = TestCertificateAuthority.CreateRoot();
        IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
        int coverPort = ReserveLoopbackPort(SocketType.Stream, ProtocolType.Tcp);
        int rawPort = ReserveLoopbackPort(SocketType.Dgram, ProtocolType.Udp);
        ServerConfig config = HostConfigJson.Parse(RawDocument(store, echo.Port, pki, coverPort, rawPort));
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var bootstrapAuthority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        (InMemoryFastTcpPacketNetwork network, InMemoryFastTcpPacketDevice clientDevice, InMemoryFastTcpPacketDevice serverDevice) = await CreateDevices();
        var rawOptions = new ServerHostFastTcpRawOptions
        {
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => serverDevice },
            AdmissionKey = admissionKey,
            Authority = bootstrapAuthority,
            DatagramIdleTimeout = TimeSpan.FromMilliseconds(400),
            UdpAuthorizer = udpAuthorizer,
            UdpConnector = udpConnector,
            IcmpAuthorizer = icmpAuthorizer,
            IcmpConnector = icmpConnector,
        };
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions { Authority = bootstrapAuthority, TargetPort = rawPort },
            FastTcpRaw = rawOptions,
        };
        StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options, hostIcmpOverride, null, CancellationToken.None);
        var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            FastTcpRawServerRuntime runtime = host.FastTcpRaw!;
            var handler = new IssueRawBootstrapHandler(bootstrapAuthority, rawPort);
            var bootstrap = new ClientHostFastTcpBootstrapOptions
            {
                CoverBaseUri = new Uri("https://cover.test/"),
                BearerToken = bearer,
                TargetPort = rawPort,
                HttpHandler = handler,
                LocalAddress = IPAddress.Parse("127.0.0.2"),
                ServerEndPoint = new IPEndPoint(IPAddress.Loopback, rawPort),
                AdmissionKey = admissionKey,
            };
            ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, cts.Token);
            var rawExit = new FastTcpRawExitSession("node-raw-datagram", new FastTcpRawExitOptions
            {
                NodeId = "node-raw-datagram",
                ServerName = HostConfigJson.Domain,
                TrustRoots = [authority.Certificate],
                Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => clientDevice },
                TlsBackend = StreamCoreTlsBackend.Portable,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
                AdmissionTimeout = TimeSpan.FromSeconds(15),
            });
            await rawExit.ConfigureFastTcpAsync(context, cts.Token);
            await rawExit.StartAsync(cts.Token);
            return (host, runtime, rawExit, context, cts, issued, leaf, authority, workspace);
        }
        catch
        {
            cts.Dispose();
            try { await host.DisposeAsync(); } catch (Exception) { }
            leaf.Dispose();
            authority.Dispose();
            issued.Dispose();
            workspace.Dispose();
            throw;
        }
    }

    [Fact]
    public async Task RawServerHost_NativeDatagrams_DefaultHooksFailClosed()
    {
        var started = await StartDatagramHostAsync();
        StreamCoreServerHost? host = started.Host;
        FastTcpRawExitSession? exit = started.Exit;
        CancellationTokenSource cts = started.Cts;
        try
        {
            Assert.NotNull(started.Runtime.DatagramServer);
            Assert.True(exit.IsUdpEnabled);
            Assert.True(exit.IsIcmpEnabled);
            EntryFlowDispatchException udp = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                () => exit.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.80"), 5353), cts.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Denied, udp.Failure);
            EntryFlowDispatchException icmp = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                () => exit.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Parse("198.51.100.81")), cts.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Denied, icmp.Failure);
            var stats = started.Runtime.DatagramServer!.GetStats();
            Assert.Equal(1, stats.AcceptedSessions);
            Assert.Equal(2, stats.DeniedOpens);
            Assert.Equal(0, stats.ActiveAssociations);
            Assert.Equal(0, started.Runtime.AcceptedSessions);
            Assert.Equal(1, started.Runtime.Listener.Appearance.AcceptedSessions);
        }
        finally
        {
            await exit.DisposeAsync();
            cts.Dispose();
            await host.DisposeAsync();
            started.Issued.Dispose();
            started.Leaf.Dispose();
            started.Authority.Dispose();
            started.Workspace.Dispose();
        }
    }

    [Fact]
    public async Task RawServerHost_NativeDatagrams_DefaultHooksReuseHostIcmpConnectorAndAllowlist()
    {
        var icmpConnector = new HostFakeIcmpConnector();
        var started = await StartDatagramHostAsync(hostIcmpOverride: icmpConnector);
        StreamCoreServerHost? host = started.Host;
        FastTcpRawExitSession? exit = started.Exit;
        CancellationTokenSource cts = started.Cts;
        try
        {
            IEntryIcmpFlow icmp = await exit.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token);
            byte[] probe = RandomNumberGenerator.GetBytes(600);
            ReadOnlyMemory<byte>? reply = await icmp.EchoAsync(probe, cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
            Assert.NotNull(reply);
            Assert.Equal(probe, reply!.Value.ToArray());
            Assert.Equal(1, icmpConnector.ConnectCount);
            var stats = started.Runtime.DatagramServer!.GetStats();
            Assert.Equal(1, stats.IcmpAssociationsOpened);
            Assert.Equal(0, stats.DeniedOpens);
            await icmp.DisposeAsync();
        }
        finally
        {
            await exit.DisposeAsync();
            await WaitForHostConditionAsync(() => started.Runtime.DatagramServer!.GetStats().ActiveSessions == 0, "idle native session reaped");
            cts.Dispose();
            await host.DisposeAsync();
            started.Issued.Dispose();
            started.Leaf.Dispose();
            started.Authority.Dispose();
            started.Workspace.Dispose();
        }
    }

    [Fact]
    public async Task RawServerHost_NativeDatagrams_InjectedHooksCarryUdpAndIcmpEcho()
    {
        var udpConnector = new HostFakeUdpConnector();
        var icmpConnector = new HostFakeIcmpConnector();
        var started = await StartDatagramHostAsync(
            udpAuthorizer: new AllowAllUdpPolicy(), udpConnector: udpConnector,
            icmpAuthorizer: new AllowAllIcmpPolicy(), icmpConnector: icmpConnector);
        StreamCoreServerHost? host = started.Host;
        FastTcpRawExitSession? exit = started.Exit;
        CancellationTokenSource cts = started.Cts;
        try
        {
            IEntryUdpFlow udp = await exit.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.82"), 5353), cts.Token);
            IEntryIcmpFlow icmp = await exit.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Parse("198.51.100.83")), cts.Token);
            byte[] udpProbe = RandomNumberGenerator.GetBytes(900);
            await udp.SendAsync(udpProbe, cts.Token);
            EntryDatagram? udpReply = await udp.ReceiveAsync(cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
            Assert.NotNull(udpReply);
            Assert.Equal(udpProbe, udpReply!.Value.Payload.ToArray());
            byte[] icmpProbe = RandomNumberGenerator.GetBytes(600);
            ReadOnlyMemory<byte>? icmpReply = await icmp.EchoAsync(icmpProbe, cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
            Assert.NotNull(icmpReply);
            Assert.Equal(icmpProbe, icmpReply!.Value.ToArray());
            Assert.Equal(1, udpConnector.ConnectCount);
            Assert.Equal(1, icmpConnector.ConnectCount);
            var stats = started.Runtime.DatagramServer!.GetStats();
            Assert.Equal(1, stats.UdpAssociationsOpened);
            Assert.Equal(1, stats.IcmpAssociationsOpened);
            Assert.Equal(2, stats.ActiveAssociations);
            Assert.Equal(1, stats.ActiveSessions);
            Assert.Equal(2, stats.DatagramsFromClient);
            Assert.Equal(2, stats.DatagramsFromExit);
            Assert.Equal(0, started.Runtime.AcceptedSessions);
            Assert.Equal(1, started.Runtime.Listener.Appearance.AcceptedSessions);
            Assert.Equal(1413, started.Runtime.DatagramServer.MaxPayloadBytes);
            await udp.DisposeAsync();
            await icmp.DisposeAsync();
            await WaitForHostConditionAsync(() => started.Runtime.DatagramServer!.GetStats().ActiveAssociations == 0, "associations closed");
        }
        finally
        {
            await exit.DisposeAsync();
            await WaitForHostConditionAsync(() => started.Runtime.DatagramServer!.GetStats().ActiveSessions == 0, "idle native session reaped");
            cts.Dispose();
            await host.DisposeAsync();
            started.Issued.Dispose();
            started.Leaf.Dispose();
            started.Authority.Dispose();
            started.Workspace.Dispose();
        }
    }

    private static async Task ReadExactAsync(StreamCoreTlsSession session, byte[] destination, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < destination.Length)
        {
            int read = await session.ReadAsync(destination.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read <= 0) throw new IOException("The session ended before the requested bytes arrived.");
            offset += read;
        }
    }
}
