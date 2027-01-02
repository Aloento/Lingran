using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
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
        quic["profile"] = "streamCoreV1";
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

    private sealed class TrustingBootstrapHttpHandler : HttpMessageHandler
    {
        private readonly X509Certificate2 _root;
        private readonly SocketsHttpHandler _handler;
        private readonly HttpClient _client;
        private int _requests;

        public TrustingBootstrapHttpHandler(X509Certificate2 root, IPAddress? localAddress = null)
        {
            _root = root;
            _handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                AutomaticDecompression = DecompressionMethods.None,
                SslOptions = new SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = SslProtocols.Tls13,
                    RemoteCertificateValidationCallback = Validate,
                },
            };
            if (localAddress is not null)
            {
                _handler.ConnectCallback = async (context, cancellationToken) =>
                {
                    var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        socket.Bind(new IPEndPoint(localAddress, 0));
                        await socket.ConnectAsync(context.DnsEndPoint, cancellationToken).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                };
            }
            _client = new HttpClient(_handler, disposeHandler: false);
        }

        public int Requests => Volatile.Read(ref _requests);

        private bool Validate(object? sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
        {
            if (certificate is null) return false;
            using var leaf = new X509Certificate2(certificate);
            using var custom = new X509Chain();
            custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            custom.ChainPolicy.CustomTrustStore.Add(_root);
            custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            return custom.Build(leaf);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            using var forwarded = new HttpRequestMessage(request.Method, request.RequestUri);
            foreach (var header in request.Headers)
                forwarded.Headers.TryAddWithoutValidation(header.Key, header.Value);
            return await _client.SendAsync(forwarded, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            // FakeTcpBootstrapHttpClient disposes its handler per fetch, while one raw exit uses these options for
            // several flows. Keep the pinned-root transport alive until the fixture/test ends.
        }

        public void DisposeInner()
        {
            _client.Dispose();
            _handler.Dispose();
        }
    }

    private sealed class IssueRawBootstrapHandler(FakeTcpBootstrapTokenAuthority authority, int targetPort) : HttpMessageHandler
    {
        private int _requests;
        public int Requests => Volatile.Read(ref _requests);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requests);
            FakeTcpBootstrapTokenIssueResult issued = authority.Issue(IPAddress.Parse("127.0.0.2"), targetPort);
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
        var bootstrapAuthority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        (InMemoryFastTcpPacketNetwork network, InMemoryFastTcpPacketDevice clientDevice, InMemoryFastTcpPacketDevice serverDevice) = await CreateDevices();
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions
            {
                Authority = bootstrapAuthority,
                TargetPort = rawPort,
                BearerTokenStore = bearerStore,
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
        await Task.WhenAll(Enumerable.Range(0, 4).Select(async flowIndex =>
        {
            IEntryTcpFlow flow = await rawExit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), cts.Token);
            try
            {
                byte[] payload = RandomNumberGenerator.GetBytes(512 * 1024 + flowIndex * 37);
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
        }));
        FastTcpRawServerRuntime runtime = host.FastTcpRaw!;
        Assert.Equal(1, runtime.AcceptedSessions);
        Assert.Equal(1, bootstrapAuthority.RedeemedTokenCount);
        Assert.Equal(1, runtime.Listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, runtime.Listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(1, runtime.Listener.Appearance.AcceptedSessions);
        Assert.Equal(0, runtime.Listener.Appearance.CoverBackendConnections);
        Assert.Equal(1, handler.Requests);
        var tunnelStats = runtime.MuxServer!.GetStats();
        Assert.Equal(1, tunnelStats.AcceptedSessions);
        Assert.Equal(1, tunnelStats.ActiveSessions);
        Assert.Equal(4, tunnelStats.FlowsOpened);
        Assert.Equal(0, tunnelStats.FlowsRefused);
        Assert.Equal(0, tunnelStats.ProtocolViolations);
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
        var bootstrapAuthority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FakeTcpBootstrapTokenIssueResult ticket = bootstrapAuthority.Issue(IPAddress.Parse("127.0.0.2"), rawPort);
        Assert.Equal(FakeTcpBootstrapTokenIssueStatus.Issued, ticket.Status);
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
            },
        };
        await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);
        Assert.True(host.IsFastTcpRawEnabled);
        Assert.NotNull(host.FastTcpRaw);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));

        var serverRawEndPoint = new IPEndPoint(IPAddress.Loopback, rawPort);
        FakeTcpAppearanceClientOptions clientAppearance = FakeTcpAppearancePublicProfile.CreateClientOptions(
            IPAddress.Parse("127.0.0.2"), serverRawEndPoint, admissionKey, FakeTcpAppearanceOsTemplate.Linux,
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
        FakeTcpAppearanceSessionTransport replayTransport = await replayCarrier.ConnectAsync(40002, cts.Token);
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

    [Tls13PlatformFact]
    public async Task RawServerHost_LossyWanProfile_UsesRealKestrelHttpsBootstrap_AndSharesOneSessionAcrossFlows()
    {
        using var workspace = new TestDirectory();
        await using var echo = new LoopbackEchoServer();
        string store = workspace.PathOf("tokens");
        var bearerStore = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(bearerStore);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-raw-real-bootstrap", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        using var authority = TestCertificateAuthority.CreateRoot();
        using IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
        int coverPort = ReserveLoopbackPort(SocketType.Stream, ProtocolType.Tcp);
        int rawPort = ReserveLoopbackPort(SocketType.Dgram, ProtocolType.Udp);
        ServerConfig config = HostConfigJson.Parse(RawDocument(store, echo.Port, pki, coverPort, rawPort));
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var bootstrapAuthority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        (InMemoryFastTcpPacketNetwork network, InMemoryFastTcpPacketDevice clientDevice, InMemoryFastTcpPacketDevice serverDevice) = await CreateDevices();
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            FastTcpBootstrap = new ServerHostFastTcpBootstrapOptions
            {
                Authority = bootstrapAuthority,
                TargetPort = rawPort,
                BearerTokenStore = bearerStore,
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
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        // The bootstrap token is bound to the HTTPS connection's source address, so make the HTTP transport use
        // the same loopback source as the raw appearance packet (LocalAddress=127.0.0.2).
        using var handler = new TrustingBootstrapHttpHandler(authority.Certificate, IPAddress.Parse("127.0.0.2"));
        var bootstrap = new ClientHostFastTcpBootstrapOptions
        {
            CoverBaseUri = new Uri($"https://127.0.0.1:{coverPort}/"),
            BearerToken = bearer,
            TargetPort = rawPort,
            HttpHandler = handler,
            LocalAddress = IPAddress.Parse("127.0.0.2"),
            ServerEndPoint = new IPEndPoint(IPAddress.Loopback, rawPort),
            AdmissionKey = admissionKey,
        };
        ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, cts.Token);
        await using var rawExit = new FastTcpRawExitSession("node-raw-real-bootstrap", new FastTcpRawExitOptions
        {
            NodeId = "node-raw-real-bootstrap",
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
        await Task.WhenAll(Enumerable.Range(0, 2).Select(async flowIndex =>
        {
            IEntryTcpFlow flow = await rawExit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), cts.Token);
            try
            {
                byte[] payload = RandomNumberGenerator.GetBytes(512 * 1024 + flowIndex);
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
        }));
        FastTcpRawServerRuntime runtime = host.FastTcpRaw!;
        Assert.Equal(1, handler.Requests);
        Assert.Equal(1, bootstrapAuthority.RedeemedTokenCount);
        Assert.Equal(1, runtime.Listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, runtime.Listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(1, runtime.Listener.Appearance.AcceptedSessions);
        Assert.Equal(0, runtime.Listener.Appearance.CoverBackendConnections);
        var tunnelStats = runtime.MuxServer!.GetStats();
        Assert.Equal(1, tunnelStats.AcceptedSessions);
        Assert.Equal(1, tunnelStats.ActiveSessions);
        Assert.Equal(2, tunnelStats.FlowsOpened);
        handler.DisposeInner();
        await host.DisposeAsync();
    }

    [Fact]
    public async Task RawServerHost_RejectsRawOptsForNonStreamCoreOrTcpFallbackBeforeBinding()
    {
        using var workspace = new TestDirectory();
        string store = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(store);
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var bootstrap = new ServerHostFastTcpBootstrapOptions { Authority = authority, TargetPort = 4443 };
        var raw = new ServerHostFastTcpRawOptions
        {
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => new InMemoryFastTcpPacketNetwork().CreateDevice(IPAddress.Loopback) },
            AdmissionKey = admissionKey,
            Authority = authority,
        };
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443, 443);
        document["quicStream"]!["profile"] = "streamCoreV1";
        document["quicStream"]!["tcpFallback"] = true;
        ServerConfig config = HostConfigJson.Parse(document);
        var options = new ServerHostOptions { FastTcpBootstrap = bootstrap, FastTcpRaw = raw };
        InvalidOperationException fallbackConflict = await Assert.ThrowsAsync<InvalidOperationException>(
            () => StreamCoreServerHost.StartAsync(config, options));
        Assert.Contains(HostErrorCodes.FastTcpRawOptionsInvalid, fallbackConflict.Message, StringComparison.Ordinal);
        Assert.Contains("tcpFallback=false", fallbackConflict.Message, StringComparison.Ordinal);

        ServerConfig nonStreamCore = config with { QuicStream = config.QuicStream! with { Profile = QuicStreamProfile.TlsTcpV1 } };
        ServerHostCreateResult created = await ServerHost.CreateAsync(nonStreamCore, options);
        Assert.False(created.Succeeded);
        Assert.Contains(created.Diagnostics, item => item.Code == HostErrorCodes.FastTcpRawOptionsInvalid);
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
