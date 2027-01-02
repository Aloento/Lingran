using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.ClientHost.Tests;

public sealed class FastTcpRawExitSessionTests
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
            string json = $"{{\"token\":\"{issued.Ticket!.Token}\",\"expiresAt\":\"{issued.Ticket.ExpiresAt:O}\",\"targetPort\":{targetPort}}}";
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
        private int _connections;
        public int Connections => Volatile.Read(ref _connections);

        public ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _connections);
            return ValueTask.FromResult<IFastTcpCoverConnection>(new HoldingConnection(cancellationToken));
        }

        private sealed class HoldingConnection : IFastTcpCoverConnection
        {
            private readonly CancellationToken _lifetimeToken;
            public HoldingConnection(CancellationToken lifetimeToken) => _lifetimeToken = lifetimeToken;
            public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
                try { await Task.Delay(Timeout.InfiniteTimeSpan, linked.Token); } catch (OperationCanceledException) { }
                return 0;
            }
            public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private static (X509Certificate2 Root, X509Certificate2 Leaf) CreatePki()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Lingran Raw Exit Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(StreamCoreTlsProtocol.ServerAuthOid) }, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 issuedLeaf = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(1), serial);
        using X509Certificate2 leafWithKey = issuedLeaf.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        return (root, leaf);
    }

    private static async Task ReadExactAsync(StreamCoreTlsSession session, Memory<byte> destination, CancellationToken cancellationToken)
    {
        int got = 0;
        while (got < destination.Length)
        {
            int read = await session.ReadAsync(destination[got..], cancellationToken).ConfigureAwait(false);
            if (read <= 0) throw new IOException("The session ended before the requested bytes arrived.");
            got += read;
        }
    }

    private static async Task ServeEchoOnceAsync(FastTcpRawListener listener, StreamCoreTlsServerOptions serverTlsOptions, CancellationToken cancellationToken)
    {
        await using FastTcpRawTlsServerSession accepted = await listener.AcceptTlsAsync(serverTlsOptions, cancellationToken).ConfigureAwait(false);
        StreamCoreTlsSession session = accepted.Session;
        byte[] prefix = new byte[TcpExitProtocol.RequestPrefixLength];
        await ReadExactAsync(session, prefix, cancellationToken).ConfigureAwait(false);
        int addressLength = prefix[2] switch { 4 => 4, 6 => 16, _ => throw new InvalidDataException("bad address family") };
        byte[] rest = new byte[addressLength];
        await ReadExactAsync(session, rest, cancellationToken).ConfigureAwait(false);
        await session.WriteAsync(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), cancellationToken).ConfigureAwait(false);
        await session.FlushAsync(cancellationToken).ConfigureAwait(false);
        byte[] buffer = new byte[8192];
        try
        {
            while (true)
            {
                int read = await session.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read <= 0) break;
                await session.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                await session.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (IOException) { }
    }

    [Fact]
    public async Task RawExitSession_ConfiguresFromClientHostBootstrap_OpensTwoTls13AdmissionFlowsWithFreshTokens()
    {
        using var pki = CreatePkiHolder(CreatePki());
        var bearerStore = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(bearerStore);
        using IssuedBearerToken issued = await tokens.IssueAsync("raw-exit-host", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        var coverBackend = new HoldingCoverBackend();
        FastTcpAppearanceServerOptions serverAppearance = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerEndPoint, admissionKey, coverBackend, FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
        ProtocolConfig BuildProtocol(int symbolBytes) => new()
        {
            K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500, AdaptiveMaxBaseParityRows = 8,
            ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5,
        };
        ProtocolConfig serverProtocol = serverAppearance.CreateSessionProtocolConfig(BuildProtocol);
        var network = new InMemoryFastTcpPacketNetwork();
        await using var listener = new FastTcpRawListener(network.CreateDevice(ServerEndPoint.Address), serverAppearance,
            protocolConfig: serverProtocol);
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
        };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrapOptions, cts.Token);
        Assert.Equal(1, handler.Requests);
        Assert.Same(bootstrapOptions, context.BootstrapOptions);
        Assert.Equal(1, authority.OutstandingTokenCount);
        var rawOptions = new FastTcpRawExitOptions
        {
            NodeId = "node-raw",
            ServerName = "localhost",
            TrustRoots = [pki.Root],
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => network.CreateDevice(ClientAddress) },
            TlsBackend = StreamCoreTlsBackend.Portable,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
            ProtocolConfigFactory = BuildProtocol,
        };
        await using var rawExit = new FastTcpRawExitSession("node-raw", rawOptions);
        Assert.Equal(ClientCarrierKind.FastTcpRaw, rawExit.CarrierKind);
        Assert.Equal(ClientRuntimeState.Idle, rawExit.State);
        await rawExit.ConfigureFastTcpAsync(context, cts.Token);
        await rawExit.StartAsync(cts.Token);
        Assert.Equal(ClientRuntimeState.Connected, rawExit.State);
        Assert.Equal(ServerEndPoint, rawExit.ConnectedRemoteEndPoint);
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf,
            Authenticator = tokens,
            ProtocolConfig = serverProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
            TlsBackend = StreamCoreTlsBackend.Portable,
        };

        for (int flowIndex = 0; flowIndex < 2; flowIndex++)
        {
            Task serverTask = ServeEchoOnceAsync(listener, serverTlsOptions, cts.Token);
            IEntryTcpFlow flow = await rawExit.OpenTcpExitAsync(
                new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token);
            try
            {
                Assert.Equal(ClientRuntimeState.Connected, rawExit.State);
                byte[] message = Encoding.ASCII.GetBytes($"raw-exit-flow-{flowIndex}");
                await flow.WriteAsync(message, cts.Token);
                byte[] echoed = new byte[message.Length];
                int got = 0;
                while (got < echoed.Length)
                {
                    int read = await flow.ReadAsync(echoed.AsMemory(got), cts.Token);
                    if (read <= 0) throw new IOException("flow ended early");
                    got += read;
                }
                Assert.Equal(message, echoed);
            }
            finally
            {
                await flow.DisposeAsync();
            }
            await serverTask.WaitAsync(cts.Token);
        }

        Assert.Equal(2, handler.Requests);
        Assert.Equal(2, authority.RedeemedTokenCount);
        Assert.Equal(2, listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(2, listener.Appearance.AcceptedSessions);
        Assert.Equal(0, listener.Appearance.CoverBackendConnections);
        Assert.Equal(0, coverBackend.Connections);
        Assert.Equal(0, listener.Appearance.CoverResponses);
        await rawExit.CloseAsync();
        Assert.Equal(ClientRuntimeState.Closed, rawExit.State);
    }

    [Fact]
    public async Task RawExitSession_LossyWan_ConcurrentFlowsShareOneAdmittedTunnelSession_AndDisposeIndependently()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using SharedWanFixture fixture = await SharedWanFixture.CreateAsync(cts.Token);
        var authorizer = new CountingAllowAllAuthorizer();
        var connector = new EchoConnector();
        Task<TunnelSessionServer> accept = fixture.AcceptTunnelServerAsync(authorizer, connector, cts.Token);

        IEntryTcpFlow[] flows = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ =>
            fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token).AsTask())).WaitAsync(cts.Token);
        TunnelSessionServer server = await accept.WaitAsync(cts.Token);
        TunnelClientSession shared = Assert.IsType<TunnelClientSession>(fixture.Exit.SharedTunnelSessionForTesting);

        Assert.Equal(1, fixture.Handler.Requests);
        Assert.Equal(1, fixture.Authority.RedeemedTokenCount);
        Assert.Equal(1, fixture.Listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, fixture.Listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(1, fixture.Listener.Appearance.AcceptedSessions);
        TunnelServerSessionStats stats = server.GetStats();
        Assert.Equal(1L, stats.AcceptedSessions);
        Assert.Equal(1L, stats.ActiveSessions);
        Assert.Equal(4L, stats.FlowsOpened);
        Assert.Equal(4L, stats.ActiveFlows);
        Assert.Equal(4, authorizer.Calls);
        Assert.Equal(4, connector.Calls);
        Assert.Equal(4L, shared.FlowsOpened);
        Assert.Equal(4, shared.ActiveFlows);
        Assert.Equal(ClientRuntimeState.Connected, fixture.Exit.State);
        Assert.Equal(ServerEndPoint, fixture.Exit.ConnectedRemoteEndPoint);

        for (int index = 0; index < flows.Length; index++)
            await WriteAndReadEchoAsync(flows[index], CreatePayload(12 * 1024 + index * 317, index + 1), cts.Token);

        await flows[0].DisposeAsync();
        await WaitUntilAsync(() => server.GetStats().ActiveFlows == 3, cts.Token);
        await WriteAndReadEchoAsync(flows[1], Encoding.ASCII.GetBytes("shared-session-still-alive"), cts.Token);
        for (int index = 2; index < flows.Length; index++)
        {
            await flows[index].CompleteWritesAsync(cts.Token);
            Assert.Equal(0, await flows[index].ReadAsync(new byte[1], cts.Token));
        }
        for (int index = 1; index < flows.Length; index++) await flows[index].DisposeAsync();

        await WaitUntilAsync(() => server.GetStats().ActiveFlows == 0, cts.Token);
        Assert.Equal(1L, server.GetStats().AcceptedSessions);
        Assert.Equal(1L, server.GetStats().ActiveSessions);
        Assert.Equal(1, fixture.Listener.Appearance.AcceptedSessions);
        Assert.Equal(1, fixture.Handler.Requests);
        Assert.Equal(1, fixture.Authority.RedeemedTokenCount);
        Assert.Same(shared, fixture.Exit.SharedTunnelSessionForTesting);
        Assert.Equal(ClientRuntimeState.Connected, fixture.Exit.State);

        await fixture.Exit.CloseAsync();
        Assert.Equal(ClientRuntimeState.Closed, fixture.Exit.State);
        Assert.Equal(1, fixture.ClientDevice.DisposeCalls);
        Assert.Null(fixture.Exit.SharedTunnelSessionForTesting);
        await Assert.ThrowsAnyAsync<Exception>(async () =>
            await flows[1].WriteAsync(new byte[] { 1 }, cts.Token));
        EntryFlowDispatchException unavailable = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token));
        Assert.Equal(EntryFlowFailure.Unavailable, unavailable.Failure);
    }

    [Fact]
    public async Task RawExitSession_LossyWan_DisposingOneFlowKeepsOtherFlowsAndNewFlowsOnSameSession()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using SharedWanFixture fixture = await SharedWanFixture.CreateAsync(cts.Token);
        var authorizer = new CountingAllowAllAuthorizer();
        var connector = new EchoConnector();
        Task<TunnelSessionServer> accept = fixture.AcceptTunnelServerAsync(authorizer, connector, cts.Token);
        IEntryTcpFlow[] flows = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ =>
            fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token).AsTask())).WaitAsync(cts.Token);
        TunnelSessionServer server = await accept.WaitAsync(cts.Token);
        TunnelClientSession shared = Assert.IsType<TunnelClientSession>(fixture.Exit.SharedTunnelSessionForTesting);

        await WriteAndReadEchoAsync(flows[0], Encoding.ASCII.GetBytes("flow-zero"), cts.Token);
        await WriteAndReadEchoAsync(flows[1], Encoding.ASCII.GetBytes("flow-one"), cts.Token);
        await flows[0].DisposeAsync();
        await WaitUntilAsync(() => server.GetStats().ActiveFlows == 1, cts.Token);

        await WriteAndReadEchoAsync(flows[1], Encoding.ASCII.GetBytes("flow-one-after-flow-zero-dispose"), cts.Token);
        IEntryTcpFlow third = await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token);
        await WriteAndReadEchoAsync(third, Encoding.ASCII.GetBytes("third-flow-reuses-admitted-session"), cts.Token);

        Assert.Same(shared, fixture.Exit.SharedTunnelSessionForTesting);
        Assert.Equal(1, fixture.Handler.Requests);
        Assert.Equal(1, fixture.Authority.RedeemedTokenCount);
        Assert.Equal(1, fixture.Listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(1, fixture.Listener.Appearance.AcceptedSessions);
        TunnelServerSessionStats stats = server.GetStats();
        Assert.Equal(1L, stats.AcceptedSessions);
        Assert.Equal(1L, stats.ActiveSessions);
        Assert.Equal(3L, stats.FlowsOpened);
        Assert.Equal(2L, stats.ActiveFlows);
        Assert.Equal(3, connector.Calls);
        Assert.Equal(3, authorizer.Calls);
        Assert.Equal(3L, shared.FlowsOpened);

        await third.DisposeAsync();
        await flows[1].DisposeAsync();
        await WaitUntilAsync(() => server.GetStats().ActiveFlows == 0, cts.Token);
        Assert.Equal(1L, server.GetStats().ActiveSessions);
    }

    [Fact]
    public async Task RawExitSession_LossyWan_ExitDisposeCleansSharedSessionCarrierAndDevice()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using SharedWanFixture fixture = await SharedWanFixture.CreateAsync(cts.Token);
        var authorizer = new CountingAllowAllAuthorizer();
        var connector = new EchoConnector();
        Task<TunnelSessionServer> accept = fixture.AcceptTunnelServerAsync(authorizer, connector, cts.Token);
        IEntryTcpFlow[] flows = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ =>
            fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token).AsTask())).WaitAsync(cts.Token);
        _ = await accept.WaitAsync(cts.Token);
        TunnelClientSession shared = Assert.IsType<TunnelClientSession>(fixture.Exit.SharedTunnelSessionForTesting);

        await fixture.Exit.DisposeAsync();

        Assert.Equal(ClientRuntimeState.Closed, fixture.Exit.State);
        Assert.Equal(1, fixture.ClientDevice.DisposeCalls);
        Assert.Null(fixture.Exit.SharedTunnelSessionForTesting);
        Assert.True(shared.Mux is null);
        await Assert.ThrowsAnyAsync<Exception>(async () => await flows[0].WriteAsync(new byte[] { 1 }, cts.Token));
        await Assert.ThrowsAnyAsync<Exception>(async () => await flows[1].ReadAsync(new byte[1], cts.Token));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token));

        await fixture.Exit.DisposeAsync();
        await fixture.Exit.CloseAsync();
        Assert.Equal(1, fixture.ClientDevice.DisposeCalls);
        await flows[0].DisposeAsync();
        await flows[1].DisposeAsync();
    }

    [Fact]
    public async Task RawExitSession_LossyWan_ReplacesFailedSharedSessionOnceForNewConcurrentFlows_AndIsolatesOldFlows()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using SharedWanFixture fixture = await SharedWanFixture.CreateAsync(cts.Token);
        var firstAuthorizer = new CountingAllowAllAuthorizer();
        var firstConnector = new EchoConnector();
        Task<TunnelSessionServer> firstAccept = fixture.AcceptTunnelServerAsync(firstAuthorizer, firstConnector, cts.Token);
        IEntryTcpFlow[] oldFlows = await Task.WhenAll(Enumerable.Range(0, 2).Select(_ =>
            fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token).AsTask())).WaitAsync(cts.Token);
        _ = await firstAccept.WaitAsync(cts.Token);
        TunnelClientSession firstSession = Assert.IsType<TunnelClientSession>(fixture.Exit.SharedTunnelSessionForTesting);
        await WriteAndReadEchoAsync(oldFlows[0], Encoding.ASCII.GetBytes("old-session-flow-zero"), cts.Token);
        await WriteAndReadEchoAsync(oldFlows[1], Encoding.ASCII.GetBytes("old-session-flow-one"), cts.Token);

        // Simulate the shared admitted session failing; its existing flows must fail independently of a replacement.
        await firstSession.DisposeAsync();
        await Assert.ThrowsAnyAsync<Exception>(async () => await oldFlows[0].WriteAsync(new byte[] { 1 }, cts.Token));
        await Assert.ThrowsAnyAsync<Exception>(async () => await oldFlows[1].ReadAsync(new byte[1], cts.Token));

        var secondAuthorizer = new CountingAllowAllAuthorizer();
        var secondConnector = new EchoConnector();
        Task<TunnelSessionServer> secondAccept = fixture.AcceptTunnelServerAsync(secondAuthorizer, secondConnector, cts.Token);
        IEntryTcpFlow[] newFlows = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ =>
            fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token).AsTask())).WaitAsync(cts.Token);
        TunnelSessionServer secondServer = await secondAccept.WaitAsync(cts.Token);
        TunnelClientSession secondSession = Assert.IsType<TunnelClientSession>(fixture.Exit.SharedTunnelSessionForTesting);

        Assert.NotSame(firstSession, secondSession);
        Assert.Equal(2, fixture.Handler.Requests);
        Assert.Equal(2, fixture.Authority.RedeemedTokenCount);
        Assert.Equal(2, fixture.Listener.Appearance.BootstrapTokensAccepted);
        Assert.Equal(0, fixture.Listener.Appearance.BootstrapTokenRejections);
        Assert.Equal(2, fixture.Listener.Appearance.AcceptedSessions);
        TunnelServerSessionStats stats = secondServer.GetStats();
        Assert.Equal(1L, stats.AcceptedSessions);
        Assert.Equal(1L, stats.ActiveSessions);
        Assert.Equal(4L, stats.FlowsOpened);
        Assert.Equal(4L, stats.ActiveFlows);
        Assert.Equal(4, secondAuthorizer.Calls);
        Assert.Equal(4, secondConnector.Calls);
        Assert.Equal(4L, secondSession.FlowsOpened);
        Assert.Equal(ClientRuntimeState.Connected, fixture.Exit.State);

        for (int index = 0; index < newFlows.Length; index++)
            await WriteAndReadEchoAsync(newFlows[index], CreatePayload(8 * 1024 + index * 211, index + 7), cts.Token);
        foreach (IEntryTcpFlow newFlow in newFlows) await newFlow.DisposeAsync();
        await WaitUntilAsync(() => secondServer.GetStats().ActiveFlows == 0, cts.Token);
        await oldFlows[0].DisposeAsync();
        await oldFlows[1].DisposeAsync();
    }

    [Fact]
    public async Task RawExitSession_LossyWan_DeniedFlowKeepsSharedSessionAndMapsDenied()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using SharedWanFixture fixture = await SharedWanFixture.CreateAsync(cts.Token);
        var authorizer = new CountingAllowAllAuthorizer(context => context.Request.DestinationPort == 8080);
        var connector = new EchoConnector();
        Task<TunnelSessionServer> accept = fixture.AcceptTunnelServerAsync(authorizer, connector, cts.Token);
        IEntryTcpFlow allowed = await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token);
        TunnelSessionServer server = await accept.WaitAsync(cts.Token);
        TunnelClientSession shared = Assert.IsType<TunnelClientSession>(fixture.Exit.SharedTunnelSessionForTesting);
        await WriteAndReadEchoAsync(allowed, Encoding.ASCII.GetBytes("allowed-before-denied-flow"), cts.Token);

        EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8081), cts.Token));

        Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
        Assert.Same(shared, fixture.Exit.SharedTunnelSessionForTesting);
        Assert.Equal(ClientRuntimeState.Connected, fixture.Exit.State);
        Assert.Equal(1, fixture.Handler.Requests);
        Assert.Equal(1, fixture.Authority.RedeemedTokenCount);
        Assert.Equal(1, fixture.Listener.Appearance.AcceptedSessions);
        TunnelServerSessionStats stats = server.GetStats();
        Assert.Equal(1L, stats.AcceptedSessions);
        Assert.Equal(1L, stats.ActiveSessions);
        Assert.Equal(1L, stats.FlowsOpened);
        Assert.Equal(1L, stats.FlowsRefused);
        Assert.Equal(1L, stats.ActiveFlows);

        IEntryTcpFlow allowedAfterDenial = await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token);
        await WriteAndReadEchoAsync(allowed, Encoding.ASCII.GetBytes("old-flow-still-alive"), cts.Token);
        await WriteAndReadEchoAsync(allowedAfterDenial, Encoding.ASCII.GetBytes("new-flow-on-same-session"), cts.Token);
        Assert.Same(shared, fixture.Exit.SharedTunnelSessionForTesting);
        Assert.Equal(1, fixture.Handler.Requests);
        Assert.Equal(1, fixture.Authority.RedeemedTokenCount);
        Assert.Equal(1L, shared.FlowsRejected);
        Assert.Equal(2L, server.GetStats().FlowsOpened);
        Assert.Equal(3, authorizer.Calls);
        Assert.Equal(2, connector.Calls);
        await allowed.DisposeAsync();
        await allowedAfterDenial.DisposeAsync();
        await WaitUntilAsync(() => server.GetStats().ActiveFlows == 0, cts.Token);
        Assert.Equal(1L, server.GetStats().ActiveSessions);
    }

    [Fact]
    public async Task RawExitSession_LossyWan_AdmissionRejectionFailsClosedAsDenied()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using SharedWanFixture fixture = await SharedWanFixture.CreateAsync(cts.Token, wrongClientBearer: true);
        Task rejectedAccept = fixture.Listener.AcceptTlsAsync(fixture.ServerTlsOptions, cts.Token);

        EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token));

        Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, Assert.IsType<StreamCoreTlsException>(denied.InnerException).Kind);
        Assert.Equal(ClientRuntimeState.Faulted, fixture.Exit.State);
        Assert.Null(fixture.Exit.SharedTunnelSessionForTesting);
        try { await rejectedAccept.WaitAsync(cts.Token); } catch (Exception) { }
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await fixture.Exit.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), cts.Token));
        Assert.Equal(1, fixture.Handler.Requests);
    }

    [Fact]
    public async Task RawExitSession_StartFailsClosedWithoutConfigure_AndValidateRejectsBadOptions()
    {
        Assert.Throws<ArgumentException>(() => new FastTcpRawExitSession("node-raw", new FastTcpRawExitOptions
        {
            NodeId = "node-raw", ServerName = "localhost",
        }));
        using var pki = CreatePkiHolder(CreatePki());
        Assert.Throws<ArgumentException>(() => new FastTcpRawExitSession("other-node", new FastTcpRawExitOptions
        {
            NodeId = "node-raw", ServerName = "localhost", TrustRoots = [pki.Root],
        }));
        await using var exit = new FastTcpRawExitSession("node-raw", new FastTcpRawExitOptions
        {
            NodeId = "node-raw", ServerName = "localhost", TrustRoots = [pki.Root],
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => throw new InvalidOperationException("must not open") },
        });
        await exit.StartAsync();
        Assert.Equal(ClientRuntimeState.Unavailable, exit.State);
    }

    [Fact]
    public void RawProtocolProfile_DefaultPreservesLegacyDefaults_AndLossyWanAppliesOptInOverlay()
    {
        ProtocolConfig defaults = FastTcpRawExitSession.CreateRawProtocol(1408, 1500, FastTcpRawProtocolProfile.Default);
        Assert.Equal(RateControlMode.Fate, defaults.RateControlMode);
        Assert.Equal(50.0, defaults.InitialRateMbps);
        Assert.Equal(3, defaults.AdaptiveMidLossMaxBaseRows);
        Assert.Equal(0.30, defaults.AdaptiveBlockFailureTarget);
        Assert.Equal(0.02, defaults.AdaptiveInitialLossEstimate);
        Assert.Equal(0.20, defaults.AdaptiveLossEwmaAlpha);
        Assert.False(defaults.AdaptivePartialBlockParityScaling);
        Assert.False(defaults.AdaptiveParitySuppressCongestionExpansion);
        Assert.Equal(0.0, defaults.BbrStartupRateGuardMbps);
        Assert.False(defaults.BbrIgnoreCongestedLossBaseline);
        Assert.Equal(64, defaults.K);
        Assert.Equal(1408, defaults.SymbolBytes);
        Assert.Equal(1500, defaults.MtuBytes);
        Assert.Equal(4, defaults.BaseRowsForLoss(0.05));
        defaults.Validate();

        ProtocolConfig lossy = FastTcpRawExitSession.CreateRawProtocol(1408, 1500, FastTcpRawProtocolProfile.LossyWan);
        Assert.Equal(RateControlMode.Bbr, lossy.RateControlMode);
        Assert.Equal(100.0, lossy.InitialRateMbps);
        Assert.Equal(20, lossy.AdaptiveMidLossMaxBaseRows);
        Assert.Equal(0.02, lossy.AdaptiveBlockFailureTarget);
        Assert.Equal(0.05, lossy.AdaptiveInitialLossEstimate);
        Assert.Equal(0.10, lossy.AdaptiveLossEwmaAlpha);
        Assert.True(lossy.AdaptivePartialBlockParityScaling);
        Assert.False(lossy.AdaptiveParitySuppressCongestionExpansion);
        Assert.Equal(0.0, lossy.BbrStartupRateGuardMbps);
        Assert.True(lossy.BbrIgnoreCongestedLossBaseline);
        Assert.Equal(8, lossy.BaseRowsForLoss(0.05));
        lossy.Validate();

        int calls = 0;
        ProtocolConfig custom = FastTcpRawExitSession.CreateRawProtocol(1408, 1500, FastTcpRawProtocolProfile.Default, symbol =>
        {
            calls++;
            return new ProtocolConfig { K = 16, SymbolBytes = symbol, MtuBytes = 1500 };
        });
        Assert.Equal(1, calls);
        Assert.Equal(16, custom.K);
        Assert.Throws<ArgumentException>(() => FastTcpRawExitSession.CreateRawProtocol(1408, 1500, FastTcpRawProtocolProfile.LossyWan,
            symbol => new ProtocolConfig { SymbolBytes = symbol }));

        Assert.Throws<ArgumentException>(() => new FastTcpRawExitSession("node-raw", new FastTcpRawExitOptions
        {
            NodeId = "node-raw", ServerName = "localhost", TrustRoots = [],
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => throw new InvalidOperationException("must not open") },
            ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
            ProtocolConfigFactory = symbol => new ProtocolConfig { SymbolBytes = symbol },
        }));
    }

    private static byte[] CreatePayload(int length, int seed)
        => Enumerable.Range(0, length).Select(offset => (byte)((offset * 31 + seed * 53) & 0x7f)).ToArray();

    private static async Task<byte[]> ReadFlowExactAsync(IEntryTcpFlow flow, int length, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[length];
        int got = 0;
        while (got < length)
        {
            int read = await flow.ReadAsync(buffer.AsMemory(got), cancellationToken).ConfigureAwait(false);
            if (read <= 0) throw new IOException("The shared tunnel flow ended before the requested bytes arrived.");
            got += read;
        }
        return buffer;
    }

    private static async Task WriteAndReadEchoAsync(IEntryTcpFlow flow, byte[] payload, CancellationToken cancellationToken)
    {
        await flow.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        byte[] echoed = await ReadFlowExactAsync(flow, payload.Length, cancellationToken).ConfigureAwait(false);
        Assert.Equal(payload, echoed);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        long deadline = Environment.TickCount64 + 5000;
        while (!condition())
        {
            if (Environment.TickCount64 >= deadline) throw new TimeoutException("The expected shared tunnel state did not arrive in time.");
            await Task.Delay(20, cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class CountingAllowAllAuthorizer(Func<TcpExitAuthorizationContext, bool>? allow = null) : ITcpExitAuthorizer
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(allow?.Invoke(context) ?? true);
        }
    }

    private sealed class EchoConnector : ITcpExitConnector
    {
        private int _connects;
        public int Calls => Volatile.Read(ref _connects);

        public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _connects);
            return ValueTask.FromResult<ITcpExitConnection>(new EchoConnection());
        }

        private sealed class EchoConnection : ITcpExitConnection
        {
            private readonly Channel<byte[]> _echo = Channel.CreateUnbounded<byte[]>();
            private byte[]? _current;
            private int _offset;

            public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                if (_current is not null)
                {
                    int available = _current.Length - _offset;
                    int count = Math.Min(buffer.Length, available);
                    _current.AsSpan(_offset, count).CopyTo(buffer.Span);
                    _offset += count;
                    if (_offset == _current.Length) _current = null;
                    return count;
                }
                while (await _echo.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    if (!_echo.Reader.TryRead(out byte[]? chunk) || chunk.Length == 0) continue;
                    int count = Math.Min(buffer.Length, chunk.Length);
                    chunk.AsSpan(0, count).CopyTo(buffer.Span);
                    if (count == chunk.Length)
                    {
                        _current = null;
                    }
                    else
                    {
                        _current = chunk;
                        _offset = count;
                    }
                    return count;
                }
                return 0;
            }

            public ValueTask<int> WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!_echo.Writer.TryWrite(buffer.ToArray())) throw new IOException("The echo connection is closed.");
                return ValueTask.FromResult(buffer.Length);
            }

            public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
            {
                _echo.Writer.TryComplete();
                return ValueTask.CompletedTask;
            }

            public ValueTask DisposeAsync()
            {
                _echo.Writer.TryComplete();
                return ValueTask.CompletedTask;
            }
        }
    }

    private sealed class TrackingPacketDevice(IFastTcpPacketDevice inner) : IFastTcpPacketDevice
    {
        private int _disposeCalls;
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);

        public ValueTask<int> ReceiveBatchAsync(FastTcpRawPacket[] destination, CancellationToken cancellationToken = default)
            => inner.ReceiveBatchAsync(destination, cancellationToken);

        public ValueTask SendBatchAsync(ReadOnlyMemory<FastTcpRawPacket> packets, CancellationToken cancellationToken = default)
            => inner.SendBatchAsync(packets, cancellationToken);

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Increment(ref _disposeCalls) == 1) return inner.DisposeAsync();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class SharedWanFixture : IAsyncDisposable
    {
        private readonly List<TunnelSessionServer> _servers = [];
        public required PkiHolder Pki { get; init; }
        public required IssueBootstrapHandler Handler { get; init; }
        public required FastTcpBootstrapTokenAuthority Authority { get; init; }
        public required IssuedBearerToken Issued { get; init; }
        public IssuedBearerToken? OtherIssued { get; init; }
        public required FastTcpRawListener Listener { get; init; }
        public required TrackingPacketDevice ClientDevice { get; init; }
        public required FastTcpRawExitSession Exit { get; init; }
        public required StreamCoreTlsServerOptions ServerTlsOptions { get; init; }

        public static async Task<SharedWanFixture> CreateAsync(CancellationToken cancellationToken, bool wrongClientBearer = false)
        {
            PkiHolder pki = CreatePkiHolder(CreatePki());
            var bearerStore = new InMemoryBearerTokenStore();
            var tokens = new BearerTokenService(bearerStore);
            IssuedBearerToken issued = await tokens.IssueAsync("raw-exit-host", TimeSpan.FromMinutes(10));
            string bearer = issued.RevealSecret();
            IssuedBearerToken? otherIssued = null;
            if (wrongClientBearer)
            {
                var otherTokens = new BearerTokenService(new InMemoryBearerTokenStore());
                otherIssued = await otherTokens.IssueAsync("raw-exit-host-wrong", TimeSpan.FromMinutes(10));
                bearer = otherIssued.RevealSecret();
            }
            byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
            var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
            var coverBackend = new HoldingCoverBackend();
            FastTcpAppearanceServerOptions serverAppearance = FastTcpAppearancePublicProfile.CreateServerOptions(
                ServerEndPoint, admissionKey, coverBackend, FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
            ProtocolConfig serverProtocol = serverAppearance.CreateSessionProtocolConfig(symbolBytes =>
                FastTcpRawExitSession.CreateRawProtocol(symbolBytes, serverAppearance.MtuBytes, FastTcpRawProtocolProfile.LossyWan));
            var network = new InMemoryFastTcpPacketNetwork();
            var clientDevice = new TrackingPacketDevice(network.CreateDevice(ClientAddress));
            var listener = new FastTcpRawListener(network.CreateDevice(ServerEndPoint.Address), serverAppearance,
                protocolConfig: serverProtocol);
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
            FastTcpRawExitSession? exit = null;
            try
            {
                ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrapOptions, cancellationToken).ConfigureAwait(false);
                var rawOptions = new FastTcpRawExitOptions
                {
                    NodeId = "node-raw",
                    ServerName = "localhost",
                    TrustRoots = [pki.Root],
                    Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => clientDevice },
                    TlsBackend = StreamCoreTlsBackend.Portable,
                    HandshakeTimeout = TimeSpan.FromSeconds(10),
                    AdmissionTimeout = TimeSpan.FromSeconds(10),
                    ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
                };
                exit = new FastTcpRawExitSession("node-raw", rawOptions);
                await exit.ConfigureFastTcpAsync(context, cancellationToken).ConfigureAwait(false);
                await exit.StartAsync(cancellationToken).ConfigureAwait(false);
                if (exit.State != ClientRuntimeState.Connected)
                    throw new InvalidOperationException("The lossyWan raw exit did not reach the connected state.");
                var serverTlsOptions = new StreamCoreTlsServerOptions
                {
                    ServerCertificate = pki.Leaf,
                    Authenticator = tokens,
                    ProtocolConfig = serverProtocol,
                    HandshakeTimeout = TimeSpan.FromSeconds(10),
                    AdmissionTimeout = TimeSpan.FromSeconds(10),
                    TlsBackend = StreamCoreTlsBackend.Portable,
                };
                return new SharedWanFixture
                {
                    Pki = pki,
                    Handler = handler,
                    Authority = authority,
                    Issued = issued,
                    OtherIssued = otherIssued,
                    Listener = listener,
                    ClientDevice = clientDevice,
                    Exit = exit,
                    ServerTlsOptions = serverTlsOptions,
                };
            }
            catch
            {
                if (exit is not null) { try { await exit.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
                try { await listener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                issued.Dispose();
                otherIssued?.Dispose();
                pki.Dispose();
                throw;
            }
        }

        public async Task<TunnelSessionServer> AcceptTunnelServerAsync(ITcpExitAuthorizer authorizer, ITcpExitConnector connector, CancellationToken cancellationToken)
        {
            FastTcpRawTlsServerSession accepted = await Listener.AcceptTlsAsync(ServerTlsOptions, cancellationToken).ConfigureAwait(false);
            var server = new TunnelSessionServer(new TunnelEstablishedServerOptions
            {
                Authorizer = authorizer,
                Connector = connector,
                MuxOptions = TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(),
                MaxConcurrentSessions = 4,
                MaxConcurrentFlows = 32,
                RelayBufferSize = 4096,
                ConnectTimeout = TimeSpan.FromSeconds(5),
            });
            if (!server.TryStartAdmittedSession(accepted.Session))
            {
                try { await server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                try { await accepted.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                throw new InvalidOperationException("The shared tunnel server refused the admitted session.");
            }
            _servers.Add(server);
            return server;
        }

        public async ValueTask DisposeAsync()
        {
            try { await Exit.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            foreach (TunnelSessionServer server in _servers)
            {
                try { await server.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await Listener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            try { Issued.Dispose(); } catch (Exception) { }
            try { OtherIssued?.Dispose(); } catch (Exception) { }
            try { Pki.Dispose(); } catch (Exception) { }
        }
    }

    private sealed class PkiHolder(X509Certificate2 root, X509Certificate2 leaf) : IDisposable
    {
        public X509Certificate2 Root => root;
        public X509Certificate2 Leaf => leaf;
        public void Dispose() { root.Dispose(); leaf.Dispose(); }
    }

    private static PkiHolder CreatePkiHolder((X509Certificate2 Root, X509Certificate2 Leaf) pki) => new(pki.Root, pki.Leaf);
}
