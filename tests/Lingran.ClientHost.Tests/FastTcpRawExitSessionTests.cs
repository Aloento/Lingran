using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;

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
    public async Task RawExitSession_ConfiguresFromClientHostBootstrap_OpensTwoTls13Ts1qFlowsWithFreshTokens()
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

    private sealed class PkiHolder(X509Certificate2 root, X509Certificate2 leaf) : IDisposable
    {
        public X509Certificate2 Root => root;
        public X509Certificate2 Leaf => leaf;
        public void Dispose() { root.Dispose(); leaf.Dispose(); }
    }

    private static PkiHolder CreatePkiHolder((X509Certificate2 Root, X509Certificate2 Leaf) pki) => new(pki.Root, pki.Leaf);
}
