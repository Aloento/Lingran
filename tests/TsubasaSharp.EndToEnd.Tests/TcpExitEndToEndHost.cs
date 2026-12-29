using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.TS1;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.ClientHost.Http2;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.Exit;
using TsubasaSharp.Exit.Hosting;
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.Policy;
using TsubasaSharp.ServerHost;
using TsubasaSharp.Session;
using ClientHostApp = TsubasaSharp.ClientHost.ClientHost;
using ServerHostApp = TsubasaSharp.ServerHost.ServerHost;
using ExitSelectorKind = TsubasaSharp.Config.ExitSelectorKind;

namespace TsubasaSharp.EndToEnd.Tests;

/// <summary>
/// Composes only production host entry points: ServerHost with a TLS 1.3 HTTP lane, the Exit hosting
/// adapter, and ClientHost's HTTP/2 composer. The test-owned pieces are the loopback TCP upstream,
/// synthetic credentials/certificate material, and a connector that redirects the documentation address
/// to that loopback upstream. The policy correctly refuses to route 127.0.0.0/8 to an exit.
/// </summary>
internal sealed class TcpExitEndToEndHost : IAsyncDisposable
{
    public const string NodeId = "edge-a";
    public const string PoolId = "primary";
    public const string LanePath = "/api/stream";
    public static readonly IPAddress RoutedDestination = IPAddress.Parse("203.0.113.10");

    private int _disposed;

    private TcpExitEndToEndHost(
        ServerHostApp server,
        ClientHostApp client,
        LoopbackEchoServer upstream,
        MutableTcpExitAuthorizer authorizer,
        ObservingTcpExitConnector connector,
        X509Certificate2 trustRoot)
    {
        Server = server;
        Client = client;
        Upstream = upstream;
        Authorizer = authorizer;
        Connector = connector;
        TrustRoot = trustRoot;
    }

    public ServerHostApp Server { get; }
    public ClientHostApp Client { get; }
    public LoopbackEchoServer Upstream { get; }
    public MutableTcpExitAuthorizer Authorizer { get; }
    public ObservingTcpExitConnector Connector { get; }
    public X509Certificate2 TrustRoot { get; }

    public int ProxyPort => Client.Status.LocalProxyEndPoint?.Port
        ?? throw new InvalidOperationException("The client host has no bound loopback proxy endpoint.");

    public int ServerPort => Server.BoundPort;
    public int UpstreamPort => Upstream.Port;

    public static async Task<TcpExitEndToEndHost> StartAsync(CancellationToken cancellationToken = default)
    {
        LoopbackEchoServer? upstream = null;
        ServerHostApp? server = null;
        ClientHostApp? client = null;
        ClientHostSecrets? secrets = null;
        X509Certificate2? trustRoot = null;

        try
        {
            upstream = new LoopbackEchoServer();
            upstream.Start();

            CertificateLoadResult certificateLoad;
            await using (SelfSignedCertificateSource generator = SelfSignedCertificateSource.Create(["localhost"]))
            {
                certificateLoad = await generator.LoadAsync(cancellationToken).ConfigureAwait(false);
            }
            if (!certificateLoad.Succeeded || certificateLoad.Certificate is null)
                throw new InvalidOperationException("Synthetic self-signed certificate generation failed: " + certificateLoad.Error);
            trustRoot = X509CertificateLoader.LoadCertificate(certificateLoad.Certificate.RawData);

            var bearerStore = new InMemoryBearerTokenStore();
            string token;
            using (IssuedBearerToken issued = await new BearerTokenService(bearerStore)
                       .IssueAsync("synthetic-exit-e2e", cancellationToken: cancellationToken).ConfigureAwait(false))
            {
                token = issued.RevealSecret();
            }

            int upstreamPort = upstream.Port;
            var authorizer = new MutableTcpExitAuthorizer();
            authorizer.SetPolicy(context =>
                context.Request.DestinationAddress.Equals(RoutedDestination)
                && context.Request.DestinationPort == upstreamPort);
            var connector = new ObservingTcpExitConnector(
                new LoopbackMappedTcpExitConnector(RoutedDestination, new SocketTcpExitConnector()));
            var exitHandler = new TcpExitHttpLaneSessionHandler(
                authorizer,
                connector,
                new TcpExitServiceOptions
                {
                    MaxConcurrentFlows = 8,
                    HeaderReadTimeout = TimeSpan.FromSeconds(5),
                    ConnectTimeout = TimeSpan.FromSeconds(5),
                    CleanupTimeout = TimeSpan.FromSeconds(2),
                    StreamBufferSize = 1024,
                    PollInterval = TimeSpan.FromMilliseconds(2),
                });

            ServerHostCreateResult created = await ServerHostApp.CreateAsync(
                CreateServerConfiguration(),
                new ServerHostOptions
                {
                    UseEphemeralPortsForTesting = true,
                    CertificateMaterialProvider = new FixedCertificateMaterialProvider(certificateLoad),
                    HttpLane = new ServerHostHttpLaneOptions
                    {
                        Handler = exitHandler.HandleAsync,
                        BearerTokenStore = bearerStore,
                        LaneOptions = new HttpLaneServerOptions { Path = LanePath, RequireHttps = true },
                    },
                },
                cancellationToken).ConfigureAwait(false);
            if (!created.Succeeded || created.Host is null)
                throw new InvalidOperationException("Cannot create loopback ServerHost: " + string.Join(" | ", created.Diagnostics.Select(diagnostic => diagnostic.ToString())));
            server = created.Host;
            await server.StartAsync(cancellationToken).ConfigureAwait(false);

            int serverPort = server.BoundPort;
            int proxyPort = ReserveLoopbackPort();
            var endpoint = new Uri("https://localhost:" + serverPort + "/", UriKind.Absolute);
            var node = new ClientHostNode(
                NodeId,
                "Synthetic local exit",
                endpoint,
                "localhost",
                new SecretReference(SecretReferenceKind.Environment, new SecretValue("synthetic_exit_e2e_token")));
            var pool = new ClientHostPool(PoolId, [NodeId], ExitSelectorKind.Auto, null);
            var plan = new ClientHostPlan(new IPEndPoint(IPAddress.Loopback, proxyPort), [node], [pool], PoolId, []);
            var resolver = new SingleTokenSecretResolver(token);
            ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
            if (!secretResult.IsValid)
                throw new InvalidOperationException("Cannot resolve synthetic client-host secrets: " + string.Join(" | ", secretResult.Diagnostics));

            secrets = secretResult.GetSecretsOrThrow();
            client = HttpLaneClientHostComposer.CreateHost(
                plan,
                CompilePolicy(),
                secrets,
                new HttpLaneClientHostOptions { LanePath = LanePath, TrustRoots = [trustRoot] },
                CreateHostOptions());
            secrets = null;
            await client.StartAsync(cancellationToken).ConfigureAwait(false);

            var result = new TcpExitEndToEndHost(server, client, upstream, authorizer, connector, trustRoot);
            server = null;
            client = null;
            upstream = null;
            trustRoot = null;
            return result;
        }
        catch
        {
            if (client is not null)
            {
                try { await client.DisposeAsync().ConfigureAwait(false); } catch { }
            }
            secrets?.Dispose();
            if (server is not null)
            {
                try { await server.StopAsync().ConfigureAwait(false); } catch { }
                try { await server.DisposeAsync().ConfigureAwait(false); } catch { }
            }
            if (upstream is not null) await upstream.DisposeAsync().ConfigureAwait(false);
            trustRoot?.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try
        {
            await Client.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            try
            {
                await Server.StopAsync().ConfigureAwait(false);
            }
            finally
            {
                await Server.DisposeAsync().ConfigureAwait(false);
                await Upstream.DisposeAsync().ConfigureAwait(false);
                TrustRoot.Dispose();
            }
        }
    }

    private static ServerConfig CreateServerConfiguration()
    {
        string json = """
            {
              "version": 1,
              "domains": ["localhost"],
              "listeners": [{ "id": "primary", "bind": "127.0.0.1", "port": 18443 }],
              "certificate": { "kind": "selfSigned", "acknowledgeRisk": true },
              "cover": { "mode": "welcome", "welcome": { "brandName": "Synthetic exit e2e" } }
            }
            """;
        ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(json);
        if (!parsed.IsValid)
            throw new InvalidOperationException("Invalid synthetic server configuration: " + string.Join(" | ", parsed.Diagnostics.Select(d => d.ToString())));
        return parsed.GetDocumentOrThrow();
    }

    private static ClientHostOptions CreateHostOptions() => new()
    {
        PolicyContext = new PolicyEvaluationContext
        {
            Health = new ExitHealthSnapshot(
            [
                new ExitObservation(NodeId, ExitHealth.Healthy, TimeSpan.FromMilliseconds(5), 1.0),
            ]),
        },
        RuntimeOptions = new ClientRuntimeOptions
        {
            TickIntervalMs = 10,
            NoProgressTimeoutMs = 60_000,
            ConnectTimeoutMs = 5_000,
            InitialBackoffMs = 100,
            MaxBackoffMs = 400,
            MaxConnectRounds = 3,
            StableConnectionMs = 600_000,
        },
        LegacyRuntimeOptions = new Ts1SessionRuntimeOptions
        {
            TickIntervalMs = 10,
            NoProgressTimeoutMs = 60_000,
            ConnectTimeoutMs = 5_000,
            InitialBackoffMs = 100,
            MaxBackoffMs = 400,
            MaxConnectRounds = 3,
            StableConnectionMs = 600_000,
            SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
        },
        FlowEstablishTimeout = TimeSpan.FromSeconds(10),
        RelayPollInterval = TimeSpan.FromMilliseconds(5),
        RelayBufferSize = 4096,
        MaxConnections = 8,
        MaxConnectionsPerSource = 8,
        HandshakeTimeout = TimeSpan.FromSeconds(10),
    };

    private static CompiledPolicySnapshot CompilePolicy()
    {
        var document = new PolicyDocument
        {
            Id = "exit-e2e-policy",
            Rules = [new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-primary"), "match-all")],
            ExitPools = [new ExitPoolDefinition(PoolId, [new ExitCandidateDefinition(NodeId)])],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", PoolId, ExitSelector.Auto())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        if (!compiled.Succeeded || compiled.Snapshot is null)
            throw new InvalidOperationException("Policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot;
    }

    private static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }
}
