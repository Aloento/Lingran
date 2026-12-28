using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Exit.Hosting;
using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.ServerHost;
using ServerHostApp = TsubasaSharp.V1.ServerHost.ServerHost;

namespace TsubasaSharp.V1.EndToEnd.Tests;

/// <summary>
/// The real TLS 1.3 ServerHost side used by the compiled CLI child-process tests. It owns no
/// ClientHost and uses no test-only carrier: the CLI process, through its real HTTP/2 composer,
/// must connect to this server. Only the TCP exit connector maps the documentation destination
/// to the loopback echo upstream, as in the in-process end-to-end harness.
/// </summary>
internal sealed class CliEndToEndServer : IAsyncDisposable
{
    private int _disposed;

    private CliEndToEndServer(
        ServerHostApp server,
        LoopbackEchoServer upstream,
        MutableTcpExitAuthorizer authorizer,
        ObservingTcpExitConnector connector,
        X509Certificate2 trustRoot,
        string token)
    {
        Server = server;
        Upstream = upstream;
        Authorizer = authorizer;
        Connector = connector;
        TrustRoot = trustRoot;
        Token = token;
    }

    public ServerHostApp Server { get; }
    public LoopbackEchoServer Upstream { get; }
    public MutableTcpExitAuthorizer Authorizer { get; }
    public ObservingTcpExitConnector Connector { get; }
    public X509Certificate2 TrustRoot { get; }
    public string Token { get; }
    public int ServerPort => Server.BoundPort;
    public int UpstreamPort => Upstream.Port;

    public static async Task<CliEndToEndServer> StartAsync(CancellationToken cancellationToken = default)
    {
        LoopbackEchoServer? upstream = null;
        ServerHostApp? server = null;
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
                       .IssueAsync("synthetic-cli-exit-e2e", cancellationToken: cancellationToken).ConfigureAwait(false))
            {
                token = issued.RevealSecret();
            }

            int upstreamPort = upstream.Port;
            var authorizer = new MutableTcpExitAuthorizer();
            authorizer.SetPolicy(context =>
                context.Request.DestinationAddress.Equals(TcpExitEndToEndHost.RoutedDestination)
                && context.Request.DestinationPort == upstreamPort);
            var connector = new ObservingTcpExitConnector(
                new LoopbackMappedTcpExitConnector(TcpExitEndToEndHost.RoutedDestination, new SocketTcpExitConnector()));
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
                        LaneOptions = new HttpLaneServerOptions
                        {
                            Path = TcpExitEndToEndHost.LanePath,
                            RequireHttps = true,
                        },
                    },
                },
                cancellationToken).ConfigureAwait(false);
            if (!created.Succeeded || created.Host is null)
            {
                throw new InvalidOperationException("Cannot create loopback ServerHost: "
                    + string.Join(" | ", created.Diagnostics.Select(diagnostic => diagnostic.ToString())));
            }
            server = created.Host;
            await server.StartAsync(cancellationToken).ConfigureAwait(false);

            var result = new CliEndToEndServer(server, upstream, authorizer, connector, trustRoot, token);
            server = null;
            upstream = null;
            trustRoot = null;
            return result;
        }
        catch
        {
            if (server is not null)
            {
                try { await server.StopAsync().ConfigureAwait(false); } catch { }
                try { await server.DisposeAsync().ConfigureAwait(false); } catch { }
            }
            if (upstream is not null)
                await upstream.DisposeAsync().ConfigureAwait(false);
            trustRoot?.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        try
        {
            await Server.StopAsync().ConfigureAwait(false);
        }
        finally
        {
            try
            {
                await Server.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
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
              "cover": { "mode": "welcome", "welcome": { "brandName": "Synthetic CLI exit e2e" } }
            }
            """;
        ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(json);
        if (!parsed.IsValid)
            throw new InvalidOperationException("Invalid synthetic server configuration: " + string.Join(" | ", parsed.Diagnostics.Select(d => d.ToString())));
        return parsed.GetDocumentOrThrow();
    }
}
