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
/// must connect to this server. Only the TCP and UDP exit connectors map numeric documentation
/// destinations to loopback echo upstreams, as in the in-process end-to-end harness.
/// </summary>
internal sealed class CliEndToEndServer : IAsyncDisposable
{
    private int _disposed;

    private CliEndToEndServer(
        ServerHostApp server,
        LoopbackEchoServer upstream,
        MutableTcpExitAuthorizer authorizer,
        ObservingTcpExitConnector connector,
        MutableUdpExitAuthorizer udpAuthorizer,
        ObservingUdpExitConnector udpConnector,
        CliUdpEchoServer udpEchoV4,
        CliUdpEchoServer? udpEchoV6,
        X509Certificate2 trustRoot,
        string token)
    {
        Server = server;
        Upstream = upstream;
        Authorizer = authorizer;
        Connector = connector;
        UdpAuthorizer = udpAuthorizer;
        UdpConnector = udpConnector;
        UdpEchoV4 = udpEchoV4;
        UdpEchoV6 = udpEchoV6;
        TrustRoot = trustRoot;
        Token = token;
    }

    public ServerHostApp Server { get; }
    public LoopbackEchoServer Upstream { get; }
    public MutableTcpExitAuthorizer Authorizer { get; }
    public ObservingTcpExitConnector Connector { get; }
    public MutableUdpExitAuthorizer UdpAuthorizer { get; }
    public ObservingUdpExitConnector UdpConnector { get; }
    public CliUdpEchoServer UdpEchoV4 { get; }
    public CliUdpEchoServer? UdpEchoV6 { get; }
    public X509Certificate2 TrustRoot { get; }
    public string Token { get; }
    public int ServerPort => Server.BoundPort;
    public int UpstreamPort => Upstream.Port;
    public int H3Port => Server.BoundH3Port
        ?? throw new InvalidOperationException("This loopback server did not bind an HTTP/3 UDP port.");

    public static async Task<CliEndToEndServer> StartAsync(CancellationToken cancellationToken = default)
        => await StartCoreAsync(h3EdgeExecutablePath: null, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Starts the same real loopback ServerHost with its opt-in HTTP/3 sidecar (no HTTP lane).
    /// The caller supplies the externally built h3-edge executable path; the test environment
    /// gate is enforced by <see cref="H3CliEndToEndFactAttribute"/>.
    /// </summary>
    public static async Task<CliEndToEndServer> StartH3Async(
        string h3EdgeExecutablePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(h3EdgeExecutablePath);
        return await StartCoreAsync(h3EdgeExecutablePath, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<CliEndToEndServer> StartCoreAsync(
        string? h3EdgeExecutablePath,
        CancellationToken cancellationToken)
    {
        LoopbackEchoServer? upstream = null;
        CliUdpEchoServer? udpEchoV4 = null;
        CliUdpEchoServer? udpEchoV6 = null;
        ServerHostApp? server = null;
        X509Certificate2? trustRoot = null;
        try
        {
            upstream = new LoopbackEchoServer();
            upstream.Start();
            udpEchoV4 = CliUdpEchoServer.Start(IPAddress.Loopback);
            if (Socket.OSSupportsIPv6)
            {
                try
                {
                    udpEchoV6 = CliUdpEchoServer.Start(IPAddress.IPv6Loopback);
                }
                catch (SocketException exception) when (exception.SocketErrorCode is
                    SocketError.AddressFamilyNotSupported or SocketError.ProtocolNotSupported or SocketError.AddressNotAvailable)
                {
                    // The IPv4 echo remains available on hosts without usable IPv6 loopback support.
                }
            }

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
            var udpAuthorizer = new MutableUdpExitAuthorizer();
            int udpEchoV4Port = udpEchoV4.Port;
            int? udpEchoV6Port = udpEchoV6?.Port;
            udpAuthorizer.SetPolicy(context =>
                (context.Request.DestinationAddress.Equals(CliUdpTargets.Ipv4)
                    && context.Request.DestinationPort == udpEchoV4Port)
                || (udpEchoV6Port is int ipv6Port
                    && context.Request.DestinationAddress.Equals(CliUdpTargets.Ipv6)
                    && context.Request.DestinationPort == ipv6Port));
            var udpConnector = new ObservingUdpExitConnector(new SocketUdpExitConnector())
            {
                MapRequest = request => new UdpExitRequest(
                    request.DestinationAddress.Equals(CliUdpTargets.Ipv6) ? IPAddress.IPv6Loopback : IPAddress.Loopback,
                    request.DestinationPort),
            };
            var exitHandler = new TcpUdpExitHttpLaneSessionHandler(
                authorizer,
                connector,
                udpAuthorizer,
                udpConnector,
                new TcpExitServiceOptions
                {
                    MaxConcurrentFlows = 8,
                    HeaderReadTimeout = TimeSpan.FromSeconds(5),
                    ConnectTimeout = TimeSpan.FromSeconds(5),
                    CleanupTimeout = TimeSpan.FromSeconds(2),
                    StreamBufferSize = 1024,
                    PollInterval = TimeSpan.FromMilliseconds(2),
                },
                new UdpExitServiceOptions
                {
                    MaxConcurrentFlows = 8,
                    OpenTimeout = TimeSpan.FromSeconds(5),
                    AuthorizationTimeout = TimeSpan.FromSeconds(5),
                    ConnectTimeout = TimeSpan.FromSeconds(5),
                    IdleTimeout = TimeSpan.FromSeconds(30),
                    MaxFlowLifetime = TimeSpan.FromSeconds(30),
                    CleanupTimeout = TimeSpan.FromSeconds(2),
                    PollInterval = TimeSpan.FromMilliseconds(2),
                });

            ServerHostOptions hostOptions = new()
            {
                UseEphemeralPortsForTesting = true,
                CertificateMaterialProvider = new FixedCertificateMaterialProvider(certificateLoad),
                HttpLane = h3EdgeExecutablePath is null
                    ? new ServerHostHttpLaneOptions
                      {
                          Handler = exitHandler.HandleAsync,
                          BearerTokenStore = bearerStore,
                          LaneOptions = new HttpLaneServerOptions
                          {
                              Path = TcpExitEndToEndHost.LanePath,
                              RequireHttps = true,
                          },
                      }
                    : null,
                H3 = h3EdgeExecutablePath is null
                    ? null
                    : new ServerHostH3Options
                      {
                          EdgeExecutablePath = h3EdgeExecutablePath,
                          ListenerId = "primary",
                          Handler = (session, _, cancellationToken) => exitHandler.RunAsync(session, cancellationToken),
                          BearerTokenStore = bearerStore,
                          RevalidateInterval = TimeSpan.FromMilliseconds(100),
                      },
            };

            ServerHostCreateResult created = await ServerHostApp.CreateAsync(
                CreateServerConfiguration(),
                hostOptions,
                cancellationToken).ConfigureAwait(false);
            if (!created.Succeeded || created.Host is null)
            {
                throw new InvalidOperationException("Cannot create loopback ServerHost: "
                    + string.Join(" | ", created.Diagnostics.Select(diagnostic => diagnostic.ToString())));
            }
            server = created.Host;
            await server.StartAsync(cancellationToken).ConfigureAwait(false);
            if (h3EdgeExecutablePath is not null && (!server.H3Enabled || server.BoundH3Port is null))
                throw new InvalidOperationException("The loopback ServerHost did not enable its HTTP/3 sidecar.");

            var result = new CliEndToEndServer(
                server, upstream, authorizer, connector, udpAuthorizer, udpConnector,
                udpEchoV4, udpEchoV6, trustRoot, token);
            server = null;
            upstream = null;
            udpEchoV4 = null;
            udpEchoV6 = null;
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
            if (udpEchoV4 is not null)
                await udpEchoV4.DisposeAsync().ConfigureAwait(false);
            if (udpEchoV6 is not null)
                await udpEchoV6.DisposeAsync().ConfigureAwait(false);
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
                await UdpEchoV4.DisposeAsync().ConfigureAwait(false);
                if (UdpEchoV6 is not null)
                    await UdpEchoV6.DisposeAsync().ConfigureAwait(false);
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
