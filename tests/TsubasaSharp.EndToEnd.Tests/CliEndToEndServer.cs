using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.Exit;
using TsubasaSharp.Exit.Hosting;
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.ServerHost;
using ServerHostApp = TsubasaSharp.ServerHost.ServerHost;

namespace TsubasaSharp.EndToEnd.Tests;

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

    public static async Task<CliEndToEndServer> StartAsync(CancellationToken cancellationToken = default)
        => await StartCoreAsync(cancellationToken).ConfigureAwait(false);

    private static async Task<CliEndToEndServer> StartCoreAsync(CancellationToken cancellationToken)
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
