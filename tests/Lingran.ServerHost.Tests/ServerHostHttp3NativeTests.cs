#pragma warning disable CA1416
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Quic;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Meziantou.Framework.MsQuic;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.QuicStreams;
using Lingran.ServerHost;

namespace Lingran.ServerHost.Tests;

/// <summary>
/// Native HTTP/3 exit profile tests (ADR-0001 Slice B-C). They require the approved app-local MsQuic
/// 2.6.5 OpenSSL runtime and are skipped unless LINGRAN_MSQUIC_INTEGRATION=1.
/// </summary>
[Collection(ThinQuicServerHostNativeCollection.Name)]
public sealed class ServerHostHttp3NativeTests
{
    private const string TunnelContentType = "application/x-ts1-exit";
    private const string ExitHeader = "x-lingran-exit";

    private sealed class ResponseSnapshot
    {
        public required int Status { get; init; }
        public required string Version { get; init; }
        public required byte[] Body { get; init; }
        public required Dictionary<string, string> Headers { get; init; }
        public required string? ContentType { get; init; }
        public required string? CacheControl { get; init; }
        public required string? AltSvc { get; init; }
        public required bool HasDate { get; init; }
    }

    private static string AuthorityUri(IPEndPoint endpoint)
        => endpoint.AddressFamily == AddressFamily.InterNetworkV6
            ? $"https://[{endpoint.Address}]:{endpoint.Port}/"
            : $"https://{endpoint.Address}:{endpoint.Port}/";

    private static string Fingerprint(X509Certificate2 certificate)
        => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private static SocketsHttpHandler CreateH3Handler(
        X509Certificate2 trustRoot, string serverName, Action<X509Certificate2>? onCertificate = null, bool acceptAnyName = false)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30),
            UseProxy = false,
            ConnectCallback = (_, _) => throw new IOException("TCP fallback is disabled for the HTTP/3 exit client."),
        };
        handler.SslOptions = new SslClientAuthenticationOptions
        {
            TargetHost = serverName,
            EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
            {
                if (certificate is null) return false;
                X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                onCertificate?.Invoke(leaf);
                if (acceptAnyName) return true;
                if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0) return false;
                using var validation = new X509Chain();
                validation.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                validation.ChainPolicy.CustomTrustStore.Add(trustRoot);
                validation.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                validation.ChainPolicy.DisableCertificateDownloads = true;
                if (chain is not null)
                {
                    foreach (X509ChainElement element in chain.ChainElements)
                        validation.ChainPolicy.ExtraStore.Add(element.Certificate);
                }
                validation.ChainPolicy.ExtraStore.Add(trustRoot);
                return validation.Build(leaf);
            },
        };
        return handler;
    }

    private static HttpClient CreateH3Client(
        X509Certificate2 trustRoot, string serverName, Action<X509Certificate2>? onCertificate = null, bool acceptAnyName = false)
        => new(CreateH3Handler(trustRoot, serverName, onCertificate, acceptAnyName)) { Timeout = TimeSpan.FromSeconds(20) };

    private static HttpRequestMessage CreateRequest(HttpMethod method, Uri uri, string serverName)
    {
        var request = new HttpRequestMessage(method, uri)
        {
            Version = HttpVersion.Version30,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        request.Headers.Host = serverName;
        return request;
    }

    private static HttpRequestMessage CreateTunnelRequest(
        Uri uri, string serverName, string? authorization, byte[] body,
        bool includeTunnelHeaders = true, string? contentType = TunnelContentType)
    {
        var request = CreateRequest(HttpMethod.Post, uri, serverName);
        if (authorization is not null) request.Headers.TryAddWithoutValidation("Authorization", authorization);
        if (includeTunnelHeaders) request.Headers.TryAddWithoutValidation(ExitHeader, "1");
        var content = new ByteArrayContent(body);
        if (contentType is not null) content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
        request.Content = content;
        return request;
    }

    private static async Task<ResponseSnapshot> SendAsync(HttpClient client, HttpRequestMessage request, CancellationToken ct)
    {
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
        byte[] body = await response.Content.ReadAsByteArrayAsync(ct);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in response.Headers)
        {
            if (header.Key.Equals("Date", StringComparison.OrdinalIgnoreCase) || header.Key.Equals("Alt-Svc", StringComparison.OrdinalIgnoreCase)) continue;
            headers[header.Key] = string.Join(", ", header.Value);
        }
        foreach (var header in response.Content.Headers)
        {
            if (header.Key.Equals("Date", StringComparison.OrdinalIgnoreCase)) continue;
            headers[header.Key] = string.Join(", ", header.Value);
        }
        response.Headers.NonValidated.TryGetValues("Alt-Svc", out var altSvcValues);
        string? altSvc = altSvcValues.Count == 0 ? null : string.Join(", ", altSvcValues.Select(value => value.ToString()));
        bool hasDate = response.Headers.NonValidated.TryGetValues("Date", out _)
            || response.Content.Headers.NonValidated.TryGetValues("Date", out _);
        return new ResponseSnapshot
        {
            Status = (int)response.StatusCode,
            Version = response.Version.ToString(),
            Body = body,
            Headers = headers,
            ContentType = response.Content.Headers.ContentType?.ToString(),
            CacheControl = response.Headers.CacheControl?.ToString() ?? (response.Headers.TryGetValues("Cache-Control", out var cc) ? string.Join(", ", cc) : null),
            AltSvc = altSvc is null ? null : string.Join(", ", altSvc),
            HasDate = hasDate,
        };
    }

    private static byte[] ValidOpen(IPEndPoint destination)
        => TcpExitProtocol.EncodeRequest(new TcpExitRequest(destination.Address, destination.Port));

    private static async Task<byte[]> ReadToEndAsync(IEntryTcpFlow flow, CancellationToken ct)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int read = await flow.ReadAsync(buffer, ct);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    private sealed class EchoTarget : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;
        private int _accepted;

        private EchoTarget(TcpListener listener)
        {
            _listener = listener;
            EndPoint = (IPEndPoint)listener.LocalEndpoint;
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public IPEndPoint EndPoint { get; }
        public int Port => EndPoint.Port;
        public int Accepted => Volatile.Read(ref _accepted);

        public static EchoTarget Start(IPAddress? address = null)
        {
            var listener = new TcpListener(address ?? IPAddress.Loopback, 0);
            listener.Start();
            return new EchoTarget(listener);
        }

        private async Task AcceptLoopAsync()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    Interlocked.Increment(ref _accepted);
                    _ = Task.Run(() => EchoAsync(client));
                }
            }
            catch (Exception) { }
        }

        private async Task EchoAsync(TcpClient client)
        {
            try
            {
                using (client)
                {
                    NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[16 * 1024];
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer, _cts.Token);
                        if (read == 0)
                        {
                            client.Client.Shutdown(SocketShutdown.Send);
                            break;
                        }
                        await stream.WriteAsync(buffer.AsMemory(0, read), _cts.Token);
                    }
                }
            }
            catch (Exception) { }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class Fixture : IAsyncDisposable
    {
        private readonly IssuedBearerToken _issued;

        private Fixture(TestDirectory workspace, TestCertificateAuthority authority, ScriptedCertificateSource source,
            QuicStreamServerHost host, BearerTokenService tokens, string store, IssuedBearerToken issued, X509Certificate2 rootCertificate)
        {
            Workspace = workspace;
            Authority = authority;
            Source = source;
            Host = host;
            Tokens = tokens;
            StoreDirectory = store;
            _issued = issued;
            RootCertificate = rootCertificate;
        }

        public TestDirectory Workspace { get; }
        public TestCertificateAuthority Authority { get; }
        public ScriptedCertificateSource Source { get; }
        public QuicStreamServerHost Host { get; }
        public BearerTokenService Tokens { get; }
        public string StoreDirectory { get; }
        public X509Certificate2 RootCertificate { get; }
        public IPEndPoint Endpoint => Host.TunnelEndpoint;
        public Uri Uri => new(AuthorityUri(Endpoint));
        public string Token => _issued.RevealSecret();
        public Http3ExitTunnelHandler Handler => Assert.IsType<Http3ExitTunnelHandler>(Host.Http3Handler);

        public HttpClient CreateClient(string? serverName = null, Action<X509Certificate2>? onCertificate = null, bool acceptAnyName = false)
            => CreateH3Client(RootCertificate, serverName ?? HostConfigJson.Domain, onCertificate, acceptAnyName);

        public QuicStreamExitSession CreateSession(string token, string? serverName = null, X509Certificate2? trustRoot = null, QuicStreamClientOptions? options = null)
        {
            options ??= new QuicStreamClientOptions
            {
                Profile = QuicStreamProfile.Http3Exit,
                TrustRoots = [trustRoot ?? RootCertificate],
                IdleTimeout = TimeSpan.FromSeconds(20),
                ShutdownTimeout = TimeSpan.FromSeconds(5),
                HandshakeTimeout = TimeSpan.FromSeconds(10),
            };
            return new QuicStreamExitSession(
                "node-a", Uri, serverName ?? HostConfigJson.Domain,
                Ts1Credential.FromToken("node-a", token), options);
        }

        public CertificateLoadResult CreateReplacement()
        {
            using var leaf = Authority.IssueLeaf([HostConfigJson.Domain]);
            X509Certificate2 serverLeaf = TestCertificates.PrepareForServer(leaf.Certificate);
            X509Certificate2 chainRoot = X509CertificateLoader.LoadCertificate(Authority.Certificate.RawData);
            return CertificateLoadResult.Success(serverLeaf, new X509Certificate2Collection { chainRoot });
        }

        public static async Task<Fixture> StartAsync(
            int[] allowedPorts, string mode = "welcome", string? staticRoot = null, string bind = "127.0.0.1",
            Action<JsonObject>? configureQuic = null, CancellationToken ct = default)
        {
            var workspace = new TestDirectory();
            TestCertificateAuthority? authority = null;
            QuicStreamServerHost? host = null;
            X509Certificate2? trustRoot = null;
            IssuedBearerToken? issued = null;
            try
            {
                string store = workspace.PathOf("tokens");
                _ = new JsonFileBearerTokenStore(store);
                var tokens = new BearerTokenService(new JsonFileBearerTokenStore(store));
                authority = TestCertificateAuthority.CreateRoot("H3 Test Root " + Guid.NewGuid().ToString("N"));
                using var leaf = authority.IssueLeaf([HostConfigJson.Domain]);
                X509Certificate2 serverLeaf = TestCertificates.PrepareForServer(leaf.Certificate);
                X509Certificate2 chainRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
                trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
                CertificateLoadResult initial = CertificateLoadResult.Success(serverLeaf, new X509Certificate2Collection { chainRoot });
                var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
                var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
                var hostOptions = new ServerHostOptions { UseEphemeralPortsForTesting = true, CertificateMaterialProvider = provider };
                JsonObject document = HostConfigJson.SelfSigned(port: 18443, bind: bind, mode: mode, staticRoot: staticRoot);
                document = ServerHostQuicStreamConfigurationTests.WithQuicStream(document, store, bind, 18443);
                bool ipv6 = IPAddress.TryParse(bind, out IPAddress? bindAddress) && bindAddress.AddressFamily == AddressFamily.InterNetworkV6;
                var allowedPortNodes = new JsonArray();
                foreach (int allowedPort in allowedPorts) allowedPortNodes.Add(allowedPort);
                document["quicStream"]!["allow"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["cidr"] = ipv6 ? "::1/128" : "127.0.0.1/32",
                        ["ports"] = allowedPortNodes,
                    },
                };
                document["quicStream"]!["profile"] = "http3Exit";
                configureQuic?.Invoke(document);
                ServerConfig config = HostConfigJson.Parse(document);
                var created = await QuicStreamServerConfiguration.CreateAsync(config, hostOptions, ct);
                Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
                host = await QuicStreamServerHost.StartAsync(config, created.Options!, hostOptions);
                issued = await tokens.IssueAsync("h3-test", TimeSpan.FromMinutes(30), ct);
                return new Fixture(workspace, authority, source, host, tokens, store, issued, trustRoot);
            }
            catch
            {
                issued?.Dispose();
                if (host is not null) await host.DisposeAsync();
                trustRoot?.Dispose();
                authority?.Dispose();
                workspace.Dispose();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            try { await Host.DisposeAsync(); }
            finally
            {
                _issued.Dispose();
                RootCertificate.Dispose();
                Authority.Dispose();
                Workspace.Dispose();
            }
        }
    }

    [ThinQuicFact]
    public async Task Http3_session_relays_echo_with_half_close_and_clean_eof()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        Assert.True(fixture.Host.IsHttp3Exit);
        Assert.Null(fixture.Host.DirectServer);
        Assert.Equal(fixture.Endpoint, fixture.Host.TunnelEndpoint);
        CoverServerStatus coverStatus = fixture.Host.Host.GetStatus();
        Assert.Contains("HTTP/3", Assert.Single(coverStatus.Listeners).HttpProtocols);

        await using var session = fixture.CreateSession(fixture.Token);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.Empty(session.GetConnectionStatisticsSnapshots());

        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct);
        byte[] payload = Encoding.ASCII.GetBytes("hello-http3-exit");
        await flow.WriteAsync(payload, ct);
        await flow.CompleteWritesAsync(ct);
        byte[] echoed = await ReadToEndAsync(flow, ct);
        Assert.Equal(payload, echoed);
        await flow.DisposeAsync();
        Assert.True(await WaitUntilAsync(() => fixture.Handler.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
        Assert.Equal(1, fixture.Handler.AcceptedFlows);
        Assert.Equal(1, fixture.Handler.CompletedFlows);
        Assert.Equal(0, fixture.Handler.ExitIoErrors);
        await session.CloseAsync();
        Assert.Equal(ClientRuntimeState.Closed, session.State);
    }

    [ThinQuicFact]
    public async Task Http3_session_fails_closed_on_udp_without_losing_state_and_reports_connected_endpoint()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);

        await using var session = fixture.CreateSession(fixture.Token);
        Assert.False(session.IsUdpEnabled);
        Assert.Null(session.ConnectedRemoteEndPoint);
        await session.StartAsync(ct);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.False(session.IsUdpEnabled);
        Assert.Equal(fixture.Endpoint, Assert.IsType<IPEndPoint>(session.ConnectedRemoteEndPoint));

        EntryFlowDispatchException udpFailure = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 53), ct));
        Assert.Equal(EntryFlowFailure.Unavailable, udpFailure.Failure);
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        Assert.Equal(fixture.Endpoint, session.ConnectedRemoteEndPoint);

        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct);
        byte[] payload = Encoding.ASCII.GetBytes("h3-after-udp-rejection");
        await flow.WriteAsync(payload, ct);
        await flow.CompleteWritesAsync(ct);
        Assert.Equal(payload, await ReadToEndAsync(flow, ct));
        await flow.DisposeAsync();
        Assert.Equal(ClientRuntimeState.Connected, session.State);

        await session.CloseAsync();
        Assert.Equal(ClientRuntimeState.Closed, session.State);
        Assert.Null(session.ConnectedRemoteEndPoint);
    }

    [ThinQuicFact]
    public async Task Http3_cover_reports_version_three_alt_svc_and_remains_available_after_flows()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        using HttpClient client = fixture.CreateClient();
        ResponseSnapshot cover = await SendAsync(client, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, cover.Status);
        Assert.Equal("3.0", cover.Version);
        AssertAltSvc(cover, fixture.Endpoint.Port);
        Assert.Contains(HostConfigJson.BrandName, Encoding.UTF8.GetString(cover.Body), StringComparison.Ordinal);
        Assert.Equal("text/html; charset=utf-8", cover.ContentType);

        byte[] payload = Encoding.ASCII.GetBytes("raw-h3-flow");
        byte[] body = [.. ValidOpen(echo.EndPoint), .. payload];
        ResponseSnapshot tunnel = await SendAsync(client, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, "Bearer " + fixture.Token, body), ct);
        Assert.Equal(200, tunnel.Status);
        Assert.Equal("application/octet-stream", tunnel.ContentType);
        Assert.Equal("no-store", tunnel.CacheControl);
        Assert.Equal([1, 0], tunnel.Body.AsSpan(0, 2).ToArray());
        Assert.Equal(payload, tunnel.Body.AsSpan(2).ToArray());
        Assert.Equal(cover.AltSvc, tunnel.AltSvc);

        ResponseSnapshot after = await SendAsync(client, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, after.Status);
        Assert.Equal(cover.Body, after.Body);
    }

    [ThinQuicFact]
    public async Task Http3_welcome_cover_parity_with_cover_only_h3_host_ignoring_date_and_alt_svc()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        using HttpClient fixtureClient = fixture.CreateClient();

        // Welcome parity against a CoverServer-only HTTP/3 host with the same certificate authority and welcome copy.
        var baselineSource = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, fixture.CreateReplacement());
        using TestingDualProtocolPortLease baselineLease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int baselinePort = baselineLease.Port;
        var defaults = new WelcomeSiteOptions();
        await using var baseline = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Welcome,
            Welcome = new WelcomeSiteOptions
            {
                BrandName = HostConfigJson.BrandName,
                Tagline = defaults.Tagline,
                Description = defaults.Description,
                ContactEmail = defaults.ContactEmail,
                HtmlLanguage = defaults.HtmlLanguage,
            },
            ListenAddress = IPAddress.Loopback,
            ListenPort = baselinePort,
            EnableHttp1 = true,
            EnableHttp2 = true,
            EnableHttp3 = true,
            TlsProtocols = SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions
            {
                Source = baselineSource,
                Domains = [HostConfigJson.Domain],
                ExplicitlyAllowSelfSigned = true,
            },
        });
        await baseline.StartAsync(ct);
        using HttpClient baselineClient = CreateH3Client(fixture.RootCertificate, HostConfigJson.Domain);
        var baselineUri = new Uri(AuthorityUri(new IPEndPoint(IPAddress.Loopback, baseline.BoundPort)));
        ResponseSnapshot fixtureWelcome = await SendAsync(fixtureClient, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        ResponseSnapshot baselineWelcome = await SendAsync(baselineClient, CreateRequest(HttpMethod.Get, baselineUri, HostConfigJson.Domain), ct);
        Assert.Equal(baselineWelcome.Status, fixtureWelcome.Status);
        Assert.Equal(baselineWelcome.Body, fixtureWelcome.Body);
        Assert.Equal(baselineWelcome.Headers, fixtureWelcome.Headers);
        AssertAltSvc(fixtureWelcome, fixture.Endpoint.Port);
        AssertAltSvc(baselineWelcome, baselinePort);
    }

    [ThinQuicFact]
    public async Task Http3_ipv4_pipelined_open_and_payload_echo()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start(IPAddress.Loopback);
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        using HttpClient client = fixture.CreateClient();
        byte[] payload = Encoding.ASCII.GetBytes("ipv4-pipelined-payload");
        byte[] body = [.. ValidOpen(echo.EndPoint), .. payload];
        ResponseSnapshot tunnel = await SendAsync(
            client, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, "Bearer " + fixture.Token, body), ct);
        Assert.Equal(200, tunnel.Status);
        Assert.Equal([1, 0], tunnel.Body.AsSpan(0, 2).ToArray());
        Assert.Equal(payload, tunnel.Body.AsSpan(2).ToArray());
        Assert.Equal(1, fixture.Handler.AcceptedFlows);
        Assert.Equal(1, fixture.Handler.CompletedFlows);
        Assert.Equal(1, echo.Accepted);
    }

    [ThinQuicFact]
    public async Task Http3_ipv6_pipelined_open_and_payload_echo()
    {
        if (!Socket.OSSupportsIPv6) return;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start(IPAddress.IPv6Loopback);
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], bind: "::1", ct: ct);
        Assert.Equal(AddressFamily.InterNetworkV6, fixture.Endpoint.AddressFamily);
        using HttpClient client = fixture.CreateClient();
        byte[] payload = Encoding.ASCII.GetBytes("ipv6-pipelined-payload");
        byte[] body = [.. ValidOpen(new IPEndPoint(IPAddress.IPv6Loopback, echo.Port)), .. payload];
        ResponseSnapshot tunnel = await SendAsync(
            client, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, "Bearer " + fixture.Token, body), ct);
        Assert.Equal(200, tunnel.Status);
        Assert.Equal([1, 0], tunnel.Body.AsSpan(0, 2).ToArray());
        Assert.Equal(payload, tunnel.Body.AsSpan(2).ToArray());
        Assert.Equal(1, fixture.Handler.AcceptedFlows);
        Assert.Equal(1, fixture.Handler.CompletedFlows);
        Assert.Equal(1, echo.Accepted);
    }

    [ThinQuicFact]
    public async Task Http3_authenticated_open_malformed_returns_400_and_keeps_connection_usable()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        using HttpClient client = fixture.CreateClient();
        string authorization = "Bearer " + fixture.Token;
        byte[] fullOpen = ValidOpen(echo.EndPoint);
        byte[][] malformedBodies =
        [
            [1],
            Enumerable.Repeat((byte)0xFF, 9).ToArray(),
            fullOpen[..^1],
        ];
        foreach (byte[] body in malformedBodies)
        {
            ResponseSnapshot response = await SendAsync(client, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, authorization, body), ct);
            Assert.Equal(400, response.Status);
            Assert.NotEqual("application/octet-stream", response.ContentType);
        }
        Assert.Equal(3, fixture.Handler.MalformedOpens);
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, echo.Accepted);

        ResponseSnapshot cover = await SendAsync(client, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, cover.Status);
        Assert.Equal("3.0", cover.Version);
        byte[] payload = Encoding.ASCII.GetBytes("after-malformed-opens");
        ResponseSnapshot tunnel = await SendAsync(
            client, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, authorization, [.. fullOpen, .. payload]), ct);
        Assert.Equal(200, tunnel.Status);
        Assert.Equal([1, 0], tunnel.Body.AsSpan(0, 2).ToArray());
        Assert.Equal(payload, tunnel.Body.AsSpan(2).ToArray());
    }

    [ThinQuicFact]
    public async Task Http3_tunnel_denied_and_connection_refused_return_only_the_two_byte_status()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        using TestingDualProtocolPortLease closedPortLease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int closedPort = closedPortLease.Port;
        await using Fixture fixture = await Fixture.StartAsync([echo.Port, closedPort], ct: ct);
        using HttpClient client = fixture.CreateClient();
        string authorization = "Bearer " + fixture.Token;

        ResponseSnapshot denied = await SendAsync(
            client, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, authorization, [.. ValidOpen(new IPEndPoint(IPAddress.Loopback, closedPort + 10000 > 65000 ? 1 : closedPort + 1)), .. Encoding.ASCII.GetBytes("denied")]), ct);
        Assert.Equal(200, denied.Status);
        Assert.Equal("application/octet-stream", denied.ContentType);
        Assert.Equal("no-store", denied.CacheControl);
        Assert.Equal([1, (int)TcpExitStatus.Denied], denied.Body);
        Assert.Equal(0, echo.Accepted);

        ResponseSnapshot refused = await SendAsync(
            client, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, authorization, [.. ValidOpen(new IPEndPoint(IPAddress.Loopback, closedPort)), .. Encoding.ASCII.GetBytes("refused")]), ct);
        Assert.Equal(200, refused.Status);
        Assert.Equal("application/octet-stream", refused.ContentType);
        Assert.Equal("no-store", refused.CacheControl);
        Assert.Equal([1, (int)TcpExitStatus.ConnectionRefused], refused.Body);
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, fixture.Handler.ActiveFlows);
        Assert.Equal(0, fixture.Handler.ActiveSessions);

        ResponseSnapshot cover = await SendAsync(client, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, cover.Status);
    }

    [ThinQuicFact]
    public async Task Http3_flow_and_session_limits_return_limit_exceeded_and_release_slots()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();

        // Per-connection flow limit.
        await using (Fixture perConnection = await Fixture.StartAsync([echo.Port], ct: ct, configureQuic: d =>
        {
            d["quicStream"]!["maxConcurrentFlowsPerConnection"] = 1;
            d["quicStream"]!["maxConcurrentFlows"] = 10;
        }))
        {
            await using var session = perConnection.CreateSession(perConnection.Token);
            await session.StartAsync(ct);
            IEntryTcpFlow first = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct);
            EntryFlowDispatchException limited = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct));
            Assert.Equal(EntryFlowFailure.Unavailable, limited.Failure);
            Assert.Equal(1, perConnection.Handler.RefusedFlows);
            Assert.Equal(1, perConnection.Handler.ActiveFlows);
            await first.DisposeAsync();
            Assert.True(await WaitUntilAsync(() => perConnection.Handler.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
            IEntryTcpFlow second = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct);
            await second.WriteAsync(Encoding.ASCII.GetBytes("ok"), ct);
            await second.CompleteWritesAsync(ct);
            Assert.Equal(Encoding.ASCII.GetBytes("ok"), await ReadToEndAsync(second, ct));
            await second.DisposeAsync();
        }

        // Global flow limit and session-count limit across distinct H3 connections.
        await using (Fixture global = await Fixture.StartAsync([echo.Port], ct: ct, configureQuic: d =>
        {
            d["quicStream"]!["maxConcurrentFlowsPerConnection"] = 10;
            d["quicStream"]!["maxConcurrentFlows"] = 1;
        }))
        {
            using HttpClient raw = global.CreateClient();
            await using var session = global.CreateSession(global.Token);
            await session.StartAsync(ct);
            IEntryTcpFlow first = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct);
            byte[] payload = Encoding.ASCII.GetBytes("global-limit");
            ResponseSnapshot limited = await SendAsync(
                raw, CreateTunnelRequest(global.Uri, HostConfigJson.Domain, "Bearer " + global.Token, [.. ValidOpen(echo.EndPoint), .. payload]), ct);
            Assert.Equal(200, limited.Status);
            Assert.Equal([1, (int)TcpExitStatus.LimitExceeded], limited.Body);
            Assert.Equal(1, global.Handler.RefusedFlows);
            await first.DisposeAsync();
            Assert.True(await WaitUntilAsync(() => global.Handler.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
            ResponseSnapshot success = await SendAsync(
                raw, CreateTunnelRequest(global.Uri, HostConfigJson.Domain, "Bearer " + global.Token, [.. ValidOpen(echo.EndPoint), .. payload]), ct);
            Assert.Equal([1, 0], success.Body.AsSpan(0, 2).ToArray());
            Assert.Equal(payload, success.Body.AsSpan(2).ToArray());
        }

        await using (Fixture sessions = await Fixture.StartAsync([echo.Port], ct: ct, configureQuic: d =>
        {
            d["quicStream"]!["maxConcurrentFlowsPerConnection"] = 10;
            d["quicStream"]!["maxConcurrentFlows"] = 10;
            d["quicStream"]!["maxConcurrentSessions"] = 1;
        }))
        {
            using HttpClient raw = sessions.CreateClient();
            await using var session = sessions.CreateSession(sessions.Token);
            await session.StartAsync(ct);
            IEntryTcpFlow first = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct);
            byte[] payload = Encoding.ASCII.GetBytes("session-limit");
            ResponseSnapshot limited = await SendAsync(
                raw, CreateTunnelRequest(sessions.Uri, HostConfigJson.Domain, "Bearer " + sessions.Token, [.. ValidOpen(echo.EndPoint), .. payload]), ct);
            Assert.Equal([1, (int)TcpExitStatus.LimitExceeded], limited.Body);
            // Unauthenticated cover requests on another connection never consume a session slot.
            ResponseSnapshot cover = await SendAsync(raw, CreateRequest(HttpMethod.Get, sessions.Uri, HostConfigJson.Domain), ct);
            Assert.Equal(200, cover.Status);
            await first.DisposeAsync();
            Assert.True(await WaitUntilAsync(() => sessions.Handler.ActiveFlows == 0 && sessions.Handler.ActiveSessions == 0, TimeSpan.FromSeconds(5)));
            ResponseSnapshot success = await SendAsync(
                raw, CreateTunnelRequest(sessions.Uri, HostConfigJson.Domain, "Bearer " + sessions.Token, [.. ValidOpen(echo.EndPoint), .. payload]), ct);
            Assert.Equal([1, 0], success.Body.AsSpan(0, 2).ToArray());
            Assert.Equal(payload, success.Body.AsSpan(2).ToArray());
        }
    }

    [ThinQuicFact]
    public async Task Http3_auth_failures_are_byte_identical_to_cover_only_and_never_dial_or_leak_oracle()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        using IssuedBearerToken revokedToken = await fixture.Tokens.IssueAsync("revoked", TimeSpan.FromMinutes(10), ct);
        string revokedSecret = revokedToken.RevealSecret();
        await fixture.Tokens.RevokeAsync(revokedToken.TokenId, ct);
        using IssuedBearerToken expiredToken = await fixture.Tokens.IssueAsync("expired", TimeSpan.FromMilliseconds(1), ct);
        string expiredSecret = expiredToken.RevealSecret();
        await Task.Delay(150, ct);
        // privacy-scan: allow-next-line secret.assignment reason="deliberately invalid bearer-length test sentinel; not a credential"
        string wrongLengthSecret = "too-short";
        string wrongSecret = new('A', 43);

        var baselineSource = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, fixture.CreateReplacement());
        using TestingDualProtocolPortLease baselineLease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int baselinePort = baselineLease.Port;
        var defaults = new WelcomeSiteOptions();
        await using var baseline = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Welcome,
            Welcome = new WelcomeSiteOptions
            {
                BrandName = HostConfigJson.BrandName,
                Tagline = defaults.Tagline,
                Description = defaults.Description,
                ContactEmail = defaults.ContactEmail,
                HtmlLanguage = defaults.HtmlLanguage,
            },
            ListenAddress = IPAddress.Loopback,
            ListenPort = baselinePort,
            EnableHttp1 = true,
            EnableHttp2 = true,
            EnableHttp3 = true,
            TlsProtocols = SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions
            {
                Source = baselineSource,
                Domains = [HostConfigJson.Domain],
                ExplicitlyAllowSelfSigned = true,
            },
        });
        await baseline.StartAsync(ct);
        using HttpClient baselineClient = CreateH3Client(fixture.RootCertificate, HostConfigJson.Domain);
        var baselineUri = new Uri(AuthorityUri(new IPEndPoint(IPAddress.Loopback, baseline.BoundPort)));
        using HttpClient fixtureClient = fixture.CreateClient();

        var cases = new List<(string Name, string? Authorization, byte[] Body)>
        {
            ("missing-bearer", null, [.. ValidOpen(echo.EndPoint), .. Encoding.ASCII.GetBytes("missing")]),
            ("wrong-length-bearer", "Bearer " + wrongLengthSecret, [.. ValidOpen(echo.EndPoint), .. Encoding.ASCII.GetBytes("length")]),
            ("wrong-bearer", "Bearer " + wrongSecret, [.. ValidOpen(echo.EndPoint), .. Encoding.ASCII.GetBytes("wrong")]),
            ("revoked-bearer", "Bearer " + revokedSecret, [.. ValidOpen(echo.EndPoint), .. Encoding.ASCII.GetBytes("revoked")]),
            ("expired-bearer", "Bearer " + expiredSecret, [.. ValidOpen(echo.EndPoint), .. Encoding.ASCII.GetBytes("expired")]),
            ("malformed-body-with-random-bearer", "Bearer " + new string('B', 43), [1, 2, 3]),
            ("missing-tunnel-headers", "Bearer " + fixture.Token, [.. ValidOpen(echo.EndPoint)]),
        };
        foreach ((string name, string? authorization, byte[] body) in cases)
        {
            bool tunnelHeaders = name != "missing-tunnel-headers";
            ResponseSnapshot actual = await SendAsync(
                fixtureClient, CreateTunnelRequest(fixture.Uri, HostConfigJson.Domain, authorization, body, tunnelHeaders), ct);
            ResponseSnapshot expected = await SendAsync(
                baselineClient, CreateTunnelRequest(baselineUri, HostConfigJson.Domain, authorization, body, tunnelHeaders), ct);
            Assert.True(expected.Status == actual.Status, name + ": status differed");
            Assert.True(expected.Body.AsSpan().SequenceEqual(actual.Body), name + ": body differed");
            Assert.True(expected.Headers.Count == actual.Headers.Count && expected.Headers.All(pair => actual.Headers.TryGetValue(pair.Key, out string? value) && value == pair.Value),
                name + ": headers differed (" + string.Join(",", actual.Headers.Keys) + ")");
            Assert.True(expected.HasDate == actual.HasDate, name + ": Date header presence differed");
            Assert.True(actual.HasDate, name + ": Date header was absent");
            string baselineAltSvc = "h3=\":" + baseline.BoundPort + "\"";
            string fixtureAltSvc = "h3=\":" + fixture.Uri.Port + "\"";
            Assert.True(expected.AltSvc == baselineAltSvc || expected.AltSvc == baselineAltSvc + "; ma=86400", name + ": unexpected baseline Alt-Svc [" + expected.AltSvc + "]");
            Assert.True(actual.AltSvc == fixtureAltSvc || actual.AltSvc == fixtureAltSvc + "; ma=86400", name + ": unexpected fixture Alt-Svc [" + actual.AltSvc + "]");
        }

        await Task.Delay(150, ct);
        Assert.Equal(0, echo.Accepted);
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, fixture.Handler.CompletedFlows);
        Assert.Equal(0, fixture.Handler.MalformedOpens);
        Assert.Equal(0, fixture.Handler.RefusedFlows);
        Assert.Equal(0, fixture.Handler.ActiveFlows);
        Assert.Equal(0, fixture.Handler.ActiveSessions);
        ResponseSnapshot stillCover = await SendAsync(fixtureClient, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, stillCover.Status);
    }

    [ThinQuicFact]
    public async Task Http3_certificate_rotation_updates_new_handshakes_keeps_existing_flow_and_failed_reload_is_noop()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        string initialFingerprint = fixture.Host.CurrentCertificateFingerprint!;
        Assert.False(string.IsNullOrWhiteSpace(initialFingerprint));

        var firstSeen = new ConcurrentQueue<string>();
        using HttpClient oldClient = fixture.CreateClient(onCertificate: cert => firstSeen.Enqueue(Fingerprint(cert)));
        ResponseSnapshot firstCover = await SendAsync(oldClient, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, firstCover.Status);
        Assert.Equal(initialFingerprint, Assert.Single(firstSeen));

        await using var session = fixture.CreateSession(fixture.Token);
        await session.StartAsync(ct);
        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct);
        await flow.WriteAsync(Encoding.ASCII.GetBytes("before"), ct);
        byte[] before = new byte[6];
        int got = 0;
        while (got < before.Length) { int n = await flow.ReadAsync(before.AsMemory(got), ct); Assert.True(n > 0); got += n; }
        Assert.Equal("before", Encoding.ASCII.GetString(before));

        CertificateLoadResult replacement = fixture.CreateReplacement();
        string replacementFingerprint = Fingerprint(replacement.Certificate!);
        fixture.Source.SetNext(replacement);
        CertificateStatus reloaded = await fixture.Host.ReloadCertificateAsync();
        Assert.Null(reloaded.LastReloadError);
        Assert.Equal(replacementFingerprint, reloaded.Sha256Fingerprint);
        Assert.Equal(replacementFingerprint, fixture.Host.CurrentCertificateFingerprint);
        Assert.NotEqual(initialFingerprint, replacementFingerprint);

        // Existing H3 connection keeps working and the existing flow still relays after rotation.
        ResponseSnapshot oldAfterRotation = await SendAsync(oldClient, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, oldAfterRotation.Status);
        Assert.Equal(firstCover.Body, oldAfterRotation.Body);
        await flow.WriteAsync(Encoding.ASCII.GetBytes("after"), ct);
        await flow.CompleteWritesAsync(ct);
        byte[] tail = await ReadToEndAsync(flow, ct);
        Assert.Equal("after", Encoding.ASCII.GetString(tail));
        await flow.DisposeAsync();

        var secondSeen = new ConcurrentQueue<string>();
        using (HttpClient newClient = fixture.CreateClient(onCertificate: cert => secondSeen.Enqueue(Fingerprint(cert))))
        {
            ResponseSnapshot rotated = await SendAsync(newClient, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
            Assert.Equal(200, rotated.Status);
            Assert.Equal(replacementFingerprint, Assert.Single(secondSeen));
            // Unknown SNI still receives the current cover certificate snapshot.
            var unknownSeen = new ConcurrentQueue<string>();
            using HttpClient unknownSni = fixture.CreateClient("unknown.example", cert => unknownSeen.Enqueue(Fingerprint(cert)), acceptAnyName: true);
            ResponseSnapshot unknownCover = await SendAsync(unknownSni, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
            Assert.Equal(200, unknownCover.Status);
            Assert.Equal(replacementFingerprint, Assert.Single(unknownSeen));
        }

        // Same-port TCP handshake uses the same leaf snapshot on TLS 1.3-capable platforms.
        if (!OperatingSystem.IsWindows() || OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
        {
            string tcpFingerprint = string.Empty;
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, fixture.Host.Host.BoundPort, ct);
            await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                (_, certificate, _, _) =>
                {
                    Assert.NotNull(certificate);
                    using var leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                    tcpFingerprint = Fingerprint(leaf);
                    return true;
                });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = HostConfigJson.Domain,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [SslApplicationProtocol.Http11],
            }, ct);
            Assert.Equal(replacementFingerprint, tcpFingerprint);
        }

        // A failed reload leaves the active replacement snapshot unchanged.
        fixture.Source.SetNext(ScriptedCertificates.Failure());
        CertificateStatus failed = await fixture.Host.ReloadCertificateAsync();
        Assert.NotNull(failed.LastReloadError);
        Assert.Equal(replacementFingerprint, fixture.Host.CurrentCertificateFingerprint);
        var thirdSeen = new ConcurrentQueue<string>();
        using (HttpClient afterFailure = fixture.CreateClient(onCertificate: cert => thirdSeen.Enqueue(Fingerprint(cert))))
        {
            ResponseSnapshot cover = await SendAsync(afterFailure, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
            Assert.Equal(200, cover.Status);
            Assert.Equal(replacementFingerprint, Assert.Single(thirdSeen));
        }
    }

    [ThinQuicFact]
    public async Task Http3_client_rejects_wrong_server_name_and_unknown_root_without_tcp_or_legacy_fallback()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        await using (var wrongName = fixture.CreateSession(fixture.Token, "wrong." + HostConfigJson.Domain))
        {
            await wrongName.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Faulted, wrongName.State);
        }
        using var otherRoot = TestCertificateAuthority.CreateRoot("Wrong H3 Root " + Guid.NewGuid().ToString("N"));
        using var wrongRoot = X509CertificateLoader.LoadCertificate(otherRoot.Certificate.RawData);
        await using (var unknownRoot = fixture.CreateSession(fixture.Token, trustRoot: wrongRoot))
        {
            await unknownRoot.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Faulted, unknownRoot.State);
        }
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, fixture.Handler.MalformedOpens);
        Assert.Equal(0, fixture.Handler.RefusedFlows);
        Assert.Equal(0, echo.Accepted);
        Assert.Equal(0, fixture.Handler.ActiveFlows);
    }

    [ThinQuicFact]
    public async Task Http3_client_bad_bearer_fails_flow_cleanly_without_tunnel_oracle()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        using IssuedBearerToken revoked = await fixture.Tokens.IssueAsync("revoked-client", TimeSpan.FromMinutes(10), ct);
        string secret = revoked.RevealSecret();
        await fixture.Tokens.RevokeAsync(revoked.TokenId, ct);
        await using var session = fixture.CreateSession(secret);
        await session.StartAsync(ct);
        // Start probes unauthenticated cover only; bearer validity is never an oracle before a tunnel request.
        Assert.Equal(ClientRuntimeState.Connected, session.State);
        EntryFlowDispatchException error = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, echo.Port), ct));
        Assert.Equal(EntryFlowFailure.Unavailable, error.Failure);
        await Task.Delay(100, ct);
        Assert.Equal(0, echo.Accepted);
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, fixture.Handler.MalformedOpens);
        Assert.Equal(0, fixture.Handler.RefusedFlows);
        using HttpClient coverClient = fixture.CreateClient();
        ResponseSnapshot cover = await SendAsync(coverClient, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
        Assert.Equal(200, cover.Status);
    }

    [ThinQuicFact]
    public async Task Http3_client_cancellation_and_exit_io_error_surface_as_failure_not_clean_eof()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);

        // Client aborts an established request stream without completing writes; the server tears down the exit socket.
        var targetListener = new TcpListener(IPAddress.Loopback, 0);
        targetListener.Start();
        int targetPort = ((IPEndPoint)targetListener.LocalEndpoint).Port;
        var targetReadDone = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var targetAccept = Task.Run(async () =>
        {
            try
            {
                using TcpClient accepted = await targetListener.AcceptTcpClientAsync(ct);
                byte[] buffer = new byte[256];
                try
                {
                    while (true)
                    {
                        int read = await accepted.GetStream().ReadAsync(buffer, ct);
                        if (read == 0) { targetReadDone.TrySetResult(0); break; }
                    }
                }
                catch (Exception) { targetReadDone.TrySetResult(-1); }
            }
            catch (Exception) { targetReadDone.TrySetResult(-2); }
        });
        await using (Fixture allowTarget = await Fixture.StartAsync([targetPort, echo.Port], ct: ct))
        {
            await using var session = allowTarget.CreateSession(allowTarget.Token);
            await session.StartAsync(ct);
            IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, targetPort), ct);
            await flow.WriteAsync(Encoding.ASCII.GetBytes("cancel-me"), ct);
            await flow.DisposeAsync();
            int outcome = await targetReadDone.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            Assert.True(outcome == 0 || outcome == -1, "The exit socket was not torn down after client abort: " + outcome);
        }
        targetListener.Stop();

        // Exit-side I/O error (target RST) resets the H3 response stream instead of clean EOF.
        var stallingListener = new TcpListener(IPAddress.Loopback, 0);
        stallingListener.Start();
        int stallingPort = ((IPEndPoint)stallingListener.LocalEndpoint).Port;
        var accepted = new TaskCompletionSource<Socket>(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = Task.Run(async () =>
        {
            try { accepted.TrySetResult(await stallingListener.AcceptSocketAsync(ct)); }
            catch (Exception) { accepted.TrySetCanceled(ct); }
        });
        await using (Fixture stallingFixture = await Fixture.StartAsync([stallingPort], ct: ct))
        {
            await using var session = stallingFixture.CreateSession(stallingFixture.Token);
            await session.StartAsync(ct);
            IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, stallingPort), ct);
            using Socket target = await accepted.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            target.LingerState = new LingerOption(true, 0);
            target.Close();
            await Assert.ThrowsAnyAsync<IOException>(async () => await flow.ReadAsync(new byte[64], ct));
            Assert.True(await WaitUntilAsync(() => stallingFixture.Handler.ExitIoErrors >= 1, TimeSpan.FromSeconds(5)),
                "The exit I/O failure counter did not increment.");
            await flow.DisposeAsync();
            Assert.True(await WaitUntilAsync(() => stallingFixture.Handler.ActiveFlows == 0, TimeSpan.FromSeconds(5)));
        }
        stallingListener.Stop();
        try { await targetAccept.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception) { }
    }

    [ThinQuicFact]
    public async Task Legacy_v0_and_http3_profiles_fail_cleanly_against_each_other()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture h3 = await Fixture.StartAsync([echo.Port], ct: ct);
        await using (var legacySession = h3.CreateSession(h3.Token, options: new QuicStreamClientOptions
        {
            Profile = QuicStreamProfile.LegacyV0,
            TrustRoots = [h3.RootCertificate],
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            AuthenticationTimeout = TimeSpan.FromSeconds(5),
            IdleTimeout = TimeSpan.FromSeconds(5),
            ShutdownTimeout = TimeSpan.FromSeconds(5),
        }))
        {
            await legacySession.StartAsync(ct);
            Assert.NotEqual(ClientRuntimeState.Connected, legacySession.State);
        }
        await Task.Delay(100, ct);
        Assert.Equal(0, h3.Handler.AcceptedFlows);
        Assert.Equal(0, h3.Handler.MalformedOpens);
        Assert.Equal(0, h3.Handler.RefusedFlows);
        Assert.Equal(0, echo.Accepted);

        // Legacy v0 server defaults when profile is omitted; the HTTP/3 client must not fall back to TCP or v0.
        var legacyWorkspace = new TestDirectory();
        try
        {
            string legacyStore = legacyWorkspace.PathOf("tokens");
            _ = new JsonFileBearerTokenStore(legacyStore);
            var legacyTokens = new BearerTokenService(new JsonFileBearerTokenStore(legacyStore));
            using IssuedBearerToken legacyIssued = await legacyTokens.IssueAsync("legacy", TimeSpan.FromMinutes(10), ct);
            using var legacyAuthority = TestCertificateAuthority.CreateRoot("Legacy Cross Root " + Guid.NewGuid().ToString("N"));
            using var legacyLeaf = legacyAuthority.IssueLeaf([HostConfigJson.Domain]);
            X509Certificate2 legacyServerLeaf = TestCertificates.PrepareForServer(legacyLeaf.Certificate);
            X509Certificate2 legacyChainRoot = X509CertificateLoader.LoadCertificate(legacyAuthority.Certificate.RawData);
            using var legacyTrustRoot = X509CertificateLoader.LoadCertificate(legacyAuthority.Certificate.RawData);
            var legacySource = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned,
                CertificateLoadResult.Success(legacyServerLeaf, new X509Certificate2Collection { legacyChainRoot }));
            var legacyProvider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(legacySource));
            var legacyHostOptions = new ServerHostOptions { UseEphemeralPortsForTesting = true, CertificateMaterialProvider = legacyProvider };
            JsonObject legacyDocument = ServerHostQuicStreamConfigurationTests.WithQuicStream(
                HostConfigJson.SelfSigned(port: 18443), legacyStore, "127.0.0.1", 4443, echo.Port);
            Assert.False(legacyDocument["quicStream"]!.AsObject().ContainsKey("profile"));
            ServerConfig legacyConfig = HostConfigJson.Parse(legacyDocument);
            var legacyCreated = await QuicStreamServerConfiguration.CreateAsync(legacyConfig, legacyHostOptions, CancellationToken.None);
            Assert.True(legacyCreated.Succeeded, HostConfigJson.Describe(legacyCreated.Diagnostics));
            QuicStreamServerHost legacyHost = await QuicStreamServerHost.StartAsync(legacyConfig, legacyCreated.Options!, legacyHostOptions);
            try
            {
                Assert.False(legacyHost.IsHttp3Exit);
                Assert.NotNull(legacyHost.DirectServer);
                var options = new QuicStreamClientOptions
                {
                    Profile = QuicStreamProfile.Http3Exit,
                    TrustRoots = [legacyTrustRoot],
                    HandshakeTimeout = TimeSpan.FromSeconds(5),
                    AuthenticationTimeout = TimeSpan.FromSeconds(5),
                    IdleTimeout = TimeSpan.FromSeconds(5),
                    ShutdownTimeout = TimeSpan.FromSeconds(5),
                };
                await using var h3Client = new QuicStreamExitSession(
                    "node-a", new Uri(AuthorityUri(legacyHost.TunnelEndpoint)), HostConfigJson.Domain,
                    Ts1Credential.FromToken("node-a", legacyIssued.RevealSecret()), options);
                await h3Client.StartAsync(ct);
                Assert.NotEqual(ClientRuntimeState.Connected, h3Client.State);
                await Task.Delay(100, ct);
                Assert.Equal(0, legacyHost.DirectServer!.Statistics.AcceptedConnections);
                Assert.Equal(0, legacyHost.DirectServer!.Statistics.DeniedConnections);
                Assert.Equal(0, legacyHost.DirectServer!.Statistics.AcceptedFlows);
                Assert.Equal(0, echo.Accepted);
            }
            finally
            {
                await legacyHost.DisposeAsync();
            }
        }
        finally
        {
            legacyWorkspace.Dispose();
        }
    }

    [ThinQuicFact]
    public async Task Http3_oracle_native_wrong_alpn_gets_standard_transport_error_and_no_request()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        var options = new QuicClientConnectionOptions
        {
            RemoteEndPoint = fixture.Endpoint,
            MaxInboundBidirectionalStreams = 64,
            MaxInboundUnidirectionalStreams = 64,
            IdleTimeout = TimeSpan.FromSeconds(5),
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = HostConfigJson.Domain,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol("ts1-quic-stream/1")],
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            },
        };
        Exception? failure = await Record.ExceptionAsync(async () => await QuicConnection.ConnectAsync(options, ct));
        Assert.NotNull(failure);
        Assert.IsType<AuthenticationException>(failure);
        Assert.Contains("protocol negotiation", failure!.Message, StringComparison.OrdinalIgnoreCase);
        // The raw MsQuic driver exposes the TLS no_application_protocol alert (0x178) as a handshake failure.
        var rawOptions = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = fixture.Endpoint,
            MaxInboundBidirectionalStreams = 0,
            MaxInboundUnidirectionalStreams = 0,
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            IdleTimeout = TimeSpan.FromSeconds(10),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = HostConfigJson.Domain,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol("ts1-quic-stream/1")],
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            },
        };
        MsQuicException alpnError = await Assert.ThrowsAsync<MsQuicException>(async () => await MsQuicConnection.ConnectAsync(rawOptions, ct));
        Assert.Equal(MsQuicError.HandshakeFailure, alpnError.Error);
        Assert.Equal(0x178, alpnError.TransportErrorCode);
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, fixture.Handler.MalformedOpens);
        Assert.Equal(0, echo.Accepted);
    }

    [ThinQuicFact]
    public async Task Http3_oracle_native_malformed_h3_gets_a_standard_h3_error_not_an_application_close_code()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        var options = new QuicClientConnectionOptions
        {
            RemoteEndPoint = fixture.Endpoint,
            MaxInboundBidirectionalStreams = 64,
            MaxInboundUnidirectionalStreams = 64,
            IdleTimeout = TimeSpan.FromSeconds(10),
            DefaultCloseErrorCode = 0,
            DefaultStreamErrorCode = 0,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = HostConfigJson.Domain,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [SslApplicationProtocol.Http3],
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
            },
        };
        await using QuicConnection connection = await QuicConnection.ConnectAsync(options, ct);
        Assert.Equal("h3", connection.NegotiatedApplicationProtocol.ToString());
        await using QuicStream control = await connection.OpenOutboundStreamAsync(QuicStreamType.Unidirectional, ct);
        // Client control stream (type 0x00) carrying an illegal DATA frame (type 0x00): standard H3_FRAME_UNEXPECTED.
        await control.WriteAsync(new byte[] { 0x00, 0x00, 0x00 }, ct);
        control.CompleteWrites();

        Exception? observed = null;
        long deadline = Environment.TickCount64 + 8000;
        while (Environment.TickCount64 < deadline)
        {
            try
            {
                await using QuicStream probe = await connection.OpenOutboundStreamAsync(QuicStreamType.Bidirectional, ct);
                await probe.WriteAsync(new byte[] { 0x01, 0x02, 0x03 }, ct);
                await probe.FlushAsync(ct);
                await Task.Delay(100, ct);
            }
            catch (Exception exception)
            {
                observed = exception;
                break;
            }
        }
        Assert.NotNull(observed);
        long? applicationCode = FindApplicationErrorCode(observed!);
        long? transportCode = FindTransportErrorCode(observed!);
        long? code = applicationCode ?? transportCode;
        Assert.True(code is not null, "No QUIC close code observed: " + DescribeFailure(observed!));
        Assert.NotEqual(0L, code);
        Assert.False(code is >= 0x1001 and <= 0x1005, "A tunnel-specific legacy close code leaked over HTTP/3: " + DescribeFailure(observed!));
        Assert.True(code is >= 0x100 and <= 0x2ff, "Expected a standard HTTP/3 error code but got " + DescribeFailure(observed!));
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, echo.Accepted);
    }

    [ThinQuicFact]
    public async Task Http3_timer_probes_keep_the_connection_and_cover_available()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        await using Fixture fixture = await Fixture.StartAsync([echo.Port], ct: ct);
        using HttpClient client = fixture.CreateClient();
        double[] probes = [1.0, 4.5, 5.5, 9.5, 10.5];
        long started = System.Diagnostics.Stopwatch.GetTimestamp();
        foreach (double seconds in probes)
        {
            TimeSpan target = TimeSpan.FromSeconds(seconds) - System.Diagnostics.Stopwatch.GetElapsedTime(started);
            if (target > TimeSpan.Zero) await Task.Delay(target, ct);
            ResponseSnapshot response = await SendAsync(client, CreateRequest(HttpMethod.Get, fixture.Uri, HostConfigJson.Domain), ct);
            Assert.Equal(200, response.Status);
            Assert.Equal("3.0", response.Version);
            Assert.Contains(HostConfigJson.BrandName, Encoding.UTF8.GetString(response.Body), StringComparison.Ordinal);
        }
        Assert.Equal(0, fixture.Handler.AcceptedFlows);
        Assert.Equal(0, fixture.Handler.MalformedOpens);
    }

    [ThinQuicFact]
    public async Task Http3_concurrent_test_hosts_get_distinct_coordinated_ports()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using EchoTarget echo = EchoTarget.Start();
        for (int round = 0; round < 2; round++)
        {
            Task<Fixture>[] starts = Enumerable.Range(0, 8)
                .Select(_ => Fixture.StartAsync([echo.Port], ct: ct))
                .ToArray();
            Fixture[] fixtures;
            try
            {
                fixtures = await Task.WhenAll(starts);
            }
            catch
            {
                foreach (Task<Fixture> start in starts)
                {
                    if (start.IsCompletedSuccessfully) await start.Result.DisposeAsync();
                }
                throw;
            }
            try
            {
                int[] ports = fixtures.Select(static fixture => fixture.Endpoint.Port).ToArray();
                Assert.Equal(fixtures.Length, ports.Distinct().Count());
                Assert.All(ports, port => Assert.InRange(
                    port,
                    TestingDualProtocolPortLease.RangeStart,
                    TestingDualProtocolPortLease.RangeStart + TestingDualProtocolPortLease.RangeCount - 1));
                Assert.All(fixtures, fixture => Assert.True(fixture.Host.Host.GetStatus().Running));
                foreach (Fixture fixture in fixtures)
                {
                    using var leaseProbe = new FileStream(
                        TestingDualProtocolPortLease.GetLockFilePath(fixture.Endpoint.Port),
                        FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                }
            }
            finally
            {
                foreach (Fixture fixture in fixtures) await fixture.DisposeAsync();
            }
        }
    }

    private static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            if (condition()) return true;
            await Task.Delay(10);
        }
        return condition();
    }

    private static void AssertAltSvc(ResponseSnapshot response, int port)
    {
        string expected = $"h3=\":{port}\"";
        // .NET 11's HttpClient normalizes the RFC 7838 default ma=86400 out of HTTP/3 responses.
        Assert.True(response.AltSvc == expected || response.AltSvc == expected + "; ma=86400",
            "Unexpected Alt-Svc: " + response.AltSvc);
    }

    private static long? FindTransportErrorCode(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is QuicException quic) return quic.TransportErrorCode;
        }
        return null;
    }

    private static long? FindApplicationErrorCode(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            if (current is QuicException quic) return quic.ApplicationErrorCode;
        }
        return null;
    }

    private static string DescribeFailure(Exception exception)
        => exception.GetType().Name + ": " + exception.Message + " | " + string.Join(" | ", InnerMessages(exception));

    private static IEnumerable<string> InnerMessages(Exception exception)
    {
        for (Exception? current = exception.InnerException; current is not null; current = current.InnerException)
            yield return current.GetType().Name + ": " + current.Message;
    }
}
