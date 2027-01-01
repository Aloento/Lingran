using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.Cover.Certificates;
using Xunit;

namespace Lingran.Cover.Tests;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class H3FactAttribute : FactAttribute
{
    public H3FactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("LINGRAN_MSQUIC_INTEGRATION"), "1", StringComparison.Ordinal))
            Skip = "HTTP/3 cover tests require the approved app-local MsQuic 2.6.5 runtime (LINGRAN_MSQUIC_INTEGRATION=1, -p:MsQuicNativeDll=...).";
    }
}

/// <summary>HTTP/3 cover parity, Alt-Svc and same-port TCP/UDP certificate tests for ADR-0001 Slice B-C.</summary>
public sealed class CoverHttp3Tests
{
    private const string Domain = "cover.example";

    private sealed class ResponseSnapshot
    {
        public required int Status { get; init; }
        public required byte[] Body { get; init; }
        public required Dictionary<string, string> Headers { get; init; }
        public required string? AltSvc { get; init; }
        public required bool HasDate { get; init; }
    }

    private static string AuthorityUri(int port) => $"https://127.0.0.1:{port}/";

    private static string Fingerprint(X509Certificate2 certificate)
        => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private static bool ValidateWithRoot(X509Certificate cert, X509Chain? presented, X509Certificate2 trustRoot)
    {
        using var leaf = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
        using var validation = new X509Chain();
        validation.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        validation.ChainPolicy.CustomTrustStore.Add(trustRoot);
        validation.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        validation.ChainPolicy.DisableCertificateDownloads = true;
        if (presented is not null)
        {
            foreach (X509ChainElement element in presented.ChainElements)
                validation.ChainPolicy.ExtraStore.Add(element.Certificate);
        }
        validation.ChainPolicy.ExtraStore.Add(trustRoot);
        return validation.Build(leaf);
    }

    private static HttpClient CreateH3Client(X509Certificate2 trustRoot, string serverName, Action<X509Certificate2>? onCertificate = null)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            ConnectCallback = (_, _) => throw new IOException("TCP fallback is disabled."),
        };
        handler.SslOptions = new SslClientAuthenticationOptions
        {
            TargetHost = serverName,
            EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [SslApplicationProtocol.Http3],
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
            {
                if (certificate is null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0) return false;
                using var leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                onCertificate?.Invoke(leaf);
                return ValidateWithRoot(certificate, chain, trustRoot);
            },
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
    }

    private static HttpClient CreateHttp11Client(X509Certificate2 trustRoot, string serverName, Action<X509Certificate2>? onCertificate = null, SslApplicationProtocol? applicationProtocol = null, SslProtocols tlsProtocols = SslProtocols.Tls12)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
        };
        handler.SslOptions = new SslClientAuthenticationOptions
        {
            TargetHost = serverName,
            EnabledSslProtocols = tlsProtocols,
            ApplicationProtocols = [applicationProtocol ?? SslApplicationProtocol.Http11],
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
            {
                if (certificate is null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0) return false;
                using var leaf = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                onCertificate?.Invoke(leaf);
                return ValidateWithRoot(certificate, chain, trustRoot);
            },
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
    }

    private static async Task<ResponseSnapshot> SendAsync(HttpClient client, Version version, HttpVersionPolicy policy, int port, string path, CancellationToken ct)
        => await SendAsync(client, version, policy, port, path, HttpMethod.Get, ct);

    private static async Task<ResponseSnapshot> SendAsync(HttpClient client, Version version, HttpVersionPolicy policy, int port, string path, HttpMethod method, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, AuthorityUri(port) + path.TrimStart('/'))
        {
            Version = version,
            VersionPolicy = policy,
        };
        request.Headers.Host = Domain;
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
        return new ResponseSnapshot { Status = (int)response.StatusCode, Body = body, Headers = headers, AltSvc = altSvc, HasDate = hasDate };
    }

    private sealed class ServerFixture : IAsyncDisposable
    {
        public required CoverServer Server { get; init; }
        public required X509Certificate2 TrustRoot { get; init; }
        public required TestCertificateAuthority Authority { get; init; }
        public int Port => Server.BoundPort;
        public HttpClient H3Client(Action<X509Certificate2>? onCertificate = null) => CreateH3Client(TrustRoot, Domain, onCertificate);
        public HttpClient H1Client(Action<X509Certificate2>? onCertificate = null) => CreateHttp11Client(TrustRoot, Domain, onCertificate);
        public HttpClient H2Client(Action<X509Certificate2>? onCertificate = null) => CreateHttp11Client(TrustRoot, Domain, onCertificate, SslApplicationProtocol.Http2, SslProtocols.Tls12 | SslProtocols.Tls13);

        public async ValueTask DisposeAsync()
        {
            await Server.DisposeAsync();
            TrustRoot.Dispose();
            Authority.Dispose();
        }
    }

    private static CertificateLoadResult LoadResult(TestCertificateAuthority authority)
    {
        using var leaf = authority.IssueLeaf([Domain]);
        X509Certificate2 serverLeaf = TestCertificates.PrepareForServer(leaf.Certificate);
        X509Certificate2 chainRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        return CertificateLoadResult.Success(serverLeaf, new X509Certificate2Collection { chainRoot });
    }

    private static async Task<ServerFixture> StartAsync(CoverServerOptions options, CancellationToken ct)
    {
        var authority = TestCertificateAuthority.CreateRoot();
        X509Certificate2 trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        var source = new TestCertificateSource("scripted-h3", CertificateSourceKind.SelfSigned, () => LoadResult(authority));
        var server = new CoverServer(new CoverServerOptions
        {
            Mode = options.Mode,
            Welcome = options.Welcome,
            Static = options.Static,
            Mirror = options.Mirror,
            ListenAddress = IPAddress.Loopback,
            ListenPort = options.ListenPort,
            EnableHttp1 = true,
            EnableHttp2 = true,
            EnableHttp3 = options.EnableHttp3,
            TlsProtocols = options.TlsProtocols,
            Certificates = new CoverCertificateOptions
            {
                Source = source,
                Domains = [Domain],
                ExplicitlyAllowSelfSigned = true,
            },
        });
        await server.StartAsync(ct);
        return new ServerFixture { Server = server, TrustRoot = trustRoot, Authority = authority };
    }

    private static CoverServerOptions Options(int port, CoverSiteMode mode = CoverSiteMode.Welcome, WelcomeSiteOptions? welcome = null, StaticSiteOptions? staticSite = null, MirrorSiteOptions? mirror = null)
        => new()
        {
            Mode = mode,
            Welcome = welcome,
            Static = staticSite,
            Mirror = mirror,
            ListenPort = port,
            EnableHttp3 = true,
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        };

    private static async Task AssertParityAsync(ServerFixture fixture, string path, CancellationToken ct)
    {
        using HttpClient h3 = fixture.H3Client();
        using HttpClient h1 = fixture.H1Client();
        ResponseSnapshot h3Response = await SendAsync(h3, HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact, fixture.Port, path, ct);
        ResponseSnapshot h1Response = await SendAsync(h1, HttpVersion.Version11, HttpVersionPolicy.RequestVersionExact, fixture.Port, path, ct);
        Assert.True(h3Response.Status == h1Response.Status, path + ": status differed (" + h3Response.Status + " vs " + h1Response.Status + ")");
        Assert.True(h3Response.Body.AsSpan().SequenceEqual(h1Response.Body), path + ": body differed");
        string h3Headers = string.Join(";", h3Response.Headers.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).Select(p => p.Key.ToLowerInvariant() + "=" + p.Value));
        string h1Headers = string.Join(";", h1Response.Headers.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).Select(p => p.Key.ToLowerInvariant() + "=" + p.Value));
        Assert.True(h3Headers == h1Headers, path + ": headers differed [" + h3Headers + "] vs [" + h1Headers + "]");
        AssertAltSvc(h3Response, fixture.Port);

        using HttpClient h2 = fixture.H2Client();
        ResponseSnapshot h2Response = await SendAsync(h2, HttpVersion.Version20, HttpVersionPolicy.RequestVersionExact, fixture.Port, path, ct);
        Assert.Equal(h3Response.Status, h2Response.Status);
        Assert.True(h3Response.Body.AsSpan().SequenceEqual(h2Response.Body), path + ": HTTP/2 body differed");
        string h2Headers = string.Join(";", h2Response.Headers.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).Select(p => p.Key.ToLowerInvariant() + "=" + p.Value));
        Assert.True(h3Headers == h2Headers, path + ": HTTP/2 headers differed [" + h3Headers + "] vs [" + h2Headers + "]");
        AssertAltSvc(h2Response, fixture.Port);
    }

    private static void AssertAltSvc(ResponseSnapshot response, int port)
    {
        string expected = $"h3=\":{port}\"";
        Assert.True(response.AltSvc == expected || response.AltSvc == expected + "; ma=86400", "Unexpected Alt-Svc: [" + response.AltSvc + "] expected [" + expected + "] status=" + response.Status);
    }

    [H3Fact]
    public async Task Welcome_H3_responses_match_HTTP11_and_carry_AltSvc()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int port = lease.Port;
        await using ServerFixture fixture = await StartAsync(Options(port, CoverSiteMode.Welcome, new WelcomeSiteOptions { BrandName = "H3 Parity Studio" }), timeout.Token);
        foreach (string path in new[] { "/", "/about", "/missing-page" }) await AssertParityAsync(fixture, path, timeout.Token);
    }

    [H3Fact]
    public async Task Welcome_method_rejections_preserve_headers_date_and_AltSvc_across_HTTP11_HTTP2_and_HTTP3()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int port = lease.Port;
        await using ServerFixture fixture = await StartAsync(Options(port, CoverSiteMode.Welcome, new WelcomeSiteOptions { BrandName = "H3 Method Parity Studio" }), timeout.Token);
        using HttpClient h3 = fixture.H3Client();
        using HttpClient h1 = fixture.H1Client();
        using HttpClient h2 = fixture.H2Client();
        foreach (HttpMethod method in new[] { HttpMethod.Post, HttpMethod.Options, HttpMethod.Put })
        {
            ResponseSnapshot h3Response = await SendAsync(h3, HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact, port, "/", method, timeout.Token);
            ResponseSnapshot h1Response = await SendAsync(h1, HttpVersion.Version11, HttpVersionPolicy.RequestVersionExact, port, "/", method, timeout.Token);
            ResponseSnapshot h2Response = await SendAsync(h2, HttpVersion.Version20, HttpVersionPolicy.RequestVersionExact, port, "/", method, timeout.Token);
            foreach (ResponseSnapshot response in new[] { h3Response, h1Response, h2Response })
            {
                Assert.Equal(405, response.Status);
                Assert.True(response.Body.AsSpan().SequenceEqual(h3Response.Body), method + ": body differed across protocols");
                Assert.True(response.HasDate, method + ": Date header was absent");
                AssertAltSvc(response, port);
                Assert.Equal(h3Response.AltSvc, response.AltSvc);
            }

            string Normalize(ResponseSnapshot response)
                => string.Join(";", response.Headers.OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase)
                    .Select(pair => pair.Key.ToLowerInvariant() + "=" + pair.Value));
            Assert.Equal(Normalize(h3Response), Normalize(h1Response));
            Assert.Equal(Normalize(h3Response), Normalize(h2Response));
            Assert.Equal("GET, HEAD", h3Response.Headers["Allow"]);
        }
    }

    [H3Fact]
    public async Task Static_H3_responses_match_HTTP11_for_index_asset_and_not_found()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using var site = new TestDirectory();
        site.WriteText("site/index.html", "<html><body>h3 static index</body></html>");
        site.WriteText("site/asset.txt", "h3 static asset");
        using TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int port = lease.Port;
        await using ServerFixture fixture = await StartAsync(Options(port, CoverSiteMode.Static, staticSite: new StaticSiteOptions { RootDirectory = site.PathOf("site") }), timeout.Token);
        foreach (string path in new[] { "/", "/index.html", "/asset.txt", "/missing.txt" }) await AssertParityAsync(fixture, path, timeout.Token);
    }

    [H3Fact]
    public async Task Mirror_H3_responses_match_HTTP11_for_status_body_and_allowlisted_headers()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using var upstream = TestUpstreamServer.Start(async (request, response, ct) =>
        {
            await response.SendTextAsync(request.Path == "/missing" ? 404 : 200, "mirrored:" + request.Path, new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
                ["Cache-Control"] = "public, max-age=60",
                ["ETag"] = "\"h3-v1\"",
                ["X-Upstream-Debug"] = "must-not-relay",
            }, cancellationToken: ct);
        });
        using TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int port = lease.Port;
        MirrorSiteOptions mirror = MirrorTestKit.Options(
            "http://upstream.example/", MirrorTestKit.SingleAnswer(MirrorTestKit.PublicAddress), MirrorTestKit.Loopback(upstream));
        await using ServerFixture fixture = await StartAsync(Options(port, CoverSiteMode.Mirror, mirror: mirror), timeout.Token);
        foreach (string path in new[] { "/page", "/missing" }) await AssertParityAsync(fixture, path, timeout.Token);
        upstream.AssertNoHandlerErrors();
    }

    [H3Fact]
    public async Task Raw_TCP_HTTP11_AltSvc_has_exact_h3_and_ma_and_is_absent_without_HTTP3()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int port = lease.Port;
        await using ServerFixture fixture = await StartAsync(Options(port), timeout.Token);
        string responseHead = await SendRawHttp11AndReadHeadAsync(port, timeout.Token);
        Assert.Contains("Alt-Svc: h3=\":" + port + "\"; ma=86400", responseHead, StringComparison.OrdinalIgnoreCase);

        using TestingDualProtocolPortLease plainLease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int plainPort = plainLease.Port;
        using var root = TestCertificateAuthority.CreateRoot();
        using var leaf = root.IssueLeaf([Domain]);
        var source = new TestCertificateSource("plain", CertificateSourceKind.SelfSigned,
            () => CertificateLoadResult.Success(TestCertificates.PrepareForServer(leaf.Certificate), new X509Certificate2Collection { X509CertificateLoader.LoadCertificate(root.Certificate.RawData) }));
        await using var plain = new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = plainPort,
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions { Source = source, Domains = [Domain], ExplicitlyAllowSelfSigned = true },
        });
        await plain.StartAsync(timeout.Token);
        string plainHead = await SendRawHttp11AndReadHeadAsync(plainPort, timeout.Token);
        Assert.DoesNotContain("Alt-Svc", plainHead, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string> SendRawHttp11AndReadHeadAsync(int port, CancellationToken ct)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port, ct);
        await using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = Domain,
            EnabledSslProtocols = SslProtocols.Tls12,
            ApplicationProtocols = [SslApplicationProtocol.Http11],
        }, ct);
        await ssl.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: " + Domain + "\r\nConnection: close\r\n\r\n"), ct);
        await ssl.FlushAsync(ct);
        using var reader = new StreamReader(ssl, Encoding.ASCII);
        var head = new StringBuilder();
        while (true)
        {
            string? line = await reader.ReadLineAsync(ct);
            if (line is null) break;
            head.AppendLine(line);
            if (line.Length == 0) break;
        }
        return head.ToString();
    }

    [H3Fact]
    public async Task H3_and_TLS12_TCP_new_handshakes_use_rotated_leaf_and_validate_with_root_only()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leafA = authority.IssueLeaf([Domain]);
        using var leafB = authority.IssueLeaf([Domain]);
        X509Certificate2 preparedA = TestCertificates.PrepareForServer(leafA.Certificate);
        X509Certificate2 preparedB = TestCertificates.PrepareForServer(leafB.Certificate);
        string initialFingerprint = Fingerprint(preparedA);
        string replacementFingerprint = Fingerprint(preparedB);
        CertificateLoadResult current = CertificateLoadResult.Success(preparedA, new X509Certificate2Collection { X509CertificateLoader.LoadCertificate(authority.Certificate.RawData) });
        var source = new TestCertificateSource("rotating-h3", CertificateSourceKind.SelfSigned, () => current);
        using var trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        using TestingDualProtocolPortLease lease = TestingDualProtocolPortLease.Acquire(IPAddress.Loopback);
        int port = lease.Port;
        await using var server = new CoverServer(new CoverServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            ListenPort = port,
            EnableHttp3 = true,
            TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions { Source = source, Domains = [Domain], ExplicitlyAllowSelfSigned = true },
        });
        await server.StartAsync(timeout.Token);
        Assert.Equal(initialFingerprint, server.CertificateStatus.Sha256Fingerprint);

        var h3Seen = new List<string>();
        using HttpClient h3 = CreateH3Client(trustRoot, Domain, cert => h3Seen.Add(Fingerprint(cert)));
        ResponseSnapshot first = await SendAsync(h3, HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact, port, "/", timeout.Token);
        Assert.Equal(200, first.Status);
        Assert.Equal(initialFingerprint, Assert.Single(h3Seen));
        var tcpSeen = new List<string>();
        using HttpClient h1 = CreateHttp11Client(trustRoot, Domain, cert => tcpSeen.Add(Fingerprint(cert)));
        ResponseSnapshot firstTcp = await SendAsync(h1, HttpVersion.Version11, HttpVersionPolicy.RequestVersionExact, port, "/", timeout.Token);
        Assert.Equal(200, firstTcp.Status);
        Assert.Equal(initialFingerprint, Assert.Single(tcpSeen));

        current = CertificateLoadResult.Success(preparedB, new X509Certificate2Collection { X509CertificateLoader.LoadCertificate(authority.Certificate.RawData) });
        CertificateStatus reloaded = await server.ReloadCertificateAsync(timeout.Token);
        Assert.Null(reloaded.LastReloadError);
        Assert.Equal(replacementFingerprint, reloaded.Sha256Fingerprint);

        ResponseSnapshot oldAfter = await SendAsync(h3, HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact, port, "/", timeout.Token);
        Assert.Equal(200, oldAfter.Status);
        using (HttpClient freshH3 = CreateH3Client(trustRoot, Domain, cert => h3Seen.Add(Fingerprint(cert))))
        {
            ResponseSnapshot rotatedH3 = await SendAsync(freshH3, HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact, port, "/", timeout.Token);
            Assert.Equal(200, rotatedH3.Status);
            Assert.Equal(replacementFingerprint, h3Seen[^1]);
        }
        using (HttpClient freshTcp = CreateHttp11Client(trustRoot, Domain, cert => tcpSeen.Add(Fingerprint(cert))))
        {
            ResponseSnapshot rotatedTcp = await SendAsync(freshTcp, HttpVersion.Version11, HttpVersionPolicy.RequestVersionExact, port, "/", timeout.Token);
            Assert.Equal(200, rotatedTcp.Status);
            Assert.Equal(replacementFingerprint, tcpSeen[^1]);
        }
        Assert.NotEqual(initialFingerprint, replacementFingerprint);
    }
}
