using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TsubasaSharp.Acme.Hosting;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class HostingPrototypeTests
{
    [Fact]
    public async Task CertificateSelector_CoversApexAndSingleLabelWildcard_RejectsDeeperAndUnrelatedNames()
    {
        using AcmeHarness harness = new();
        AcmeObtainResult result = await harness.Manager.ObtainAsync(["example.com", "*.example.com"], [AcmeChallengeType.Dns01]);
        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}");
        TlsCertificateBundle bundle = result.Certificate!;
        {
            Assert.Same(bundle.LeafCertificate, AcmeCertificateSelector.Select(bundle, "example.com"));
            Assert.Same(bundle.LeafCertificate, AcmeCertificateSelector.Select(bundle, "WWW.EXAMPLE.COM"));
            Assert.Same(bundle.LeafCertificate, AcmeCertificateSelector.Select(bundle, "www.example.com."));
            Assert.Same(bundle.LeafCertificate, AcmeCertificateSelector.Select(bundle, null));
            Assert.Null(AcmeCertificateSelector.Select(bundle, "a.b.example.com"));
            Assert.Null(AcmeCertificateSelector.Select(bundle, "other.example.org"));
            Assert.Null(AcmeCertificateSelector.Select(bundle, "www.example.com.evil.invalid"));
            Assert.Null(AcmeCertificateSelector.Select(bundle, "not a host"));
            Assert.Null(AcmeCertificateSelector.Select(null, "example.com"));

            Func<string?, X509Certificate2?> selector = AcmeCertificateSelector.ForHolder(harness.Holder);
            Assert.Same(bundle.LeafCertificate, selector("www.example.com"));
            Assert.Null(selector("deep.www.example.com"));
        }
    }

    [Fact]
    public async Task Http01Server_ServesOnlyActiveExactTokens_WithNoStore_ThenStops()
    {
        using AcmeChallengeRegistry registry = new();
        IDisposable first = registry.AddHttp01("token-1", "key-auth-one");
        IDisposable second = registry.AddHttp01("token-2", "key-auth-two");
        await using AcmeHttp01Server server = new(registry, IPAddress.Loopback);
        await server.StartAsync();
        Assert.True(server.IsRunning);
        IPEndPoint endpoint = Assert.Single(server.Endpoints);
        Assert.Equal(IPAddress.Loopback, endpoint.Address);
        Assert.NotEqual(0, endpoint.Port);
        string baseUrl = $"http://127.0.0.1:{endpoint.Port}";
        using HttpClient client = new() { Timeout = TimeSpan.FromSeconds(10) };

        using HttpResponseMessage get = await client.GetAsync($"{baseUrl}/.well-known/acme-challenge/token-1");
        Assert.Equal(HttpStatusCode.OK, get.StatusCode);
        Assert.Equal("key-auth-one", await get.Content.ReadAsStringAsync());
        Assert.Equal("text/plain", get.Content.Headers.ContentType?.MediaType);
        Assert.True(get.Headers.CacheControl?.NoStore);
        Assert.False(get.Headers.Contains("Server"));

        using HttpResponseMessage head = await client.SendAsync(new HttpRequestMessage(HttpMethod.Head, $"{baseUrl}/.well-known/acme-challenge/token-2"));
        Assert.Equal(HttpStatusCode.OK, head.StatusCode);
        Assert.Equal(string.Empty, await head.Content.ReadAsStringAsync());

        using HttpResponseMessage post = await client.PostAsync($"{baseUrl}/.well-known/acme-challenge/token-1", new StringContent("ignored"));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, post.StatusCode);
        Assert.Contains("GET", post.Content.Headers.Allow);
        Assert.Contains("HEAD", post.Content.Headers.Allow);

        using HttpResponseMessage unknown = await client.GetAsync($"{baseUrl}/.well-known/acme-challenge/not-registered");
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        using HttpResponseMessage wrongPath = await client.GetAsync($"{baseUrl}/token-1");
        Assert.Equal(HttpStatusCode.NotFound, wrongPath.StatusCode);

        second.Dispose();
        using HttpResponseMessage removed = await client.GetAsync($"{baseUrl}/.well-known/acme-challenge/token-2");
        Assert.Equal(HttpStatusCode.NotFound, removed.StatusCode);
        first.Dispose();

        await server.StopAsync();
        Assert.False(server.IsRunning);
        Assert.Empty(server.Endpoints);
    }

    [Fact]
    public async Task TlsAlpn01Server_NegotiatesAcmeTlsAlpn_OnlyForRegisteredSniAndChallengeCertificate()
    {
        using AcmeChallengeRegistry registry = new();
        IDisposable registration = registry.AddTlsAlpn01("example.com", "key-auth-synthetic");
        Assert.True(registry.TryGetValidationCertificate("example.com", out X509Certificate2? expectedCertificate));
        await using AcmeTlsAlpn01Server server = new(registry, IPAddress.Loopback);
        await server.StartAsync();
        Assert.True(server.IsRunning);
        IPEndPoint endpoint = server.Endpoint ?? throw new Xunit.Sdk.XunitException("TLS-ALPN endpoint was not set.");
        Assert.Equal(IPAddress.Loopback, endpoint.Address);
        Assert.NotEqual(0, endpoint.Port);

        await using (TlsClientConnection connection = await TlsClientConnection.ConnectAsync(endpoint, "example.com", "acme-tls/1"))
        {
            Assert.NotNull(connection.Certificate);
            Assert.Equal(expectedCertificate!.RawData, connection.Certificate!.RawData);
            Assert.Equal("acme-tls/1", connection.NegotiatedApplicationProtocol);
            Assert.Contains("1.3.6.1.5.5.7.1.31", connection.Certificate.Extensions.Cast<X509Extension>().Select(extension => extension.Oid?.Value));
        }

        Exception? wrongSni = await TryHandshakeAsync(endpoint, "other.example.com", "acme-tls/1");
        Assert.NotNull(wrongSni);
        Exception? wrongAlpn = await TryHandshakeAsync(endpoint, "example.com", "http/1.1");
        Assert.NotNull(wrongAlpn);

        registration.Dispose();
        Exception? expired = await TryHandshakeAsync(endpoint, "example.com", "acme-tls/1");
        Assert.NotNull(expired);

        await server.StopAsync();
        Assert.False(server.IsRunning);
        Assert.Null(server.Endpoint);
    }

    [Fact]
    public async Task HttpsEndpoint_HotSwapsLeafForNewHandshakesOnChosenPort_WhileExistingSessionCompletes()
    {
        using AcmeHarness harness = new();
        TlsCertificateBundle firstBundle = await harness.IssueInitialAsync("example.com");
        int port = ReserveLoopbackPort();
        await using AcmeHttpsEndpoint endpoint = await AcmeHttpsEndpoint.StartAsync(IPAddress.Loopback, port, harness.Holder);
        Assert.True(endpoint.IsRunning);
        IPEndPoint bound = Assert.Single(endpoint.Endpoints);
        Assert.Equal(port, bound.Port);
        Assert.NotEqual(443, bound.Port);
        Assert.NotEqual(80, bound.Port);

        await using TlsClientConnection oldConnection = await TlsClientConnection.ConnectAsync(bound, "example.com", "http/1.1");
        Assert.NotNull(oldConnection.Certificate);
        Assert.Equal(firstBundle.LeafCertificate.RawData, oldConnection.Certificate!.RawData);
        using StreamReader oldReader = new(oldConnection.Stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
        Http1Response beforeSwap = await SendHttpGetAsync(oldConnection.Stream, oldReader, "example.com", "/");
        Assert.Contains("200", beforeSwap.StatusLine);
        Assert.Equal("ok", beforeSwap.Body);
        Assert.False(beforeSwap.ConnectionClosed);

        TlsCertificateBundle secondBundle = await harness.IssueInitialAsync("example.com");
        Assert.NotSame(firstBundle, secondBundle);
        Assert.NotEqual(firstBundle.LeafCertificate.RawData, secondBundle.LeafCertificate.RawData);
        Assert.Same(secondBundle, harness.Holder.Current);
        Assert.True(endpoint.IsRunning);
        Assert.Equal(port, Assert.Single(endpoint.Endpoints).Port);

        // The connection negotiated before the swap keeps its old TLS session and can still make a request.
        Http1Response afterSwapOnOldSession = await SendHttpGetAsync(oldConnection.Stream, oldReader, "example.com", "/");
        Assert.Contains("200", afterSwapOnOldSession.StatusLine);
        Assert.Equal("ok", afterSwapOnOldSession.Body);

        await using (TlsClientConnection newConnection = await TlsClientConnection.ConnectAsync(bound, "example.com", "http/1.1"))
        {
            Assert.NotNull(newConnection.Certificate);
            Assert.Equal(secondBundle.LeafCertificate.RawData, newConnection.Certificate!.RawData);
            using StreamReader newReader = new(newConnection.Stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
            Http1Response response = await SendHttpGetAsync(newConnection.Stream, newReader, "example.com", "/missing");
            Assert.Contains("404", response.StatusLine);
        }

        await endpoint.StopAsync();
        Assert.False(endpoint.IsRunning);
        Assert.Empty(endpoint.Endpoints);
    }

    [Fact]
    public void CertificateCovers_HandlesSingleLabelWildcardsOnly()
    {
        Assert.True(AcmeDnsNames.CertificateCovers(["example.com"], "example.com"));
        Assert.True(AcmeDnsNames.CertificateCovers(["*.example.com"], "www.example.com"));
        Assert.False(AcmeDnsNames.CertificateCovers(["*.example.com"], "example.com"));
        Assert.False(AcmeDnsNames.CertificateCovers(["*.example.com"], "a.b.example.com"));
        Assert.True(AcmeDnsNames.CertificateCovers(["*.example.com"], "*.example.com"));
    }

    private static int ReserveLoopbackPort()
    {
        TcpListener probe = new(IPAddress.Loopback, 0);
        try
        {
            probe.Start();
            return ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        finally
        {
            probe.Stop();
        }
    }

    private static async Task<Exception?> TryHandshakeAsync(IPEndPoint endpoint, string targetHost, string alpn)
    {
        try
        {
            await using TlsClientConnection connection = await TlsClientConnection.ConnectAsync(endpoint, targetHost, alpn);
            return null;
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException or OperationCanceledException)
        {
            return ex;
        }
    }

    private static async Task<Http1Response> SendHttpGetAsync(Stream stream, StreamReader reader, string host, string path)
    {
        byte[] request = Encoding.ASCII.GetBytes($"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
        await stream.WriteAsync(request);
        await stream.FlushAsync();
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
        string statusLine = await reader.ReadLineAsync(timeout.Token) ?? throw new Xunit.Sdk.XunitException("Connection closed before the HTTP status line.");
        int contentLength = 0;
        bool close = false;
        string? line;
        while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync(timeout.Token)))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                contentLength = int.Parse(line["Content-Length:".Length..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
            }
            else if (line.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
            {
                close = line.Contains("close", StringComparison.OrdinalIgnoreCase);
            }
        }

        char[] body = new char[contentLength];
        int total = 0;
        while (total < contentLength)
        {
            int read = await reader.ReadAsync(body.AsMemory(total, contentLength - total), timeout.Token);
            if (read == 0)
            {
                break;
            }

            total += read;
        }

        return new Http1Response(statusLine, new string(body, 0, total), close);
    }

    private sealed record Http1Response(string StatusLine, string Body, bool ConnectionClosed);

    private sealed class TlsClientConnection : IAsyncDisposable
    {
        private readonly TcpClient _tcp;
        private readonly SslStream _ssl;

        private TlsClientConnection(TcpClient tcp, SslStream ssl, X509Certificate2? certificate)
        {
            _tcp = tcp;
            _ssl = ssl;
            Certificate = certificate;
        }

        public X509Certificate2? Certificate { get; }

        public Stream Stream => _ssl;

        public string NegotiatedApplicationProtocol => _ssl.NegotiatedApplicationProtocol.ToString();

        public static async Task<TlsClientConnection> ConnectAsync(IPEndPoint endpoint, string targetHost, string? alpn = null)
        {
            TcpClient tcp = new();
            SslStream? ssl = null;
            try
            {
                using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(10));
                await tcp.ConnectAsync(endpoint, timeout.Token);
                ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, _, _, _) => true);
                SslClientAuthenticationOptions options = new()
                {
                    TargetHost = targetHost,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    ApplicationProtocols = alpn is null ? [] : [new SslApplicationProtocol(alpn)],
                };
                await ssl.AuthenticateAsClientAsync(options, timeout.Token);
                X509Certificate2? certificate = ssl.RemoteCertificate is null ? null : new X509Certificate2(ssl.RemoteCertificate);
                return new TlsClientConnection(tcp, ssl, certificate);
            }
            catch
            {
                ssl?.Dispose();
                tcp.Dispose();
                throw;
            }
        }

        public ValueTask DisposeAsync()
        {
            Certificate?.Dispose();
            _ssl.Dispose();
            _tcp.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
