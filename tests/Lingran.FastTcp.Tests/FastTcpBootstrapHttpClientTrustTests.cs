using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.FastTcp.Appearance;
using Lingran.TlsPortable;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpBootstrapHttpClientTrustTests
{
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";
    private static readonly string Token = new('A', 43);
    private static readonly bool NativeTls13Available = !OperatingSystem.IsWindows() || Environment.OSVersion.Version.Build >= 22000;

    [Fact]
    public async Task Explicit_trust_root_validates_real_tls13_https_ip_san_endpoint()
    {
        if (!NativeTls13Available) return;
        using TestPki pki = CreatePki(["127.0.0.1"]);
        await using var server = new PortableHttpsBootstrapServer(pki.Leaf, Token, 18443);
        using var client = new FastTcpBootstrapHttpClient(new Uri($"https://127.0.0.1:{server.Port}/"), "bearer-test-secret", 18443,
            trustRoots: [pki.Root]);

        FastTcpBootstrapLease lease = await client.FetchAsync();

        Assert.Equal(Token, lease.Token);
        Assert.Equal(18443, lease.TargetPort);
        string request = Assert.Single(server.Requests);
        Assert.StartsWith("POST /api/fasttcp/bootstrap HTTP/1.1\r\n", request, StringComparison.Ordinal);
        Assert.Contains("Authorization: Bearer bearer-test-secret\r\n", request, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Explicit_trust_root_validates_real_tls13_https_dns_san_endpoint()
    {
        if (!NativeTls13Available) return;
        using TestPki pki = CreatePki(["localhost"]);
        await using var server = new PortableHttpsBootstrapServer(pki.Leaf, Token, 18443);
        using var client = new FastTcpBootstrapHttpClient(new Uri($"https://localhost:{server.Port}/"), "bearer", 18443,
            trustRoots: [pki.Root]);

        FastTcpBootstrapLease lease = await client.FetchAsync();

        Assert.Equal(Token, lease.Token);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task Wrong_trust_root_is_rejected()
    {
        if (!NativeTls13Available) return;
        using TestPki trusted = CreatePki(["127.0.0.1"]);
        using TestPki actual = CreatePki(["127.0.0.1"]);
        await using var server = new PortableHttpsBootstrapServer(actual.Leaf, Token, 18443);
        using var client = new FastTcpBootstrapHttpClient(new Uri($"https://127.0.0.1:{server.Port}/"), "bearer", 18443,
            trustRoots: [trusted.Root]);

        await Assert.ThrowsAnyAsync<Exception>(async () => await client.FetchAsync());
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Wrong_host_name_is_rejected()
    {
        if (!NativeTls13Available) return;
        using TestPki pki = CreatePki(["localhost"]);
        await using var server = new PortableHttpsBootstrapServer(pki.Leaf, Token, 18443);
        using var client = new FastTcpBootstrapHttpClient(new Uri($"https://127.0.0.1:{server.Port}/"), "bearer", 18443,
            trustRoots: [pki.Root]);

        await Assert.ThrowsAnyAsync<Exception>(async () => await client.FetchAsync());
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Expired_server_certificate_is_rejected()
    {
        if (!NativeTls13Available) return;
        using TestPki pki = CreatePki(["127.0.0.1"], notBefore: DateTimeOffset.UtcNow.AddDays(-10), notAfter: DateTimeOffset.UtcNow.AddDays(-1));
        await using var server = new PortableHttpsBootstrapServer(pki.Leaf, Token, 18443);
        using var client = new FastTcpBootstrapHttpClient(new Uri($"https://127.0.0.1:{server.Port}/"), "bearer", 18443,
            trustRoots: [pki.Root]);

        await Assert.ThrowsAnyAsync<Exception>(async () => await client.FetchAsync());
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Certificate_without_server_auth_eku_is_rejected()
    {
        if (!NativeTls13Available) return;
        using TestPki pki = CreatePki(["127.0.0.1"], ekuOid: ClientAuth);
        await using var server = new PortableHttpsBootstrapServer(pki.Leaf, Token, 18443);
        using var client = new FastTcpBootstrapHttpClient(new Uri($"https://127.0.0.1:{server.Port}/"), "bearer", 18443,
            trustRoots: [pki.Root]);

        await Assert.ThrowsAnyAsync<Exception>(async () => await client.FetchAsync());
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Tls12_only_server_is_rejected_by_builtin_handler()
    {
        if (!NativeTls13Available) return;
        using TestPki pki = CreatePki(["127.0.0.1"]);
        await using var server = new Tls12OnlyServer(pki.Leaf);
        using var client = new FastTcpBootstrapHttpClient(new Uri($"https://127.0.0.1:{server.Port}/"), "bearer", 18443,
            trustRoots: [pki.Root]);

        await Assert.ThrowsAnyAsync<Exception>(async () => await client.FetchAsync());
        await server.WaitCompletedAsync();
        Assert.False(server.AcceptedTls12Request);
    }

    [Fact]
    public async Task Trust_roots_cannot_be_combined_with_injected_handler_or_null_entries()
    {
        using TestPki pki = CreatePki(["127.0.0.1"]);
        using var handler = new HttpClientHandler();
        Assert.Throws<ArgumentException>(() => new FastTcpBootstrapHttpClient(new Uri("https://cover.example/"), "bearer", 18443,
            handler, trustRoots: [pki.Root]));
        Assert.Throws<ArgumentException>(() => new FastTcpBootstrapHttpClient(new Uri("https://cover.example/"), "bearer", 18443,
            handler, trustRoots: [null!]));
        Assert.Throws<ArgumentException>(() => new FastTcpBootstrapHttpClient(new Uri("https://cover.example/"), "bearer", 18443,
            trustRoots: [null!]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpBootstrapHttpClient(new Uri("https://cover.example/"), "bearer", 18443,
            trustRoots: Enumerable.Repeat(pki.Root, FastTcpBootstrapHttpClient.MaxTrustRoots + 1).ToArray()));
        await Task.CompletedTask;
    }

    [Fact]
    public void Validator_accepts_explicit_root_and_rejects_wrong_host_root_validity_and_eku()
    {
        using TestPki trusted = CreatePki(["cover.example", "127.0.0.1"]);
        using TestPki other = CreatePki(["cover.example", "127.0.0.1"]);
        using TestPki expired = CreatePki(["127.0.0.1"], notBefore: DateTimeOffset.UtcNow.AddDays(-10), notAfter: DateTimeOffset.UtcNow.AddDays(-1));
        using TestPki wrongEku = CreatePki(["127.0.0.1"], ekuOid: ClientAuth);
        var dns = new FastTcpBootstrapCertificateValidator([trusted.Root], "cover.example");
        var ip = new FastTcpBootstrapCertificateValidator([trusted.Root], "127.0.0.1");
        var wrongHost = new FastTcpBootstrapCertificateValidator([trusted.Root], "other.example");
        var wrongRoot = new FastTcpBootstrapCertificateValidator([other.Root], "cover.example");
        var expiredValidator = new FastTcpBootstrapCertificateValidator([expired.Root], "127.0.0.1");
        var wrongEkuValidator = new FastTcpBootstrapCertificateValidator([wrongEku.Root], "127.0.0.1");
        Assert.True(dns.ValidateDetailed(trusted.Leaf, null));
        Assert.True(ip.ValidateDetailed(trusted.Leaf, null));
        Assert.False(wrongHost.ValidateDetailed(trusted.Leaf, null));
        Assert.False(wrongRoot.ValidateDetailed(trusted.Leaf, null));
        Assert.False(expiredValidator.ValidateDetailed(expired.Leaf, null));
        Assert.False(wrongEkuValidator.ValidateDetailed(wrongEku.Leaf, null));
        Assert.False(dns.ValidateDetailed(trusted.Leaf, null, SslPolicyErrors.RemoteCertificateNotAvailable));
        Assert.False(dns.ValidateDetailed(null, null));
    }

    private sealed record TestPki(X509Certificate2 Root, X509Certificate2 Leaf) : IDisposable
    {
        public void Dispose()
        {
            Leaf.Dispose();
            Root.Dispose();
        }
    }

    private static TestPki CreatePki(string[] alternativeNames, string ekuOid = ServerAuth,
        DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=FairBench Bootstrap Test Root " + Guid.NewGuid().ToString("N"),
            rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-365), now.AddDays(365));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        using RSA leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest("CN=" + alternativeNames[0], leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(ekuOid) }, false));
        var san = new SubjectAlternativeNameBuilder();
        foreach (string name in alternativeNames)
        {
            if (IPAddress.TryParse(name, out IPAddress? address)) san.AddIpAddress(address);
            else san.AddDnsName(name);
        }
        leafRequest.CertificateExtensions.Add(san.Build());
        byte[] serial = RandomNumberGenerator.GetBytes(12);
        serial[0] &= 0x7F;
        if (serial.All(static value => value == 0)) serial[^1] = 1;
        DateTimeOffset start = notBefore ?? now.AddHours(-1);
        DateTimeOffset end = notAfter ?? now.AddDays(7);
        using X509Certificate2 publicLeaf = leafRequest.Create(rootWithKey, start.UtcDateTime, end.UtcDateTime, serial);
        using X509Certificate2 withKey = publicLeaf.CopyWithPrivateKey(leafKey);
        byte[] pfx = withKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return new TestPki(root, leaf);
    }

    private sealed class PortableHttpsBootstrapServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private readonly X509Certificate2 _leaf;
        private readonly string _token;
        private readonly int _targetPort;
        public int Port { get; }
        public List<string> Requests { get; } = [];

        public PortableHttpsBootstrapServer(X509Certificate2 leaf, string token, int targetPort)
        {
            _leaf = leaf; _token = token; _targetPort = targetPort;
            _listener = new TcpListener(IPAddress.IPv6Any, 0);
            _listener.Server.DualMode = true;
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(AcceptLoopAsync);
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
                _ = Task.Run(() => ServeAsync(client));
            }
        }

        private async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    NetworkStream transport = client.GetStream();
                    await using Stream tls = await PortableTls13.AcceptAsync(transport, new PortableTls13ServerOptions
                    {
                        ServerCertificate = _leaf,
                        AlpnProtocol = "http/1.1",
                        HandshakeTimeout = TimeSpan.FromSeconds(10),
                    }, _cts.Token).ConfigureAwait(false);
                    var request = new StringBuilder();
                    byte[] buffer = new byte[4096];
                    while (request.Length < 32768 && !request.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                    {
                        int read = await tls.ReadAsync(buffer, _cts.Token).ConfigureAwait(false);
                        if (read <= 0) break;
                        request.Append(Encoding.ASCII.GetString(buffer, 0, read));
                    }
                    lock (Requests) Requests.Add(request.ToString());
                    string body = "{\"token\":\"" + _token + "\",\"expiresAt\":\"2030-01-01T00:00:00Z\",\"targetPort\":" + _targetPort + "}";
                    string response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                        Encoding.UTF8.GetByteCount(body) + "\r\nConnection: close\r\n\r\n" + body;
                    await tls.WriteAsync(Encoding.UTF8.GetBytes(response), _cts.Token).ConfigureAwait(false);
                    await tls.FlushAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _loop.ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class Tls12OnlyServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly Task _loop;
        private readonly X509Certificate2 _leaf;
        private readonly TaskCompletionSource _completed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Port { get; }
        public bool AcceptedTls12Request { get; private set; }

        public Tls12OnlyServer(X509Certificate2 leaf)
        {
            _leaf = leaf;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(LoopAsync);
        }

        private async Task LoopAsync()
        {
            try
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = _leaf,
                    EnabledSslProtocols = SslProtocols.Tls12,
                    ClientCertificateRequired = false,
                }).ConfigureAwait(false);
                AcceptedTls12Request = true;
                byte[] buffer = new byte[4096];
                try { await ssl.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); } catch (Exception) { }
            }
            catch (Exception)
            {
            }
            finally
            {
                _completed.TrySetResult();
            }
        }

        public Task WaitCompletedAsync() => _completed.Task.WaitAsync(TimeSpan.FromSeconds(15));

        public async ValueTask DisposeAsync()
        {
            _listener.Stop();
            try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        }
    }
}
