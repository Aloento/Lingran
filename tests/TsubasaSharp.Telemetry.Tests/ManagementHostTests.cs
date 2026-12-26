using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.Telemetry.Management;
using Xunit;

namespace TsubasaSharp.Telemetry.Tests;

public sealed class ManagementHostTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    private static int PortOf(ManagementHost host) => new Uri(host.Where).Port;

    private static HttpClient ClientFor(ManagementHost host) =>
        new() { BaseAddress = new Uri(host.Where), Timeout = Patience };

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out IEnumerable<string>? values) ? string.Join(", ", values)
        : response.Content.Headers.TryGetValues(name, out IEnumerable<string>? contentValues) ? string.Join(", ", contentValues)
        : null;

    private static string Raw(string text) => text.Replace("\r\n", "\n");

    [Fact]
    public async Task LoopbackHostServesHealthMetricsReloadAndUsersOverHttp()
    {
        int reloadCalls = 0;
        var state = new ManagementState
        {
            Health = () => HealthReport.Healthy,
            Snapshot = () => new TelemetrySnapshot { MinRtt = TimeSpan.FromMilliseconds(3), LastRtt = TimeSpan.FromMilliseconds(5), Delivered = 7 },
            Users = () => Array.Empty<UserStat>(),
            ReloadAsync = cancellationToken =>
            {
                reloadCalls++;
                return Task.FromResult(new ClientReloadResult { Added = ["alice"], SessionsClosed = 2 });
            },
        };
        await using ManagementHost host = ManagementHost.Start(new ManagementRouter(state));
        Assert.StartsWith("http://127.0.0.1:", host.Where);
        Assert.EndsWith("/", host.Where);
        Assert.True(PortOf(host) > 0);

        using HttpClient client = ClientFor(host);

        using HttpResponseMessage health = await client.GetAsync("/healthz");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.Equal("text/plain; charset=utf-8", health.Content.Headers.ContentType?.ToString());
        Assert.Equal("ok\n", await health.Content.ReadAsStringAsync());
        Assert.Equal("no-store", Header(health, "Cache-Control"));
        Assert.Equal("nosniff", Header(health, "X-Content-Type-Options"));
        Assert.Equal("close", Header(health, "Connection"));

        using HttpResponseMessage metrics = await client.GetAsync("/metrics");
        Assert.Equal(HttpStatusCode.OK, metrics.StatusCode);
        Assert.Equal("text/plain; version=0.0.4", metrics.Content.Headers.ContentType?.ToString());
        string metricsBody = await metrics.Content.ReadAsStringAsync();
        Assert.Contains("tsubasa_rtt_ms 5", metricsBody);
        Assert.Contains("tsubasa_delivered_total 7", metricsBody);

        using var reload = new HttpRequestMessage(HttpMethod.Post, "/v1/reload") { Content = new StringContent("ignored", Encoding.UTF8, "text/plain") };
        using HttpResponseMessage reloaded = await client.SendAsync(reload);
        Assert.Equal(HttpStatusCode.OK, reloaded.StatusCode);
        Assert.Equal("application/json", reloaded.Content.Headers.ContentType?.ToString());
        Assert.Equal("{\"added\":[\"alice\"],\"changed\":[],\"removed\":[],\"sessions_closed\":2,\"final\":[]}\n", await reloaded.Content.ReadAsStringAsync());
        Assert.Equal(1, reloadCalls);

        using HttpResponseMessage users = await client.GetAsync("/v1/users");
        Assert.Equal(HttpStatusCode.OK, users.StatusCode);
        Assert.Equal("application/json", users.Content.Headers.ContentType?.ToString());
        Assert.Equal("[]\n", await users.Content.ReadAsStringAsync());

        using var headRequest = new HttpRequestMessage(HttpMethod.Head, "/healthz");
        using HttpResponseMessage head = await client.SendAsync(headRequest);
        Assert.Equal(HttpStatusCode.OK, head.StatusCode);
        Assert.Equal(3, head.Content.Headers.ContentLength);
        Assert.Equal("", await head.Content.ReadAsStringAsync());

        await host.StopAsync();
        await host.StopAsync();
    }

    [Fact]
    public async Task HostAppliesTheYamabikoGuardAndStillServesLoopbackOrigins()
    {
        await using ManagementHost host = ManagementHost.Start(new ManagementRouter(new ManagementState { Health = () => HealthReport.Healthy }));
        using HttpClient client = ClientFor(host);

        using HttpRequestMessage foreignHost = new(HttpMethod.Get, "/healthz");
        foreignHost.Headers.Host = "example.com";
        using HttpResponseMessage foreign = await client.SendAsync(foreignHost);
        Assert.Equal(HttpStatusCode.Forbidden, foreign.StatusCode);
        Assert.Equal("control plane requires a loopback host\n", await foreign.Content.ReadAsStringAsync());

        using HttpRequestMessage crossSite = new(HttpMethod.Get, "/healthz");
        crossSite.Headers.TryAddWithoutValidation("Sec-Fetch-Site", "cross-site");
        using HttpResponseMessage crossSiteResponse = await client.SendAsync(crossSite);
        Assert.Equal(HttpStatusCode.Forbidden, crossSiteResponse.StatusCode);
        Assert.Equal("cross-site request blocked\n", await crossSiteResponse.Content.ReadAsStringAsync());

        using HttpRequestMessage foreignOrigin = new(HttpMethod.Get, "/healthz");
        foreignOrigin.Headers.TryAddWithoutValidation("Origin", "http://evil.example:8080");
        using HttpResponseMessage foreignOriginResponse = await client.SendAsync(foreignOrigin);
        Assert.Equal(HttpStatusCode.Forbidden, foreignOriginResponse.StatusCode);
        Assert.Equal("cross-origin request blocked\n", await foreignOriginResponse.Content.ReadAsStringAsync());

        using HttpRequestMessage localOrigin = new(HttpMethod.Get, "/healthz");
        localOrigin.Headers.TryAddWithoutValidation("Origin", "http://localhost:5173");
        using HttpResponseMessage localOriginResponse = await client.SendAsync(localOrigin);
        Assert.Equal(HttpStatusCode.OK, localOriginResponse.StatusCode);
        Assert.Equal("ok\n", await localOriginResponse.Content.ReadAsStringAsync());

        using HttpRequestMessage post = new(HttpMethod.Post, "/healthz");
        using HttpResponseMessage postResponse = await client.SendAsync(post);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, postResponse.StatusCode);
        Assert.Equal("GET", Header(postResponse, "Allow"));
    }

    [Fact]
    public void HostRefusesNonLoopbackAndMalformedListenAddresses()
    {
        var router = new ManagementRouter(new ManagementState());
        foreach (string address in new[] { "0.0.0.0:0", "192.168.1.10:1234", "example.com:0", "127.0.0.1", "127.0.0.1:0:0", "127.0.0.1:70000", "127.0.0.1:-" })
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() => ManagementHost.Start(router, new ManagementHostOptions { Address = address }));
            Assert.Contains("loopback", error.Message);
        }
        ArgumentException emptyUnix = Assert.Throws<ArgumentException>(() => ManagementHost.Start(router, new ManagementHostOptions { Address = "unix:" }));
        Assert.Contains("unix:PATH", emptyUnix.Message);
        ArgumentException emptyAddress = Assert.Throws<ArgumentException>(() => ManagementHost.Start(router, new ManagementHostOptions { Address = "   " }));
        Assert.Contains("loopback TCP endpoint", emptyAddress.Message);
    }

    [Fact]
    public async Task LocalhostNameBindsTheLoopbackAddress()
    {
        await using ManagementHost host = ManagementHost.Start(new ManagementRouter(new ManagementState()), new ManagementHostOptions { Address = "localhost:0" });
        Assert.StartsWith("http://127.0.0.1:", host.Where);
        using HttpClient client = ClientFor(host);
        using HttpResponseMessage response = await client.GetAsync("/healthz");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task<string> RawHttpAsync(int port, string request, int readBudgetMs = 5000)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using NetworkStream stream = client.GetStream();
        byte[] payload = Encoding.UTF8.GetBytes(request);
        await stream.WriteAsync(payload);
        await stream.FlushAsync();
        return await ReadToEndAsync(stream, readBudgetMs);
    }

    private static async Task<string> ReadToEndAsync(NetworkStream stream, int readBudgetMs = 5000)
    {
        using var cts = new CancellationTokenSource(readBudgetMs);
        using var collected = new MemoryStream();
        byte[] buffer = new byte[4096];
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer, cts.Token);
                if (read == 0) break;
                collected.Write(buffer, 0, read);
            }
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        return Encoding.UTF8.GetString(collected.ToArray());
    }

    [Fact]
    public async Task RawHttpProtocolErrorsAndLimitsAreAnsweredWithSpecificStatuses()
    {
        var state = new ManagementState
        {
            Health = () => HealthReport.Healthy,
            ReloadAsync = cancellationToken => Task.FromResult(new ClientReloadResult()),
        };
        await using ManagementHost host = ManagementHost.Start(
            new ManagementRouter(state),
            new ManagementHostOptions
            {
                MaxHeaderBytes = 1024,
                MaxBodyBytes = 64,
                ReadHeaderTimeout = TimeSpan.FromMilliseconds(250),
                ReadTimeout = TimeSpan.FromMilliseconds(250),
            });
        int port = PortOf(host);

        string malformed = await RawHttpAsync(port, "NOT HTTP\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 400 Bad Request\r\n", malformed);
        Assert.EndsWith("\r\n\r\nbad request\n", malformed);
        Assert.Contains("\r\nConnection: close\r\n", malformed);

        string tooLarge = await RawHttpAsync(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + new string('a', 1100) + "\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 431 Request Header Fields Too Large\r\n", tooLarge);
        Assert.EndsWith("\r\n\r\nrequest header fields too large\n", tooLarge);

        string chunked = await RawHttpAsync(port, "POST /v1/reload HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 501 Not Implemented\r\n", chunked);
        Assert.EndsWith("\r\n\r\nchunked transfer encoding is not supported\n", chunked);

        string excessive = await RawHttpAsync(port, "POST /v1/reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 65\r\n\r\n" + new string('x', 65));
        Assert.StartsWith("HTTP/1.1 413 Payload Too Large\r\n", excessive);
        Assert.EndsWith("\r\n\r\nrequest body exceeds 64 bytes\n", excessive);

        string expectation = await RawHttpAsync(port, "POST /v1/reload HTTP/1.1\r\nHost: localhost\r\nExpect: something-else\r\nContent-Length: 0\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 417 Expectation Failed\r\n", expectation);
        Assert.EndsWith("\r\n\r\nexpectation failed\n", expectation);

        string badLength = await RawHttpAsync(port, "POST /v1/reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: abc\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 400 Bad Request\r\n", badLength);
        Assert.EndsWith("\r\n\r\nbad request\n", badLength);

        string waitingHeaders = await RawHttpAsync(port, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n");
        Assert.StartsWith("HTTP/1.1 408 Request Timeout\r\n", waitingHeaders);
        Assert.EndsWith("\r\n\r\nrequest header timeout\n", waitingHeaders);

        string waitingBody = await RawHttpAsync(port, "POST /v1/reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nabc");
        Assert.StartsWith("HTTP/1.1 408 Request Timeout\r\n", waitingBody);
        Assert.EndsWith("\r\n\r\nrequest body timeout\n", waitingBody);

        string interim = await RawHttpAsync(port, "POST /v1/reload HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc");
        Assert.StartsWith("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n", interim);
        Assert.EndsWith("\r\n\r\n{\"added\":[],\"changed\":[],\"removed\":[],\"sessions_closed\":0,\"final\":[]}\n", interim);
    }

    [Fact]
    public async Task UnixSocketHostServesRequestsAndIsReplacedOnlyWhenStale()
    {
        // Unix-domain socket paths are limited to 108 characters (including on Windows), so keep
        // the temporary directory shallow rather than nesting a full 32-character GUID beneath a long name.
        string directory = Path.Combine(Path.GetTempPath(), "ts-h-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, "control.sock");
        var router = new ManagementRouter(new ManagementState { Health = () => HealthReport.Healthy });
        ManagementHost? host = null;
        try
        {
            try
            {
                host = ManagementHost.Start(router, new ManagementHostOptions { Address = "unix:" + path });
            }
            catch (SocketException)
            {
                return;
            }
            catch (PlatformNotSupportedException)
            {
                return;
            }

            Assert.Equal("unix:" + Path.GetFullPath(path), host.Where);
            using (var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
            {
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(path));
                using var stream = new NetworkStream(socket, ownsSocket: false);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"));
                string ok = Raw(await ReadToEndAsync(stream));
                Assert.StartsWith("HTTP/1.1 200 OK\n", ok);
                Assert.EndsWith("\n\nok\n", ok);
            }

            using (var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
            {
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(path));
                using var stream = new NetworkStream(socket, ownsSocket: false);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("GET /healthz HTTP/1.1\r\nHost: example.com\r\n\r\n"));
                string refused = Raw(await ReadToEndAsync(stream));
                Assert.StartsWith("HTTP/1.1 403 Forbidden\n", refused);
                Assert.EndsWith("\n\ncontrol plane requires a loopback host\n", refused);
            }

            IOException live = Assert.Throws<IOException>(() => ManagementHost.Start(router, new ManagementHostOptions { Address = "unix:" + path, ReplaceStaleSocket = true }));
            Assert.Contains("another server is already listening", live.Message);

            await host.StopAsync();
            Assert.False(Path.Exists(path));
            host = null;

            File.WriteAllText(path, "stale");
            IOException exists = Assert.Throws<IOException>(() => ManagementHost.Start(router, new ManagementHostOptions { Address = "unix:" + path }));
            Assert.Contains("Unix socket path already exists", exists.Message);

            await using (ManagementHost replaced = ManagementHost.Start(router, new ManagementHostOptions { Address = "unix:" + path, ReplaceStaleSocket = true }))
            {
                Assert.Equal("unix:" + Path.GetFullPath(path), replaced.Where);
                using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await probe.ConnectAsync(new UnixDomainSocketEndPoint(path));
                using var stream = new NetworkStream(probe, ownsSocket: false);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
                string ok = Raw(await ReadToEndAsync(stream));
                Assert.StartsWith("HTTP/1.1 200 OK\n", ok);
                Assert.EndsWith("\n\nok\n", ok);
            }
            Assert.False(Path.Exists(path));
        }
        finally
        {
            if (host is not null) await host.DisposeAsync();
            try { Directory.Delete(directory, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
