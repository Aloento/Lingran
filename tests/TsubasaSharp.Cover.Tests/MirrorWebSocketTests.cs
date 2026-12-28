using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using TsubasaSharp.Cover.Certificates;
using Xunit;
using static TsubasaSharp.Cover.Tests.MirrorTestKit;

namespace TsubasaSharp.Cover.Tests;

public sealed class MirrorWebSocketTests
{
    private static MirrorStreamConnector LoopbackWebSocket(TestWebSocketUpstream upstream, ConcurrentQueue<(IPAddress Address, int Port)>? seen = null)
        => async (address, port, cancellationToken) =>
        {
            seen?.Enqueue((address, port));
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, upstream.Port, cancellationToken).ConfigureAwait(false);
            return client.GetStream();
        };

    private static CoverServerOptions ServerOptions(MirrorSiteOptions mirror) => new()
    {
        Mode = CoverSiteMode.Mirror,
        ListenAddress = IPAddress.Loopback,
        ListenPort = 0,
        ManagementPort = 0,
        TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        Mirror = mirror,
        Certificates = new CoverCertificateOptions
        {
            Source = SelfSignedCertificateSource.Create(["cover.example"]),
            Domains = ["cover.example"],
            ExplicitlyAllowSelfSigned = true,
        },
    };

    private static ClientWebSocket CreateClient(CoverServer server)
    {
        var socket = new ClientWebSocket();
        var fingerprint = server.CertificateStatus.Sha256Fingerprint!;
        socket.Options.RemoteCertificateValidationCallback = (_, certificate, _, _) =>
            certificate is not null
            && string.Equals(Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData())), fingerprint, StringComparison.Ordinal);
        return socket;
    }

    [Fact]
    public async Task MirrorMode_WebSocketUpgrade_EchoesFramesAndIsolatesCredentials()
    {
        await using var upstream = new TestWebSocketUpstream(corruptAccept: false);
        var connections = new ConcurrentQueue<(IPAddress Address, int Port)>();
        var logs = new TestLoggerFactory();
        await using var server = new CoverServer(ServerOptions(Options(
            "http://upstream.example/",
            SingleAnswer(PublicAddress),
            LoopbackWebSocket(upstream, connections),
            requestTimeout: TimeSpan.FromSeconds(5),
            idleReadTimeout: TimeSpan.FromSeconds(5),
            connectTimeout: TimeSpan.FromSeconds(5),
            totalRequestTimeout: TimeSpan.FromSeconds(15))), logs);
        await server.StartAsync();

        using var socket = CreateClient(server);
        socket.Options.SetRequestHeader("Authorization", "Bearer placeholder-cover-credential");
        socket.Options.SetRequestHeader("Cookie", "cover_session=placeholder");
        socket.Options.SetRequestHeader("X-Api-Key", "placeholder-invalid-key");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var address = new Uri("wss://127.0.0.1:" + server.BoundPort.ToString(CultureInfo.InvariantCulture) + "/live?room=one");
        await socket.ConnectAsync(address, cancellationToken: deadline.Token);
        Assert.Equal(WebSocketState.Open, socket.State);

        await socket.SendAsync("hello over mirror"u8.ToArray(), WebSocketMessageType.Text, endOfMessage: true, cancellationToken: deadline.Token);
        var buffer = new byte[512];
        WebSocketReceiveResult received;
        try
        {
            received = await socket.ReceiveAsync(new ArraySegment<byte>(buffer), deadline.Token);
        }
        catch (WebSocketException exception)
        {
            Assert.Fail("Upstream handler errors: " + string.Join(" | ", upstream.HandlerErrors) + " Logs: " + string.Join(" || ", logs.Entries.Select(entry => entry.Level + " " + entry.Category + ": " + entry.Message)) + " Exception: " + exception);
            throw;
        }
        Assert.True(received.EndOfMessage);
        Assert.Equal(WebSocketMessageType.Text, received.MessageType);
        Assert.Equal("hello over mirror", Encoding.UTF8.GetString(buffer, 0, received.Count));

        await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "done", deadline.Token);
        Assert.Equal(WebSocketState.Closed, socket.State);

        var captured = Assert.Single(upstream.Requests);
        Assert.Equal("GET", captured.Method);
        Assert.Equal("/live?room=one", captured.Target);
        Assert.Equal("upstream.example", captured.Header("Host"));
        Assert.Equal("13", captured.Header("Sec-WebSocket-Version"));
        Assert.Equal("websocket", captured.Header("Upgrade").ToLowerInvariant());
        Assert.False(string.IsNullOrEmpty(captured.Header("Sec-WebSocket-Key")));
        Assert.False(string.IsNullOrEmpty(captured.Header("User-Agent")));
        foreach (var header in new[] { "Authorization", "Cookie", "X-Api-Key", "X-Forwarded-For", "Forwarded" })
            Assert.Equal(string.Empty, captured.Header(header));
        var connection = Assert.Single(connections);
        Assert.Equal(PublicAddress, connection.Address);
        Assert.Equal(80, connection.Port);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task MirrorMode_WebSocketUpgrade_RejectsAnInvalidUpstreamAccept()
    {
        await using var upstream = new TestWebSocketUpstream(corruptAccept: true);
        await using var server = new CoverServer(ServerOptions(Options(
            "http://upstream.example/",
            SingleAnswer(PublicAddress),
            LoopbackWebSocket(upstream),
            requestTimeout: TimeSpan.FromSeconds(5),
            idleReadTimeout: TimeSpan.FromSeconds(5),
            totalRequestTimeout: TimeSpan.FromSeconds(10))));
        await server.StartAsync();

        using var socket = CreateClient(server);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var address = new Uri("wss://127.0.0.1:" + server.BoundPort.ToString(CultureInfo.InvariantCulture) + "/live");
        await Assert.ThrowsAnyAsync<WebSocketException>(() => socket.ConnectAsync(address, cancellationToken: deadline.Token));
        Assert.Single(upstream.Requests);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task MirrorMode_NonWebSocketUpgradeAndBodyBearingGet_AreRejectedBeforeUpstreamContact()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start((request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            return response.SendTextAsync(200, "unexpected-upstream-contact", cancellationToken: cancellationToken);
        });
        await using var server = new CoverServer(ServerOptions(Options(
            "http://upstream.example/",
            SingleAnswer(PublicAddress),
            Loopback(upstream),
            totalRequestTimeout: TimeSpan.FromSeconds(10))));
        await server.StartAsync();

        await using (var upgrade = await RawTlsConnection.ConnectAsync(server.BoundPort, "127.0.0.1"))
        {
            await upgrade.SendRequestAsync("GET", "/live", "127.0.0.1:" + server.BoundPort.ToString(CultureInfo.InvariantCulture),
                new Dictionary<string, string> { ["Connection"] = "Upgrade", ["Upgrade"] = "h2c" });
            var response = await upgrade.ReadResponseAsync();
            Assert.Equal(400, response.StatusCode);
            Assert.Equal("The WebSocket handshake is not valid.", response.BodyText);
        }

        await using (var body = await RawTlsConnection.ConnectAsync(server.BoundPort, "127.0.0.1"))
        {
            await body.SendRequestAsync("GET", "/document", "127.0.0.1:" + server.BoundPort.ToString(CultureInfo.InvariantCulture), body: "placeholder");
            var response = await body.ReadResponseAsync();
            Assert.Equal(400, response.StatusCode);
            Assert.Equal("A request body is not accepted.", response.BodyText);
        }

        Assert.Empty(requests);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MirrorMode_TotalRequestTimeout_AbortsAnUpstreamThatKeepsStreaming(bool http2)
    {
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            await response.StartChunkedAsync(200, new Dictionary<string, string>
            {
                ["Content-Type"] = "text/event-stream",
                ["Cache-Control"] = "no-store",
            }, cancellationToken);
            try
            {
                for (var index = 0; index < 100; index++)
                {
                    await response.WriteChunkAsync("data: " + index.ToString(CultureInfo.InvariantCulture) + "\n\n", cancellationToken);
                    await Task.Delay(TimeSpan.FromMilliseconds(50), cancellationToken);
                }
                await response.EndChunksAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
        });
        await using var server = new CoverServer(ServerOptions(Options(
            "http://upstream.example/",
            SingleAnswer(PublicAddress),
            Loopback(upstream),
            requestTimeout: TimeSpan.FromSeconds(5),
            idleReadTimeout: TimeSpan.FromSeconds(5),
            maxBody: 1024 * 1024,
            // Leave ample headroom for cold TLS/HTTP setup on loaded runners; the upstream
            // keeps streaming for 5 s, so a 3 s total budget still proves early abort.
            totalRequestTimeout: TimeSpan.FromSeconds(3))));
        await server.StartAsync();

        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
        };
        using var client = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://127.0.0.1:" + server.BoundPort.ToString(CultureInfo.InvariantCulture)),
            Timeout = TimeSpan.FromSeconds(10),
        };
        using var request = new HttpRequestMessage(HttpMethod.Get, "/endless")
        {
            Version = http2 ? HttpVersion.Version20 : HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(http2 ? HttpVersion.Version20 : HttpVersion.Version11, response.Version);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await using var stream = await response.Content.ReadAsStreamAsync();
        using var readDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var received = new MemoryStream();
        var buffer = new byte[1024];
        Exception? failure = null;
        try
        {
            while (true)
            {
                var read = await stream.ReadAsync(buffer, readDeadline.Token);
                if (read == 0) break;
                received.Write(buffer, 0, read);
            }
        }
        catch (Exception exception)
        {
            failure = exception;
        }
        Assert.False(readDeadline.IsCancellationRequested, "The total-timeout abort was not visible to the client.");
        Assert.NotNull(failure);
        var text = Encoding.UTF8.GetString(received.ToArray());
        Assert.StartsWith("data: 0\n\n", text, StringComparison.Ordinal);
        Assert.DoesNotContain("data: 99", text, StringComparison.Ordinal);
        upstream.AssertNoHandlerErrors();
    }
}
