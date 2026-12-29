using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;

namespace TsubasaSharp.HttpLane.Tests;

public sealed class HttpLaneOptionsTests
{
    private static readonly TimeSpan TestTimeout = LaneTestSupport.Timeout;

    [Fact]
    public void Defaults_MatchTheV0ContractAndAreSecureByDefault()
    {
        var client = new HttpLaneClientOptions();
        Assert.Equal(new Uri("https://example.com/api/stream"), client.Endpoint);
        Assert.Null(client.BearerToken);
        Assert.Equal(16384, client.MaxPacketSize);
        Assert.Equal(256, client.OutboundQueueCapacity);
        Assert.Equal(256 * 1024, client.MaxWriteBatchBytes);
        Assert.Equal(16 * 1024 * 1024, client.InitialHttp2StreamWindowSize);
        Assert.False(client.AllowInsecureLoopback);
        Assert.Null(client.OnPacketReceived);
        Assert.Null(client.OnClosed);

        var serverOptions = new HttpLaneServerOptions();
        var server = new HttpLaneServer(serverOptions);
        Assert.Same(serverOptions, server.Options);
        Assert.Equal("/api/stream", server.Options.Path);
        Assert.Equal(16384, server.Options.MaxPacketSize);
        Assert.Equal(4, server.Options.MaxConcurrentLanes);
        Assert.Equal(256, server.Options.OutboundQueueCapacity);
        Assert.Equal(256 * 1024, server.Options.MaxWriteBatchBytes);
        Assert.True(server.Options.RequireHttps);
        Assert.False(server.Options.AllowGroupedLanes);
        Assert.False(server.Options.RequireGroupedLanes);
        Assert.Null(server.Options.OnLaneStartedAsync);
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Theory]
    [InlineData("http://example.com/api/stream", false)]
    [InlineData("http://example.com/api/stream", true)]
    [InlineData("http://127.0.0.1:5000/api/stream", false)]
    [InlineData("http://[::1]:5000/api/stream", false)]
    [InlineData("https://user:password@example.com/api/stream", true)]
    [InlineData("ftp://example.com/stream", true)]
    [InlineData("/api/stream", true)]
    public async Task Client_RejectsUnsafeEndpointsBeforeOpeningAConnection(string endpoint, bool allowInsecureLoopback)
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = new Uri(endpoint, UriKind.RelativeOrAbsolute),
                BearerToken = "synthetic-not-a-real-token",
                AllowInsecureLoopback = allowInsecureLoopback,
            }).AsTask());
        Assert.Equal("Endpoint", exception.ParamName);
    }

    [Fact]
    public async Task Client_RejectsNullEndpoint()
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = null!,
                BearerToken = "synthetic-not-a-real-token",
            }).AsTask());
        Assert.Equal("Endpoint", exception.ParamName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public async Task Client_RequiresBearerToken(string? token)
    {
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = new Uri("https://example.com/api/stream"),
                BearerToken = token,
            }).AsTask());
        Assert.Equal("BearerToken", exception.ParamName);
    }

    [Theory]
    [InlineData(0, 16384)]
    [InlineData(1025, 16384)]
    [InlineData(32, 63)]
    [InlineData(32, 65536)]
    public async Task Client_RejectsInvalidPacketSizeAndQueueLimits(int queueCapacity, int maxPacketSize)
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = new Uri("https://example.com/api/stream"),
                BearerToken = "synthetic-not-a-real-token",
                OutboundQueueCapacity = queueCapacity,
                MaxPacketSize = maxPacketSize,
            }).AsTask());
    }

    [Theory]
    [InlineData("")]
    [InlineData("api/stream")]
    [InlineData("/api/stream?token=synthetic")]
    [InlineData("/api/stream#fragment")]
    [InlineData("/api/\nstream")]
    [InlineData("/api/\0stream")]
    public void Server_RejectsInvalidLanePaths(string path)
    {
        var exception = Assert.Throws<ArgumentException>(() => new HttpLaneServer(new HttpLaneServerOptions { Path = path }));
        Assert.Equal("Path", exception.ParamName);
    }

    [Fact]
    public void Server_AcceptsMaximumPathLengthAndRejectsLongerPath()
    {
        string maximum = "/" + new string('a', 2047);
        var server = new HttpLaneServer(new HttpLaneServerOptions { Path = maximum });
        Assert.Equal(maximum, server.Options.Path);

        string tooLong = "/" + new string('a', 2048);
        var exception = Assert.Throws<ArgumentException>(() => new HttpLaneServer(new HttpLaneServerOptions { Path = tooLong }));
        Assert.Equal("Path", exception.ParamName);
    }

    [Theory]
    [InlineData(0, 32, 16384)]
    [InlineData(1025, 32, 16384)]
    [InlineData(1, 0, 16384)]
    [InlineData(1, 1025, 16384)]
    [InlineData(1, 32, 63)]
    [InlineData(1, 32, 65536)]
    public void Server_RejectsInvalidPacketSizeConcurrencyAndQueueLimits(int maxConcurrentLanes, int queueCapacity, int maxPacketSize)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new HttpLaneServer(new HttpLaneServerOptions
        {
            MaxConcurrentLanes = maxConcurrentLanes,
            OutboundQueueCapacity = queueCapacity,
            MaxPacketSize = maxPacketSize,
        }));
    }

    [Fact]
    public async Task NonHttp2Request_IsRejectedBeforeAuthenticationWithStandardError()
    {
        var server = new HttpLaneServer(new HttpLaneServerOptions { RequireHttps = false });
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = "/api/stream";
        context.Request.Protocol = "HTTP/1.1";
        await using var body = new MemoryStream();
        context.Response.Body = body;

        bool handled = await server.TryHandleAsync(context);

        Assert.True(handled);
        Assert.Equal(505, context.Response.StatusCode);
        Assert.Equal("text/plain", context.Response.ContentType?.Split(';')[0]);
        Assert.Contains("no-store", context.Response.Headers.CacheControl.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("nosniff", context.Response.Headers.XContentTypeOptions.ToString());
        Assert.Empty(context.Response.Headers["WWW-Authenticate"].ToString());
        body.Position = 0;
        using var reader = new StreamReader(body);
        Assert.Equal("HTTP/2 is required.", await reader.ReadToEndAsync());
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RequireHttps_RejectsPlaintextBeforeBearerAuthentication(bool useValidToken)
    {
        int startedCount = 0;
        var server = new HttpLaneServer(new HttpLaneServerOptions
        {
            OnLaneStartedAsync = (_, _) =>
            {
                Interlocked.Increment(ref startedCount);
                return ValueTask.CompletedTask;
            },
        });
        await using var host = new LaneTestHost(server);
        using var httpClient = new HttpClient { Timeout = TestTimeout };
        using var request = new HttpRequestMessage(HttpMethod.Post, host.Endpoint)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent([]),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", useValidToken ? host.Token : new string('A', 43));

        using HttpResponseMessage response = await httpClient.SendAsync(request).WaitAsync(TestTimeout);

        Assert.Equal(StatusCodes.Status400BadRequest, (int)response.StatusCode);
        Assert.Equal("text/plain", response.Content.Headers.ContentType?.MediaType);
        Assert.Contains("no-store", response.Headers.CacheControl?.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.False(response.Headers.Contains("WWW-Authenticate"));
        Assert.Equal("HTTPS with TLS 1.3 is required.", await response.Content.ReadAsStringAsync().WaitAsync(TestTimeout));
        Assert.Equal(0, Volatile.Read(ref startedCount));
        Assert.Equal(0, server.ActiveLaneCount);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65534)]
    public async Task Client_RejectsTooSmallInitialHttp2StreamWindow(int windowSize)
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = new Uri("https://example.com/api/stream"),
                BearerToken = "synthetic-not-a-real-token",
                InitialHttp2StreamWindowSize = windowSize,
            }).AsTask());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(19)]
    [InlineData(16_388)]
    [InlineData(16 * 1024 * 1024 + 1)]
    public async Task Client_RejectsBatchSizeSmallerThanAFrameOrAboveBound(int batchSize)
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = new Uri("https://example.com/api/stream"),
                BearerToken = "synthetic-not-a-real-token",
                MaxWriteBatchBytes = batchSize,
            }).AsTask());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(16_388)]
    [InlineData(16 * 1024 * 1024 + 1)]
    public void Server_RejectsBatchSizeSmallerThanAFrameOrAboveBound(int batchSize)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new HttpLaneServer(new HttpLaneServerOptions { MaxWriteBatchBytes = batchSize }));
    }

    [Fact]
    public void Server_RejectsRequireGroupedLanesWithoutAllowGroupedLanes()
    {
        var exception = Assert.Throws<ArgumentException>(() => new HttpLaneServer(new HttpLaneServerOptions
        {
            RequireGroupedLanes = true,
        }));
        Assert.Equal("RequireGroupedLanes", exception.ParamName);
    }
}
