using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.H3Bridge.Tests;

public sealed class BearerIntrospectionServerTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    [Fact]
    public async Task ActiveToken_ReturnsExactGoContract()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        await using var server = new BearerIntrospectionServer(tokens);
        await server.StartAsync();
        Uri endpoint = server.Endpoint ?? throw new InvalidOperationException("The introspection server has no endpoint.");
        Assert.Equal("127.0.0.1", endpoint.Host);
        Assert.Equal("http", endpoint.Scheme);
        Assert.Equal("/introspect", endpoint.AbsolutePath);
        Assert.Equal(server.BoundPort, endpoint.Port);

        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-laptop");
        string secret = issued.RevealSecret();
        using HttpClient client = IntrospectionTestHttp.CreateClient();
        using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(endpoint, HttpMethod.Post, "Bearer " + secret);
        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(HttpVersion.Version20, response.Version);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-store", Assert.Single(response.Headers.GetValues("Cache-Control")));
        Assert.False(response.Headers.Contains("Server"));
        Assert.Empty(response.Headers.WwwAuthenticate);

        byte[] bodyBytes = await response.Content.ReadAsByteArrayAsync();
        string body = Encoding.UTF8.GetString(bodyBytes);
        Assert.False(body.Contains(secret, StringComparison.Ordinal));
        Assert.False(response.Headers.ToString().Contains(secret, StringComparison.Ordinal));
        Assert.Equal((long)bodyBytes.Length, response.Content.Headers.ContentLength);
        using JsonDocument document = JsonDocument.Parse(bodyBytes);
        JsonElement root = document.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.Equal(3, root.EnumerateObject().Count());
        Assert.True(root.GetProperty("active").GetBoolean());
        Assert.Equal(issued.DeviceId.ToString("D"), root.GetProperty("sub").GetString());
        Assert.Equal(issued.TokenId.ToString("D"), root.GetProperty("jti").GetString());
    }

    [Fact]
    public async Task InvalidAuthorization_ReturnsUniformEmpty401()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        await using var server = new BearerIntrospectionServer(tokens);
        await server.StartAsync();
        Uri endpoint = server.Endpoint ?? throw new InvalidOperationException("The introspection server has no endpoint.");

        using IssuedBearerToken valid = await tokens.IssueAsync("valid-synthetic");
        string validSecret = valid.RevealSecret();
        using IssuedBearerToken expired = await tokens.IssueAsync("expired-synthetic", TimeSpan.FromMinutes(1));
        string expiredSecret = expired.RevealSecret();
        using IssuedBearerToken revoked = await tokens.IssueAsync("revoked-synthetic");
        string revokedSecret = revoked.RevealSecret();
        Assert.True(await tokens.RevokeAsync(revoked.TokenId));
        time.Advance(TimeSpan.FromMinutes(2));

        string unknownSecret = new('A', 43);
        string[] secrets = [validSecret, expiredSecret, revokedSecret];
        (string Name, string[] Headers)[] cases =
        [
            ("missing", []),
            ("other-scheme", ["Basic " + validSecret]),
            ("wrong-scheme", ["Token " + validSecret]),
            ("empty-bearer", ["Bearer"]),
            ("missing-separator", ["Bearer" + validSecret]),
            ("short-token", ["Bearer abc"]),
            ("noncanonical-token", ["Bearer " + new string('!', 43)]),
            ("unknown-token", ["Bearer " + unknownSecret]),
            ("expired-token", ["Bearer " + expiredSecret]),
            ("revoked-token", ["Bearer " + revokedSecret]),
            ("duplicate-valid", ["Bearer " + validSecret, "Bearer " + validSecret]),
            ("valid-and-garbage", ["Bearer " + validSecret, "Bearer garbage"]),
            ("garbage-and-valid", ["Bearer garbage", "Bearer " + validSecret]),
            ("oversized-header", ["Bearer " + new string('A', 2000)]),
        ];

        using var client = IntrospectionTestHttp.CreateClient();
        foreach ((string name, string[] headers) in cases)
        {
            using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(endpoint, HttpMethod.Post, headers);
            using HttpResponseMessage response = await client.SendAsync(request);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.Unauthorized));
            foreach (string secret in secrets)
            {
                Assert.False(response.Headers.ToString().Contains(secret, StringComparison.Ordinal), name + " leaked a token through response headers.");
            }
        }

        using (HttpRequestMessage queryRequest = IntrospectionTestHttp.CreateRequest(new Uri(endpoint.AbsoluteUri + "?access_token=" + validSecret), HttpMethod.Post))
        {
            using HttpResponseMessage response = await client.SendAsync(queryRequest);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.Unauthorized));
        }

        using (HttpRequestMessage headerRequest = IntrospectionTestHttp.CreateRequest(endpoint, HttpMethod.Post))
        {
            Assert.True(headerRequest.Headers.TryAddWithoutValidation("X-Authorization", "Bearer " + validSecret));
            using HttpResponseMessage response = await client.SendAsync(headerRequest);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.Unauthorized));
        }
    }

    [Fact]
    public async Task NonPost_WrongPath_AndUnknownPaths_AreRejected()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        await using var server = new BearerIntrospectionServer(tokens, new BearerIntrospectionServerOptions { Path = "/v1/custom-introspect" });
        await server.StartAsync();
        Uri endpoint = server.Endpoint ?? throw new InvalidOperationException("The introspection server has no endpoint.");
        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-method-test");
        string secret = issued.RevealSecret();

        using var client = IntrospectionTestHttp.CreateClient();
        foreach (HttpMethod method in new[] { HttpMethod.Get, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
        {
            using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(endpoint, method, "Bearer " + secret);
            using HttpResponseMessage response = await client.SendAsync(request);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.MethodNotAllowed));
            Assert.Equal("POST", Assert.Single(response.Content.Headers.GetValues("Allow")));
        }

        Uri[] wrongPaths = [new(endpoint, "/introspect"), new(endpoint.AbsoluteUri + "/")];
        foreach (Uri wrongPath in wrongPaths)
        {
            using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(wrongPath, HttpMethod.Post, "Bearer " + secret);
            using HttpResponseMessage response = await client.SendAsync(request);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.NotFound));
        }
    }

    [Fact]
    public async Task TokenServiceFailure_Returns503WithNoDetails()
    {
        var time = new ManualTimeProvider(Start);
        var store = new InMemoryBearerTokenStore();
        var issuingService = new BearerTokenService(store, time);
        using IssuedBearerToken issued = await issuingService.IssueAsync("synthetic-failure");
        string secret = issued.RevealSecret();
        var failingService = new BearerTokenService(new ThrowingBearerTokenStore(store), time);
        await using var server = new BearerIntrospectionServer(failingService);
        await server.StartAsync();
        Uri endpoint = server.Endpoint ?? throw new InvalidOperationException("The introspection server has no endpoint.");

        using HttpClient client = IntrospectionTestHttp.CreateClient();
        using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(endpoint, HttpMethod.Post, "Bearer " + secret);
        using HttpResponseMessage response = await client.SendAsync(request);
        byte[] body = await AssertEmptyAsync(response, HttpStatusCode.ServiceUnavailable);
        Assert.Empty(body);
        Assert.False(response.Headers.ToString().Contains("Synthetic", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Lifecycle_StartOnce_StopReleasesPort_DisposeIsFinal()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        await using var server = new BearerIntrospectionServer(tokens, new BearerIntrospectionServerOptions { Path = "/v1/custom-introspect" });
        Assert.Null(server.Endpoint);
        Assert.Equal(0, server.BoundPort);
        await server.StartAsync();
        Uri endpoint = server.Endpoint ?? throw new InvalidOperationException("The introspection server has no endpoint.");
        int port = server.BoundPort;
        Assert.Equal(port, endpoint.Port);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await server.StartAsync());

        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-lifecycle");
        using (HttpClient client = IntrospectionTestHttp.CreateClient())
        {
            using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(endpoint, HttpMethod.Post, "Bearer " + issued.RevealSecret());
            using HttpResponseMessage response = await client.SendAsync(request);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.NotEmpty(await response.Content.ReadAsByteArrayAsync());
        }

        await server.StopAsync();
        await server.StopAsync();
        Assert.Equal(port, server.BoundPort);
        Assert.Same(endpoint, server.Endpoint);
        using (var rebound = new TcpListener(IPAddress.Loopback, port))
        {
            rebound.Start();
            rebound.Stop();
        }

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await server.StartAsync());
        await server.DisposeAsync();
        await server.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await server.StartAsync());
    }

    private static async Task<byte[]> AssertEmptyAsync(HttpResponseMessage response, HttpStatusCode expected)
    {
        Assert.Equal(expected, response.StatusCode);
        byte[] body = await response.Content.ReadAsByteArrayAsync();
        Assert.Empty(body);
        Assert.Equal(0L, response.Content.Headers.ContentLength);
        Assert.Null(response.Content.Headers.ContentType);
        Assert.Equal("no-store", Assert.Single(response.Headers.GetValues("Cache-Control")));
        Assert.Empty(response.Headers.WwwAuthenticate);
        Assert.False(response.Headers.Contains("Server"));
        return body;
    }
}
