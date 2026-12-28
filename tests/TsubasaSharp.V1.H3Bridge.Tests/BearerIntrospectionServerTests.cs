using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.H3Bridge.Tests;

public sealed class BearerIntrospectionServerTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);

    private static (H3LocalTrust Trust, byte[] Key) NewTrust(TimeProvider? time = null)
    {
        byte[] key = H3LocalTrust.GenerateKey();
        return (new H3LocalTrust(key, time), key);
    }

    private static Uri RequireEndpoint(BearerIntrospectionServer server)
        => server.Endpoint ?? throw new InvalidOperationException("The introspection server has no endpoint.");

    private static void AddHeader(HttpRequestMessage request, string name, string value)
    {
        if (!request.Headers.TryAddWithoutValidation(name, value))
        {
            throw new InvalidOperationException("The synthetic request header could not be added.");
        }
    }

    private static HttpRequestMessage CreateChallengeRequest(Uri endpoint, byte[] key, byte[] clientNonce, Action<HttpRequestMessage>? mutate = null)
    {
        HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(endpoint, HttpMethod.Post);
        AddHeader(request, H3LocalTrust.PhaseHeader, H3LocalTrust.ChallengePhase);
        AddHeader(request, H3LocalTrust.NonceHeader, H3LocalTrust.EncodeBase64Url(clientNonce));
        AddHeader(request, H3LocalTrust.ProofHeader, H3LocalTrust.EncodeBase64Url(
            LocalTrustTestCrypto.IntrospectChallengeRequest(key, endpoint.AbsolutePath, clientNonce)));
        mutate?.Invoke(request);
        return request;
    }

    [Fact]
    public async Task ActiveToken_ReturnsSignedFourFieldContractAndSingleUseCapability()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        Assert.Equal("127.0.0.1", endpoint.Host);
        Assert.Equal("http", endpoint.Scheme);
        Assert.Equal("/introspect", endpoint.AbsolutePath);
        Assert.Equal(server.BoundPort, endpoint.Port);

        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-laptop");
        string secret = issued.RevealSecret();
        using var peer = new LocalTrustHttpPeer(endpoint, key);
        using HttpResponseMessage response = await peer.AuthenticateAsync("Bearer " + secret);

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
        Assert.True(peer.VerifyResponseProof(response, bodyBytes));
        using JsonDocument document = JsonDocument.Parse(bodyBytes);
        JsonElement root = document.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.Equal(4, root.EnumerateObject().Count());
        Assert.True(root.GetProperty("active").GetBoolean());
        string expectedSubject = issued.DeviceId.ToString("D");
        string expectedTokenId = issued.TokenId.ToString("D");
        Assert.Equal(expectedSubject, root.GetProperty("sub").GetString());
        Assert.Equal(expectedTokenId, root.GetProperty("jti").GetString());
        string capability = root.GetProperty(H3LocalTrust.CapabilityProperty).GetString()
            ?? throw new InvalidOperationException("The active response has no fabric capability.");
        Assert.True(H3LocalTrust.TryDecodeBase64Url32(capability, out byte[] rawCapability));
        Assert.Contains(rawCapability, value => value != 0);
        Assert.True(trust.TryRedeemCapability(rawCapability, expectedSubject, expectedTokenId));
        Assert.False(trust.TryRedeemCapability(rawCapability, expectedSubject, expectedTokenId));

        using HttpResponseMessage secondResponse = await peer.AuthenticateAsync("Bearer " + secret);
        Assert.Equal(HttpStatusCode.OK, secondResponse.StatusCode);
        byte[] secondBody = await secondResponse.Content.ReadAsByteArrayAsync();
        Assert.True(peer.VerifyResponseProof(secondResponse, secondBody));
        using JsonDocument secondDocument = JsonDocument.Parse(secondBody);
        string secondCapability = secondDocument.RootElement.GetProperty(H3LocalTrust.CapabilityProperty).GetString()
            ?? throw new InvalidOperationException("The second active response has no fabric capability.");
        Assert.NotEqual(capability, secondCapability);
        Assert.True(H3LocalTrust.TryDecodeBase64Url32(secondCapability, out byte[] secondRaw));
        Assert.True(trust.TryRedeemCapability(secondRaw, expectedSubject, expectedTokenId));
    }

    [Fact]
    public async Task InvalidAuthorization_ReturnsUniformEmpty401AfterVerifiedChallenge()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);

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
        (string Name, string Header)[] cases =
        [
            ("other-scheme", "Basic " + validSecret),
            ("wrong-scheme", "Token " + validSecret),
            ("empty-bearer", "Bearer"),
            ("missing-separator", "Bearer" + validSecret),
            ("short-token", "Bearer abc"),
            ("noncanonical-token", "Bearer " + new string('!', 43)),
            ("unknown-token", "Bearer " + unknownSecret),
            ("expired-token", "Bearer " + expiredSecret),
            ("revoked-token", "Bearer " + revokedSecret),
            ("oversized-header", "Bearer " + new string('A', 2000)),
        ];

        foreach ((string name, string header) in cases)
        {
            using var peer = new LocalTrustHttpPeer(endpoint, key);
            using HttpResponseMessage response = await peer.AuthenticateAsync(header);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.Unauthorized));
            foreach (string secret in secrets)
            {
                Assert.False(response.Headers.ToString().Contains(secret, StringComparison.Ordinal), name + " leaked a token through response headers.");
            }
        }

        using (var validPeer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage response = await validPeer.AuthenticateAsync("Bearer " + validSecret);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
    }

    [Fact]
    public async Task LocalTrustFailures_AreRejectedWithEmpty400()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-local-trust");
        string secret = issued.RevealSecret();

        using (var client = IntrospectionTestHttp.CreateClient())
        {
            using HttpRequestMessage legacy = IntrospectionTestHttp.CreateRequest(endpoint, HttpMethod.Post, "Bearer " + secret);
            using HttpResponseMessage response = await client.SendAsync(legacy);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        byte[] c1 = LocalTrustHttpPeer.NewNonce();
        byte[] wrongKey = H3LocalTrust.GenerateKey();
        using (var client = IntrospectionTestHttp.CreateClient())
        {
            using HttpRequestMessage wrongKeyRequest = CreateChallengeRequest(endpoint, wrongKey, c1);
            using HttpResponseMessage response = await client.SendAsync(wrongKeyRequest);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
            Assert.False(response.Headers.Contains(H3LocalTrust.ServerNonceHeader));
            Assert.False(response.Headers.Contains(H3LocalTrust.ProofHeader));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpRequestMessage challengeWithToken = CreateChallengeRequest(
                endpoint, key, c1, request => AddHeader(request, "Authorization", "Bearer " + secret));
            using HttpResponseMessage response = await peer.Client.SendAsync(challengeWithToken);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage challenge = await peer.BeginChallengeAsync();
            using HttpRequestMessage tamperedProof = peer.CreateAuthenticateRequest(["Bearer " + secret], mutate: request =>
            {
                request.Headers.Remove(H3LocalTrust.ProofHeader);
                AddHeader(request, H3LocalTrust.ProofHeader, H3LocalTrust.EncodeBase64Url(new byte[H3LocalTrust.ValueSize]));
            });
            using HttpResponseMessage response = await peer.Client.SendAsync(tamperedProof);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage challenge = await peer.BeginChallengeAsync();
            using HttpRequestMessage tamperedNonce = peer.CreateAuthenticateRequest(["Bearer " + secret], mutate: request =>
            {
                request.Headers.Remove(H3LocalTrust.ServerNonceHeader);
                AddHeader(request, H3LocalTrust.ServerNonceHeader, H3LocalTrust.EncodeBase64Url(LocalTrustHttpPeer.NewNonce()));
            });
            using HttpResponseMessage response = await peer.Client.SendAsync(tamperedNonce);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage challenge = await peer.BeginChallengeAsync();
            using HttpRequestMessage tamperedAuthorization = peer.CreateAuthenticateRequest(["Bearer " + secret], mutate: request =>
            {
                request.Headers.Remove("Authorization");
                AddHeader(request, "Authorization", "Bearer " + new string('Z', 43));
            });
            using HttpResponseMessage response = await peer.Client.SendAsync(tamperedAuthorization);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage challenge = await peer.BeginChallengeAsync();
            using HttpRequestMessage missingAuthorization = peer.CreateAuthenticateRequest([]);
            using HttpResponseMessage response = await peer.Client.SendAsync(missingAuthorization);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage challenge = await peer.BeginChallengeAsync();
            using HttpRequestMessage duplicateAuthorization = peer.CreateAuthenticateRequest(["Bearer " + secret, "Bearer " + secret]);
            using HttpResponseMessage response = await peer.Client.SendAsync(duplicateAuthorization);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using (var first = new LocalTrustHttpPeer(endpoint, key))
        using (var second = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage challenge = await first.BeginChallengeAsync();
            using HttpRequestMessage crossConnection = first.CreateAuthenticateRequest(["Bearer " + secret]);
            using HttpResponseMessage response = await second.Client.SendAsync(crossConnection);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage challenge = await peer.BeginChallengeAsync();
            byte[] authNonce = LocalTrustHttpPeer.NewNonce();
            using (HttpRequestMessage firstUse = peer.CreateAuthenticateRequest(["Bearer " + secret], authNonce))
            using (HttpResponseMessage firstResponse = await peer.Client.SendAsync(firstUse))
            {
                Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);
                byte[] body = await firstResponse.Content.ReadAsByteArrayAsync();
                Assert.True(peer.VerifyResponseProof(firstResponse, body));
            }

            using HttpRequestMessage replay = peer.CreateAuthenticateRequest(["Bearer " + secret], authNonce);
            using HttpResponseMessage replayResponse = await peer.Client.SendAsync(replay);
            Assert.Empty(await AssertEmptyAsync(replayResponse, HttpStatusCode.BadRequest));
        }
    }

    [Fact]
    public async Task ChallengeExpiresUsingLocalTrustClock()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust(time);
        await using var server = new BearerIntrospectionServer(tokens, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-expiry");
        using var peer = new LocalTrustHttpPeer(endpoint, key);
        using (HttpResponseMessage challenge = await peer.BeginChallengeAsync())
        {
        }

        time.Advance(TimeSpan.FromSeconds(5));
        using HttpRequestMessage request = peer.CreateAuthenticateRequest(["Bearer " + issued.RevealSecret()]);
        using HttpResponseMessage response = await peer.Client.SendAsync(request);
        Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
    }

    [Fact]
    public async Task NonPost_WrongPath_AndUnknownPaths_AreRejected()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust, new BearerIntrospectionServerOptions { Path = "/v1/custom-introspect" });
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-method-test");
        string secret = issued.RevealSecret();
        using var client = IntrospectionTestHttp.CreateClient();

        foreach (HttpMethod method in new[] { HttpMethod.Get, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
        {
            using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(endpoint, method, "Bearer " + secret);
            using HttpResponseMessage response = await client.SendAsync(request);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
            Assert.False(response.Content.Headers.Contains("Allow"));
        }

        Uri[] wrongPaths = [new(endpoint, "/introspect"), new(endpoint.AbsoluteUri + "/")];
        foreach (Uri wrongPath in wrongPaths)
        {
            using HttpRequestMessage request = IntrospectionTestHttp.CreateRequest(wrongPath, HttpMethod.Post, "Bearer " + secret);
            using HttpResponseMessage response = await client.SendAsync(request);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.NotFound));
        }

        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage response = await peer.AuthenticateAsync("Bearer " + secret);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            byte[] body = await response.Content.ReadAsByteArrayAsync();
            Assert.True(peer.VerifyResponseProof(response, body));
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
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(failingService, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);

        using var peer = new LocalTrustHttpPeer(endpoint, key);
        using HttpResponseMessage response = await peer.AuthenticateAsync("Bearer " + secret);
        Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.ServiceUnavailable));
        Assert.False(response.Headers.ToString().Contains("Synthetic", StringComparison.Ordinal));
        Assert.False(response.Headers.Contains(H3LocalTrust.ProofHeader));
    }

    [Fact]
    public async Task Revalidate_ActiveToken_ReturnsSignedThreeFieldIdentityWithoutCapability()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-revalidate-active");
        string secret = issued.RevealSecret();
        using var peer = new LocalTrustHttpPeer(endpoint, key);
        using HttpResponseMessage response = await peer.RevalidateAsync("Bearer " + secret);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("no-store", Assert.Single(response.Headers.GetValues("Cache-Control")));
        Assert.False(response.Headers.Contains("Server"));
        Assert.Empty(response.Headers.WwwAuthenticate);
        byte[] bodyBytes = await response.Content.ReadAsByteArrayAsync();
        Assert.False(Encoding.UTF8.GetString(bodyBytes).Contains(secret, StringComparison.Ordinal));
        Assert.False(response.Headers.ToString().Contains(secret, StringComparison.Ordinal));
        Assert.Equal((long)bodyBytes.Length, response.Content.Headers.ContentLength);
        Assert.True(peer.VerifyRevalidateResponseProof(response, bodyBytes));
        Assert.False(peer.VerifyResponseProof(response, bodyBytes));
        using JsonDocument document = JsonDocument.Parse(bodyBytes);
        JsonElement root = document.RootElement;
        Assert.Equal(JsonValueKind.Object, root.ValueKind);
        Assert.Equal(3, root.EnumerateObject().Count());
        Assert.True(root.GetProperty("active").GetBoolean());
        Assert.Equal(issued.DeviceId.ToString("D"), root.GetProperty("sub").GetString());
        Assert.Equal(issued.TokenId.ToString("D"), root.GetProperty("jti").GetString());
        Assert.False(root.TryGetProperty(H3LocalTrust.CapabilityProperty, out _));
    }

    [Fact]
    public async Task Revalidate_InactiveTokens_ReturnUniformEmpty401()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        using IssuedBearerToken active = await tokens.IssueAsync("synthetic-revalidate-valid");
        using IssuedBearerToken revoked = await tokens.IssueAsync("synthetic-revalidate-revoked");
        using IssuedBearerToken rotated = await tokens.IssueAsync("synthetic-revalidate-rotated");
        using IssuedBearerToken expired = await tokens.IssueAsync("synthetic-revalidate-expired", TimeSpan.FromMinutes(1));
        Assert.True(await tokens.RevokeAsync(revoked.TokenId));
        BearerTokenRotationResult rotation = await tokens.RotateAsync(rotated.TokenId);
        using IssuedBearerToken successor = rotation.Issued
            ?? throw new InvalidOperationException("The synthetic successor token was not issued.");
        time.Advance(TimeSpan.FromMinutes(2));
        (string Name, string Header)[] cases =
        [
            ("revoked", "Bearer " + revoked.RevealSecret()),
            ("rotated", "Bearer " + rotated.RevealSecret()),
            ("expired", "Bearer " + expired.RevealSecret()),
            ("unknown", "Bearer " + new string('A', 43)),
        ];

        foreach ((string name, string header) in cases)
        {
            using var peer = new LocalTrustHttpPeer(endpoint, key);
            using HttpResponseMessage response = await peer.RevalidateAsync(header);
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.Unauthorized));
            Assert.False(response.Headers.Contains(H3LocalTrust.ProofHeader), name + " failure must not be signed.");
            Assert.False(response.Headers.ToString().Contains(header, StringComparison.Ordinal), name + " leaked the presented token.");
        }

        using var activePeer = new LocalTrustHttpPeer(endpoint, key);
        using HttpResponseMessage valid = await activePeer.RevalidateAsync("Bearer " + active.RevealSecret());
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
        Assert.True(activePeer.VerifyRevalidateResponseProof(valid, await valid.Content.ReadAsByteArrayAsync()));
    }

    [Fact]
    public async Task Revalidate_RequiresRevalidateProofDomainAndConsumesChallengeOnBadProof()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-revalidate-domain");
        string authorization = "Bearer " + issued.RevealSecret();
        using var peer = new LocalTrustHttpPeer(endpoint, key);
        using (HttpResponseMessage challenge = await peer.BeginChallengeAsync())
        {
        }

        using (HttpRequestMessage authenticateDomain = peer.CreateRevalidateRequest([authorization], authenticateDomainProof: true))
        using (HttpResponseMessage response = await peer.Client.SendAsync(authenticateDomain))
        {
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
            Assert.False(response.Headers.Contains(H3LocalTrust.ProofHeader));
        }

        using (HttpRequestMessage replayWithoutChallenge = peer.CreateRevalidateRequest([authorization]))
        using (HttpResponseMessage response = await peer.Client.SendAsync(replayWithoutChallenge))
        {
            Assert.Empty(await AssertEmptyAsync(response, HttpStatusCode.BadRequest));
        }

        using HttpResponseMessage valid = await peer.RevalidateAsync(authorization);
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
        byte[] body = await valid.Content.ReadAsByteArrayAsync();
        Assert.True(peer.VerifyRevalidateResponseProof(valid, body));
    }

    [Fact]
    public async Task Lifecycle_StartOnce_StopReleasesPort_DisposeIsFinal()
    {
        var time = new ManualTimeProvider(Start);
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore(), time);
        var (trust, key) = NewTrust();
        await using var server = new BearerIntrospectionServer(tokens, trust, new BearerIntrospectionServerOptions { Path = "/v1/custom-introspect" });
        Assert.Null(server.Endpoint);
        Assert.Equal(0, server.BoundPort);
        await server.StartAsync();
        Uri endpoint = RequireEndpoint(server);
        int port = server.BoundPort;
        Assert.Equal(port, endpoint.Port);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await server.StartAsync());

        using IssuedBearerToken issued = await tokens.IssueAsync("synthetic-lifecycle");
        using (var peer = new LocalTrustHttpPeer(endpoint, key))
        {
            using HttpResponseMessage response = await peer.AuthenticateAsync("Bearer " + issued.RevealSecret());
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            byte[] body = await response.Content.ReadAsByteArrayAsync();
            Assert.NotEmpty(body);
            Assert.True(peer.VerifyResponseProof(response, body));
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
