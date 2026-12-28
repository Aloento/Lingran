using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.V1.Cover;

namespace TsubasaSharp.V1.Auth.Tests;

public sealed class FrontDoorTests
{
    [Fact]
    public async Task FrontDoor_ProtectsOnlyRegisteredPaths_AndReturnsAuthenticatedClaimsToRoute()
    {
        await using FrontDoorTestApp app = await FrontDoorTestApp.StartAsync(simulatedTls13: true);
        using IssuedBearerToken issued = await app.Tokens.IssueAsync("workstation");
        string token = issued.RevealSecret();

        using HttpResponseMessage cover = await SendAsync(app.Client, HttpMethod.Get, "/cover");
        Assert.Equal(HttpStatusCode.OK, cover.StatusCode);
        Assert.Equal("cover", await cover.Content.ReadAsStringAsync());

        using HttpResponseMessage nearMiss = await SendAsync(app.Client, HttpMethod.Get, "/api/session/");
        Assert.Equal(HttpStatusCode.OK, nearMiss.StatusCode);
        Assert.Equal("cover", await nearMiss.Content.ReadAsStringAsync());

        using HttpResponseMessage missing = await SendAsync(app.Client, HttpMethod.Get, "/api/session");
        await AssertEmptyAsync(missing, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        Assert.Equal(0, app.RouteCalls);

        using HttpResponseMessage validGet = await SendAsync(app.Client, HttpMethod.Get, "/api/session", "Bearer " + token);
        Assert.Equal(HttpStatusCode.OK, validGet.StatusCode);
        Assert.Equal($"protected|{issued.TokenId:D}|{issued.DeviceId:D}|True", await validGet.Content.ReadAsStringAsync());
        Assert.Equal(1, app.RouteCalls);

        using HttpResponseMessage validPost = await SendAsync(app.Client, HttpMethod.Post, "/api/session", "Bearer " + token);
        Assert.Equal(HttpStatusCode.OK, validPost.StatusCode);
        Assert.Equal("protected-post", await validPost.Content.ReadAsStringAsync());
        Assert.Equal(2, app.RouteCalls);

        using HttpResponseMessage unauthenticatedWrongMethod = await SendAsync(app.Client, HttpMethod.Put, "/api/session");
        await AssertEmptyAsync(unauthenticatedWrongMethod, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        Assert.False(unauthenticatedWrongMethod.Headers.Contains("Allow"));
        Assert.False(unauthenticatedWrongMethod.Content.Headers.Contains("Allow"));
        Assert.Equal(2, app.RouteCalls);

        using HttpResponseMessage wrongMethod = await SendAsync(app.Client, HttpMethod.Put, "/api/session", "Bearer " + token);
        await AssertEmptyAsync(wrongMethod, HttpStatusCode.MethodNotAllowed);
        string allow = string.Join(", ", (wrongMethod.Headers.TryGetValues("Allow", out IEnumerable<string>? headerValues) ? headerValues : []).Concat(wrongMethod.Content.Headers.TryGetValues("Allow", out IEnumerable<string>? contentValues) ? contentValues : []));
        Assert.Equal(["GET", "POST"], allow.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal(2, app.RouteCalls);

        string logs = string.Join('\n', app.Logs.Messages);
        Assert.DoesNotContain(token, logs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task FrontDoor_AllCredentialFailures_ReturnTheSameStandardChallenge()
    {
        await using FrontDoorTestApp app = await FrontDoorTestApp.StartAsync(simulatedTls13: true);
        using IssuedBearerToken good = await app.Tokens.IssueAsync("good");
        using IssuedBearerToken expired = await app.Tokens.IssueAsync("expired", TimeSpan.FromMinutes(5));
        using IssuedBearerToken revoked = await app.Tokens.IssueAsync("revoked");
        Assert.True(await app.Tokens.RevokeAsync(revoked.TokenId));
        app.Time.Advance(TimeSpan.FromMinutes(6));

        string goodToken = good.RevealSecret();
        string expiredToken = expired.RevealSecret();
        string revokedToken = revoked.RevealSecret();
        string unknownToken = new('A', BearerTokenFormat.EncodedSecretLength);
        string?[] candidates =
        [
            null,
            string.Empty,
            "Bearer",
            "Bearer ",
            "Bearer short",
            "Basic dGVzdA==",
            "Bearer " + unknownToken,
            "Bearer " + expiredToken,
            "Bearer " + revokedToken,
            "Bearer " + goodToken + " extra",
        ];

        UnauthorizedSnapshot? baseline = null;
        foreach (string? authorization in candidates)
        {
            using HttpResponseMessage response = await SendAsync(app.Client, HttpMethod.Get, "/api/session", authorization);
            UnauthorizedSnapshot snapshot = await ReadChallengeAsync(response);
            baseline ??= snapshot;
            Assert.Equal(baseline, snapshot);
        }

        Assert.Equal(0, app.RouteCalls);
        using HttpResponseMessage valid = await SendAsync(app.Client, HttpMethod.Get, "/api/session", "Bearer " + goodToken);
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
        Assert.Equal(1, app.RouteCalls);

        string logs = string.Join('\n', app.Logs.Messages);
        foreach (string secret in new[] { goodToken, expiredToken, revokedToken, unknownToken })
        {
            Assert.DoesNotContain(secret, logs, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task FrontDoor_EarlyDataAndPlaintext_AreRejectedBeforeRouteOrAuthentication()
    {
        await using (FrontDoorTestApp tls13 = await FrontDoorTestApp.StartAsync(simulatedTls13: true))
        {
            using IssuedBearerToken issued = await tls13.Tokens.IssueAsync("workstation");
            string token = issued.RevealSecret();

            using HttpResponseMessage early = await SendAsync(tls13.Client, HttpMethod.Get, "/api/session", "Bearer " + token, earlyData: "1");
            await AssertEmptyAsync(early, (HttpStatusCode)425);
            Assert.Equal(0, tls13.RouteCalls);

            using HttpResponseMessage earlyZero = await SendAsync(tls13.Client, HttpMethod.Get, "/api/session", earlyData: "0");
            await AssertEmptyAsync(earlyZero, (HttpStatusCode)425);
            Assert.Equal(0, tls13.RouteCalls);

            using HttpResponseMessage valid = await SendAsync(tls13.Client, HttpMethod.Get, "/api/session", "Bearer " + token);
            Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
            Assert.Equal(1, tls13.RouteCalls);
        }

        await using (FrontDoorTestApp plaintext = await FrontDoorTestApp.StartAsync(simulatedTls13: false))
        {
            using IssuedBearerToken issued = await plaintext.Tokens.IssueAsync("workstation");
            string token = issued.RevealSecret();

            using HttpResponseMessage protectedGet = await SendAsync(plaintext.Client, HttpMethod.Get, "/api/session", "Bearer " + token);
            await AssertEmptyAsync(protectedGet, HttpStatusCode.Forbidden);

            using HttpResponseMessage protectedPost = await SendAsync(plaintext.Client, HttpMethod.Post, "/api/session", "Bearer " + token);
            await AssertEmptyAsync(protectedPost, HttpStatusCode.Forbidden);
            Assert.Equal(0, plaintext.RouteCalls);

            using HttpResponseMessage unregistered = await SendAsync(plaintext.Client, HttpMethod.Get, "/cover");
            Assert.Equal(HttpStatusCode.OK, unregistered.StatusCode);
            Assert.Equal("cover", await unregistered.Content.ReadAsStringAsync());
        }
    }

    [Fact]
    public async Task FrontDoor_ConcurrentValidRequests_AreAllServedWithAuthenticatedIdentity()
    {
        await using FrontDoorTestApp app = await FrontDoorTestApp.StartAsync(simulatedTls13: true);
        using IssuedBearerToken issued = await app.Tokens.IssueAsync("workstation");
        string token = issued.RevealSecret();
        string expected = $"protected|{issued.TokenId:D}|{issued.DeviceId:D}|True";

        Task<string>[] requests = Enumerable.Range(0, 32).Select(async _ =>
        {
            using HttpResponseMessage response = await SendAsync(app.Client, HttpMethod.Get, "/api/session", "Bearer " + token);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return await response.Content.ReadAsStringAsync();
        }).ToArray();
        string[] bodies = await Task.WhenAll(requests);

        Assert.All(bodies, body => Assert.Equal(expected, body));
        Assert.Equal(32, app.RouteCalls);
    }

    [Fact]
    public void FrontDoor_Builder_ValidatesRoutesMethodsPathsAndAuthenticationRegistration()
    {
        RequestDelegate handler = static _ => Task.CompletedTask;
        ServiceCollection services = new();
        services.AddOpaqueBearerToken();
        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Throws<InvalidOperationException>(() => BearerTokenFrontDoor.Create(provider, _ => { }));
        Assert.Throws<InvalidOperationException>(() => BearerTokenFrontDoor.Create(provider, routes =>
        {
            routes.AddGet("/api/session", handler);
            routes.AddGet("/api/session", handler);
        }));
        Assert.Throws<ArgumentNullException>(() => BearerTokenFrontDoor.Create(null!, _ => { }));

        using ServiceProvider withoutAuthentication = new ServiceCollection().BuildServiceProvider();
        Assert.Throws<InvalidOperationException>(() => BearerTokenFrontDoor.Create(withoutAuthentication, routes => routes.AddGet("/api/session", handler)));

        void ConfigureSingle(string method, string path)
        {
            BearerTokenFrontDoor.Create(provider, routes => routes.Add(method, path, handler));
        }

        Assert.Throws<ArgumentException>(() => ConfigureSingle("get", "/api/session"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("", "/api/session"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET ", "/api/session"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle(new string('A', 33), "/api/session"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET", ""));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET", "relative"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET", "/api/session?view=1"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET", "/api/session#fragment"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET", "/api\\session"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET", "/api\nsession"));
        Assert.Throws<ArgumentException>(() => ConfigureSingle("GET", "/" + new string('a', 1024)));

        BearerTokenFrontDoor door = BearerTokenFrontDoor.Create(provider, routes =>
        {
            routes.AddGet("/api/session", handler);
            routes.AddPost("/api/session", handler);
            routes.AddDelete("/api/session", handler);
            routes.Add("PURGE", "/api/session", handler);
            routes.AddGet("/" + new string('a', 1023), handler);
        });
        DefaultHttpContext context = new();
        context.Request.Path = "/api/session";
        Assert.True(door.Handles(context));
        context.Request.Path = "/api/session/";
        Assert.False(door.Handles(context));
        context.Request.Path = "/api/other";
        Assert.False(door.Handles(context));
        Assert.Throws<ArgumentNullException>(() => door.Handles(null!));
    }

    [Fact]
    public void FrontDoor_Handler_IsDirectlyAssignableToCoverRequestPreprocessor()
    {
        ServiceCollection services = new();
        services.AddOpaqueBearerToken();
        using ServiceProvider provider = services.BuildServiceProvider();
        BearerTokenFrontDoor door = BearerTokenFrontDoor.Create(provider, routes => routes.AddGet("/api/session", static _ => Task.CompletedTask));

        CoverRequestPreprocessor preprocessor = door.HandleAsync;
        CoverServerOptions options = new() { Preprocessor = preprocessor };

        Assert.Same(door, options.Preprocessor?.Target);
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpMethod method, string path, string? authorization = null, string? earlyData = null)
    {
        HttpRequestMessage request = new(method, path);
        if (authorization is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", authorization);
        }

        if (earlyData is not null)
        {
            request.Headers.TryAddWithoutValidation("Early-Data", earlyData);
        }

        try
        {
            return await client.SendAsync(request);
        }
        finally
        {
            request.Dispose();
        }
    }

    private static async Task<UnauthorizedSnapshot> ReadChallengeAsync(HttpResponseMessage response)
    {
        await AssertEmptyAsync(response, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        return new UnauthorizedSnapshot(
            (int)response.StatusCode,
            await response.Content.ReadAsStringAsync(),
            response.Headers.CacheControl?.NoStore == true,
            response.Content.Headers.ContentLength,
            response.Content.Headers.Contains("Content-Type"),
            Assert.Single(response.Headers.WwwAuthenticate.Select(static value => value.ToString())));
    }

    private static async Task AssertEmptyAsync(HttpResponseMessage response, HttpStatusCode status, bool expectBearerChallenge = false)
    {
        Assert.Equal(status, response.StatusCode);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync());
        Assert.Equal(0, response.Content.Headers.ContentLength);
        Assert.False(response.Content.Headers.Contains("Content-Type"));
        Assert.True(response.Headers.CacheControl?.NoStore == true);
        if (expectBearerChallenge)
        {
            Assert.Equal("Bearer", Assert.Single(response.Headers.WwwAuthenticate.Select(static value => value.ToString())));
        }
        else
        {
            Assert.False(response.Headers.Contains("WWW-Authenticate"));
        }
    }

    private sealed record UnauthorizedSnapshot(int Status, string Body, bool NoStore, long? ContentLength, bool HasContentType, string Challenge);
}
