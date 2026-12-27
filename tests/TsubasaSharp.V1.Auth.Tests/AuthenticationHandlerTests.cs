using Microsoft.Extensions.DependencyInjection;

namespace TsubasaSharp.V1.Auth.Tests;

public sealed class AuthenticationHandlerTests
{
    [Fact]
    public async Task ValidToken_Returns200WithExpectedClaims_AndSchemeIsCaseInsensitive()
    {
        await using AuthTestHost host = await AuthTestHost.CreateAsync();
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("办公室笔记本");
        string token = issued.RevealSecret();

        using HttpRequestMessage request = AuthTestHost.CreateRequest("/protected", "Bearer " + token);
        using HttpResponseMessage response = await host.Client.SendAsync(request);
        Assert.Equal(200, (int)response.StatusCode);
        string body = await response.Content.ReadAsStringAsync();
        Assert.Equal($"{issued.DeviceId:D}|办公室笔记本|{issued.TokenId:D}|{issued.DeviceId:D}|办公室笔记本|True", body);
        Assert.DoesNotContain(token, body, StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("WWW-Authenticate"));

        using HttpRequestMessage lowerCase = AuthTestHost.CreateRequest("/protected", "bearer   " + token);
        using HttpResponseMessage lowerCaseResponse = await host.Client.SendAsync(lowerCase);
        Assert.Equal(200, (int)lowerCaseResponse.StatusCode);
    }

    [Fact]
    public async Task AnonymousEndpoints_AndUnknownPaths_AreNotTurnedInto401()
    {
        await using AuthTestHost host = await AuthTestHost.CreateAsync();

        using HttpRequestMessage anonymous = AuthTestHost.CreateRequest("/anonymous");
        using HttpResponseMessage anonymousResponse = await host.Client.SendAsync(anonymous);
        Assert.Equal(200, (int)anonymousResponse.StatusCode);
        Assert.Equal("anonymous-ok", await anonymousResponse.Content.ReadAsStringAsync());

        using HttpRequestMessage anonymousWithInvalidAuth = AuthTestHost.CreateRequest("/anonymous", "Basic anything");
        using HttpResponseMessage anonymousWithInvalidAuthResponse = await host.Client.SendAsync(anonymousWithInvalidAuth);
        Assert.Equal(200, (int)anonymousWithInvalidAuthResponse.StatusCode);
        Assert.Equal("anonymous-ok", await anonymousWithInvalidAuthResponse.Content.ReadAsStringAsync());

        using HttpRequestMessage missing = AuthTestHost.CreateRequest("/no-such-route");
        using HttpResponseMessage missingResponse = await host.Client.SendAsync(missing);
        Assert.Equal(404, (int)missingResponse.StatusCode);

        using HttpRequestMessage missingWithInvalidAuth = AuthTestHost.CreateRequest("/no-such-route", "Bearer not-a-token");
        using HttpResponseMessage missingWithInvalidAuthResponse = await host.Client.SendAsync(missingWithInvalidAuth);
        Assert.Equal(404, (int)missingWithInvalidAuthResponse.StatusCode);
    }

    [Fact]
    public async Task Forbid_ReturnsEmpty403_OnlyForAnAuthenticatedCaller()
    {
        await using AuthTestHost host = await AuthTestHost.CreateAsync();
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("forbid");

        using HttpRequestMessage authorized = AuthTestHost.CreateRequest("/forbid", "Bearer " + issued.RevealSecret());
        using HttpResponseMessage authorizedResponse = await host.Client.SendAsync(authorized);
        Assert.Equal(403, (int)authorizedResponse.StatusCode);
        Assert.Equal(string.Empty, await authorizedResponse.Content.ReadAsStringAsync());
        Assert.False(authorizedResponse.Headers.Contains("WWW-Authenticate"));

        using HttpRequestMessage anonymous = AuthTestHost.CreateRequest("/forbid");
        using HttpResponseMessage anonymousResponse = await host.Client.SendAsync(anonymous);
        Assert.Equal(401, (int)anonymousResponse.StatusCode);
    }

    [Fact]
    public async Task AllCredentialFailures_ProduceTheSameStandard401()
    {
        await using AuthTestHost host = await AuthTestHost.CreateAsync();
        using IssuedBearerToken valid = await host.Tokens.IssueAsync("valid");
        string validToken = valid.RevealSecret();

        using IssuedBearerToken expiring = await host.Tokens.IssueAsync("expiring", TimeSpan.FromHours(1));
        string expiringToken = expiring.RevealSecret();

        using IssuedBearerToken revoked = await host.Tokens.IssueAsync("revoked");
        string revokedToken = revoked.RevealSecret();
        Assert.True(await host.Tokens.RevokeAsync(revoked.TokenId));

        using IssuedBearerToken rotatedOld = await host.Tokens.IssueAsync("rotating");
        string rotatedOldToken = rotatedOld.RevealSecret();
        BearerTokenRotationResult rotation = await host.Tokens.RotateAsync(rotatedOld.TokenId);
        Assert.True(rotation.Succeeded);
        using IssuedBearerToken rotatedNew = rotation.Issued!;
        string rotatedNewToken = rotatedNew.RevealSecret();

        string unknownToken = new('A', 43);
        string malformedLastChar = rotatedNewToken[..42] + "+";
        string malformedPadding = rotatedNewToken[..42] + "=";
        string nonCanonicalLastChar = rotatedNewToken[..42] + "B";

        host.Time.Advance(TimeSpan.FromHours(1));
        Assert.False((await host.Tokens.AuthenticateAsync(expiringToken)).Succeeded);
        Assert.True((await host.Tokens.AuthenticateAsync(validToken)).Succeeded);
        Assert.True((await host.Tokens.AuthenticateAsync(rotatedNewToken)).Succeeded);

        (string Name, Func<HttpRequestMessage> Create)[] cases =
        [
            ("missing header", () => AuthTestHost.CreateRequest("/protected")),
            ("empty header", () => AuthTestHost.CreateRequest("/protected", string.Empty)),
            ("scheme only", () => AuthTestHost.CreateRequest("/protected", "Bearer")),
            ("scheme and spaces", () => AuthTestHost.CreateRequest("/protected", "Bearer   ")),
            ("wrong scheme", () => AuthTestHost.CreateRequest("/protected", "Basic " + validToken)),
            ("tab separator", () => AuthTestHost.CreateRequest("/protected", "Bearer\t" + validToken)),
            ("extra parameter", () => AuthTestHost.CreateRequest("/protected", "Bearer " + validToken + " extra")),
            ("duplicate authorization headers", () => AuthTestHost.CreateRequest("/protected", "Bearer " + validToken, "Bearer " + validToken)),
            ("malformed short", () => AuthTestHost.CreateRequest("/protected", "Bearer short")),
            ("malformed standard-base64 character", () => AuthTestHost.CreateRequest("/protected", "Bearer " + malformedLastChar)),
            ("malformed padding", () => AuthTestHost.CreateRequest("/protected", "Bearer " + malformedPadding)),
            ("non-canonical trailing bits", () => AuthTestHost.CreateRequest("/protected", "Bearer " + nonCanonicalLastChar)),
            ("unknown token", () => AuthTestHost.CreateRequest("/protected", "Bearer " + unknownToken)),
            ("expired token", () => AuthTestHost.CreateRequest("/protected", "Bearer " + expiringToken)),
            ("revoked token", () => AuthTestHost.CreateRequest("/protected", "Bearer " + revokedToken)),
            ("rotated token", () => AuthTestHost.CreateRequest("/protected", "Bearer " + rotatedOldToken)),
            ("token only in query string", () => AuthTestHost.CreateRequest("/protected?access_token=" + Uri.EscapeDataString(validToken))),
            ("token in another header", () => CreateCustomHeaderRequest("/protected", "X-Authorization", "Bearer " + validToken)),
        ];

        ResponseSnapshot? canonical = null;
        string? canonicalName = null;
        foreach ((string name, Func<HttpRequestMessage> create) in cases)
        {
            using HttpRequestMessage request = create();
            using HttpResponseMessage response = await host.Client.SendAsync(request);
            ResponseSnapshot snapshot = await SnapshotAsync(response);
            Assert.True(snapshot.Status == 401, $"Case '{name}' returned {snapshot.Status} instead of 401.");
            Assert.Equal(string.Empty, snapshot.Body);
            Assert.True(response.Headers.TryGetValues("WWW-Authenticate", out IEnumerable<string>? challenge));
            Assert.Equal(new[] { "Bearer" }, challenge.ToArray());
            Assert.False(response.Content.Headers.Contains("Content-Type"));

            foreach (string headerName in response.Headers.Select(header => header.Key).Concat(response.Content.Headers.Select(header => header.Key)))
            {
                Assert.DoesNotContain("tsubasa", headerName, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("vpn", headerName, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("tunnel", headerName, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("proxy", headerName, StringComparison.OrdinalIgnoreCase);
            }

            if (canonical is null)
            {
                canonical = snapshot;
                canonicalName = name;
            }
            else
            {
                Assert.True(canonical == snapshot, $"Case '{name}' differed from '{canonicalName}':\n{snapshot}\n---\n{canonical}");
            }
        }

        Assert.Equal(string.Empty, canonical!.Body);
        Assert.Equal(401, canonical.Status);
        foreach (string forbidden in new[] { "tsubasa", "vpn", "tunnel", "proxy", "ts1" })
        {
            Assert.DoesNotContain(forbidden, canonical.Headers, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(forbidden, canonical.Body, StringComparison.OrdinalIgnoreCase);
        }

        using HttpRequestMessage checkStillValid = AuthTestHost.CreateRequest("/protected", "Bearer " + validToken);
        using HttpResponseMessage checkStillValidResponse = await host.Client.SendAsync(checkStillValid);
        Assert.Equal(200, (int)checkStillValidResponse.StatusCode);
    }

    [Fact]
    public async Task ConfiguredRealm_AppearsInEveryChallenge()
    {
        await using AuthTestHost host = await AuthTestHost.CreateAsync("example");
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("realm");
        string token = issued.RevealSecret();

        using HttpRequestMessage missing = AuthTestHost.CreateRequest("/protected");
        using HttpResponseMessage missingResponse = await host.Client.SendAsync(missing);
        Assert.Equal(401, (int)missingResponse.StatusCode);
        Assert.Equal(new[] { "Bearer realm=\"example\"" }, missingResponse.Headers.GetValues("WWW-Authenticate").ToArray());

        using HttpRequestMessage malformed = AuthTestHost.CreateRequest("/protected", "Bearer bad");
        using HttpResponseMessage malformedResponse = await host.Client.SendAsync(malformed);
        Assert.Equal(401, (int)malformedResponse.StatusCode);
        Assert.Equal(new[] { "Bearer realm=\"example\"" }, malformedResponse.Headers.GetValues("WWW-Authenticate").ToArray());

        using HttpRequestMessage valid = AuthTestHost.CreateRequest("/protected", "Bearer " + token);
        using HttpResponseMessage validResponse = await host.Client.SendAsync(valid);
        Assert.Equal(200, (int)validResponse.StatusCode);
    }

    [Fact]
    public async Task LogsAndResponses_NeverContainTokenSecrets()
    {
        await using AuthTestHost host = await AuthTestHost.CreateAsync();
        using IssuedBearerToken valid = await host.Tokens.IssueAsync("valid");
        string validToken = valid.RevealSecret();
        using IssuedBearerToken rotating = await host.Tokens.IssueAsync("rotating");
        string oldToken = rotating.RevealSecret();
        BearerTokenRotationResult rotation = await host.Tokens.RotateAsync(rotating.TokenId);
        using IssuedBearerToken rotated = rotation.Issued!;
        string newToken = rotated.RevealSecret();
        using IssuedBearerToken revoked = await host.Tokens.IssueAsync("revoked");
        string revokedToken = revoked.RevealSecret();
        Assert.True(await host.Tokens.RevokeAsync(revoked.TokenId));

        string[] secrets = [validToken, oldToken, newToken, revokedToken];
        string[] headers =
        [
            "Bearer " + validToken,
            "Bearer " + oldToken,
            "Bearer " + revokedToken,
            "Bearer " + new string('A', 43),
            "Bearer " + validToken + " trailing",
        ];

        foreach (string header in headers)
        {
            using HttpRequestMessage request = AuthTestHost.CreateRequest("/protected", header);
            using HttpResponseMessage response = await host.Client.SendAsync(request);
            string body = await response.Content.ReadAsStringAsync();
            foreach (string secret in secrets)
            {
                Assert.DoesNotContain(secret, body, StringComparison.Ordinal);
                Assert.DoesNotContain(secret, response.Headers.ToString(), StringComparison.Ordinal);
            }
        }

        Assert.NotEmpty(host.Logs.Messages);
        string logs = string.Join(Environment.NewLine, host.Logs.Messages);
        foreach (string secret in secrets)
        {
            Assert.DoesNotContain(secret, logs, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task ServiceRegistration_PreservesCustomStoreAndClock()
    {
        ServiceCollection services = new();
        RecordingStore store = new(new InMemoryBearerTokenStore());
        ManualTimeProvider clock = new(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
        services.AddSingleton<IBearerTokenStore>(store);
        services.AddSingleton<TimeProvider>(clock);
        services.AddOpaqueBearerToken();
        using ServiceProvider provider = services.BuildServiceProvider();

        BearerTokenService tokens = provider.GetRequiredService<BearerTokenService>();
        using IssuedBearerToken issued = await tokens.IssueAsync("custom");
        Assert.Single(store.ObservedRecords);
        Assert.Equal(clock.GetUtcNow(), issued.IssuedAt);
        Assert.Equal(issued.TokenId, store.ObservedRecords[0].TokenId);
    }

    private static HttpRequestMessage CreateCustomHeaderRequest(string path, string headerName, string headerValue)
    {
        HttpRequestMessage request = new(HttpMethod.Get, path);
        request.Headers.TryAddWithoutValidation(headerName, headerValue);
        return request;
    }

    private static async Task<ResponseSnapshot> SnapshotAsync(HttpResponseMessage response)
    {
        string body = await response.Content.ReadAsStringAsync();
        IEnumerable<string> headerLines = response.Headers
            .Concat(response.Content.Headers)
            .Where(header => !string.Equals(header.Key, "Date", StringComparison.OrdinalIgnoreCase))
            .OrderBy(header => header.Key, StringComparer.OrdinalIgnoreCase)
            .Select(header => header.Key + ":" + string.Join(",", header.Value));
        return new ResponseSnapshot((int)response.StatusCode, body, string.Join("\n", headerLines));
    }

    private sealed record ResponseSnapshot(int Status, string Body, string Headers);
}
