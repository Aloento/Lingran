using System.Net;
using System.Security.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace TsubasaSharp.V1.Auth.Tests;

public sealed class TransportGuardTests
{
    [Fact]
    public async Task Plaintext_IsRejectedBeforeAuthentication_EvenForAnonymousOrValidToken()
    {
        await using TestHost host = await TestHost.StartAsync(
            useHttps: false,
            SslProtocols.None,
            builder =>
            {
                builder.Services.AddOpaqueBearerToken();
                builder.Services.AddAuthorization();
            },
            app =>
            {
                app.UseOpaqueBearerTokenTransportGuard();
                app.UseAuthentication();
                app.UseAuthorization();
                app.MapGet("/protected", static () => "protected-ok").RequireAuthorization();
                app.MapGet("/anonymous", static () => "public-ok");
            });
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("laptop");
        string token = issued.RevealSecret();

        using HttpRequestMessage protectedWithoutToken = new(HttpMethod.Get, "/protected");
        using HttpResponseMessage protectedWithoutTokenResponse = await host.Client.SendAsync(protectedWithoutToken);
        await AssertEmptyAsync(protectedWithoutTokenResponse, HttpStatusCode.Forbidden);

        using HttpRequestMessage protectedWithToken = new(HttpMethod.Get, "/protected");
        protectedWithToken.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        using HttpResponseMessage protectedWithTokenResponse = await host.Client.SendAsync(protectedWithToken);
        await AssertEmptyAsync(protectedWithTokenResponse, HttpStatusCode.Forbidden);

        using HttpRequestMessage anonymous = new(HttpMethod.Get, "/anonymous");
        using HttpResponseMessage anonymousResponse = await host.Client.SendAsync(anonymous);
        await AssertEmptyAsync(anonymousResponse, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task Tls13_WithGuard_ChallengesMissingTokenSupportsValidTokenAndRejectsEarlyData()
    {
        int calls = 0;
        await using TestHost host = await TestHost.StartAsync(
            useHttps: false,
            SslProtocols.None,
            builder =>
            {
                builder.Services.AddOpaqueBearerToken();
                builder.Services.AddAuthorization();
            },
            app =>
            {
                // Windows 10 Schannel cannot negotiate TLS 1.3; exercise the feature-based policy with a synthetic handshake.
                app.UseSimulatedTlsForTests(SslProtocols.Tls13);
                app.UseOpaqueBearerTokenTransportGuard();
                app.UseAuthentication();
                app.UseAuthorization();
                app.MapGet("/protected", () =>
                {
                    Interlocked.Increment(ref calls);
                    return "protected-ok";
                }).RequireAuthorization();
            });
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("laptop");
        string token = issued.RevealSecret();

        using HttpRequestMessage missing = new(HttpMethod.Get, "/protected");
        using HttpResponseMessage missingResponse = await host.Client.SendAsync(missing);
        await AssertEmptyAsync(missingResponse, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        Assert.Equal(0, calls);

        using HttpRequestMessage valid = new(HttpMethod.Get, "/protected");
        valid.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        using HttpResponseMessage validResponse = await host.Client.SendAsync(valid);
        Assert.Equal(HttpStatusCode.OK, validResponse.StatusCode);
        Assert.Equal("protected-ok", await validResponse.Content.ReadAsStringAsync());
        Assert.Equal(1, calls);

        using HttpRequestMessage earlyDataWithValidToken = new(HttpMethod.Get, "/protected");
        earlyDataWithValidToken.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        earlyDataWithValidToken.Headers.TryAddWithoutValidation("Early-Data", "1");
        using HttpResponseMessage earlyDataResponse = await host.Client.SendAsync(earlyDataWithValidToken);
        await AssertEmptyAsync(earlyDataResponse, (HttpStatusCode)425);
        Assert.Equal(1, calls);

        using HttpRequestMessage zeroEarlyDataWithoutToken = new(HttpMethod.Get, "/protected");
        zeroEarlyDataWithoutToken.Headers.TryAddWithoutValidation("Early-Data", "0");
        using HttpResponseMessage zeroEarlyDataResponse = await host.Client.SendAsync(zeroEarlyDataWithoutToken);
        await AssertEmptyAsync(zeroEarlyDataResponse, (HttpStatusCode)425);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task SimulatedTls12_OverHttps_IsForbiddenBeforeAuthentication()
    {
        int calls = 0;
        await using TestHost host = await TestHost.StartAsync(
            useHttps: false,
            SslProtocols.None,
            builder =>
            {
                builder.Services.AddOpaqueBearerToken();
                builder.Services.AddAuthorization();
            },
            app =>
            {
                app.UseSimulatedTlsForTests(SslProtocols.Tls12);
                app.UseOpaqueBearerTokenTransportGuard();
                app.UseAuthentication();
                app.UseAuthorization();
                app.MapGet("/protected", () =>
                {
                    Interlocked.Increment(ref calls);
                    return "protected-ok";
                }).RequireAuthorization();
            });
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("laptop");
        string token = issued.RevealSecret();

        using HttpRequestMessage valid = new(HttpMethod.Get, "/protected");
        valid.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        using HttpResponseMessage response = await host.Client.SendAsync(valid);
        await AssertEmptyAsync(response, HttpStatusCode.Forbidden);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task Tls12_IsRejectedBeforeAuthentication_EvenWithValidToken()
    {
        int calls = 0;
        await using TestHost host = await TestHost.StartAsync(
            useHttps: true,
            SslProtocols.Tls12,
            builder =>
            {
                builder.Services.AddOpaqueBearerToken();
                builder.Services.AddAuthorization();
            },
            app =>
            {
                app.UseOpaqueBearerTokenTransportGuard();
                app.UseAuthentication();
                app.UseAuthorization();
                app.MapGet("/protected", () =>
                {
                    Interlocked.Increment(ref calls);
                    return "protected-ok";
                }).RequireAuthorization();
            },
            clientProtocols: SslProtocols.Tls12);
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("laptop");
        string token = issued.RevealSecret();

        using HttpRequestMessage valid = new(HttpMethod.Get, "/protected");
        valid.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        using HttpResponseMessage validResponse = await host.Client.SendAsync(valid);
        await AssertEmptyAsync(validResponse, HttpStatusCode.Forbidden);

        using HttpRequestMessage missing = new(HttpMethod.Get, "/protected");
        using HttpResponseMessage missingResponse = await host.Client.SendAsync(missing);
        await AssertEmptyAsync(missingResponse, HttpStatusCode.Forbidden);
        Assert.Equal(0, calls);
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
}
