using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Lingran.Auth;
using Lingran.FastTcp.Appearance;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpBootstrapTokenTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private static readonly IPAddress Client = IPAddress.Parse("203.0.113.9");
    private static readonly IPAddress OtherClient = IPAddress.Parse("203.0.113.10");

    [Fact]
    public void Authority_TokenIsOpaqueBoundExpiringOneTimeAndReplayAware()
    {
        var time = new ManualTimeProvider();
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32), new FastTcpBootstrapTokenOptions
        {
            Lifetime = TimeSpan.FromSeconds(20),
        }, time);
        FastTcpBootstrapTokenIssueResult issued = authority.Issue(Client, 18443);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, issued.Status);
        Assert.NotNull(issued.Ticket);
        string token = issued.Ticket!.Token;
        Assert.Equal(43, token.Length);
        Assert.True(token.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'));
        Assert.Equal(Client, issued.Ticket.ClientAddress);
        Assert.Equal(18443, issued.Ticket.TargetPort);
        Assert.Equal(time.GetUtcNow() + TimeSpan.FromSeconds(20), issued.Ticket.ExpiresAt);
        Assert.Equal(1, authority.OutstandingTokenCount);

        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.WrongClientAddress, authority.Redeem(token, OtherClient, 18443));
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.WrongTargetPort, authority.Redeem(token, Client, 18444));
        Assert.Equal(1, authority.OutstandingTokenCount);
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Redeemed, authority.Redeem(token, Client, 18443));
        Assert.Equal(0, authority.OutstandingTokenCount);
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Replayed, authority.Redeem(token, Client, 18443));
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Invalid, authority.Redeem(new string('A', 43), Client, 18443));
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Invalid, authority.Redeem("short", Client, 18443));
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Invalid, authority.Redeem(null, Client, 18443));

        // Wrong-binding attempts do not consume a token; it still expires at its original deadline.
        FastTcpBootstrapTokenTicket second = authority.Issue(Client, 18443).Ticket!;
        time.Advance(TimeSpan.FromSeconds(20));
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Expired, authority.Redeem(second.Token, Client, 18443));
        Assert.Equal(0, authority.OutstandingTokenCount);
        // IPv4-mapped IPv6 is normalized to IPv4 for binding.
        FastTcpBootstrapTokenResultHelper.AssertIssued(authority.Issue(Client.MapToIPv6(), 18443));
        FastTcpBootstrapTokenTicket mappedTicket = authority.Issue(OtherClient, 18443).Ticket!;
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Redeemed, authority.Redeem(mappedTicket.Token, OtherClient.MapToIPv6(), 18443));
        Assert.NotEqual(token, mappedTicket.Token);
    }

    [Fact]
    public void Authority_EnforcesPerIpRateLimitWindowCapacityAndOptions()
    {
        var time = new ManualTimeProvider();
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32), new FastTcpBootstrapTokenOptions
        {
            Lifetime = TimeSpan.FromSeconds(30),
            RateLimitWindow = TimeSpan.FromSeconds(10),
            MaxTokensPerClientPerWindow = 2,
            MaxOutstandingTokens = 3,
        }, time);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, authority.Issue(Client, 18443).Status);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, authority.Issue(Client, 18443).Status);
        FastTcpBootstrapTokenIssueResult limited = authority.Issue(Client, 18443);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.RateLimited, limited.Status);
        Assert.NotNull(limited.RetryAfter);
        Assert.True(limited.RetryAfter > TimeSpan.Zero);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, authority.Issue(OtherClient, 18443).Status);
        FastTcpBootstrapTokenIssueResult full = authority.Issue(IPAddress.Parse("203.0.113.11"), 18443);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.CapacityFull, full.Status);
        time.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.CapacityFull, authority.Issue(Client, 18443).Status);
        time.Advance(TimeSpan.FromSeconds(20));
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, authority.Issue(Client, 18443).Status);
        Assert.Throws<ArgumentException>(() => new FastTcpBootstrapTokenAuthority(new byte[15]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32), new FastTcpBootstrapTokenOptions { Lifetime = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32)).Issue(Client, 0));
    }

    [Fact]
    public async Task Endpoint_OnlyHandlesExactBootstrapPath_WithUniformTls13BearerFailures()
    {
        await using ServiceProvider provider = BuildServices();
        using IssuedBearerToken issued = await provider.GetRequiredService<BearerTokenService>().IssueAsync("bootstrap-test");
        string bearer = issued.RevealSecret();
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FastTcpBootstrapEndpoint endpoint = FastTcpBootstrapEndpoint.Create(provider, authority, 18443);

        DefaultHttpContext coverRequest = CreateContext(provider, "GET", "/", null);
        Assert.False(await endpoint.HandleAsync(coverRequest));
        Assert.Equal(StatusCodes.Status200OK, coverRequest.Response.StatusCode);
        Assert.Empty(ReadBody(coverRequest));

        // Product default: missing/invalid Bearer leaves the response untouched and returns false so real cover handles it.
        DefaultHttpContext missing = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, null);
        Assert.False(await endpoint.HandleAsync(missing));
        Assert.Empty(ReadBody(missing));
        Assert.Empty(missing.Response.Headers.WWWAuthenticate.ToString());

        DefaultHttpContext wrong = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, new string('A', 43));
        Assert.False(await endpoint.HandleAsync(wrong));
        Assert.Empty(ReadBody(wrong));
        Assert.Empty(wrong.Response.Headers.WWWAuthenticate.ToString());
        Assert.Equal(0, authority.OutstandingTokenCount);

        // Explicit strict mode keeps the standard 401 challenge for callers that want a visible route.
        FastTcpBootstrapEndpoint strict = FastTcpBootstrapEndpoint.Create(provider, authority, 18443, fallThroughWhenUnauthenticated: false);
        DefaultHttpContext strictMissing = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, null);
        Assert.True(await strict.HandleAsync(strictMissing));
        Assert.Equal(StatusCodes.Status401Unauthorized, strictMissing.Response.StatusCode);
        Assert.Empty(ReadBody(strictMissing));
        Assert.Equal("Bearer", strictMissing.Response.Headers.WWWAuthenticate.ToString());

        DefaultHttpContext wrongMethod = CreateContext(provider, "GET", FastTcpBootstrapEndpoint.DefaultPath, bearer);
        Assert.True(await endpoint.HandleAsync(wrongMethod));
        Assert.Equal(StatusCodes.Status405MethodNotAllowed, wrongMethod.Response.StatusCode);
        Assert.Contains("POST", wrongMethod.Response.Headers.Allow.ToString(), StringComparison.Ordinal);

        DefaultHttpContext tls12 = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer, tls: SslProtocols.Tls12);
        Assert.True(await endpoint.HandleAsync(tls12));
        Assert.Equal(StatusCodes.Status403Forbidden, tls12.Response.StatusCode);
        Assert.Empty(ReadBody(tls12));

        DefaultHttpContext earlyData = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer, earlyData: true);
        Assert.True(await endpoint.HandleAsync(earlyData));
        Assert.Equal(425, earlyData.Response.StatusCode);
        Assert.Empty(ReadBody(earlyData));

        DefaultHttpContext valid = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer);
        Assert.True(await endpoint.HandleAsync(valid));
        Assert.Equal(StatusCodes.Status200OK, valid.Response.StatusCode);
        Assert.Equal("application/json; charset=utf-8", valid.Response.ContentType);
        Assert.Equal("no-store", valid.Response.Headers.CacheControl.ToString());
        using JsonDocument json = JsonDocument.Parse(ReadBody(valid));
        string token = json.RootElement.GetProperty("token").GetString()!;
        Assert.Equal(43, token.Length);
        Assert.Equal(18443, json.RootElement.GetProperty("targetPort").GetInt32());
        Assert.True(json.RootElement.TryGetProperty("expiresAt", out _));
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Redeemed, authority.Redeem(token, Client, 18443));
        Assert.Equal(FastTcpBootstrapTokenRedeemStatus.Replayed, authority.Redeem(token, Client, 18443));

        Assert.Throws<ArgumentException>(() => FastTcpBootstrapEndpoint.Create(provider, authority, 18443, path: "/api/x?y=1"));
        Assert.Throws<ArgumentException>(() => FastTcpBootstrapEndpoint.Create(provider, authority, 18443, method: "post"));
        Assert.Throws<ArgumentOutOfRangeException>(() => FastTcpBootstrapEndpoint.Create(provider, authority, 0));
    }

    [Fact]
    public async Task Endpoint_RateLimitedAndCapacityFailures_AreEmptyAndDoNotExposeTokenDetails()
    {
        await using ServiceProvider provider = BuildServices();
        using IssuedBearerToken issued = await provider.GetRequiredService<BearerTokenService>().IssueAsync("bootstrap-rate");
        string bearer = issued.RevealSecret();
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32), new FastTcpBootstrapTokenOptions
        {
            Lifetime = TimeSpan.FromSeconds(30),
            RateLimitWindow = TimeSpan.FromMinutes(1),
            MaxTokensPerClientPerWindow = 2,
            MaxOutstandingTokens = 3,
        });
        FastTcpBootstrapEndpoint endpoint = FastTcpBootstrapEndpoint.Create(provider, authority, 18443);

        for (int i = 0; i < 2; i++)
        {
            DefaultHttpContext ok = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer);
            Assert.True(await endpoint.HandleAsync(ok));
            Assert.Equal(StatusCodes.Status200OK, ok.Response.StatusCode);
            Assert.True(authority.Redeem(JsonDocument.Parse(ReadBody(ok)).RootElement.GetProperty("token").GetString()!, Client, 18443) == FastTcpBootstrapTokenRedeemStatus.Redeemed);
        }
        DefaultHttpContext limited = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer);
        Assert.True(await endpoint.HandleAsync(limited));
        Assert.Equal(StatusCodes.Status429TooManyRequests, limited.Response.StatusCode);
        Assert.Empty(ReadBody(limited));
        Assert.Equal("no-store", limited.Response.Headers.CacheControl.ToString());
        Assert.True(long.TryParse(limited.Response.Headers.RetryAfter.ToString(), out long retry) && retry >= 1);
        Assert.DoesNotContain("token", ReadBody(limited), StringComparison.OrdinalIgnoreCase);

        DefaultHttpContext otherClient = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer, remote: OtherClient);
        Assert.True(await endpoint.HandleAsync(otherClient));
        Assert.Equal(StatusCodes.Status200OK, otherClient.Response.StatusCode);
        DefaultHttpContext thirdClient = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer, remote: IPAddress.Parse("203.0.113.11"));
        Assert.True(await endpoint.HandleAsync(thirdClient));
        Assert.Equal(StatusCodes.Status200OK, thirdClient.Response.StatusCode);

        var tiny = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32), new FastTcpBootstrapTokenOptions { MaxOutstandingTokens = 1 });
        FastTcpBootstrapEndpoint tinyEndpoint = FastTcpBootstrapEndpoint.Create(provider, tiny, 18443);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, tiny.Issue(Client, 18443).Status);
        DefaultHttpContext full = CreateContext(provider, "POST", FastTcpBootstrapEndpoint.DefaultPath, bearer, remote: OtherClient);
        Assert.True(await tinyEndpoint.HandleAsync(full));
        Assert.Equal(StatusCodes.Status503ServiceUnavailable, full.Response.StatusCode);
        Assert.Empty(ReadBody(full));
    }

    private static ServiceProvider BuildServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOpaqueBearerToken();
        return services.BuildServiceProvider();
    }

    private static DefaultHttpContext CreateContext(IServiceProvider provider, string method, string path, string? bearer,
        IPAddress? remote = null, SslProtocols tls = SslProtocols.Tls13, bool earlyData = false)
    {
        // Authentication handlers are cached per request scope; each simulated request needs its own scope.
        IServiceProvider requestServices = provider.CreateScope().ServiceProvider;
        var context = new DefaultHttpContext { RequestServices = requestServices };
        context.Request.Scheme = "https";
        context.Request.Method = method;
        context.Request.Path = path;
        context.Request.Host = new HostString("cover.example");
        context.Connection.RemoteIpAddress = remote ?? Client;
        if (bearer is not null) context.Request.Headers.Authorization = "Bearer " + bearer;
        if (earlyData) context.Request.Headers["Early-Data"] = "1";
        context.Features.Set<ITlsHandshakeFeature>(new SimulatedTlsHandshakeFeature(tls));
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static string ReadBody(HttpContext context)
    {
        context.Response.Body.Position = 0;
        using var reader = new StreamReader(context.Response.Body, Encoding.UTF8, leaveOpen: true);
        return reader.ReadToEnd();
    }

#pragma warning disable SYSLIB0058
    private sealed class SimulatedTlsHandshakeFeature(SslProtocols protocol) : ITlsHandshakeFeature
    {
        public SslProtocols Protocol { get; } = protocol;
        public CipherAlgorithmType CipherAlgorithm => default;
        public int CipherStrength => 0;
        public HashAlgorithmType HashAlgorithm => default;
        public int HashStrength => 0;
        public ExchangeAlgorithmType KeyExchangeAlgorithm => default;
        public int KeyExchangeStrength => 0;
    }
#pragma warning restore SYSLIB0058
}

internal static class FastTcpBootstrapTokenResultHelper
{
    public static void AssertIssued(FastTcpBootstrapTokenIssueResult result) => Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, result.Status);
}
