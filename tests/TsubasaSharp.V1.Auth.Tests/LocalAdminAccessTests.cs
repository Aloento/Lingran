using System.Net;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace TsubasaSharp.V1.Auth.Tests;

using static AdminTestSupport;

public sealed class LocalAdminAccessTests
{
    [Fact]
    public void AdminKey_OnlyAcceptsCanonical256BitKeys_VerifiesAndRedacts()
    {
        string encoded = NewKey();
        Assert.Equal(BearerTokenFormat.EncodedSecretLength, encoded.Length);
        Assert.True(BearerTokenFormat.IsWellFormed(encoded.AsSpan()));
        BearerTokenAdminKey key = BearerTokenAdminKey.FromBase64Url(encoded);
        Assert.True(key.Verify(encoded));
        Assert.False(key.Verify(NewKey()));
        Assert.False(key.Verify(null));
        Assert.False(key.Verify(string.Empty));
        Assert.False(key.Verify(encoded + "="));
        Assert.False(key.Verify(encoded[..42]));
        Assert.False(key.Verify(" " + encoded));
        Assert.False(key.Verify("+" + encoded[1..]));
        Assert.False(key.Verify("/" + encoded[1..]));
        Assert.False(key.Verify(encoded[..42] + "="));
        Assert.False(key.Verify(encoded[..42] + "B"));
        Assert.Equal("BearerTokenAdminKey { Key = [redacted] }", key.ToString());
        Assert.DoesNotContain(encoded, key.ToString(), StringComparison.Ordinal);

        Assert.Throws<ArgumentNullException>(() => BearerTokenAdminKey.FromBase64Url(null!));
        string marker = NewKey();
        ArgumentException ex = Assert.Throws<ArgumentException>(() => BearerTokenAdminKey.FromBase64Url(marker + "!"));
        Assert.DoesNotContain(marker, ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(marker, ex.ToString(), StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => BearerTokenAdminKey.FromBase64Url(marker[..42]));
        Assert.Throws<ArgumentException>(() => BearerTokenAdminKey.FromBase64Url(marker[..42] + "B"));
        Assert.Throws<ArgumentException>(() => BearerTokenAdminKey.FromBase64Url(marker + "="));
    }

    [Fact]
    public async Task AdminApi_Loopback_RequiresIndependentAdminKey_AndHasUniform401()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        await using TestHost host = await StartAdminHostAsync(adminKey);
        using IssuedBearerToken issued = await host.Tokens.IssueAsync("data-plane-device");
        string dataToken = issued.RevealSecret();

        string? baselineChallenge = null;
        string[] candidates =
        [
            string.Empty,
            "Bearer",
            "Bearer ",
            "Bearer short",
            "Basic dGVzdA==",
            "Bearer " + NewKey(),
            "Bearer " + dataToken,
            "Bearer " + adminKeyString + " trailing"
        ];
        foreach (string authorization in candidates)
        {
            using HttpResponseMessage response = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", authorization);
            await AssertEmptyAsync(response, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
            string challenge = Assert.Single(response.Headers.WwwAuthenticate).ToString();
            baselineChallenge ??= challenge;
            Assert.Equal(baselineChallenge, challenge);
        }

        using (HttpResponseMessage missing = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens"))
        {
            await AssertEmptyAsync(missing, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
            Assert.Equal(baselineChallenge, Assert.Single(missing.Headers.WwwAuthenticate).ToString());
        }

        using (HttpResponseMessage wrongMethod = await SendAsync(host.Client, HttpMethod.Put, "/v1/admin/tokens"))
        {
            await AssertEmptyAsync(wrongMethod, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        }

        using (HttpResponseMessage unknownPath = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/does-not-exist"))
        {
            await AssertEmptyAsync(unknownPath, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        }

        using (HttpResponseMessage adminAsData = await SendAsync(host.Client, HttpMethod.Get, "/protected", "Bearer " + adminKeyString))
        {
            await AssertEmptyAsync(adminAsData, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        }

        using (HttpResponseMessage dataTokenWithoutAuthorization = await SendAsync(host.Client, HttpMethod.Get, "/protected", "Bearer " + NewKey()))
        {
            await AssertEmptyAsync(dataTokenWithoutAuthorization, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        }

        using (HttpResponseMessage dataOk = await SendAsync(host.Client, HttpMethod.Get, "/protected", "Bearer " + dataToken))
        {
            Assert.Equal(HttpStatusCode.OK, dataOk.StatusCode);
            Assert.Equal("protected-ok", await dataOk.Content.ReadAsStringAsync());
        }

        using (HttpResponseMessage authorized = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", "Bearer " + adminKeyString))
        {
            Descriptor descriptor = Assert.Single(await ReadListAsync(authorized));
            Assert.Equal(issued.TokenId, descriptor.TokenId);
            Assert.Equal(issued.DeviceId, descriptor.DeviceId);
            Assert.Equal("data-plane-device", descriptor.Label);
        }

        using (HttpResponseMessage lowerScheme = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", "bearer   " + adminKeyString))
        {
            Assert.Single(await ReadListAsync(lowerScheme));
        }

        string logs = string.Join('\n', host.Logs.Messages);
        Assert.DoesNotContain(adminKeyString, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(dataToken, logs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AdminApi_NonLoopback_ReturnsEmpty404BeforeAuth_AndPrefixMatchIsExact()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        ServiceCollection services = new();
        services.AddLogging();
        services.AddOpaqueBearerToken();
        using ServiceProvider provider = services.BuildServiceProvider();
        BearerTokenLocalAdminApi api = new(provider.GetRequiredService<BearerTokenService>(), adminKey);
        string authorization = "Bearer " + adminKeyString;

        (string Name, IPAddress? Remote, string? ForwardedFor)[] denied =
        [
            ("ipv4-documentation", IPAddress.Parse("192.0.2.1"), null),
            ("ipv6-documentation", IPAddress.Parse("2001:db8::1"), null),
            ("missing-remote", null, null),
            ("spoofed-forwarded-for", IPAddress.Parse("192.0.2.1"), "127.0.0.1"),
            ("mapped-nonloopback", IPAddress.Parse("::ffff:192.0.2.1"), null)
        ];
        foreach ((string name, IPAddress? remote, string? forwardedFor) in denied)
        {
            Invocation result = await InvokeAsync(api, provider, "GET", "/v1/admin/tokens", remote, authorization, forwardedFor);
            Assert.True(result.Handled, name);
            Assert.Equal(StatusCodes.Status404NotFound, result.Status);
            Assert.Empty(result.Body);
            Assert.Equal(string.Empty, result.WwwAuthenticate);
            Assert.Equal("no-store", result.CacheControl);
            Assert.Equal(0, result.ContentLength);
            Assert.Equal(string.Empty, result.ContentType);
        }

        (string Name, IPAddress Remote)[] allowed =
        [
            ("ipv4-loopback", IPAddress.Loopback),
            ("ipv6-loopback", IPAddress.IPv6Loopback),
            ("mapped-loopback", IPAddress.Parse("::ffff:127.0.0.1"))
        ];
        foreach ((string name, IPAddress remote) in allowed)
        {
            Invocation result = await InvokeAsync(api, provider, "GET", "/v1/admin/tokens", remote, authorization);
            Assert.True(result.Handled, name);
            Assert.Equal(StatusCodes.Status200OK, result.Status);
            Assert.Equal("application/json; charset=utf-8", result.ContentType);
            Assert.Equal("no-store", result.CacheControl);
            Assert.Equal("nosniff", result.NoSniff);
            Assert.Equal(string.Empty, result.WwwAuthenticate);
            using JsonDocument document = JsonDocument.Parse(result.Body);
            Assert.Equal(JsonValueKind.Array, document.RootElement.GetProperty("tokens").ValueKind);
            Assert.Empty(document.RootElement.GetProperty("tokens").EnumerateArray());
        }

        Invocation unauthenticated = await InvokeAsync(api, provider, "GET", "/v1/admin/tokens", IPAddress.Loopback);
        Assert.True(unauthenticated.Handled);
        Assert.Equal(StatusCodes.Status401Unauthorized, unauthenticated.Status);
        Assert.Empty(unauthenticated.Body);
        Assert.Equal("Bearer", unauthenticated.WwwAuthenticate);
        Assert.Equal("no-store", unauthenticated.CacheControl);
        Assert.Equal(0, unauthenticated.ContentLength);

        Invocation root = await InvokeAsync(api, provider, "GET", "/v1/admin", IPAddress.Loopback, authorization);
        Assert.True(root.Handled);
        Assert.Equal(StatusCodes.Status404NotFound, root.Status);
        using (JsonDocument document = JsonDocument.Parse(root.Body))
        {
            Assert.Equal("not_found", document.RootElement.GetProperty("error").GetString());
        }

        foreach (string path in new[] { "/v1/administer", "/v1/adminx/tokens", "/v1/adminx", "/", "/v1/other" })
        {
            Invocation outside = await InvokeAsync(api, provider, "GET", path, IPAddress.Loopback);
            Assert.False(outside.Handled, path);
            Assert.Equal(StatusCodes.Status200OK, outside.Status);
            Assert.Empty(outside.Body);
            Assert.Equal(string.Empty, outside.CacheControl);
            Assert.Equal(string.Empty, outside.WwwAuthenticate);
        }
    }

    private static async Task<Invocation> InvokeAsync(
        BearerTokenLocalAdminApi api,
        IServiceProvider services,
        string method,
        string path,
        IPAddress? remoteAddress,
        string? authorization = null,
        string? forwardedFor = null)
    {
        DefaultHttpContext context = new();
        context.RequestServices = services;
        context.Connection.RemoteIpAddress = remoteAddress;
        context.Request.Method = method;
        context.Request.Path = path;
        if (authorization is not null)
        {
            context.Request.Headers.Authorization = authorization;
        }

        if (forwardedFor is not null)
        {
            context.Request.Headers["X-Forwarded-For"] = forwardedFor;
        }

        using MemoryStream body = new();
        context.Response.Body = body;
        bool handled = await api.HandleAsync(context);
        return new Invocation(
            handled,
            context.Response.StatusCode,
            context.Response.Headers.CacheControl.ToString(),
            context.Response.Headers.WWWAuthenticate.ToString(),
            context.Response.Headers["X-Content-Type-Options"].ToString(),
            context.Response.ContentType ?? string.Empty,
            context.Response.ContentLength,
            Encoding.UTF8.GetString(body.ToArray()));
    }

    private sealed record Invocation(
        bool Handled,
        int Status,
        string CacheControl,
        string WwwAuthenticate,
        string NoSniff,
        string ContentType,
        long? ContentLength,
        string Body);
}
