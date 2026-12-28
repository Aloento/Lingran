using System.Globalization;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace TsubasaSharp.V1.Auth.Tests;

internal static class AdminTestSupport
{
    internal static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
    internal static readonly TimeSpan DefaultLifetime = TimeSpan.FromDays(30);

    internal static string NewKey()
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }

    internal static Task<TestHost> StartAdminHostAsync(BearerTokenAdminKey adminKey, IBearerTokenStore? store = null)
    {
        return TestHost.StartAsync(
            useHttps: false,
            SslProtocols.None,
            builder =>
            {
                if (store is not null)
                {
                    builder.Services.AddSingleton(store);
                }

                builder.Services.AddOpaqueBearerToken();
                builder.Services.AddAuthorization();
            },
            app =>
            {
                app.UseOpaqueBearerTokenLocalAdmin(adminKey);
                app.UseAuthentication();
                app.UseAuthorization();
                app.MapGet("/protected", static () => "protected-ok").RequireAuthorization();
            });
    }

    internal static async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        HttpMethod method,
        string path,
        string? authorization = null,
        HttpContent? content = null)
    {
        HttpRequestMessage request = new(method, path);
        if (authorization is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", authorization);
        }

        if (content is not null)
        {
            request.Content = content;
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

    internal static StringContent JsonContent(string json, string mediaType = "application/json")
    {
        return new StringContent(json, Encoding.UTF8, mediaType);
    }

    internal static string JoinHeader(HttpResponseMessage response, string name)
    {
        List<string> values = [];
        if (response.Headers.TryGetValues(name, out IEnumerable<string>? responseValues))
        {
            values.AddRange(responseValues);
        }

        if (response.Content.Headers.TryGetValues(name, out IEnumerable<string>? contentValues))
        {
            values.AddRange(contentValues);
        }

        return string.Join(", ", values);
    }

    internal static async Task AssertAdminHeadersAsync(HttpResponseMessage response)
    {
        Assert.True(response.Headers.CacheControl?.NoStore == true);
        Assert.Equal("nosniff", JoinHeader(response, "X-Content-Type-Options"));
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", response.Content.Headers.ContentType?.CharSet);
    }

    internal static async Task AssertEmptyAsync(HttpResponseMessage response, HttpStatusCode status, bool expectBearerChallenge = false)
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

    internal static async Task AssertErrorAsync(HttpResponseMessage response, HttpStatusCode status, string errorCode)
    {
        Assert.Equal(status, response.StatusCode);
        await AssertAdminHeadersAsync(response);
        string raw = await response.Content.ReadAsStringAsync();
        using JsonDocument document = JsonDocument.Parse(raw);
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
        Assert.Equal(["error"], document.RootElement.EnumerateObject().Select(static property => property.Name).ToArray());
        Assert.Equal(errorCode, document.RootElement.GetProperty("error").GetString());
    }

    internal static async Task<Issued> ReadIssuedAsync(HttpResponseMessage response, HttpStatusCode status)
    {
        Assert.Equal(status, response.StatusCode);
        await AssertAdminHeadersAsync(response);
        string raw = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("digest", raw, StringComparison.OrdinalIgnoreCase);
        using JsonDocument document = JsonDocument.Parse(raw);
        JsonElement root = document.RootElement;
        Assert.Equal(["descriptor", "token"], root.EnumerateObject().Select(static property => property.Name).Order(StringComparer.Ordinal).ToArray());
        string token = root.GetProperty("token").GetString() ?? throw new InvalidOperationException("Missing issued token.");
        Assert.Equal(BearerTokenFormat.EncodedSecretLength, token.Length);
        Assert.True(BearerTokenFormat.IsWellFormed(token.AsSpan()));
        Descriptor descriptor = ParseDescriptor(root.GetProperty("descriptor"));
        return new Issued(token, descriptor.TokenId, descriptor.DeviceId, descriptor.Label, descriptor.IssuedAt, descriptor.ExpiresAt);
    }

    internal static async Task<Descriptor[]> ReadListAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await AssertAdminHeadersAsync(response);
        string raw = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("digest", raw, StringComparison.OrdinalIgnoreCase);
        using JsonDocument document = JsonDocument.Parse(raw);
        Assert.Equal(JsonValueKind.Object, document.RootElement.ValueKind);
        Assert.Equal(["tokens"], document.RootElement.EnumerateObject().Select(static property => property.Name).ToArray());
        JsonElement tokens = document.RootElement.GetProperty("tokens");
        Assert.Equal(JsonValueKind.Array, tokens.ValueKind);
        return tokens.EnumerateArray().Select(ParseDescriptor).ToArray();
    }

    internal static async Task<int> ReadRevocationAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await AssertAdminHeadersAsync(response);
        using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(["revoked"], document.RootElement.EnumerateObject().Select(static property => property.Name).ToArray());
        Assert.Equal(JsonValueKind.Number, document.RootElement.GetProperty("revoked").ValueKind);
        return document.RootElement.GetProperty("revoked").GetInt32();
    }

    private static Descriptor ParseDescriptor(JsonElement descriptor)
    {
        Assert.Equal(JsonValueKind.Object, descriptor.ValueKind);
        HashSet<string> allowed = ["tokenId", "deviceId", "label", "issuedAt", "expiresAt", "revokedAt", "replacedByTokenId"];
        Assert.All(descriptor.EnumerateObject(), property => Assert.Contains(property.Name, allowed));
        Guid tokenId = Guid.Parse(descriptor.GetProperty("tokenId").GetString() ?? throw new InvalidOperationException("Missing tokenId."));
        Guid deviceId = Guid.Parse(descriptor.GetProperty("deviceId").GetString() ?? throw new InvalidOperationException("Missing deviceId."));
        string label = descriptor.GetProperty("label").GetString() ?? throw new InvalidOperationException("Missing label.");
        DateTimeOffset issuedAt = DateTimeOffset.Parse(descriptor.GetProperty("issuedAt").GetString() ?? throw new InvalidOperationException("Missing issuedAt."), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
        DateTimeOffset expiresAt = DateTimeOffset.Parse(descriptor.GetProperty("expiresAt").GetString() ?? throw new InvalidOperationException("Missing expiresAt."), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
        DateTimeOffset? revokedAt = descriptor.TryGetProperty("revokedAt", out JsonElement revokedElement) && revokedElement.ValueKind == JsonValueKind.String
            ? DateTimeOffset.Parse(revokedElement.GetString()!, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
            : null;
        Guid? replacedByTokenId = descriptor.TryGetProperty("replacedByTokenId", out JsonElement replacedElement) && replacedElement.ValueKind == JsonValueKind.String
            ? Guid.Parse(replacedElement.GetString()!)
            : null;
        return new Descriptor(tokenId, deviceId, label, issuedAt, expiresAt, revokedAt, replacedByTokenId);
    }

    internal sealed record Issued(string Token, Guid TokenId, Guid DeviceId, string Label, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt);

    internal sealed record Descriptor(Guid TokenId, Guid DeviceId, string Label, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, DateTimeOffset? RevokedAt, Guid? ReplacedByTokenId);
}
