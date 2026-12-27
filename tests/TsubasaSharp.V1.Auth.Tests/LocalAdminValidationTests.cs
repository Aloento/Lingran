using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace TsubasaSharp.V1.Auth.Tests;

using static AdminTestSupport;

public sealed class LocalAdminValidationTests
{
    [Fact]
    public async Task AdminApi_RejectsInvalidBodiesAndOversizedInput_WithoutIssuingTokens()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        string authorization = "Bearer " + adminKeyString;
        await using TestHost host = await StartAdminHostAsync(adminKey);

        string[] invalidIssueBodies =
        [
            "{",
            "[]",
            "\"text\"",
            "null",
            """{"label":"alpha"} trailing""",
            """{"label":"a","label":"b"}""",
            """{"label":"a","extra":true}""",
            """{"label":"a","unknown":"REFLECT_ME"}""",
            """{"lifetimeSeconds":60}""",
            """{"label":null}""",
            """{"label":123}""",
            """{"label":"   "}""",
            """{"label":"\u0001"}""",
            JsonSerializer.Serialize(new { label = new string('a', 129) }),
            """{"label":"a","lifetimeSeconds":0}""",
            """{"label":"a","lifetimeSeconds":-1}""",
            """{"label":"a","lifetimeSeconds":"60"}""",
            """{"label":"a","lifetimeSeconds":1.5}""",
            """{"label":"a","lifetimeSeconds":2147483648}""",
            """{"label":"a","lifetimeSeconds":7776001}""",
            """{"label":"a","lifetimeSeconds":2147483647}""",
            """{"label":"a"} {"label":"b"}"""
        ];

        foreach (string body in invalidIssueBodies)
        {
            using HttpResponseMessage response = await SendAsync(
                host.Client,
                HttpMethod.Post,
                "/v1/admin/tokens",
                authorization,
                JsonContent(body));
            await AssertErrorAsync(response, HttpStatusCode.BadRequest, "invalid_request");
            string raw = await response.Content.ReadAsStringAsync();
            Assert.DoesNotContain("REFLECT_ME", raw, StringComparison.Ordinal);
            Assert.DoesNotContain(adminKeyString, raw, StringComparison.Ordinal);
        }

        using (HttpResponseMessage wrongType = await SendAsync(
            host.Client,
            HttpMethod.Post,
            "/v1/admin/tokens",
            authorization,
            JsonContent("""{"label":"alpha"}""", "text/plain")))
        {
            await AssertErrorAsync(wrongType, HttpStatusCode.UnsupportedMediaType, "unsupported_media_type");
        }

        using (HttpResponseMessage noContentType = await SendAsync(
            host.Client,
            HttpMethod.Post,
            "/v1/admin/tokens",
            authorization,
            new ByteArrayContent(Encoding.UTF8.GetBytes("""{"label":"alpha"}"""))))
        {
            await AssertErrorAsync(noContentType, HttpStatusCode.UnsupportedMediaType, "unsupported_media_type");
        }

        using (HttpResponseMessage emptyBody = await SendAsync(host.Client, HttpMethod.Post, "/v1/admin/tokens", authorization))
        {
            await AssertErrorAsync(emptyBody, HttpStatusCode.BadRequest, "invalid_request");
        }

        using (HttpResponseMessage emptyJsonBody = await SendAsync(host.Client, HttpMethod.Post, "/v1/admin/tokens", authorization, JsonContent(string.Empty)))
        {
            await AssertErrorAsync(emptyJsonBody, HttpStatusCode.BadRequest, "invalid_request");
        }

        string boundaryBody = JsonSerializer.Serialize(new { label = new string('x', 4084) });
        Assert.Equal(4096, Encoding.UTF8.GetByteCount(boundaryBody));
        using (HttpResponseMessage atBoundary = await SendAsync(host.Client, HttpMethod.Post, "/v1/admin/tokens", authorization, JsonContent(boundaryBody)))
        {
            await AssertErrorAsync(atBoundary, HttpStatusCode.BadRequest, "invalid_request");
        }

        string oversizedBody = JsonSerializer.Serialize(new { label = new string('x', 4085) });
        Assert.Equal(4097, Encoding.UTF8.GetByteCount(oversizedBody));
        using (HttpResponseMessage oversized = await SendAsync(host.Client, HttpMethod.Post, "/v1/admin/tokens", authorization, JsonContent(oversizedBody)))
        {
            await AssertErrorAsync(oversized, (HttpStatusCode)413, "payload_too_large");
        }

        using (UnknownLengthContent chunked = new(Encoding.UTF8.GetBytes(oversizedBody)))
        using (HttpResponseMessage unknownLength = await SendAsync(host.Client, HttpMethod.Post, "/v1/admin/tokens", authorization, chunked))
        {
            await AssertErrorAsync(unknownLength, (HttpStatusCode)413, "payload_too_large");
        }

        string rotatePath = $"/v1/admin/tokens/{Guid.NewGuid():D}/rotate";
        string[] invalidRotateBodies =
        [
            """{"label":"nope"}""",
            """{"lifetimeSeconds":0}""",
            """{"lifetimeSeconds":"60"}""",
            """{"lifetimeSeconds":1.5}""",
            """{"lifetimeSeconds":7776001}""",
            """{"lifetimeSeconds":120,"extra":true}""",
            "[]",
            "{"
        ];
        foreach (string body in invalidRotateBodies)
        {
            using HttpResponseMessage response = await SendAsync(host.Client, HttpMethod.Post, rotatePath, authorization, JsonContent(body));
            await AssertErrorAsync(response, HttpStatusCode.BadRequest, "invalid_request");
        }

        using (HttpResponseMessage wrongType = await SendAsync(
            host.Client,
            HttpMethod.Post,
            rotatePath,
            authorization,
            JsonContent("""{"lifetimeSeconds":120}""", "text/plain")))
        {
            await AssertErrorAsync(wrongType, HttpStatusCode.UnsupportedMediaType, "unsupported_media_type");
        }

        using (HttpResponseMessage unknown = await SendAsync(
            host.Client,
            HttpMethod.Post,
            rotatePath,
            authorization,
            JsonContent("""{"lifetimeSeconds":120}""")))
        {
            await AssertErrorAsync(unknown, HttpStatusCode.NotFound, "not_found");
        }

        using (UnknownLengthContent chunkedRotate = new(Encoding.UTF8.GetBytes(oversizedBody)))
        using (HttpResponseMessage oversizedRotate = await SendAsync(host.Client, HttpMethod.Post, rotatePath, authorization, chunkedRotate))
        {
            await AssertErrorAsync(oversizedRotate, (HttpStatusCode)413, "payload_too_large");
        }

        using (HttpResponseMessage list = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/tokens", authorization))
        {
            Assert.Empty(await ReadListAsync(list));
        }

        string logs = string.Join('\n', host.Logs.Messages);
        Assert.DoesNotContain(adminKeyString, logs, StringComparison.Ordinal);
        Assert.DoesNotContain("REFLECT_ME", logs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AdminApi_UnknownRoutesAndUnsupportedMethods_AreUniformAfterAuthorization()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        string authorization = "Bearer " + adminKeyString;
        await using TestHost host = await StartAdminHostAsync(adminKey);
        string tokenId = Guid.NewGuid().ToString("D");
        string deviceId = Guid.NewGuid().ToString("D");

        (HttpMethod Method, string Path)[] unknownRoutes =
        [
            (HttpMethod.Get, "/v1/admin"),
            (HttpMethod.Get, "/v1/admin/nope"),
            (HttpMethod.Get, "/v1/admin/tokens/not-a-guid"),
            (HttpMethod.Get, "/v1/admin/tokens/00000000-0000-0000-0000-000000000000"),
            (HttpMethod.Delete, "/v1/admin/tokens/not-a-guid"),
            (HttpMethod.Delete, "/v1/admin/tokens/00000000-0000-0000-0000-000000000000"),
            (HttpMethod.Post, $"/v1/admin/tokens/{tokenId}/unknown"),
            (HttpMethod.Post, "/v1/admin/devices/not-a-guid/revoke"),
            (HttpMethod.Post, $"/v1/admin/devices/{Guid.Empty:D}/revoke"),
            (HttpMethod.Post, "/v1/admin/tokens/not-a-guid/rotate")
        ];
        foreach ((HttpMethod method, string path) in unknownRoutes)
        {
            using HttpResponseMessage response = await SendAsync(host.Client, method, path, authorization);
            await AssertErrorAsync(response, HttpStatusCode.NotFound, "not_found");
        }

        (HttpMethod Method, string Path, string ExpectedAllow)[] wrongMethods =
        [
            (HttpMethod.Put, "/v1/admin/tokens", "GET, POST"),
            (HttpMethod.Delete, "/v1/admin/tokens", "GET, POST"),
            (HttpMethod.Get, $"/v1/admin/tokens/{tokenId}", "DELETE"),
            (HttpMethod.Post, $"/v1/admin/tokens/{tokenId}", "DELETE"),
            (HttpMethod.Get, $"/v1/admin/tokens/{tokenId}/rotate", "POST"),
            (HttpMethod.Get, $"/v1/admin/devices/{deviceId}/revoke", "POST")
        ];
        foreach ((HttpMethod method, string path, string expectedAllow) in wrongMethods)
        {
            using HttpResponseMessage response = await SendAsync(host.Client, method, path, authorization);
            await AssertEmptyAsync(response, HttpStatusCode.MethodNotAllowed);
            Assert.Equal(expectedAllow, JoinHeader(response, "Allow"));
        }

        using (HttpResponseMessage unauthenticated = await SendAsync(host.Client, HttpMethod.Put, "/v1/admin/tokens"))
        {
            await AssertEmptyAsync(unauthenticated, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
            Assert.False(unauthenticated.Headers.Contains("Allow"));
        }

        using (HttpResponseMessage unauthenticatedUnknown = await SendAsync(host.Client, HttpMethod.Get, "/v1/admin/nope"))
        {
            await AssertEmptyAsync(unauthenticatedUnknown, HttpStatusCode.Unauthorized, expectBearerChallenge: true);
        }
    }

    [Fact]
    public async Task AdminApi_StoreFailure_ReturnsGeneric500_AndLogsOnlyExceptionType()
    {
        string adminKeyString = NewKey();
        BearerTokenAdminKey adminKey = BearerTokenAdminKey.FromBase64Url(adminKeyString);
        const string sensitiveDetail = "SENSITIVE_ADMIN_STORE_DETAIL_do-not-log";
        StoreFailureTests.ThrowingBearerTokenStore store = new(sensitiveDetail + " " + adminKeyString);
        await using TestHost host = await StartAdminHostAsync(adminKey, store);

        using HttpResponseMessage response = await SendAsync(
            host.Client,
            HttpMethod.Get,
            "/v1/admin/tokens",
            "Bearer " + adminKeyString);
        await AssertErrorAsync(response, HttpStatusCode.InternalServerError, "server_error");
        string raw = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(sensitiveDetail, raw, StringComparison.Ordinal);
        Assert.DoesNotContain(adminKeyString, raw, StringComparison.Ordinal);
        Assert.DoesNotContain("InvalidOperationException", raw, StringComparison.Ordinal);
        Assert.DoesNotContain("ThrowingBearerTokenStore", raw, StringComparison.Ordinal);
        Assert.True(store.Calls > 0);

        string logs = string.Join('\n', host.Logs.Messages);
        Assert.Contains("Token administration failed (InvalidOperationException).", logs, StringComparison.Ordinal);
        Assert.DoesNotContain(sensitiveDetail, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(adminKeyString, logs, StringComparison.Ordinal);
    }

    private sealed class UnknownLengthContent : HttpContent
    {
        private readonly byte[] _bytes;

        public UnknownLengthContent(byte[] bytes)
        {
            _bytes = bytes;
            Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            return stream.WriteAsync(_bytes, 0, _bytes.Length);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
