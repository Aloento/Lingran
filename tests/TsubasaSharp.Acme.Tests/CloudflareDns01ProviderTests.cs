using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

internal sealed record CapturedCloudflareRequest(
    string Method,
    string Url,
    string? Authorization,
    string? UserAgent,
    string? Body,
    IReadOnlyDictionary<string, string> Headers);

internal sealed class FakeCloudflareHandler : HttpMessageHandler
{
    public Func<HttpRequestMessage, string?, CancellationToken, Task<HttpResponseMessage>>? Handler { get; set; }

    public List<CapturedCloudflareRequest> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string? body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        Dictionary<string, string> headers = request.Headers.ToDictionary(
            header => header.Key,
            header => string.Join(",", header.Value),
            StringComparer.OrdinalIgnoreCase);
        Requests.Add(new CapturedCloudflareRequest(
            request.Method.Method,
            request.RequestUri!.ToString(),
            request.Headers.Authorization?.ToString(),
            request.Headers.TryGetValues("User-Agent", out IEnumerable<string>? userAgent) ? string.Join(" ", userAgent) : null,
            body,
            headers));
        if (Handler is null)
        {
            throw new InvalidOperationException("No fake Cloudflare handler configured.");
        }

        return await Handler(request, body, cancellationToken);
    }

    public static HttpResponseMessage Json(HttpStatusCode status, string json, Action<HttpResponseMessage>? configure = null)
    {
        HttpResponseMessage response = new(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        configure?.Invoke(response);
        return response;
    }

    public static string Envelope(string resultJson, bool success = true, string errorsJson = "[]", int totalPages = 1)
    {
        return "{\"success\":" + (success ? "true" : "false")
            + ",\"errors\":" + errorsJson
            + ",\"messages\":[],\"result\":" + resultJson
            + ",\"result_info\":{\"page\":1,\"per_page\":50,\"total_pages\":"
            + totalPages.ToString(CultureInfo.InvariantCulture)
            + "}}";
    }
}

public sealed class CloudflareDns01ProviderTests
{
    private const string Token = "cf-test-token-not-real";
    private const string BaseUrl = "https://api.cloudflare.com/client/v4/";

    private static (CloudflareDns01Provider Provider, FakeCloudflareHandler Handler, RecordingWaiter Waiter, RecordingLogger Logger, FixedTimeProvider Clock, HttpClient Http) Create(
        CloudflareDns01ProviderOptions? options = null,
        Func<string, string?>? readToken = null)
    {
        FakeCloudflareHandler handler = new();
        HttpClient http = new(handler, disposeHandler: false);
        RecordingWaiter waiter = new();
        RecordingLogger logger = new();
        FixedTimeProvider clock = new(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
        EnvironmentCloudflareCredentialProvider credentials = new("TSUBASA_TEST_CF_TOKEN", readToken ?? (_ => Token));
        CloudflareDns01Provider provider = new(http, credentials, options, waiter, logger, () => 0.5, clock);
        return (provider, handler, waiter, logger, clock, http);
    }

    [Fact]
    public async Task FindZone_Paginates_SelectsLongestSuffix_AndSendsTokenOnlyAsBearer()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, _, _, HttpClient http) = Create();
        using (http)
        {
            handler.Handler = (request, _, _) =>
            {
                string url = request.RequestUri!.ToString();
                if (url.EndsWith("&page=1&status=active", StringComparison.Ordinal))
                {
                    return Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope(
                        "[{\"id\":\"zone-root\",\"name\":\"example.com\"},{\"id\":\"zone-other\",\"name\":\"other.test\"}]",
                        totalPages: 2)));
                }

                Assert.EndsWith("&page=2&status=active", url, StringComparison.Ordinal);
                return Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope(
                    "[{\"id\":\"zone-sub\",\"name\":\"sub.example.com\"},{\"id\":\"zone-net\",\"name\":\"example.net\"}]")));
            };

            DnsZone zone = await provider.FindZoneAsync("_acme-challenge.a.sub.example.com.");

            Assert.Equal("zone-sub", zone.Id);
            Assert.Equal("sub.example.com", zone.Name);
            Assert.Equal(2, handler.Requests.Count);
            Assert.Equal(BaseUrl + "zones?per_page=50&page=1&status=active", handler.Requests[0].Url);
            Assert.Equal(BaseUrl + "zones?per_page=50&page=2&status=active", handler.Requests[1].Url);
            Assert.All(handler.Requests, request =>
            {
                Assert.Equal("GET", request.Method);
                Assert.Equal("Bearer " + Token, request.Authorization);
                Assert.Equal("TsubasaSharp.Acme/0.1", request.UserAgent);
                Assert.All(request.Headers.Where(header => !header.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)),
                    header => Assert.DoesNotContain(Token, header.Value, StringComparison.Ordinal));
            });
        }
    }

    [Fact]
    public async Task FindZone_WhenNoZoneMatches_ThrowsNonRetryableApiError_WithoutTokenInLogs()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, RecordingLogger logger, _, HttpClient http) = Create();
        using (http)
        {
            handler.Handler = (_, _, _) => Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope(
                "[{\"id\":\"z\",\"name\":\"other.test\"}]")));

            DnsProviderApiException exception = await Assert.ThrowsAsync<DnsProviderApiException>(async () => await provider.FindZoneAsync("_acme-challenge.example.com"));

            Assert.Equal("zone_not_found", exception.ApiErrorCode);
            Assert.Equal(200, exception.StatusCode);
            Assert.False(exception.Retryable);
            Assert.DoesNotContain(Token, exception.Message, StringComparison.Ordinal);
            Assert.All(exception.Diagnostics, diagnostic => Assert.DoesNotContain(Token, diagnostic, StringComparison.Ordinal));
            Assert.Contains("Zone:Read", exception.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(Token, logger.AllText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task CreateTxtRecord_SendsExpectedPayload_AndNormalizesQuotedContent()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, _, _, HttpClient http) = Create();
        using (http)
        {
            handler.Handler = (request, _, _) =>
            {
                Assert.Equal(HttpMethod.Post, request.Method);
                Assert.Equal(BaseUrl + "zones/zone-1/dns_records", request.RequestUri!.ToString());
                return Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope(
                    "{\"id\":\"rec-1\",\"name\":\"_acme-challenge.example.com\",\"content\":\"\\\"tok-value\\\"\"}")));
            };

            DnsTxtRecord record = await provider.CreateTxtRecordAsync(
                new DnsZone("zone-1", "example.com"),
                "_acme-challenge.example.com",
                "tok-value",
                TimeSpan.FromSeconds(120));

            Assert.Equal("rec-1", record.Id);
            Assert.Equal("zone-1", record.ZoneId);
            Assert.Equal("_acme-challenge.example.com", record.Name);
            Assert.Equal("tok-value", record.Value);
            using JsonDocument payload = JsonDocument.Parse(Assert.Single(handler.Requests).Body!);
            Assert.Equal("TXT", payload.RootElement.GetProperty("type").GetString());
            Assert.Equal("_acme-challenge.example.com", payload.RootElement.GetProperty("name").GetString());
            Assert.Equal("tok-value", payload.RootElement.GetProperty("content").GetString());
            Assert.Equal(120, payload.RootElement.GetProperty("ttl").GetInt64());
        }
    }

    [Fact]
    public async Task GetTxtRecords_FiltersExactName_Paginates_AndUnquotesContent()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, _, _, HttpClient http) = Create();
        using (http)
        {
            handler.Handler = (request, _, _) =>
            {
                string query = request.RequestUri!.Query;
                if (query.Contains("page=1", StringComparison.Ordinal))
                {
                    return Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope(
                        "[{\"id\":\"r1\",\"name\":\"_acme-challenge.example.com\",\"content\":\"\\\"v1\\\"\"},{\"id\":\"r2\",\"name\":\"other.example.com\",\"content\":\"v2\"}]",
                        totalPages: 2)));
                }

                return Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope(
                    "[{\"id\":\"r3\",\"name\":\"_ACME-challenge.Example.com\",\"content\":\"v3\"}]",
                    totalPages: 2)));
            };

            IReadOnlyList<DnsTxtRecord> records = await provider.GetTxtRecordsAsync(new DnsZone("zone-1", "example.com"), "_acme-challenge.example.com");

            Assert.Equal(["v1", "v3"], records.Select(record => record.Value).ToArray());
            Assert.Equal(["r1", "r3"], records.Select(record => record.Id).ToArray());
            Assert.Equal(2, handler.Requests.Count);
            Assert.All(handler.Requests, request =>
            {
                Assert.StartsWith(BaseUrl + "zones/zone-1/dns_records?", request.Url, StringComparison.Ordinal);
                Assert.Contains("type=TXT", request.Url, StringComparison.Ordinal);
                Assert.Contains("name=_acme-challenge.example.com", request.Url, StringComparison.Ordinal);
                Assert.Contains("per_page=50", request.Url, StringComparison.Ordinal);
            });
            Assert.Contains("page=1", handler.Requests[0].Url, StringComparison.Ordinal);
            Assert.Contains("page=2", handler.Requests[1].Url, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task DeleteTxtRecord_ReturnsTrue_AndTreatsMissingRecordAsFalse()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, _, _, HttpClient http) = Create();
        using (http)
        {
            handler.Handler = (request, _, _) =>
            {
                Assert.Equal(HttpMethod.Delete, request.Method);
                return Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope("{\"id\":\"rec-1\"}")));
            };
            Assert.True(await provider.DeleteTxtRecordAsync(new DnsZone("zone-1", "example.com"), "rec-1"));
            Assert.Equal(BaseUrl + "zones/zone-1/dns_records/rec-1", Assert.Single(handler.Requests).Url);

            handler.Handler = (_, _, _) => Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.NotFound, FakeCloudflareHandler.Envelope(
                "null", success: false, errorsJson: "[{\"code\":81044,\"message\":\"Record not found\"}]")));
            Assert.False(await provider.DeleteTxtRecordAsync(new DnsZone("zone-1", "example.com"), "rec-1"));

            handler.Handler = (_, _, _) => Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.BadRequest, FakeCloudflareHandler.Envelope(
                "null", success: false, errorsJson: "[{\"code\":81044,\"message\":\"Record not found\"}]")));
            Assert.False(await provider.DeleteTxtRecordAsync(new DnsZone("zone-1", "example.com"), "rec-1"));

            handler.Handler = (_, _, _) => Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.Forbidden, FakeCloudflareHandler.Envelope(
                "null", success: false, errorsJson: "[{\"code\":10000,\"message\":\"Authentication error\"}]")));
            DnsProviderApiException exception = await Assert.ThrowsAsync<DnsProviderApiException>(async () =>
                await provider.DeleteTxtRecordAsync(new DnsZone("zone-1", "example.com"), "rec-1"));
            Assert.Equal("10000", exception.ApiErrorCode);
            Assert.Equal(403, exception.StatusCode);
            Assert.False(exception.Retryable);
            Assert.Contains("Authentication error", exception.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RateLimitedRequest_HonoursRetryAfterWithJitter_ThenSucceeds()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, RecordingWaiter waiter, RecordingLogger logger, _, HttpClient http) = Create();
        using (http)
        {
            int calls = 0;
            handler.Handler = (_, _, _) =>
            {
                calls++;
                if (calls == 1)
                {
                    return Task.FromResult(FakeCloudflareHandler.Json(
                        (HttpStatusCode)429,
                        FakeCloudflareHandler.Envelope("null", success: false, errorsJson: "[{\"code\":10000,\"message\":\"Too many requests\"}]"),
                        response => response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(2))));
                }

                return Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, FakeCloudflareHandler.Envelope(
                    "[{\"id\":\"zone-1\",\"name\":\"example.com\"}]")));
            };

            DnsZone zone = await provider.FindZoneAsync("_acme-challenge.example.com");

            Assert.Equal("zone-1", zone.Id);
            Assert.Equal(2, handler.Requests.Count);
            Assert.Equal([TimeSpan.FromSeconds(2.2)], waiter.TakeDelays());
            Assert.True(logger.HasEvent("acme.dns01.cloudflare.retry"));
        }
    }

    [Fact]
    public async Task ServiceUnavailable_RetriesWithExponentialBackoff_ThenFailsRetryable()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, RecordingWaiter waiter, _, _, HttpClient http) = Create(
            new CloudflareDns01ProviderOptions { MaxRetryAttempts = 2 });
        using (http)
        {
            handler.Handler = (_, _, _) => Task.FromResult(FakeCloudflareHandler.Json(
                HttpStatusCode.ServiceUnavailable,
                FakeCloudflareHandler.Envelope("null", success: false, errorsJson: "[{\"code\":10000,\"message\":\"Service unavailable\"}]")));

            DnsProviderApiException exception = await Assert.ThrowsAsync<DnsProviderApiException>(async () =>
                await provider.FindZoneAsync("_acme-challenge.example.com"));

            Assert.Equal(503, exception.StatusCode);
            Assert.True(exception.Retryable);
            Assert.Equal(3, handler.Requests.Count);
            Assert.Equal([TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2)], waiter.TakeDelays());
        }
    }

    [Fact]
    public async Task ApiError_ScrubsToken_BoundsDiagnostics_AndReportsRequestId()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, RecordingLogger logger, _, HttpClient http) = Create(
            new CloudflareDns01ProviderOptions { MaxDiagnosticErrors = 2, MaxDiagnosticLength = 40 });
        using (http)
        {
            string errors = "[{\"code\":10000,\"message\":\"token " + Token + " is invalid\"},"
                + "{\"code\":10001,\"message\":\"" + new string('x', 200) + " line\\nbreak\"},"
                + "{\"code\":10002,\"message\":\"third error must be dropped\"}]";
            handler.Handler = (_, _, _) => Task.FromResult(FakeCloudflareHandler.Json(
                HttpStatusCode.Forbidden,
                FakeCloudflareHandler.Envelope("null", success: false, errorsJson: errors),
                response => response.Headers.TryAddWithoutValidation("cf-ray", "ray-abc123")));

            DnsProviderApiException exception = await Assert.ThrowsAsync<DnsProviderApiException>(async () =>
                await provider.FindZoneAsync("_acme-challenge.example.com"));

            Assert.Equal(403, exception.StatusCode);
            Assert.False(exception.Retryable);
            Assert.Equal("ray-abc123", exception.RequestId);
            Assert.Single(handler.Requests);
            Assert.Equal(2, exception.Diagnostics.Count);
            // MaxDiagnosticLength bounds the message text; the optional "[code] " prefix adds at most 16 characters.
            Assert.All(exception.Diagnostics, diagnostic => Assert.True(diagnostic.Length <= 40 + 16, $"diagnostic too long: {diagnostic.Length}"));
            Assert.Contains(exception.Diagnostics, diagnostic => diagnostic.Contains("[redacted]", StringComparison.Ordinal));
            Assert.DoesNotContain(Token, exception.Message, StringComparison.Ordinal);
            Assert.All(exception.Diagnostics, diagnostic => Assert.DoesNotContain(Token, diagnostic, StringComparison.Ordinal));
            Assert.DoesNotContain(Token, logger.AllText, StringComparison.Ordinal);
            Assert.DoesNotContain("third error must be dropped", exception.Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task MalformedJson_IsReportedAsInvalidResponse()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, _, _, HttpClient http) = Create();
        using (http)
        {
            handler.Handler = (_, _, _) => Task.FromResult(FakeCloudflareHandler.Json(HttpStatusCode.OK, "not json"));

            DnsProviderApiException exception = await Assert.ThrowsAsync<DnsProviderApiException>(async () =>
                await provider.FindZoneAsync("_acme-challenge.example.com"));

            Assert.Equal("invalid_response", exception.ApiErrorCode);
            Assert.Equal(200, exception.StatusCode);
            Assert.False(exception.Retryable);
        }
    }

    [Fact]
    public async Task CredentialProvider_MissingOrMalformedToken_IsConfigurationError_WithNoHttpRequest()
    {
        EnvironmentCloudflareCredentialProvider missing = new("TSUBASA_TEST_CF_TOKEN", _ => null);
        DnsProviderConfigurationException missingError = await Assert.ThrowsAsync<DnsProviderConfigurationException>(async () => await missing.GetApiTokenAsync());
        Assert.Contains("TSUBASA_TEST_CF_TOKEN", missingError.Message, StringComparison.Ordinal);
        Assert.Equal("TSUBASA_CLOUDFLARE_API_TOKEN", EnvironmentCloudflareCredentialProvider.DefaultVariableName);

        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, _, _, _, HttpClient http) = Create(readToken: _ => "bad token with spaces");
        using (http)
        {
            await Assert.ThrowsAsync<DnsProviderConfigurationException>(async () => await provider.FindZoneAsync("_acme-challenge.example.com"));
            Assert.Empty(handler.Requests);
        }
    }

    [Fact]
    public async Task TimedOutRequest_IsRetriedAndReportedAsRetryableTimeout()
    {
        (CloudflareDns01Provider provider, FakeCloudflareHandler handler, RecordingWaiter waiter, _, _, HttpClient http) = Create(
            new CloudflareDns01ProviderOptions { RequestTimeout = TimeSpan.FromMilliseconds(50), MaxRetryAttempts = 1 });
        using (http)
        {
            handler.Handler = async (_, _, cancellationToken) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return new HttpResponseMessage(HttpStatusCode.OK);
            };

            DnsProviderTimeoutException exception = await Assert.ThrowsAsync<DnsProviderTimeoutException>(async () =>
                await provider.FindZoneAsync("_acme-challenge.example.com"));

            Assert.Equal(TimeSpan.FromMilliseconds(50), exception.Timeout);
            Assert.True(exception.Retryable);
            Assert.Equal(2, handler.Requests.Count);
            Assert.Equal([TimeSpan.FromSeconds(1)], waiter.TakeDelays());
        }
    }

    [Fact]
    public void Constructor_RejectsUnsupportedApiBaseScheme()
    {
        using HttpClient http = new();
        EnvironmentCloudflareCredentialProvider credentials = new("TSUBASA_TEST_CF_TOKEN", _ => Token);
        Assert.Throws<ArgumentException>(() => new CloudflareDns01Provider(
            http,
            credentials,
            new CloudflareDns01ProviderOptions { ApiBaseUrl = new Uri("ftp://api.example.com/client/v4/") }));
    }
}
