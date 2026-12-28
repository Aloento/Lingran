using System.Net.Http.Headers;
using System.Text;

namespace TsubasaSharp.V1.Nodes.Tests;

public sealed class SubscriptionTests
{
    private static readonly Uri SubscriptionUri = new(TestData.SubscriptionUri, UriKind.Absolute);

    private static string ManifestJson() => TestData.Serialize(TestData.Manifest(TestData.Node("node-a")));

    private static SubscriptionTransportResponse ManifestResponse(string? eTag = null, DateTimeOffset? lastModified = null)
        => new(200, new MemoryStream(Encoding.UTF8.GetBytes(ManifestJson())), eTag, lastModified, TestData.MediaType);

    [Fact]
    public async Task Fetch_returns_validated_manifest_and_redacts_url_in_request_and_result()
    {
        var manifest = TestData.Manifest(
            TestData.Node("node-a"),
            TestData.Node("node-b", region: "us-east"));
        string body = TestData.Serialize(manifest);
        DateTimeOffset modified = new(2025, 4, 3, 2, 1, 0, TimeSpan.Zero);
        var bodyStream = new MemoryStream(Encoding.UTF8.GetBytes(body));
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(200, bodyStream, "\"etag-1\"", modified, TestData.MediaType));
        var reader = new SubscriptionReader(fake);

        SubscriptionReadResult result = await reader.ReadAsync(SubscriptionUri);
        Assert.Equal(SubscriptionFetchOutcome.Fetched, result.Outcome);
        Assert.NotNull(result.Manifest);
        Assert.Equal(manifest.Nodes, result.Manifest!.Nodes);
        Assert.Equal("\"etag-1\"", result.Validators.ETag);
        Assert.Equal(modified, result.Validators.LastModified);
        Assert.True(result.Validators.HasValidators);

        SubscriptionTransportRequest request = Assert.Single(fake.Requests);
        Assert.Equal(SubscriptionUri, request.RequestUri);
        Assert.Null(request.IfNoneMatch);
        Assert.Null(request.IfModifiedSince);
        Assert.Equal(Ts1Limits.MaxDocumentBytes, request.MaxResponseBytes);
        Assert.Equal("SubscriptionTransportRequest([redacted uri])", request.ToString());
        Assert.DoesNotContain("synthetic-route-token", request.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("subscription.example.test", result.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("synthetic-route-token", result.ToString(), StringComparison.Ordinal);
        Assert.Throws<ObjectDisposedException>(() => bodyStream.ReadByte());
    }

    [Fact]
    public async Task Not_modified_merges_response_validators_over_previous_values()
    {
        DateTimeOffset firstDate = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);
        DateTimeOffset secondDate = firstDate.AddDays(1);
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(
            200, new MemoryStream(Encoding.UTF8.GetBytes(ManifestJson())), "\"etag-1\"", firstDate, TestData.MediaType));
        fake.EnqueueResponse(new SubscriptionTransportResponse(304, lastModified: secondDate));
        fake.EnqueueResponse(new SubscriptionTransportResponse(304, eTag: "\"etag-3\""));
        var reader = new SubscriptionReader(fake);

        SubscriptionReadResult first = await reader.ReadAsync(SubscriptionUri);
        SubscriptionReadResult second = await reader.ReadAsync(SubscriptionUri, first.Validators);
        Assert.Equal(SubscriptionFetchOutcome.NotModified, second.Outcome);
        Assert.Null(second.Manifest);
        Assert.Equal("\"etag-1\"", second.Validators.ETag);
        Assert.Equal(secondDate, second.Validators.LastModified);

        SubscriptionReadResult third = await reader.ReadAsync(SubscriptionUri, second.Validators);
        Assert.Equal(SubscriptionFetchOutcome.NotModified, third.Outcome);
        Assert.Null(third.Manifest);
        Assert.Equal("\"etag-3\"", third.Validators.ETag);
        Assert.Equal(secondDate, third.Validators.LastModified);

        Assert.Equal(3, fake.Requests.Count);
        Assert.Null(fake.Requests[0].IfNoneMatch);
        Assert.Null(fake.Requests[0].IfModifiedSince);
        Assert.Equal("\"etag-1\"", fake.Requests[1].IfNoneMatch);
        Assert.Equal(firstDate, fake.Requests[1].IfModifiedSince);
        Assert.Equal("\"etag-1\"", fake.Requests[2].IfNoneMatch);
        Assert.Equal(secondDate, fake.Requests[2].IfModifiedSince);
        Assert.DoesNotContain("etag-1", second.Validators.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Not_modified_without_prior_validators_is_rejected()
    {
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(304));
        var reader = new SubscriptionReader(fake);

        SubscriptionReadException error = await Assert.ThrowsAsync<SubscriptionReadException>(() => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("unexpected_not_modified", error.Code);
        Assert.Equal("TS1 subscription read failed (unexpected_not_modified).", error.Message);
        SubscriptionTransportRequest request = Assert.Single(fake.Requests);
        Assert.Null(request.IfNoneMatch);
        Assert.Null(request.IfModifiedSince);
    }

    [Fact]
    public void Validators_and_transport_requests_validate_inputs_and_hide_sensitive_values()
    {
        DateTimeOffset modified = new(2025, 5, 4, 12, 0, 0, TimeSpan.FromHours(2));
        var validators = new SubscriptionValidators("W/\"weak-etag\"", modified);
        Assert.Equal("W/\"weak-etag\"", validators.ETag);
        Assert.Equal(modified.ToUniversalTime(), validators.LastModified);
        Assert.True(validators.HasValidators);
        Assert.DoesNotContain("weak-etag", validators.ToString(), StringComparison.Ordinal);
        Assert.False(SubscriptionValidators.None.HasValidators);
        Assert.Throws<ArgumentException>(() => new SubscriptionValidators(eTag: "unquoted"));
        Assert.Throws<ArgumentException>(() => new SubscriptionValidators(eTag: "\"line\rbreak\""));

        var request = new SubscriptionTransportRequest(SubscriptionUri, "\"tag\"", modified, 1000);
        Assert.Equal(1000, request.MaxResponseBytes);
        Assert.Equal(modified.ToUniversalTime(), request.IfModifiedSince);
        Assert.DoesNotContain("subscription.example.test", request.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("synthetic-route-token", request.ToString(), StringComparison.Ordinal);
        Assert.Throws<ArgumentNullException>(() => new SubscriptionTransportRequest(null!));
        Assert.Throws<ArgumentException>(() => new SubscriptionTransportRequest(new Uri("relative", UriKind.Relative)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionTransportRequest(SubscriptionUri, maxResponseBytes: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionTransportRequest(
            SubscriptionUri, maxResponseBytes: Ts1Limits.MaxDocumentBytes + 1));
    }

    [Theory]
    [InlineData("https://user:secret@subscription.example.test/feed", "invalid_subscription_uri")]
    [InlineData("https://subscription.example.test/feed#fragment", "invalid_subscription_uri")]
    [InlineData("http://subscription.example.test/feed", "insecure_scheme")]
    [InlineData("http://localhost/feed", "insecure_scheme")]
    [InlineData("ftp://subscription.example.test/feed", "insecure_scheme")]
    public async Task Invalid_subscription_uris_are_rejected_before_the_transport_is_called(string rawUri, string code)
    {
        var fake = new FakeSubscriptionTransport();
        var reader = new SubscriptionReader(fake);

        SubscriptionReadException error = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(new Uri(rawUri)));
        Assert.Equal(code, error.Code);
        Assert.Empty(fake.Requests);
        Assert.DoesNotContain("subscription.example.test", error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("user:secret", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Relative_null_and_too_long_uris_do_not_reach_transport()
    {
        var fake = new FakeSubscriptionTransport();
        var reader = new SubscriptionReader(fake);
        await Assert.ThrowsAsync<ArgumentNullException>(() => reader.ReadAsync(null!));
        SubscriptionReadException relative = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(new Uri("feed", UriKind.Relative)));
        Assert.Equal("invalid_subscription_uri", relative.Code);

        string longUrl = "https://subscription.example.test/" + new string('a', 4100);
        Assert.True(Encoding.UTF8.GetByteCount(longUrl) > Ts1Limits.MaxSubscriptionUriBytes);
        SubscriptionReadException tooLong = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(new Uri(longUrl)));
        Assert.Equal("uri_too_long", tooLong.Code);
        Assert.Empty(fake.Requests);
        Assert.DoesNotContain("subscription.example.test", tooLong.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(new string('a', 80), tooLong.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Plain_http_is_allowed_only_for_explicit_loopback_use()
    {
        string[] loopbackUris =
        [
            "http://localhost:4180/ts1/manifest",
            "http://127.0.0.1:4180/ts1/manifest",
            "http://[::1]:4180/ts1/manifest",
            "http://127.0.0.2:4180/ts1/manifest"
        ];
        foreach (string value in loopbackUris)
        {
            var fake = new FakeSubscriptionTransport();
            fake.EnqueueResponse(ManifestResponse());
            var reader = new SubscriptionReader(fake, new SubscriptionReaderOptions { AllowInsecureLoopbackHttp = true });
            SubscriptionReadResult result = await reader.ReadAsync(new Uri(value));
            Assert.Equal(SubscriptionFetchOutcome.Fetched, result.Outcome);
            Assert.Single(fake.Requests);
        }

        string[] nonLoopbackUris = ["http://192.0.2.10/ts1/manifest", "http://subscription.example.test/ts1/manifest"];
        foreach (string value in nonLoopbackUris)
        {
            var fake = new FakeSubscriptionTransport();
            var reader = new SubscriptionReader(fake, new SubscriptionReaderOptions { AllowInsecureLoopbackHttp = true });
            SubscriptionReadException error = await Assert.ThrowsAsync<SubscriptionReadException>(
                () => reader.ReadAsync(new Uri(value)));
            Assert.Equal("insecure_scheme", error.Code);
            Assert.Empty(fake.Requests);
        }
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    public async Task Redirects_are_followed_and_prior_validators_are_not_forwarded(int statusCode)
    {
        var fake = new FakeSubscriptionTransport();
        var validators = new SubscriptionValidators("\"previous-tag\"", new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero));
        fake.EnqueueResponse(new SubscriptionTransportResponse(statusCode, location: new Uri("/feeds/v2/manifest", UriKind.Relative)));
        fake.EnqueueResponse(ManifestResponse());
        var reader = new SubscriptionReader(fake);

        SubscriptionReadResult result = await reader.ReadAsync(SubscriptionUri, validators);
        Assert.Equal(SubscriptionFetchOutcome.Fetched, result.Outcome);
        Assert.False(result.Validators.HasValidators);
        Assert.Equal(2, fake.Requests.Count);
        Assert.Equal(validators.ETag, fake.Requests[0].IfNoneMatch);
        Assert.Equal(validators.LastModified, fake.Requests[0].IfModifiedSince);
        Assert.Null(fake.Requests[1].IfNoneMatch);
        Assert.Null(fake.Requests[1].IfModifiedSince);
        Assert.Equal(new Uri("https://subscription.example.test/feeds/v2/manifest"), fake.Requests[1].RequestUri);
    }

    [Fact]
    public async Task Redirect_limit_is_enforced_before_issuing_an_extra_request()
    {
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(302, location: new Uri("/one", UriKind.Relative)));
        fake.EnqueueResponse(new SubscriptionTransportResponse(302, location: new Uri("/two", UriKind.Relative)));
        var reader = new SubscriptionReader(fake, new SubscriptionReaderOptions { MaxRedirects = 1 });

        SubscriptionReadException error = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("too_many_redirects", error.Code);
        Assert.Equal(2, fake.Requests.Count);
        Assert.Equal(0, fake.PendingResponses);

        var zeroFake = new FakeSubscriptionTransport();
        zeroFake.EnqueueResponse(new SubscriptionTransportResponse(302, location: new Uri("/one", UriKind.Relative)));
        var zeroReader = new SubscriptionReader(zeroFake, new SubscriptionReaderOptions { MaxRedirects = 0 });
        SubscriptionReadException zeroError = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => zeroReader.ReadAsync(SubscriptionUri));
        Assert.Equal("too_many_redirects", zeroError.Code);
        Assert.Single(zeroFake.Requests);
    }

    [Fact]
    public async Task Invalid_redirect_targets_fail_closed_and_are_not_requested()
    {
        (Uri? Location, string? Forbidden)[] cases =
        [
            (null, null),
            (new Uri("http://192.0.2.1/feed"), "192.0.2.1"),
            (new Uri("ftp://subscription.example.test/feed"), "subscription.example.test"),
            (new Uri("https://userinfo-secret@subscription.example.test/feed"), "userinfo-secret"),
            (new Uri("https://subscription.example.test/feed#fragment"), "fragment"),
            (new Uri("http://localhost/feed"), "localhost")
        ];
        foreach ((Uri? location, string? forbidden) in cases)
        {
            var fake = new FakeSubscriptionTransport();
            fake.EnqueueResponse(new SubscriptionTransportResponse(302, location: location));
            var reader = new SubscriptionReader(fake);
            SubscriptionReadException error = await Assert.ThrowsAsync<SubscriptionReadException>(
                () => reader.ReadAsync(SubscriptionUri));
            Assert.Equal("invalid_redirect", error.Code);
            Assert.Single(fake.Requests);
            if (forbidden is not null)
            {
                Assert.DoesNotContain(forbidden, error.ToString(), StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Theory]
    [InlineData("application/ts1-manifest+json", true)]
    [InlineData("application/ts1-manifest+json; charset=utf-8", true)]
    [InlineData("Application/TS1-Manifest+Json; Charset=\"UTF-8\"", true)]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("application/json", false)]
    [InlineData("application/ts1-manifest+json; charset=utf-16", false)]
    [InlineData("application/ts1-manifest+json; profile=synthetic", false)]
    [InlineData("application/ts1-manifest+json; charset=utf-8; profile=synthetic", false)]
    public async Task Content_type_is_strict(string? contentType, bool accepted)
    {
        var bodyStream = new MemoryStream(Encoding.UTF8.GetBytes(ManifestJson()));
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(200, bodyStream, contentType: contentType));
        var reader = new SubscriptionReader(fake);

        if (accepted)
        {
            SubscriptionReadResult result = await reader.ReadAsync(SubscriptionUri);
            Assert.Equal(SubscriptionFetchOutcome.Fetched, result.Outcome);
            Assert.NotNull(result.Manifest);
        }
        else
        {
            SubscriptionReadException error = await Assert.ThrowsAsync<SubscriptionReadException>(
                () => reader.ReadAsync(SubscriptionUri));
            Assert.Equal("unsupported_content_type", error.Code);
        }

        Assert.Throws<ObjectDisposedException>(() => bodyStream.ReadByte());
    }

    [Fact]
    public async Task Missing_body_and_unexpected_statuses_fail_with_codes_and_dispose_content()
    {
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(200, content: null, contentType: TestData.MediaType));
        var errorStream = new MemoryStream(new byte[] { 1, 2, 3 });
        fake.EnqueueResponse(new SubscriptionTransportResponse(404, errorStream, contentType: TestData.MediaType));
        var reader = new SubscriptionReader(fake);

        SubscriptionReadException missing = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("missing_body", missing.Code);
        SubscriptionReadException unexpected = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("unexpected_status", unexpected.Code);
        Assert.Throws<ObjectDisposedException>(() => errorStream.ReadByte());
    }

    [Fact]
    public async Task Response_over_the_size_limit_is_rejected_and_disposed()
    {
        var bodyStream = new MemoryStream(Encoding.UTF8.GetBytes(ManifestJson()));
        Assert.True(bodyStream.Length > 32);
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(200, bodyStream, contentType: TestData.MediaType));
        var reader = new SubscriptionReader(fake, new SubscriptionReaderOptions { MaxResponseBytes = 32 });

        SubscriptionReadException error = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("response_too_large", error.Code);
        Assert.Throws<ObjectDisposedException>(() => bodyStream.ReadByte());
    }

    [Fact]
    public async Task Unsupported_or_malformed_manifest_propagates_format_error_instead_of_a_fetch_result()
    {
        const string unsupported = "{\"format\":\"ts1-manifest\",\"version\":99,\"nodes\":[]}";
        var versionStream = new MemoryStream(Encoding.UTF8.GetBytes(unsupported));
        var malformedStream = new MemoryStream(Encoding.UTF8.GetBytes("{not-json"));
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(200, versionStream, contentType: TestData.MediaType));
        fake.EnqueueResponse(new SubscriptionTransportResponse(200, malformedStream, contentType: TestData.MediaType));
        var reader = new SubscriptionReader(fake);

        Ts1FormatException version = await Assert.ThrowsAsync<Ts1FormatException>(() => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("unsupported_version", version.Code);
        Assert.Equal("$.version", version.Path);
        Ts1FormatException malformed = await Assert.ThrowsAsync<Ts1FormatException>(() => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("invalid_json", malformed.Code);
        Assert.Equal("$", malformed.Path);
        Assert.Throws<ObjectDisposedException>(() => versionStream.ReadByte());
        Assert.Throws<ObjectDisposedException>(() => malformedStream.ReadByte());
    }

    [Fact]
    public async Task Body_read_errors_and_body_timeouts_are_bounded_and_do_not_leak_the_inner_message()
    {
        // privacy-scan: allow-next-line secret.assignment reason="synthetic sentinel verifying error messages omit response bodies"
        const string secretDiagnostic = "synthetic-body-diagnostic-token";
        var failing = new FailingReadStream(secretDiagnostic);
        var fake = new FakeSubscriptionTransport();
        fake.EnqueueResponse(new SubscriptionTransportResponse(200, failing, contentType: TestData.MediaType));
        var reader = new SubscriptionReader(fake);
        SubscriptionReadException readError = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => reader.ReadAsync(SubscriptionUri));
        Assert.Equal("body_read_error", readError.Code);
        Assert.DoesNotContain(secretDiagnostic, readError.ToString(), StringComparison.Ordinal);
        Assert.True(failing.IsDisposed);

        var blocking = new BlockingReadStream();
        var timeoutFake = new FakeSubscriptionTransport();
        timeoutFake.EnqueueResponse(new SubscriptionTransportResponse(200, blocking, contentType: TestData.MediaType));
        var timeoutReader = new SubscriptionReader(timeoutFake, new SubscriptionReaderOptions
        {
            RequestTimeout = TimeSpan.FromMilliseconds(100)
        });
        SubscriptionReadException timeout = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => timeoutReader.ReadAsync(SubscriptionUri));
        Assert.Equal("timeout", timeout.Code);
        Assert.True(blocking.IsDisposed);
    }

    [Fact]
    public async Task Transport_timeout_is_mapped_but_caller_cancellation_is_not()
    {
        var timeoutFake = new FakeSubscriptionTransport();
        timeoutFake.Enqueue(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new SubscriptionTransportResponse(200);
        });
        var timeoutReader = new SubscriptionReader(timeoutFake, new SubscriptionReaderOptions
        {
            RequestTimeout = TimeSpan.FromMilliseconds(100)
        });
        SubscriptionReadException timeout = await Assert.ThrowsAsync<SubscriptionReadException>(
            () => timeoutReader.ReadAsync(SubscriptionUri));
        Assert.Equal("timeout", timeout.Code);
        Assert.Single(timeoutFake.Requests);

        var canceledFake = new FakeSubscriptionTransport();
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        canceledFake.Enqueue(async (_, cancellationToken) =>
        {
            entered.TrySetResult(true);
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new SubscriptionTransportResponse(200);
        });
        var canceledReader = new SubscriptionReader(canceledFake, new SubscriptionReaderOptions
        {
            RequestTimeout = TimeSpan.FromSeconds(30)
        });
        using var cancellation = new CancellationTokenSource();
        Task<SubscriptionReadResult> pending = canceledReader.ReadAsync(SubscriptionUri, cancellationToken: cancellation.Token);
        await entered.Task;
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);

        var preCanceledFake = new FakeSubscriptionTransport();
        var preCanceledReader = new SubscriptionReader(preCanceledFake);
        using var alreadyCanceled = new CancellationTokenSource();
        alreadyCanceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => preCanceledReader.ReadAsync(SubscriptionUri, cancellationToken: alreadyCanceled.Token));
        Assert.Empty(preCanceledFake.Requests);
    }

    [Fact]
    public void Reader_options_are_validated_and_exposed()
    {
        var transport = new FakeSubscriptionTransport();
        Assert.Throws<ArgumentNullException>(() => new SubscriptionReader(null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionReader(transport,
            new SubscriptionReaderOptions { RequestTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionReader(transport,
            new SubscriptionReaderOptions { RequestTimeout = TimeSpan.FromMinutes(10) + TimeSpan.FromTicks(1) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionReader(transport,
            new SubscriptionReaderOptions { MaxResponseBytes = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionReader(transport,
            new SubscriptionReaderOptions { MaxResponseBytes = Ts1Limits.MaxDocumentBytes + 1 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionReader(transport,
            new SubscriptionReaderOptions { MaxRedirects = -1 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SubscriptionReader(transport,
            new SubscriptionReaderOptions { MaxRedirects = 6 }));

        var options = new SubscriptionReaderOptions
        {
            RequestTimeout = TimeSpan.FromMinutes(10),
            MaxResponseBytes = 1234,
            MaxRedirects = 0,
            AllowInsecureLoopbackHttp = true
        };
        var reader = new SubscriptionReader(transport, options);
        Assert.Same(options, reader.Options);
        Assert.Equal(1234, reader.Options.MaxResponseBytes);
        Assert.Equal(0, reader.Options.MaxRedirects);
        Assert.True(reader.Options.AllowInsecureLoopbackHttp);
    }

    [Fact]
    public async Task Http_transport_issues_get_with_conditionals_without_account_state_and_maps_headers()
    {
        var handler = new ScriptedHttpHandler();
        DateTimeOffset priorModified = new(2025, 6, 7, 8, 9, 10, TimeSpan.Zero);
        DateTimeOffset responseModified = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
        string body = ManifestJson();
        bool inspected = false;
        handler.Enqueue(request =>
        {
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal(SubscriptionUri, request.RequestUri);
            Assert.Equal("\"prior-tag\"", Assert.Single(request.Headers.GetValues("If-None-Match")));
            Assert.Equal(priorModified, request.Headers.IfModifiedSince);
            Assert.Contains(request.Headers.Accept,
                accept => string.Equals(accept.MediaType, TestData.MediaType, StringComparison.Ordinal));
            Assert.Null(request.Headers.Authorization);
            Assert.False(request.Headers.Contains("Cookie"));
            Assert.False(request.Headers.Contains("Proxy-Authorization"));
            Assert.Null(request.Content);
            inspected = true;
            return JsonResponse(body, "\"server-tag\"", responseModified);
        });
        using var transport = new HttpSubscriptionTransport(handler);
        var request = new SubscriptionTransportRequest(SubscriptionUri, "\"prior-tag\"", priorModified, 4096);
        await using SubscriptionTransportResponse response = await transport.SendAsync(request);

        Assert.True(inspected);
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("\"server-tag\"", response.ETag);
        Assert.Equal(responseModified, response.LastModified);
        Assert.NotNull(response.ContentType);
        Assert.StartsWith(TestData.MediaType, response.ContentType);
        Assert.Null(response.Location);
        Assert.NotNull(response.Content);
        using var reader = new StreamReader(response.Content!, Encoding.UTF8);
        Assert.Equal(body, await reader.ReadToEndAsync());
    }

    [Fact]
    public async Task Http_transport_maps_not_modified_metadata_without_a_body()
    {
        var handler = new ScriptedHttpHandler();
        handler.Enqueue(request =>
        {
            Assert.Equal("\"prior-tag\"", Assert.Single(request.Headers.GetValues("If-None-Match")));
            var response = new HttpResponseMessage(HttpStatusCode.NotModified);
            response.Headers.ETag = new EntityTagHeaderValue("\"server-tag-2\"");
            return response;
        });
        using var transport = new HttpSubscriptionTransport(handler);
        await using SubscriptionTransportResponse response = await transport.SendAsync(
            new SubscriptionTransportRequest(SubscriptionUri, "\"prior-tag\"", maxResponseBytes: 1024));
        Assert.Equal(304, response.StatusCode);
        Assert.Equal("\"server-tag-2\"", response.ETag);
        Assert.Null(response.Content);
    }

    [Fact]
    public async Task Http_transport_and_reader_follow_a_redirect_without_forwarding_validators()
    {
        var handler = new ScriptedHttpHandler();
        var validators = new SubscriptionValidators("\"old-tag\"", new DateTimeOffset(2025, 1, 1, 0, 0, 0, TimeSpan.Zero));
        handler.Enqueue(request =>
        {
            Assert.Equal(validators.ETag, Assert.Single(request.Headers.GetValues("If-None-Match")));
            var response = new HttpResponseMessage(HttpStatusCode.Found);
            response.Headers.Location = new Uri("/v2/manifest", UriKind.Relative);
            return response;
        });
        handler.Enqueue(request =>
        {
            Assert.Equal(new Uri("https://subscription.example.test/v2/manifest"), request.RequestUri);
            Assert.False(request.Headers.Contains("If-None-Match"));
            Assert.Null(request.Headers.IfModifiedSince);
            return JsonResponse(ManifestJson(), "\"new-tag\"");
        });
        using var transport = new HttpSubscriptionTransport(handler);
        var reader = new SubscriptionReader(transport);

        SubscriptionReadResult result = await reader.ReadAsync(SubscriptionUri, validators);
        Assert.Equal(SubscriptionFetchOutcome.Fetched, result.Outcome);
        Assert.Equal(2, handler.Calls);
        Assert.Equal("\"new-tag\"", result.Validators.ETag);
    }

    [Fact]
    public async Task Http_transport_dispose_is_idempotent_and_further_sends_are_rejected()
    {
        var transport = new HttpSubscriptionTransport(new ScriptedHttpHandler());
        transport.Dispose();
        transport.Dispose();
        var request = new SubscriptionTransportRequest(SubscriptionUri);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await transport.SendAsync(request));
    }

    private static HttpResponseMessage JsonResponse(string body, string? eTag = null, DateTimeOffset? lastModified = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8, TestData.MediaType)
        };
        if (eTag is not null) response.Headers.ETag = new EntityTagHeaderValue(eTag);
        if (lastModified is not null) response.Content.Headers.LastModified = lastModified.Value;
        return response;
    }

    private sealed class ScriptedHttpHandler : HttpMessageHandler
    {
        private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _handlers = new();

        public int Calls { get; private set; }

        public void Enqueue(Func<HttpRequestMessage, HttpResponseMessage> handler) => _handlers.Enqueue(handler);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (!_handlers.TryDequeue(out var handler))
            {
                throw new InvalidOperationException("The test HTTP handler has no scripted response remaining.");
            }

            return Task.FromResult(handler(request));
        }
    }

    private abstract class ReadOnlyStreamBase : Stream
    {
        public bool IsDisposed { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            IsDisposed = true;
            base.Dispose(disposing);
        }

        public override ValueTask DisposeAsync()
        {
            IsDisposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FailingReadStream : ReadOnlyStreamBase
    {
        private readonly string _message;

        public FailingReadStream(string message) => _message = message;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => ValueTask.FromException<int>(new IOException(_message));
    }

    private sealed class BlockingReadStream : ReadOnlyStreamBase
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }
    }
}
