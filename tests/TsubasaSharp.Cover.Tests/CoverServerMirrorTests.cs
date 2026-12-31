using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Cover.Certificates;
using Xunit;

namespace TsubasaSharp.Cover.Tests;

public sealed class CoverServerMirrorTests
{
    private static string Fingerprint(X509Certificate2 certificate) => Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private static CoverServerOptions MirrorOptions(MirrorSiteOptions mirror) => new()
    {
        Mode = CoverSiteMode.Mirror,
        ListenAddress = IPAddress.Loopback,
        ListenPort = 0,
        ManagementPort = 0,
        TlsProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        Mirror = mirror,
        Certificates = new CoverCertificateOptions
        {
            Source = SelfSignedCertificateSource.Create(["cover.example"]),
            Domains = ["cover.example"],
            ExplicitlyAllowSelfSigned = true,
        },
    };

    private static HttpClient CreateHttpsClient(int port, string expectedFingerprint)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, certificate, _, _) =>
            {
                if (certificate is null) return false;
                var leaf = certificate as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(certificate.RawData);
                return string.Equals(Fingerprint(leaf), expectedFingerprint, StringComparison.Ordinal);
            },
        };
        return new HttpClient(handler)
        {
            BaseAddress = new Uri("https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture)),
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    private static HttpRequestMessage Request(string target, bool http2)
        => new(HttpMethod.Get, target)
        {
            Version = http2 ? HttpVersion.Version20 : HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };

    private static async Task<(byte[] Received, Exception? Failure, bool ClientDeadlineExpired)> ReadToEndOrFailureAsync(Stream stream, TimeSpan deadline)
    {
        using var timeout = new CancellationTokenSource(deadline);
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        Exception? failure = null;
        try
        {
            while (true)
            {
                var read = await stream.ReadAsync(chunk.AsMemory(0, chunk.Length), timeout.Token);
                if (read == 0) break;
                buffer.Write(chunk, 0, read);
            }
        }
        catch (Exception exception)
        {
            failure = exception;
        }
        return (buffer.ToArray(), failure, timeout.IsCancellationRequested);
    }

    [Fact]
    public async Task MirrorMode_RealKestrel_StreamsSseAndKeepsManagementSurfaceIsolated()
    {
        var firstEventSent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecondEvent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            if (request.Path == "/events")
            {
                await response.StartChunkedAsync(200, new Dictionary<string, string>
                {
                    ["Content-Type"] = "text/event-stream",
                    ["Cache-Control"] = "no-cache",
                }, cancellationToken);
                await response.WriteChunkAsync("data: first\n\n", cancellationToken);
                firstEventSent.TrySetResult(true);
                try
                {
                    await releaseSecondEvent.Task.WaitAsync(cancellationToken);
                    await response.WriteChunkAsync("data: second\n\n", cancellationToken);
                    await response.EndChunksAsync(cancellationToken);
                }
                finally
                {
                    releaseSecondEvent.TrySetResult(true);
                }
                return;
            }
            if (request.Path == "/cookie")
            {
                await response.SendTextAsync(200, "upstream-cookie-body", new Dictionary<string, string>
                {
                    ["Content-Type"] = "text/plain; charset=utf-8",
                    ["Set-Cookie"] = "upstream_session=placeholder",
                    ["WWW-Authenticate"] = "Basic realm=\"placeholder\"",
                    ["Location"] = "https://example.com/elsewhere",
                }, cancellationToken: cancellationToken);
                return;
            }
            await response.SendTextAsync(200, "upstream:" + request.Method + ":" + request.Target, new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
            }, cancellationToken: cancellationToken);
        });
        await using var server = new CoverServer(MirrorOptions(MirrorTestKit.Options(
            "http://upstream.example/",
            MirrorTestKit.SingleAnswer(MirrorTestKit.PublicAddress),
            MirrorTestKit.Loopback(upstream),
            requestTimeout: TimeSpan.FromSeconds(10),
            idleReadTimeout: TimeSpan.FromSeconds(10))));
        await server.StartAsync();

        var status = server.GetStatus();
        Assert.Equal(CoverSiteMode.Mirror, status.Mode);
        Assert.True(status.Running);
        Assert.True(status.HighRiskSelfSignedInUse);
        Assert.False(status.AntiDetectionEligible);
        Assert.Contains(status.Warnings, warning => warning.Contains("HIGH RISK", StringComparison.Ordinal));
        Assert.NotNull(server.BoundManagementPort);
        var publicPort = server.BoundPort;
        var managementPort = server.BoundManagementPort!.Value;
        Assert.NotEqual(publicPort, managementPort);

        using var client = CreateHttpsClient(publicPort, server.CertificateStatus.Sha256Fingerprint!);
        using (var request = Request("/events", http2: true))
        using (var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead))
        {
            Assert.Equal(HttpVersion.Version20, response.Version);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("text/event-stream", response.Content.Headers.ContentType?.MediaType);
            Assert.Contains("no-cache", response.Headers.GetValues("Cache-Control"));
            Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.Equal("no-referrer", response.Headers.GetValues("Referrer-Policy").Single());
            using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(), Encoding.UTF8);
            using var readTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                Assert.Equal("data: first", await reader.ReadLineAsync(readTimeout.Token));
                Assert.Equal(string.Empty, await reader.ReadLineAsync(readTimeout.Token));
                // The flushed bytes can reach the test client before the upstream request's continuation
                // records that its write completed. Await the signal instead of observing it too early.
                await firstEventSent.Task.WaitAsync(readTimeout.Token);
                // The second event has not even been written by the upstream, yet the first is already
                // visible to the TLS client: the mirror is streaming rather than buffering the response.
                Assert.False(releaseSecondEvent.Task.IsCompleted);
                releaseSecondEvent.TrySetResult(true);
                Assert.Equal("data: second", await reader.ReadLineAsync(readTimeout.Token));
                Assert.Equal(string.Empty, await reader.ReadLineAsync(readTimeout.Token));
                Assert.Null(await reader.ReadLineAsync(readTimeout.Token));
            }
            finally
            {
                releaseSecondEvent.TrySetResult(true);
            }
        }

        // Public /health and /status are not the management surface: they are proxied to the upstream.
        using (var healthRequest = Request("/health", http2: false))
        {
            healthRequest.Headers.TryAddWithoutValidation("Authorization", "Bearer placeholder-not-a-real-credential");
            healthRequest.Headers.TryAddWithoutValidation("Cookie", "session=placeholder");
            healthRequest.Headers.TryAddWithoutValidation("X-Forwarded-For", "203.0.113.25");
            healthRequest.Headers.TryAddWithoutValidation("X-Api-Key", "placeholder");
            using var healthResponse = await client.SendAsync(healthRequest);
            Assert.Equal(HttpVersion.Version11, healthResponse.Version);
            Assert.Equal(HttpStatusCode.OK, healthResponse.StatusCode);
            Assert.Equal("upstream:GET:/health", await healthResponse.Content.ReadAsStringAsync());
            Assert.Equal("text/plain", healthResponse.Content.Headers.ContentType?.MediaType);
        }
        var healthUpstreamRequest = Assert.Single(requests, request => request.Path == "/health");
        Assert.Empty(healthUpstreamRequest.Header("Authorization"));
        Assert.Empty(healthUpstreamRequest.Header("Cookie"));
        Assert.Empty(healthUpstreamRequest.Header("X-Forwarded-For"));
        Assert.Empty(healthUpstreamRequest.Header("X-Api-Key"));

        using (var statusResponse = await client.GetAsync("/status"))
        {
            Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);
            Assert.Equal("upstream:GET:/status", await statusResponse.Content.ReadAsStringAsync());
        }
        using (var cookieResponse = await client.GetAsync("/cookie"))
        {
            Assert.Equal(HttpStatusCode.OK, cookieResponse.StatusCode);
            Assert.Equal("upstream-cookie-body", await cookieResponse.Content.ReadAsStringAsync());
            Assert.False(cookieResponse.Headers.Contains("Set-Cookie"));
            Assert.False(cookieResponse.Headers.Contains("WWW-Authenticate"));
            Assert.False(cookieResponse.Headers.Contains("Location"));
        }

        var beforePost = requests.Count;
        using (var postResponse = await client.PostAsync("/status", new StringContent("placeholder=1")))
        {
            Assert.Equal(HttpStatusCode.MethodNotAllowed, postResponse.StatusCode);
            Assert.Equal("GET, HEAD", string.Join(", ", postResponse.Content.Headers.GetValues("Allow")));
            Assert.Equal("Method not allowed. This mirror serves GET and HEAD only.", await postResponse.Content.ReadAsStringAsync());
            Assert.Contains("no-store", postResponse.Headers.GetValues("Cache-Control"));
        }
        Assert.Equal(beforePost, requests.Count);

        // The status/health listener is plain HTTP on loopback only and is unreachable from the public handler.
        using var management = new HttpClient
        {
            BaseAddress = new Uri("http://127.0.0.1:" + managementPort.ToString(CultureInfo.InvariantCulture)),
            Timeout = TimeSpan.FromSeconds(10),
        };
        using (var healthResponse = await management.GetAsync("/events"))
        {
            Assert.Equal(HttpStatusCode.NotFound, healthResponse.StatusCode);
            Assert.Equal("application/json", healthResponse.Content.Headers.ContentType?.MediaType);
            using var body = JsonDocument.Parse(await healthResponse.Content.ReadAsStringAsync());
            Assert.Equal("not_found", body.RootElement.GetProperty("error").GetString());
        }
        using (var healthResponse = await management.GetAsync("/health"))
        {
            Assert.Equal(HttpStatusCode.OK, healthResponse.StatusCode);
            using var body = JsonDocument.Parse(await healthResponse.Content.ReadAsStringAsync());
            Assert.Equal("ok", body.RootElement.GetProperty("status").GetString());
        }
        using (var statusResponse = await management.GetAsync("/status"))
        {
            Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);
            using var body = JsonDocument.Parse(await statusResponse.Content.ReadAsStringAsync());
            var root = body.RootElement;
            Assert.True(root.GetProperty("running").GetBoolean());
            Assert.Equal("Mirror", root.GetProperty("mode").GetString());
            Assert.Equal(publicPort, root.GetProperty("listenPort").GetInt32());
            Assert.Equal(managementPort, root.GetProperty("managementPort").GetInt32());
            Assert.True(root.GetProperty("highRiskSelfSignedInUse").GetBoolean());
            Assert.False(root.GetProperty("antiDetectionEligible").GetBoolean());
            Assert.Equal("SelfSigned", root.GetProperty("certificate").GetProperty("trustLevel").GetString());
        }
        using (var postManagement = await management.PostAsync("/status", new StringContent("placeholder=1")))
        {
            Assert.Equal(HttpStatusCode.MethodNotAllowed, postManagement.StatusCode);
            using var body = JsonDocument.Parse(await postManagement.Content.ReadAsStringAsync());
            Assert.Equal("method_not_allowed", body.RootElement.GetProperty("error").GetString());
        }
        upstream.AssertNoHandlerErrors();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MirrorMode_IdleReadTimeout_AbortsAStartedResponse(bool http2)
    {
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            await response.StartChunkedAsync(200, new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
            }, cancellationToken);
            await response.WriteChunkAsync("first-frame", cancellationToken);
            // Hold the late frame far beyond the client's 10 s read deadline. If the 2 s idle
            // timeout is not enforced, that deadline expires and the test fails; any enforced
            // abort ends the read well before the late frame could arrive.
            await Task.Delay(TimeSpan.FromSeconds(20), cancellationToken);
            await response.WriteChunkAsync("late-frame", cancellationToken);
            await response.EndChunksAsync(cancellationToken);
        });
        await using var server = new CoverServer(MirrorOptions(MirrorTestKit.Options(
            "http://upstream.example/",
            MirrorTestKit.SingleAnswer(MirrorTestKit.PublicAddress),
            MirrorTestKit.Loopback(upstream),
            requestTimeout: TimeSpan.FromSeconds(12),
            idleReadTimeout: TimeSpan.FromSeconds(2),
            maxBody: 1024)));
        await server.StartAsync();
        using var client = CreateHttpsClient(server.BoundPort, server.CertificateStatus.Sha256Fingerprint!);
        using var request = Request("/stalled-stream", http2);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(http2 ? HttpVersion.Version20 : HttpVersion.Version11, response.Version);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/plain", response.Content.Headers.ContentType?.MediaType);

        await using var stream = await response.Content.ReadAsStreamAsync();
        var result = await ReadToEndOrFailureAsync(stream, TimeSpan.FromSeconds(10));

        Assert.False(result.ClientDeadlineExpired, "The client read did not finish; the stalled response was not aborted.");
        Assert.NotNull(result.Failure);
        Assert.Equal("first-frame", Encoding.UTF8.GetString(result.Received));
        upstream.AssertNoHandlerErrors();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MirrorMode_ResponseBodyLimit_AbortsAStartedChunkedResponse(bool http2)
    {
        const string firstChunk = "0123456789abcdef";
        const string lateChunk = "abcdefghijklmnopqrstuvwxyz012345";
        var releaseLateChunk = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            await response.StartChunkedAsync(200, new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
            }, cancellationToken);
            await response.WriteChunkAsync(firstChunk, cancellationToken);
            // Do not release the oversized tail until the client has received the first chunk.
            // A fixed delay races loaded CI machines: if both chunks arrive before the mirror
            // commits the response, the limit trips first and the mirror correctly returns 502
            // before starting a response instead of aborting the already-started response.
            await releaseLateChunk.Task.WaitAsync(cancellationToken);
            await response.WriteChunkAsync(lateChunk, cancellationToken);
            await response.EndChunksAsync(cancellationToken);
        });
        await using var server = new CoverServer(MirrorOptions(MirrorTestKit.Options(
            "http://upstream.example/",
            MirrorTestKit.SingleAnswer(MirrorTestKit.PublicAddress),
            MirrorTestKit.Loopback(upstream),
            requestTimeout: TimeSpan.FromSeconds(5),
            idleReadTimeout: TimeSpan.FromSeconds(5),
            maxBody: 24)));
        await server.StartAsync();
        try
        {
            using var client = CreateHttpsClient(server.BoundPort, server.CertificateStatus.Sha256Fingerprint!);
            using var request = Request("/too-large", http2);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
            Assert.Equal(http2 ? HttpVersion.Version20 : HttpVersion.Version11, response.Version);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            await using var stream = await response.Content.ReadAsStreamAsync();
            var firstFrame = new byte[firstChunk.Length];
            using (var firstFrameTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(4)))
            {
                await stream.ReadExactlyAsync(firstFrame.AsMemory(), firstFrameTimeout.Token);
            }
            Assert.Equal(firstChunk, Encoding.UTF8.GetString(firstFrame));

            releaseLateChunk.TrySetResult(true);
            var result = await ReadToEndOrFailureAsync(stream, TimeSpan.FromSeconds(4));

            Assert.False(result.ClientDeadlineExpired, "The client read did not finish; the oversized response was not aborted.");
            Assert.NotNull(result.Failure);
            Assert.Empty(result.Received);
            Assert.True(firstFrame.Length + result.Received.Length <= 24, "More bytes than the configured body limit reached the client.");
            upstream.AssertNoHandlerErrors();
        }
        finally
        {
            releaseLateChunk.TrySetResult(true);
        }
    }
}
