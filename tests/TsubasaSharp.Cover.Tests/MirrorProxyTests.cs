using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;
using Xunit;
using static TsubasaSharp.Cover.Tests.MirrorTestKit;

namespace TsubasaSharp.Cover.Tests;

public sealed class MirrorProxyTests
{
    private const string PolicyProblemBody = "The requested content could not be fetched from a public upstream.";
    private const string ForbiddenRequestHeadersMessage = "A non-allowlisted client header reached the upstream.";

    private static string[] SensitiveRequestHeaders =>
    [
        "Authorization", "Cookie", "Proxy-Authorization", "X-Forwarded-For", "X-Real-IP", "Forwarded",
        "Referer", "Origin", "X-Api-Key", "X-Custom", "Accept-Encoding",
    ];

    private static string[] UnrelayedResponseHeaders =>
    [
        "Set-Cookie", "WWW-Authenticate", "Server", "X-Powered-By", "Location", "Alt-Svc", "X-Upstream-Debug",
    ];

    [Fact]
    public async Task Mirror_RelaysAllowlistedRequestAndResponseHeaders_AndStripsCredentialsAndCookies()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        var connections = new ConcurrentQueue<(IPAddress Address, int Port)>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "mirrored-body", new Dictionary<string, string>
            {
                ["Content-Type"] = "text/html; charset=utf-8",
                ["Accept-Ranges"] = "bytes",
                ["Cache-Control"] = "public, max-age=60",
                ["Content-Disposition"] = "inline",
                ["Content-Language"] = "en",
                ["ETag"] = "\"v1\"",
                ["Expires"] = "Wed, 21 Oct 2037 07:28:00 GMT",
                ["Last-Modified"] = "Wed, 21 Oct 2015 07:28:00 GMT",
                ["Vary"] = "Accept-Encoding",
                ["Set-Cookie"] = "upstream_session=placeholder-not-a-real-cookie; HttpOnly",
                ["WWW-Authenticate"] = "Bearer realm=\"upstream\"",
                ["Server"] = "UpstreamTest/1.0",
                ["X-Powered-By"] = "UpstreamTest",
                ["Location"] = "/should-not-be-relayed",
                ["Alt-Svc"] = "h3=\":443\"",
                ["X-Upstream-Debug"] = "placeholder",
            }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options(
            "http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream, connections)));

        var context = await HandleAsync(handler, "GET", "/page?view=1", request =>
        {
            request.Headers.Authorization = "Bearer placeholder-cover-client-credential";
            request.Headers.Cookie = "client_session=placeholder-cookie-value";
            request.Headers["Proxy-Authorization"] = "Basic cGxhY2Vob2xkZXItbm90LWEtcmVhbC1rZXk=";
            request.Headers["X-Forwarded-For"] = "192.0.2.10";
            request.Headers["X-Real-IP"] = "192.0.2.10";
            request.Headers["Forwarded"] = "for=192.0.2.10";
            request.Headers.Referer = "https://public.example/account";
            request.Headers.Origin = "https://public.example";
            request.Headers["User-Agent"] = "Spoofed-Agent/9.9";
            request.Headers["X-Api-Key"] = "invalid-placeholder-key-not-a-secret";
            request.Headers["X-Custom"] = "placeholder-custom";
            request.Headers.Accept = "text/html";
            request.Headers.AcceptLanguage = "en-GB";
            request.Headers.Range = "bytes=0-12";
            request.Headers.IfNoneMatch = "\"client-tag\"";
            request.Headers.IfModifiedSince = "Wed, 21 Oct 2015 07:28:00 GMT";
            request.Headers["Accept-Encoding"] = "gzip, br";
        });

        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal("mirrored-body", HttpContextFactory.ReadBody(context));
        Assert.Equal(13L, context.Response.ContentLength);
        var responseHeaders = context.Response.Headers;
        Assert.Equal("text/html; charset=utf-8", responseHeaders["Content-Type"].ToString());
        Assert.Equal("bytes", responseHeaders["Accept-Ranges"].ToString());
        Assert.Equal("public, max-age=60", responseHeaders["Cache-Control"].ToString());
        Assert.Equal("inline", responseHeaders["Content-Disposition"].ToString());
        Assert.Equal("en", responseHeaders["Content-Language"].ToString());
        Assert.Equal("\"v1\"", responseHeaders["ETag"].ToString());
        Assert.Equal("Wed, 21 Oct 2037 07:28:00 GMT", responseHeaders["Expires"].ToString());
        Assert.Equal("Wed, 21 Oct 2015 07:28:00 GMT", responseHeaders["Last-Modified"].ToString());
        Assert.Equal("Accept-Encoding", responseHeaders["Vary"].ToString());
        Assert.Equal("nosniff", responseHeaders["X-Content-Type-Options"].ToString());
        Assert.Equal("no-referrer", responseHeaders["Referrer-Policy"].ToString());
        foreach (var forbidden in UnrelayedResponseHeaders)
        {
            Assert.False(responseHeaders.ContainsKey(forbidden), $"Unexpected relayed response header: {forbidden}");
        }

        var captured = Assert.Single(requests);
        Assert.Equal("GET", captured.Method);
        Assert.Equal("/page?view=1", captured.Target);
        Assert.Equal("upstream.example", captured.Header("Host"));
        Assert.Equal("TsubasaCover/1.0", captured.Header("User-Agent"));
        Assert.Equal("text/html", captured.Header("Accept"));
        Assert.Equal("en-GB", captured.Header("Accept-Language"));
        Assert.Equal("bytes=0-12", captured.Header("Range"));
        Assert.Equal("\"client-tag\"", captured.Header("If-None-Match"));
        Assert.Equal("Wed, 21 Oct 2015 07:28:00 GMT", captured.Header("If-Modified-Since"));
        foreach (var forbidden in SensitiveRequestHeaders)
        {
            Assert.False(captured.Headers.ContainsKey(forbidden), ForbiddenRequestHeadersMessage + " Header=" + forbidden);
        }
        Assert.DoesNotContain("placeholder", string.Join("\n", captured.Headers.Select(pair => pair.Key + ": " + pair.Value)), StringComparison.OrdinalIgnoreCase);
        var connection = Assert.Single(connections);
        Assert.Equal(PublicAddress, connection.Address);
        Assert.Equal(80, connection.Port);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_ForwardsHead_WithoutABody_AndPreservesDeclaredLength()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "placeholder-body-that-must-not-be-sent-for-head", new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
                ["Content-Length"] = "12345",
                ["ETag"] = "\"head-tag\"",
                ["Set-Cookie"] = "upstream_session=placeholder",
            }, omitBody: request.Method == "HEAD", cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options(
            "http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream)));

        var context = await HandleAsync(handler, "HEAD", "/large");

        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal(12345L, context.Response.ContentLength);
        Assert.Empty(HttpContextFactory.ReadBodyBytes(context));
        Assert.Equal("\"head-tag\"", context.Response.Headers["ETag"].ToString());
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        var captured = Assert.Single(requests);
        Assert.Equal("HEAD", captured.Method);
        Assert.Equal("/large", captured.Target);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RelaysChunkedRangeResponse_AndDropsUpstreamFramingAndHopByHopHeaders()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.StartChunkedAsync(206, new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
                ["Content-Range"] = "bytes 2-6/10",
                ["Accept-Ranges"] = "bytes",
                ["ETag"] = "\"range-tag\"",
                ["Trailer"] = "X-Checksum",
                ["Transfer-Encoding"] = "chunked",
            }, cancellationToken).ConfigureAwait(false);
            await response.WriteChunkAsync("llo", cancellationToken).ConfigureAwait(false);
            await response.WriteChunkAsync(" wor", cancellationToken).ConfigureAwait(false);
            await response.EndChunksAsync(cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options(
            "http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream)));

        var context = await HandleAsync(handler, "GET", "/items", request => request.Headers.Range = "bytes=2-6");

        Assert.Equal(206, context.Response.StatusCode);
        Assert.Equal("llo wor", HttpContextFactory.ReadBody(context));
        Assert.Equal("bytes 2-6/10", context.Response.Headers["Content-Range"].ToString());
        Assert.Equal("bytes", context.Response.Headers["Accept-Ranges"].ToString());
        Assert.Equal("\"range-tag\"", context.Response.Headers["ETag"].ToString());
        Assert.Null(context.Response.ContentLength);
        Assert.False(context.Response.Headers.ContainsKey("Transfer-Encoding"));
        Assert.False(context.Response.Headers.ContainsKey("Trailer"));
        Assert.DoesNotContain(context.Response.Headers.Keys, name => string.Equals(name, "Connection", StringComparison.OrdinalIgnoreCase));
        var captured = Assert.Single(requests);
        Assert.Equal("bytes=2-6", captured.Header("Range"));
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RelaysUpstreamAuthenticationFailure_WithoutCertificateChallengeOrCookieCapture()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(401, "upstream sign-in required", new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
                ["WWW-Authenticate"] = "Bearer realm=\"upstream\", error=\"invalid_token\"",
                ["Set-Cookie"] = "upstream_login_state=placeholder-login-state; Path=/; HttpOnly",
            }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options(
            "http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream)));

        var context = await HandleAsync(handler, "GET", "/account", request =>
        {
            request.Headers.Authorization = "Bearer placeholder-cover-credential";
            request.Headers.Cookie = "cover_session=placeholder-cover-cookie";
            request.Headers["X-Api-Key"] = "invalid-placeholder-key";
        });

        Assert.Equal(401, context.Response.StatusCode);
        Assert.Equal("upstream sign-in required", HttpContextFactory.ReadBody(context));
        Assert.False(context.Response.Headers.ContainsKey("WWW-Authenticate"));
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        Assert.False(context.Response.Headers.ContainsKey("Location"));
        var captured = Assert.Single(requests);
        foreach (var forbidden in new[] { "Authorization", "Cookie", "X-Api-Key" })
        {
            Assert.False(captured.Headers.ContainsKey(forbidden), ForbiddenRequestHeadersMessage + " Header=" + forbidden);
        }
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_DropsOversizedAndHeaderInjectionValues()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "ok", cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options(
            "http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream)));

        var context = await HandleAsync(handler, "GET", "/echo", request =>
        {
            request.Headers.Accept = new string('a', 5000);
            request.Headers.IfNoneMatch = "placeholder\r\nX-Injected: yes";
            request.Headers.AcceptLanguage = "en";
        });

        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal("ok", HttpContextFactory.ReadBody(context));
        var captured = Assert.Single(requests);
        Assert.False(captured.Headers.ContainsKey("Accept"));
        Assert.False(captured.Headers.ContainsKey("If-None-Match"));
        Assert.False(captured.Headers.ContainsKey("X-Injected"));
        Assert.Equal("en", captured.Header("Accept-Language"));
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_PathPrefixAndUpstreamBasePath_ProduceTheConfiguredUpstreamTarget()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "upstream-target:" + request.Target, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options(
            "http://upstream.example/base", SingleAnswer(PublicAddress), Loopback(upstream), prefix: "/mirror"));

        var first = await HandleAsync(handler, "GET", "/mirror/articles/hello%20world?q=a%20b&tag=1%232");
        Assert.Equal(200, first.Response.StatusCode);
        Assert.Equal("upstream-target:/base/articles/hello%20world?q=a%20b&tag=1%232", HttpContextFactory.ReadBody(first));
        var firstRequest = Assert.Single(requests);
        Assert.Equal("/base/articles/hello%20world?q=a%20b&tag=1%232", firstRequest.Target);
        Assert.Equal("upstream.example", firstRequest.Header("Host"));

        var second = await HandleAsync(handler, "GET", "/mirror/");
        Assert.Equal(200, second.Response.StatusCode);
        Assert.Equal("/base/", requests.Last().Target);

        var beforeMisses = requests.Count;
        foreach (var path in new[] { "/other", "/mirrored/x", "/" })
        {
            var miss = await HandleAsync(handler, "GET", path);
            Assert.Equal(404, miss.Response.StatusCode);
            Assert.Equal("Not found.", HttpContextFactory.ReadBody(miss));
            Assert.Equal("no-store", miss.Response.Headers["Cache-Control"].ToString());
        }
        Assert.Equal(beforeMisses, requests.Count);
        upstream.AssertNoHandlerErrors();
    }

    [Theory]
    [InlineData("http://127.0.0.1/")]
    [InlineData("http://10.0.0.1/")]
    [InlineData("http://172.16.0.1/")]
    [InlineData("http://192.168.1.1/")]
    // privacy-scan: allow-next-line ip.linklocal reason="Synthetic metadata address used only to assert mirror rejection"
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    // privacy-scan: allow-next-line ip.cgnat reason="Synthetic shared-address literal used only to assert mirror rejection"
    [InlineData("http://100.64.0.1/")]
    [InlineData("http://192.0.2.1/")]
    [InlineData("http://[::1]/")]
    [InlineData("http://[fe80::1]/")]
    // privacy-scan: allow-next-line ip.private reason="Synthetic unique-local literal used only to assert mirror rejection"
    [InlineData("http://[fc00::1]/")]
    [InlineData("http://[::ffff:127.0.0.1]/")]
    [InlineData("http://[2001:db8::1]/")]
    [InlineData("http://localhost/")]
    [InlineData("http://sub.localhost/")]
    [InlineData("http://intranet/")]
    // privacy-scan: allow-next-line domain.url reason="Synthetic numeric loopback shorthand used only to assert mirror URL rejection"
    [InlineData("http://127.1/")]
    [InlineData("ftp://upstream.example/")]
    [InlineData("file:///etc/passwd")]
    [InlineData("https://user:placeholder@upstream.example/")]
    [InlineData("http://upstream.example/path?embed=1")]
    [InlineData("http://upstream.example/#fragment")]
    public void Mirror_ConstructorRejectsNonPublicOrMalformedUpstreamTargets(string upstream)
    {
        var exception = Assert.ThrowsAny<ArgumentException>(() => new MirrorProxyHandler(new MirrorSiteOptions { Upstream = new Uri(upstream) }));
        Assert.DoesNotContain("placeholder", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Mirror_ConstructorRejectsInvalidBoundOptions()
    {
        static MirrorSiteOptions Make(
            string prefix = "/",
            int maxRedirects = 3,
            long maxBody = 1024,
            TimeSpan? requestTimeout = null,
            TimeSpan? idleReadTimeout = null,
            TimeSpan? connectTimeout = null,
            int maxConcurrent = 4,
            string userAgent = "TsubasaCover/1.0",
            Uri? upstream = null)
            => new()
            {
                Upstream = upstream ?? new Uri("http://upstream.example/"),
                PathPrefix = prefix,
                MaxRedirects = maxRedirects,
                MaxResponseBodyBytes = maxBody,
                RequestTimeout = requestTimeout ?? TimeSpan.FromSeconds(1),
                IdleReadTimeout = idleReadTimeout ?? TimeSpan.FromSeconds(1),
                ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(1),
                MaxConcurrentRequests = maxConcurrent,
                UserAgent = userAgent,
            };

        Assert.Throws<ArgumentException>(() => new MirrorProxyHandler(new MirrorSiteOptions()));
        foreach (var prefix in new[] { "", "relative", "/a//b", "/a/", "/a/../b", "/a/./b", "/a b", "/a?b", "/a#b", "/a\\b" })
        {
            Assert.Throws<ArgumentException>(() => new MirrorProxyHandler(Make(prefix: prefix)));
        }
        foreach (var maxRedirects in new[] { -1, 11 })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new MirrorProxyHandler(Make(maxRedirects: maxRedirects)));
        }
        foreach (var maxBody in new[] { 0L, 1024L * 1024 * 1024 + 1 })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new MirrorProxyHandler(Make(maxBody: maxBody)));
        }
        Assert.Throws<ArgumentOutOfRangeException>(() => new MirrorProxyHandler(Make(requestTimeout: TimeSpan.Zero)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MirrorProxyHandler(Make(idleReadTimeout: TimeSpan.FromSeconds(-1))));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MirrorProxyHandler(Make(connectTimeout: TimeSpan.Zero)));
        foreach (var maxConcurrent in new[] { 0, 1025 })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new MirrorProxyHandler(Make(maxConcurrent: maxConcurrent)));
        }
        foreach (var userAgent in new[] { "", " ", new string('a', 201), "Agent\r\nX-Injected: yes" })
        {
            Assert.Throws<ArgumentException>(() => new MirrorProxyHandler(Make(userAgent: userAgent)));
        }

        using var validMin = new MirrorProxyHandler(Make(maxRedirects: 0, maxBody: 1, maxConcurrent: 1));
        using var validMax = new MirrorProxyHandler(Make(maxRedirects: 10, maxBody: 1024L * 1024 * 1024, maxConcurrent: 1024));
    }

    [Fact]
    public async Task Mirror_RejectsMixedOrPrivateDnsAnswers_WithoutContactingUpstream()
    {
        var cases = new (string Name, IPAddress[] Answers)[]
        {
            ("loopback", [IPAddress.Loopback]),
            ("private-10", [IPAddress.Parse("10.0.0.7")]),
            ("private-172", [IPAddress.Parse("172.16.4.1")]),
            ("private-192", [IPAddress.Parse("192.168.1.20")]),
            // privacy-scan: allow-next-line ip.linklocal reason="Synthetic metadata address used only by the mirror DNS rejection case"
            ("metadata", [IPAddress.Parse("169.254.169.254")]),
            // privacy-scan: allow-next-line ip.cgnat reason="Synthetic shared-address literal used only by the mirror DNS rejection case"
            ("cg-nat", [IPAddress.Parse("100.64.0.1")]),
            ("ipv6-loopback", [IPAddress.IPv6Loopback]),
            ("ipv6-link-local", [IPAddress.Parse("fe80::1")]),
            ("ipv6-ula", [IPAddress.Parse("fd00::1")]),
            ("v4-mapped-loopback", [IPAddress.Parse("::ffff:127.0.0.1")]),
            ("mixed-public-and-loopback", [PublicAddress, IPAddress.Loopback]),
            // privacy-scan: allow-next-line ip.private reason="Synthetic unique-local fixture mixed with a fake public answer for rejection coverage"
            ("mixed-v6-public-and-ula", [PublicAddressV6, IPAddress.Parse("fd12::1")]),
            // privacy-scan: allow-next-line ip.linklocal reason="Synthetic metadata fixture mixed with a fake public answer for rejection coverage"
            ("mixed-public-and-metadata", [PublicAddress, IPAddress.Parse("169.254.169.254")]),
        };
        foreach (var (name, answers) in cases)
        {
            var connectorCalls = 0;
            MirrorStreamConnector connector = (_, _, _) =>
            {
                Interlocked.Increment(ref connectorCalls);
                throw new InvalidOperationException("The test transport must not be reached for a non-public answer.");
            };
            var resolverCalls = 0;
            MirrorDnsResolver resolver = (_, _) =>
            {
                Interlocked.Increment(ref resolverCalls);
                return ValueTask.FromResult(answers);
            };
            using var handler = new MirrorProxyHandler(Options("http://upstream.example/", resolver, connector));

            var context = await HandleAsync(handler, "GET", "/");

            Assert.True(502 == context.Response.StatusCode, $"Case {name} returned {context.Response.StatusCode}");
            Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
            Assert.True(0 == Volatile.Read(ref connectorCalls), $"Case {name} opened a transport connection");
            Assert.True(Volatile.Read(ref resolverCalls) > 0, $"Case {name} did not resolve DNS");
        }
    }

    [Fact]
    public async Task Mirror_TreatsResolutionFailureOrEmptyAnswerListAsPolicyFailure()
    {
        var cases = new (string Name, MirrorDnsResolver Resolver)[]
        {
            ("socket", (_, _) => ValueTask.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound))),
            ("timeout", (_, _) => ValueTask.FromException<IPAddress[]>(new TimeoutException("Synthetic resolver timeout."))),
            ("empty", (_, _) => ValueTask.FromResult(Array.Empty<IPAddress>())),
        };
        foreach (var (name, resolver) in cases)
        {
            var connectorCalls = 0;
            MirrorStreamConnector connector = (_, _, _) =>
            {
                Interlocked.Increment(ref connectorCalls);
                throw new InvalidOperationException("No connection is allowed when DNS fails.");
            };
            using var handler = new MirrorProxyHandler(Options("http://upstream.example/", resolver, connector));

            var context = await HandleAsync(handler, "GET", "/");

            Assert.True(502 == context.Response.StatusCode, $"Case {name} returned {context.Response.StatusCode}");
            Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
            Assert.True(0 == Volatile.Read(ref connectorCalls), $"Case {name} reached the transport");
        }
    }

    [Fact]
    public async Task Mirror_RejectsDnsRebindingBetweenPrecheckAndConnect()
    {
        var resolverCalls = 0;
        var connectorCalls = 0;
        MirrorDnsResolver resolver = (_, _) =>
        {
            var call = Interlocked.Increment(ref resolverCalls);
            return ValueTask.FromResult(call == 1 ? [PublicAddress] : new[] { IPAddress.Loopback });
        };
        MirrorStreamConnector connector = (_, _, _) =>
        {
            Interlocked.Increment(ref connectorCalls);
            throw new InvalidOperationException("The connector must not run when the second lookup is non-public.");
        };
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", resolver, connector));

        var context = await HandleAsync(handler, "GET", "/");

        Assert.Equal(502, context.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
        Assert.True(Volatile.Read(ref resolverCalls) >= 2, "The host was not resolved again at connect time.");
        Assert.Equal(0, Volatile.Read(ref connectorCalls));
    }

    [Fact]
    public async Task Mirror_RevalidatesDnsForEveryRequest_AndDoesNotReusePublicApproval()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "ok", cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        var resolverCalls = 0;
        var connections = new ConcurrentQueue<(IPAddress Address, int Port)>();
        MirrorDnsResolver resolver = (_, _) =>
        {
            var call = Interlocked.Increment(ref resolverCalls);
            return ValueTask.FromResult(call <= 2 ? [PublicAddress] : new[] { IPAddress.Loopback });
        };
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", resolver, Loopback(upstream, connections)));

        var first = await HandleAsync(handler, "GET", "/first");
        var second = await HandleAsync(handler, "GET", "/second");

        Assert.Equal(200, first.Response.StatusCode);
        Assert.Equal("ok", HttpContextFactory.ReadBody(first));
        Assert.Equal(502, second.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(second));
        Assert.Single(requests);
        Assert.Single(connections);
        Assert.True(Volatile.Read(ref resolverCalls) >= 3, "The second request reused a cached DNS decision.");
        upstream.AssertNoHandlerErrors();
    }

    [Theory]
    [InlineData("http://127.0.0.1/secret")]
    [InlineData("http://[::1]/secret")]
    // privacy-scan: allow-next-line ip.linklocal reason="Synthetic metadata address used only to assert rejection after redirect"
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://10.0.0.8/secret")]
    [InlineData("http://internal.example/secret")]
    [InlineData("//127.0.0.1/secret")]
    [InlineData("http://user:placeholder@upstream.example/next")]
    [InlineData("http://upstream.example:8080/next")]
    [InlineData("file:///etc/passwd")]
    public async Task Mirror_RejectsRedirectsToPrivateOrMalformedTargets(string location)
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        var connections = new ConcurrentQueue<(IPAddress Address, int Port)>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(302, "bounce", new Dictionary<string, string>
            {
                ["Location"] = location,
                ["Set-Cookie"] = "upstream_bounce=placeholder",
            }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        var resolver = DnsMap(new Dictionary<string, IPAddress[]>
        {
            ["upstream.example"] = [PublicAddress],
            ["internal.example"] = [IPAddress.Parse("10.0.0.8")],
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", resolver, Loopback(upstream, connections)));

        var context = await HandleAsync(handler, "GET", "/start", request => request.Headers.Authorization = "Bearer placeholder-cover-credential");

        Assert.Equal(502, context.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
        Assert.False(context.Response.Headers.ContainsKey("Location"));
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        var captured = Assert.Single(requests);
        Assert.Equal("/start", captured.Target);
        Assert.Equal("upstream.example", captured.Header("Host"));
        Assert.Single(connections);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_FollowsRelativeRedirect_RevalidatesHeadersAndHidesLocationAndCookies()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            if (request.Target == "/start")
            {
                await response.SendTextAsync(302, "bounce", new Dictionary<string, string>
                {
                    ["Location"] = "/final?x=1",
                    ["Set-Cookie"] = "upstream_bounce=placeholder; Path=/",
                    ["Cache-Control"] = "no-store",
                }, cancellationToken: cancellationToken).ConfigureAwait(false);
                return;
            }
            await response.SendTextAsync(200, "final-body", new Dictionary<string, string>
            {
                ["Content-Type"] = "text/plain; charset=utf-8",
                ["Cache-Control"] = "public, max-age=30",
            }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream)));

        var context = await HandleAsync(handler, "GET", "/start", request =>
        {
            request.Headers.Authorization = "Bearer placeholder-cover-credential";
            request.Headers.Cookie = "cover_session=placeholder-cover-cookie";
            request.Headers["X-Api-Key"] = "invalid-placeholder-key";
            request.Headers["X-Forwarded-For"] = "192.0.2.10";
            request.Headers.Origin = "https://public.example";
            request.Headers.Referer = "https://public.example/account";
            request.Headers.Accept = "text/plain";
        });

        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal("final-body", HttpContextFactory.ReadBody(context));
        Assert.Equal("public, max-age=30", context.Response.Headers["Cache-Control"].ToString());
        Assert.False(context.Response.Headers.ContainsKey("Location"));
        Assert.False(context.Response.Headers.ContainsKey("Set-Cookie"));
        var captured = requests.ToArray();
        Assert.Equal(2, captured.Length);
        Assert.Equal("/start", captured[0].Target);
        Assert.Equal("/final?x=1", captured[1].Target);
        foreach (var request in captured)
        {
            Assert.Equal("upstream.example", request.Header("Host"));
            Assert.Equal("TsubasaCover/1.0", request.Header("User-Agent"));
            Assert.Equal("text/plain", request.Header("Accept"));
            foreach (var forbidden in new[] { "Authorization", "Cookie", "X-Api-Key", "X-Forwarded-For", "Origin", "Referer" })
            {
                Assert.False(request.Headers.ContainsKey(forbidden), ForbiddenRequestHeadersMessage + " Header=" + forbidden);
            }
        }
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RejectsRedirectToAnotherHost_AndNeverForwardsCredentialsToIt()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        var connections = new ConcurrentQueue<(IPAddress Address, int Port)>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            if (request.Header("Host") == "upstream.example")
            {
                await response.SendTextAsync(302, "bounce", new Dictionary<string, string>
                {
                    ["Location"] = "http://cdn.example/assets/app.js",
                    ["Set-Cookie"] = "upstream_bounce=placeholder",
                }, cancellationToken: cancellationToken).ConfigureAwait(false);
                return;
            }
            await response.SendTextAsync(200, "cdn-body:" + request.Target, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        var resolver = DnsMap(new Dictionary<string, IPAddress[]>
        {
            ["upstream.example"] = [PublicAddress],
            ["cdn.example"] = [PublicAddressV6],
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", resolver, Loopback(upstream, connections)));

        var context = await HandleAsync(handler, "GET", "/start", request =>
        {
            request.Headers.Authorization = "Bearer placeholder-cover-credential";
            request.Headers.Cookie = "cover_session=placeholder-cover-cookie";
            request.Headers.Accept = "text/javascript";
        });

        Assert.Equal(502, context.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
        var captured = Assert.Single(requests);
        Assert.Equal("/start", captured.Target);
        Assert.Equal("upstream.example", captured.Header("Host"));
        Assert.Equal("text/javascript", captured.Header("Accept"));
        Assert.False(captured.Headers.ContainsKey("Authorization"));
        Assert.False(captured.Headers.ContainsKey("Cookie"));
        var opened = Assert.Single(connections);
        Assert.Equal(PublicAddress, opened.Address);
        Assert.Equal(80, opened.Port);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RejectsRedirectLoopBeforeExhaustingTheLimit()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            var next = request.Target == "/a" ? "/b" : "/a";
            await response.SendTextAsync(302, "bounce", new Dictionary<string, string> { ["Location"] = next }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream), maxRedirects: 5));

        var context = await HandleAsync(handler, "GET", "/a");

        Assert.Equal(502, context.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
        Assert.Equal(2, requests.Count);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RejectsRedirectChainLongerThanConfiguredLimit()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            var next = request.Target switch { "/start" => "/one", "/one" => "/two", _ => "/three" };
            await response.SendTextAsync(302, "bounce", new Dictionary<string, string> { ["Location"] = next }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream), maxRedirects: 2));

        var context = await HandleAsync(handler, "GET", "/start");

        Assert.Equal(502, context.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
        Assert.Equal(3, requests.Count);
        Assert.Equal("/two", requests.Last().Target);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RejectsUnfollowedOrLocationlessRedirects()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            if (request.Target == "/missing")
            {
                await response.SendTextAsync(302, "no-location", new Dictionary<string, string> { ["Set-Cookie"] = "upstream_bounce=placeholder" }, cancellationToken: cancellationToken).ConfigureAwait(false);
                return;
            }
            await response.SendTextAsync(302, "moved", new Dictionary<string, string>
            {
                ["Location"] = "/next",
                ["Set-Cookie"] = "upstream_bounce=placeholder",
            }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var disabled = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream), followRedirects: false));
        using var enabled = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream), followRedirects: true));

        var disabledContext = await HandleAsync(disabled, "GET", "/start");
        Assert.Equal(502, disabledContext.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(disabledContext));
        Assert.False(disabledContext.Response.Headers.ContainsKey("Location"));
        Assert.False(disabledContext.Response.Headers.ContainsKey("Set-Cookie"));
        Assert.Single(requests);

        var missingContext = await HandleAsync(enabled, "GET", "/missing");
        Assert.Equal(502, missingContext.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(missingContext));
        Assert.False(missingContext.Response.Headers.ContainsKey("Set-Cookie"));
        Assert.Equal(2, requests.Count);
        Assert.Equal("/missing", requests.Last().Target);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RejectsMalformedTargetsAndDotSegmentsBeforeContactingUpstream()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "ok:" + request.Target, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        var connections = new ConcurrentQueue<(IPAddress Address, int Port)>();
        using var root = new MirrorProxyHandler(Options("http://upstream.example/base", SingleAnswer(PublicAddress), Loopback(upstream, connections)));

        foreach (var rawTarget in new[] { "//evil.example/x", "/a\b", "/a\u0001b", "/../admin", "/%2e%2e/admin", "/a/%2E%2E/admin", "/a%2f..%2fadmin", "/a%5c..%5cadmin", "/x?q=a\u0001b" })
        {
            var rejected = await HandleAsync(root, "GET", rawTarget);
            Assert.True(502 == rejected.Response.StatusCode, $"Target {rawTarget} returned {rejected.Response.StatusCode}");
            Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(rejected));
            Assert.Equal("no-store", rejected.Response.Headers["Cache-Control"].ToString());
        }
        Assert.Empty(requests);
        Assert.Empty(connections);

        var allowed = await HandleAsync(root, "GET", "/a/..hidden/file");
        Assert.Equal(200, allowed.Response.StatusCode);
        Assert.Equal("ok:/base/a/..hidden/file", HttpContextFactory.ReadBody(allowed));
        var captured = Assert.Single(requests);
        Assert.Equal("/base/a/..hidden/file", captured.Target);

        using var prefixed = new MirrorProxyHandler(Options("http://upstream.example/base", SingleAnswer(PublicAddress), Loopback(upstream, connections), prefix: "/mirror"));
        foreach (var rawTarget in new[] { "/mirror/../admin", "/mirror/%2e%2e/admin", "/mirror/a/./b", "/mirror/a/%2E%2E/b" })
        {
            var rejected = await HandleAsync(prefixed, "GET", rawTarget);
            Assert.True(502 == rejected.Response.StatusCode, $"Target {rawTarget} returned {rejected.Response.StatusCode}");
            Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(rejected));
        }
        Assert.Single(requests);

        var allowedPrefixed = await HandleAsync(prefixed, "GET", "/mirror/..hidden/file");
        Assert.Equal(200, allowedPrefixed.Response.StatusCode);
        Assert.Equal("ok:/base/..hidden/file", HttpContextFactory.ReadBody(allowedPrefixed));
        Assert.Equal(2, requests.Count);
        Assert.Equal("/base/..hidden/file", requests.Last().Target);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_EnforcesResponseSizeLimitForDeclaredLength_AndAllowsTheExactBoundary()
    {
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            var body = request.Target == "/too-large" ? "1234567890" : "12345678";
            await response.SendTextAsync(200, body, new Dictionary<string, string> { ["Content-Type"] = "text/plain" }, cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream), maxBody: 8));

        var rejected = await HandleAsync(handler, "GET", "/too-large");
        var allowed = await HandleAsync(handler, "GET", "/exact");

        Assert.Equal(502, rejected.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(rejected));
        Assert.Equal("no-store", rejected.Response.Headers["Cache-Control"].ToString());
        Assert.Equal(200, allowed.Response.StatusCode);
        Assert.Equal("12345678", HttpContextFactory.ReadBody(allowed));
        Assert.Equal(8L, allowed.Response.ContentLength);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RequestTimeoutWaitingForResponseHeaders_ReturnsGatewayTimeout()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            entered.TrySetResult();
            await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            await response.SendTextAsync(200, "late", cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream), requestTimeout: TimeSpan.FromSeconds(2), idleReadTimeout: TimeSpan.FromSeconds(5)));

        // Wait until the upstream has actually received the request, then keep it blocked on a
        // release gate. The 504 must arrive while that gate is still closed, so the assertion
        // does not depend on runner dispatch latency or a tight wall-clock margin.
        var handling = HandleAsync(handler, "GET", "/slow-headers");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        try
        {
            Assert.Single(requests);
            var context = await handling.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.False(release.Task.IsCompleted, "The upstream was released before the timeout response.");
            Assert.Equal(504, context.Response.StatusCode);
            Assert.Equal("The upstream did not respond in time.", HttpContextFactory.ReadBody(context));
            Assert.Equal("no-store", context.Response.Headers["Cache-Control"].ToString());
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task Mirror_ConnectTimeout_WhenNoTransportConnectionCompletes()
    {
        var connectorCalls = 0;
        MirrorStreamConnector connector = (_, _, cancellationToken) =>
        {
            Interlocked.Increment(ref connectorCalls);
            return WaitForConnectAsync(cancellationToken);
        };
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), connector, connectTimeout: TimeSpan.FromMilliseconds(150), requestTimeout: TimeSpan.FromSeconds(5)));

        var stopwatch = Stopwatch.StartNew();
        var context = await HandleAsync(handler, "GET", "/slow-connect");
        stopwatch.Stop();

        Assert.Equal(504, context.Response.StatusCode);
        Assert.Equal("The upstream did not respond in time.", HttpContextFactory.ReadBody(context));
        Assert.Equal(1, Volatile.Read(ref connectorCalls));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2), "Connect timeout was not enforced.");
    }

    [Fact]
    public async Task Mirror_ConcurrencyLimit_RejectsExcessRequestsWithoutTouchingTheUpstream()
    {
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            entered.TrySetResult(true);
            await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            await response.SendTextAsync(200, "slow-response", cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream), maxConcurrent: 1, requestTimeout: TimeSpan.FromSeconds(5)));

        var firstTask = HandleAsync(handler, "GET", "/slow");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        try
        {
            var busy = await HandleAsync(handler, "GET", "/second");
            Assert.Equal(503, busy.Response.StatusCode);
            Assert.Equal("1", busy.Response.Headers["Retry-After"].ToString());
            Assert.Equal("The mirror is busy. Try again shortly.", HttpContextFactory.ReadBody(busy));
            Assert.Equal("no-store", busy.Response.Headers["Cache-Control"].ToString());
            Assert.Single(requests);
        }
        finally
        {
            release.TrySetResult(true);
        }
        var first = await firstTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(200, first.Response.StatusCode);
        Assert.Equal("slow-response", HttpContextFactory.ReadBody(first));
        Assert.Single(requests);
        upstream.AssertNoHandlerErrors();
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    [InlineData("OPTIONS")]
    [InlineData("TRACE")]
    public async Task Mirror_RejectsMethodsOtherThanGetAndHead(string method)
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        await using var upstream = TestUpstreamServer.Start(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "must-not-be-reached", cancellationToken: cancellationToken).ConfigureAwait(false);
        });
        using var handler = new MirrorProxyHandler(Options("http://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream)));

        var context = await HandleAsync(handler, method, "/submit", request =>
        {
            request.Headers.Authorization = "Bearer placeholder-cover-credential";
            request.Headers.Cookie = "cover_session=placeholder-cover-cookie";
        });

        Assert.Equal(405, context.Response.StatusCode);
        Assert.Equal("GET, HEAD", context.Response.Headers["Allow"].ToString());
        Assert.Equal("Method not allowed. This mirror serves GET and HEAD only.", HttpContextFactory.ReadBody(context));
        Assert.Equal("no-store", context.Response.Headers["Cache-Control"].ToString());
        Assert.Empty(requests);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_HttpsUpstream_RelaysThroughTlsUsingConfiguredHostAndSni()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        var connections = new ConcurrentQueue<(IPAddress Address, int Port)>();
        using var serverCertificate = TestCertificates.PrepareForServer(TestCertificates.CreateSelfSigned("upstream.example"));
        await using var upstream = TestUpstreamServer.StartTls(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "secure:" + request.Header("Host"), cancellationToken: cancellationToken).ConfigureAwait(false);
        }, serverCertificate);
        using var handler = new MirrorProxyHandler(Options(
            "https://upstream.example/secure", SingleAnswer(PublicAddress), Loopback(upstream, connections),
            certificateValidation: (_, _, _, _) => true));

        var context = await HandleAsync(handler, "GET", "/page?x=1");

        Assert.Equal(200, context.Response.StatusCode);
        Assert.Equal("secure:upstream.example", HttpContextFactory.ReadBody(context));
        var captured = Assert.Single(requests);
        Assert.Equal("/secure/page?x=1", captured.Target);
        Assert.Equal("upstream.example", captured.Header("Host"));
        Assert.Equal("upstream.example", upstream.ObservedSni);
        var connection = Assert.Single(connections);
        Assert.Equal(PublicAddress, connection.Address);
        Assert.Equal(443, connection.Port);
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_HttpsUpstream_KeepsCertificateValidationEnabledByDefault()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        using var serverCertificate = TestCertificates.PrepareForServer(TestCertificates.CreateSelfSigned("upstream.example"));
        await using var upstream = TestUpstreamServer.StartTls(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(200, "untrusted", cancellationToken: cancellationToken).ConfigureAwait(false);
        }, serverCertificate);
        using var handler = new MirrorProxyHandler(Options("https://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream)));

        var context = await HandleAsync(handler, "GET", "/secure");

        Assert.Equal(502, context.Response.StatusCode);
        Assert.Equal("The upstream could not be reached.", HttpContextFactory.ReadBody(context));
        Assert.Empty(requests);
        Assert.Equal("upstream.example", upstream.ObservedSni);
        await upstream.DisposeAsync();
        upstream.AssertNoHandlerErrors();
    }

    [Fact]
    public async Task Mirror_RejectsHttpsToHttpRedirectDowngrade()
    {
        var requests = new ConcurrentQueue<TestUpstreamRequest>();
        using var serverCertificate = TestCertificates.PrepareForServer(TestCertificates.CreateSelfSigned("upstream.example"));
        await using var upstream = TestUpstreamServer.StartTls(async (request, response, cancellationToken) =>
        {
            requests.Enqueue(request);
            await response.SendTextAsync(302, "bounce", new Dictionary<string, string> { ["Location"] = "http://upstream.example/plain" }, cancellationToken: cancellationToken).ConfigureAwait(false);
        }, serverCertificate);
        using var handler = new MirrorProxyHandler(Options(
            "https://upstream.example/", SingleAnswer(PublicAddress), Loopback(upstream),
            certificateValidation: (_, _, _, _) => true, maxRedirects: 3));

        var context = await HandleAsync(handler, "GET", "/start");

        Assert.Equal(502, context.Response.StatusCode);
        Assert.Equal(PolicyProblemBody, HttpContextFactory.ReadBody(context));
        var captured = Assert.Single(requests);
        Assert.Equal("/start", captured.Target);
        Assert.Equal("upstream.example", captured.Header("Host"));
        upstream.AssertNoHandlerErrors();
    }

    private static async ValueTask<Stream> WaitForConnectAsync(CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        throw new InvalidOperationException("Unreachable.");
    }
}
