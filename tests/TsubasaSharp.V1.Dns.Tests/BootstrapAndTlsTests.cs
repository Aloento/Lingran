using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.V1.Dns.Tests;

public sealed class BootstrapAndTlsTests
{
    private static readonly IPAddress LoopbackV6 = IPAddress.IPv6Loopback;

    [Fact]
    public async Task Bootstrap_WithoutAnyTrustedSource_FailsClosedWithoutSystemLookup()
    {
        var bootstrap = new DnsBootstrapResolver();

        DnsBootstrapException error = await Assert.ThrowsAsync<DnsBootstrapException>(async () => await bootstrap.ResolveAsync("dot.test.invalid"));

        Assert.Contains("No trusted bootstrap source", error.Message, StringComparison.Ordinal);
        Assert.False(bootstrap.HasAuthenticatedSystemResolver);
        Assert.Equal(0, bootstrap.SystemResolverCallCount);
    }

    [Fact]
    public async Task Bootstrap_ConfiguredAddressesPreserveOrderAndWinOverCache()
    {
        var bootstrap = new DnsBootstrapResolver();
        IPAddress first = IPAddress.Parse("127.0.0.1");
        IPAddress second = IPAddress.IPv6Loopback;
        bootstrap.AddConfiguredAddresses("DoT.Test.Invalid", [first, second]);
        bootstrap.AddConfiguredAddress("dot.test.invalid", first);
        bootstrap.RecordEncryptedSuccess("dot.test.invalid", IPAddress.Parse("203.0.113.99"));

        DnsBootstrapResult result = await bootstrap.ResolveAsync("dot.test.invalid");

        Assert.Equal(DnsBootstrapSource.ConfiguredAddress, result.Source);
        Assert.Equal(2, result.Addresses.Count);
        Assert.Equal(first, result.Addresses[0]);
        Assert.Equal(second, result.Addresses[1]);
        bootstrap.AddConfiguredAddresses("empty.test.invalid", []);
        await Assert.ThrowsAsync<DnsBootstrapException>(async () => await bootstrap.ResolveAsync("empty.test.invalid"));
    }

    [Fact]
    public async Task Bootstrap_EncryptedSuccessCacheExpiresBeforeUsingExplicitSystemResolver()
    {
        var clock = new ManualTimeProvider();
        int calls = 0;
        IPAddress cached = IPAddress.Parse("203.0.113.7");
        IPAddress fromSystem = IPAddress.Parse("203.0.113.9");
        var bootstrap = new DnsBootstrapResolver(
            TimeSpan.FromSeconds(30),
            clock,
            (host, cancellationToken) =>
            {
                Assert.Equal("doh.test.invalid", host);
                Assert.False(cancellationToken.IsCancellationRequested);
                Interlocked.Increment(ref calls);
                return ValueTask.FromResult<IReadOnlyList<IPAddress>>(new[] { fromSystem });
            });
        bootstrap.RecordEncryptedSuccess("DoH.Test.Invalid", cached);

        DnsBootstrapResult first = await bootstrap.ResolveAsync("doh.test.invalid");
        Assert.Equal(DnsBootstrapSource.EncryptedSuccessCache, first.Source);
        Assert.Equal(cached, Assert.Single(first.Addresses));
        Assert.Equal(0, calls);

        clock.Advance(TimeSpan.FromSeconds(30));
        DnsBootstrapResult second = await bootstrap.ResolveAsync("doh.test.invalid");
        Assert.Equal(DnsBootstrapSource.AuthenticatedSystemResolver, second.Source);
        Assert.Equal(fromSystem, Assert.Single(second.Addresses));
        Assert.Equal(1, calls);
        Assert.Equal(1, bootstrap.SystemResolverCallCount);
        Assert.Equal(0, bootstrap.EncryptedCacheCount);
    }

    [Fact]
    public async Task DoT_ConfiguredSourceConnectionFailure_DoesNotFallThroughToSystemResolver()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        int systemCalls = 0;
        int serverRequests = 0;
        var bootstrap = new DnsBootstrapResolver(
            systemResolver: (host, cancellationToken) =>
            {
                Interlocked.Increment(ref systemCalls);
                return ValueTask.FromResult<IReadOnlyList<IPAddress>>(new[] { IPAddress.Loopback });
            });
        bootstrap.AddConfiguredAddress("dot.test.invalid", LoopbackV6);
        await using var server = new LocalDotServer(material.Valid, (query, _) =>
        {
            Interlocked.Increment(ref serverRequests);
            return ValueTask.FromResult(TestDns.AnswerA(query, "203.0.113.53"));
        });
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions());

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.Connection, error.Failure);
        Assert.Equal(0, systemCalls);
        Assert.Equal(0, bootstrap.SystemResolverCallCount);
        Assert.Equal(0, serverRequests);
    }

    [Fact]
    public async Task DoT_EncryptedCacheConnectionFailure_DoesNotFallThroughToSystemResolver()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        int systemCalls = 0;
        var bootstrap = new DnsBootstrapResolver(
            systemResolver: (host, cancellationToken) =>
            {
                Interlocked.Increment(ref systemCalls);
                return ValueTask.FromResult<IReadOnlyList<IPAddress>>(new[] { IPAddress.Loopback });
            });
        bootstrap.RecordEncryptedSuccess("dot.test.invalid", LoopbackV6);
        await using var server = new LocalDotServer(material.Valid);
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions());

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.Connection, error.Failure);
        Assert.Equal(0, systemCalls);
        Assert.Equal(0, bootstrap.SystemResolverCallCount);
    }

    [Fact]
    public async Task DoT_WithNoBootstrapSource_FailsBeforeDialingAnyServer()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        int serverRequests = 0;
        await using var server = new LocalDotServer(material.Valid, (query, _) =>
        {
            Interlocked.Increment(ref serverRequests);
            return ValueTask.FromResult(TestDns.AnswerA(query, "203.0.113.53"));
        });
        var bootstrap = new DnsBootstrapResolver();
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions());

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.Bootstrap, error.Failure);
        Assert.Equal(0, serverRequests);
        Assert.IsType<DnsBootstrapException>(error.InnerException);
    }

    [Fact]
    public async Task DoH_WithNoBootstrapSource_FailsBeforeMakingAnHttpRequest()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        await using var server = new LocalDohServer(material.Valid);
        var upstream = new DohDnsUpstream(
            new Uri($"https://doh.test.invalid:{server.Port}/dns-query"),
            new DnsBootstrapResolver(),
            material.TrustedOptions());

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.Bootstrap, error.Failure);
        Assert.Equal(0, server.RequestCount);
    }

    [Fact]
    public async Task EncryptedSuccessCache_AllowsAnEncryptedDoTQueryWithoutAnySystemResolver()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        await using var server = new LocalDotServer(material.Valid);
        var bootstrap = new DnsBootstrapResolver();
        bootstrap.RecordEncryptedSuccess("dot.test.invalid", IPAddress.Loopback);
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions());
        DnsMessage query = TestDns.Query("example.test");

        DnsMessage response = await upstream.QueryAsync(query);

        Assert.Equal(TestDns.DefaultId, response.Id);
        Assert.Equal(IPAddress.Parse("203.0.113.53"), GetAddress(Assert.Single(response.Answers)));
        DnsBootstrapResult warm = await bootstrap.ResolveAsync("dot.test.invalid");
        Assert.Equal(DnsBootstrapSource.EncryptedSuccessCache, warm.Source);
        Assert.Equal(IPAddress.Loopback, Assert.Single(warm.Addresses));
    }

    [Fact]
    public async Task DoT_UsesExplicitAuthenticatedSystemResolverOnlyWhenNoHigherTrustSourceExists()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        await using var server = new LocalDotServer(material.Valid);
        int systemCalls = 0;
        var bootstrap = new DnsBootstrapResolver(
            systemResolver: (host, cancellationToken) =>
            {
                Interlocked.Increment(ref systemCalls);
                return ValueTask.FromResult<IReadOnlyList<IPAddress>>(new[] { IPAddress.Loopback });
            });
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions());

        DnsMessage response = await upstream.QueryAsync(TestDns.Query("example.test"));

        Assert.Equal(IPAddress.Parse("203.0.113.53"), GetAddress(Assert.Single(response.Answers)));
        Assert.Equal(1, systemCalls);
        Assert.Equal(1, bootstrap.SystemResolverCallCount);
        DnsBootstrapResult warmed = await bootstrap.ResolveAsync("dot.test.invalid");
        Assert.Equal(DnsBootstrapSource.EncryptedSuccessCache, warmed.Source);
        Assert.Equal(1, systemCalls);
    }

    [Fact]
    public async Task DoT_ValidCertificateWithTrustedPrivateRoot_AnswersAndPreservesTransaction()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        await using var server = new LocalDotServer(material.Valid, (query, _) =>
        {
            DnsMessage reply = TestDns.AnswerA(query, "203.0.113.61", 45);
            reply.RecursionAvailable = true;
            return ValueTask.FromResult(reply);
        });
        DnsBootstrapResolver bootstrap = Configured("dot.test.invalid");
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions());
        DnsMessage query = TestDns.Query("example.test");

        DnsMessage response = await upstream.QueryAsync(query);

        Assert.Equal(query.Id, response.Id);
        Assert.True(Assert.Single(response.Questions).Matches(query.Questions[0]));
        DnsRecord answer = Assert.Single(response.Answers);
        Assert.Equal(DnsRecordType.A, answer.Type);
        Assert.Equal(IPAddress.Parse("203.0.113.61"), GetAddress(answer));
        Assert.Equal(45u, answer.Ttl);
        Assert.True(response.RecursionAvailable);
        Assert.Equal("dot.test.invalid", server.LastSniHostName);
    }

    [Fact]
    public async Task DoH_ValidCertificateWithTrustedPrivateRoot_UsesRfc8484Post()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        await using var server = new LocalDohServer(material.Valid);
        DnsBootstrapResolver bootstrap = Configured("doh.test.invalid");
        var upstream = new DohDnsUpstream(
            new Uri($"https://doh.test.invalid:{server.Port}/dns-query?parameter=value"),
            bootstrap,
            material.TrustedOptions());
        DnsMessage query = TestDns.Query("example.test");

        DnsMessage response = await upstream.QueryAsync(query);

        Assert.Equal(query.Id, response.Id);
        Assert.True(Assert.Single(response.Questions).Matches(query.Questions[0]));
        Assert.Equal(IPAddress.Parse("203.0.113.80"), GetAddress(Assert.Single(response.Answers)));
        Assert.Equal(1, server.RequestCount);
        string head = Assert.IsType<string>(server.LastRequestHead);
        Assert.StartsWith("POST /dns-query?parameter=value HTTP/1.1\r\n", head, StringComparison.Ordinal);
        Assert.Contains($"Host: doh.test.invalid:{server.Port}\r\n", head, StringComparison.Ordinal);
        Assert.Contains("Accept: application/dns-message\r\n", head, StringComparison.Ordinal);
        Assert.Contains("Content-Type: application/dns-message\r\n", head, StringComparison.Ordinal);
        Assert.Contains("Content-Length: ", head, StringComparison.Ordinal);
        Assert.Equal("doh.test.invalid", server.LastSniHostName);
    }

    [Fact]
    public async Task DoH_ChunkedAndCloseDelimitedResponses_AreAccepted()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        DnsBootstrapResolver bootstrap = Configured("doh.test.invalid");
        await using (var chunkedServer = new LocalDohServer(material.Valid, (query, _) => Task.FromResult(new DohReply
        {
            Chunked = true,
            Body = DnsWireCodec.Encode(TestDns.AnswerA(query, "203.0.113.81")),
        })))
        {
            var upstream = new DohDnsUpstream(new Uri($"https://doh.test.invalid:{chunkedServer.Port}/dns-query"), bootstrap, material.TrustedOptions());
            DnsMessage response = await upstream.QueryAsync(TestDns.Query("example.test"));
            Assert.Equal(IPAddress.Parse("203.0.113.81"), GetAddress(Assert.Single(response.Answers)));
        }

        await using (var eofServer = new LocalDohServer(material.Valid, (query, _) => Task.FromResult(new DohReply
        {
            OmitContentLength = true,
            Body = DnsWireCodec.Encode(TestDns.AnswerA(query, "203.0.113.82")),
        })))
        {
            var upstream = new DohDnsUpstream(new Uri($"https://doh.test.invalid:{eofServer.Port}/dns-query"), bootstrap, material.TrustedOptions());
            DnsMessage response = await upstream.QueryAsync(TestDns.Query("example.test"));
            Assert.Equal(IPAddress.Parse("203.0.113.82"), GetAddress(Assert.Single(response.Answers)));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EncryptedTransports_RejectWrongCaWrongHostnameAndExpiredCertificates(bool doh)
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        await AssertTlsFailureAsync(doh, material.SignedByUntrustedRoot, material.TrustedOptions());
        await AssertTlsFailureAsync(doh, material.Valid, new DnsUpstreamOptions { Timeout = TimeSpan.FromSeconds(5) });
        await AssertTlsFailureAsync(doh, material.WrongHostname, material.TrustedOptions());
        await AssertTlsFailureAsync(doh, material.Expired, material.TrustedOptions());
    }

    [Fact]
    public async Task DoH_NonSuccessStatus_IsReportedAsHttpStatusWithoutParsingBody()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        DnsBootstrapResolver bootstrap = Configured("doh.test.invalid");
        foreach (int status in new[] { 302, 500 })
        {
            await using var server = new LocalDohServer(material.Valid, (query, _) => Task.FromResult(new DohReply
            {
                StatusCode = status,
                Body = DnsWireCodec.Encode(TestDns.AnswerA(query, "203.0.113.80")),
            }));
            var upstream = new DohDnsUpstream(new Uri($"https://doh.test.invalid:{server.Port}/dns-query"), bootstrap, material.TrustedOptions());

            DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

            Assert.Equal(DnsUpstreamFailure.HttpStatus, error.Failure);
            Assert.Equal(status, error.HttpStatusCode);
        }
    }

    [Fact]
    public async Task DoH_WrongMissingOrDuplicateMediaType_IsRejected()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        DnsBootstrapResolver bootstrap = Configured("doh.test.invalid");
        var replies = new[]
        {
            new DohReply { ContentType = "application/json", Body = [1, 2, 3] },
            new DohReply { ContentType = "text/plain", Body = [1, 2, 3] },
            new DohReply { ContentType = null, Body = [1, 2, 3] },
            new DohReply { ContentType = "application/dns-message", ExtraHeaders = "Content-Type: application/dns-message\r\n", Body = [1, 2, 3] },
        };
        foreach (DohReply reply in replies)
        {
            await using var server = new LocalDohServer(material.Valid, (_, _) => Task.FromResult(reply));
            var upstream = new DohDnsUpstream(new Uri($"https://doh.test.invalid:{server.Port}/dns-query"), bootstrap, material.TrustedOptions());

            DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

            Assert.Equal(DnsUpstreamFailure.MediaType, error.Failure);
        }
    }

    [Fact]
    public async Task DoH_OversizedBody_IsRejectedBeforeResolving()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        DnsBootstrapResolver bootstrap = Configured("doh.test.invalid");
        await using var server = new LocalDohServer(material.Valid);
        var options = new DnsUpstreamOptions
        {
            Timeout = TimeSpan.FromSeconds(5),
            TrustRoots = new X509Certificate2Collection(material.TrustedRoot),
            MaxResponseBytes = 12,
        };
        var upstream = new DohDnsUpstream(new Uri($"https://doh.test.invalid:{server.Port}/dns-query"), bootstrap, options);

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.ResponseTooLarge, error.Failure);
    }

    [Fact]
    public async Task DoH_Timeout_IsReportedAsTimeoutAndNotAProtocolError()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        DnsBootstrapResolver bootstrap = Configured("doh.test.invalid");
        await using var server = new LocalDohServer(material.Valid, NeverDohAsync);
        var upstream = new DohDnsUpstream(new Uri($"https://doh.test.invalid:{server.Port}/dns-query"), bootstrap, material.TrustedOptions(150));

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.Timeout, error.Failure);
    }

    [Fact]
    public async Task DoT_Timeout_IsReportedAsTimeout()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        DnsBootstrapResolver bootstrap = Configured("dot.test.invalid");
        await using var server = new LocalDotServer(material.Valid, NeverDotAsync);
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions(150));

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.Timeout, error.Failure);
    }

    [Fact]
    public async Task DoT_MismatchedResponseTransactionId_IsAProtocolFailure()
    {
        TlsTestMaterial material = TlsTestMaterial.Instance;
        DnsBootstrapResolver bootstrap = Configured("dot.test.invalid");
        await using var server = new LocalDotServer(material.Valid, (query, _) =>
        {
            DnsMessage reply = TestDns.AnswerA(query, "203.0.113.53");
            reply.Id ^= 1;
            return ValueTask.FromResult(reply);
        });
        var upstream = new DotDnsUpstream("dot.test.invalid", server.Port, bootstrap, material.TrustedOptions());

        DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

        Assert.Equal(DnsUpstreamFailure.Protocol, error.Failure);
    }

    private static async Task AssertTlsFailureAsync(bool doh, X509Certificate2 serverCertificate, DnsUpstreamOptions options)
    {
        LocalTlsServerBase server = doh ? new LocalDohServer(serverCertificate) : new LocalDotServer(serverCertificate);
        try
        {
            string host = doh ? "doh.test.invalid" : "dot.test.invalid";
            DnsBootstrapResolver bootstrap = Configured(host);
            IDnsUpstream upstream = doh
                ? new DohDnsUpstream(new Uri($"https://{host}:{server.Port}/dns-query"), bootstrap, options)
                : new DotDnsUpstream(host, server.Port, bootstrap, options);

            DnsUpstreamException error = await Assert.ThrowsAsync<DnsUpstreamException>(async () => await upstream.QueryAsync(TestDns.Query("example.test")));

            Assert.Equal(DnsUpstreamFailure.Tls, error.Failure);
        }
        finally
        {
            await server.DisposeAsync();
        }
    }

    private static DnsBootstrapResolver Configured(string host)
    {
        var bootstrap = new DnsBootstrapResolver();
        bootstrap.AddConfiguredAddress(host, IPAddress.Loopback);
        return bootstrap;
    }

    private static IPAddress GetAddress(DnsRecord record)
    {
        Assert.True(record.TryGetAddress(out IPAddress? address));
        return Assert.IsType<IPAddress>(address);
    }

    private static async Task<DohReply> NeverDohAsync(DnsMessage query, CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        return new DohReply();
    }

    private static async ValueTask<DnsMessage> NeverDotAsync(DnsMessage query, CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        return TestDns.AnswerA(query, "203.0.113.53");
    }
}
