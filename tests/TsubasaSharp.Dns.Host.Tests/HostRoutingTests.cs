using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace TsubasaSharp.Dns.Host.Tests;

public sealed class DnsHostRoutingTests
{
    [Fact]
    public async Task PositiveAndNegativeAnswers_CacheAgeAndExpireAgainstTheInjectedClock()
    {
        var clock = new ManualTimeProvider();
        await using var upstream = new LocalUdpDnsServer((query, _) =>
        {
            string name = query.Questions[0].Name.ToCanonicalString();
            DnsRecordType type = query.Questions[0].Type;
            if (name == "missing.test.invalid")
            {
                return ValueTask.FromResult<DnsMessage?>(HostReply.NameError(query, ttl: 30, minimum: 10));
            }

            if (type == DnsRecordType.AAAA)
            {
                return ValueTask.FromResult<DnsMessage?>(HostReply.AnswerAaaa(query, "2001:db8::101", ttl: 30));
            }

            return ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.101", ttl: 20));
        });
        DnsHostCreateResult created = DnsHost.Create(
            HostConfig.One(HostConfig.Udp(upstream.Port)),
            new DnsHostOptions { TimeProvider = clock });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        IPEndPoint stub = started.UdpEndPoint!;

        var first = await HostStub.UdpQueryAsync(stub, TestDns.Query("cached.test.invalid", id: 0x1101));
        Assert.Equal(IPAddress.Parse("203.0.113.101"), HostReply.Address(first.Response));
        Assert.Equal(20u, Assert.Single(first.Response.Answers).Ttl);
        Assert.Equal(1, upstream.QueryCount);

        var second = await HostStub.UdpQueryAsync(stub, TestDns.Query("cached.test.invalid", id: 0x1102));
        Assert.Equal(IPAddress.Parse("203.0.113.101"), HostReply.Address(second.Response));
        Assert.Equal(20u, Assert.Single(second.Response.Answers).Ttl);
        Assert.Equal(1, upstream.QueryCount);

        clock.Advance(TimeSpan.FromSeconds(5));
        var aged = await HostStub.UdpQueryAsync(stub, TestDns.Query("cached.test.invalid", id: 0x1103));
        Assert.Equal(15u, Assert.Single(aged.Response.Answers).Ttl);
        Assert.Equal(1, upstream.QueryCount);

        var quadA = await HostStub.UdpQueryAsync(stub, TestDns.Query("cached.test.invalid", DnsRecordType.AAAA, id: 0x1104));
        Assert.Equal(IPAddress.Parse("2001:db8::101"), HostReply.Address(quadA.Response));
        Assert.Equal(30u, Assert.Single(quadA.Response.Answers).Ttl);
        Assert.Equal(2, upstream.QueryCount);

        clock.Advance(TimeSpan.FromSeconds(16));
        var refetched = await HostStub.UdpQueryAsync(stub, TestDns.Query("cached.test.invalid", id: 0x1105));
        Assert.Equal(IPAddress.Parse("203.0.113.101"), HostReply.Address(refetched.Response));
        Assert.Equal(20u, Assert.Single(refetched.Response.Answers).Ttl);
        Assert.Equal(3, upstream.QueryCount);

        var agedV6 = await HostStub.UdpQueryAsync(stub, TestDns.Query("cached.test.invalid", DnsRecordType.AAAA, id: 0x1106));
        Assert.Equal(14u, Assert.Single(agedV6.Response.Answers).Ttl);
        Assert.Equal(3, upstream.QueryCount);

        var missing = await HostStub.UdpQueryAsync(stub, TestDns.Query("missing.test.invalid", id: 0x1107));
        Assert.Equal(DnsRcode.NameError, missing.Response.Rcode);
        Assert.Empty(missing.Response.Answers);
        Assert.Equal(30u, Assert.Single(missing.Response.Authority).Ttl);
        Assert.Equal(4, upstream.QueryCount);

        clock.Advance(TimeSpan.FromSeconds(3));
        var negativeHit = await HostStub.UdpQueryAsync(stub, TestDns.Query("missing.test.invalid", id: 0x1108));
        Assert.Equal(DnsRcode.NameError, negativeHit.Response.Rcode);
        Assert.Equal(0x1108, negativeHit.Response.Id);
        Assert.Equal(27u, Assert.Single(negativeHit.Response.Authority).Ttl);
        Assert.Equal(4, upstream.QueryCount);

        // The negative lifetime is the smaller of the SOA TTL and SOA MINIMUM: min(30, 10) = 10 seconds.
        clock.Advance(TimeSpan.FromSeconds(7));
        var negativeExpired = await HostStub.UdpQueryAsync(stub, TestDns.Query("missing.test.invalid", id: 0x1109));
        Assert.Equal(DnsRcode.NameError, negativeExpired.Response.Rcode);
        Assert.Equal(0x1109, negativeExpired.Response.Id);
        Assert.Equal(30u, Assert.Single(negativeExpired.Response.Authority).Ttl);
        Assert.Equal(5, upstream.QueryCount);

        DnsHostPoolStatus pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal(DnsPoolState.Healthy, pool.State);
        Assert.Equal(5, pool.UpstreamQueries);
        Assert.Equal(5, pool.Succeeded);
        Assert.Equal(4, pool.CacheHits);
        Assert.Equal(5, pool.CacheMisses);
        Assert.Equal(3, pool.CacheEntries);
        Assert.True(pool.CacheBytes > 0);
        Assert.Equal([DnsUpstreamKind.Udp], pool.UpstreamKinds);
    }

    [Fact]
    public async Task Ipv6DisabledAndBlockRules_WinBeforeAnyPoolQuery()
    {
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(query.Questions[0].Type == DnsRecordType.AAAA
                ? HostReply.AnswerAaaa(query, "2001:db8::108", ttl: 60)
                : TestDns.AnswerA(query, "203.0.113.108", ttl: 60)));
        DnsHostCreateResult created = DnsHost.Create(
            HostConfig.One(HostConfig.Udp(upstream.Port)),
            new DnsHostOptions
            {
                Routing = new DnsHostRoutingOptions
                {
                    Ipv6Enabled = false,
                    Blocks =
                    [
                        new DnsBlockRule(DnsDomainMatchKind.DomainSuffix, "blocked.test.invalid", DnsRcode.NameError),
                    ],
                },
            });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        IPEndPoint stub = started.UdpEndPoint!;

        var noData = await HostStub.UdpQueryAsync(stub, TestDns.Query("family.test.invalid", DnsRecordType.AAAA, id: 0x1201));
        Assert.Equal(DnsRcode.NoError, noData.Response.Rcode);
        Assert.Empty(noData.Response.Answers);
        Assert.Equal(0x1201, noData.Response.Id);
        Assert.Equal(0, upstream.QueryCount);

        var any = await HostStub.UdpQueryAsync(stub, TestDns.Query("family.test.invalid", DnsRecordType.ANY, id: 0x1202));
        Assert.Equal(DnsRcode.Refused, any.Response.Rcode);
        Assert.Equal(0, upstream.QueryCount);

        var v4 = await HostStub.UdpQueryAsync(stub, TestDns.Query("family.test.invalid", id: 0x1203));
        Assert.Equal(DnsRcode.NoError, v4.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.108"), HostReply.Address(v4.Response));
        Assert.Equal(1, upstream.QueryCount);

        var blocked = await HostStub.UdpQueryAsync(stub, TestDns.Query("www.blocked.test.invalid", DnsRecordType.AAAA, id: 0x1204));
        Assert.Equal(DnsRcode.NameError, blocked.Response.Rcode);
        Assert.Empty(blocked.Response.Answers);
        Assert.Equal(0x1204, blocked.Response.Id);
        Assert.Equal(1, upstream.QueryCount);

        DnsHostStatus status = host.GetStatus();
        Assert.False(status.Ipv6Enabled);
        Assert.Equal(1, status.BlockCount);
        Assert.Equal(0, status.RouteCount);
        Assert.Equal(1, Assert.Single(status.Pools).UpstreamQueries);
        Assert.Equal(1, Assert.Single(status.Pools).Succeeded);
    }

    [Fact]
    public async Task EachPoolHasAnIsolatedCacheCircuitBreakerAndBootstrapCache()
    {
        var clock = new ManualTimeProvider();
        int failDoh = 1;
        await using var doh = new LocalDohServer(TlsTestMaterial.Instance.Valid, (query, _) =>
        {
            if (Volatile.Read(ref failDoh) == 1)
            {
                return Task.FromResult(new DohReply { StatusCode = 500, ContentType = "application/dns-message", Body = [] });
            }

            return Task.FromResult(new DohReply { Body = DnsWireCodec.Encode(TestDns.AnswerA(query, "203.0.113.90", ttl: 30)) });
        });
        await using var healthy = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.91", ttl: 600)));
        DnsConfig config = HostConfig.Custom(
            [
                HostConfig.Pool("protected", HostConfig.Doh($"https://doh.test.invalid:{doh.Port}/dns-query")),
                HostConfig.Pool("local", HostConfig.Udp(healthy.Port)),
            ],
            "protected");
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            TimeProvider = clock,
            QueryTimeout = TimeSpan.FromSeconds(120),
            TrustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot),
            BootstrapAddresses = Bootstrap(("doh.test.invalid", IPAddress.Loopback)),
            PoolOptions = new Dictionary<string, DnsHostPoolOptions>
            {
                ["protected"] = new()
                {
                    FailureThreshold = 1,
                    CircuitBreakDuration = TimeSpan.FromMinutes(2),
                    // Parallel solution tests can delay a loopback TLS handshake; this is only a
                    // hang guard, so leave ample budget for the server's HTTP 500 to arrive.
                    Timeout = TimeSpan.FromSeconds(60),
                },
            },
            Routing = new DnsHostRoutingOptions
            {
                Routes = [new DnsPoolRouteRule(DnsDomainMatchKind.ExactDomain, "healthy.test.invalid", "local")],
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        IPEndPoint stub = started.UdpEndPoint!;
        TimeSpan udpTimeout = TimeSpan.FromSeconds(120);

        var firstFailure = await HostStub.UdpQueryAsync(stub, TestDns.Query("protected.test.invalid", id: 0x1301), timeout: udpTimeout);
        Assert.Equal(DnsRcode.ServerFailure, firstFailure.Response.Rcode);
        Assert.Empty(firstFailure.Response.Answers);
        Assert.Equal(1, doh.RequestCount);
        Assert.Equal(0, healthy.QueryCount);
        DnsHostStatus afterFailure = host.GetStatus();
        DnsHostPoolStatus protectedPool = afterFailure.Pools.Single(pool => pool.PoolId == "protected");
        DnsHostPoolStatus localPool = afterFailure.Pools.Single(pool => pool.PoolId == "local");
        Assert.Equal(DnsPoolState.Unavailable, protectedPool.State);
        Assert.Equal(1, protectedPool.UpstreamQueries);
        Assert.Equal(1, protectedPool.Failed);
        Assert.Equal(DnsUpstreamFailure.HttpStatus, protectedPool.LastFailureKind);
        Assert.NotNull(protectedPool.CircuitOpenUntil);
        Assert.Equal(0, protectedPool.CacheEntries);
        Assert.Equal(0, localPool.CacheEntries);
        Assert.Equal(0, localPool.UpstreamQueries);

        var openCircuit = await HostStub.UdpQueryAsync(stub, TestDns.Query("still-protected.test.invalid", id: 0x1302), timeout: udpTimeout);
        Assert.Equal(DnsRcode.ServerFailure, openCircuit.Response.Rcode);
        Assert.Empty(openCircuit.Response.Answers);
        Assert.Equal(1, doh.RequestCount);
        Assert.Equal(0, healthy.QueryCount);
        protectedPool = host.GetStatus().Pools.Single(pool => pool.PoolId == "protected");
        Assert.Equal(1, protectedPool.UpstreamQueries);
        Assert.True(protectedPool.RejectedCircuitOpen >= 1);
        Assert.Equal(0, protectedPool.CacheEntries);

        var healthyAnswer = await HostStub.UdpQueryAsync(stub, TestDns.Query("healthy.test.invalid", id: 0x1303), timeout: udpTimeout);
        Assert.Equal(DnsRcode.NoError, healthyAnswer.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.91"), HostReply.Address(healthyAnswer.Response));
        Assert.Equal(1, healthy.QueryCount);
        Assert.Equal(1, doh.RequestCount);
        localPool = host.GetStatus().Pools.Single(pool => pool.PoolId == "local");
        Assert.Equal(1, localPool.UpstreamQueries);
        Assert.Equal(1, localPool.CacheEntries);
        Assert.Equal(0, localPool.BootstrapCacheEntries);
        Assert.Equal(0, host.GetStatus().Pools.Single(pool => pool.PoolId == "protected").CacheEntries);

        Volatile.Write(ref failDoh, 0);
        clock.Advance(TimeSpan.FromMinutes(3));
        var recovered = await HostStub.UdpQueryAsync(stub, TestDns.Query("protected.test.invalid", id: 0x1304), timeout: udpTimeout);
        Assert.Equal(DnsRcode.NoError, recovered.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.90"), HostReply.Address(recovered.Response));
        Assert.Equal(2, doh.RequestCount);
        Assert.Equal(1, healthy.QueryCount);
        protectedPool = host.GetStatus().Pools.Single(pool => pool.PoolId == "protected");
        Assert.Equal(DnsPoolState.Healthy, protectedPool.State);
        Assert.Null(protectedPool.CircuitOpenUntil);
        Assert.Equal(0, protectedPool.ConsecutiveFailures);
        Assert.Equal(1, protectedPool.CacheEntries);
        Assert.Equal(1, protectedPool.BootstrapCacheEntries);

        var localAgain = await HostStub.UdpQueryAsync(stub, TestDns.Query("healthy.test.invalid", id: 0x1305), timeout: udpTimeout);
        Assert.Equal(IPAddress.Parse("203.0.113.91"), HostReply.Address(localAgain.Response));
        Assert.Equal(1, healthy.QueryCount);
        localPool = host.GetStatus().Pools.Single(pool => pool.PoolId == "local");
        Assert.True(localPool.CacheHits >= 1);
        Assert.Equal(0, localPool.BootstrapCacheEntries);
        Assert.Equal(1, host.GetStatus().Pools.Single(pool => pool.PoolId == "local").CacheEntries);
    }

    [Fact]
    public async Task InProcess_PolicyRegexTimeoutReturnsServerFailureWithoutUpstreamOrFallback()
    {
        const string timeoutPattern = "timeout[0-9]+\\.test\\.invalid";
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.150", ttl: 30)));
        var options = new DnsHostOptions
        {
            Routing = new DnsHostRoutingOptions
            {
                Blocks = [new DnsBlockRule(DnsDomainMatchKind.Regex, timeoutPattern, DnsRcode.NameError)],
                Routes =
                [
                    new DnsPoolRouteRule(DnsDomainMatchKind.Regex, timeoutPattern, "pool"),
                    new DnsPoolRouteRule(DnsDomainMatchKind.Regex, "normal[0-9]+\\.test\\.invalid", "pool"),
                ],
            },
        };
        DnsHostCreateResult created = DnsHost.Create(
            HostConfig.One(HostConfig.Udp(upstream.Port)),
            options,
            CreateTimeoutAwarePattern);
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;

        DnsMessage timedOutQuery = TestDns.Query("timeout42.test.invalid", id: 0x1401);
        DnsMessage? denied = await host.ResolveInProcessAsync(timedOutQuery);
        Assert.NotNull(denied);
        Assert.True(denied.IsResponse);
        Assert.Equal(0x1401, denied.Id);
        Assert.Equal(DnsRcode.ServerFailure, denied.Rcode);
        Assert.Empty(denied.Answers);
        Assert.True(Assert.Single(denied.Questions).Matches(timedOutQuery.Questions[0]));
        Assert.Equal(0, upstream.QueryCount);
        DnsHostPoolStatus pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal(0, pool.TotalRequests);
        Assert.Equal(0, pool.UpstreamQueries);
        Assert.Equal(0, pool.CacheEntries);

        DnsMessage normalQuery = TestDns.Query("normal42.test.invalid", id: 0x1402);
        DnsMessage? answered = await host.ResolveInProcessAsync(normalQuery);
        Assert.NotNull(answered);
        Assert.Equal(0x1402, answered.Id);
        Assert.Equal(DnsRcode.NoError, answered.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.150"), HostReply.Address(answered));
        Assert.Equal(1, upstream.QueryCount);
        pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal(1, pool.TotalRequests);
        Assert.Equal(1, pool.UpstreamQueries);
        Assert.Equal(1, pool.CacheEntries);
    }

    private static DnsDomainPattern CreateTimeoutAwarePattern(DnsDomainMatchKind kind, string pattern)
    {
        const string timeoutPattern = "timeout[0-9]+\\.test\\.invalid";
        if (kind == DnsDomainMatchKind.Regex && pattern == timeoutPattern)
        {
            return new DnsDomainPattern(
                kind,
                pattern,
                static (regex, input) => input == "timeout42.test.invalid" ? throw new RegexMatchTimeoutException("Synthetic matcher timeout.") : regex.IsMatch(input));
        }

        return new DnsDomainPattern(kind, pattern);
    }

    private static Dictionary<string, IReadOnlyList<IPAddress>> Bootstrap(params (string Host, IPAddress Address)[] entries)
    {
        var result = new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        foreach ((string host, IPAddress address) in entries)
        {
            result[host] = [address];
        }

        return result;
    }
}
