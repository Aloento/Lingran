using System.Text.RegularExpressions;

namespace TsubasaSharp.Dns.Tests;

internal static class TimeoutRegexTestFactory
{
    public const string Pattern = "timeout[0-9]+\\.test\\.invalid";
    public const string Name = "timeout42.test.invalid";

    public static DnsDomainPattern Create(DnsDomainMatchKind kind, string pattern)
    {
        if (kind == DnsDomainMatchKind.Regex && pattern == Pattern)
        {
            return new DnsDomainPattern(
                kind,
                pattern,
                static (regex, input) => input == Name ? throw new RegexMatchTimeoutException("Synthetic matcher timeout.") : regex.IsMatch(input));
        }

        return new DnsDomainPattern(kind, pattern);
    }
}

public sealed class RegexPolicyTests
{
    [Fact]
    public void Pattern_RegexTimeoutPropagatesAndNormalRegexStillMatches()
    {
        DnsDomainPattern timedOut = TimeoutRegexTestFactory.Create(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern);
        Assert.Throws<RegexMatchTimeoutException>(() => timedOut.Matches(DnsName.Parse(TimeoutRegexTestFactory.Name)));

        var normal = new DnsDomainPattern(DnsDomainMatchKind.Regex, "tracker[0-9]+\\.example");
        Assert.True(normal.Matches(DnsName.Parse("tracker42.example")));
        Assert.True(normal.Matches(DnsName.Parse("TRACKER7.EXAMPLE")));
        Assert.False(normal.Matches(DnsName.Parse("prefixtracker7.example")));
        Assert.False(normal.Matches(DnsName.Parse("tracker7.example.evil")));
    }

    [Fact]
    public async Task Router_TimedOutBlockDeniesBeforeRoutesDefaultOrAnyUpstream()
    {
        FakeUpstream fallback = FakeUpstream.AnswerA("203.0.113.61");
        FakeUpstream fallbackDefault = FakeUpstream.AnswerA("203.0.113.62");
        var fallbackPool = new DnsPool("fallback", fallback);
        var defaultPool = new DnsPool("default", fallbackDefault);
        var configuration = new DnsRoutingConfiguration(
            routes:
            [
                new DnsPoolRouteRule(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern, "fallback"),
                new DnsPoolRouteRule(DnsDomainMatchKind.DomainSuffix, "test.invalid", "fallback"),
            ],
            blocks: [new DnsBlockRule(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern, DnsRcode.NameError)]);
        var router = new DnsRouter(
            [defaultPool, fallbackPool],
            new DnsRouterOptions("default"),
            configuration,
            TimeoutRegexTestFactory.Create);

        Assert.Throws<RegexMatchTimeoutException>(() =>
            router.TryGetBlockRcode(DnsName.Parse(TimeoutRegexTestFactory.Name), out _));

        DnsMessage query = TestDns.Query(TimeoutRegexTestFactory.Name, id: 0x7201);
        DnsMessage? reply = await router.ResolveAsync(query);
        Assert.NotNull(reply);
        Assert.True(reply.IsResponse);
        Assert.Equal(DnsRcode.ServerFailure, reply.Rcode);
        Assert.Equal(0x7201, reply.Id);
        Assert.Empty(reply.Answers);
        Assert.True(Assert.Single(reply.Questions).Matches(query.Questions[0]));
        Assert.Equal(0, fallback.Calls);
        Assert.Equal(0, fallbackDefault.Calls);
        Assert.Equal(0, defaultPool.GetHealth().TotalRequests);
        Assert.Equal(0, fallbackPool.GetHealth().TotalRequests);
    }

    [Fact]
    public async Task Router_TimedOutRouteReturnsServerFailureWithoutSelectingAnotherRoute()
    {
        FakeUpstream fallback = FakeUpstream.AnswerA("203.0.113.63", ttl: 30);
        FakeUpstream defaultUpstream = FakeUpstream.AnswerA("203.0.113.64");
        var fallbackPool = new DnsPool("fallback", fallback);
        var defaultPool = new DnsPool("default", defaultUpstream);
        var configuration = new DnsRoutingConfiguration(
            routes:
            [
                new DnsPoolRouteRule(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern, "fallback"),
                new DnsPoolRouteRule(DnsDomainMatchKind.Regex, "normal[0-9]+\\.test\\.invalid", "fallback"),
            ]);
        var router = new DnsRouter(
            [defaultPool, fallbackPool],
            new DnsRouterOptions("default"),
            configuration,
            TimeoutRegexTestFactory.Create);

        DnsMessage timedOutQuery = TestDns.Query(TimeoutRegexTestFactory.Name, id: 0x7202);
        DnsMessage? denied = await router.ResolveAsync(timedOutQuery);
        Assert.NotNull(denied);
        Assert.Equal(0x7202, denied.Id);
        Assert.Equal(DnsRcode.ServerFailure, denied.Rcode);
        Assert.Empty(denied.Answers);
        Assert.True(Assert.Single(denied.Questions).Matches(timedOutQuery.Questions[0]));
        Assert.Equal(0, fallback.Calls);
        Assert.Equal(0, defaultUpstream.Calls);
        Assert.Equal(0, fallbackPool.GetHealth().TotalRequests);
        Assert.Equal(0, defaultPool.GetHealth().TotalRequests);

        DnsMessage normalQuery = TestDns.Query("normal42.test.invalid", id: 0x7203);
        DnsMessage? answered = await router.ResolveAsync(normalQuery);
        Assert.NotNull(answered);
        Assert.Equal(DnsRcode.NoError, answered.Rcode);
        Assert.Equal(0x7203, answered.Id);
        DnsRecord answer = Assert.Single(answered.Answers);
        Assert.True(answer.TryGetAddress(out System.Net.IPAddress? address));
        Assert.Equal(System.Net.IPAddress.Parse("203.0.113.63"), address);
        Assert.Equal(30u, answer.Ttl);
        Assert.Equal(1, fallback.Calls);
        Assert.Equal(0, defaultUpstream.Calls);
        Assert.Equal(1, fallbackPool.GetHealth().TotalRequests);
    }

    [Fact]
    public async Task FakeIp_TimedOutBlockOrFakeRuleReturnsServerFailureWithoutAllocationOrUpstream()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.65");
        var pool = new DnsPool("default", upstream);
        FakeIpDomainRule[] rules =
        [
            new(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern),
            new(DnsDomainMatchKind.Regex, "normal[0-9]+\\.test\\.invalid"),
        ];

        var blockedRouter = new DnsRouter(
            [pool],
            new DnsRouterOptions("default"),
            new DnsRoutingConfiguration(
                blocks: [new DnsBlockRule(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern, DnsRcode.NameError)]),
            TimeoutRegexTestFactory.Create);
        var blockedManager = new FakeIpManager();
        var blockedResolver = new FakeIpDnsResolver(
            blockedRouter,
            blockedManager,
            "session-a",
            rules,
            TimeoutRegexTestFactory.Create);

        DnsMessage blockedQuery = TestDns.Query(TimeoutRegexTestFactory.Name, id: 0x7204);
        DnsMessage? blocked = await blockedResolver.ResolveAsync(blockedQuery);
        Assert.NotNull(blocked);
        Assert.Equal(0x7204, blocked.Id);
        Assert.Equal(DnsRcode.ServerFailure, blocked.Rcode);
        Assert.Empty(blocked.Answers);
        Assert.True(Assert.Single(blocked.Questions).Matches(blockedQuery.Questions[0]));
        Assert.Equal(0, blockedManager.Count);
        Assert.Equal(0, upstream.Calls);
        Assert.Equal(0, pool.GetHealth().TotalRequests);

        var unblockedRouter = new DnsRouter([pool], new DnsRouterOptions("default"), configuration: null, patternFactory: TimeoutRegexTestFactory.Create);
        var unblockedManager = new FakeIpManager();
        var resolver = new FakeIpDnsResolver(
            unblockedRouter,
            unblockedManager,
            "session-a",
            rules,
            TimeoutRegexTestFactory.Create);

        DnsMessage timedOutQuery = TestDns.Query(TimeoutRegexTestFactory.Name, id: 0x7205);
        DnsMessage? denied = await resolver.ResolveAsync(timedOutQuery);
        Assert.NotNull(denied);
        Assert.Equal(0x7205, denied.Id);
        Assert.Equal(DnsRcode.ServerFailure, denied.Rcode);
        Assert.Empty(denied.Answers);
        Assert.True(Assert.Single(denied.Questions).Matches(timedOutQuery.Questions[0]));
        Assert.Equal(0, unblockedManager.Count);
        Assert.Equal(0, upstream.Calls);
        Assert.Equal(0, pool.GetHealth().TotalRequests);

        DnsMessage normalQuery = TestDns.Query("normal42.test.invalid", id: 0x7206);
        DnsMessage? synthetic = await resolver.ResolveAsync(normalQuery);
        Assert.NotNull(synthetic);
        Assert.Equal(DnsRcode.NoError, synthetic.Rcode);
        Assert.Equal(0x7206, synthetic.Id);
        Assert.True(synthetic.AuthoritativeAnswer);
        DnsRecord leaseRecord = Assert.Single(synthetic.Answers);
        Assert.True(leaseRecord.TryGetAddress(out System.Net.IPAddress? virtualAddress));
        Assert.NotNull(virtualAddress);
        Assert.True(unblockedManager.IsVirtualAddress(virtualAddress));
        Assert.Equal(1, unblockedManager.Count);
        Assert.Equal(0, upstream.Calls);
    }
}
