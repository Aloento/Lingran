using System.Net;
using TsubasaSharp.V1.RuleSets;
using RuleSetsMatchFacts = TsubasaSharp.V1.RuleSets.MatchFacts;
using RuleSetsNetworkType = TsubasaSharp.V1.RuleSets.NetworkType;

namespace TsubasaSharp.V1.Policy.RuleSets.Tests;

public sealed class RuleSetMatchFactsMapperTests
{
    [Fact]
    public void Maps_only_facts_with_a_direct_srs_counterpart()
    {
        FlowFacts facts = TestRuleSets.FullFactsBuilder().Build();

        RuleSetsMatchFacts mapped = RuleSetMatchFactsMapper.ToMatchFacts(facts);

        Assert.Equal("blocked.example", mapped.Domain);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), mapped.DestinationAddress);
        Assert.Equal(IPAddress.Parse("192.0.2.5"), mapped.SourceAddress);
        Assert.Equal(443, mapped.DestinationPort);
        Assert.Equal(53000, mapped.SourcePort);
        Assert.Equal("tcp", mapped.Network);
        Assert.Equal("fixture-process", mapped.ProcessName);
        Assert.Equal("fixture.package", mapped.PackageName);
        Assert.Equal("fixture-ssid", mapped.WifiSsid);
        Assert.Equal(RuleSetsNetworkType.Wifi, mapped.NetworkType);

        Assert.Null(mapped.QueryType);
        Assert.Null(mapped.ProcessPath);
        Assert.Null(mapped.WifiBssid);
        Assert.Null(mapped.NetworkIsExpensive);
        Assert.Null(mapped.NetworkIsConstrained);
        Assert.Null(mapped.InterfaceAddresses);
        Assert.Null(mapped.DefaultInterfaceAddresses);
    }

    [Fact]
    public void Empty_facts_remain_all_unknown()
    {
        RuleSetsMatchFacts mapped = RuleSetMatchFactsMapper.ToMatchFacts(FlowFacts.Empty);

        Assert.Null(mapped.Domain);
        Assert.Null(mapped.SourceAddress);
        Assert.Null(mapped.DestinationAddress);
        Assert.Null(mapped.SourcePort);
        Assert.Null(mapped.DestinationPort);
        Assert.Null(mapped.Network);
        Assert.Null(mapped.ProcessName);
        Assert.Null(mapped.PackageName);
        Assert.Null(mapped.WifiSsid);
        Assert.Null(mapped.NetworkType);
    }

    [Fact]
    public void Ambiguous_domain_evidence_does_not_synthesize_a_domain()
    {
        FlowFacts facts = new FlowFactsBuilder()
            .AddTlsSniDomain("alpha.example", "sni-a")
            .AddTlsSniDomain("beta.example", "sni-b")
            .Build();

        Assert.True(facts.Domain.IsAmbiguous);
        Assert.Null(facts.Domain.Value);
        Assert.Null(RuleSetMatchFactsMapper.ToMatchFacts(facts).Domain);
    }

    [Theory]
    [InlineData(TransportProtocol.Tcp, "tcp")]
    [InlineData(TransportProtocol.Udp, "udp")]
    [InlineData(TransportProtocol.Icmp, null)]
    [InlineData(TransportProtocol.Icmpv6, null)]
    [InlineData(TransportProtocol.Other, null)]
    public void Only_tcp_and_udp_map_to_the_ruleset_network(TransportProtocol transport, string? expected)
    {
        FlowFacts facts = new FlowFactsBuilder().SetTransport(transport).Build();
        Assert.Equal(expected, RuleSetMatchFactsMapper.ToMatchFacts(facts).Network);
    }

    [Fact]
    public void Missing_transport_remains_unknown()
    {
        Assert.Null(RuleSetMatchFactsMapper.ToMatchFacts(FlowFacts.Empty).Network);
    }

    [Theory]
    [InlineData(NetworkType.Wifi, RuleSetsNetworkType.Wifi)]
    [InlineData(NetworkType.Cellular, RuleSetsNetworkType.Cellular)]
    [InlineData(NetworkType.Ethernet, RuleSetsNetworkType.Ethernet)]
    [InlineData(NetworkType.Other, RuleSetsNetworkType.Other)]
    [InlineData(NetworkType.Vpn, null)]
    [InlineData(NetworkType.Loopback, null)]
    public void Only_representable_network_types_are_mapped(NetworkType input, RuleSetsNetworkType? expected)
    {
        FlowFacts facts = new FlowFactsBuilder().SetNetworkType(input).Build();
        Assert.Equal(expected, RuleSetMatchFactsMapper.ToMatchFacts(facts).NetworkType);
    }

    [Fact]
    public void Missing_network_type_remains_unknown()
    {
        Assert.Null(RuleSetMatchFactsMapper.ToMatchFacts(FlowFacts.Empty).NetworkType);
    }

    [Fact]
    public void Fully_populated_mapped_facts_satisfy_a_rule_requiring_every_mapped_field()
    {
        byte[] payload = RuleSetTestCodec.Frame(RuleSetTestCodec.LogicalAnd(
            RuleSetTestCodec.Default(RuleSetTestCodec.DomainExact("blocked.example")),
            RuleSetTestCodec.Default(RuleSetTestCodec.Network("tcp")),
            RuleSetTestCodec.Default(RuleSetTestCodec.IpCidr("203.0.113.10/32")),
            RuleSetTestCodec.Default(RuleSetTestCodec.SourceIpCidr("192.0.2.5/32")),
            RuleSetTestCodec.Default(RuleSetTestCodec.Port(443)),
            RuleSetTestCodec.Default(RuleSetTestCodec.SourcePort(53000)),
            RuleSetTestCodec.Default(RuleSetTestCodec.ProcessName("fixture-process")),
            RuleSetTestCodec.Default(RuleSetTestCodec.PackageName("fixture.package")),
            RuleSetTestCodec.Default(RuleSetTestCodec.WifiSsid("fixture-ssid")),
            RuleSetTestCodec.Default(RuleSetTestCodec.NetworkType(0))));
        CompiledRuleSet compiled = SrsV5.Load(payload);

        RuleSetsMatchFacts mapped = RuleSetMatchFactsMapper.ToMatchFacts(TestRuleSets.FullFactsBuilder().Build());
        TsubasaSharp.V1.RuleSets.RuleSetMatchResult result = compiled.Match(mapped);

        Assert.Equal(MatchOutcome.Matched, result.Outcome);
        Assert.Equal(0, result.RuleIndex);
    }

    [Fact]
    public void Null_flow_facts_are_rejected()
    {
        Assert.Throws<ArgumentNullException>(() => RuleSetMatchFactsMapper.ToMatchFacts(null!));
    }
}
