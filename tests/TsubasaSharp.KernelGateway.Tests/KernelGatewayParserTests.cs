using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.KernelGateway;
using Xunit;

namespace TsubasaSharp.KernelGateway.Tests;

public sealed class KernelGatewayParserTests
{
    [Fact]
    public void ParseIpRules_HandlesDefaultsNumericTablesAndCanonicalMatching()
    {
        const string json = """
        [
          {"priority":0,"src":"all","table":"local","protocol":"all","scope":"host"},
          {"priority":100,"dst":"10.111.222.0","dstlen":24,"table":"65000"},
          {"priority":100,"dst":"10.111.223.1","dstlen":32,"table":65000},
          {"priority":100,"dst":"192.0.2.0/24","dstlen":24,"table":"65000"},
          {"priority":32766,"table":"main"}
        ]
        """;
        IReadOnlyList<ParsedIpRule> rules = KernelGatewayParsers.ParseIpRules(json, AddressFamily.InterNetwork);
        Assert.Equal(5, rules.Count);
        Assert.Null(rules[0].Destination);
        Assert.Null(rules[0].DestinationPrefixLength);
        Assert.Equal("local", rules[0].Table);
        Assert.Equal(24, rules[1].DestinationPrefixLength);
        var exact = new KernelGatewayRuleSpec(AddressFamily.InterNetwork, "10.111.222.0/24", 100, 65000);
        Assert.True(KernelGatewayParsers.RuleMatches(rules[1], exact));
        Assert.True(KernelGatewayParsers.RuleMatches(rules[2], new KernelGatewayRuleSpec(AddressFamily.InterNetwork, "10.111.223.1/32", 100, 65000)));
        Assert.True(KernelGatewayParsers.RuleMatches(rules[3], new KernelGatewayRuleSpec(AddressFamily.InterNetwork, "192.0.2.55/24", 100, 65000)));
        Assert.False(KernelGatewayParsers.RuleMatches(rules[1], exact with { Priority = 101 }));
        Assert.False(KernelGatewayParsers.RuleMatches(rules[1], exact with { RouteTable = 65001 }));
        Assert.False(KernelGatewayParsers.RuleMatches(rules[1], exact with { Family = AddressFamily.InterNetworkV6 }));
        Assert.False(KernelGatewayParsers.RuleMatches(rules[1], exact with { Destination = "10.111.223.0/24" }));
        Assert.False(KernelGatewayParsers.RuleMatches(rules[4], exact));
        Assert.True(KernelGatewayParsers.TryGetRuleDestination(rules[4], out KernelGatewayCidr? defaultCidr));
        Assert.Equal("0.0.0.0/0", defaultCidr!.ToString());
    }

    [Fact]
    public void ParseIpRules_Ipv6DefaultAndExplicitPrefix()
    {
        const string json = """
        [
          {"priority":100,"dst":"fd00:1::","dstlen":64,"table":"65000"},
          {"priority":32766,"table":"main"}
        ]
        """;
        IReadOnlyList<ParsedIpRule> rules = KernelGatewayParsers.ParseIpRules(json, AddressFamily.InterNetworkV6);
        Assert.Equal(64, rules[0].DestinationPrefixLength);
        Assert.True(KernelGatewayParsers.RuleMatches(rules[0], new KernelGatewayRuleSpec(AddressFamily.InterNetworkV6, "fd00:1::/64", 100, 65000)));
        Assert.False(KernelGatewayParsers.RuleMatches(rules[0], new KernelGatewayRuleSpec(AddressFamily.InterNetwork, "0.0.0.0/0", 100, 65000)));
        Assert.True(KernelGatewayParsers.TryGetRuleDestination(rules[1], out KernelGatewayCidr? defaultCidr));
        Assert.Equal("::/0", defaultCidr!.ToString());
    }

    [Theory]
    [InlineData("[{\"priority\":100,\"dst\":\"10.0.0.0\",\"dstlen\":33,\"table\":65000}]")]
    [InlineData("[{\"priority\":100,\"dst\":\"10.0.0.0\",\"dstlen\":-1,\"table\":65000}]")]
    [InlineData("[{\"priority\":\"x\",\"table\":65000}]")]
    [InlineData("[{\"priority\":100,\"dst\":123,\"table\":65000}]")]
    [InlineData("{\"priority\":100}")]
    public void ParseIpRules_RejectsMalformedShape(string json)
    {
        Assert.Throws<FormatException>(() => KernelGatewayParsers.ParseIpRules(json, AddressFamily.InterNetwork));
    }

    [Fact]
    public void ParseIpRules_RejectsMalformedJsonAndUnsupportedFamily()
    {
        Assert.ThrowsAny<JsonException>(() => KernelGatewayParsers.ParseIpRules("not-json", AddressFamily.InterNetwork));
        Assert.Throws<ArgumentOutOfRangeException>(() => KernelGatewayParsers.ParseIpRules("[]", (AddressFamily)99));
    }

    [Fact]
    public void RouteParsers_CheckPresenceAndDestinations()
    {
        Assert.False(KernelGatewayParsers.HasAnyRoute("[]"));
        Assert.True(KernelGatewayParsers.HasAnyRoute("[{\"dst\":\"10.111.222.0\",\"dev\":\"tsubasa0\"}]"));
        Assert.Equal(["10.111.222.0", "fd00::/64"], KernelGatewayParsers.ParseRouteDestinations("[{\"dst\":\"10.111.222.0\"},{\"dst\":\"fd00::/64\"}]"));
        Assert.Throws<FormatException>(() => KernelGatewayParsers.ParseRouteDestinations("[{\"dev\":\"tsubasa0\"}]"));
        Assert.Throws<FormatException>(() => KernelGatewayParsers.ParseRouteDestinations("{}"));
        Assert.Throws<FormatException>(() => KernelGatewayParsers.HasAnyRoute("{}"));
    }

    [Fact]
    public void ParseLocalAddresses_DeduplicatesAndSkipsInterfacesWithoutAddrInfo()
    {
        const string json = """
        [
          {"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1"},{"family":"inet6","local":"::1"}]},
          {"ifname":"warp","addr_info":[{"family":"inet","local":"127.0.0.1"},{"family":"inet","local":"not-an-address"}]},
          {"ifname":"no-addresses"}
        ]
        """;
        IReadOnlyList<IPAddress> addresses = KernelGatewayParsers.ParseLocalAddresses(json);
        Assert.Equal(["127.0.0.1", "::1"], addresses.Select(address => address.ToString()));
        Assert.Throws<FormatException>(() => KernelGatewayParsers.ParseLocalAddresses("{}"));
    }

    [Fact]
    public void IsEmptyRouteTableResult_HandlesOlderIprouteMissingFibTablePartialJson()
    {
        // iproute2 5.15 emits a lone "[" on stdout, exits 2, and reports the missing FIB table on stderr.
        Assert.True(KernelGatewayParsers.IsEmptyRouteTableResult(new KernelCommandResult(2, "[", "Error: ipv4: FIB table does not exist.\nDump terminated\n")));
        Assert.True(KernelGatewayParsers.IsEmptyRouteTableResult(new KernelCommandResult(2, "", "RTNETLINK answers: No such file or directory\n")));
        Assert.True(KernelGatewayParsers.IsEmptyRouteTableResult(new KernelCommandResult(0, "[]\n", "")));
        Assert.True(KernelGatewayParsers.IsEmptyRouteTableResult(new KernelCommandResult(0, "", "")));
        Assert.False(KernelGatewayParsers.IsEmptyRouteTableResult(new KernelCommandResult(0, "[{\"dst\":\"10.0.0.0\",\"dev\":\"eth0\"}]", "")));
        Assert.False(KernelGatewayParsers.IsEmptyRouteTableResult(new KernelCommandResult(2, "[", "Error: permission denied\n")));
        Assert.Throws<FormatException>(() => KernelGatewayParsers.IsEmptyRouteTableResult(new KernelCommandResult(0, "not-json", "")));
    }

    [Fact]
    public void NftParsers_FilterFamilyAndRequireOwnershipComment()
    {
        const string tables = """
        {"nftables":[
          {"metainfo":{}},
          {"table":{"family":"inet","name":"tsubasa_gw_tsubasa0"}},
          {"table":{"family":"ip","name":"nat"}},
          {"table":{"family":"inet","name":"filter"}}
        ]}
        """;
        Assert.Equal(["tsubasa_gw_tsubasa0", "filter"], KernelGatewayParsers.ParseNftTableNames(tables));
        const string owned = """
        {"nftables":[{"rule":{"family":"inet","table":"tsubasa_gw_tsubasa0","comment":"tsubasa-gateway:tsubasa_gw_tsubasa0","expr":[]}}]}
        """;
        Assert.True(KernelGatewayParsers.NftTableOwned(owned, "tsubasa-gateway:tsubasa_gw_tsubasa0"));
        Assert.False(KernelGatewayParsers.NftTableOwned(owned, "tsubasa-gateway:other"));
        Assert.False(KernelGatewayParsers.NftTableOwned("{\"nftables\":[{\"table\":{\"name\":\"filter\"}}]}", "x"));
        Assert.Throws<FormatException>(() => KernelGatewayParsers.ParseNftTableNames("[]"));
        Assert.Throws<FormatException>(() => KernelGatewayParsers.NftTableOwned("{}", "x"));
        Assert.Throws<ArgumentException>(() => KernelGatewayParsers.NftTableOwned(owned, ""));
        Assert.ThrowsAny<JsonException>(() => KernelGatewayParsers.ParseNftTableNames("{"));
    }

    [Fact]
    public void NftParser_AcceptsOnlyEmptyAutoCreatedFilterForwardTable()
    {
        const string empty = """
        {"nftables":[{"metainfo":{}},{"table":{"family":"ip","name":"filter","handle":1}},
         {"chain":{"family":"ip","table":"filter","name":"FORWARD","handle":1,"type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}
        """;
        Assert.True(KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(empty, "ip"));
        Assert.False(KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(empty, "ip6"));
        const string withRule = """
        {"nftables":[{"table":{"family":"ip","name":"filter"}},
         {"chain":{"family":"ip","table":"filter","name":"FORWARD","type":"filter","hook":"forward","policy":"accept"}},
         {"rule":{"family":"ip","table":"filter","chain":"FORWARD","expr":[{"accept":null}]}}]}
        """;
        Assert.False(KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(withRule, "ip"));
        Assert.False(KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(empty.Replace("accept", "drop"), "ip"));
        Assert.False(KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(empty.Replace("FORWARD", "INPUT"), "ip"));
        Assert.False(KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(empty.Replace("\"ip\",\"name\":\"filter\"", "\"ip\",\"name\":\"nat\""), "ip"));
        Assert.ThrowsAny<JsonException>(() => KernelGatewayParsers.IsOnlyEmptyFilterForwardTable("not-json", "ip"));
        Assert.Throws<ArgumentOutOfRangeException>(() => KernelGatewayParsers.IsOnlyEmptyFilterForwardTable(empty, "inet"));
    }
}
