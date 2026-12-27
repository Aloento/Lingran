using System.Net;
// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Synthetic classifier and routing-plan fixture addresses only; no routing, probing or deployed endpoints"
using System.Numerics;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.Protection;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class ProtectionPolicyTests
{
    private static IpPrefix P(string value) => IpPrefix.Parse(value);
    private static IPAddress A(string value) => IPAddress.Parse(value);

    [Theory]
    [InlineData("127.0.0.1", ProtectionKind.Loopback)]
    [InlineData("127.255.255.255", ProtectionKind.Loopback)]
    [InlineData("::1", ProtectionKind.Loopback)]
    [InlineData("0.0.0.0", ProtectionKind.Unspecified)]
    [InlineData("0.255.255.255", ProtectionKind.Unspecified)]
    [InlineData("::", ProtectionKind.Unspecified)]
    [InlineData("169.254.0.1", ProtectionKind.LinkLocal)]
    [InlineData("169.254.255.255", ProtectionKind.LinkLocal)]
    [InlineData("fe80::1", ProtectionKind.LinkLocal)]
    [InlineData("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ProtectionKind.LinkLocal)]
    [InlineData("224.0.0.1", ProtectionKind.Multicast)]
    [InlineData("239.255.255.254", ProtectionKind.Multicast)]
    [InlineData("ff02::1234", ProtectionKind.Multicast)]
    [InlineData("ff05::1234", ProtectionKind.Multicast)]
    public void Mandatory_protection_classes_win_by_prefix_or_service_priority(string destination, ProtectionKind expected)
    {
        ProtectionRule? rule = ProtectionPolicy.Default.Match(A(destination));

        Assert.NotNull(rule);
        Assert.Equal(expected, rule.Kind);
        Assert.True(rule.IsNeverProxy);
        Assert.False(rule.IsPrivateOptInCandidate);
    }

    [Theory]
    [InlineData("255.255.255.255", "service.dhcpv4")]
    [InlineData("224.0.0.251", "service.mdns.ipv4")]
    [InlineData("ff02::fb", "service.mdns.ipv6")]
    [InlineData("239.255.255.250", "service.ssdp.ipv4")]
    [InlineData("ff02::c", "service.ssdp.ipv6")]
    [InlineData("224.0.0.252", "service.llmnr.ipv4")]
    [InlineData("ff02::1:3", "service.llmnr.ipv6")]
    [InlineData("ff02::1:2", "service.dhcpv6.relay-agents")]
    [InlineData("ff05::1:3", "service.dhcpv6.servers")]
    [InlineData("ff02::1", "service.ndp.all-nodes")]
    [InlineData("ff02::2", "service.ndp.all-routers")]
    [InlineData("ff02::1:ff12:3456", "service.ndp.solicited-node")]
    public void Local_discovery_and_neighbor_protocols_are_protected_before_multicast_or_broadcast(string destination, string expectedRuleId)
    {
        ProtectionRule? rule = ProtectionPolicy.Default.Match(A(destination));

        Assert.NotNull(rule);
        Assert.Equal(ProtectionKind.LocalService, rule.Kind);
        Assert.Equal(expectedRuleId, rule.Id);
        Assert.True(rule.IsNeverProxy);
    }

    [Fact]
    public void Base_rule_catalog_contains_a_limited_broadcast_rule()
    {
        ProtectionRule rule = Assert.Single(ProtectionPolicy.Default.Rules, item => item.Id == "ipv4.limited-broadcast");

        Assert.Equal(ProtectionKind.Broadcast, rule.Kind);
        Assert.Equal("255.255.255.255/32", rule.Prefix.ToString());
        Assert.True(ProtectionPolicy.Default.Match(A("255.255.255.255"))!.Priority > rule.Priority);
    }

    [Theory]
    [InlineData("10.0.0.0")]
    [InlineData("10.255.255.255")]
    [InlineData("172.16.0.0")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.0.0")]
    [InlineData("192.168.255.255")]
    [InlineData("100.64.0.0")]
    [InlineData("100.127.255.255")]
    [InlineData("fc00::")]
    [InlineData("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")]
    public void Private_defaults_are_present_but_opt_in_candidates(string destination)
    {
        ProtectionRule? rule = ProtectionPolicy.Default.Match(A(destination));

        Assert.NotNull(rule);
        Assert.Equal(ProtectionKind.PrivateNetwork, rule.Kind);
        Assert.True(rule.IsPrivateOptInCandidate);
        Assert.False(rule.IsNeverProxy);
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("172.15.255.255")]
    [InlineData("172.32.0.0")]
    [InlineData("192.167.255.255")]
    [InlineData("192.169.0.0")]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.0")]
    [InlineData("fbff::1")]
    [InlineData("fe00::1")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("198.18.0.1")]
    public void Public_and_non_private_boundary_addresses_have_no_protection(string destination)
    {
        Assert.Null(ProtectionPolicy.Default.Match(A(destination)));
    }

    [Fact]
    public void IPv4_mapped_destinations_use_the_same_protection_rules()
    {
        ProtectionPolicy policy = ProtectionPolicy.Default;

        Assert.Equal("ipv4.loopback", policy.Match(A("::ffff:127.0.0.1"))!.Id);
        Assert.Equal("private.ipv4.10", policy.Match(A("::ffff:10.9.8.7"))!.Id);
        Assert.Equal("service.mdns.ipv4", policy.Match(A("::ffff:224.0.0.251"))!.Id);
        Assert.Null(policy.Match(A("::ffff:8.8.8.8")));
    }

    [Fact]
    public void Local_interface_protects_exact_host_and_ipv4_subnet_broadcast_only()
    {
        ProtectionPolicy policy = ProtectionPolicy.Create(localInterfaces: [new LocalInterface(A("192.168.1.10"), 24)]);

        Assert.Equal("local.host.C0A8010A", policy.Match(A("192.168.1.10"))!.Id);
        Assert.Equal(ProtectionKind.LocalHost, policy.Match(A("192.168.1.10"))!.Kind);
        Assert.Equal(ProtectionKind.SubnetBroadcast, policy.Match(A("192.168.1.255"))!.Kind);
        Assert.Equal("local.host.C0A8010A", policy.Match(A("::ffff:192.168.1.10"))!.Id);
        Assert.Equal("private.ipv4.192", policy.Match(A("192.168.1.11"))!.Id);
        Assert.Equal(ProtectionKind.PrivateNetwork, policy.Match(A("192.168.1.11"))!.Kind);
        Assert.Equal("private.ipv4.192", policy.Match(A("192.168.1.0"))!.Id);
        Assert.Equal(ProtectionKind.PrivateNetwork, policy.Match(A("192.168.0.255"))!.Kind);
        Assert.True(policy.NeverProxyPrefixes.Any(prefix => prefix.ToString() == "192.168.1.10/32"));
        Assert.True(policy.NeverProxyPrefixes.Any(prefix => prefix.ToString() == "192.168.1.255/32"));
    }

    [Theory]
    [InlineData("192.168.1.10", 32, null)]
    [InlineData("192.168.1.10", 31, null)]
    [InlineData("192.168.1.10", 30, "192.168.1.11")]
    [InlineData("10.0.0.4", 30, "10.0.0.7")]
    [InlineData("172.16.0.1", 16, "172.16.255.255")]
    [InlineData("2001:db8::1", 64, null)]
    public void Subnet_broadcast_exists_only_for_ipv4_with_at_least_two_host_bits(string address, int prefixLength, string? broadcast)
    {
        var iface = new LocalInterface(A(address), prefixLength);

        Assert.Equal(broadcast is null ? null : A(broadcast), iface.GetSubnetBroadcast());
        Assert.Equal(address, iface.Address.ToString());
    }

    [Fact]
    public void Local_interface_validates_prefix_lengths()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new LocalInterface(A("192.0.2.1"), 33));
        Assert.Throws<ArgumentOutOfRangeException>(() => new LocalInterface(A("2001:db8::1"), 129));
        Assert.Throws<ArgumentNullException>(() => new LocalInterface(null!, 24));
        Assert.Equal(24, new LocalInterface(A("::ffff:192.0.2.1"), 120).PrefixLength);
    }

    [Fact]
    public void Overlap_resolution_uses_longest_prefix_then_priority_then_rule_id()
    {
        ProtectionPolicy policy = ProtectionPolicy.Create(localInterfaces: [new LocalInterface(A("10.9.8.7"), 8)]);

        Assert.Equal("local.host.0A090807", policy.Match(A("10.9.8.7"))!.Id);
        Assert.Equal("private.ipv4.10", policy.Match(A("10.9.8.8"))!.Id);
        Assert.Equal("service.mdns.ipv4", policy.Match(A("224.0.0.251"))!.Id);
        Assert.Equal("ipv4.multicast", policy.Match(A("224.0.0.1"))!.Id);
        Assert.Equal("service.ndp.solicited-node", policy.Match(A("ff02::1:ff00:1"))!.Id);
        Assert.Equal("ipv6.multicast", policy.Match(A("ff02::1:fe00:1"))!.Id);
        Assert.True(ProtectionPolicy.Default.Rules.Count(rule => rule.Prefix.ToString() == "224.0.0.251/32") == 1);
        ProtectionRule mdns = ProtectionPolicy.Default.Rules.Single(rule => rule.Id == "service.mdns.ipv4");
        ProtectionRule multicast = ProtectionPolicy.Default.Rules.Single(rule => rule.Id == "ipv4.multicast");
        Assert.True(mdns.Priority > multicast.Priority);
    }

    [Fact]
    public void Equal_length_protection_priority_orders_relay_over_reserved_over_local_host()
    {
        IPAddress address = A("10.20.30.40");
        LocalInterface local = new(address, 24);

        ProtectionPolicy all = ProtectionPolicy.Create(
            localInterfaces: [local],
            relayEndpoints: [address],
            platformReservedPrefixes: [P("10.20.30.40/32")]);
        ProtectionPolicy noRelay = ProtectionPolicy.Create(
            localInterfaces: [local],
            platformReservedPrefixes: [P("10.20.30.40/32")]);
        ProtectionPolicy localOnly = ProtectionPolicy.Create(localInterfaces: [local]);

        Assert.Equal(ProtectionKind.RelayEndpoint, all.Match(address)!.Kind);
        Assert.Equal(ProtectionKind.PlatformReserved, noRelay.Match(address)!.Kind);
        Assert.Equal(ProtectionKind.LocalHost, localOnly.Match(address)!.Kind);
        Assert.True(all.Match(address)!.Priority > noRelay.Match(address)!.Priority);
        Assert.True(noRelay.Match(address)!.Priority > localOnly.Match(address)!.Priority);
        Assert.Single(all.RelayEndpoints, endpoint => endpoint.Equals(address));
        Assert.Single(all.Rules, rule => rule.Kind == ProtectionKind.RelayEndpoint);
    }

    [Fact]
    public void Default_policy_has_all_private_ranges_direct_with_an_empty_opt_in_preview()
    {
        ProtectionPolicy policy = ProtectionPolicy.Default;
        PrivateOptInPreview preview = policy.PrivateOptInPreview;
        BigInteger totalPrivate = IpPrefixMath.CountUnion(policy.PrivateDefaultPrefixes);

        Assert.Empty(preview.Requested);
        Assert.Empty(preview.Effective);
        Assert.Empty(preview.Exclusions);
        Assert.Equal(new[] { "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8", "fc00::/7" }.OrderBy(x => x).ToArray(), preview.StillBypassed.Select(prefix => prefix.ToString()).OrderBy(x => x).ToArray());
        Assert.Equal(totalPrivate, preview.StillBypassedAddressCount);
        Assert.Equal(BigInteger.Zero, preview.RequestedAddressCount);
        Assert.Equal(BigInteger.Zero, preview.EffectiveAddressCount);
        Assert.Null(policy.FindEffectiveOptIn(A("10.0.0.1")));
        Assert.NotEmpty(policy.NeverProxyPrefixes);
        Assert.Equal(
            IpPrefixMath.Coalesce(policy.Rules.Where(rule => rule.IsNeverProxy).Select(rule => rule.Prefix)).Select(prefix => prefix.ToString()).ToArray(),
            policy.NeverProxyPrefixes.Select(prefix => prefix.ToString()).ToArray());
    }

    [Fact]
    public void Explicit_private_opt_in_updates_preview_counts_and_effective_prefixes()
    {
        IpPrefix optIn = P("10.1.0.0/16");
        ProtectionPolicy policy = ProtectionPolicy.Create(remotePrivateOptIns: [optIn]);
        PrivateOptInPreview preview = policy.PrivateOptInPreview;
        BigInteger totalPrivate = IpPrefixMath.CountUnion(policy.PrivateDefaultPrefixes);

        Assert.Equal(new[] { "10.1.0.0/16" }, preview.Requested.Select(x => x.ToString()).ToArray());
        Assert.Equal(new[] { "10.1.0.0/16" }, preview.Effective.Select(x => x.ToString()).ToArray());
        Assert.Equal(new[] { "10.1.0.0/16" }, policy.EffectivePrivateOptIns.Select(x => x.ToString()).ToArray());
        Assert.Equal(optIn, policy.FindEffectiveOptIn(A("10.1.2.3")));
        Assert.Null(policy.FindEffectiveOptIn(A("10.2.2.3")));
        Assert.Equal(ProtectionKind.PrivateNetwork, policy.Match(A("10.1.2.3"))!.Kind);
        Assert.Equal(new BigInteger(65_536), preview.RequestedAddressCount);
        Assert.Equal(new BigInteger(65_536), preview.EffectiveAddressCount);
        Assert.Equal(totalPrivate - new BigInteger(65_536), preview.StillBypassedAddressCount);
        Assert.Empty(preview.Exclusions);
        Assert.Equal(new BigInteger(65_536), IpPrefixMath.CountUnion(policy.EffectivePrivateOptIns));
    }

    [Fact]
    public void Explicit_private_opt_in_accepts_only_prefixes_wholly_inside_private_ranges()
    {
        string[] accepted =
        [
            "10.0.0.0/8", "10.1.2.3/32", "172.16.0.0/12", "172.31.255.0/24",
            "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fd12:3456::/32",
        ];
        foreach (string prefix in accepted)
        {
            ProtectionPolicy policy = ProtectionPolicy.Create(remotePrivateOptIns: [P(prefix)]);
            Assert.NotEmpty(policy.EffectivePrivateOptIns);
        }

        string[] rejected =
        [
            "0.0.0.0/0", "8.0.0.0/8", "127.0.0.0/8", "10.0.0.0/7", "172.15.0.0/15",
            "169.254.0.0/16", "100.0.0.0/8", "192.0.0.0/7", "224.0.0.0/4",
            "::/0", "2001:db8::/32", "fe80::/10", "f800::/6",
        ];
        foreach (string prefix in rejected)
        {
            Assert.Throws<SplitTunConfigurationException>(() => ProtectionPolicy.Create(remotePrivateOptIns: [P(prefix)]));
        }
    }

    [Fact]
    public void Opt_in_preview_carves_out_all_never_proxy_rules_and_reports_each_exclusion()
    {
        var iface = new LocalInterface(A("10.20.30.40"), 24);
        IPAddress relay = A("10.60.0.1");
        ProtectionPolicy policy = ProtectionPolicy.Create(
            remotePrivateOptIns: [P("10.0.0.0/8")],
            relayEndpoints: [relay],
            localInterfaces: [iface],
            platformReservedPrefixes: [P("10.50.0.0/16")]);
        PrivateOptInPreview preview = policy.PrivateOptInPreview;
        BigInteger effectiveCount = IpPrefixMath.CountUnion(preview.Effective);
        BigInteger excludedCount = new BigInteger(1) + 1 + 65_536 + 1;

        Assert.Equal(new[] { "10.0.0.0/8" }, preview.Requested.Select(x => x.ToString()).ToArray());
        Assert.Equal(new BigInteger(16_777_216), preview.RequestedAddressCount);
        Assert.Equal(new BigInteger(16_777_216) - excludedCount, preview.EffectiveAddressCount);
        Assert.Equal(preview.EffectiveAddressCount, effectiveCount);
        Assert.Equal(preview.RequestedAddressCount - preview.EffectiveAddressCount, excludedCount);
        Assert.Empty(IpPrefixMath.Intersect(preview.Effective, policy.NeverProxyPrefixes));
        Assert.Equal(excludedCount, IpPrefixMath.CountUnion(policy.NeverProxyPrefixes.Where(prefix => prefix.Overlaps(P("10.0.0.0/8")))));
        Assert.Equal(4, preview.Exclusions.Length);
        Assert.Contains(preview.Exclusions, item => item.ProtectionKind == ProtectionKind.LocalHost && item.Excluded.ToString() == "10.20.30.40/32" && item.ProtectionRuleId == "local.host.0A141E28");
        Assert.Contains(preview.Exclusions, item => item.ProtectionKind == ProtectionKind.SubnetBroadcast && item.Excluded.ToString() == "10.20.30.255/32" && item.ProtectionRuleId == "local.broadcast.10.20.30.0/24");
        Assert.Contains(preview.Exclusions, item => item.ProtectionKind == ProtectionKind.PlatformReserved && item.Excluded.ToString() == "10.50.0.0/16" && item.ProtectionRuleId == "reserved.0");
        Assert.Contains(preview.Exclusions, item => item.ProtectionKind == ProtectionKind.RelayEndpoint && item.Excluded.ToString() == "10.60.0.1/32" && item.ProtectionRuleId == "relay.endpoint.0A3C0001");
        Assert.All(preview.Exclusions, item => Assert.Equal("10.0.0.0/8", item.Requested.ToString()));
        Assert.Null(policy.FindEffectiveOptIn(A("10.20.30.40")));
        Assert.Null(policy.FindEffectiveOptIn(A("10.50.1.1")));
        Assert.Null(policy.FindEffectiveOptIn(A("10.60.0.1")));
        Assert.Equal(P("10.0.0.0/12"), policy.FindEffectiveOptIn(A("10.10.10.10")));
        Assert.Equal(preview.StillBypassedAddressCount, IpPrefixMath.CountUnion(preview.StillBypassed));
        Assert.Equal(IpPrefixMath.CountUnion(policy.PrivateDefaultPrefixes) - preview.EffectiveAddressCount, preview.StillBypassedAddressCount);
    }

    [Fact]
    public void Opt_in_is_immutable_after_policy_creation_and_rejects_uninitialized_prefixes()
    {
        List<IpPrefix> requested = [P("10.1.0.0/16")];
        List<IPAddress> relays = [A("203.0.113.9")];
        ProtectionPolicy policy = ProtectionPolicy.Create(requested, relays);
        requested[0] = P("10.2.0.0/16");
        relays[0] = A("203.0.113.10");

        Assert.Equal(new[] { "10.1.0.0/16" }, policy.EffectivePrivateOptIns.Select(x => x.ToString()).ToArray());
        Assert.Equal("203.0.113.9/32", policy.Match(A("203.0.113.9"))!.Prefix.ToString());
        Assert.Null(policy.Match(A("203.0.113.10")));
        Assert.Throws<ArgumentException>(() => ProtectionPolicy.Create(remotePrivateOptIns: [default]));
        Assert.Throws<ArgumentException>(() => ProtectionPolicy.Create(platformReservedPrefixes: [default]));
        Assert.Throws<ArgumentNullException>(() => ProtectionPolicy.Create(relayEndpoints: [null!]));
        Assert.Throws<ArgumentNullException>(() => ProtectionPolicy.Create(localInterfaces: [null!]));
    }

    [Fact]
    public void Platform_reserved_prefixes_are_never_proxy_and_are_carved_out_of_opt_ins()
    {
        ProtectionPolicy policy = ProtectionPolicy.Create(
            remotePrivateOptIns: [P("10.50.0.0/15")],
            platformReservedPrefixes: [P("10.50.0.0/16"), P("10.50.0.0/16")]);

        Assert.Equal(ProtectionKind.PlatformReserved, policy.Match(A("10.50.1.1"))!.Kind);
        Assert.Equal("reserved.0", policy.Match(A("10.50.1.1"))!.Id);
        Assert.Equal(new[] { "10.51.0.0/16" }, policy.PrivateOptInPreview.Effective.Select(x => x.ToString()).ToArray());
        Assert.Null(policy.FindEffectiveOptIn(A("10.50.1.1")));
        Assert.Equal(P("10.51.0.0/16"), policy.FindEffectiveOptIn(A("10.51.1.1")));
        Assert.Single(policy.Rules, rule => rule.Kind == ProtectionKind.PlatformReserved);
    }
}
