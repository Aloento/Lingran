using System.Net;
using System.Text.Json;

namespace Lingran.L3.Hosts.Tests;

public sealed class NftAndOptionsTests
{
    private static L3PolicyTable Policy() => L3PolicyTable.Create([
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.4.4"), 32), L3TransportProtocols.Udp, new L3PortRange(53, 53)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Icmp),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1111"), 128), L3TransportProtocols.Tcp, new L3PortRange(443, 443)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1001"), 128), L3TransportProtocols.Icmpv6),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("9.9.9.9"), 32), L3TransportProtocols.Tcp, new L3PortRange(8000, 8100)),
    ]);

    [Fact]
    public void Dual_stack_script_covers_guards_special_drops_allowlist_returns_mss_and_nat()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        string script = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.All, Policy()), 1500);

        Assert.Contains("table inet tsl3 {", script);
        Assert.Contains("type filter hook input priority 0; policy accept;", script);
        Assert.Contains("type filter hook forward priority 0; policy accept;", script);
        Assert.Contains("type nat hook postrouting priority 100; policy accept;", script);
        Assert.DoesNotContain("policy drop", script);
        Assert.Contains("iifname \"tsl3s0\" drop", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"tsl3s0\" drop", script);
        Assert.Contains("meta nfproto ipv4 iifname \"tsl3s0\" ct state invalid drop", script);
        // Mandatory public-only drops must precede every accept and MSS rule.
        Assert.Contains("meta nfproto ipv4 ip daddr 127.0.0.0/8 drop", script);
        Assert.Contains("meta nfproto ipv4 ip daddr 169.254.0.0/16 drop", script);
        Assert.Contains("meta nfproto ipv4 ip daddr 100.64.10.0/24 drop", script);
        Assert.Contains("meta nfproto ipv6 ip6 daddr fd00:10::/64 drop", script);
        Assert.Contains("meta nfproto ipv6 ip6 daddr fe80::/10 drop", script);
        Assert.Contains("fib daddr type local drop", script);
        Assert.True(script.IndexOf("ip daddr 169.254.0.0/16 drop", StringComparison.Ordinal) < script.IndexOf("ip daddr 8.8.8.8/32", StringComparison.Ordinal));
        Assert.True(script.IndexOf("fib daddr type local drop", StringComparison.Ordinal) < script.IndexOf("meta l4proto tcp accept", StringComparison.Ordinal));
        // Conditional MSS clamp derived from min(TUN=1500, egress=1500).
        Assert.Contains("meta nfproto ipv4 tcp flags syn tcp option maxseg size gt 1460 tcp option maxseg size set 1460", script);
        Assert.Contains("iifname \"eth0\" oifname \"tsl3s0\" meta nfproto ipv4 tcp flags syn tcp option maxseg size gt 1460 tcp option maxseg size set 1460", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv6 tcp flags syn tcp option maxseg size gt 1440 tcp option maxseg size set 1440", script);
        Assert.Contains("iifname \"eth0\" oifname \"tsl3s0\" meta nfproto ipv6 tcp flags syn tcp option maxseg size gt 1440 tcp option maxseg size set 1440", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.8.8/32 meta l4proto tcp accept", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.8.8/32 meta l4proto udp accept", script);
        Assert.Contains("meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.4.4/32 meta l4proto udp udp dport 53 accept", script);
        Assert.Contains("meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 1.1.1.1/32 meta l4proto icmp accept", script);
        Assert.Contains("meta nfproto ipv6 ip6 saddr fd00:10::/64 ip6 daddr 2606:4700:4700::1111/128 meta l4proto tcp tcp dport 443 accept", script);
        Assert.Contains("meta nfproto ipv6 ip6 saddr fd00:10::/64 ip6 daddr 2606:4700:4700::1001/128 meta l4proto icmpv6 accept", script);
        Assert.Contains("meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 9.9.9.9/32 meta l4proto tcp tcp dport 8000-8100 accept", script);
        // PMTU errors synthesized by the shared QUIC-L3 server traverse the normal lease->egress forward path.
        // Only the exact type/code is admitted, only for destinations already in the allowlist and only when
        // conntrack marks the error related; destinations whose rules already allow ICMP do not get a duplicate.
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.8.8/32 meta l4proto icmp icmp type 3 icmp code 4 ct state related accept", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.4.4/32 meta l4proto icmp icmp type 3 icmp code 4 ct state related accept", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 9.9.9.9/32 meta l4proto icmp icmp type 3 icmp code 4 ct state related accept", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv6 ip6 saddr fd00:10::/64 ip6 daddr 2606:4700:4700::1111/128 meta l4proto icmpv6 icmpv6 type 2 icmpv6 code 0 ct state related accept", script);
        Assert.DoesNotContain("ip daddr 1.1.1.1/32 meta l4proto icmp icmp type 3", script);
        Assert.DoesNotContain("ip6 daddr 2606:4700:4700::1001/128 meta l4proto icmpv6 icmpv6 type 2", script);
        Assert.Equal(3, script.Split('\n').Count(line => line.Contains("icmp type 3 icmp code 4", StringComparison.Ordinal)));
        Assert.Equal(1, script.Split('\n').Count(line => line.Contains("icmpv6 type 2 icmpv6 code 0", StringComparison.Ordinal)));
        Assert.DoesNotContain("icmp type 0", script);
        Assert.DoesNotContain("icmp type 8", script);
        Assert.DoesNotContain("icmp type 11", script);
        Assert.Contains("iifname \"eth0\" oifname \"tsl3s0\" ct state established,related accept", script);
        Assert.Contains("oifname \"tsl3s0\" drop", script);
        Assert.Contains("ip saddr 100.64.10.0/24 masquerade", script);
        Assert.Contains("ip6 saddr fd00:10::/64 masquerade", script);
        Assert.DoesNotContain("default", script);
    }

    [Fact]
    public void Pmtu_related_accept_rules_precede_forward_default_drop_and_are_family_scoped()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        string dual = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.All, Policy()), 1500);
        int lastPmtu = Math.Max(
            dual.IndexOf("ip daddr 9.9.9.9/32 meta l4proto icmp icmp type 3 icmp code 4 ct state related accept", StringComparison.Ordinal),
            dual.IndexOf("ip6 daddr 2606:4700:4700::1111/128 meta l4proto icmpv6 icmpv6 type 2 icmpv6 code 0 ct state related accept", StringComparison.Ordinal));
        int defaultTunDrop = dual.IndexOf("iifname \"tsl3s0\" drop comment \"tsl3:v1:forward:", StringComparison.Ordinal);
        int returnAccept = dual.IndexOf("iifname \"eth0\" oifname \"tsl3s0\" ct state established,related accept", StringComparison.Ordinal);
        Assert.True(lastPmtu > 0 && defaultTunDrop > lastPmtu && returnAccept > lastPmtu);
        // Comments/tags stay unique when the extra rules are inserted: read-back verification depends on them.
        string[] tags = dual.Split('\n').Where(l => l.Contains(" comment \"tsl3:v1:", StringComparison.Ordinal))
            .Select(l => l[(l.IndexOf(" comment \"", StringComparison.Ordinal) + 10)..].TrimEnd('"')).ToArray();
        Assert.Equal(tags.Length, tags.Distinct(StringComparer.Ordinal).Count());

        string v4Only = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.IPv4, Policy()), 1500);
        Assert.Contains("icmp type 3 icmp code 4 ct state related accept", v4Only);
        Assert.DoesNotContain("icmpv6", v4Only);
        string v6Only = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.IPv6, Policy()), 1500);
        Assert.Contains("icmpv6 type 2 icmpv6 code 0 ct state related accept", v6Only);
        Assert.DoesNotContain("icmp type 3", v6Only);
    }

    [Theory]
    [InlineData(1280, 1240, 1220)]
    [InlineData(1400, 1360, 1340)]
    [InlineData(1500, 1460, 1440)]
    public void Mss_clamp_uses_min_of_tun_and_egress_mtu_and_only_lowers(int egressMtu, int expectedV4, int expectedV6)
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var options = HostTestOptions.Create(dir);
        string script = L3LinuxNftables.BuildScript(options, egressMtu);
        Assert.Contains($"meta nfproto ipv4 tcp flags syn tcp option maxseg size gt {expectedV4} tcp option maxseg size set {expectedV4}", script);
        Assert.Contains($"meta nfproto ipv6 tcp flags syn tcp option maxseg size gt {expectedV6} tcp option maxseg size set {expectedV6}", script);
    }

    [Fact]
    public void Mss_clamp_never_raises_a_smaller_tun_mtu()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var options = HostTestOptions.Create(dir) with { LeaseOptions = L3LeaseOptions.CreateDefault(L3AddressFamilies.All) with { Mtu = 1280 } };
        string script = L3LinuxNftables.BuildScript(options, 1500);
        Assert.Contains("maxseg size gt 1240 tcp option maxseg size set 1240", script);
        Assert.Contains("maxseg size gt 1220 tcp option maxseg size set 1220", script);
        Assert.DoesNotContain("maxseg size set 1460", script);
        Assert.DoesNotContain("maxseg size set 1440", script);
    }

    [Theory]
    [InlineData(575)]
    [InlineData(0)]
    public void Egress_mtu_outside_kernel_range_is_rejected(int mtu)
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(HostTestOptions.Create(dir), mtu));
    }

    [Fact]
    public void Ipv6_egress_mtu_below_1280_is_rejected()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(HostTestOptions.Create(dir), 1200));
    }

    [Fact]
    public void Ipv4_only_script_omits_ipv6_rules_and_nat()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        string script = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.IPv4, Policy()), 1500);
        Assert.Contains("ip saddr 100.64.10.0/24 masquerade", script);
        Assert.DoesNotContain("ip6 ", script);
        Assert.DoesNotContain("ipv6", script);
        Assert.DoesNotContain("1440", script);
        Assert.DoesNotContain("2606:4700", script);
    }

    [Fact]
    public void Ipv6_only_script_omits_ipv4_rules_and_nat()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        string script = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.IPv6, Policy()), 1500);
        Assert.Contains("ip6 saddr fd00:10::/64 masquerade", script);
        Assert.DoesNotContain("ip saddr", script);
        Assert.DoesNotContain("ipv4", script);
        Assert.DoesNotContain("1460", script);
        Assert.DoesNotContain("8.8.8.8", script);
    }

    [Theory]
    [InlineData("tsl3s0\"; drop")]
    [InlineData("TSL3")]
    [InlineData("a-b")]
    [InlineData("")]
    public void Tun_name_injection_or_invalid_shape_is_rejected(string tun)
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var options = HostTestOptions.Create(dir) with { TunName = tun };
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(options, 1500));
    }

    [Theory]
    [InlineData("eth0\";")]
    [InlineData("thisnameistoolong1")]
    [InlineData("..")]
    [InlineData("eth 0")]
    public void Egress_name_injection_is_rejected(string egress)
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var options = HostTestOptions.Create(dir) with { EgressInterface = egress };
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(options, 1500));
    }

    [Fact]
    public void Options_validate_ranges_paths_and_table_names()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var good = HostTestOptions.Create(dir);
        _ = L3LinuxNftables.BuildScript(good, 1500);
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RouteTable = 253 }, 1500));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RouteTable = 0 }, 1500));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RulePriority = 0 }, 1500));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RulePriority = 32766 }, 1500));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { StateDirectory = "relative/path" }, 1500));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { NftCommandPath = "nft" }, 1500));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { NftTableName = "Table;Bad" }, 1500));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { EgressInterface = "tsl3s0" }, 1500));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { LockFileName = "../lock" }, 1500));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { LockFileName = good.JournalFileName }, 1500));
    }

    [Fact]
    public void Journal_roundtrip_and_identity_matching_includes_pools_and_families()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var options = HostTestOptions.Create(dir, L3AddressFamilies.IPv4);
        L3GatewayJournal journal = L3GatewayJournal.Create(options, 1500);
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.ipv4.ip_forward", Original = "0", Applied = "1" });
        string json = JsonSerializer.Serialize(journal);
        L3GatewayJournal parsed = L3GatewayJournal.Deserialize(json);
        Assert.True(parsed.Matches(options));
        Assert.Single(parsed.Sysctls);
        Assert.Equal("0", parsed.Sysctls[0].Original);
        Assert.Equal(2, parsed.Version);
        Assert.Null(parsed.Ipv6Pool);
        Assert.False(parsed.Matches(options with { NftTableName = "other" }));
        Assert.False(parsed.Matches(options with { TunName = "other0" }));
        Assert.False(parsed.Matches(options with { EgressInterface = "eth1" }));
        Assert.False(parsed.Matches(options with { RouteTable = 4243 }));
        Assert.False(parsed.Matches(options with { RulePriority = 4241 }));
        Assert.False(parsed.Matches(options with { LeaseOptions = options.LeaseOptions with { Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.20.0"), 24) } }));
        Assert.False(parsed.Matches(options with { LeaseOptions = options.LeaseOptions with { Ipv4Gateway = IPAddress.Parse("100.64.10.254") } }));
        Assert.False(parsed.Matches(HostTestOptions.Create(dir, L3AddressFamilies.All)));
        Assert.False(parsed.Matches(options with { LeaseOptions = options.LeaseOptions with { MaxSessions = 16 } }));
        Assert.False(parsed.Matches(options with { LeaseOptions = options.LeaseOptions with { Mtu = 1400 } }));
        Assert.False(parsed.Matches(options with { LeaseOptions = options.LeaseOptions with { TtlSeconds = 30 } }));
        parsed.Version = 1;
        Assert.False(parsed.Matches(options));
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize("not json"));
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize("null"));
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize("{\"Sysctls\":[{\"Key\":\"../../etc/passwd\"}]}"));
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize("{\"Version\":1}"));
    }

    [Fact]
    public void Journal_rejects_tampered_sysctl_keys_and_values()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var options = HostTestOptions.Create(dir);
        L3GatewayJournal journal = L3GatewayJournal.Create(options, 1500);
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.ipv4.conf.evil.rp_filter", Original = "0", Applied = "2" });
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize(JsonSerializer.Serialize(journal)));
        journal.Sysctls[0] = new L3SysctlJournalEntry { Key = "net.ipv4.ip_forward", Original = "0", Applied = "0" };
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize(JsonSerializer.Serialize(journal)));
        journal.Sysctls.Clear();
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.ipv4.ip_forward", Original = "0", Applied = "1" });
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.ipv4.ip_forward", Original = "0", Applied = "1" });
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize(JsonSerializer.Serialize(journal)));
    }

    [Fact]
    public void Policy_rule_rendering_rejects_special_only_destinations_and_mismatched_icmp_family()
    {
        Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("127.0.0.0"), 8), L3TransportProtocols.Tcp, L3PortRange.Any),
        ]));
        Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Tcp),
        ]));
        Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1001"), 128), L3TransportProtocols.Icmp),
        ]));
        Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Icmpv6),
        ]));
    }

    [Fact]
    public void ContainsRule_matches_only_priority_pool_and_lookup_table()
    {
        const string pool = "100.64.10.0/24";
        string output = "0:\tfrom all lookup local\n4240:\tfrom all to 100.64.10.0/24 lookup 4242\n4241:\tfrom all lookup 4242\n4240:\tfrom all to 10.0.0.0/8 lookup 4242\n4240:\tfrom all to 100.64.10.0/24 lookup 4243";
        Assert.True(L3LinuxGatewayBackend.ContainsRule(output, 4240, 4242, pool));
        Assert.False(L3LinuxGatewayBackend.ContainsRule(output, 4241, 4242, pool));
        Assert.False(L3LinuxGatewayBackend.ContainsRule(output, 4240, 4243, "10.0.0.0/8"));
        Assert.False(L3LinuxGatewayBackend.ContainsRule(output, 424, 4242, pool));
        Assert.True(L3LinuxGatewayBackend.ContainsRule(output, 4240, 4242, "10.0.0.0/8"));
        Assert.False(L3LinuxGatewayBackend.ContainsRule(output, 4240, 4242, "10.1.0.0/16"));
        Assert.False(L3LinuxGatewayBackend.ContainsRule("", 4240, 4242, pool));
        Assert.True(L3LinuxGatewayBackend.ContainsPriority("4240:\tfrom all lookup 123", 4240));
        Assert.False(L3LinuxGatewayBackend.ContainsPriority("42400:\tfrom all lookup 123", 4240));
        Assert.Equal(3, L3LinuxGatewayBackend.CountPriorityRules(output, 4240));
    }

    [Fact]
    public void Sysctl_paths_are_restricted_to_safe_keys()
    {
        Assert.Equal("/proc/sys/net/ipv4/ip_forward", L3ProcSysctl.PathFor("net.ipv4.ip_forward"));
        Assert.Equal("/proc/sys/net/ipv4/conf/tsl3s0/rp_filter", L3ProcSysctl.PathFor("net.ipv4.conf.tsl3s0.rp_filter"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor("net.ipv4/ip_forward"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor("net..forwarding"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor("net.ipv4.IP_FORWARD"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor(""));
    }
}
