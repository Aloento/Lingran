using System.Net;
using System.Text.Json;

namespace TsubasaSharp.L3.Hosts.Tests;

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
    public void Dual_stack_script_covers_guards_allowlist_returns_mss_and_nat()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        string script = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.All, Policy()));

        Assert.Contains("table inet tsl3 {", script);
        Assert.Contains("type filter hook input priority 0; policy accept;", script);
        Assert.Contains("type filter hook forward priority 0; policy accept;", script);
        Assert.Contains("type nat hook postrouting priority 100; policy accept;", script);
        Assert.DoesNotContain("policy drop", script);
        Assert.Contains("iifname \"tsl3s0\" drop", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"tsl3s0\" drop", script);
        Assert.Contains("meta nfproto ipv4 iifname \"tsl3s0\" ct state invalid drop", script);
        Assert.Contains("meta nfproto ipv4 iifname \"tsl3s0\" tcp flags syn tcp option maxseg size set 1460", script);
        Assert.Contains("meta nfproto ipv4 oifname \"tsl3s0\" tcp flags syn tcp option maxseg size set 1460", script);
        Assert.Contains("meta nfproto ipv6 iifname \"tsl3s0\" tcp flags syn tcp option maxseg size set 1440", script);
        Assert.Contains("meta nfproto ipv6 oifname \"tsl3s0\" tcp flags syn tcp option maxseg size set 1440", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.8.8/32 meta l4proto tcp accept", script);
        Assert.Contains("iifname \"tsl3s0\" oifname \"eth0\" meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.8.8/32 meta l4proto udp accept", script);
        Assert.Contains("meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 8.8.4.4/32 meta l4proto udp udp dport 53 accept", script);
        Assert.Contains("meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 1.1.1.1/32 meta l4proto icmp accept", script);
        Assert.Contains("meta nfproto ipv6 ip6 saddr fd00:10::/64 ip6 daddr 2606:4700:4700::1111/128 meta l4proto tcp tcp dport 443 accept", script);
        Assert.Contains("meta nfproto ipv6 ip6 saddr fd00:10::/64 ip6 daddr 2606:4700:4700::1001/128 meta l4proto icmpv6 accept", script);
        Assert.Contains("meta nfproto ipv4 ip saddr 100.64.10.0/24 ip daddr 9.9.9.9/32 meta l4proto tcp tcp dport 8000-8100 accept", script);
        Assert.Contains("iifname \"eth0\" oifname \"tsl3s0\" ct state established,related accept", script);
        Assert.Contains("oifname \"tsl3s0\" drop", script);
        Assert.Contains("ip saddr 100.64.10.0/24 masquerade", script);
        Assert.Contains("ip6 saddr fd00:10::/64 masquerade", script);
        Assert.DoesNotContain("127.0.0.1", script);
        Assert.DoesNotContain("default", script);
    }

    [Fact]
    public void Ipv4_only_script_omits_ipv6_rules_and_nat()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        string script = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.IPv4, Policy()));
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
        string script = L3LinuxNftables.BuildScript(HostTestOptions.Create(dir, L3AddressFamilies.IPv6, Policy()));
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
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(options));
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
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(options));
    }

    [Fact]
    public void Options_validate_ranges_paths_and_table_names()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var good = HostTestOptions.Create(dir);
        _ = L3LinuxNftables.BuildScript(good);
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RouteTable = 253 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RouteTable = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RulePriority = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => L3LinuxNftables.BuildScript(good with { RulePriority = 32766 }));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { StateDirectory = "relative/path" }));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { NftCommandPath = "nft" }));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { NftTableName = "Table;Bad" }));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { EgressInterface = "tsl3s0" }));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { LockFileName = "../lock" }));
        Assert.ThrowsAny<ArgumentException>(() => L3LinuxNftables.BuildScript(good with { LockFileName = good.JournalFileName }));
    }

    [Fact]
    public void Journal_roundtrip_and_identity_matching()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-opt-" + Guid.NewGuid().ToString("N"));
        var options = HostTestOptions.Create(dir, L3AddressFamilies.IPv4);
        L3GatewayJournal journal = L3GatewayJournal.Create(options);
        journal.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.ipv4.ip_forward", Original = "0", Applied = "1" });
        string json = JsonSerializer.Serialize(journal);
        L3GatewayJournal parsed = L3GatewayJournal.Deserialize(json);
        Assert.True(parsed.Matches(options));
        Assert.Single(parsed.Sysctls);
        Assert.Equal("0", parsed.Sysctls[0].Original);
        Assert.False(parsed.Matches(options with { NftTableName = "other" }));
        Assert.False(parsed.Matches(options with { TunName = "other0" }));
        Assert.False(parsed.Matches(options with { EgressInterface = "eth1" }));
        Assert.False(parsed.Matches(options with { RouteTable = 4243 }));
        Assert.False(parsed.Matches(options with { RulePriority = 4241 }));
        parsed.Version = 2;
        Assert.False(parsed.Matches(options));
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize("not json"));
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize("null"));
        Assert.Throws<L3GatewayException>(() => L3GatewayJournal.Deserialize("{\"Sysctls\":[{\"Key\":\"../../etc/passwd\"}]}"));
    }

    [Fact]
    public void Policy_rule_rendering_rejects_special_only_destinations()
    {
        Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("127.0.0.0"), 8), L3TransportProtocols.Tcp, L3PortRange.Any),
        ]));
        Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Tcp),
        ]));
    }

    [Fact]
    public void ContainsRule_matches_only_priority_and_lookup_table()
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
    }

    [Fact]
    public void Sysctl_paths_are_restricted_to_safe_keys()
    {
        Assert.Equal("/proc/sys/net/ipv4/ip_forward", L3ProcSysctl.PathFor("net.ipv4.ip_forward"));
        Assert.Equal("/proc/sys/net/ipv4/conf/tsl3s0/rp_filter", L3ProcSysctl.PathFor("net.ipv4.conf.tsl3s0.rp_filter"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor("net.ipv4/ip_forward"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor("net..forwarding"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor("net.ipv4.IP_FORWARD"));
        Assert.Throws<ArgumentException>(() => L3ProcSysctl.PathFor("") );
    }
}