using System.Net;
using System.Text;
using System.Text.Json;
using Lingran.Client.Net;
using Lingran.L3.Hosts;

namespace Lingran.L3.Hosts.Tests;

public sealed class MacOsGatewayUnitTests
{
    private static L3PolicyTable Policy() => L3PolicyTable.Create([
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.4.4"), 32), L3TransportProtocols.Udp, new L3PortRange(53, 53)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.1.1.1"), 32), L3TransportProtocols.Icmp),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1111"), 128), L3TransportProtocols.Tcp, new L3PortRange(443, 443)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1001"), 128), L3TransportProtocols.Icmpv6),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("9.9.9.9"), 32), L3TransportProtocols.Tcp, new L3PortRange(8000, 8100)),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2001:4860:4860::8888"), 128), L3TransportProtocols.Udp, L3PortRange.Any),
    ]);

    internal static L3MacOsGatewayOptions MacOptions(string dir, byte families = L3AddressFamilies.IPv4, L3PolicyTable? policy = null, string anchor = "tsl3gw") => new()
    {
        StateDirectory = dir,
        EgressInterface = "en0",
        TunName = "utun7",
        PfAnchorName = anchor,
        LeaseOptions = L3LeaseOptions.CreateDefault(families, maxSessions: 4),
        Policy = policy ?? Policy(),
        PfConfPath = Path.Combine(dir, "pf.conf"),
    };

    internal const string DefaultPfConf =
        "# Default PF configuration file.\n" +
        "scrub-anchor \"com.apple/*\"\n" +
        "nat-anchor \"com.apple/*\"\n" +
        "rdr-anchor \"com.apple/*\"\n" +
        "dummynet-anchor \"com.apple/*\"\n" +
        "anchor \"com.apple/*\"\n" +
        "load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n";

    [Fact]
    public void Ipv4_pf_plan_covers_mandatory_drops_if_bound_allowlist_egress_and_nat()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var options = MacOptions(dir);
        var plan = L3MacOsPfPlanBuilder.BuildForTun(options, "utun7", 1500);
        string filter = plan.FilterRules;

        Assert.Contains("block drop in quick on utun7 from any to self", filter);
        Assert.Contains("block drop in quick on utun7 inet proto icmp icmp-type 5", filter);
        Assert.Contains("block drop in quick on utun7 inet proto udp from any port { 67, 68 } to any", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 127.0.0.0/8", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 169.254.0.0/16", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 100.64.10.0/24", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 100.64.10.1/32", filter);
        Assert.DoesNotContain("inet6", filter);
        Assert.DoesNotContain("icmp6", filter);
        Assert.DoesNotContain("fd00:10", filter);
        Assert.Contains("pass in quick on utun7 inet proto tcp from 100.64.10.0/24 to 8.8.8.8/32 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto tcp from 100.64.10.0/24 to 8.8.8.8/32 flags S/SA keep state (if-bound)", filter);
        Assert.Contains("pass in quick on utun7 inet proto udp from 100.64.10.0/24 to 8.8.4.4/32 port 53 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto udp from 100.64.10.0/24 to 8.8.4.4/32 port 53 keep state (if-bound)", filter);
        Assert.Contains("pass in quick on utun7 inet proto icmp from 100.64.10.0/24 to 1.1.1.1/32 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto icmp from 100.64.10.0/24 to 1.1.1.1/32 keep state (if-bound)", filter);
        Assert.Contains("pass in quick on utun7 inet proto tcp from 100.64.10.0/24 to 9.9.9.9/32 port 8000:8100 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto tcp from 100.64.10.0/24 to 9.9.9.9/32 port 8000:8100 flags S/SA keep state (if-bound)", filter);
        // Rules that do not already allow ICMP admit only the exact synthesized IPv4 PMTU error type/code, while the
        // ICMP-allowing destination needs no duplicate exception.
        Assert.Contains("pass in quick on utun7 inet proto icmp from 100.64.10.0/24 to 8.8.8.8/32 icmp-type 3 code 4 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto icmp from 100.64.10.0/24 to 8.8.8.8/32 icmp-type 3 code 4 keep state (if-bound)", filter);
        Assert.Contains("pass in quick on utun7 inet proto icmp from 100.64.10.0/24 to 8.8.4.4/32 icmp-type 3 code 4 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto icmp from 100.64.10.0/24 to 8.8.4.4/32 icmp-type 3 code 4 keep state (if-bound)", filter);
        Assert.Contains("pass in quick on utun7 inet proto icmp from 100.64.10.0/24 to 9.9.9.9/32 icmp-type 3 code 4 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto icmp from 100.64.10.0/24 to 9.9.9.9/32 icmp-type 3 code 4 keep state (if-bound)", filter);
        Assert.DoesNotContain("to 1.1.1.1/32 icmp-type 3 code 4", filter);
        Assert.Equal(6, filter.Split('\n').Count(line => line.Contains("icmp-type 3 code 4", StringComparison.Ordinal)));
        Assert.Contains("block drop in quick on utun7 from any to any", filter);
        Assert.Contains("block drop in quick on en0 inet from any to 100.64.10.0/24", filter);
        Assert.Contains("block drop out quick inet from 100.64.10.0/24 to any", filter);
        // Kernel-generated ICMP errors are reflected from the TUN gateway (an address inside the pool prefix) and
        // leave through the TUN outbound hook without matching an egress if-bound state. They need a narrow stateless
        // pass ahead of the pool outbound block; arbitrary pool-sourced or non-error traffic is still blocked.
        int v4PassOutErrors = filter.IndexOf("pass out quick on utun7 inet proto icmp from 100.64.10.1/32 to 100.64.10.0/24 icmp-type 3 no state", StringComparison.Ordinal);
        int v4PassOutTime = filter.IndexOf("pass out quick on utun7 inet proto icmp from 100.64.10.1/32 to 100.64.10.0/24 icmp-type 11 no state", StringComparison.Ordinal);
        int v4PoolBlock = filter.IndexOf("block drop out quick inet from 100.64.10.0/24 to any", StringComparison.Ordinal);
        Assert.True(v4PassOutErrors >= 0 && v4PassOutTime >= 0 && v4PassOutErrors < v4PoolBlock && v4PassOutTime < v4PoolBlock);
        // Every stateful egress rule is explicitly if-bound: a default floating state could match on another
        // interface after a route/egress change and bypass the non-egress block.
        string[] stateful = filter.Split('\n').Where(l => l.Contains("keep state", StringComparison.Ordinal)).ToArray();
        Assert.Equal(8, stateful.Length); // 5 allowlist transport/ICMP rules + 3 exact IPv4 PMTU exceptions
        Assert.All(stateful, line =>
        {
            Assert.StartsWith("pass out quick on en0 ", line, StringComparison.Ordinal);
            Assert.Contains("keep state (if-bound)", line, StringComparison.Ordinal);
        });
        Assert.DoesNotContain("keep state\n", filter);
        // macOS PF evaluates NAT-translated return traffic against outbound anchor rules at the tunnel hook;
        // a quick out block on utunN would drop valid stateful replies (proven by real-gate counters/tcpdump).
        Assert.DoesNotContain("block drop out quick on utun7", filter);
        Assert.Contains("nat on en0 inet from 100.64.10.0/24 to any -> (en0)", plan.NatRules);
        Assert.Contains("scrub in on utun7 inet proto tcp from any to any max-mss 1460", plan.ScrubRules);
        Assert.Contains("scrub out on utun7 inet proto tcp from any to any max-mss 1460", plan.ScrubRules);
        Assert.Contains("scrub in on utun7 inet proto tcp all max-mss 1460 fragment reassemble", plan.ScrubRuleSignatures);
        Assert.Contains("scrub out on utun7 inet proto tcp all max-mss 1460 fragment reassemble", plan.ScrubRuleSignatures);
        Assert.DoesNotContain("inet6", plan.ScrubRules);
        Assert.Equal(1460, plan.Ipv4Mss);
        Assert.Null(plan.Ipv6Mss);
        Assert.Equal(2, plan.ScrubRuleSignatures.Count);
        Assert.DoesNotContain("label", plan.NatRules); // macOS pfctl rejects labels on nat rules (probed).
        Assert.DoesNotContain("default", filter);
        Assert.DoesNotContain("default", plan.NatRules);
        Assert.DoesNotContain("rdr", plan.NatRules);

        // Mandatory drops precede every policy accept; accepts precede the final tunnel drop.
        int lastMandatory = filter.LastIndexOf("block drop in quick on utun7", StringComparison.Ordinal);
        int firstAllow = filter.IndexOf("pass in quick on utun7", StringComparison.Ordinal);
        Assert.True(firstAllow > 0);
        Assert.All(plan.FilterLabels, label => Assert.Contains("label \"" + label + "\"", filter));
        Assert.DoesNotContain("to 10.0.0.0/8", filter.Substring(firstAllow)); // drops only appear before allows.
        int dropSelfIndex = filter.IndexOf("block drop in quick on utun7 from any to self", StringComparison.Ordinal);
        int dropLoopbackIndex = filter.IndexOf("block drop in quick on utun7 inet from any to 127.0.0.0/8", StringComparison.Ordinal);
        Assert.True(dropSelfIndex >= 0 && dropSelfIndex < firstAllow);
        Assert.True(dropLoopbackIndex >= 0 && dropLoopbackIndex < firstAllow);
        Assert.True(lastMandatory > 0);
    }

    [Fact]
    public void Dual_stack_allow_all_rules_still_have_mandatory_blocks_before_them()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var policy = L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Any, 0), L3TransportProtocols.Tcp | L3TransportProtocols.Icmp, L3PortRange.Any),
            new L3PolicyRule(new L3IpPrefix(IPAddress.IPv6Any, 0), L3TransportProtocols.Tcp | L3TransportProtocols.Icmpv6, L3PortRange.Any),
        ]);
        var options = MacOptions(dir, L3AddressFamilies.All, policy);
        options.Validate();
        MacOptions(dir, L3AddressFamilies.IPv6, policy).Validate();
        var plan = L3MacOsPfPlanBuilder.BuildForTun(options, "utun7", 1500);
        int allowAnyV4 = plan.FilterRules.IndexOf("pass in quick on utun7 inet proto tcp from 100.64.10.0/24 to 0.0.0.0/0", StringComparison.Ordinal);
        int allowAnyV6 = plan.FilterRules.IndexOf("pass in quick on utun7 inet6 proto tcp from fd00:10::/64 to ::/0", StringComparison.Ordinal);
        int dropMetadata = plan.FilterRules.IndexOf("block drop in quick on utun7 inet from any to 169.254.0.0/16", StringComparison.Ordinal);
        int dropSelf = plan.FilterRules.IndexOf("block drop in quick on utun7 from any to self", StringComparison.Ordinal);
        int dropLoopback = plan.FilterRules.IndexOf("block drop in quick on utun7 inet from any to 127.0.0.0/8", StringComparison.Ordinal);
        int dropLoopback6 = plan.FilterRules.IndexOf("block drop in quick on utun7 inet6 from any to ::1/128", StringComparison.Ordinal);
        int dropLinkLocal6 = plan.FilterRules.IndexOf("block drop in quick on utun7 inet6 from any to fe80::/10", StringComparison.Ordinal);
        int dropUla6 = plan.FilterRules.IndexOf("block drop in quick on utun7 inet6 from any to fc00::/7", StringComparison.Ordinal);
        int dropPool6 = plan.FilterRules.IndexOf("block drop in quick on utun7 inet6 from any to fd00:10::/64", StringComparison.Ordinal);
        int dropGateway6 = plan.FilterRules.IndexOf("block drop in quick on utun7 inet6 from any to fd00:10::1/128", StringComparison.Ordinal);
        Assert.True(dropMetadata >= 0 && dropSelf >= 0 && dropLoopback >= 0 && allowAnyV4 > 0 && allowAnyV6 > 0);
        Assert.True(dropMetadata < allowAnyV4 && dropSelf < allowAnyV4 && dropLoopback < allowAnyV4);
        Assert.True(dropLoopback6 >= 0 && dropLinkLocal6 >= 0 && dropUla6 >= 0 && dropPool6 >= 0 && dropGateway6 >= 0);
        Assert.All(new[] { dropSelf, dropLoopback6, dropLinkLocal6, dropUla6, dropPool6, dropGateway6 }, index => Assert.True(index < allowAnyV6));
        Assert.Contains("block drop in quick on utun7 inet6 proto icmp6 icmp6-type 134", plan.FilterRules);
        Assert.Contains("block drop in quick on utun7 inet6 proto icmp6 icmp6-type 137", plan.FilterRules);
        Assert.Contains("pass in quick on utun7 inet6 proto icmp6 from fd00:10::/64 to ::/0 no state", plan.FilterRules);
        Assert.Contains("pass out quick on en0 inet6 proto icmp6 from fd00:10::/64 to ::/0 keep state (if-bound)", plan.FilterRules);
        Assert.Contains("pass out quick on en0 inet6 proto tcp from fd00:10::/64 to ::/0 flags S/SA keep state (if-bound)", plan.FilterRules);
        Assert.Contains("block drop out quick inet6 from fd00:10::/64 to any", plan.FilterRules);
        int v6PassOutPmtu = plan.FilterRules.IndexOf("pass out quick on utun7 inet6 proto icmp6 from fd00:10::1/128 to fd00:10::/64 icmp6-type 2 no state", StringComparison.Ordinal);
        int v6PassOutTime = plan.FilterRules.IndexOf("pass out quick on utun7 inet6 proto icmp6 from fd00:10::1/128 to fd00:10::/64 icmp6-type 3 no state", StringComparison.Ordinal);
        int v6PoolBlock = plan.FilterRules.IndexOf("block drop out quick inet6 from fd00:10::/64 to any", StringComparison.Ordinal);
        Assert.True(v6PassOutPmtu >= 0 && v6PassOutTime >= 0 && v6PassOutPmtu < v6PoolBlock && v6PassOutTime < v6PoolBlock);
        Assert.Contains("nat on en0 inet from 100.64.10.0/24 to any -> (en0)", plan.NatRules);
        Assert.Contains("nat on en0 inet6 from fd00:10::/64 to any -> (en0)", plan.NatRules);
        Assert.Contains("scrub in on utun7 inet6 proto tcp from any to any max-mss 1440", plan.ScrubRules);
        Assert.Contains("scrub out on utun7 inet6 proto tcp from any to any max-mss 1440", plan.ScrubRules);
        Assert.Contains("scrub in on utun7 inet6 proto tcp all max-mss 1440 fragment reassemble", plan.ScrubRuleSignatures);
        Assert.Equal(1440, plan.Ipv6Mss);
        string[] stateful = plan.FilterRules.Split('\n').Where(l => l.Contains("keep state", StringComparison.Ordinal)).ToArray();
        Assert.NotEmpty(stateful);
        Assert.All(stateful, line => Assert.Contains("keep state (if-bound)", line, StringComparison.Ordinal));
    }

    [Fact]
    public void Dual_stack_pmtu_allowances_are_exact_type_code_and_precede_blocking_rules()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var plan = L3MacOsPfPlanBuilder.BuildForTun(MacOptions(dir, L3AddressFamilies.All), "utun7", 1500);
        string filter = plan.FilterRules;

        Assert.Contains("pass in quick on utun7 inet6 proto icmp6 from fd00:10::/64 to 2606:4700:4700::1111/128 icmp6-type 2 code 0 no state", filter);
        Assert.Contains("pass out quick on en0 inet6 proto icmp6 from fd00:10::/64 to 2606:4700:4700::1111/128 icmp6-type 2 code 0 keep state (if-bound)", filter);
        Assert.Contains("pass in quick on utun7 inet6 proto icmp6 from fd00:10::/64 to 2001:4860:4860::8888/128 icmp6-type 2 code 0 no state", filter);
        Assert.Contains("pass out quick on en0 inet6 proto icmp6 from fd00:10::/64 to 2001:4860:4860::8888/128 icmp6-type 2 code 0 keep state (if-bound)", filter);
        // The ICMPv6-allowing rule already passes every ICMPv6 type; it must not gain a duplicate PMTU exception.
        Assert.DoesNotContain("to 2606:4700:4700::1001/128 icmp6-type 2 code 0", filter);
        // 3 IPv4 rules without ICMP + 2 IPv6 rules without ICMPv6, each with an in and out rule.
        Assert.Equal(6, filter.Split('\n').Count(line => line.Contains("icmp-type 3 code 4", StringComparison.Ordinal)));
        Assert.Equal(4, filter.Split('\n').Count(line => line.Contains("icmp6-type 2 code 0", StringComparison.Ordinal)));

        int lastInAllow = filter.LastIndexOf("pass in quick on utun7", StringComparison.Ordinal);
        int finalTunDrop = filter.IndexOf("block drop in quick on utun7 from any to any", StringComparison.Ordinal);
        int lastOutAllow = filter.LastIndexOf("pass out quick on en0", StringComparison.Ordinal);
        int poolOutBlock = filter.IndexOf("block drop out quick inet from 100.64.10.0/24 to any", StringComparison.Ordinal);
        Assert.True(lastInAllow >= 0 && lastInAllow < finalTunDrop);
        Assert.True(lastOutAllow >= 0 && lastOutAllow < poolOutBlock);
        int firstMandatoryDrop = filter.IndexOf("block drop in quick on utun7 inet from any to 127.0.0.0/8", StringComparison.Ordinal);
        int firstAllow = filter.IndexOf("pass in quick on utun7", StringComparison.Ordinal);
        Assert.True(firstMandatoryDrop >= 0 && firstAllow > firstMandatoryDrop && lastInAllow < finalTunDrop);
    }

    [Fact]
    public void Scrub_mss_uses_effective_minimum_of_tunnel_and_egress_mtu()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var plan = L3MacOsPfPlanBuilder.BuildForTun(MacOptions(dir, L3AddressFamilies.All), "utun7", 1280);
        Assert.Equal(1240, plan.Ipv4Mss);
        Assert.Equal(1220, plan.Ipv6Mss);
        Assert.Contains("scrub in on utun7 inet proto tcp from any to any max-mss 1240", plan.ScrubRules);
        Assert.Contains("scrub out on utun7 inet proto tcp from any to any max-mss 1240", plan.ScrubRules);
        Assert.Contains("scrub in on utun7 inet6 proto tcp from any to any max-mss 1220", plan.ScrubRules);
        Assert.Contains("scrub out on utun7 inet6 proto tcp from any to any max-mss 1220", plan.ScrubRules);
        Assert.Contains("scrub in on utun7 inet proto tcp all max-mss 1240 fragment reassemble", plan.ScrubRuleSignatures);
        Assert.Contains("scrub out on utun7 inet6 proto tcp all max-mss 1220 fragment reassemble", plan.ScrubRuleSignatures);
        Assert.Equal(4, plan.ScrubRuleSignatures.Count);
        Assert.Throws<ArgumentOutOfRangeException>(() => L3MacOsPfPlanBuilder.BuildForTun(MacOptions(dir, L3AddressFamilies.All), "utun7", 1200));
        L3MacOsGatewayOptions v6Only = MacOptions(dir, L3AddressFamilies.IPv6);
        L3MacOsPfPlan plan6 = L3MacOsPfPlanBuilder.BuildForTun(v6Only, "utun7", 1500);
        Assert.Null(plan6.Ipv4Mss);
        Assert.Equal(1440, plan6.Ipv6Mss);
        Assert.DoesNotContain("inet ", plan6.ScrubRules);
        Assert.DoesNotContain("inet from", plan6.NatRules);
        Assert.DoesNotContain("inet proto", plan6.FilterRules);
    }

    [Fact]
    public void Main_pf_conf_hook_injection_is_section_ordered_and_preserves_bytes()
    {
        string original = DefaultPfConf;
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(original, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub");
        string[] lines = applied.Split('\n');
        int scrub = Array.FindIndex(lines, l => l.StartsWith("scrub-anchor \"tsl3gw_scrub\"", StringComparison.Ordinal));
        int appleScrub = Array.FindIndex(lines, l => l.StartsWith("scrub-anchor \"com.apple/*\"", StringComparison.Ordinal));
        int nat = Array.FindIndex(lines, l => l.StartsWith("nat-anchor \"tsl3gw_nat\"", StringComparison.Ordinal));
        int appleNat = Array.FindIndex(lines, l => l.StartsWith("nat-anchor \"com.apple/*\"", StringComparison.Ordinal));
        int anchor = Array.FindIndex(lines, l => l.StartsWith("anchor \"tsl3gw\"", StringComparison.Ordinal));
        int appleAnchor = Array.FindIndex(lines, l => l.StartsWith("anchor \"com.apple/*\"", StringComparison.Ordinal));
        Assert.True(scrub >= 0 && appleScrub > scrub);
        Assert.True(nat >= 0 && appleNat > nat);
        Assert.True(anchor >= 0 && appleAnchor > anchor);
        Assert.True(scrub < nat && nat < anchor);
        Assert.Contains("scrub-anchor \"com.apple/*\"", applied);
        Assert.Throws<L3GatewayException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("scrub-anchor \"tsl3gw_scrub\"\n" + original, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub"));
        Assert.Contains("dummynet-anchor \"com.apple/*\"", applied);
        Assert.Throws<L3GatewayException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks(applied, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub"));
        Assert.Throws<L3GatewayException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("anchor \"tsl3gw\"\n", "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub"));
        L3GatewayException includeEx = Assert.Throws<L3GatewayException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("include \"/etc/pf.anchors/extra.conf\"\n" + original, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub"));
        Assert.Contains("include directive", includeEx.Message);
        L3GatewayException skipEx = Assert.Throws<L3GatewayException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("set skip on utun7\n" + original, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub"));
        Assert.Contains("set skip", skipEx.Message);

        string crlf = original.Replace("\n", "\r\n");
        string crlfApplied = L3MacOsPfPlanBuilder.InjectAnchorHooks(crlf, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub");
        Assert.Contains("\r\n", crlfApplied);
        Assert.Contains("scrub-anchor \"tsl3gw_scrub\"\r\n", crlfApplied);
        Assert.Contains("nat-anchor \"tsl3gw_nat\"\r\n", crlfApplied);
        Assert.DoesNotContain("\n", crlfApplied.Replace("\r\n", string.Empty, StringComparison.Ordinal));

        string noTrailing = "scrub-anchor \"com.apple/*\"\nnat-anchor \"com.apple/*\"\nanchor \"com.apple/*\"";
        string noTrailingApplied = L3MacOsPfPlanBuilder.InjectAnchorHooks(noTrailing, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub");
        Assert.StartsWith("scrub-anchor \"tsl3gw_scrub\"\nscrub-anchor \"com.apple/*\"\nnat-anchor \"tsl3gw_nat\"\nnat-anchor \"com.apple/*\"\nanchor \"tsl3gw\"\nanchor \"com.apple/*\"", noTrailingApplied);

        string filterOnly = "anchor \"com.apple/*\"\n";
        string filterApplied = L3MacOsPfPlanBuilder.InjectAnchorHooks(filterOnly, "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub");
        Assert.Equal("scrub-anchor \"tsl3gw_scrub\"\nnat-anchor \"tsl3gw_nat\"\nanchor \"tsl3gw\"\nanchor \"com.apple/*\"\n", filterApplied);
        Assert.Throws<ArgumentException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("bad\0", "tsl3gw", "tsl3gw_nat", "tsl3gw_scrub"));
        Assert.Throws<ArgumentException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("", "a", "a", "b"));
    }

    [Fact]
    public void Mac_options_and_journal_validate_identity_and_tampering()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var options = MacOptions(dir);
        options.Validate();
        MacOptions(dir, L3AddressFamilies.All).Validate();
        Assert.ThrowsAny<ArgumentException>(() => (options with { TunName = "utun01" }).Validate());
        Assert.ThrowsAny<ArgumentException>(() => (options with { TunName = "eth0" }).Validate());
        Assert.ThrowsAny<ArgumentException>(() => (options with { EgressInterface = "en0;drop" }).Validate());
        Assert.ThrowsAny<ArgumentException>(() => (options with { PfAnchorName = "Bad-Name" }).Validate());
        Assert.ThrowsAny<ArgumentException>(() => (options with { PfConfPath = "relative" }).Validate());
        Assert.ThrowsAny<ArgumentException>(() => (options with { StateDirectory = "relative" }).Validate());
        Assert.ThrowsAny<ArgumentException>(() => (options with { EgressInterface = "utun7" }).Validate());
        (options with { TunName = "auto" }).Validate();
        Assert.True(L3MacOsGatewayOptions.TryParseCanonicalUtun("utun0"));
        Assert.True(L3MacOsGatewayOptions.TryParseCanonicalUtun("utun65534"));
        Assert.False(L3MacOsGatewayOptions.TryParseCanonicalUtun("utun65535"));
        Assert.False(L3MacOsGatewayOptions.TryParseCanonicalUtun("utun"));

        byte[] original = Encoding.UTF8.GetBytes(DefaultPfConf);
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(DefaultPfConf, options.PfAnchorName, "tsl3gw_nat", "tsl3gw_scrub");
        var journal = L3MacOsGatewayJournal.Create(options, 1500, original, applied);
        string json = JsonSerializer.Serialize(journal);
        var parsed = L3MacOsGatewayJournal.Deserialize(json);
        Assert.True(parsed.Matches(options));
        Assert.Equal(1, parsed.Version);
        Assert.Null(parsed.TunNameActual);
        Assert.False(parsed.PfConfTouched);
        Assert.False(parsed.PfEnableRequested);
        Assert.Null(parsed.PfToken);
        Assert.False(parsed.Matches(options with { PfAnchorName = "other" }));
        Assert.False(parsed.Matches(options with { EgressInterface = "en1" }));
        Assert.False(parsed.Matches(options with { LeaseOptions = options.LeaseOptions with { Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.20.0"), 24) } }));
        Assert.False(parsed.Matches(options with { LeaseOptions = options.LeaseOptions with { Mtu = 1400 } }));
        Assert.False(parsed.Matches(options with { TunName = "utun8" }));

        parsed.TunNameActual = "utun7";
        parsed.PfConfTouched = true;
        parsed.PfEnableRequested = true;
        parsed.PfToken = "1234567890";
        parsed.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.inet.ip.forwarding", Original = "0", Applied = "1" });
        Assert.True(L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(parsed)).Matches(options));

        parsed.PfConfOriginalBase64 = "not-base64";
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(parsed)));
        parsed = L3MacOsGatewayJournal.Deserialize(json);
        parsed.PfConfAppliedSha256 = new string('0', 64);
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(parsed)));
        parsed = L3MacOsGatewayJournal.Deserialize(json);
        parsed.PfToken = "12x";
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(parsed)));
        parsed = L3MacOsGatewayJournal.Deserialize(json);
        parsed.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.inet.ip.forwarding", Original = "0", Applied = "0" });
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(parsed)));
        parsed = L3MacOsGatewayJournal.Deserialize(json);
        parsed.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.inet6.ip6.accept_rtadv", Original = "1", Applied = "1" });
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(parsed)));
        parsed = L3MacOsGatewayJournal.Deserialize(json);
        parsed.Version = 2;
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(parsed)));
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize("null"));
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize("not json"));
    }

    [Fact]
    public void Journal_rejects_foreign_or_missing_anchor_hook_in_backup()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var options = MacOptions(dir);
        byte[] original = Encoding.UTF8.GetBytes(DefaultPfConf);
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(DefaultPfConf, options.PfAnchorName, "tsl3gw_nat", "tsl3gw_scrub");
        var journal = L3MacOsGatewayJournal.Create(options, 1500, original, applied);
        // Simulate a config that is not injectable because a foreign gateway anchor already exists.
        string foreign = DefaultPfConf + "anchor \"tsl3gw\"\n";
        journal.PfConfOriginalBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(foreign));
        journal.PfConfOriginalSha256 = L3MacOsGatewayJournal.Sha256Hex(Encoding.UTF8.GetBytes(foreign));
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(journal)));
    }

    [Fact]
    public void Routing_table_parser_reads_abbreviated_host_and_v6_routes_and_fails_closed_on_garbage()
    {
        const string v4 = "Routing tables\n\nInternet:\n" +
            "Destination        Gateway            Flags               Netif Expire\n" +
            "default            192.168.64.1       UGScg                 en0\n" +
            "100.64.10/24       utun4              USc                 utun4\n" +
            "100.64.10.1        100.64.10.1        UH                  utun4\n" +
            "100.64.10.2/32     link#7             UHLS                en0\n" +
            "100.64.10.128/25   link#7             USc                 en0\n" +
            "100.64.8/23        link#7             USc                 en0\n" +
            "127                127.0.0.1          UCS                   lo0\n" +
            "224.0.0/4          link#7             UmCS                  en0      !\n";
        Assert.True(L3MacOsSystemProbe.TryParseRoutingTable(v4, ipv6: false, out List<L3MacRouteEntry> routes));
        Assert.Equal(8, routes.Count);
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24)) && r.Interface == "utun4");
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("100.64.10.1"), 32)) && r.Interface == "utun4");
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("100.64.10.2"), 32)) && r.Interface == "en0");
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("100.64.10.128"), 25)) && r.Interface == "en0");
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("100.64.8.0"), 23)) && r.Interface == "en0");
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("127.0.0.0"), 8)));
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("224.0.0.0"), 4)));
        Assert.Contains(routes, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Any, 0)) && r.Interface == "en0");

        const string v6 = "Routing tables\n\nInternet6:\n" +
            "Destination                             Gateway                         Flags               Netif Expire\n" +
            "default                                 fe80::1%en0                     UGcIg                 en0\n" +
            "fd00:10::/64                            utun4                           USc                 utun4\n" +
            "fd00:10::1                              utun4                           UH                  utun4\n" +
            "2001:db8::2%en0                         link#7                          UHL                 en0\n" +
            "fe80::%utun4/64                         utun4                           UcI                 utun4\n";
        Assert.True(L3MacOsSystemProbe.TryParseRoutingTable(v6, ipv6: true, out List<L3MacRouteEntry> routes6));
        Assert.Equal(5, routes6.Count);
        Assert.Contains(routes6, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64)) && r.Interface == "utun4");
        Assert.Contains(routes6, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("fd00:10::1"), 128)) && r.Interface == "utun4");
        Assert.Contains(routes6, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("2001:db8::2"), 128)) && r.Interface == "en0");
        Assert.Contains(routes6, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.Parse("fe80::"), 64)) && r.Interface == "utun4");
        Assert.Contains(routes6, r => r.Prefix.Equals(new L3IpPrefix(IPAddress.IPv6Any, 0)));

        Assert.False(L3MacOsSystemProbe.TryParseRoutingTable("Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\n", ipv6: false, out _));
        Assert.False(L3MacOsSystemProbe.TryParseRoutingTable("Destination Gateway Flags Netif\nnot-a-route here X en0\n", ipv6: false, out _));
        Assert.False(L3MacOsSystemProbe.TryParseRoutingTable("Destination Gateway Flags Netif\nfd00::/64 utun4 USc utun4\n", ipv6: false, out _));
        Assert.False(L3MacOsSystemProbe.TryParseRoutingTable("Destination Gateway Flags Netif\n100.64.10.0/24 utun4 USc utun4\n", ipv6: true, out _));
    }

    [Fact]
    public void Mac_parsers_handle_probe_output_route_masks_and_pool_overlap()
    {
        const string ifconfig = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n" +
            "\tinet 127.0.0.1 netmask 0xff000000\n" +
            "\tinet6 ::1 prefixlen 128\n" +
            "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n" +
            "\tinet6 fe80::b:e629:c107:9ce1%en0 prefixlen 64 secured scopeid 0x7\n" +
            "\tinet 192.168.64.2 netmask 0xffffff00 broadcast 192.168.64.255\n" +
            "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n" +
            "\tinet 100.64.10.1 --> 100.64.10.1 netmask 0xffffffff\n" +
            "\tinet6 fe80::487b:4fb5:176f:4701%utun4 prefixlen 64 scopeid 0xc\n" +
            "\tinet6 fd00:10::1 prefixlen 128\n";
        var links = L3MacOsSystemProbe.ParseInterfaces(ifconfig);
        Assert.Equal(3, links.Count);
        var en0 = links.Single(l => l.Name == "en0");
        Assert.True(en0.IsUp && en0.IsRunning && !en0.IsLoopback && en0.Mtu == 1500);
        Assert.Contains(en0.Addresses, a => a.Address.Equals(IPAddress.Parse("192.168.64.2")) && a.PrefixLength == 24);
        Assert.Contains(en0.Addresses, a => a.Address.Equals(IPAddress.Parse("fe80::b:e629:c107:9ce1")) && a.PrefixLength == 64);
        var utun = links.Single(l => l.Name == "utun4");
        Assert.Contains(utun.Addresses, a => a.Address.Equals(IPAddress.Parse("100.64.10.1")) && a.PrefixLength == 32);
        Assert.Contains(utun.Addresses, a => a.Address.Equals(IPAddress.Parse("fd00:10::1")) && a.PrefixLength == 128);
        Assert.True(links.Single(l => l.Name == "lo0").IsLoopback);

        const string routeGet4 = "   route to: 100.64.10.2\ndestination: 100.64.10.0\n       mask: 255.255.255.0\n  interface: utun4\n      flags: <UP,DONE,STATIC,PRCLONING>\n";
        Assert.True(L3MacOsSystemProbe.TryParseRouteGet(routeGet4, out L3MacRouteInfo info4));
        Assert.True(L3MacOsSystemProbe.IsExactPoolRoute(info4, new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24)));
        Assert.Equal("utun4", info4.Interface);
        const string routeGet6 = "   route to: fd00:10::2\ndestination: fd00:10::\n       mask: ffff:ffff:ffff:ffff::\n  interface: utun4\n      flags: <UP,DONE,STATIC,PRCLONING>\n";
        Assert.True(L3MacOsSystemProbe.TryParseRouteGet(routeGet6, out L3MacRouteInfo info6));
        Assert.True(L3MacOsSystemProbe.IsExactPoolRoute(info6, new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64)));
        // Observed on GitHub macOS 26: host routes omit "mask:" in route -n get output.
        const string hostRoute6 = "   route to: 2606:4700:4700::1111\ndestination: 2606:4700:4700::1111\n  interface: utun4\n      flags: <UP,HOST,DONE,LLINFO,STATIC>\n";
        Assert.True(L3MacOsSystemProbe.TryParseRouteGet(hostRoute6, out L3MacRouteInfo hostInfo6));
        Assert.Equal("2606:4700:4700::1111", hostInfo6.Destination);
        Assert.Equal(string.Empty, hostInfo6.Mask);
        Assert.Equal("utun4", hostInfo6.Interface);
        Assert.Equal("255.255.255.0", L3MacOsSystemProbe.FormatMask(new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24)));
        Assert.Equal("ffff:ffff:ffff:ffff::", L3MacOsSystemProbe.FormatMask(new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64)));
        Assert.True(L3MacOsSystemProbe.IsMissingRouteOutput("route: writing to routing socket: not in table"));

        var pool4 = new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24);
        Assert.True(L3MacOsSystemProbe.Overlaps(pool4, IPAddress.Parse("100.64.10.2"), 32));
        Assert.True(L3MacOsSystemProbe.Overlaps(pool4, IPAddress.Parse("100.64.10.1"), 16));
        Assert.False(L3MacOsSystemProbe.Overlaps(pool4, IPAddress.Parse("192.168.64.2"), 24));
        Assert.True(L3MacOsSystemProbe.IsUsableEgressAddress(IPAddress.Parse("192.168.64.2")));
        Assert.False(L3MacOsSystemProbe.IsUsableEgressAddress(IPAddress.Parse("169.254.1.2")));
        Assert.False(L3MacOsSystemProbe.IsUsableEgressAddress(IPAddress.Parse("127.0.0.1")));
        Assert.False(L3MacOsSystemProbe.IsUsableEgressAddress(IPAddress.Parse("fe80::1")));
        Assert.True(L3MacOsSystemProbe.IsUsableEgressAddress(IPAddress.Parse("2001:4860:4860::2")));
    }
}
