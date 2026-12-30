using System.Net;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Client.Net;
using TsubasaSharp.L3.Hosts;

namespace TsubasaSharp.L3.Hosts.Tests;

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

    internal static L3MacOsGatewayOptions MacOptions(string dir, byte families = L3AddressFamilies.All, L3PolicyTable? policy = null, string anchor = "tsl3gw") => new()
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
    public void Dual_stack_pf_plan_covers_mandatory_drops_allowlist_egress_and_nat()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var options = MacOptions(dir);
        var plan = L3MacOsPfPlanBuilder.BuildForTun(options, "utun7", 1500);
        string filter = plan.FilterRules;

        Assert.Contains("block drop in quick on utun7 from any to self", filter);
        Assert.Contains("block drop in quick on utun7 inet proto icmp icmp-type 5", filter);
        Assert.Contains("block drop in quick on utun7 inet6 proto icmp6 icmp6-type 134", filter);
        Assert.Contains("block drop in quick on utun7 inet6 proto icmp6 icmp6-type 137", filter);
        Assert.Contains("block drop in quick on utun7 inet proto udp from any port { 67, 68 } to any", filter);
        Assert.Contains("block drop in quick on utun7 inet6 proto udp from any to any port { 546, 547 }", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 127.0.0.0/8", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 169.254.0.0/16", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 100.64.10.0/24", filter);
        Assert.Contains("block drop in quick on utun7 inet from any to 100.64.10.1/32", filter);
        Assert.Contains("block drop in quick on utun7 inet6 from any to fc00::/7", filter);
        Assert.Contains("block drop in quick on utun7 inet6 from any to fe80::/10", filter);
        Assert.Contains("block drop in quick on utun7 inet6 from any to fd00:10::/64", filter);
        Assert.Contains("block drop in quick on utun7 inet6 from any to fd00:10::1/128", filter);
        Assert.Contains("pass in quick on utun7 inet proto tcp from 100.64.10.0/24 to 8.8.8.8/32 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto tcp from 100.64.10.0/24 to 8.8.8.8/32 flags S/SA keep state", filter);
        Assert.Contains("pass in quick on utun7 inet proto udp from 100.64.10.0/24 to 8.8.4.4/32 port 53 no state", filter);
        Assert.Contains("pass out quick on en0 inet proto udp from 100.64.10.0/24 to 8.8.4.4/32 port 53 keep state", filter);
        Assert.Contains("pass in quick on utun7 inet proto icmp from 100.64.10.0/24 to 1.1.1.1/32 no state", filter);
        Assert.Contains("pass in quick on utun7 inet proto tcp from 100.64.10.0/24 to 9.9.9.9/32 port 8000:8100 no state", filter);
        Assert.Contains("pass in quick on utun7 inet6 proto tcp from fd00:10::/64 to 2606:4700:4700::1111/128 port 443 no state", filter);
        Assert.Contains("pass out quick on en0 inet6 proto tcp from fd00:10::/64 to 2606:4700:4700::1111/128 port 443 flags S/SA keep state", filter);
        Assert.Contains("pass in quick on utun7 inet6 proto icmp6 from fd00:10::/64 to 2606:4700:4700::1001/128 no state", filter);
        Assert.Contains("pass out quick on en0 inet6 proto udp from fd00:10::/64 to 2001:4860:4860::8888/128 keep state", filter);
        Assert.Contains("block drop in quick on utun7 from any to any", filter);
        Assert.Contains("block drop in quick on en0 inet from any to 100.64.10.0/24", filter);
        Assert.Contains("block drop in quick on en0 inet6 from any to fd00:10::/64", filter);
        Assert.Contains("block drop out quick inet from 100.64.10.0/24 to any", filter);
        Assert.Contains("block drop out quick inet6 from fd00:10::/64 to any", filter);
        // macOS PF evaluates NAT-translated return traffic against outbound anchor rules at the tunnel hook;
        // a quick out block on utunN would drop valid stateful replies (proven by real-gate counters/tcpdump).
        Assert.DoesNotContain("block drop out quick on utun7", filter);
        Assert.Contains("nat on en0 inet from 100.64.10.0/24 to any -> (en0)", plan.NatRules);
        Assert.Contains("nat on en0 inet6 from fd00:10::/64 to any -> (en0)", plan.NatRules);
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
        int allowV6Index = filter.IndexOf("pass in quick on utun7 inet6 proto tcp", StringComparison.Ordinal);
        Assert.True(dropSelfIndex >= 0 && dropSelfIndex < firstAllow);
        Assert.True(dropLoopbackIndex >= 0 && dropLoopbackIndex < firstAllow);
        Assert.True(dropSelfIndex < allowV6Index);
        Assert.True(dropLoopbackIndex < allowV6Index);
        Assert.True(lastMandatory > 0);
    }

    [Fact]
    public void Allow_all_rule_still_has_mandatory_blocks_before_it()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var policy = L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Any, 0), L3TransportProtocols.Tcp, L3PortRange.Any),
            new L3PolicyRule(new L3IpPrefix(IPAddress.IPv6Any, 0), L3TransportProtocols.Icmpv6),
        ]);
        var plan = L3MacOsPfPlanBuilder.BuildForTun(MacOptions(dir, L3AddressFamilies.All, policy), "utun7", 1500);
        int allowAnyV4 = plan.FilterRules.IndexOf("pass in quick on utun7 inet proto tcp from 100.64.10.0/24 to 0.0.0.0/0", StringComparison.Ordinal);
        int dropMetadata = plan.FilterRules.IndexOf("block drop in quick on utun7 inet from any to 169.254.0.0/16", StringComparison.Ordinal);
        int dropSelf = plan.FilterRules.IndexOf("block drop in quick on utun7 from any to self", StringComparison.Ordinal);
        int dropLoopback = plan.FilterRules.IndexOf("block drop in quick on utun7 inet from any to 127.0.0.0/8", StringComparison.Ordinal);
        Assert.True(dropMetadata >= 0 && dropSelf >= 0 && dropLoopback >= 0 && allowAnyV4 > 0);
        Assert.True(dropMetadata < allowAnyV4 && dropSelf < allowAnyV4 && dropLoopback < allowAnyV4);

        string v4Only = L3MacOsPfPlanBuilder.BuildForTun(MacOptions(dir, L3AddressFamilies.IPv4, policy), "utun7", 1500).FilterRules;
        Assert.DoesNotContain("inet6", v4Only);
        Assert.DoesNotContain("icmp6", v4Only);
        Assert.DoesNotContain("fd00:10", v4Only);
        string v6Only = L3MacOsPfPlanBuilder.BuildForTun(MacOptions(dir, L3AddressFamilies.IPv6, policy), "utun7", 1500).FilterRules;
        Assert.DoesNotContain("inet proto", v6Only);
        Assert.DoesNotContain("100.64.10", v6Only);
        Assert.DoesNotContain("inet from", v6Only);
    }

    [Fact]
    public void Main_pf_conf_hook_injection_is_section_ordered_and_preserves_bytes()
    {
        string original = DefaultPfConf;
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(original, "tsl3gw", "tsl3gw_nat");
        string[] lines = applied.Split('\n');
        int nat = Array.FindIndex(lines, l => l.StartsWith("nat-anchor \"tsl3gw_nat\"", StringComparison.Ordinal));
        int appleNat = Array.FindIndex(lines, l => l.StartsWith("nat-anchor \"com.apple/*\"", StringComparison.Ordinal));
        int anchor = Array.FindIndex(lines, l => l.StartsWith("anchor \"tsl3gw\"", StringComparison.Ordinal));
        int appleAnchor = Array.FindIndex(lines, l => l.StartsWith("anchor \"com.apple/*\"", StringComparison.Ordinal));
        Assert.True(nat >= 0 && appleNat > nat);
        Assert.True(anchor >= 0 && appleAnchor > anchor);
        Assert.True(nat < anchor);
        Assert.Contains("scrub-anchor \"com.apple/*\"", applied);
        Assert.Contains("dummynet-anchor \"com.apple/*\"", applied);
        Assert.Throws<L3GatewayException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks(applied, "tsl3gw", "tsl3gw_nat"));
        Assert.Throws<L3GatewayException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("anchor \"tsl3gw\"\n", "tsl3gw", "tsl3gw_nat"));

        string crlf = original.Replace("\n", "\r\n");
        string crlfApplied = L3MacOsPfPlanBuilder.InjectAnchorHooks(crlf, "tsl3gw", "tsl3gw_nat");
        Assert.Contains("\r\n", crlfApplied);
        Assert.Contains("nat-anchor \"tsl3gw_nat\"\r\n", crlfApplied);
        Assert.DoesNotContain("\n", crlfApplied.Replace("\r\n", string.Empty, StringComparison.Ordinal));

        string noTrailing = "scrub-anchor \"com.apple/*\"\nnat-anchor \"com.apple/*\"\nanchor \"com.apple/*\"";
        string noTrailingApplied = L3MacOsPfPlanBuilder.InjectAnchorHooks(noTrailing, "tsl3gw", "tsl3gw_nat");
        Assert.StartsWith("scrub-anchor \"com.apple/*\"\nnat-anchor \"tsl3gw_nat\"\nnat-anchor \"com.apple/*\"\nanchor \"tsl3gw\"\nanchor \"com.apple/*\"", noTrailingApplied);

        string filterOnly = "anchor \"com.apple/*\"\n";
        string filterApplied = L3MacOsPfPlanBuilder.InjectAnchorHooks(filterOnly, "tsl3gw", "tsl3gw_nat");
        Assert.Equal("nat-anchor \"tsl3gw_nat\"\nanchor \"tsl3gw\"\nanchor \"com.apple/*\"\n", filterApplied);
        Assert.Throws<ArgumentException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("bad\0", "tsl3gw", "tsl3gw_nat"));
        Assert.Throws<ArgumentException>(() => L3MacOsPfPlanBuilder.InjectAnchorHooks("", "a", "a"));
    }

    [Fact]
    public void Mac_options_and_journal_validate_identity_and_tampering()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-mac-" + Guid.NewGuid().ToString("N"));
        var options = MacOptions(dir, L3AddressFamilies.All);
        options.Validate();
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
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(DefaultPfConf, options.PfAnchorName, "tsl3gw_nat");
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
        parsed.Sysctls.Add(new L3SysctlJournalEntry { Key = "net.inet6.ip6.forwarding", Original = "0", Applied = "1" });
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
        string applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(DefaultPfConf, options.PfAnchorName, "tsl3gw_nat");
        var journal = L3MacOsGatewayJournal.Create(options, 1500, original, applied);
        // Simulate a config that is not injectable because a foreign gateway anchor already exists.
        string foreign = DefaultPfConf + "anchor \"tsl3gw\"\n";
        journal.PfConfOriginalBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(foreign));
        journal.PfConfOriginalSha256 = L3MacOsGatewayJournal.Sha256Hex(Encoding.UTF8.GetBytes(foreign));
        Assert.Throws<L3GatewayException>(() => L3MacOsGatewayJournal.Deserialize(JsonSerializer.Serialize(journal)));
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
