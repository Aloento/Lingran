using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace Lingran.L3.Hosts;

/// <summary>Structured result of rendering one owned nftables table; tags are the read-back manifest.</summary>
internal sealed record L3NftTablePlan(
    string Script,
    int EgressMtu,
    int? Ipv4Mss,
    int? Ipv6Mss,
    IReadOnlyList<string> InputRuleTags,
    IReadOnlyList<string> ForwardRuleTags,
    IReadOnlyList<string> PostroutingRuleTags,
    int ForwardAcceptCount,
    int ForwardDropCount,
    int ForwardMssCount,
    int PostroutingMasqueradeCount);

/// <summary>
/// Renders the owned nftables table for the Linux L3 gateway: TUN input guard, mandatory public-only
/// destination drops before all accepts, anti-spoof drop, MTU-derived conditional MSS clamp, destination
/// allowlist, conntrack return path and source NAT for the lease pool(s). No default route or global
/// forwarding policy is modified. Every rule carries a stable comment so the applied table can be read back.
/// </summary>
public static class L3LinuxNftables
{
    public static string BuildScript(L3LinuxGatewayOptions options, int egressMtu) => BuildPlan(options, egressMtu).Script;

    internal static L3NftTablePlan BuildPlan(L3LinuxGatewayOptions options, int egressMtu)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!options.HasIpv4 && !options.HasIpv6) throw new InvalidOperationException("At least one address family must be enabled.");
        if (egressMtu is < 576 or > 65_535) throw new ArgumentOutOfRangeException(nameof(egressMtu), "Egress MTU must be in 576..65535.");
        if (options.HasIpv6 && egressMtu < 1280)
            throw new ArgumentOutOfRangeException(nameof(egressMtu), "IPv6 forwarding requires an egress MTU of at least 1280.");
        int effectiveMtu = Math.Min(options.LeaseOptions.Mtu, egressMtu);
        int? mss4 = options.HasIpv4 ? effectiveMtu - 40 : null;
        int? mss6 = options.HasIpv6 ? effectiveMtu - 60 : null;
        if (mss4 is < 536 or > 1460)
            throw new ArgumentOutOfRangeException(nameof(egressMtu), "IPv4 MSS clamp must be in 536..1460.");
        if (mss6 is < 1220 or > 1440)
            throw new ArgumentOutOfRangeException(nameof(egressMtu), "IPv6 MSS clamp must be in 1220..1440.");

        var inputTags = new List<string>();
        var forwardTags = new List<string>();
        var postroutingTags = new List<string>();
        var sb = new StringBuilder();
        string tun = options.TunName;
        string egress = options.EgressInterface;
        sb.Append("table inet ").Append(options.NftTableName).Append(" {\n");
        sb.Append("  chain input {\n");
        sb.Append("    type filter hook input priority 0; policy accept;\n");
        AppendRule(sb, inputTags, "input", $"iifname \"{tun}\" drop");
        sb.Append("  }\n");

        sb.Append("  chain forward {\n");
        sb.Append("    type filter hook forward priority 0; policy accept;\n");
        AppendRule(sb, forwardTags, "forward", $"iifname \"{tun}\" oifname \"{tun}\" drop");
        if (options.HasIpv4) AppendRule(sb, forwardTags, "forward", $"meta nfproto ipv4 iifname \"{tun}\" ct state invalid drop");
        if (options.HasIpv6) AppendRule(sb, forwardTags, "forward", $"meta nfproto ipv6 iifname \"{tun}\" ct state invalid drop");

        // Mandatory deny list. It precedes MSS and every policy accept rule, so 0.0.0.0/0 or ::/0 in the
        // allowlist still means "all PUBLIC destinations only" (design sections 7.2 and 7.6).
        foreach (string prefix in MandatoryDropPrefixes(options, ipv6: false))
        {
            AppendRule(sb, forwardTags, "forward",
                $"iifname \"{tun}\" oifname \"{egress}\" meta nfproto ipv4 ip daddr {prefix} drop");
        }
        if (options.HasIpv4)
            AppendRule(sb, forwardTags, "forward", $"iifname \"{tun}\" oifname \"{egress}\" meta nfproto ipv4 fib daddr type local drop");
        foreach (string prefix in MandatoryDropPrefixes(options, ipv6: true))
        {
            AppendRule(sb, forwardTags, "forward",
                $"iifname \"{tun}\" oifname \"{egress}\" meta nfproto ipv6 ip6 daddr {prefix} drop");
        }
        if (options.HasIpv6)
            AppendRule(sb, forwardTags, "forward", $"iifname \"{tun}\" oifname \"{egress}\" meta nfproto ipv6 fib daddr type local drop");

        // Conditional MSS clamp on SYN/SYN-ACK in both directions. It lowers only a larger advertised
        // MSS (gt guard) and derives the target from min(TUN MTU, egress MTU) minus the family header size.
        if (mss4 is { } mss4Value)
        {
            AppendRule(sb, forwardTags, "forward",
                $"iifname \"{tun}\" oifname \"{egress}\" meta nfproto ipv4 tcp flags syn tcp option maxseg size gt {mss4Value} tcp option maxseg size set {mss4Value}");
            AppendRule(sb, forwardTags, "forward",
                $"iifname \"{egress}\" oifname \"{tun}\" meta nfproto ipv4 tcp flags syn tcp option maxseg size gt {mss4Value} tcp option maxseg size set {mss4Value}");
        }
        if (mss6 is { } mss6Value)
        {
            AppendRule(sb, forwardTags, "forward",
                $"iifname \"{tun}\" oifname \"{egress}\" meta nfproto ipv6 tcp flags syn tcp option maxseg size gt {mss6Value} tcp option maxseg size set {mss6Value}");
            AppendRule(sb, forwardTags, "forward",
                $"iifname \"{egress}\" oifname \"{tun}\" meta nfproto ipv6 tcp flags syn tcp option maxseg size gt {mss6Value} tcp option maxseg size set {mss6Value}");
        }

        foreach (L3PolicyRule rule in options.Policy.Rules)
        {
            AppendRule(sb, options, rule, forwardTags);
        }
        // Default deny for everything originating on the tunnel that was not explicitly accepted above.
        AppendRule(sb, forwardTags, "forward", $"iifname \"{tun}\" drop");
        // Only conntrack-established returns may enter the tunnel from outside.
        AppendRule(sb, forwardTags, "forward", $"iifname \"{egress}\" oifname \"{tun}\" ct state established,related accept");
        AppendRule(sb, forwardTags, "forward", $"oifname \"{tun}\" drop");
        sb.Append("  }\n");

        sb.Append("  chain postrouting {\n");
        sb.Append("    type nat hook postrouting priority 100; policy accept;\n");
        if (options.HasIpv4)
            AppendRule(sb, postroutingTags, "postrouting",
                $"iifname \"{tun}\" oifname \"{egress}\" ip saddr {options.LeaseOptions.Ipv4Pool!.ToString()} masquerade");
        if (options.HasIpv6)
            AppendRule(sb, postroutingTags, "postrouting",
                $"iifname \"{tun}\" oifname \"{egress}\" ip6 saddr {options.LeaseOptions.Ipv6Pool!.ToString()} masquerade");
        sb.Append("  }\n");
        sb.Append("}\n");
        string script = sb.ToString();
        int Count(string chain, string marker) => script.Split('\n').Count(line => line.Contains("tsl3:v1:" + chain + ":", StringComparison.Ordinal) && line.Contains(marker, StringComparison.Ordinal));
        return new L3NftTablePlan(
            script, egressMtu, mss4, mss6, inputTags, forwardTags, postroutingTags,
            Count("forward", " accept comment"),
            Count("forward", " drop comment"),
            Count("forward", " size set "),
            Count("postrouting", " masquerade comment"));
    }

    private static IEnumerable<string> MandatoryDropPrefixes(L3LinuxGatewayOptions options, bool ipv6)
    {
        AddressFamily family = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        if (ipv6 ? !options.HasIpv6 : !options.HasIpv4) yield break;
        var seen = new HashSet<string>(StringComparer.Ordinal) { "0.0.0.0/0", "::/0" };
        var list = new List<string>();
        void AddToList(L3IpPrefix prefix)
        {
            if (prefix.Network.AddressFamily != family) return;
            string text = prefix.ToString();
            if (text is "0.0.0.0/0" or "::/0") return;
            if (seen.Add(text)) list.Add(text);
        }
        foreach (L3IpPrefix prefix in L3SpecialAddresses.GetSpecialPrefixes()) AddToList(prefix);
        if (ipv6)
        {
            AddToList(options.LeaseOptions.Ipv6Pool!);
            AddToList(new L3IpPrefix(options.LeaseOptions.Ipv6Gateway!, 128));
        }
        else
        {
            AddToList(options.LeaseOptions.Ipv4Pool!);
            AddToList(new L3IpPrefix(options.LeaseOptions.Ipv4Gateway!, 32));
        }
        foreach (string text in list) yield return text;
    }

    private static void AppendRule(StringBuilder sb, L3LinuxGatewayOptions options, L3PolicyRule rule, List<string> forwardTags)
    {
        string tun = options.TunName;
        string egress = options.EgressInterface;
        string prefix = $"iifname \"{tun}\" oifname \"{egress}\" ";
        bool v4Rule = rule.Destination.Network.AddressFamily == AddressFamily.InterNetwork;
        if ((rule.Protocols & L3TransportProtocols.Tcp) != 0) AppendTransportRules(sb, forwardTags, options, rule, prefix, "tcp", v4Rule);
        if ((rule.Protocols & L3TransportProtocols.Udp) != 0) AppendTransportRules(sb, forwardTags, options, rule, prefix, "udp", v4Rule);
        if ((rule.Protocols & L3TransportProtocols.Icmp) != 0 && v4Rule && options.HasIpv4)
        {
            AppendRule(sb, forwardTags, "forward",
                prefix + $"meta nfproto ipv4 ip saddr {options.LeaseOptions.Ipv4Pool!.ToString()} ip daddr {rule.Destination.ToString()} meta l4proto icmp accept");
        }
        if ((rule.Protocols & L3TransportProtocols.Icmpv6) != 0 && !v4Rule && options.HasIpv6)
        {
            AppendRule(sb, forwardTags, "forward",
                prefix + $"meta nfproto ipv6 ip6 saddr {options.LeaseOptions.Ipv6Pool!.ToString()} ip6 daddr {rule.Destination.ToString()} meta l4proto icmpv6 accept");
        }
        // A packet that exceeds the destination lease's accepted MTU is dropped by the shared QUIC-L3
        // server, which synthesizes an IPv4 Fragmentation Needed / IPv6 Packet Too Big error and injects it
        // back through the gateway TUN on the normal lease->egress path. When this rule does not already
        // allow the matching ICMP protocol, admit only that single PMTU error type/code and only for
        // conntrack-related state, so TCP/UDP-only rules do not block the signal and forged ICMP errors for
        // unrelated flows remain filtered by the mandatory drops and the conntrack state gate.
        if ((rule.Protocols & L3TransportProtocols.Icmp) == 0 && v4Rule && options.HasIpv4)
        {
            AppendRule(sb, forwardTags, "forward",
                prefix + $"meta nfproto ipv4 ip saddr {options.LeaseOptions.Ipv4Pool!.ToString()} ip daddr {rule.Destination.ToString()} meta l4proto icmp icmp type 3 icmp code 4 ct state related accept");
        }
        if ((rule.Protocols & L3TransportProtocols.Icmpv6) == 0 && !v4Rule && options.HasIpv6)
        {
            AppendRule(sb, forwardTags, "forward",
                prefix + $"meta nfproto ipv6 ip6 saddr {options.LeaseOptions.Ipv6Pool!.ToString()} ip6 daddr {rule.Destination.ToString()} meta l4proto icmpv6 icmpv6 type 2 icmpv6 code 0 ct state related accept");
        }
    }

    private static void AppendTransportRules(StringBuilder sb, List<string> forwardTags, L3LinuxGatewayOptions options, L3PolicyRule rule, string prefix, string protocol, bool v4Rule)
    {
        string ports = rule.Ports is { } range && !(range.From == 0 && range.To == ushort.MaxValue) ? " " + protocol + " dport " + FormatPorts(range) : string.Empty;
        if (v4Rule && options.HasIpv4)
        {
            AppendRule(sb, forwardTags, "forward",
                prefix + $"meta nfproto ipv4 ip saddr {options.LeaseOptions.Ipv4Pool!.ToString()} ip daddr {rule.Destination.ToString()} meta l4proto {protocol}{ports} accept");
        }
        if (!v4Rule && options.HasIpv6)
        {
            AppendRule(sb, forwardTags, "forward",
                prefix + $"meta nfproto ipv6 ip6 saddr {options.LeaseOptions.Ipv6Pool!.ToString()} ip6 daddr {rule.Destination.ToString()} meta l4proto {protocol}{ports} accept");
        }
    }

    private static void AppendRule(StringBuilder sb, List<string> tags, string chain, string body)
    {
        string tag = $"tsl3:v1:{chain}:{tags.Count:D3}";
        tags.Add(tag);
        sb.Append("    ").Append(body).Append(" comment \"").Append(tag).Append("\"\n");
    }

    private static string FormatPorts(L3PortRange range)
    {
        return range.From == range.To
            ? range.From.ToString(CultureInfo.InvariantCulture)
            : range.From.ToString(CultureInfo.InvariantCulture) + "-" + range.To.ToString(CultureInfo.InvariantCulture);
    }
}
