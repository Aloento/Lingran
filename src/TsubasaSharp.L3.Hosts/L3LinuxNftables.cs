using System.Globalization;
using System.Text;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Renders the owned nftables table for the Linux L3 gateway: TUN input guard, destination allowlist with
/// public-only destinations from L3PolicyTable, anti-spoof drop, conntrack return path, MSS clamping and
/// source NAT for the lease pool(s). No default route or global forwarding policy is modified.
/// </summary>
public static class L3LinuxNftables
{
    public static string BuildScript(L3LinuxGatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!options.HasIpv4 && !options.HasIpv6) throw new InvalidOperationException("At least one address family must be enabled.");
        var sb = new StringBuilder();
        string tun = options.TunName;
        string egress = options.EgressInterface;
        sb.Append("table inet ").Append(options.NftTableName).Append(" {\n");
        sb.Append("  chain input {\n");
        sb.Append("    type filter hook input priority 0; policy accept;\n");
        sb.Append("    iifname \"").Append(tun).Append("\" drop\n");
        sb.Append("  }\n");
        sb.Append("  chain forward {\n");
        sb.Append("    type filter hook forward priority 0; policy accept;\n");
        sb.Append("    iifname \"").Append(tun).Append("\" oifname \"").Append(tun).Append("\" drop\n");
        if (options.HasIpv4) sb.Append("    meta nfproto ipv4 iifname \"").Append(tun).Append("\" ct state invalid drop\n");
        if (options.HasIpv6) sb.Append("    meta nfproto ipv6 iifname \"").Append(tun).Append("\" ct state invalid drop\n");
        // MSS clamp both directions for SYN packets crossing the tunnel.
        if (options.HasIpv4)
        {
            sb.Append("    meta nfproto ipv4 iifname \"").Append(tun).Append("\" tcp flags syn tcp option maxseg size set 1460\n");
            sb.Append("    meta nfproto ipv4 oifname \"").Append(tun).Append("\" tcp flags syn tcp option maxseg size set 1460\n");
        }
        if (options.HasIpv6)
        {
            sb.Append("    meta nfproto ipv6 iifname \"").Append(tun).Append("\" tcp flags syn tcp option maxseg size set 1440\n");
            sb.Append("    meta nfproto ipv6 oifname \"").Append(tun).Append("\" tcp flags syn tcp option maxseg size set 1440\n");
        }
        foreach (L3PolicyRule rule in options.Policy.Rules)
        {
            AppendRule(sb, options, rule);
        }
        // Default deny for everything originating on the tunnel that was not explicitly accepted above.
        sb.Append("    iifname \"").Append(tun).Append("\" drop\n");
        // Only conntrack-established returns may enter the tunnel from outside.
        sb.Append("    iifname \"").Append(egress).Append("\" oifname \"").Append(tun).Append("\" ct state established,related accept\n");
        sb.Append("    oifname \"").Append(tun).Append("\" drop\n");
        sb.Append("  }\n");
        sb.Append("  chain postrouting {\n");
        sb.Append("    type nat hook postrouting priority 100; policy accept;\n");
        if (options.HasIpv4)
            sb.Append("    iifname \"").Append(tun).Append("\" oifname \"").Append(egress).Append("\" ip saddr ").Append(options.LeaseOptions.Ipv4Pool!.ToString()).Append(" masquerade\n");
        if (options.HasIpv6)
            sb.Append("    iifname \"").Append(tun).Append("\" oifname \"").Append(egress).Append("\" ip6 saddr ").Append(options.LeaseOptions.Ipv6Pool!.ToString()).Append(" masquerade\n");
        sb.Append("  }\n");
        sb.Append("}\n");
        return sb.ToString();
    }

    private static void AppendRule(StringBuilder sb, L3LinuxGatewayOptions options, L3PolicyRule rule)
    {
        string tun = options.TunName;
        string egress = options.EgressInterface;
        string prefix = "    iifname \"" + tun + "\" oifname \"" + egress + "\" ";
        // TCP and UDP rules may match either enabled family; ICMP rules are family-specific by construction.
        if ((rule.Protocols & L3TransportProtocols.Tcp) != 0) AppendTransportRules(sb, options, rule, prefix, "tcp");
        if ((rule.Protocols & L3TransportProtocols.Udp) != 0) AppendTransportRules(sb, options, rule, prefix, "udp");
        if ((rule.Protocols & L3TransportProtocols.Icmp) != 0 && options.HasIpv4)
            sb.Append(prefix).Append("meta nfproto ipv4 ip saddr ").Append(options.LeaseOptions.Ipv4Pool!.ToString()).Append(" ip daddr ").Append(rule.Destination.ToString()).Append(" meta l4proto icmp accept\n");
        if ((rule.Protocols & L3TransportProtocols.Icmpv6) != 0 && options.HasIpv6)
            sb.Append(prefix).Append("meta nfproto ipv6 ip6 saddr ").Append(options.LeaseOptions.Ipv6Pool!.ToString()).Append(" ip6 daddr ").Append(rule.Destination.ToString()).Append(" meta l4proto icmpv6 accept\n");
    }

    private static void AppendTransportRules(StringBuilder sb, L3LinuxGatewayOptions options, L3PolicyRule rule, string prefix, string protocol)
    {
        string ports = rule.Ports is { } range && !(range.From == 0 && range.To == ushort.MaxValue) ? " " + protocol + " dport " + FormatPorts(range) : string.Empty;
        bool v4Compatible = rule.Destination.Network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork;
        bool v6Compatible = rule.Destination.Network.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        if (v4Compatible && options.HasIpv4)
            sb.Append(prefix).Append("meta nfproto ipv4 ip saddr ").Append(options.LeaseOptions.Ipv4Pool!.ToString()).Append(" ip daddr ").Append(rule.Destination.ToString()).Append(" meta l4proto ").Append(protocol).Append(ports).Append(" accept\n");
        if (v6Compatible && options.HasIpv6)
            sb.Append(prefix).Append("meta nfproto ipv6 ip6 saddr ").Append(options.LeaseOptions.Ipv6Pool!.ToString()).Append(" ip6 daddr ").Append(rule.Destination.ToString()).Append(" meta l4proto ").Append(protocol).Append(ports).Append(" accept\n");
    }

    private static string FormatPorts(L3PortRange range)
    {
        return range.From == range.To
            ? range.From.ToString(CultureInfo.InvariantCulture)
            : range.From.ToString(CultureInfo.InvariantCulture) + "-" + range.To.ToString(CultureInfo.InvariantCulture);
    }
}