using System.Globalization;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.KernelGateway;

namespace TsubasaSharp.KernelGateway;

public sealed record KernelGatewaySysctlChange(string Name, string PreviousValue, string AppliedValue)
{
    public bool Changed => !string.Equals(PreviousValue, AppliedValue, StringComparison.Ordinal);
}

public sealed record KernelGatewayRuleSpec(AddressFamily Family, string Destination, int Priority, int RouteTable);
public sealed record KernelGatewayRouteSpec(AddressFamily Family, string Destination, int RouteTable);
/// <summary>One owned iptables filter-FORWARD compatibility rule for TUN ingress (in) or egress (out).</summary>
public sealed record KernelGatewayFirewallRuleSpec(AddressFamily Family, string InterfaceName, string Direction);

/// <summary>Everything the runtime needs to install, journal, and later remove one gateway instance.</summary>
public sealed record KernelGatewayPlan(
    string InterfaceName,
    string NftTableName,
    string OwnershipMarker,
    int RouteTable,
    int RulePriority,
    bool UdpFullCone,
    bool EnableIpv6,
    IReadOnlyList<KernelGatewayRuleSpec> Rules,
    IReadOnlyList<KernelGatewayRouteSpec> Routes,
    IReadOnlyList<KernelGatewaySysctlChange> Sysctls,
    IReadOnlyList<KernelGatewayFirewallRuleSpec> FirewallRules,
    string NftScript);

/// <summary>Pure Linux kernel gateway planners. No method here touches the host.</summary>
public static class KernelGatewayPlanner
{
    public const string NftTablePrefix = "tsubasa_gw_";
    public const string OwnershipMarkerPrefix = "tsubasa-gateway:";
    public const string Ipv4ForwardSysctl = "net.ipv4.ip_forward";
    public const string Ipv6ForwardSysctl = "net.ipv6.conf.all.forwarding";
    public const string FullConeUdpTimeout = "2h";

    public static string GetNftTableName(string interfaceName)
    {
        if (!KernelGatewaySettings.IsValidInterfaceName(interfaceName))
            throw new ArgumentException("Invalid kernel gateway interface name.", nameof(interfaceName));
        var builder = new StringBuilder(NftTablePrefix);
        foreach (char c in interfaceName.ToLowerInvariant())
            builder.Append(char.IsAsciiLetterOrDigit(c) ? c : '_');
        return builder.ToString();
    }

    public static string GetOwnershipMarker(string tableName)
    {
        ArgumentException.ThrowIfNullOrEmpty(tableName);
        return OwnershipMarkerPrefix + tableName;
    }

    public static IReadOnlyList<KernelGatewaySysctlChange> PlanSysctls(KernelGatewayNetworks networks, string ipv4Forwarding, string? ipv6Forwarding)
    {
        ArgumentNullException.ThrowIfNull(networks);
        var changes = new List<KernelGatewaySysctlChange>(2);
        string ipv4 = RequireBinarySysctl(Ipv4ForwardSysctl, ipv4Forwarding);
        changes.Add(new KernelGatewaySysctlChange(Ipv4ForwardSysctl, ipv4, "1"));
        if (networks.EnableIpv6)
        {
            if (ipv6Forwarding is null)
                throw new KernelGatewayException($"Cannot plan kernel gateway: sysctl {Ipv6ForwardSysctl} is unavailable.");
            string ipv6 = RequireBinarySysctl(Ipv6ForwardSysctl, ipv6Forwarding);
            changes.Add(new KernelGatewaySysctlChange(Ipv6ForwardSysctl, ipv6, "1"));
        }
        return changes;
    }

    private static string RequireBinarySysctl(string name, string value)
    {
        string trimmed = value.Trim();
        if (trimmed is not ("0" or "1"))
            throw new KernelGatewayException($"Cannot plan kernel gateway: sysctl {name} has unsupported value '{value}' (expected 0 or 1).");
        return trimmed;
    }

    public static KernelGatewayPlan Plan(KernelGatewaySettings settings, KernelGatewayNetworks networks, IReadOnlyList<KernelGatewaySysctlChange> sysctls)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(networks);
        ArgumentNullException.ThrowIfNull(sysctls);
        settings.Validate();
        networks.Validate();

        List<KernelGatewayCidr> clients4 = EnabledCidrs(networks.ClientNetworks, AddressFamily.InterNetwork, networks.EnableIpv6);
        List<KernelGatewayCidr> clients6 = EnabledCidrs(networks.ClientNetworks, AddressFamily.InterNetworkV6, networks.EnableIpv6);
        List<KernelGatewayCidr> allowed4 = EnabledCidrs(networks.AllowedNetworks, AddressFamily.InterNetwork, networks.EnableIpv6);
        List<KernelGatewayCidr> allowed6 = EnabledCidrs(networks.AllowedNetworks, AddressFamily.InterNetworkV6, networks.EnableIpv6);

        var rules = new List<KernelGatewayRuleSpec>();
        var routes = new List<KernelGatewayRouteSpec>();
        foreach (KernelGatewayCidr cidr in clients4.Concat(clients6))
        {
            rules.Add(new KernelGatewayRuleSpec(cidr.AddressFamily, cidr.ToString(), settings.RulePriority, settings.RouteTable));
            routes.Add(new KernelGatewayRouteSpec(cidr.AddressFamily, cidr.ToString(), settings.RouteTable));
        }
        var firewallRules = new List<KernelGatewayFirewallRuleSpec>();
        if (clients4.Count > 0)
        {
            firewallRules.Add(new KernelGatewayFirewallRuleSpec(AddressFamily.InterNetwork, settings.InterfaceName, "in"));
            firewallRules.Add(new KernelGatewayFirewallRuleSpec(AddressFamily.InterNetwork, settings.InterfaceName, "out"));
        }
        if (clients6.Count > 0)
        {
            firewallRules.Add(new KernelGatewayFirewallRuleSpec(AddressFamily.InterNetworkV6, settings.InterfaceName, "in"));
            firewallRules.Add(new KernelGatewayFirewallRuleSpec(AddressFamily.InterNetworkV6, settings.InterfaceName, "out"));
        }

        string table = GetNftTableName(settings.InterfaceName);
        string marker = GetOwnershipMarker(table);
        bool fullCone = settings.UdpFullCone && clients4.Count > 0;
        string script = BuildNftScript(settings.InterfaceName, table, marker, networks, clients4, clients6, allowed4, allowed6, fullCone);
        return new KernelGatewayPlan(settings.InterfaceName, table, marker, settings.RouteTable, settings.RulePriority,
            fullCone, networks.EnableIpv6, rules, routes, sysctls, firewallRules, script);
    }

    private static List<KernelGatewayCidr> EnabledCidrs(IReadOnlyList<KernelGatewayCidr> networks, AddressFamily family, bool enableIpv6)
    {
        var result = new List<KernelGatewayCidr>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (KernelGatewayCidr cidr in networks)
        {
            if (cidr.AddressFamily != family) continue;
            if (family == AddressFamily.InterNetworkV6 && !enableIpv6) continue;
            string text = cidr.ToString();
            if (seen.Add(text)) result.Add(cidr);
        }
        return result;
    }

    private static string FormatSet(IEnumerable<KernelGatewayCidr> cidrs) => "{ " + string.Join(", ", cidrs.Select(cidr => cidr.ToString())) + " }";

    private static void AppendLine(StringBuilder builder, string line) => builder.Append(line).Append('\n');

    private static string BuildNftScript(string interfaceName, string table, string marker, KernelGatewayNetworks networks,
        List<KernelGatewayCidr> clients4, List<KernelGatewayCidr> clients6, List<KernelGatewayCidr> allowed4, List<KernelGatewayCidr> allowed6, bool fullCone)
    {
        string iface = interfaceName;
        var builder = new StringBuilder();
        AppendLine(builder, $"table inet {table} {{");
        if (fullCone)
        {
            AppendLine(builder, "  map udp_fullcone {");
            AppendLine(builder, "    type inet_service : ipv4_addr . inet_service;");
            AppendLine(builder, "    flags dynamic;");
            AppendLine(builder, $"    timeout {FullConeUdpTimeout};");
            AppendLine(builder, "  }");
        }
        AppendLine(builder, "  chain guard_input {");
        AppendLine(builder, "    type filter hook input priority filter; policy accept;");
        AppendLine(builder, $"    iifname \"{iface}\" counter drop comment \"{marker}\"");
        AppendLine(builder, "  }");
        AppendLine(builder, "  chain forward {");
        AppendLine(builder, "    type filter hook forward priority filter; policy accept;");
        AppendLine(builder, $"    iifname \"{iface}\" goto forward_in");
        AppendLine(builder, $"    oifname \"{iface}\" goto return_in");
        AppendLine(builder, "  }");
        AppendLine(builder, "  chain forward_in {");
        // Replies to policy-accepted flows and to full-cone DNAT mappings leave from the client side;
        // allow established return traffic even when its remote network is not in allowedNetworks.
        AppendLine(builder, "    ct state established,related accept");
        if (!networks.ClientToClient)
        {
            if (clients4.Count > 0)
                AppendLine(builder, $"    ip saddr {FormatSet(clients4)} ip daddr {FormatSet(clients4)} drop");
            if (clients6.Count > 0)
                AppendLine(builder, $"    ip6 saddr {FormatSet(clients6)} ip6 daddr {FormatSet(clients6)} drop");
        }
        if (clients4.Count > 0)
        {
            string destinations = networks.ClientToClient ? FormatSet(allowed4.Concat(clients4).DistinctBy(c => c.ToString())) : FormatSet(allowed4);
            if (allowed4.Count > 0 || networks.ClientToClient)
                AppendLine(builder, $"    ip saddr {FormatSet(clients4)} ip daddr {destinations} accept");
        }
        if (clients6.Count > 0)
        {
            string destinations = networks.ClientToClient ? FormatSet(allowed6.Concat(clients6).DistinctBy(c => c.ToString())) : FormatSet(allowed6);
            if (allowed6.Count > 0 || networks.ClientToClient)
                AppendLine(builder, $"    ip6 saddr {FormatSet(clients6)} ip6 daddr {destinations} accept");
        }
        AppendLine(builder, "    drop");
        AppendLine(builder, "  }");
        AppendLine(builder, "  chain return_in {");
        if (clients4.Count > 0) AppendLine(builder, $"    ip daddr {FormatSet(clients4)} accept");
        if (clients6.Count > 0) AppendLine(builder, $"    ip6 daddr {FormatSet(clients6)} accept");
        AppendLine(builder, "    drop");
        AppendLine(builder, "  }");
        AppendLine(builder, "  chain postrouting {");
        AppendLine(builder, "    type nat hook postrouting priority srcnat; policy accept;");
        if (clients4.Count > 0)
            AppendLine(builder, $"    ip saddr {FormatSet(clients4)} oifname != \"{iface}\" oifname != \"lo\" masquerade");
        if (clients6.Count > 0)
            AppendLine(builder, $"    ip6 saddr {FormatSet(clients6)} oifname != \"{iface}\" oifname != \"lo\" masquerade");
        AppendLine(builder, "  }");
        if (fullCone)
        {
            AppendLine(builder, "  chain fullcone_dnat {");
            AppendLine(builder, "    type nat hook prerouting priority dstnat; policy accept;");
            AppendLine(builder, "    fib daddr type local dnat ip to udp dport map @udp_fullcone");
            AppendLine(builder, "  }");
            AppendLine(builder, "  chain fullcone_learn {");
            AppendLine(builder, "    type filter hook postrouting priority srcnat + 1; policy accept;");
            AppendLine(builder, $"    oifname \"{iface}\" return");
            AppendLine(builder, "    oifname \"lo\" return");
            AppendLine(builder, $"    meta l4proto udp ct direction original ct original ip saddr {FormatSet(clients4)} update @udp_fullcone {{ udp sport : ct original ip saddr . ct original proto-src }}");
            AppendLine(builder, "  }");
        }
        AppendLine(builder, "}");
        return builder.ToString();
    }

    private static List<string> Prefix(AddressFamily family) => family == AddressFamily.InterNetworkV6
        ? new List<string> { "-6" }
        : family == AddressFamily.InterNetwork ? new List<string>() : throw new ArgumentOutOfRangeException(nameof(family));

    public static IReadOnlyList<string> BuildLinkUpArgs(string interfaceName)
    {
        if (!KernelGatewaySettings.IsValidInterfaceName(interfaceName)) throw new ArgumentException("Invalid interface name.", nameof(interfaceName));
        return ["link", "set", "dev", interfaceName, "up"];
    }

    public static IReadOnlyList<string> BuildRouteAddArgs(KernelGatewayRouteSpec route, string interfaceName)
    {
        ArgumentNullException.ThrowIfNull(route);
        if (!KernelGatewaySettings.IsValidInterfaceName(interfaceName)) throw new ArgumentException("Invalid interface name.", nameof(interfaceName));
        List<string> args = Prefix(route.Family);
        args.AddRange(["route", "add", route.Destination, "dev", interfaceName, "table", route.RouteTable.ToString(CultureInfo.InvariantCulture)]);
        return args;
    }

    public static IReadOnlyList<string> BuildRouteFlushArgs(AddressFamily family, int table)
    {
        List<string> args = Prefix(family);
        args.AddRange(["route", "flush", "table", table.ToString(CultureInfo.InvariantCulture)]);
        return args;
    }

    public static IReadOnlyList<string> BuildRouteShowArgs(AddressFamily family, int table)
    {
        List<string> args = Prefix(family);
        args.AddRange(["-j", "route", "show", "table", table.ToString(CultureInfo.InvariantCulture)]);
        return args;
    }

    public static IReadOnlyList<string> BuildRuleAddArgs(KernelGatewayRuleSpec rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        List<string> args = Prefix(rule.Family);
        args.AddRange(["rule", "add", "priority", rule.Priority.ToString(CultureInfo.InvariantCulture), "to", rule.Destination, "lookup", rule.RouteTable.ToString(CultureInfo.InvariantCulture)]);
        return args;
    }

    public static IReadOnlyList<string> BuildRuleDeleteArgs(KernelGatewayRuleSpec rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        List<string> args = Prefix(rule.Family);
        args.AddRange(["rule", "del", "priority", rule.Priority.ToString(CultureInfo.InvariantCulture), "to", rule.Destination, "lookup", rule.RouteTable.ToString(CultureInfo.InvariantCulture)]);
        return args;
    }

    public static IReadOnlyList<string> BuildRuleShowArgs(AddressFamily family)
    {
        List<string> args = Prefix(family);
        args.AddRange(["-j", "rule", "show"]);
        return args;
    }

    public static string GetFirewallExecutable(AddressFamily family) => family switch
    {
        AddressFamily.InterNetwork => "iptables",
        AddressFamily.InterNetworkV6 => "ip6tables",
        _ => throw new ArgumentOutOfRangeException(nameof(family)),
    };

    /// <summary>Rules only ever match the gateway TUN and carry our unique comment; host policy and other rules are untouched.</summary>
    public static IReadOnlyList<string> BuildFirewallRuleArgs(KernelGatewayFirewallRuleSpec rule, string ownershipMarker, bool delete = false, bool check = false)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (!KernelGatewaySettings.IsValidInterfaceName(rule.InterfaceName))
            throw new ArgumentException("Invalid interface name.", nameof(rule));
        if (delete && check) throw new ArgumentException("delete and check are mutually exclusive.");
        if (rule.Direction is not ("in" or "out")) throw new ArgumentException("Firewall rule direction must be 'in' or 'out'.", nameof(rule));
        if (string.IsNullOrWhiteSpace(ownershipMarker) || ownershipMarker.Length > 200)
            throw new ArgumentException("Ownership marker is invalid.", nameof(ownershipMarker));
        var args = new List<string> { "-w", check ? "-C" : delete ? "-D" : "-I", "FORWARD" };
        // A rule number is valid only for insert. Check/delete bind the exact specification
        // (TUN interface, our unique comment, ACCEPT), never a rule number.
        if (!check && !delete) args.Add("1");
        args.Add(rule.Direction == "in" ? "-i" : "-o");
        args.Add(rule.InterfaceName);
        args.Add("-m"); args.Add("comment"); args.Add("--comment"); args.Add(ownershipMarker);
        args.Add("-j"); args.Add("ACCEPT");
        return args;
    }
}
