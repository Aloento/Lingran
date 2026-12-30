using System.Collections.Immutable;
using System.Globalization;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.Tun.Platform;

namespace TsubasaSharp.Tun.Tests;

/// <summary>An in-memory interpreter for the small Linux iproute2 command surface the adapter is permitted to use.
/// It never starts a process and changes only fields owned by this test double.</summary>
internal sealed class FakeLinuxIpRunner : ICommandRunner
{
    private const string KernelIpv6LinkLocalPrefix = "fe80::/64";
    private readonly object _gate = new();
    private readonly Dictionary<(int Family, int Table, string Prefix), string> _routes = new();
    private readonly HashSet<(int Family, int Table)> _allocatedTables = new();
    private readonly Dictionary<int, List<(int Priority, string Body)>> _rules = new();
    private readonly List<string> _mainRoutesV4 = new() { "default via 192.0.2.1 dev eth0" };
    private readonly List<string> _mainRoutesV6 = new() { "default via 2001:db8:ffff::1 dev eth0" };
    private readonly List<CommandRequest> _requests = new();
    private readonly List<string> _v4Addresses = new();
    private readonly List<string> _v6Addresses = new();

    public FakeLinuxIpRunner()
    {
        _rules[4] = [
            (0, "from all lookup local"),
            (32766, "from all lookup main"),
            (32767, "from all lookup default"),
        ];
        _rules[6] = [
            (0, "from all lookup local"),
            (32766, "from all lookup main"),
            (32767, "from all lookup default"),
        ];
    }

    public string InterfaceName { get; set; } = "ts-tun0";
    public bool LinkExists { get; set; } = true;
    public bool IsTunLink { get; set; } = true;
    public int LinkMtu { get; set; } = 1400;
    public bool IsUp { get; set; }
    /// <summary>When true, bringing the link up creates the kernel's IPv6 link-local prefix and taking it down removes it, as Linux does for a TUN link with IPv6 enabled.</summary>
    public bool AutoAssignIpv6LinkLocalOnLinkUp { get; set; }
    public Func<CommandRequest, CommandResult?>? Interceptor { get; set; }

    public IReadOnlyList<CommandRequest> Requests
    {
        get { lock (_gate) return _requests.ToArray(); }
    }

    public string[] Addresses(int family)
    {
        lock (_gate) return (family == 4 ? _v4Addresses : _v6Addresses).ToArray();
    }

    public string[] DedicatedRouteLines(int family, int table)
    {
        lock (_gate)
            return _routes.Where(route => route.Key.Family == family && route.Key.Table == table)
                .OrderBy(route => route.Key.Prefix, StringComparer.Ordinal)
                .Select(route => $"{FormatKernelRoutePrefix(route.Key.Prefix)} dev {route.Value} table {table}")
                .ToArray();
    }

    public (int Priority, string Body)[] Rules(int family)
    {
        lock (_gate) return _rules[family].ToArray();
    }

    public void AddMainRoute(int family, string line)
    {
        lock (_gate) (family == 4 ? _mainRoutesV4 : _mainRoutesV6).Add(line);
    }

    public void AddAddress(int family, string prefix)
    {
        lock (_gate) (family == 4 ? _v4Addresses : _v6Addresses).Add(IpPrefix.Parse(prefix).ToString());
    }

    public void AddRule(int family, int priority, string body)
    {
        lock (_gate) _rules[family].Add((priority, body));
    }

    public void AddRoute(int family, int table, string prefix, string iface)
    {
        lock (_gate)
        {
            _allocatedTables.Add((family, table));
            _routes[(family, table, IpPrefix.Parse(prefix).ToString())] = iface;
        }
    }

    public bool IsRouteTableAllocated(int family, int table)
    {
        lock (_gate) return _allocatedTables.Contains((family, table));
    }

    public ValueTask<CommandResult> RunAsync(CommandRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            _requests.Add(request);
            CommandResult? intercepted = Interceptor?.Invoke(request);
            if (intercepted is not null) return ValueTask.FromResult(intercepted);
            return ValueTask.FromResult(Execute(request.Arguments));
        }
    }

    private CommandResult Execute(ImmutableArray<string> arguments)
    {
        List<string> args = arguments.ToList();
        int family = 0;
        if (args.Count > 0 && args[0] is "-4" or "-6")
        {
            family = args[0][1] - '0';
            args.RemoveAt(0);
        }
        if (args.Count > 0 && args[0] == "-d") args.RemoveAt(0);
        if (args.Count > 0 && args[0] == "-o") args.RemoveAt(0);
        if (args.Count == 0) return Error("unsupported ip arguments");
        return args[0] switch
        {
            "link" => ExecuteLink(args),
            "addr" => ExecuteAddress(family, args),
            "route" => ExecuteRoute(family, args),
            "rule" => ExecuteRule(family, args),
            _ => Error($"unsupported ip object {args[0]}"),
        };
    }

    private CommandResult ExecuteLink(List<string> args)
    {
        if (args.Count >= 4 && args[1] == "show" && args[2] == "dev")
        {
            string name = args[3];
            if (!LinkExists || !string.Equals(name, InterfaceName, StringComparison.Ordinal)) return Error($"Device \"{name}\" does not exist.");
            string flags = IsUp ? "<POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP>" : "<POINTOPOINT,MULTICAST,NOARP>";
            string kind = IsTunLink ? "tun type tun pi off vnet_hdr off persist off" : "dummy type dummy";
            return Ok($"17: {name}: {flags} mtu {LinkMtu} qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 500 link/none\n    {kind}");
        }
        if (args.Count >= 5 && args[1] == "set" && args[2] == "dev")
        {
            string name = args[3];
            if (!LinkExists || !string.Equals(name, InterfaceName, StringComparison.Ordinal)) return Error($"Cannot find device \"{name}\".");
            if (args[4] == "mtu" && args.Count >= 6 && int.TryParse(args[5], NumberStyles.None, CultureInfo.InvariantCulture, out int mtu)) LinkMtu = mtu;
            else if (args[4] == "up")
            {
                bool wasUp = IsUp;
                IsUp = true;
                if (!wasUp && AutoAssignIpv6LinkLocalOnLinkUp && !_v6Addresses.Contains(KernelIpv6LinkLocalPrefix, StringComparer.Ordinal))
                {
                    _v6Addresses.Add(KernelIpv6LinkLocalPrefix);
                }
            }
            else if (args[4] == "down")
            {
                IsUp = false;
                if (AutoAssignIpv6LinkLocalOnLinkUp)
                {
                    _v6Addresses.Remove(KernelIpv6LinkLocalPrefix);
                }
            }
            else return Error("unsupported link set arguments");
            return Ok("");
        }
        return Error("unsupported link command");
    }

    private CommandResult ExecuteAddress(int family, List<string> args)
    {
        if (family is not (4 or 6)) return Error("address command requires an address family");
        List<string> addresses = family == 4 ? _v4Addresses : _v6Addresses;
        if (args.Count >= 4 && args[1] == "show" && args[2] == "dev")
        {
            if (!LinkExists) return Error("Device does not exist.");
            IEnumerable<string> lines = addresses.Select(prefix => family == 4
                ? $"2: {InterfaceName}    inet {prefix} scope global {InterfaceName}"
                : IsIpv6LinkLocal(prefix)
                    ? $"2: {InterfaceName}    inet6 {prefix} scope link"
                    : $"2: {InterfaceName}    inet6 {prefix} scope global");
            return Ok(string.Join("\n", lines));
        }
        if (args.Count >= 5 && (args[1] == "replace" || args[1] == "del") && args[3] == "dev")
        {
            if (!LinkExists) return Error("Device does not exist.");
            string canonical = IpPrefix.Parse(args[2]).ToString();
            if (args[1] == "replace")
            {
                if (!addresses.Contains(canonical, StringComparer.Ordinal)) addresses.Add(canonical);
                return Ok("");
            }
            if (!addresses.Remove(canonical)) return Error($"Cannot assign requested address {canonical}");
            return Ok("");
        }
        return Error("unsupported address command");
    }

    private CommandResult ExecuteRoute(int family, List<string> args)
    {
        if (family is not (4 or 6)) return Error("route command requires an address family");
        if (args.Count >= 4 && args[1] == "show" && args[2] == "table")
        {
            if (args[3] == "main") return Ok(string.Join("\n", family == 4 ? _mainRoutesV4 : _mainRoutesV6));
            if (!int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out int table)) return Error("invalid table");
            // Like Linux, a table that was never allocated in this namespace reports the exact missing-FIB
            // diagnostic; once allocated (first route replace) it stays allocated after the last route deletion.
            if (!_allocatedTables.Contains((family, table)) && !_routes.Keys.Any(key => key.Family == family && key.Table == table))
                return Error($"Error: ipv{family}: FIB table does not exist.\nDump terminated");
            IEnumerable<string> lines = _routes.Where(route => route.Key.Family == family && route.Key.Table == table)
                .OrderBy(route => route.Key.Prefix, StringComparer.Ordinal)
                .Select(route => $"{FormatKernelRoutePrefix(route.Key.Prefix)} dev {route.Value} table {table}");
            return Ok(string.Join("\n", lines));
        }
        if (args.Count >= 7 && (args[1] == "replace" || args[1] == "del") && args[3] == "dev" && args[5] == "table")
        {
            if (!int.TryParse(args[6], NumberStyles.None, CultureInfo.InvariantCulture, out int table)) return Error("invalid table");
            if (!LinkExists) return Error("Device does not exist.");
            string prefix = IpPrefix.Parse(args[2]).ToString();
            string iface = args[4];
            var key = (family, table, prefix);
            if (args[1] == "replace") { _allocatedTables.Add((family, table)); _routes[key] = iface; return Ok(""); }
            if (!_routes.TryGetValue(key, out string? current) || current != iface) return Error("No such process");
            _routes.Remove(key);
            return Ok("");
        }
        return Error("unsupported route command");
    }

    private CommandResult ExecuteRule(int family, List<string> args)
    {
        if (family is not (4 or 6)) return Error("rule command requires an address family");
        List<(int Priority, string Body)> rules = _rules[family];
        if (args.Count >= 2 && args[1] == "show")
        {
            return Ok(string.Join("\n", rules.OrderBy(rule => rule.Priority).Select(rule => $"{rule.Priority}: {rule.Body}")));
        }
        if (args.Count >= 5 && args[1] == "add" && args[2] == "priority" && int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out int priority))
        {
            string? selector = null;
            int cursor = 4;
            if (cursor < args.Count && args[cursor] == "to")
            {
                if (cursor + 1 >= args.Count) return Error("missing selector");
                selector = IpPrefix.Parse(args[cursor + 1]).ToString();
                cursor += 2;
            }
            if (cursor + 1 >= args.Count || args[cursor] != "lookup") return Error("missing lookup target");
            string target = args[cursor + 1];
            string body = FormatKernelRuleBody(selector, target);
            rules.Add((priority, body));
            return Ok("");
        }
        if (args.Count >= 4 && args[1] == "del" && args[2] == "priority" && int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out int deletedPriority))
        {
            rules.RemoveAll(rule => rule.Priority == deletedPriority);
            return Ok("");
        }
        return Error("unsupported rule command");
    }

    private static CommandResult Ok(string output) => new(0, output, "");
    private static CommandResult Error(string error) => new(2, "", error);

    private static bool IsIpv6LinkLocal(string prefix)
        => IpPrefix.TryParse(prefix, out IpPrefix parsed) && parsed.IsIPv6 && parsed.Network.IsIPv6LinkLocal;

    // Match iproute2's display normalization: host routes omit /32 or /128, and the default
    // prefix 0.0.0.0/0 or ::/0 prints as 'default'.
    private static string FormatKernelRoutePrefix(string prefix)
    {
        if (prefix is "0.0.0.0/0" or "::/0") return "default";
        return IpPrefix.TryParse(prefix, out IpPrefix parsed) && parsed.HostBitLength == 0
            ? parsed.Network.ToString()
            : prefix;
    }

    // ip rule show prints host selectors without /32 or /128 and omits 'to' for an all-address
    // selector, while `ip rule add` accepts CIDR syntax.
    private static string FormatKernelRuleBody(string? selector, string target)
    {
        if (selector is null) return $"from all lookup {target}";
        IpPrefix parsed = IpPrefix.Parse(selector);
        if (parsed.PrefixLength == 0) return $"from all lookup {target}";
        string selectorText = parsed.HostBitLength == 0 ? parsed.Network.ToString() : parsed.ToString();
        return $"from all to {selectorText} lookup {target}";
    }
}
