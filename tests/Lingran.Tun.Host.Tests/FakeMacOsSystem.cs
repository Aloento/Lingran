// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Documentation, loopback and private address fixtures for deterministic macOS route/address tests; no network probing or real hosts."
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Lingran.Tun.Platform;
using Lingran.SplitTun.Addressing;

namespace Lingran.Tun.Host.Tests;

internal sealed class FakeMacOsSystem : ICommandRunner
{
    public const string Iface = "utun4";
    public const string RoutePath = "/sbin/route";
    public const string IfconfigPath = "/sbin/ifconfig";
    public const string NetstatPath = "/usr/sbin/netstat";
    public const string PhysicalIface = "en0";
    public const string PhysicalGatewayV4 = "192.0.2.1";
    public const string PhysicalGatewayV6 = "fe80::1";

    public Dictionary<string, FakeInterface> Interfaces { get; } = new(StringComparer.Ordinal);
    public List<FakeRoute> Routes { get; } = [];
    public List<FakeCommand> Commands { get; } = [];
    public Func<string, IReadOnlyList<string>, CommandResult?>? Interceptor { get; set; }
    public string? NetstatOverrideV4 { get; set; }
    public string? NetstatOverrideV6 { get; set; }
    public bool FailNextMutation { get; set; }

    public FakeMacOsSystem()
    {
        Interfaces[Iface] = new FakeInterface(Iface, 1500, ["UP", "POINTOPOINT", "RUNNING", "MULTICAST"]);
        Routes.Add(new FakeRoute(IpPrefix.IPv4All, PhysicalGatewayV4, PhysicalIface, "UGScg"));
        Routes.Add(new FakeRoute(IpPrefix.Parse("127.0.0.0/8"), "link#1", "lo0", "UCS"));
        Routes.Add(new FakeRoute(IpPrefix.IPv6All, PhysicalGatewayV6 + "%" + PhysicalIface, PhysicalIface, "UGcg"));
        Routes.Add(new FakeRoute(IpPrefix.Parse("::1/128"), "::1", "lo0", "UHL"));
        Routes.Add(new FakeRoute(IpPrefix.Parse("fe80::/10"), "link#3", PhysicalIface, "UC"));
        Routes.Add(new FakeRoute(IpPrefix.Parse("ff00::/8"), "link#3", PhysicalIface, "UC"));
    }

    public async ValueTask<CommandResult> RunAsync(CommandRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await Task.Yield();
        string executable = request.ExecutablePath;
        string[] args = request.Arguments.ToArray();
        Commands.Add(new FakeCommand(executable, args));
        CommandResult? intercepted = Interceptor?.Invoke(executable, args);
        if (intercepted is not null)
            return intercepted;
        if (executable == IfconfigPath)
            return RunIfconfig(args);
        if (executable == RoutePath)
            return RunRoute(args);
        if (executable == NetstatPath)
            return RunNetstat(args);
        return Fail(2, $"unexpected executable '{executable}'");
    }

    public string[] MutationCommands()
    {
        return Commands
            .Where(static command => command.Executable is RoutePath or IfconfigPath)
            .Where(static command =>
                (command.Executable == RoutePath && command.Arguments.Length >= 2 && command.Arguments[1] is "add" or "delete" or "change")
                || (command.Executable == IfconfigPath && (command.Arguments.Length >= 3 || command.Arguments.Any(static argument => argument == "up"))))
            .Select(static command => command.Executable + " " + string.Join(" ", command.Arguments))
            .ToArray();
    }

    public string RouteSnapshotKey()
    {
        return string.Join("\n", Routes
            .OrderBy(static route => route.Prefix.IsIPv4 ? 4 : 6)
            .ThenBy(static route => route.Prefix.Network.GetAddressBytes().AsSpan().ToArray(), ByteArrayComparer.Instance)
            .ThenBy(static route => route.Prefix.PrefixLength)
            .ThenBy(static route => route.Interface, StringComparer.Ordinal)
            .ThenBy(static route => route.Gateway, StringComparer.Ordinal)
            .Select(static route => $"{route.Prefix}|{route.Gateway}|{route.Interface}|{route.Flags}"));
    }

    public string[] LocalMutationCommands()
    {
        return MutationCommands().Where(command => !command.Contains("route -n add", StringComparison.Ordinal) || true).ToArray();
    }

    private CommandResult RunIfconfig(string[] args)
    {
        if (args.Length == 0)
            return Fail(1, "ifconfig: missing interface");
        string ifaceName = args[0];
        if (!Interfaces.TryGetValue(ifaceName, out FakeInterface? iface))
            return Fail(1, $"ifconfig: interface {ifaceName} does not exist");
        if (args.Length == 1)
            return Ok(RenderIfconfig(iface));
        if (IsMutation(args))
        {
            if (FailNextMutation)
            {
                FailNextMutation = false;
                return Fail(1, "injected ifconfig mutation failure");
            }
        }
        if (args.Length >= 3 && args[1] == "mtu")
        {
            if (!int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out int mtu) || mtu is < 1 or > 65535)
                return Fail(1, "ifconfig: invalid mtu");
            iface.Mtu = mtu;
            if (args.Skip(3).Contains("up") && !iface.Flags.Contains("UP", StringComparer.Ordinal))
                iface.Flags.Add("UP");
            return Ok(string.Empty);
        }
        if (args.Length >= 4 && args[1] == "inet" && args[^1] == "delete")
        {
            string text = args[2];
            FakeAddress? existing = iface.Addresses.FirstOrDefault(address => address.Address.AddressFamily == AddressFamily.InterNetwork && address.Address.ToString() == text);
            if (existing is null)
                return Fail(1, $"ifconfig: no such inet address {text}");
            iface.Addresses.Remove(existing);
            return Ok(string.Empty);
        }
        if (args.Length >= 4 && args[1] == "inet6" && args[^1] == "delete")
        {
            string text = args[2];
            FakeAddress? existing = iface.Addresses.FirstOrDefault(address => address.Address.AddressFamily == AddressFamily.InterNetworkV6 && address.Address.ToString() == text);
            if (existing is null)
                return Fail(1, $"ifconfig: no such inet6 address {text}");
            iface.Addresses.Remove(existing);
            return Ok(string.Empty);
        }
        if (args.Length >= 5 && args[1] == "inet")
        {
            if (!IPAddress.TryParse(args[2], out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetwork)
                return Fail(1, "ifconfig: invalid inet address");
            if (iface.Addresses.Any(candidate => candidate.Address.Equals(address)))
                return Fail(1, "ifconfig: ioctl (SIOCAIFADDR): File exists");
            iface.Addresses.Add(new FakeAddress(address, 32));
            if (!iface.Flags.Contains("UP", StringComparer.Ordinal)) iface.Flags.Add("UP");
            return Ok(string.Empty);
        }
        if (args.Length >= 4 && args[1] == "inet6")
        {
            if (!IPAddress.TryParse(args[2], out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetworkV6)
                return Fail(1, "ifconfig: invalid inet6 address");
            int length = 128;
            for (int index = 3; index + 1 < args.Length; index++)
            {
                if (args[index] == "prefixlen" && int.TryParse(args[index + 1], out int parsed)) length = parsed;
            }
            if (iface.Addresses.Any(candidate => candidate.Address.Equals(address)))
                return Fail(1, "ifconfig: ioctl (SIOCAIFADDR_IN6): File exists");
            iface.Addresses.Add(new FakeAddress(address, length));
            if (!iface.Flags.Contains("UP", StringComparer.Ordinal)) iface.Flags.Add("UP");
            return Ok(string.Empty);
        }
        if (args.Length >= 2 && args[1] == "up")
        {
            if (!iface.Flags.Contains("UP", StringComparer.Ordinal)) iface.Flags.Add("UP");
            return Ok(string.Empty);
        }
        return Fail(1, "ifconfig: unsupported arguments in fake");
    }

    private CommandResult RunRoute(string[] args)
    {
        if (args.Length < 5 || args[0] != "-n" || args[1] is not ("add" or "delete"))
            return Fail(1, "route: unsupported arguments in fake");
        bool isAdd = args[1] == "add";
        if (isAdd && FailNextMutation)
        {
            FailNextMutation = false;
            return Fail(1, "injected route add failure");
        }
        int index = 2;
        bool v6 = false;
        while (index < args.Length && args[index] is "-inet" or "-inet6" or "-net" or "-host")
        {
            if (args[index] == "-inet6") v6 = true;
            index++;
        }
        if (index >= args.Length || !IpPrefix.TryParse(args[index], out IpPrefix prefix))
            return Fail(1, "route: bad destination");
        if ((prefix.IsIPv6 != v6) && args.Contains("-inet6"))
            return Fail(1, "route: family mismatch");
        index++;
        string? targetInterface = null;
        string? gateway = null;
        if (index + 1 < args.Length && args[index] == "-interface")
        {
            targetInterface = args[index + 1];
            index += 2;
        }
        else if (index < args.Length)
        {
            gateway = args[index];
            string clean = gateway.Split('%')[0];
            if (!IPAddress.TryParse(clean, out IPAddress? address) || address.AddressFamily != prefix.Family)
                return Fail(1, $"route: bad gateway '{gateway}'");
            targetInterface = gateway.Contains('%') ? gateway[(gateway.IndexOf('%') + 1)..] : PhysicalIface;
        }
        if (index + (gateway is null ? 2 : 1) != args.Length && !args.Skip(index).All(arg => arg.StartsWith('-') || arg.Contains('=')))
            return Fail(1, "route: extra arguments");
        if (isAdd)
        {
            if (Routes.Any(route => route.Prefix == prefix))
                return Fail(1, "route: File exists");
            if (targetInterface is null)
                return Fail(1, "route: missing target");
            string renderedGateway = gateway ?? LinkGateway(targetInterface);
            string flags = gateway is null ? "USc" : "UGSc";
            Routes.Add(new FakeRoute(prefix, renderedGateway, targetInterface, flags));
            return Ok(string.Empty);
        }
        FakeRoute? match = null;
        if (targetInterface is not null && gateway is null)
        {
            match = Routes.FirstOrDefault(route => route.Prefix == prefix && route.Interface == targetInterface
                && route.Gateway.StartsWith("link#", StringComparison.Ordinal));
        }
        else if (gateway is not null)
        {
            string clean = gateway.Split('%')[0];
            IPAddress.TryParse(clean, out IPAddress? gatewayAddress);
            match = Routes.FirstOrDefault(route => route.Prefix == prefix && route.Gateway.Split('%')[0] == clean
                && (route.Interface == targetInterface || gatewayAddress is null || !gatewayAddress.IsIPv6LinkLocal));
        }
        if (match is null)
            return Fail(1, "route: not in table");
        Routes.Remove(match);
        return Ok(string.Empty);
    }

    private CommandResult RunNetstat(string[] args)
    {
        if (args.Length != 3 || args[0] != "-rn" || args[1] != "-f" || args[2] is not ("inet" or "inet6"))
            return Fail(1, "netstat: unsupported arguments in fake");
        bool v4 = args[2] == "inet";
        if (v4 && NetstatOverrideV4 is not null) return Ok(NetstatOverrideV4);
        if (!v4 && NetstatOverrideV6 is not null) return Ok(NetstatOverrideV6);
        var builder = new System.Text.StringBuilder();
        builder.AppendLine("Routing tables");
        builder.AppendLine();
        builder.AppendLine(v4 ? "Internet:" : "Internet6:");
        builder.AppendLine("Destination        Gateway            Flags               Netif Expire");
        foreach (FakeRoute route in Routes.Where(route => route.Prefix.IsIPv4 == v4))
        {
            builder.Append(route.Prefix.PrefixLength == 0 ? "default" : route.Prefix.ToString());
            builder.Append("        ").Append(route.Gateway);
            builder.Append("        ").Append(route.Flags);
            builder.Append("        ").AppendLine(route.Interface);
        }
        return Ok(builder.ToString());
    }

    private static string RenderIfconfig(FakeInterface iface)
    {
        var builder = new System.Text.StringBuilder();
        builder.AppendLine($"{iface.Name}: flags=8051<{string.Join(',', iface.Flags)}> mtu {iface.Mtu}");
        foreach (FakeAddress address in iface.Addresses)
        {
            if (address.Address.AddressFamily == AddressFamily.InterNetwork)
            {
                uint mask = address.PrefixLength switch
                {
                    0 => 0u,
                    32 => 0xFFFFFFFFu,
                    _ => 0xFFFFFFFFu << (32 - address.PrefixLength),
                };
                builder.AppendLine($"\tinet {address.Address} --> {address.Address} netmask 0x{mask:x8}");
            }
            else
                builder.AppendLine($"\tinet6 {address.Address} prefixlen {address.PrefixLength} scopeid 0x4");
        }
        // Real utun interfaces receive an automatic link-local IPv6 address. It must never be treated as owned.
        builder.AppendLine($"\tinet6 fe80::abcd:1%{iface.Name} prefixlen 64 scopeid 0x4");
        return builder.ToString();
    }

    private static string LinkGateway(string iface) => iface switch
    {
        "lo0" => "link#1",
        "en0" => "link#3",
        Iface => "link#4",
        _ => "link#99",
    };

    private static bool IsMutation(string[] args)
    {
        if (args.Length <= 1) return false;
        return args[1] is "mtu" or "inet" or "inet6" or "up" or "down";
    }

    private static CommandResult Ok(string output) => new(0, output, string.Empty);
    private static CommandResult Fail(int exitCode, string error) => new(exitCode, string.Empty, error);

    internal sealed class FakeInterface
    {
        public FakeInterface(string name, int mtu, List<string> flags)
        {
            Name = name;
            Mtu = mtu;
            Flags = flags;
        }

        public string Name { get; }
        public int Mtu { get; set; }
        public List<string> Flags { get; }
        public List<FakeAddress> Addresses { get; } = [];
    }

    internal sealed record FakeAddress(IPAddress Address, int PrefixLength);

    internal sealed record FakeRoute(IpPrefix Prefix, string Gateway, string Interface, string Flags);

    internal sealed record FakeCommand(string Executable, string[] Arguments);

    private sealed class ByteArrayComparer : IComparer<byte[]>
    {
        public static readonly ByteArrayComparer Instance = new();
        public int Compare(byte[]? x, byte[]? y)
        {
            if (ReferenceEquals(x, y)) return 0;
            if (x is null) return -1;
            if (y is null) return 1;
            return x.AsSpan().SequenceCompareTo(y);
        }
    }
}