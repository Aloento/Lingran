using System.Net;
using System.Net.Sockets;
using TsubasaSharp.KernelGateway;

namespace TsubasaSharp.KernelGateway;

/// <summary>Server gateway selection requested by configuration or the command line.</summary>
public enum KernelGatewayMode
{
    Userspace,
    Kernel,
    Auto,
}

/// <summary>The forwarding backend actually selected for a running gateway.</summary>
public enum KernelGatewayBackend
{
    Userspace,
    Kernel,
}

public static class KernelGatewayModes
{
    public static bool TryParse(string? text, out KernelGatewayMode mode)
    {
        switch (text?.Trim().ToLowerInvariant())
        {
            case "userspace": mode = KernelGatewayMode.Userspace; return true;
            case "kernel": mode = KernelGatewayMode.Kernel; return true;
            case "auto": mode = KernelGatewayMode.Auto; return true;
            default: mode = KernelGatewayMode.Userspace; return false;
        }
    }

    public static string Format(KernelGatewayMode mode) => mode switch
    {
        KernelGatewayMode.Userspace => "userspace",
        KernelGatewayMode.Kernel => "kernel",
        KernelGatewayMode.Auto => "auto",
        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
    };
}

/// <summary>Host-side settings for the Linux kernel gateway backend.</summary>
public sealed record KernelGatewaySettings
{
    public const string DefaultInterfaceName = "tsubasa0";
    public const int DefaultRouteTable = 65000;
    public const int DefaultRulePriority = 100;
    public const string DefaultJournalPath = "/var/lib/tsubasa-sharp/kernel-gateway.journal.json";

    public string InterfaceName { get; init; } = DefaultInterfaceName;
    public int RouteTable { get; init; } = DefaultRouteTable;
    public int RulePriority { get; init; } = DefaultRulePriority;
    public string JournalPath { get; init; } = DefaultJournalPath;
    public bool UdpFullCone { get; init; }

    public static bool IsValidInterfaceName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 15) return false;
        if (!char.IsAsciiLetterOrDigit(name[0])) return false;
        for (int i = 1; i < name.Length; i++)
        {
            char c = name[i];
            if (!char.IsAsciiLetterOrDigit(c) && c != '_' && c != '-' && c != '.') return false;
        }
        return true;
    }

    public static bool IsValidRouteTable(int table) => table is >= 1 and <= 2_000_000_000 && table is not (253 or 254 or 255);
    public static bool IsValidRulePriority(int priority) => priority is >= 1 and <= 32765;

    public void Validate()
    {
        if (!IsValidInterfaceName(InterfaceName))
            throw new ArgumentException("interfaceName must be 1-15 ASCII letters, digits, '.', '_' or '-', and start with a letter or digit.", nameof(InterfaceName));
        if (!IsValidRouteTable(RouteTable))
            throw new ArgumentException("routeTable must be in 1..2000000000 and must not be 253, 254, or 255.", nameof(RouteTable));
        if (!IsValidRulePriority(RulePriority))
            throw new ArgumentException("rulePriority must be in 1..32765.", nameof(RulePriority));
        if (string.IsNullOrWhiteSpace(JournalPath) || JournalPath.Length > 1024)
            throw new ArgumentException("journalPath must be a non-empty path of at most 1024 characters.", nameof(JournalPath));
        foreach (char c in JournalPath)
            if (char.IsControl(c)) throw new ArgumentException("journalPath must not contain control characters.", nameof(JournalPath));
    }
}

/// <summary>Validated policy inputs used by the kernel gateway planner and runtime.</summary>
public sealed record KernelGatewayNetworks
{
    private static readonly KernelGatewayCidr[] AlwaysBlocked =
    [
        KernelGatewayCidr.Parse("127.0.0.0/8"),
        KernelGatewayCidr.Parse("169.254.0.0/16"),
        KernelGatewayCidr.Parse("0.0.0.0/8"),
        KernelGatewayCidr.Parse("240.0.0.0/4"),
        KernelGatewayCidr.Parse("::1/128"),
        KernelGatewayCidr.Parse("fe80::/10"),
        KernelGatewayCidr.Parse("ff00::/8"),
    ];

    public required IReadOnlyList<KernelGatewayCidr> AllowedNetworks { get; init; }
    public required IReadOnlyList<KernelGatewayCidr> ClientNetworks { get; init; }
    public required IReadOnlyList<IPAddress> LocalAddresses { get; init; }
    public required bool EnableIpv6 { get; init; }
    public required bool ClientToClient { get; init; }

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(AllowedNetworks);
        ArgumentNullException.ThrowIfNull(ClientNetworks);
        ArgumentNullException.ThrowIfNull(LocalAddresses);
        if (AllowedNetworks.Count == 0) throw new ArgumentException("At least one allowed network is required.", nameof(AllowedNetworks));
        if (ClientNetworks.Count == 0) throw new ArgumentException("At least one client network is required.", nameof(ClientNetworks));
        foreach (KernelGatewayCidr? cidr in AllowedNetworks.Concat(ClientNetworks))
        {
            if (cidr is null) throw new ArgumentException("Network lists must not contain null entries.");
            if (cidr.PrefixLength < 0 || cidr.PrefixLength > (cidr.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
                throw new ArgumentException("A network prefix length is out of range.");
        }
        foreach (IPAddress address in LocalAddresses)
        {
            ArgumentNullException.ThrowIfNull(address, nameof(LocalAddresses));
            if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                throw new ArgumentException("Local addresses must be IPv4 or IPv6.", nameof(LocalAddresses));
        }
    }

    public bool ContainsClientNetwork(IPAddress address)
    {
        foreach (KernelGatewayCidr network in ClientNetworks)
            if (network.Contains(address)) return true;
        return false;
    }

    public bool IsAllowedDestination(IPAddress address)
    {
        foreach (KernelGatewayCidr network in AllowedNetworks)
            if (network.Contains(address)) return true;
        return false;
    }

    /// <summary>
    /// Decides which client-originated unicast packets are handed to the kernel gateway. The kernel nft
    /// filter is the final policy point: allowed destinations and client-to-client traffic are gated by
    /// explicit rules there, while established/related replies are accepted. IPv4 UDP full-cone replies
    /// can originate outside AllowedNetworks, so in that mode the remaining non-special destinations are
    /// handed to the kernel for its conntrack decision. New disallowed flows are still dropped by the kernel.
    /// </summary>
    public bool IsKernelClientDestinationAllowed(IPAddress address, bool udpFullCone)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (ContainsClientNetwork(address)) return ClientToClient;
        if (IsAllowedDestination(address) && !IsBlockedDestination(address)) return true;
        return udpFullCone && address.AddressFamily == AddressFamily.InterNetwork &&
            !IsBlockedDestination(address);
    }

    /// <summary>Preserves the userspace forwarder's special-purpose destination blocks.</summary>
    public bool IsBlockedDestination(IPAddress address)
    {
        if (ContainsClientNetwork(address)) return true;
        foreach (KernelGatewayCidr blocked in AlwaysBlocked)
        {
            if (!blocked.Contains(address)) continue;
            foreach (KernelGatewayCidr allowed in AllowedNetworks)
                if (allowed.PrefixLength > 0 && allowed.Contains(address)) return false;
            return true;
        }
        return false;
    }
}
