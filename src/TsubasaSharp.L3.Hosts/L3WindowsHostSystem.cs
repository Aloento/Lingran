using System.Net;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Snapshot of a Windows network adapter (Get-NetAdapter -IncludeHidden).</summary>
public sealed record L3WindowsAdapterInfo(string Name, uint InterfaceIndex, ulong NetLuid, string InterfaceDescription, string Status, Guid InterfaceGuid)
{
    public bool IsUp => string.Equals(Status, "Up", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Snapshot of one address-family interface row (Get-NetIPInterface, ActiveStore).</summary>
public sealed record L3WindowsIpInterfaceInfo(
    uint InterfaceIndex,
    string InterfaceAlias,
    bool Ipv6,
    string ConnectionState,
    string Forwarding,
    string? Dhcp,
    string? RouterDiscovery,
    string? ManagedAddressConfiguration,
    string? OtherStatefulConfiguration,
    uint NlMtu)
{
    public bool ForwardingEnabled => string.Equals(Forwarding, "Enabled", StringComparison.OrdinalIgnoreCase);
    public bool AutoconfigDisabled => Ipv6
        ? string.Equals(RouterDiscovery, "Disabled", StringComparison.OrdinalIgnoreCase)
            && string.Equals(ManagedAddressConfiguration, "Disabled", StringComparison.OrdinalIgnoreCase)
            && string.Equals(OtherStatefulConfiguration, "Disabled", StringComparison.OrdinalIgnoreCase)
        : string.Equals(Dhcp, "Disabled", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Snapshot of a local unicast address (Get-NetIPAddress, ActiveStore).</summary>
public sealed record L3WindowsAddressInfo(uint InterfaceIndex, string InterfaceAlias, IPAddress Address, int PrefixLength, bool Ipv6);

/// <summary>Snapshot of an active IPv4/IPv6 route (Get-NetRoute, ActiveStore).</summary>
public sealed record L3WindowsRouteInfo(bool Ipv6, string DestinationPrefix, uint InterfaceIndex, string InterfaceAlias, IPAddress NextHop, int RouteMetric, string? Protocol, string? State);

/// <summary>Snapshot of a WinNAT instance (Get-NetNat).</summary>
public sealed record L3WindowsNatInfo(string Name, string? InternalIPInterfaceAddressPrefix, string? ExternalIPInterfaceAddressPrefix);

/// <summary>Snapshot of one active WinNAT session (Get-NetNatSession).</summary>
public sealed record L3WindowsNatSessionInfo(string? NatName, IPAddress? InternalSourceIPAddress, IPAddress? ExternalSourceIPAddress, string? Protocol, string? InternalSourcePort, string? ExternalSourcePort);

/// <summary>
/// Narrow abstraction over the Windows kernel networking objects the gateway owns. The real implementation shells out
/// to built-in NetTCPIP/NetNat PowerShell cmdlets with explicit argument vectors (never a shell string); tests inject
/// a fake to exercise preflight, apply, verification, rollback and journal recovery without elevation.
/// </summary>
public interface IL3WindowsHostSystem
{
    ValueTask<IReadOnlyList<L3WindowsAdapterInfo>> GetAdaptersAsync(CancellationToken cancellationToken = default);
    ValueTask<IReadOnlyList<L3WindowsIpInterfaceInfo>> GetIpInterfacesAsync(CancellationToken cancellationToken = default);
    ValueTask<IReadOnlyList<L3WindowsAddressInfo>> GetAddressesAsync(CancellationToken cancellationToken = default);
    ValueTask<IReadOnlyList<L3WindowsRouteInfo>> GetRoutesAsync(bool ipv6, CancellationToken cancellationToken = default);
    ValueTask<IReadOnlyList<L3WindowsNatInfo>> GetNatsAsync(CancellationToken cancellationToken = default);
    ValueTask<IReadOnlyList<L3WindowsNatSessionInfo>> GetNatSessionsAsync(CancellationToken cancellationToken = default);
    ValueTask SetForwardingAsync(uint interfaceIndex, bool ipv6, bool enabled, CancellationToken cancellationToken = default);
    ValueTask SetMtuAsync(uint interfaceIndex, bool ipv6, uint mtu, CancellationToken cancellationToken = default);
    ValueTask DisableAutoconfigAsync(uint interfaceIndex, bool ipv6, CancellationToken cancellationToken = default);
    ValueTask AddAddressAsync(uint interfaceIndex, IPAddress address, int prefixLength, CancellationToken cancellationToken = default);
    ValueTask AddRouteAsync(uint interfaceIndex, L3IpPrefix destination, IPAddress nextHop, int metric, CancellationToken cancellationToken = default);
    ValueTask RemoveRouteAsync(uint interfaceIndex, L3IpPrefix destination, IPAddress nextHop, CancellationToken cancellationToken = default);
    ValueTask AddNatAsync(string name, string internalPrefix, CancellationToken cancellationToken = default);
    ValueTask RemoveNatAsync(string name, CancellationToken cancellationToken = default);
}
