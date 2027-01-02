using System.Collections.Immutable;
using System.Net;
using Lingran.SplitTun.Addressing;

namespace Lingran.Tun.Host.Platforms.Windows;

/// <summary>Normalized ActiveStore NetTCPIP snapshot used by the Windows L3 client route/address backend.</summary>
internal sealed record WindowsL3Snapshot(
    ImmutableArray<WindowsL3Adapter> Adapters,
    ImmutableArray<WindowsL3IpInterface> IpInterfaces,
    ImmutableArray<WindowsL3Address> Addresses,
    ImmutableArray<WindowsL3Route> Routes,
    ImmutableArray<WindowsL3FirewallRule> FirewallRules,
    bool FirewallAccessible,
    string FirewallError);

/// <summary>An owned, platform-scoped inbound ICMP error allowance read back from Windows Firewall.</summary>
internal sealed record WindowsL3FirewallRule(
    string Name,
    string DisplayName,
    string Description,
    string Direction,
    string Action,
    string Protocol,
    int IcmpType,
    string InterfaceAlias,
    string LocalAddress,
    string Profile,
    bool Enabled);

internal sealed record WindowsL3Adapter(
    string Name,
    int InterfaceIndex,
    string InterfaceDescription,
    string DriverDescription,
    string ComponentId,
    string Status,
    string Guid);

internal sealed record WindowsL3IpInterface(
    int InterfaceIndex,
    string InterfaceAlias,
    string AddressFamily,
    long Mtu,
    int Metric,
    string ConnectionState,
    string Dhcp,
    string RouterDiscovery,
    string AutomaticMetric,
    string ManagedAddressConfiguration,
    string OtherStatefulConfiguration,
    int? DadTransmits);

internal sealed record WindowsL3Address(
    int InterfaceIndex,
    string InterfaceAlias,
    string AddressFamily,
    IPAddress Address,
    int PrefixLength,
    string PrefixOrigin,
    string SuffixOrigin,
    string AddressState,
    bool SkipAsSource);

internal sealed record WindowsL3Route(
    int InterfaceIndex,
    string AddressFamily,
    IpPrefix Prefix,
    IPAddress NextHop,
    int RouteMetric,
    string Protocol);

internal sealed class WindowsL3Payload
{
    public int Version { get; init; } = 1;
    public string Phase { get; init; } = "";
    public string Alias { get; init; } = "";
    public WindowsL3Baseline? Baseline { get; init; }
    public WindowsL3Desired? Desired { get; init; }
    public WindowsL3Requirements? Requirements { get; init; }
}

internal sealed class WindowsL3Requirements
{
    public string Alias { get; init; } = "";
    public int Mtu { get; init; }
    public List<WindowsL3AddressRequest> Addresses { get; init; } = new();
    public List<WindowsL3PrefixRequirement> Captures { get; init; } = new();
    public List<WindowsL3PrefixRequirement> Bypasses { get; init; } = new();
    public List<string> RelayEndpoints { get; init; } = new();
}

internal sealed class WindowsL3AddressRequest
{
    public string AddressFamily { get; init; } = "";
    public string IpAddress { get; init; } = "";
    public int PrefixLength { get; init; }
}

internal sealed class WindowsL3PrefixRequirement
{
    public string Id { get; init; } = "";
    public string Prefix { get; init; } = "";
    public string Reason { get; init; } = "";
}

internal sealed class WindowsL3Baseline
{
    public WindowsL3AdapterModel Adapter { get; init; } = new();
    public WindowsL3InterfaceBaseline Ipv4 { get; init; } = new();
    public WindowsL3InterfaceBaseline Ipv6 { get; init; } = new();
    public List<WindowsL3AddressBaseline> Addresses { get; init; } = new();
    public List<WindowsL3RouteModel> TunRoutes { get; init; } = new();
    public List<WindowsL3RouteModel> DefaultRoutes { get; init; } = new();
    public List<WindowsL3RouteModel> RelevantRoutes { get; init; } = new();
}

internal sealed class WindowsL3AdapterModel
{
    public string Name { get; init; } = "";
    public int InterfaceIndex { get; init; }
    public string InterfaceDescription { get; init; } = "";
    public string DriverDescription { get; init; } = "";
    public string ComponentId { get; init; } = "";
    public string Status { get; init; } = "";
    public string Guid { get; init; } = "";
}

internal sealed class WindowsL3InterfaceBaseline
{
    public string AddressFamily { get; init; } = "";
    public int InterfaceIndex { get; init; }
    public long Mtu { get; init; }
    public int Metric { get; init; }
    public string ConnectionState { get; init; } = "";
    public string Dhcp { get; init; } = "";
    public string RouterDiscovery { get; init; } = "";
    public string AutomaticMetric { get; init; } = "";
    public string ManagedAddressConfiguration { get; init; } = "";
    public string OtherStatefulConfiguration { get; init; } = "";
    public int? DadTransmits { get; init; }
}

internal sealed class WindowsL3AddressBaseline
{
    public string AddressFamily { get; init; } = "";
    public string IpAddress { get; init; } = "";
    public int PrefixLength { get; init; }
    public string PrefixOrigin { get; init; } = "";
    public string SuffixOrigin { get; init; } = "";
    public string AddressState { get; init; } = "";
    public bool SkipAsSource { get; init; }
}

internal sealed class WindowsL3RouteModel
{
    public string AddressFamily { get; init; } = "";
    public string DestinationPrefix { get; init; } = "";
    public int InterfaceIndex { get; init; }
    public string NextHop { get; init; } = "";
    public int RouteMetric { get; init; }
    public string Protocol { get; init; } = "";
}

internal sealed class WindowsL3Desired
{
    public WindowsL3InterfaceDesired Ipv4 { get; init; } = new();
    public WindowsL3InterfaceDesired Ipv6 { get; init; } = new();
    public List<WindowsL3OwnedAddress> Addresses { get; init; } = new();
    public List<WindowsL3OwnedRoute> BypassRoutes { get; init; } = new();
    public List<WindowsL3OwnedRoute> CaptureRoutes { get; init; } = new();
    public List<WindowsL3BypassDecision> BypassDecisions { get; init; } = new();
    public List<WindowsL3OwnedFirewallRule> FirewallRules { get; init; } = new();
}

internal sealed class WindowsL3OwnedFirewallRule
{
    public string Name { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string Description { get; init; } = "";
    public string Direction { get; init; } = "";
    public string Action { get; init; } = "";
    public string Protocol { get; init; } = "";
    public int IcmpType { get; init; }
    public string InterfaceAlias { get; init; } = "";
    public string LocalAddress { get; init; } = "";
    public string Profile { get; init; } = "";
    public bool Enabled { get; init; }
}

internal sealed class WindowsL3InterfaceDesired
{
    public int Mtu { get; init; }
    public int Metric { get; init; }
    public string Dhcp { get; init; } = "";
    public string RouterDiscovery { get; init; } = "";
    public string ManagedAddressConfiguration { get; init; } = "";
    public string AutomaticMetric { get; init; } = "";
    public int? DadTransmits { get; init; }
}

internal sealed class WindowsL3OwnedAddress
{
    public string AddressFamily { get; init; } = "";
    public string IpAddress { get; init; } = "";
    public int PrefixLength { get; init; }
    public string TargetAlias { get; init; } = "";
    public int TargetInterfaceIndex { get; init; }
    public string TargetInterfaceGuid { get; init; } = "";
}

internal sealed class WindowsL3OwnedRoute
{
    public string AddressFamily { get; init; } = "";
    public string DestinationPrefix { get; init; } = "";
    public string TargetAlias { get; init; } = "";
    public int TargetInterfaceIndex { get; init; }
    public string TargetInterfaceGuid { get; init; } = "";
    public string NextHop { get; init; } = "";
    public int RouteMetric { get; init; }
}

internal sealed class WindowsL3BypassDecision
{
    public string Prefix { get; init; } = "";
    public string Mode { get; init; } = "";
}

internal sealed class WindowsL3MutationOperation
{
    public string Kind { get; init; } = "";
    public string? AddressFamily { get; init; }
    public int? IfIndex { get; init; }
    public int? Mtu { get; init; }
    public int? Metric { get; init; }
    public string? Dhcp { get; init; }
    public string? RouterDiscovery { get; init; }
    public string? ManagedAddressConfiguration { get; init; }
    public string? AutomaticMetric { get; init; }
    public int? DadTransmits { get; init; }
    public string? IpAddress { get; init; }
    public int? PrefixLength { get; init; }
    public string? DestinationPrefix { get; init; }
    public string? NextHop { get; init; }
    public int? RouteMetric { get; init; }
    public string? Name { get; init; }
    public string? DisplayName { get; init; }
    public string? Description { get; init; }
    public string? Direction { get; init; }
    public string? Action { get; init; }
    public string? Protocol { get; init; }
    public int? IcmpType { get; init; }
    public string? InterfaceAlias { get; init; }
    public string? LocalAddress { get; init; }
    public string? Profile { get; init; }
    public bool? Enabled { get; init; }
}
