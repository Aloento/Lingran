using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;

namespace TsubasaSharp.Mobile.iOS.Core;

/// <summary>An included route for NEPacketTunnelNetworkSettings; the extension converts it to NEIPv4Route or NEIPv6Route.</summary>
public sealed record IosTunnelRoute(string DestinationAddress, int PrefixLength);

/// <summary>
/// iOS packet-tunnel plan derived from the real L3 OFFER (L3LeaseSnapshot) inside the shared client's
/// beforeConfirm hook. Unlike Android there is no raw TUN fd: the plan is applied through
/// NEPacketTunnelNetworkSettings (IPv4/IPv6 addresses, included routes, MTU and DNS) and packets move
/// through NEPacketTunnelFlow. IPv4 is required; IPv6 is always captured with default route ::/0 so
/// IPv6 never leaks outside the tunnel (an offered IPv6 lease address or a local blackhole ULA when IPv6
/// was not offered). DNS uses an RFC 5737 documentation placeholder captured by the default route and
/// dropped by the L3 server policy; L3 M1 has no DNS proxy and this plan never falls back to an underlying resolver.
/// </summary>
public sealed record IosTunnelPlan
{
    public const string DefaultSessionName = "Tsubasa Sharp";

    // privacy-scan: allow-next-line ip.public reason="RFC 5737 TEST-NET-1 documentation address required as the virtual remote tunnel label; never a real network peer"
    public const string DefaultTunnelRemoteAddress = "192.0.2.1";

    // privacy-scan: allow-next-line ip.private reason="RFC 4193 blackhole ULA assigned to the local tunnel interface only; never routed to a network"
    private static readonly IPAddress BlackholeUla = IPAddress.Parse("fd7a:5ba5:0:1::1");

    // privacy-scan: allow-next-line ip.public reason="RFC 5737 TEST-NET-1 documentation address used only as an in-tunnel fail-closed DNS placeholder; not a real public resolver"
    private static readonly IPAddress FailClosedDnsPlaceholder = IPAddress.Parse("192.0.2.53");

    private static readonly IosTunnelRoute[] DefaultV4Routes = [new("0.0.0.0", 0)];
    private static readonly IosTunnelRoute[] DefaultV6Routes = [new("::", 0)];

    /// <summary>Session label for diagnostics and provider configuration.</summary>
    public string SessionName { get; init; } = DefaultSessionName;

    /// <summary>
    /// Virtual remote tunnel label required by NEPacketTunnelNetworkSettings. L3 leases carry no
    /// gateway, so this RFC 5737 placeholder identifies the user-space tunnel, not a reachable peer.
    /// </summary>
    public string TunnelRemoteAddress { get; init; } = DefaultTunnelRemoteAddress;

    /// <summary>Tunnel MTU applied to NEPacketTunnelNetworkSettings and the packet-flow device (accepted L3 OFFER MTU).</summary>
    public int Mtu { get; init; } = L3Protocol.DefaultMtu;

    /// <summary>IPv4 address assigned to the local tunnel interface (from the L3 OFFER).</summary>
    public IPAddress TunnelIPv4Address { get; init; } = IPAddress.Parse("192.0.2.2");

    /// <summary>IPv4 interface prefix length; /32 because L3 pools are arbitrary and no on-link subnet is implied.</summary>
    public int IPv4PrefixLength { get; init; } = 32;

    /// <summary>IPv6 address assigned to the local tunnel interface (offered lease or local blackhole ULA).</summary>
    public IPAddress TunnelIPv6Address { get; init; } = BlackholeUla;

    /// <summary>IPv6 interface prefix length; /128 because L3 pools are arbitrary and no on-link subnet is implied.</summary>
    public int IPv6PrefixLength { get; init; } = 128;

    /// <summary>In-tunnel fail-closed DNS placeholder; queries are captured by ::/0 and 0.0.0.0/0 and dropped until a DNS proxy exists.</summary>
    public IPAddress DnsServer { get; init; } = FailClosedDnsPlaceholder;

    /// <summary>Whether the offered lease actually carries IPv6; when false the IPv6 address is a blackhole only.</summary>
    public bool Ipv6Offered { get; init; }

    /// <summary>Captures IPv6 into the tunnel as a fail-closed blackhole. Turning this off would leak IPv6 outside the VPN.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>IPv4 routes installed as NEIPv4Settings.IncludedRoutes. Default route 0.0.0.0/0 unless explicitly overridden.</summary>
    public IReadOnlyList<IosTunnelRoute> IPv4IncludedRoutes { get; init; } = DefaultV4Routes;

    /// <summary>IPv6 routes installed as NEIPv6Settings.IncludedRoutes. Default route ::/0 unless explicitly overridden.</summary>
    public IReadOnlyList<IosTunnelRoute> IPv6IncludedRoutes { get; init; } = DefaultV6Routes;

    /// <summary>Builds a validated iOS tunnel plan from a validated real L3 lease snapshot.</summary>
    public static IosTunnelPlan Create(L3LeaseSnapshot lease, string sessionName = DefaultSessionName)
    {
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask))
            throw new ArgumentException("The lease carries an invalid address family mask.", nameof(lease));
        if ((lease.FamilyMask & L3AddressFamilies.IPv4) == 0)
            throw new ArgumentException("iOS packet tunnel requires an IPv4 lease; an IPv6-only offer is rejected before CONFIRM.", nameof(lease));
        if (lease.Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The offered MTU must be between 1280 and 1500.", nameof(lease));
        if (!IsUsableUnicast(lease.Ipv4Address, AddressFamily.InterNetwork))
            throw new ArgumentException("The offered IPv4 address must be a unicast address.", nameof(lease));
        bool ipv6Offered = (lease.FamilyMask & L3AddressFamilies.IPv6) != 0;
        if (ipv6Offered && !IsUsableUnicast(lease.Ipv6Address, AddressFamily.InterNetworkV6))
            throw new ArgumentException("An IPv6 family offer requires a unicast IPv6 address.", nameof(lease));

        return new IosTunnelPlan
        {
            SessionName = sessionName,
            Mtu = lease.Mtu,
            TunnelIPv4Address = lease.Ipv4Address,
            TunnelIPv6Address = ipv6Offered ? lease.Ipv6Address : BlackholeUla,
            Ipv6Offered = ipv6Offered,
        }.Validate();
    }

    /// <summary>Validates every field and returns this plan, or throws <see cref="ArgumentException"/>.</summary>
    public IosTunnelPlan Validate()
    {
        if (string.IsNullOrWhiteSpace(SessionName) || SessionName.Length > 64)
            throw new ArgumentException("The tunnel session name must be non-empty and at most 64 characters.", nameof(SessionName));
        if (string.IsNullOrWhiteSpace(TunnelRemoteAddress) || TunnelRemoteAddress.Length > 253 || TunnelRemoteAddress.Any(char.IsWhiteSpace))
            throw new ArgumentException("The virtual remote tunnel label must be non-empty, whitespace-free, and at most 253 characters.", nameof(TunnelRemoteAddress));
        if (Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The tunnel MTU must be between 1280 and 1500 (the L3 offer range).", nameof(Mtu));
        if (!IsUsableUnicast(TunnelIPv4Address, AddressFamily.InterNetwork))
            throw new ArgumentException("The tunnel IPv4 address must be a unicast local interface address.", nameof(TunnelIPv4Address));
        if (IPv4PrefixLength is < 1 or > 32)
            throw new ArgumentException("The IPv4 prefix length must be between 1 and 32.", nameof(IPv4PrefixLength));
        if (!IsUsableUnicast(TunnelIPv6Address, AddressFamily.InterNetworkV6))
            throw new ArgumentException("The tunnel IPv6 address must be a unicast local interface address.", nameof(TunnelIPv6Address));
        if (IPv6PrefixLength is < 1 or > 128)
            throw new ArgumentException("The IPv6 prefix length must be between 1 and 128.", nameof(IPv6PrefixLength));
        if (!IsUsableUnicast(DnsServer, AddressFamily.InterNetwork) || DnsServer.Equals(TunnelIPv4Address))
            throw new ArgumentException("The fail-closed DNS placeholder must be a distinct unicast IPv4 address captured by the tunnel default route.", nameof(DnsServer));
        if (!CaptureIpv6)
            throw new ArgumentException("IPv6 capture cannot be disabled; IPv6 must not leak outside the tunnel.", nameof(CaptureIpv6));
        ValidateRoutes(IPv4IncludedRoutes, AddressFamily.InterNetwork, 32, nameof(IPv4IncludedRoutes));
        ValidateRoutes(IPv6IncludedRoutes, AddressFamily.InterNetworkV6, 128, nameof(IPv6IncludedRoutes));
        return this;
    }

    private static void ValidateRoutes(IReadOnlyList<IosTunnelRoute>? routes, AddressFamily family, int maxPrefix, string name)
    {
        if (routes is null || routes.Count == 0)
            throw new ArgumentException("At least one included route is required for each address family.", name);
        // Always-capture requires the full default route for each family. Accepting a narrow list
        // (for example a private /8) would leak all other destinations outside the tunnel.
        if (routes.Count != 1)
            throw new ArgumentException("Included routes must contain exactly the full default route for this address family; narrow or additional routes are rejected to prevent leaks.", name);
        IosTunnelRoute route = routes[0];
        if (route is null || !IPAddress.TryParse(route.DestinationAddress, out IPAddress? destination) || destination.AddressFamily != family)
            throw new ArgumentException("Every included route must carry a destination address of the matching family.", name);
        if (route.PrefixLength < 0 || route.PrefixLength > maxPrefix)
            throw new ArgumentException($"Every included route prefix length must be between 0 and {maxPrefix}.", name);
        IPAddress any = family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any;
        if (route.PrefixLength != 0 || !destination.Equals(any))
            throw new ArgumentException("Included routes must capture the full default route (prefix length 0 and the all-zero destination) for this address family.", name);
    }

    private static bool IsUsableUnicast(IPAddress? address, AddressFamily family) =>
        address is not null
        && address.AddressFamily == family
        && L3IpPacket.IsUnicast(address)
        && !IPAddress.IsLoopback(address)
        && !address.Equals(family == AddressFamily.InterNetwork ? IPAddress.Broadcast : IPAddress.IPv6None);
}
