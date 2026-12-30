using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;

namespace TsubasaSharp.Mobile.iOS.Core;

/// <summary>An included route for NEPacketTunnelNetworkSettings; the extension converts it to NEIPv4Route or NEIPv6Route.</summary>
public sealed record IosTunnelRoute(string DestinationAddress, int PrefixLength);

/// <summary>Whether the tunnel captures all traffic (full tunnel) or only the explicitly configured split routes.</summary>
public enum IosTunnelCaptureMode
{
    /// <summary>Capture both families with the full default route and fail-closed IPv6/DNS settings.</summary>
    Full,
    /// <summary>Install only the operator-configured CIDR routes from the client L3 configuration.</summary>
    Split,
}

/// <summary>Operator capture intent from the validated client L3 configuration.</summary>
public sealed record IosTunnelCapture(IosTunnelCaptureMode Mode, IReadOnlyList<IosTunnelRoute>? Routes = null)
{
    public static IosTunnelCapture Full { get; } = new(IosTunnelCaptureMode.Full);
}

/// <summary>
/// iOS packet-tunnel plan derived from the real L3 OFFER (L3LeaseSnapshot) inside the shared client's
/// beforeConfirm hook. Unlike Android there is no raw TUN fd: the plan is applied through
/// NEPacketTunnelNetworkSettings (IPv4/IPv6 addresses, included routes, MTU and DNS) and packets move
/// through NEPacketTunnelFlow. IPv4 is required. In full-capture mode IPv6 is always captured with the
/// default route so IPv6 never leaks outside the tunnel (an offered IPv6 lease address or a local
/// blackhole ULA when IPv6 was not offered) and DNS uses RFC 5737 documentation placeholder captured
/// by the default route. In explicit split-capture mode only the configured routes are installed,
/// DNS is left to the system (no custom DNS override), and IPv6 routes are rejected unless the
/// negotiated lease actually offered IPv6. L3 has no DNS proxy; these placeholders never fall back to
/// an underlying resolver in full mode.
/// </summary>
public sealed record IosTunnelPlan
{
    public const string DefaultSessionName = "Tsubasa Sharp";
    public const int MaxSplitRoutesPerFamily = 512;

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

    /// <summary>In-tunnel fail-closed DNS placeholder in full mode; null in split mode leaves system DNS untouched.</summary>
    public IPAddress? DnsServer { get; init; } = FailClosedDnsPlaceholder;

    /// <summary>Whether the offered lease actually carries IPv6; when false the IPv6 address is a blackhole only.</summary>
    public bool Ipv6Offered { get; init; }

    /// <summary>Captures IPv6 into the tunnel in full mode as a fail-closed blackhole. Turning this off would leak IPv6 outside the VPN.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>Full-capture fail-closed plan or explicit operator-configured split routes.</summary>
    public IosTunnelCaptureMode CaptureMode { get; init; } = IosTunnelCaptureMode.Full;

    /// <summary>IPv4 routes installed as NEIPv4Settings.IncludedRoutes. Empty only in split mode when no IPv4 route is configured.</summary>
    public IReadOnlyList<IosTunnelRoute> IPv4IncludedRoutes { get; init; } = DefaultV4Routes;

    /// <summary>IPv6 routes installed as NEIPv6Settings.IncludedRoutes. Empty only in split mode when no IPv6 route is configured.</summary>
    public IReadOnlyList<IosTunnelRoute> IPv6IncludedRoutes { get; init; } = DefaultV6Routes;

    /// <summary>Builds a full-capture validated iOS tunnel plan from a validated real L3 lease snapshot.</summary>
    public static IosTunnelPlan Create(L3LeaseSnapshot lease, string sessionName = DefaultSessionName) =>
        Create(lease, IosTunnelCapture.Full, sessionName);

    /// <summary>Builds a validated iOS tunnel plan from a validated real L3 lease snapshot and operator capture intent.</summary>
    public static IosTunnelPlan Create(L3LeaseSnapshot lease, IosTunnelCapture capture, string sessionName = DefaultSessionName)
    {
        ArgumentNullException.ThrowIfNull(capture);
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

        IosTunnelRoute[] v4Routes;
        IosTunnelRoute[] v6Routes;
        IPAddress? dns;
        if (capture.Mode == IosTunnelCaptureMode.Full)
        {
            v4Routes = DefaultV4Routes;
            v6Routes = DefaultV6Routes;
            dns = FailClosedDnsPlaceholder;
        }
        else if (capture.Mode == IosTunnelCaptureMode.Split)
        {
            if (capture.Routes is null || capture.Routes.Count == 0)
                throw new ArgumentException("Split capture requires at least one configured route.", nameof(capture));
            var v4 = new List<IosTunnelRoute>();
            var v6 = new List<IosTunnelRoute>();
            foreach (IosTunnelRoute route in capture.Routes)
            {
                if (route is null) throw new ArgumentException("Split capture routes must not contain null entries.", nameof(capture));
                ValidateSplitRoute(route, nameof(capture));
                if (IPAddress.Parse(route.DestinationAddress).AddressFamily == AddressFamily.InterNetwork) v4.Add(route);
                else v6.Add(route);
            }
            if (v6.Count > 0 && !ipv6Offered)
                throw new ArgumentException("An IPv6 split route requires the L3 offer to include the IPv6 family; rejecting before CONFIRM.", nameof(lease));
            v4Routes = v4.ToArray();
            v6Routes = v6.ToArray();
            if (v4Routes.Length > MaxSplitRoutesPerFamily || v6Routes.Length > MaxSplitRoutesPerFamily)
                throw new ArgumentException("Split capture accepts at most 512 routes per address family.", nameof(capture));
            dns = null;
        }
        else
        {
            throw new ArgumentException("The capture mode is not supported.", nameof(capture));
        }

        return new IosTunnelPlan
        {
            SessionName = sessionName,
            Mtu = lease.Mtu,
            TunnelIPv4Address = lease.Ipv4Address,
            TunnelIPv6Address = ipv6Offered ? lease.Ipv6Address : BlackholeUla,
            Ipv6Offered = ipv6Offered,
            CaptureMode = capture.Mode,
            DnsServer = dns,
            IPv4IncludedRoutes = v4Routes,
            IPv6IncludedRoutes = v6Routes,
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
        if (!CaptureIpv6)
            throw new ArgumentException("IPv6 capture cannot be disabled; IPv6 must not leak outside the tunnel.", nameof(CaptureIpv6));
        if (DnsServer is not null && (!IsUsableUnicast(DnsServer, AddressFamily.InterNetwork) || DnsServer.Equals(TunnelIPv4Address)))
            throw new ArgumentException("The DNS server must be a distinct unicast IPv4 address.", nameof(DnsServer));
        if (CaptureMode == IosTunnelCaptureMode.Full)
        {
            if (DnsServer is null)
                throw new ArgumentException("Full capture requires the fail-closed DNS placeholder.", nameof(DnsServer));
            ValidateFullRoutes(IPv4IncludedRoutes, AddressFamily.InterNetwork, 32, nameof(IPv4IncludedRoutes));
            ValidateFullRoutes(IPv6IncludedRoutes, AddressFamily.InterNetworkV6, 128, nameof(IPv6IncludedRoutes));
        }
        else if (CaptureMode == IosTunnelCaptureMode.Split)
        {
            ValidateSplitRoutes(IPv4IncludedRoutes, AddressFamily.InterNetwork, 32, nameof(IPv4IncludedRoutes));
            ValidateSplitRoutes(IPv6IncludedRoutes, AddressFamily.InterNetworkV6, 128, nameof(IPv6IncludedRoutes));
            if (IPv4IncludedRoutes.Count == 0 && IPv6IncludedRoutes.Count == 0)
                throw new ArgumentException("Split capture requires at least one included route.", nameof(IPv4IncludedRoutes));
            if (IPv6IncludedRoutes.Count > 0 && !Ipv6Offered)
                throw new ArgumentException("An IPv6 split route requires the L3 offer to include IPv6.", nameof(IPv6IncludedRoutes));
        }
        else
        {
            throw new ArgumentException("The capture mode is not supported.", nameof(CaptureMode));
        }
        return this;
    }

    private static void ValidateFullRoutes(IReadOnlyList<IosTunnelRoute>? routes, AddressFamily family, int maxPrefix, string name)
    {
        if (routes is null || routes.Count != 1)
            throw new ArgumentException("Full-capture included routes must contain exactly the default route for this address family.", name);
        IosTunnelRoute route = routes[0];
        if (route is null || !IPAddress.TryParse(route.DestinationAddress, out IPAddress? destination) || destination.AddressFamily != family)
            throw new ArgumentException("Every included route must carry a destination address of the matching family.", name);
        if (route.PrefixLength is < 0 || route.PrefixLength > maxPrefix)
            throw new ArgumentException($"Every included route prefix length must be between 0 and {maxPrefix}.", name);
        IPAddress any = family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any;
        if (route.PrefixLength != 0 || !destination.Equals(any))
            throw new ArgumentException("Full-capture included routes must use the all-zero default route.", name);
    }

    private static void ValidateSplitRoutes(IReadOnlyList<IosTunnelRoute>? routes, AddressFamily family, int maxPrefix, string name)
    {
        if (routes is null || routes.Count > MaxSplitRoutesPerFamily)
            throw new ArgumentException("Split routes must be present and at most 512 per family.", name);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (IosTunnelRoute route in routes)
        {
            if (route is null) throw new ArgumentException("Split routes must not contain null entries.", name);
            if (!IPAddress.TryParse(route.DestinationAddress, out IPAddress? destination) || destination.AddressFamily != family)
                throw new ArgumentException("Every split route must carry a destination address of the matching family.", name);
            if (route.PrefixLength < 0 || route.PrefixLength > maxPrefix)
                throw new ArgumentException($"Every split route prefix length must be between 0 and {maxPrefix}.", name);
            if (!IsCanonicalNetwork(destination, route.PrefixLength))
                throw new ArgumentException("Split routes must be canonical network prefixes with no host bits set.", name);
            if (!seen.Add(destination.ToString() + "/" + route.PrefixLength))
                throw new ArgumentException("Split routes must not contain duplicates.", name);
        }
    }

    private static void ValidateSplitRoute(IosTunnelRoute route, string name)
    {
        if (!IPAddress.TryParse(route.DestinationAddress, out IPAddress? destination))
            throw new ArgumentException("Every split route must have a valid IP destination address.", name);
        int max = destination.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (destination.AddressFamily != AddressFamily.InterNetwork && destination.AddressFamily != AddressFamily.InterNetworkV6)
            throw new ArgumentException("Split routes must be IPv4 or IPv6 prefixes.", name);
        if (route.PrefixLength < 0 || route.PrefixLength > max)
            throw new ArgumentException("The split route prefix length is outside the address family range.", name);
        if (!IsCanonicalNetwork(destination, route.PrefixLength))
            throw new ArgumentException("Split routes must be canonical network prefixes with no host bits set.", name);
    }

    private static bool IsCanonicalNetwork(IPAddress address, int prefixLength)
    {
        byte[] bytes = address.GetAddressBytes();
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        if (remainingBits != 0)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            if ((bytes[fullBytes] & mask) != bytes[fullBytes]) return false;
            fullBytes++;
        }
        for (int index = fullBytes; index < bytes.Length; index++)
        {
            if (bytes[index] != 0) return false;
        }
        return true;
    }

    private static bool IsUsableUnicast(IPAddress? address, AddressFamily family) =>
        address is not null
        && address.AddressFamily == family
        && L3IpPacket.IsUnicast(address)
        && !IPAddress.IsLoopback(address)
        && !address.Equals(family == AddressFamily.InterNetwork ? IPAddress.Broadcast : IPAddress.IPv6None);
}
