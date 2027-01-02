using System.Net;
using System.Net.Sockets;
using Lingran.L3;

namespace Lingran.Mobile.Core.Tun;

/// <summary>
/// Platform-neutral description of the v1 full-capture mobile TUN: both IPv4 and IPv6 default
/// routes, dual-stack interface addresses, the dual-stack capture intent and the fail-closed
/// documentation DNS placeholder. It is deliberately independent of any L3 lease so the
/// three-carrier ClientHost data path can describe a complete global TUN without inventing
/// addresses or DNS behavior. L3 has no DNS proxy in v1.0.0; DNS packets captured by the default
/// routes are sent to the placeholder and must fail closed in policy, never fall back to an
/// underlying resolver. The per-platform L3 plans still own their leased interface addresses;
/// consistency of routes, DNS placeholder and MTU is guarded by tests.
/// </summary>
public sealed record MobileGlobalTunPlan
{
    public const string DefaultSessionName = "Lingran";
    public const int MaxSessionNameLength = 64;

    // privacy-scan: allow-next-line ip.public reason="RFC 5737 TEST-NET-1 documentation address required as the virtual remote tunnel label; never a real network peer"
    public const string DefaultTunnelRemoteAddress = "192.0.2.1";

    // privacy-scan: allow-next-line ip.public reason="RFC 5737 TEST-NET-1 documentation address used only as the local tunnel interface; never routed to a network"
    public static readonly IPAddress DefaultTunnelIPv4Address = IPAddress.Parse("192.0.2.2");

    // privacy-scan: allow-next-line ip.private reason="RFC 4193 blackhole ULA assigned to the local tunnel interface only; never routed to a network"
    public static readonly IPAddress DefaultTunnelIPv6Address = IPAddress.Parse("fd7a:5ba5:0:1::1");

    // privacy-scan: allow-next-line ip.public reason="RFC 5737 TEST-NET-1 documentation address used only as an in-tunnel fail-closed DNS placeholder; not a real public resolver"
    public static readonly IPAddress FailClosedDnsPlaceholder = IPAddress.Parse("192.0.2.53");

    private static readonly VpnRoute[] FullRoutes = [VpnRoute.IPv4Default, VpnRoute.IPv6Default];

    /// <summary>Session label for diagnostics and platform tunnel settings.</summary>
    public string SessionName { get; init; } = DefaultSessionName;

    /// <summary>Virtual remote tunnel label required by NEPacketTunnelNetworkSettings; not a reachable peer.</summary>
    public string TunnelRemoteAddress { get; init; } = DefaultTunnelRemoteAddress;

    /// <summary>TUN MTU shared by the OS capture plan and the packet engine (1280..1500).</summary>
    public int Mtu { get; init; } = L3Protocol.DefaultMtu;

    /// <summary>Global capture always includes IPv4.</summary>
    public bool CaptureIpv4 { get; init; } = true;

    /// <summary>Global capture always includes IPv6; disabling it would leak IPv6 outside the VPN.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>IPv4 address assigned to the local tunnel interface (/32 documentation address, never a network peer).</summary>
    public IPAddress TunnelIPv4Address { get; init; } = DefaultTunnelIPv4Address;

    /// <summary>IPv4 interface prefix length; /32 because the global plan implies no on-link subnet.</summary>
    public int IPv4PrefixLength { get; init; } = 32;

    /// <summary>IPv6 address assigned to the local tunnel interface (/128 blackhole ULA, never routed outside the TUN).</summary>
    public IPAddress TunnelIPv6Address { get; init; } = DefaultTunnelIPv6Address;

    /// <summary>IPv6 interface prefix length; /128 because the global plan implies no on-link subnet.</summary>
    public int IPv6PrefixLength { get; init; } = 128;

    /// <summary>Global default routes, in the same canonical form as the platform plans.</summary>
    public IReadOnlyList<VpnRoute> Routes { get; init; } = Array.AsReadOnly(FullRoutes);

    /// <summary>Fail-closed in-tunnel DNS placeholder; never a real resolver.</summary>
    public IPAddress DnsServer { get; init; } = FailClosedDnsPlaceholder;

    /// <summary>Always false in v1.0.0: mobile has no DNS proxy or DNS interception engine.</summary>
    public bool DnsProxyImplemented => false;

    /// <summary>Creates a validated global full-capture plan at the given MTU.</summary>
    public static MobileGlobalTunPlan Create(int mtu = L3Protocol.DefaultMtu)
    {
        if (mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The global TUN MTU must be between 1280 and 1500.", nameof(mtu));
        return new MobileGlobalTunPlan { Mtu = mtu }.Validate();
    }

    /// <summary>Validates the global capture invariants and returns this plan, or throws <see cref="ArgumentException"/>.</summary>
    public MobileGlobalTunPlan Validate()
    {
        if (string.IsNullOrWhiteSpace(SessionName) || SessionName.Length > MaxSessionNameLength)
            throw new ArgumentException("The tunnel session name must be non-empty and at most 64 characters.", nameof(SessionName));
        if (string.IsNullOrWhiteSpace(TunnelRemoteAddress) || TunnelRemoteAddress.Length > 253 || TunnelRemoteAddress.Any(char.IsWhiteSpace))
            throw new ArgumentException("The virtual remote tunnel label must be non-empty, whitespace-free, and at most 253 characters.", nameof(TunnelRemoteAddress));
        if (Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The global TUN MTU must be between 1280 and 1500.", nameof(Mtu));
        if (!CaptureIpv4 || !CaptureIpv6)
            throw new ArgumentException("Global full capture requires both IPv4 and IPv6.", nameof(CaptureIpv6));
        if (!IsUsableUnicast(TunnelIPv4Address, AddressFamily.InterNetwork))
            throw new ArgumentException("The global tunnel IPv4 address must be a unicast local interface address.", nameof(TunnelIPv4Address));
        if (IPv4PrefixLength is < 1 or > 32)
            throw new ArgumentException("The IPv4 prefix length must be between 1 and 32.", nameof(IPv4PrefixLength));
        if (!IsUsableUnicast(TunnelIPv6Address, AddressFamily.InterNetworkV6))
            throw new ArgumentException("The global tunnel IPv6 address must be a unicast local interface address.", nameof(TunnelIPv6Address));
        if (IPv6PrefixLength is < 1 or > 128)
            throw new ArgumentException("The IPv6 prefix length must be between 1 and 128.", nameof(IPv6PrefixLength));
        if (Routes is null || Routes.Count != 2)
            throw new ArgumentException("Global full capture requires exactly the IPv4 and IPv6 default routes.", nameof(Routes));
        bool hasIpv4 = false, hasIpv6 = false;
        foreach (VpnRoute route in Routes)
        {
            if (route is null)
                throw new ArgumentException("Global TUN routes must not contain null entries.", nameof(Routes));
            route.Validate();
            if (route.Cidr == VpnRoute.IPv4Default.Cidr) hasIpv4 = true;
            else if (route.Cidr == VpnRoute.IPv6Default.Cidr) hasIpv6 = true;
            else throw new ArgumentException("Global full capture routes must be exactly 0.0.0.0/0 and ::/0.", nameof(Routes));
        }
        if (!hasIpv4 || !hasIpv6)
            throw new ArgumentException("Global full capture requires both the IPv4 and IPv6 default routes.", nameof(Routes));
        if (DnsServer is null || !DnsServer.Equals(FailClosedDnsPlaceholder))
            throw new ArgumentException("Global full capture uses only the fail-closed documentation DNS placeholder.", nameof(DnsServer));
        if (DnsServer.Equals(TunnelIPv4Address))
            throw new ArgumentException("The DNS placeholder must be distinct from the tunnel IPv4 address.", nameof(DnsServer));
        return this;
    }

    /// <summary>The shared full-capture intent used by the platform plan builders.</summary>
    public VpnCapturePlan ToCapturePlan() => VpnCapturePlan.Full;

    /// <summary>Engine options matching this global plan; packet handling still fails closed for TCP and DNS.</summary>
    public ClientHostTunEngineOptions ToEngineOptions() => new()
    {
        Mtu = Mtu,
        CaptureIpv4 = true,
        CaptureIpv6 = true,
    };

    private static bool IsUsableUnicast(IPAddress? address, AddressFamily family) =>
        address is not null
        && address.AddressFamily == family
        && L3IpPacket.IsUnicast(address)
        && !IPAddress.IsLoopback(address)
        && !address.Equals(family == AddressFamily.InterNetwork ? IPAddress.Broadcast : IPAddress.IPv6None);
}
