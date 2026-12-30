using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>
/// Platform-neutral Android VpnService plan derived from the real L3 OFFER (L3LeaseSnapshot)
/// inside the client's beforeConfirm hook. The leased IPv4 address is installed with a /32
/// interface prefix and the leased IPv6 address with /128. Full capture installs both default
/// routes and a fail-closed in-tunnel documentation DNS placeholder (queries are captured by
/// the default route and dropped by the L3 server policy, never falling back to an underlying
/// resolver). Split capture installs only explicit non-default routes, requires IPv4 and does
/// not configure a VPN DNS server; system DNS is left untouched. The legacy Create(lease,
/// sessionName) overload retains the dual-stack fail-closed blackhole IPv6 behavior for callers
/// that do not supply an explicit capture plan.
/// </summary>
public sealed record VpnTunnelPlan
{
    private static readonly IReadOnlyList<VpnRoute> FullRoutes = Array.AsReadOnly(new[] { VpnRoute.IPv4Default, VpnRoute.IPv6Default });

    /// <summary>Session name shown in the Android VPN status bar.</summary>
    public string SessionName { get; init; } = "Tsubasa Sharp";

    /// <summary>Tunnel MTU applied to both the OS builder and the packet device (accepted L3 OFFER MTU).</summary>
    public int Mtu { get; init; } = L3Protocol.DefaultMtu;

    /// <summary>IPv4 address assigned to the local TUN interface (from the L3 OFFER).</summary>
    public IPAddress TunnelIPv4Address { get; init; } = IPAddress.Parse("192.0.2.2");

    /// <summary>IPv4 interface prefix length; /32 because L3 pools are arbitrary and no on-link subnet is implied.</summary>
    public int IPv4PrefixLength { get; init; } = 32;

    // privacy-scan: allow-next-line ip.private reason="RFC 4193 blackhole ULA assigned to the local TUN only; never routed to a network"
    private static readonly IPAddress BlackholeUla = IPAddress.Parse("fd7a:5ba5:0:1::1");

    // privacy-scan: allow-next-line ip.public reason="RFC 5737 TEST-NET-1 documentation address used only as an in-tunnel fail-closed DNS placeholder; not a real public resolver"
    private static readonly IPAddress FailClosedDnsPlaceholder = IPAddress.Parse("192.0.2.53");

    /// <summary>IPv6 address assigned to the local TUN interface (offered lease or local blackhole ULA).</summary>
    public IPAddress TunnelIPv6Address { get; init; } = BlackholeUla;

    /// <summary>IPv6 interface prefix length; /128 because L3 pools are arbitrary and no on-link subnet is implied.</summary>
    public int IPv6PrefixLength { get; init; } = 128;

    /// <summary>In-tunnel fail-closed DNS placeholder; configured only when ConfigureDnsServer is true.</summary>
    public IPAddress DnsServer { get; init; } = FailClosedDnsPlaceholder;

    /// <summary>Whether the offered lease actually carries IPv6; when false the legacy plan captures IPv6 as a blackhole only.</summary>
    public bool Ipv6Offered { get; init; }

    /// <summary>Whether IPv4 is captured and its leased address installed.</summary>
    public bool CaptureIpv4 { get; init; } = true;

    /// <summary>Whether IPv6 is captured and an IPv6 address/route installed.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>True for full capture (fail-closed in-tunnel DNS placeholder); false for split capture (system DNS untouched).</summary>
    public bool ConfigureDnsServer { get; init; } = true;

    /// <summary>Routes installed into the VPN interface; defaults to IPv4 and IPv6 default routes.</summary>
    public IReadOnlyList<VpnRoute> Routes { get; init; } = FullRoutes;

    /// <summary>Legacy full-capture plan builder: rejects IPv6-only offers and captures IPv6 as a blackhole ULA when it was not offered.</summary>
    public static VpnTunnelPlan Create(L3LeaseSnapshot lease, string sessionName = "Tsubasa Sharp")
    {
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask))
            throw new ArgumentException("The lease carries an invalid address family mask.", nameof(lease));
        if ((lease.FamilyMask & L3AddressFamilies.IPv4) == 0)
            throw new ArgumentException("Android VPN requires an IPv4 lease; an IPv6-only offer is rejected before CONFIRM.", nameof(lease));
        if (lease.Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The offered MTU must be between 1280 and 1500.", nameof(lease));
        if (!IsUsableUnicast(lease.Ipv4Address, AddressFamily.InterNetwork))
            throw new ArgumentException("The offered IPv4 address must be a unicast address.", nameof(lease));
        bool ipv6Offered = (lease.FamilyMask & L3AddressFamilies.IPv6) != 0;
        if (ipv6Offered && !IsUsableUnicast(lease.Ipv6Address, AddressFamily.InterNetworkV6))
            throw new ArgumentException("An IPv6 family offer requires a unicast IPv6 address.", nameof(lease));

        return new VpnTunnelPlan
        {
            SessionName = sessionName,
            Mtu = lease.Mtu,
            TunnelIPv4Address = lease.Ipv4Address,
            TunnelIPv6Address = ipv6Offered ? lease.Ipv6Address : BlackholeUla,
            Ipv6Offered = ipv6Offered,
        }.Validate();
    }

    /// <summary>
    /// Builds a capture-aware plan from a validated real L3 lease snapshot. The lease family mask
    /// must equal the families required by the capture plan (full = IPv4+IPv6, split = route
    /// families); a missing or extra family is rejected inside beforeConfirm, so no CONFIRM is sent.
    /// </summary>
    public static VpnTunnelPlan Create(L3LeaseSnapshot lease, VpnCapturePlan capture, string sessionName = "Tsubasa Sharp")
    {
        ArgumentNullException.ThrowIfNull(capture);
        capture.Validate();
        if (!L3AddressFamilies.IsValidMask(lease.FamilyMask))
            throw new ArgumentException("The lease carries an invalid address family mask.", nameof(lease));
        byte required = capture.RequiredFamilies;
        if (lease.FamilyMask != required)
            throw new ArgumentException("The lease family mask does not match the configured Android L3 capture families; no CONFIRM is sent.", nameof(lease));
        if (lease.Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The offered MTU must be between 1280 and 1500.", nameof(lease));
        if (!IsUsableUnicast(lease.Ipv4Address, AddressFamily.InterNetwork))
            throw new ArgumentException("The offered IPv4 address must be a unicast address.", nameof(lease));
        bool captureIpv6 = (required & L3AddressFamilies.IPv6) != 0;
        if (captureIpv6 && !IsUsableUnicast(lease.Ipv6Address, AddressFamily.InterNetworkV6))
            throw new ArgumentException("An IPv6 capture requires a unicast IPv6 lease address.", nameof(lease));
        bool full = capture.Mode == VpnCaptureMode.Full;
        return new VpnTunnelPlan
        {
            SessionName = sessionName,
            Mtu = lease.Mtu,
            TunnelIPv4Address = lease.Ipv4Address,
            TunnelIPv6Address = captureIpv6 ? lease.Ipv6Address : BlackholeUla,
            Ipv6Offered = captureIpv6,
            CaptureIpv4 = true,
            CaptureIpv6 = captureIpv6,
            ConfigureDnsServer = full,
            Routes = full ? FullRoutes : capture.Routes.ToArray(),
        }.Validate();
    }

    /// <summary>Validates every field and returns this plan, or throws <see cref="ArgumentException"/>.</summary>
    public VpnTunnelPlan Validate()
    {
        if (string.IsNullOrWhiteSpace(SessionName) || SessionName.Length > 64)
            throw new ArgumentException("The VPN session name must be non-empty and at most 64 characters.", nameof(SessionName));
        if (Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The TUN MTU must be between 1280 and 1500 (the L3 offer range).", nameof(Mtu));
        if (!CaptureIpv4 && !CaptureIpv6)
            throw new ArgumentException("At least one address family must be captured.", nameof(CaptureIpv4));
        if (CaptureIpv4)
        {
            if (!IsUsableUnicast(TunnelIPv4Address, AddressFamily.InterNetwork))
                throw new ArgumentException("The tunnel IPv4 address must be a unicast local interface address.", nameof(TunnelIPv4Address));
            if (IPv4PrefixLength is < 1 or > 32)
                throw new ArgumentException("The IPv4 prefix length must be between 1 and 32.", nameof(IPv4PrefixLength));
        }
        if (CaptureIpv6)
        {
            if (!IsUsableUnicast(TunnelIPv6Address, AddressFamily.InterNetworkV6))
                throw new ArgumentException("The tunnel IPv6 address must be a unicast local interface address.", nameof(TunnelIPv6Address));
            if (IPv6PrefixLength is < 1 or > 128)
                throw new ArgumentException("The IPv6 prefix length must be between 1 and 128.", nameof(IPv6PrefixLength));
        }
        if (!IsUsableUnicast(DnsServer, AddressFamily.InterNetwork) || DnsServer.Equals(TunnelIPv4Address))
            throw new ArgumentException("The fail-closed DNS placeholder must be a distinct unicast IPv4 address captured by the tunnel default route.", nameof(DnsServer));
        if (Routes is null || Routes.Count == 0)
            throw new ArgumentException("The tunnel plan must install at least one route.", nameof(Routes));
        var seen = new HashSet<string>(StringComparer.Ordinal);
        bool hasIpv4Route = false, hasIpv6Route = false, hasIpv4Default = false;
        foreach (VpnRoute route in Routes)
        {
            if (route is null) throw new ArgumentException("Tunnel routes must not be null.", nameof(Routes));
            route.Validate();
            if (!seen.Add(route.Cidr)) throw new ArgumentException("Tunnel routes must be unique.", nameof(Routes));
            if (route.Family == AddressFamily.InterNetwork)
            {
                if (!CaptureIpv4) throw new ArgumentException("An IPv4 route requires IPv4 capture.", nameof(Routes));
                hasIpv4Route = true;
                if (route.PrefixLength == 0) hasIpv4Default = true;
            }
            else if (route.Family == AddressFamily.InterNetworkV6)
            {
                if (!CaptureIpv6) throw new ArgumentException("An IPv6 route requires IPv6 capture.", nameof(Routes));
                hasIpv6Route = true;
            }
            else
            {
                throw new ArgumentException("Tunnel routes must be IPv4 or IPv6.", nameof(Routes));
            }
        }
        if (CaptureIpv4 && !hasIpv4Route) throw new ArgumentException("IPv4 capture requires an IPv4 route.", nameof(Routes));
        if (CaptureIpv6 && !hasIpv6Route) throw new ArgumentException("IPv6 capture requires an IPv6 route.", nameof(Routes));
        if (ConfigureDnsServer && (!CaptureIpv4 || !hasIpv4Default))
            throw new ArgumentException("Fail-closed DNS requires full IPv4 capture with a default route.", nameof(ConfigureDnsServer));
        return this;
    }

    private static bool IsUsableUnicast(IPAddress? address, AddressFamily family) =>
        address is not null
        && address.AddressFamily == family
        && L3IpPacket.IsUnicast(address)
        && !IPAddress.IsLoopback(address)
        && !address.Equals(family == AddressFamily.InterNetwork ? IPAddress.Broadcast : IPAddress.IPv6None);
}
