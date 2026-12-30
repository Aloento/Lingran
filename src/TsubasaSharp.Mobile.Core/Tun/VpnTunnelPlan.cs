using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>
/// Platform-neutral Android VpnService plan derived from the real L3 OFFER (L3LeaseSnapshot)
/// inside the client's beforeConfirm hook. The leased IPv4 address is installed with a /32
/// interface prefix and the leased IPv6 address (or a local-only fail-closed blackhole ULA when
/// IPv6 was not offered) with /128; the caller installs default IPv4/IPv6 routes that capture
/// all traffic into the user-space L3 tunnel. No subnet or gateway relationship is assumed: L3
/// pools are arbitrary (the default pool is a /24) and the lease carries no prefix or gateway.
/// DNS points at a reserved documentation address that is captured by the default route and
/// dropped by the L3 server policy, so name resolution fails closed and never leaks to an
/// underlying network resolver until DNS interception lands. L3 M1 has no DNS proxy.
/// </summary>
public sealed record VpnTunnelPlan
{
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

    /// <summary>In-tunnel fail-closed DNS placeholder; queries are captured and dropped until a DNS proxy exists.</summary>
    public IPAddress DnsServer { get; init; } = FailClosedDnsPlaceholder;

    /// <summary>Whether the offered lease actually carries IPv6; when false the IPv6 capture is a blackhole only.</summary>
    public bool Ipv6Offered { get; init; }

    /// <summary>Captures IPv6 into the tunnel as a fail-closed blackhole. Turning this off would leak IPv6 outside the VPN.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>Builds a validated tunnel plan from a validated real L3 lease snapshot.</summary>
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

    /// <summary>Validates every field and returns this plan, or throws <see cref="ArgumentException"/>.</summary>
    public VpnTunnelPlan Validate()
    {
        if (string.IsNullOrWhiteSpace(SessionName) || SessionName.Length > 64)
            throw new ArgumentException("The VPN session name must be non-empty and at most 64 characters.", nameof(SessionName));
        if (Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The TUN MTU must be between 1280 and 1500 (the L3 offer range).", nameof(Mtu));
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
        return this;
    }

    private static bool IsUsableUnicast(IPAddress? address, AddressFamily family) =>
        address is not null
        && address.AddressFamily == family
        && L3IpPacket.IsUnicast(address)
        && !IPAddress.IsLoopback(address)
        && !address.Equals(family == AddressFamily.InterNetwork ? IPAddress.Broadcast : IPAddress.IPv6None);
}
