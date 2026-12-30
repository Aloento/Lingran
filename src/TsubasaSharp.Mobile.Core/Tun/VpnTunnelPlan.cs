using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>
/// Platform-neutral tunnel parameters a mobile VPN service applies to its OS builder after an
/// L3 OFFER was validated. IPv4 is routed into the user-space L3 tunnel. IPv6 is always
/// captured: when the offer carries IPv6 its leased address is used, otherwise a local-only
/// ULA is configured purely as a fail-closed blackhole so IPv6 traffic cannot leak outside the
/// VPN. DNS points inside the tunnel (the other usable host of the offered IPv4 /30) and fails
/// closed until DNS interception lands.
/// </summary>
public sealed record VpnTunnelPlan
{
    /// <summary>Session name shown in the Android VPN status bar.</summary>
    public string SessionName { get; init; } = "Tsubasa Sharp";

    /// <summary>Tunnel MTU applied to both the OS builder and the packet device (authoritative offered MTU).</summary>
    public int Mtu { get; init; } = 1500;

    /// <summary>IPv4 address assigned to the local TUN interface (from the L3 OFFER).</summary>
    public IPAddress TunnelIPv4Address { get; init; } = IPAddress.Parse("10.250.0.1");

    /// <summary>IPv4 prefix length of the local TUN interface; the plan always uses a /30.</summary>
    public int IPv4PrefixLength { get; init; } = 30;

    // privacy-scan: allow-next-line ip.private reason="RFC 4193 blackhole ULA assigned to the local TUN only; never routed to a network"
    private static readonly IPAddress BlackholeUla = IPAddress.Parse("fd7a:5ba5:0:1::1");

    /// <summary>IPv6 address assigned to the local TUN interface (offered lease or blackhole ULA).</summary>
    public IPAddress TunnelIPv6Address { get; init; } = BlackholeUla;

    /// <summary>IPv6 prefix length of the local TUN interface.</summary>
    public int IPv6PrefixLength { get; init; } = 64;

    /// <summary>DNS server inside the tunnel; queries are captured and fail closed for now.</summary>
    public IPAddress DnsServer { get; init; } = IPAddress.Parse("10.250.0.2");

    /// <summary>Whether the offered lease actually carries IPv6; when false the IPv6 capture is a blackhole only.</summary>
    public bool Ipv6Offered { get; init; }

    /// <summary>Captures IPv6 into the tunnel as a fail-closed blackhole. Turning this off would leak IPv6 outside the VPN.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>The default plan, matching a 10.250.0.1/30 IPv4-only offer.</summary>
    public static VpnTunnelPlan Default { get; } = Create(new VpnTunnelOffer { Ipv4Address = IPAddress.Parse("10.250.0.1") });

    /// <summary>Builds a validated tunnel plan from an L3 OFFER.</summary>
    public static VpnTunnelPlan Create(VpnTunnelOffer offer, string sessionName = "Tsubasa Sharp")
    {
        ArgumentNullException.ThrowIfNull(offer);
        offer.Validate();
        IPAddress leased = offer.Ipv4Address!;
        (IPAddress firstHost, IPAddress secondHost) = UsableHostsOfSlash30(leased);
        IPAddress dns;
        if (leased.Equals(firstHost)) dns = secondHost;
        else if (leased.Equals(secondHost)) dns = firstHost;
        else throw new ArgumentException("The offered IPv4 address must be a usable host address of a /30 subnet.", nameof(offer));

        bool ipv6Offered = (offer.FamilyMask & VpnAddressFamily.IPv6) != 0;
        return new VpnTunnelPlan
        {
            SessionName = sessionName,
            Mtu = offer.Mtu,
            TunnelIPv4Address = leased,
            DnsServer = dns,
            TunnelIPv6Address = ipv6Offered ? offer.Ipv6Address! : BlackholeUla,
            Ipv6Offered = ipv6Offered,
        }.Validate();
    }

    /// <summary>Validates every field and returns this plan, or throws <see cref="ArgumentException"/>.</summary>
    public VpnTunnelPlan Validate()
    {
        if (string.IsNullOrWhiteSpace(SessionName) || SessionName.Length > 64)
            throw new ArgumentException("The VPN session name must be non-empty and at most 64 characters.", nameof(SessionName));
        if (Mtu is < 1280 or > 1500)
            throw new ArgumentException("The TUN MTU must be between 1280 and 1500 (the L3 offer range).", nameof(Mtu));
        if (TunnelIPv4Address is null || TunnelIPv4Address.AddressFamily != AddressFamily.InterNetwork
            || IPAddress.IsLoopback(TunnelIPv4Address) || TunnelIPv4Address.Equals(IPAddress.Any) || TunnelIPv4Address.Equals(IPAddress.Broadcast)
            || IPv4PrefixLength is < 1 or > 32)
            throw new ArgumentException("The tunnel IPv4 address and prefix must describe a unicast local interface.", nameof(TunnelIPv4Address));
        if (TunnelIPv6Address is null || TunnelIPv6Address.AddressFamily != AddressFamily.InterNetworkV6
            || TunnelIPv6Address.Equals(IPAddress.IPv6Any) || TunnelIPv6Address.IsIPv6Multicast
            || IPv6PrefixLength is < 1 or > 128)
            throw new ArgumentException("The tunnel IPv6 address and prefix must describe a unicast local interface.", nameof(TunnelIPv6Address));
        if (DnsServer is null || DnsServer.AddressFamily != AddressFamily.InterNetwork
            || IPAddress.IsLoopback(DnsServer) || DnsServer.Equals(IPAddress.Any) || DnsServer.Equals(IPAddress.Broadcast))
            throw new ArgumentException("The tunnel DNS server must be a unicast IPv4 address inside the tunnel.", nameof(DnsServer));
        if (!TunnelContains(TunnelIPv4Address, IPv4PrefixLength, DnsServer))
            throw new ArgumentException("The tunnel DNS server must lie inside the local tunnel prefix so queries are captured.", nameof(DnsServer));
        return this;
    }

    /// <summary>Returns the two usable host addresses of the /30 containing <paramref name="address"/>.</summary>
    internal static (IPAddress First, IPAddress Second) UsableHostsOfSlash30(IPAddress address)
    {
        byte[] bytes = address.GetAddressBytes();
        if (bytes.Length != 4) throw new ArgumentException("A /30 subnet requires an IPv4 address.", nameof(address));
        uint value = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        uint network = value & 0xFFFFFFFCu;
        byte[] first = [(byte)(network >> 24), (byte)(network >> 16), (byte)(network >> 8), (byte)(network + 1)];
        byte[] second = [(byte)(network >> 24), (byte)(network >> 16), (byte)(network >> 8), (byte)(network + 2)];
        return (new IPAddress(first), new IPAddress(second));
    }

    private static bool TunnelContains(IPAddress address, int prefixLength, IPAddress candidate)
    {
        byte[] left = address.GetAddressBytes();
        byte[] right = candidate.GetAddressBytes();
        if (left.Length != right.Length) return false;
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        for (int i = 0; i < fullBytes; i++)
        {
            if (left[i] != right[i]) return false;
        }
        if (remainingBits == 0) return true;
        int mask = 0xFF << (8 - remainingBits) & 0xFF;
        return (left[fullBytes] & mask) == (right[fullBytes] & mask);
    }
}
