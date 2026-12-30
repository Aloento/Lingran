using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Mobile.Core.Tun;

/// <summary>Address families present in a tunnel offer.</summary>
[Flags]
public enum VpnAddressFamily
{
    None = 0,
    IPv4 = 1,
    IPv6 = 2,
}

/// <summary>
/// Tunnel parameters offered by the ts1-quic-l3/1 server (OFFER) after validation. The
/// Android VpnService builds its OS tunnel from this offer inside the L3 client beforeConfirm
/// callback, so a rejected offer never installs routes. The accepted MTU is authoritative
/// (1280..1500) and is applied to both the builder and the packet device.
/// </summary>
public sealed record VpnTunnelOffer
{
    /// <summary>Families the server offered for this lease. IPv4 is required on Android; IPv6 is optional.</summary>
    public VpnAddressFamily FamilyMask { get; init; } = VpnAddressFamily.IPv4;

    /// <summary>Authoritative tunnel MTU (1280..1500).</summary>
    public int Mtu { get; init; } = 1500;

    /// <summary>IPv4 address leased to the client inside the tunnel subnet.</summary>
    public IPAddress? Ipv4Address { get; init; }

    /// <summary>IPv6 address leased to the client; required when <see cref="FamilyMask"/> contains IPv6.</summary>
    public IPAddress? Ipv6Address { get; init; }

    /// <summary>Validates the offer and returns it, or throws <see cref="ArgumentException"/>.</summary>
    public VpnTunnelOffer Validate()
    {
        if ((FamilyMask & VpnAddressFamily.IPv4) == 0)
            throw new ArgumentException("The tunnel offer must include IPv4; IPv4 is required on Android.", nameof(FamilyMask));
        if ((FamilyMask & ~(VpnAddressFamily.IPv4 | VpnAddressFamily.IPv6)) != 0)
            throw new ArgumentException("The tunnel offer contains an unknown address family.", nameof(FamilyMask));
        if (Mtu is < 1280 or > 1500)
            throw new ArgumentException("The offered MTU must be between 1280 and 1500.", nameof(Mtu));
        if (Ipv4Address is null || !IsUsableUnicast(Ipv4Address, AddressFamily.InterNetwork))
            throw new ArgumentException("The offered IPv4 address must be a unicast address.", nameof(Ipv4Address));
        if ((FamilyMask & VpnAddressFamily.IPv6) != 0)
        {
            if (Ipv6Address is null || !IsUsableUnicast(Ipv6Address, AddressFamily.InterNetworkV6))
                throw new ArgumentException("An IPv6 family offer requires a unicast IPv6 address.", nameof(Ipv6Address));
        }
        return this;
    }

    private static bool IsUsableUnicast(IPAddress address, AddressFamily family) =>
        address.AddressFamily == family
        && !IPAddress.IsLoopback(address)
        && !address.Equals(family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any)
        && !address.Equals(family == AddressFamily.InterNetwork ? IPAddress.Broadcast : IPAddress.IPv6None)
        && !address.IsIPv6Multicast;
}
