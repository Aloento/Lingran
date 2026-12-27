using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Client.Core.Tunneling;

/// <summary>
/// Derives the peer host of a local tunnel subnet. The default peer is the gateway's in-tunnel address
/// (tunnel address + 1, or address - 1 at the top of the subnet) and doubles as the mobile DNS server
/// when the gateway exposes its DNS sink on that address.
/// </summary>
public static class TunnelSubnetPeer
{
    /// <inheritdoc cref="Find(IPAddress, int)" />
    public static IPAddress? Find(TunnelIpAssignment local) => Find(local.Address, local.PrefixLength);

    /// <summary>
    /// Returns the other usable host address of an IPv4 or IPv6 tunnel subnet, preferring +1.
    /// Returns null when the prefix or address has no usable peer. Point-to-point-only IPv4 /31 or /32
    /// and IPv6 /128 subnets have no separate peer; an IPv6 /127 treats both addresses as usable.
    /// </summary>
    public static IPAddress? Find(IPAddress tunnelAddress, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(tunnelAddress);
        if (tunnelAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            if (prefixLength is < 1 or > 32)
                return null;
            uint value = BinaryPrimitives.ReadUInt32BigEndian(tunnelAddress.GetAddressBytes());
            uint mask = uint.MaxValue << (32 - prefixLength);
            uint network = value & mask;
            uint broadcast = network | ~mask;
            if (value == network || value == broadcast)
                return null;
            uint candidate = value + 1;
            if (candidate >= broadcast)
                candidate = value - 1;
            if (candidate <= network || candidate >= broadcast)
                return null;
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(bytes, candidate);
            return new IPAddress(bytes);
        }
        if (tunnelAddress.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (prefixLength is < 1 or > 128)
                return null;
            UInt128 value = BinaryPrimitives.ReadUInt128BigEndian(tunnelAddress.GetAddressBytes());
            UInt128 mask = UInt128.MaxValue << (128 - prefixLength);
            UInt128 network = value & mask;
            UInt128 last = network | ~mask;
            static bool IsUsableHost(UInt128 candidate, UInt128 network, UInt128 last, int prefixLength) =>
                candidate != UInt128.Zero && candidate >= network && candidate <= last && (prefixLength == 127 || candidate != network);
            if (!IsUsableHost(value, network, last, prefixLength))
                return null;
            UInt128 other = value < last ? value + 1 : value - 1;
            if (!IsUsableHost(other, network, last, prefixLength))
                return null;
            Span<byte> bytes = stackalloc byte[16];
            BinaryPrimitives.WriteUInt128BigEndian(bytes, other);
            return new IPAddress(bytes);
        }
        throw new ArgumentException("An IPv4 or IPv6 tunnel address is required.", nameof(tunnelAddress));
    }

    /// <summary>Returns the in-tunnel gateway peers (IPv4 first, then IPv6 when enabled) used as tunnel DNS servers.</summary>
    public static IPAddress[] GatewayDnsServers(TunnelLocalAddresses local, bool includeIpv6)
    {
        ArgumentNullException.ThrowIfNull(local);
        var result = new List<IPAddress>(2);
        if (Find(local.Ipv4) is { } ipv4) result.Add(ipv4);
        if (includeIpv6 && local.Ipv6 is { } ipv6 && Find(ipv6) is { } v6) result.Add(v6);
        return result.ToArray();
    }

    /// <summary>Parses <c>IPv4/prefix[,IPv6/prefix]</c> local addresses and returns their gateway DNS peers.</summary>
    public static IPAddress[] GatewayDnsServers(string tunAddr, bool includeIpv6) =>
        GatewayDnsServers(TunnelLocalAddresses.Parse(tunAddr), includeIpv6);
}
