using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Cover;

/// <summary>
/// Conservative egress policy for mirrored upstreams. Only globally routable unicast addresses
/// are accepted. Loopback, private, carrier-grade NAT, link-local, cloud metadata, multicast,
/// unspecified, documentation, benchmarking and IPv6 transition prefixes are rejected.
/// </summary>
public static class PublicAddressPolicy
{
    private readonly record struct IPv4Range(uint Network, int PrefixLength);

    private static readonly IPv4Range[] BlockedIPv4Ranges =
    [
        new(0x00000000, 8),   // 0.0.0.0/8 - this network
        new(0x0A000000, 8),   // 10.0.0.0/8 - private
        new(0x64400000, 10),  // 100.64.0.0/10 - carrier-grade NAT
        new(0x7F000000, 8),   // 127.0.0.0/8 - loopback
        new(0xA9FE0000, 16),  // 169.254.0.0/16 - link-local and cloud metadata
        new(0xA83F8110, 32),  // 168.63.129.16/32 - Azure WireServer host communication address
        new(0xAC100000, 12),  // 172.16.0.0/12 - private
        new(0xC0000000, 24),  // 192.0.0.0/24 - IETF protocol assignments
        new(0xC0000200, 24),  // 192.0.2.0/24 - documentation
        new(0xC0586300, 24),  // 192.88.99.0/24 - deprecated 6to4 relay anycast
        new(0xC0A80000, 16),  // 192.168.0.0/16 - private
        new(0xC6120000, 15),  // 198.18.0.0/15 - benchmarking
        new(0xC6336400, 24),  // 198.51.100.0/24 - documentation
        new(0xCB007100, 24),  // 203.0.113.0/24 - documentation
        new(0xE0000000, 4),   // 224.0.0.0/4 - multicast
        new(0xF0000000, 4),   // 240.0.0.0/4 - reserved and broadcast
    ];

    private static readonly (byte[] Network, int PrefixLength)[] BlockedIPv6Ranges =
    [
        (new byte[16], 8),                                                       // ::/8 (unspecified, loopback, IPv4-compatible, NAT64)
        (new byte[] { 0xFE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 8), // fe80::/10 link-local and fec0::/10 site-local
        (new byte[] { 0xFC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 7), // fc00::/7 unique local
        (new byte[] { 0x20, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 32), // 2001::/32 Teredo
        (new byte[] { 0x20, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 48), // 2001:2::/48 benchmarking
        (new byte[] { 0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 28), // 2001:10::/28 ORCHID
        (new byte[] { 0x20, 0x01, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 28), // 2001:20::/28 ORCHIDv2
        (new byte[] { 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 32), // 2001:db8::/32 documentation
        (new byte[] { 0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 16), // 2002::/16 6to4
        (new byte[] { 0x3F, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, 20), // 3fff::/20 documentation
    ];

    /// <summary>Returns true only when the address is a globally routable unicast address.</summary>
    public static bool IsPublicAddress(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6) return IsPublicIPv4(address.MapToIPv4());
        if (address.AddressFamily == AddressFamily.InterNetwork) return IsPublicIPv4(address);
        if (address.AddressFamily == AddressFamily.InterNetworkV6) return IsPublicIPv6(address);
        return false;
    }

    private static bool IsPublicIPv4(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        if (!address.TryWriteBytes(bytes, out var written) || written != 4) return false;
        var value = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        foreach (var range in BlockedIPv4Ranges)
        {
            var mask = range.PrefixLength == 0 ? 0u : uint.MaxValue << (32 - range.PrefixLength);
            if ((value & mask) == range.Network) return false;
        }
        return true;
    }

    private static bool IsPublicIPv6(IPAddress address)
    {
        if (address.ScopeId != 0) return false;
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out var written) || written != 16) return false;
        foreach (var (network, prefixLength) in BlockedIPv6Ranges)
        {
            if (InPrefix(bytes, network, prefixLength)) return false;
        }
        // Everything else must be inside 2000::/3 (global unicast); this also rejects ff00::/8 multicast.
        return bytes[0] is >= 0x20 and <= 0x3F;
    }

    private static bool InPrefix(ReadOnlySpan<byte> address, byte[] network, int prefixLength)
    {
        var fullBytes = prefixLength / 8;
        var remainingBits = prefixLength % 8;
        for (var index = 0; index < fullBytes; index++)
        {
            if (address[index] != network[index]) return false;
        }
        if (remainingBits == 0) return true;
        var mask = (byte)(0xFF << (8 - remainingBits));
        return (address[fullBytes] & mask) == (network[fullBytes] & mask);
    }
}
