using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Diagnostics.Host;

/// <summary>Strict address gates used by the exported probes; these are not routing or firewall policy.</summary>
internal static class NetworkAddressPolicy
{
    internal static bool IsLoopback(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return address.GetAddressBytes()[0] == 127;
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6 || address.IsIPv4MappedToIPv6 || address.ScopeId != 0)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length - 1; i++)
        {
            if (bytes[i] != 0) return false;
        }

        return bytes[^1] == 1;
    }

    /// <summary>Allows only globally routable unicast addresses, excluding documented special-purpose ranges.</summary>
    internal static bool TryClassifyPublicUnicast(IPAddress address, out string rejection)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.AddressFamily switch
        {
            AddressFamily.InterNetwork => TryClassifyV4(address.GetAddressBytes(), out rejection),
            AddressFamily.InterNetworkV6 => TryClassifyV6(address, out rejection),
            _ => Reject(out rejection, "unsupported-family"),
        };
    }

    private static bool TryClassifyV4(byte[] bytes, out string rejection)
    {
        if (bytes.Length != 4) return Reject(out rejection, "malformed");
        var value = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        if (value == 0) return Reject(out rejection, "unspecified");
        if (InRange(value, 0x00000000u, 8)) return Reject(out rejection, "this-network");
        if (InRange(value, 0x7F000000u, 8)) return Reject(out rejection, "loopback");
        if (InRange(value, 0x0A000000u, 8) || InRange(value, 0xAC100000u, 12) || InRange(value, 0xC0A80000u, 16))
            return Reject(out rejection, "private");
        if (InRange(value, 0xA9FE0000u, 16)) return Reject(out rejection, "link-local");
        if (InRange(value, 0x64400000u, 10)) return Reject(out rejection, "cgnat");
        if (InRange(value, 0xC0000000u, 24)) return Reject(out rejection, "ietf-special");
        if (InRange(value, 0xC0000200u, 24) || InRange(value, 0xC6336400u, 24) || InRange(value, 0xCB007100u, 24))
            return Reject(out rejection, "documentation");
        if (InRange(value, 0xC6120000u, 15)) return Reject(out rejection, "benchmarking");
        if (InRange(value, 0xC0586300u, 24)) return Reject(out rejection, "reserved");
        if (InRange(value, 0xE0000000u, 4)) return Reject(out rejection, "multicast");
        if (InRange(value, 0xF0000000u, 4)) return Reject(out rejection, "reserved");
        rejection = "public-unicast";
        return true;
    }

    private static bool TryClassifyV6(IPAddress address, out string rejection)
    {
        if (address.IsIPv4MappedToIPv6) return Reject(out rejection, "ipv4-mapped");
        if (address.ScopeId != 0) return Reject(out rejection, "scoped");
        var bytes = address.GetAddressBytes();
        if (bytes.Length != 16) return Reject(out rejection, "malformed");
        var allZero = true;
        for (var i = 0; i < bytes.Length; i++) allZero &= bytes[i] == 0;
        if (allZero) return Reject(out rejection, "unspecified");
        var loopback = true;
        for (var i = 0; i < bytes.Length - 1; i++) loopback &= bytes[i] == 0;
        if (loopback && bytes[^1] == 1) return Reject(out rejection, "loopback");
        if ((bytes[0] & 0xFE) == 0xFC) return Reject(out rejection, "private");
        if (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80) return Reject(out rejection, "link-local");
        if (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0xC0) return Reject(out rejection, "site-local");
        if (bytes[0] == 0xFF) return Reject(out rejection, "multicast");
        if ((bytes[0] & 0xE0) != 0x20) return Reject(out rejection, "reserved");
        // Global unicast still includes IETF protocol assignments, 6to4 and documentation networks.
        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] <= 0x01) return Reject(out rejection, "ietf-special");
        if (bytes[0] == 0x20 && bytes[1] == 0x02) return Reject(out rejection, "6to4");
        if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0D && bytes[3] == 0xB8) return Reject(out rejection, "documentation");
        if (bytes[0] == 0x3F && bytes[1] == 0xFF && (bytes[2] & 0xF0) == 0) return Reject(out rejection, "documentation");
        rejection = "public-unicast";
        return true;
    }

    private static bool Reject(out string rejection, string reason)
    {
        rejection = reason;
        return false;
    }

    private static bool InRange(uint value, uint network, int prefixLength)
    {
        var mask = uint.MaxValue << (32 - prefixLength);
        return (value & mask) == (network & mask);
    }
}
