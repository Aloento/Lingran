using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3.Quic;

/// <summary>
/// Narrow gateway-return exception for the macOS IPv4 PMTU fallback. A TUN return packet whose source would normally
/// be rejected as pool/special is accepted only when it is exactly one valid ICMPv4 Fragmentation Needed and DF Set
/// (type 3, code 4) message from the configured IPv4 gateway to this lease, with valid ICMP and quoted-IPv4 header
/// checksums, a next-hop MTU within 576..lease MTU, and a quoted packet sourced by this lease toward an allowed,
/// non-special, non-pool destination. All other gateway-sourced, spoofed, or malformed ICMP remains rejected.
/// </summary>
internal static class L3QuicGatewayReturn
{
    internal static bool IsGatewayFragmentationNeeded(ReadOnlySpan<byte> packet, L3IpPacketInfo info, L3LeaseSnapshot lease, L3LeaseOptions leaseOptions, L3PolicyTable policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (info.Version != 4 || info.NextHeader != 1) return false;
        if (!L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv4) || lease.Ipv4Address is null) return false;
        if (leaseOptions.Ipv4Gateway is not { } gateway || leaseOptions.Ipv4Pool is not { } pool) return false;
        if (gateway.AddressFamily != AddressFamily.InterNetwork || !info.Source.Equals(gateway)) return false;
        if (!info.Destination.Equals(lease.Ipv4Address)) return false;
        if (info.HeaderLength < 20 || info.TotalLength != packet.Length || info.TotalLength < info.HeaderLength + 28) return false;
        ReadOnlySpan<byte> icmp = packet.Slice(info.HeaderLength, info.TotalLength - info.HeaderLength);
        if (icmp.Length < 28 || icmp[0] != 3 || icmp[1] != 4) return false;
        if (!ChecksumValid(icmp)) return false;
        int nextHopMtu = BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(6, 2));
        if (nextHopMtu < 576 || nextHopMtu > lease.Mtu) return false;
        ReadOnlySpan<byte> quoted = icmp[8..];
        if (quoted.Length < 28 || (quoted[0] >> 4) != 4) return false;
        int quotedHeaderLength = (quoted[0] & 0x0F) * 4;
        if (quotedHeaderLength < 20 || quotedHeaderLength > quoted.Length || quoted.Length < quotedHeaderLength + 8) return false;
        if (!ChecksumValid(quoted[..quotedHeaderLength])) return false;
        IPAddress quotedSource = new(quoted.Slice(12, 4));
        IPAddress quotedDestination = new(quoted.Slice(16, 4));
        if (!quotedSource.Equals(lease.Ipv4Address)) return false;
        if (pool.Contains(quotedDestination)) return false;
        if (policy.EvaluateDestination(quotedDestination) != L3PolicyVerdict.Allowed) return false;
        return true;
    }

    private static bool ChecksumValid(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)sum == 0xFFFF;
    }
}