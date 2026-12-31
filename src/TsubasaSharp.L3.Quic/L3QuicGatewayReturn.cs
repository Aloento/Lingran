using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3.Quic;

/// <summary>
/// Narrow gateway-return exceptions for ICMP errors originated by the gateway kernel or the bounded macOS IPv4 PMTU
/// fallback. A TUN return packet whose source would normally be rejected as pool/special is accepted only when it is
/// one valid ICMPv4 Fragmentation Needed (type 3 code 4), IPv4 Time Exceeded (type 11 code 0/1) or IPv4 Parameter
/// Problem (type 12 code 0), or ICMPv6 Packet Too Big (type 2 code 0), Time Exceeded (type 3 code 0/1) or Parameter
/// Problem (type 4 code 0..2), sourced by the configured gateway to this lease, with a valid checksum and a quoted
/// packet sourced by this lease toward an allowed, non-special, non-pool destination. Fragmentation Needed also
/// requires a next-hop MTU in 576..lease MTU; IPv6 Packet Too Big requires an MTU in 1280..lease MTU. All other
/// gateway-sourced, spoofed, or malformed ICMP remains rejected.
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
        return QuotedIpv4IsLeaseToAllowed(icmp[8..], lease.Ipv4Address, pool, policy);
    }

    internal static bool IsGatewayIcmpError(ReadOnlySpan<byte> packet, L3IpPacketInfo info, L3LeaseSnapshot lease, L3LeaseOptions leaseOptions, L3PolicyTable policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (info.Version == 4 && info.NextHeader == 1)
            return IsGatewayIpv4IcmpError(packet, info, lease, leaseOptions, policy);
        if (info.Version == 6 && info.NextHeader == 58)
            return IsGatewayIpv6IcmpError(packet, info, lease, leaseOptions, policy);
        return false;
    }

    private static bool IsGatewayIpv4IcmpError(ReadOnlySpan<byte> packet, L3IpPacketInfo info, L3LeaseSnapshot lease, L3LeaseOptions leaseOptions, L3PolicyTable policy)
    {
        if (!L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv4) || lease.Ipv4Address is null) return false;
        if (leaseOptions.Ipv4Gateway is not { } gateway || leaseOptions.Ipv4Pool is not { } pool) return false;
        if (info.HeaderLength < 20 || info.TotalLength != packet.Length || info.TotalLength < info.HeaderLength + 28) return false;
        if (!info.Source.Equals(gateway) || !info.Destination.Equals(lease.Ipv4Address)) return false;
        ReadOnlySpan<byte> icmp = packet[info.HeaderLength..];
        if (icmp.Length < 28) return false;
        byte type = icmp[0];
        byte code = icmp[1];
        bool isFragmentationNeeded = type == 3 && code == 4;
        bool isTimeExceeded = type == 11 && code is 0 or 1;
        bool isParameterProblem = type == 12 && code == 0;
        if (!isFragmentationNeeded && !isTimeExceeded && !isParameterProblem) return false;
        if (!ChecksumValid(icmp)) return false;
        if (isFragmentationNeeded)
            return IsGatewayFragmentationNeeded(packet, info, lease, leaseOptions, policy);
        return QuotedIpv4IsLeaseToAllowed(icmp[8..], lease.Ipv4Address, pool, policy);
    }

    private static bool IsGatewayIpv6IcmpError(ReadOnlySpan<byte> packet, L3IpPacketInfo info, L3LeaseSnapshot lease, L3LeaseOptions leaseOptions, L3PolicyTable policy)
    {
        if (!L3AddressFamilies.Contains(lease.FamilyMask, L3AddressFamilies.IPv6) || lease.Ipv6Address is null) return false;
        if (leaseOptions.Ipv6Gateway is not { } gateway || leaseOptions.Ipv6Pool is not { } pool) return false;
        if (info.HeaderLength != 40 || info.TotalLength != packet.Length || packet.Length < 40 + 8 + 48) return false;
        if (!info.Source.Equals(gateway) || !info.Destination.Equals(lease.Ipv6Address)) return false;
        ReadOnlySpan<byte> icmp = packet[40..];
        byte type = icmp[0];
        byte code = icmp[1];
        if (type == 2)
        {
            if (code != 0) return false;
            uint mtu = BinaryPrimitives.ReadUInt32BigEndian(icmp.Slice(4, 4));
            if (mtu < 1280 || mtu > lease.Mtu) return false;
        }
        else if (type == 3)
        {
            if (code is not (0 or 1)) return false;
        }
        else if (type == 4)
        {
            if (code > 2) return false;
        }
        else
        {
            return false;
        }
        if (!Ipv6ChecksumValid(packet.Slice(8, 16), packet.Slice(24, 16), 58, icmp)) return false;
        return QuotedIpv6IsLeaseToAllowed(icmp[8..], lease.Ipv6Address, pool, policy);
    }

    private static bool QuotedIpv4IsLeaseToAllowed(ReadOnlySpan<byte> quoted, IPAddress lease, L3IpPrefix pool, L3PolicyTable policy)
    {
        if (quoted.Length < 28 || (quoted[0] >> 4) != 4) return false;
        int quotedHeaderLength = (quoted[0] & 0x0F) * 4;
        if (quotedHeaderLength < 20 || quotedHeaderLength > quoted.Length || quoted.Length < quotedHeaderLength + 8) return false;
        if (!ChecksumValid(quoted[..quotedHeaderLength])) return false;
        IPAddress quotedSource = new(quoted.Slice(12, 4));
        IPAddress quotedDestination = new(quoted.Slice(16, 4));
        if (!quotedSource.Equals(lease)) return false;
        if (pool.Contains(quotedDestination)) return false;
        return policy.EvaluateDestination(quotedDestination) == L3PolicyVerdict.Allowed;
    }

    private static bool QuotedIpv6IsLeaseToAllowed(ReadOnlySpan<byte> quoted, IPAddress lease, L3IpPrefix pool, L3PolicyTable policy)
    {
        if (quoted.Length < 48 || (quoted[0] >> 4) != 6) return false;
        IPAddress quotedSource = new(quoted.Slice(8, 16));
        IPAddress quotedDestination = new(quoted.Slice(24, 16));
        if (!quotedSource.Equals(lease)) return false;
        if (pool.Contains(quotedDestination)) return false;
        return policy.EvaluateDestination(quotedDestination) == L3PolicyVerdict.Allowed;
    }

    private static bool ChecksumValid(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)sum == 0xFFFF;
    }

    private static bool Ipv6ChecksumValid(ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination, byte nextHeader, ReadOnlySpan<byte> payload)
    {
        uint sum = 0;
        void Add(ReadOnlySpan<byte> bytes)
        {
            for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
            if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        }
        Add(source);
        Add(destination);
        Span<byte> pseudo = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(pseudo[..4], (uint)payload.Length);
        pseudo[7] = nextHeader;
        Add(pseudo);
        Add(payload);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)sum == 0xFFFF;
    }
}
