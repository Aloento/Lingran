using System.Buffers.Binary;

namespace Lingran.FastTcp.Linux;

/// <summary>
/// Pure managed builders for the IPv4/UDP test packets used by the Linux native-I/O PoC. Ethernet builds an
/// untagged Ethernet II frame with a 1500-byte IP MTU (14 bytes of link header + up to 1500 IP bytes); TUN builds
/// the bare IPv4 packet. IPv4 UDP checksum is zero (legal for IPv4 and avoids an extra per-packet recompute when
/// only the benchmark sequence/timestamp payload bytes change). Unit tests cover header lengths and checksums.
/// </summary>
public static class LinuxRawUdpPacket
{
    public const int EthernetHeaderBytes = 14;
    public const int Ipv4HeaderBytes = 20;
    public const int UdpHeaderBytes = 8;
    public const int IpUdpHeaderBytes = Ipv4HeaderBytes + UdpHeaderBytes;
    public const int EthernetUdpPayloadOffset = EthernetHeaderBytes + IpUdpHeaderBytes;
    public const int MaxPayloadBytes = 1472; // 1500-byte IPv4 MTU - 20 IPv4 - 8 UDP
    public const int MaxEthernetFrameBytes = EthernetHeaderBytes + 1500;
    public const byte Ipv4ProtocolUdp = 17;
    public const ushort EtherTypeIpv4 = 0x0800;

    public static int BuildEthernetUdpFrame(
        Span<byte> frame,
        ReadOnlySpan<byte> destinationMac,
        ReadOnlySpan<byte> sourceMac,
        ReadOnlySpan<byte> sourceIp,
        ReadOnlySpan<byte> destinationIp,
        ushort sourcePort,
        ushort destinationPort,
        ReadOnlySpan<byte> payload)
    {
        ValidatePayload(payload.Length);
        if (destinationMac.Length != 6) throw new ArgumentException("Destination MAC must be 6 bytes.", nameof(destinationMac));
        if (sourceMac.Length != 6) throw new ArgumentException("Source MAC must be 6 bytes.", nameof(sourceMac));
        int required = EthernetUdpPayloadOffset + payload.Length;
        if (frame.Length < required)
        {
            throw new ArgumentException($"Ethernet UDP frame needs {required} bytes but the destination span has {frame.Length}.", nameof(frame));
        }

        destinationMac.CopyTo(frame.Slice(0, 6));
        sourceMac.CopyTo(frame.Slice(6, 6));
        BinaryPrimitives.WriteUInt16BigEndian(frame.Slice(12, 2), EtherTypeIpv4);
        _ = BuildIpv4UdpPacket(frame.Slice(EthernetHeaderBytes), sourceIp, destinationIp, sourcePort, destinationPort, payload);
        return required;
    }

    public static int BuildIpv4UdpPacket(
        Span<byte> packet,
        ReadOnlySpan<byte> sourceIp,
        ReadOnlySpan<byte> destinationIp,
        ushort sourcePort,
        ushort destinationPort,
        ReadOnlySpan<byte> payload)
    {
        ValidatePayload(payload.Length);
        if (sourceIp.Length != 4) throw new ArgumentException("Source IPv4 address must be 4 bytes.", nameof(sourceIp));
        if (destinationIp.Length != 4) throw new ArgumentException("Destination IPv4 address must be 4 bytes.", nameof(destinationIp));
        int totalIpLength = IpUdpHeaderBytes + payload.Length;
        if (packet.Length < totalIpLength)
        {
            throw new ArgumentException($"IPv4 UDP packet needs {totalIpLength} bytes but the destination span has {packet.Length}.", nameof(packet));
        }

        Span<byte> ip = packet.Slice(0, Ipv4HeaderBytes);
        ip.Clear();
        ip[0] = 0x45; // version 4, IHL 5
        ip[1] = 0; // DSCP/ECN
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(2, 2), checked((ushort)totalIpLength));
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(4, 2), 0); // identification
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(6, 2), 0x4000); // DF
        ip[8] = 64; // TTL
        ip[9] = Ipv4ProtocolUdp;
        sourceIp.CopyTo(ip.Slice(12, 4));
        destinationIp.CopyTo(ip.Slice(16, 4));
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(10, 2), ComputeIpv4HeaderChecksum(ip));

        Span<byte> udp = packet.Slice(Ipv4HeaderBytes, UdpHeaderBytes);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(4, 2), checked((ushort)(UdpHeaderBytes + payload.Length)));
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(6, 2), 0); // no UDP checksum (IPv4)
        payload.CopyTo(packet.Slice(IpUdpHeaderBytes));
        return totalIpLength;
    }

    public static ushort ComputeIpv4HeaderChecksum(ReadOnlySpan<byte> header)
    {
        if (header.Length < Ipv4HeaderBytes) throw new ArgumentException("An IPv4 header is at least 20 bytes.", nameof(header));
        uint sum = 0;
        for (int offset = 0; offset < Ipv4HeaderBytes; offset += 2)
        {
            if (offset == 10) continue; // checksum field itself
            sum += BinaryPrimitives.ReadUInt16BigEndian(header.Slice(offset, 2));
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    public static bool IsValidIpv4HeaderChecksum(ReadOnlySpan<byte> header)
    {
        if (header.Length < Ipv4HeaderBytes) return false;
        uint sum = 0;
        for (int offset = 0; offset < Ipv4HeaderBytes; offset += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(header.Slice(offset, 2));
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return sum == 0xFFFF;
    }

    private static void ValidatePayload(int length)
    {
        if (length < 16)
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, "The benchmark payload must be at least 16 bytes for the sequence/timestamp header.");
        }

        if (length > MaxPayloadBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(length), length, $"The benchmark payload must not exceed {MaxPayloadBytes} bytes so the IPv4 packet fits a 1500-byte MTU.");
        }
    }
}
