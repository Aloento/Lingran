using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.Gateway;

/// <summary>Transport protocols understood by the userspace L3 gateway adapter.</summary>
public enum GatewayIpProtocol : byte
{
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
    Icmpv6 = 58,
}

/// <summary>ICMP message families relevant to a bounded gateway policy.</summary>
public enum GatewayIcmpKind
{
    None,
    EchoRequest,
    EchoReply,
    DestinationUnreachable,
    TimeExceeded,
    PacketTooBig,
    ParameterProblem,
    Other,
}

/// <summary>Why a packet was rejected before it could enter a flow.</summary>
public enum GatewayIpPacketError
{
    None,
    Truncated,
    UnsupportedVersion,
    LengthMismatch,
    InvalidHeader,
    HeaderChecksum,
    Fragmented,
    ExtensionHeader,
    UnsupportedProtocol,
    InvalidTransportHeader,
    TransportChecksum,
}

/// <summary>Validated metadata for one complete IPv4 or IPv6 packet. Address properties are never logged by this library.</summary>
public readonly record struct GatewayIpPacketInfo(
    AddressFamily AddressFamily,
    GatewayIpProtocol Protocol,
    IPAddress SourceAddress,
    IPAddress DestinationAddress,
    int PayloadOffset,
    int PayloadLength,
    ushort SourcePort,
    ushort DestinationPort,
    GatewayIcmpKind IcmpKind,
    byte IcmpType,
    byte IcmpCode,
    int PacketLength)
{
    public bool IsIpv6 => AddressFamily == AddressFamily.InterNetworkV6;
}

/// <summary>
/// Validates a single, complete IP packet. The adapter does not consume GSO/GRO aggregates and does
/// not reassemble fragments: both are rejected explicitly instead of being guessed or split.
/// </summary>
public static class GatewayIpPacket
{
    public static bool TryParse(ReadOnlySpan<byte> packet, out GatewayIpPacketInfo info, out GatewayIpPacketError error)
    {
        info = default;
        error = GatewayIpPacketError.None;
        if (packet.Length == 0) return Fail(out info, out error, GatewayIpPacketError.Truncated);
        return (packet[0] >> 4) switch
        {
            4 => ParseIPv4(packet, out info, out error),
            6 => ParseIPv6(packet, out info, out error),
            _ => Fail(out info, out error, GatewayIpPacketError.UnsupportedVersion),
        };
    }

    private static bool ParseIPv4(ReadOnlySpan<byte> packet, out GatewayIpPacketInfo info, out GatewayIpPacketError error)
    {
        info = default;
        error = GatewayIpPacketError.None;
        if (packet.Length < 20) return Fail(out info, out error, GatewayIpPacketError.Truncated);
        int headerLength = (packet[0] & 0x0f) * 4;
        if (headerLength < 20) return Fail(out info, out error, GatewayIpPacketError.InvalidHeader);
        if (packet.Length < headerLength) return Fail(out info, out error, GatewayIpPacketError.Truncated);
        int totalLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        if (totalLength < headerLength) return Fail(out info, out error, GatewayIpPacketError.InvalidHeader);
        if (totalLength > packet.Length) return Fail(out info, out error, GatewayIpPacketError.Truncated);
        if (totalLength != packet.Length) return Fail(out info, out error, GatewayIpPacketError.LengthMismatch);
        ushort fragment = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        if ((fragment & 0x2000) != 0 || (fragment & 0x1fff) != 0)
            return Fail(out info, out error, GatewayIpPacketError.Fragmented);
        if ((fragment & 0x8000) != 0) return Fail(out info, out error, GatewayIpPacketError.InvalidHeader);
        if (packet[8] == 0) return Fail(out info, out error, GatewayIpPacketError.InvalidHeader);
        if (Fold(AddBytes(0, packet.Slice(0, headerLength))) != 0xffff)
            return Fail(out info, out error, GatewayIpPacketError.HeaderChecksum);
        byte protocol = packet[9];
        GatewayIpProtocol mapped;
        switch (protocol)
        {
            case (byte)GatewayIpProtocol.Icmp: mapped = GatewayIpProtocol.Icmp; break;
            case (byte)GatewayIpProtocol.Tcp: mapped = GatewayIpProtocol.Tcp; break;
            case (byte)GatewayIpProtocol.Udp: mapped = GatewayIpProtocol.Udp; break;
            default: return Fail(out info, out error, GatewayIpPacketError.UnsupportedProtocol);
        }
        ReadOnlySpan<byte> source = packet.Slice(12, 4);
        ReadOnlySpan<byte> destination = packet.Slice(16, 4);
        return ParseTransport(packet, AddressFamily.InterNetwork, mapped, source, destination, headerLength, totalLength - headerLength, out info, out error);
    }

    private static bool ParseIPv6(ReadOnlySpan<byte> packet, out GatewayIpPacketInfo info, out GatewayIpPacketError error)
    {
        info = default;
        error = GatewayIpPacketError.None;
        if (packet.Length < 40) return Fail(out info, out error, GatewayIpPacketError.Truncated);
        int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        if (payloadLength == 0) return Fail(out info, out error, GatewayIpPacketError.LengthMismatch);
        int totalLength = 40 + payloadLength;
        if (totalLength > packet.Length) return Fail(out info, out error, GatewayIpPacketError.Truncated);
        if (totalLength != packet.Length) return Fail(out info, out error, GatewayIpPacketError.LengthMismatch);
        if (packet[7] == 0) return Fail(out info, out error, GatewayIpPacketError.InvalidHeader);
        byte nextHeader = packet[6];
        if (IsExtensionHeader(nextHeader)) return Fail(out info, out error, GatewayIpPacketError.ExtensionHeader);
        GatewayIpProtocol mapped;
        switch (nextHeader)
        {
            case (byte)GatewayIpProtocol.Tcp: mapped = GatewayIpProtocol.Tcp; break;
            case (byte)GatewayIpProtocol.Udp: mapped = GatewayIpProtocol.Udp; break;
            case (byte)GatewayIpProtocol.Icmpv6: mapped = GatewayIpProtocol.Icmpv6; break;
            default: return Fail(out info, out error, GatewayIpPacketError.UnsupportedProtocol);
        }
        ReadOnlySpan<byte> source = packet.Slice(8, 16);
        ReadOnlySpan<byte> destination = packet.Slice(24, 16);
        return ParseTransport(packet, AddressFamily.InterNetworkV6, mapped, source, destination, 40, payloadLength, out info, out error);
    }

    private static bool IsExtensionHeader(byte nextHeader) => nextHeader is 0 or 43 or 44 or 50 or 51 or 60 or 135 or 139 or 140;

    private static bool ParseTransport(ReadOnlySpan<byte> packet, AddressFamily family, GatewayIpProtocol protocol,
        ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination, int payloadOffset, int payloadLength,
        out GatewayIpPacketInfo info, out GatewayIpPacketError error)
    {
        info = default;
        error = GatewayIpPacketError.None;
        ReadOnlySpan<byte> payload = packet.Slice(payloadOffset, payloadLength);
        ushort sourcePort = 0;
        ushort destinationPort = 0;
        GatewayIcmpKind icmpKind = GatewayIcmpKind.None;
        byte icmpType = 0;
        byte icmpCode = 0;
        switch (protocol)
        {
            case GatewayIpProtocol.Tcp:
                if (payload.Length < 20) return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                sourcePort = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(0, 2));
                destinationPort = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2, 2));
                if (sourcePort == 0 || destinationPort == 0) return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                int tcpHeaderLength = (payload[12] >> 4) * 4;
                if (tcpHeaderLength < 20 || tcpHeaderLength > payload.Length)
                    return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                if (!HasValidTransportChecksum(family, protocol, source, destination, payload))
                    return Fail(out info, out error, GatewayIpPacketError.TransportChecksum);
                break;
            case GatewayIpProtocol.Udp:
                if (payload.Length < 8) return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                sourcePort = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(0, 2));
                destinationPort = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2, 2));
                if (sourcePort == 0 || destinationPort == 0) return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                if (BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(4, 2)) != payload.Length)
                    return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                if (BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(6, 2)) == 0)
                {
                    if (family == AddressFamily.InterNetworkV6)
                        return Fail(out info, out error, GatewayIpPacketError.TransportChecksum);
                }
                else if (!HasValidTransportChecksum(family, protocol, source, destination, payload))
                {
                    return Fail(out info, out error, GatewayIpPacketError.TransportChecksum);
                }
                break;
            case GatewayIpProtocol.Icmp:
                if (payload.Length < 8) return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                if (!HasValidIcmpChecksum(family, protocol, source, destination, payload))
                    return Fail(out info, out error, GatewayIpPacketError.TransportChecksum);
                icmpType = payload[0];
                icmpCode = payload[1];
                icmpKind = icmpType switch
                {
                    8 => GatewayIcmpKind.EchoRequest,
                    0 => GatewayIcmpKind.EchoReply,
                    3 => GatewayIcmpKind.DestinationUnreachable,
                    11 => GatewayIcmpKind.TimeExceeded,
                    12 => GatewayIcmpKind.ParameterProblem,
                    _ => GatewayIcmpKind.Other,
                };
                break;
            case GatewayIpProtocol.Icmpv6:
                if (payload.Length < 8) return Fail(out info, out error, GatewayIpPacketError.InvalidTransportHeader);
                if (!HasValidTransportChecksum(family, protocol, source, destination, payload))
                    return Fail(out info, out error, GatewayIpPacketError.TransportChecksum);
                icmpType = payload[0];
                icmpCode = payload[1];
                icmpKind = icmpType switch
                {
                    128 => GatewayIcmpKind.EchoRequest,
                    129 => GatewayIcmpKind.EchoReply,
                    1 => GatewayIcmpKind.DestinationUnreachable,
                    2 => GatewayIcmpKind.PacketTooBig,
                    3 => GatewayIcmpKind.TimeExceeded,
                    4 => GatewayIcmpKind.ParameterProblem,
                    _ => GatewayIcmpKind.Other,
                };
                break;
            default:
                return Fail(out info, out error, GatewayIpPacketError.UnsupportedProtocol);
        }
        info = new GatewayIpPacketInfo(
            family, protocol, new IPAddress(source), new IPAddress(destination), payloadOffset, payloadLength,
            sourcePort, destinationPort, icmpKind, icmpType, icmpCode, payloadOffset + payloadLength);
        return true;
    }

    private static bool HasValidIcmpChecksum(AddressFamily family, GatewayIpProtocol protocol, ReadOnlySpan<byte> source,
        ReadOnlySpan<byte> destination, ReadOnlySpan<byte> payload)
    {
        // ICMPv4 checksum covers only the ICMP message. ICMPv6 includes the IPv6 pseudo-header.
        if (family == AddressFamily.InterNetwork) return Fold(AddBytes(0, payload)) == 0xffff;
        return HasValidTransportChecksum(family, protocol, source, destination, payload);
    }

    private static bool HasValidTransportChecksum(AddressFamily family, GatewayIpProtocol protocol,
        ReadOnlySpan<byte> source, ReadOnlySpan<byte> destination, ReadOnlySpan<byte> payload)
    {
        uint sum = 0;
        sum = AddBytes(sum, source);
        sum = AddBytes(sum, destination);
        sum += (uint)protocol;
        sum += (uint)(payload.Length >> 16);
        sum += (uint)(payload.Length & 0xffff);
        sum = AddBytes(sum, payload);
        return Fold(sum) == 0xffff;
    }

    private static uint AddBytes(uint sum, ReadOnlySpan<byte> bytes)
    {
        int i = 0;
        for (; i + 1 < bytes.Length; i += 2)
            sum += (uint)((bytes[i] << 8) | bytes[i + 1]);
        if (i < bytes.Length) sum += (uint)(bytes[i] << 8);
        return sum;
    }

    private static uint Fold(uint sum)
    {
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return sum & 0xffff;
    }

    private static bool Fail(out GatewayIpPacketInfo info, out GatewayIpPacketError error, GatewayIpPacketError value)
    {
        info = default;
        error = value;
        return false;
    }
}
