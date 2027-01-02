using System.Buffers.Binary;
using System.Net.Sockets;

namespace Lingran.Client.Net;

/// <summary>Decoded ICMPv4/ICMPv6 header. Echo fields are meaningful for echo messages.</summary>
public readonly struct ParsedIcmpMessage
{
    public IpVersion Version { get; internal init; }
    public byte Type { get; internal init; }
    public byte Code { get; internal init; }
    public ushort Checksum { get; internal init; }
    public ushort Identifier { get; internal init; }
    public ushort SequenceNumber { get; internal init; }
    public int PayloadOffset { get; internal init; }
    public int PayloadLength { get; internal init; }

    /// <summary>True for an IPv4 type 8 code 0 or IPv6 type 128 code 0 Echo Request.</summary>
    public bool IsEchoRequest => Code == 0 && ((Version == IpVersion.IPv4 && Type == IcmpCodec.EchoRequestIPv4) || (Version == IpVersion.IPv6 && Type == IcmpCodec.EchoRequestIPv6));

    /// <summary>True for an IPv4 type 0 code 0 or IPv6 type 129 code 0 Echo Reply.</summary>
    public bool IsEchoReply => Code == 0 && ((Version == IpVersion.IPv4 && Type == IcmpCodec.EchoReplyIPv4) || (Version == IpVersion.IPv6 && Type == IcmpCodec.EchoReplyIPv6));

    public ReadOnlySpan<byte> GetPayload(ReadOnlySpan<byte> ipPacket) => ipPacket.Slice(PayloadOffset, PayloadLength);
}

/// <summary>ICMPv4 / ICMPv6 header parsing and checksum helpers.</summary>
public static class IcmpCodec
{
    public const int HeaderLength = 8;
    public const byte EchoReplyIPv4 = 0;
    public const byte EchoRequestIPv4 = 8;
    public const byte EchoRequestIPv6 = 128;
    public const byte EchoReplyIPv6 = 129;
    public const int MaxEchoPayloadIPv4 = ushort.MaxValue - IpPacketCodec.MinIPv4HeaderLength - HeaderLength;
    public const int MaxEchoPayloadIPv6 = ushort.MaxValue - HeaderLength;

    public static bool TryParse(ReadOnlySpan<byte> packet, in ParsedIpPacket ip, out ParsedIcmpMessage icmp, out PacketError error, bool verifyChecksum = true)
    {
        icmp = default;
        error = PacketError.None;
        if (ip.IsFragmented) { error = PacketError.Fragmented; return false; }

        byte expectedProtocol = ip.Version == IpVersion.IPv4 ? IpProtocol.Icmp : IpProtocol.IcmpV6;
        if (ip.Protocol != expectedProtocol) { error = PacketError.InvalidIcmpHeader; return false; }

        int start = ip.PayloadOffset;
        int length = ip.PayloadLength;
        if (start < 0 || length < 0 || start > packet.Length - length) { error = PacketError.TruncatedPacket; return false; }
        if (length < HeaderLength) { error = PacketError.TooShort; return false; }

        ReadOnlySpan<byte> span = packet.Slice(start, length);
        if (verifyChecksum && !VerifyChecksum(ip.AddressFamily, ip.Source, ip.Destination, span))
        {
            error = PacketError.BadTransportChecksum;
            return false;
        }

        icmp = new ParsedIcmpMessage
        {
            Version = ip.Version,
            Type = span[0],
            Code = span[1],
            Checksum = BinaryPrimitives.ReadUInt16BigEndian(span[2..]),
            Identifier = BinaryPrimitives.ReadUInt16BigEndian(span[4..]),
            SequenceNumber = BinaryPrimitives.ReadUInt16BigEndian(span[6..]),
            PayloadOffset = start + HeaderLength,
            PayloadLength = length - HeaderLength,
        };
        return true;
    }

    public static ParsedIcmpMessage Parse(ReadOnlySpan<byte> packet, in ParsedIpPacket ip, bool verifyChecksum = true)
    {
        if (!TryParse(packet, ip, out var icmp, out var error, verifyChecksum)) throw new PacketFormatException(error);
        return icmp;
    }

    /// <summary>Computes the ICMPv4 checksum or the ICMPv6 pseudo-header checksum with the checksum field ignored.</summary>
    public static ushort ComputeChecksum(AddressFamily family, IpAddress source, IpAddress destination, ReadOnlySpan<byte> icmpMessage)
    {
        if (icmpMessage.Length < HeaderLength) throw new ArgumentException("ICMP message is shorter than its header.", nameof(icmpMessage));
        uint sum;
        if (family == AddressFamily.InterNetwork)
        {
            if (!source.IsIPv4 || !destination.IsIPv4) throw new ArgumentException("ICMPv4 checksum requires IPv4 addresses.");
            sum = TransportChecksum.AccumulateTransport(0, icmpMessage, 2);
        }
        else if (family == AddressFamily.InterNetworkV6)
        {
            if (!source.IsIPv6 || !destination.IsIPv6) throw new ArgumentException("ICMPv6 checksum requires IPv6 addresses.");
            sum = TransportChecksum.AccumulatePseudoHeader(0, family, source, destination, IpProtocol.IcmpV6, icmpMessage.Length);
            sum = TransportChecksum.AccumulateTransport(sum, icmpMessage, 2);
        }
        else
        {
            throw new ArgumentOutOfRangeException(nameof(family), "Only IPv4 and IPv6 are supported.");
        }

        return InternetChecksum.Finish(sum);
    }

    /// <summary>Verifies the checksum stored at offset 2 of <paramref name="icmpMessage"/>.</summary>
    public static bool VerifyChecksum(AddressFamily family, IpAddress source, IpAddress destination, ReadOnlySpan<byte> icmpMessage)
    {
        if (icmpMessage.Length < HeaderLength) throw new ArgumentException("ICMP message is shorter than its header.", nameof(icmpMessage));
        ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(icmpMessage[2..]);
        return ComputeChecksum(family, source, destination, icmpMessage) == checksum;
    }
}
