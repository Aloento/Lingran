using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Lingran.Exit;

/// <summary>Builds and matches raw ICMP/ICMPv6 echo messages; shared with the socket transport and tests.</summary>
internal static class IcmpEchoPacket
{
    internal const int HeaderLength = 8;
    private const byte Ipv4EchoRequest = 8;
    private const byte Ipv4EchoReply = 0;
    private const byte Ipv6EchoRequest = 128;
    private const byte Ipv6EchoReply = 129;

    internal static int BuildRequest(
        Span<byte> destination,
        IPAddress source,
        IPAddress destinationAddress,
        ushort identifier,
        ushort sequence,
        ReadOnlySpan<byte> payload,
        bool computeChecksum)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destinationAddress);
        bool ipv6 = destinationAddress.AddressFamily == AddressFamily.InterNetworkV6;
        if (source.AddressFamily != destinationAddress.AddressFamily)
            throw new ArgumentException("The ICMP source and destination address families must match.");
        int length = HeaderLength + payload.Length;
        if (destination.Length < length)
            throw new ArgumentException("The destination buffer is smaller than the echo request.", nameof(destination));
        Span<byte> message = destination[..length];
        message[0] = ipv6 ? Ipv6EchoRequest : Ipv4EchoRequest;
        message[1] = 0;
        message[2] = 0;
        message[3] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(message.Slice(4, 2), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(message.Slice(6, 2), sequence);
        payload.CopyTo(message[HeaderLength..]);
        if (computeChecksum)
        {
            ushort checksum = ipv6
                ? ComputeIpv6Checksum(source, destinationAddress, message)
                : ComputeChecksum(message);
            BinaryPrimitives.WriteUInt16BigEndian(message.Slice(2, 2), checksum);
        }
        return length;
    }

    internal static bool TryParseReply(
        ReadOnlyMemory<byte> message,
        bool rawIpv4Socket,
        bool rawIpv6Socket,
        IPAddress expectedSource,
        ushort expectedIdentifier,
        bool enforceIdentifier,
        ushort expectedSequence,
        ReadOnlySpan<byte> expectedPayload,
        out ReadOnlyMemory<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(expectedSource);
        payload = default;
        bool ipv6 = expectedSource.AddressFamily == AddressFamily.InterNetworkV6;
        ReadOnlySpan<byte> span = message.Span;
        if (rawIpv4Socket)
        {
            if (ipv6 || span.Length < 20 || (span[0] >> 4) != 4) return false;
            int headerLength = (span[0] & 0x0F) * 4;
            if (headerLength < 20 || headerLength > span.Length || span[9] != 1) return false;
            if (!span.Slice(12, 4).SequenceEqual(expectedSource.GetAddressBytes())) return false;
            message = message[headerLength..];
            span = message.Span;
        }
        else if (rawIpv6Socket)
        {
            if (!ipv6) return false;
            if (span.Length >= 40 && (span[0] >> 4) == 6)
            {
                if (span[6] != 58) return false;
                if (!span.Slice(8, 16).SequenceEqual(expectedSource.GetAddressBytes())) return false;
                message = message[40..];
                span = message.Span;
            }
        }
        if (span.Length < HeaderLength) return false;
        byte expectedType = ipv6 ? Ipv6EchoReply : Ipv4EchoReply;
        if (span[0] != expectedType || span[1] != 0) return false;
        if (!ipv6 && ComputeChecksum(span) != 0) return false;
        if (enforceIdentifier && BinaryPrimitives.ReadUInt16BigEndian(span.Slice(4, 2)) != expectedIdentifier) return false;
        if (BinaryPrimitives.ReadUInt16BigEndian(span.Slice(6, 2)) != expectedSequence) return false;
        ReadOnlyMemory<byte> body = message[HeaderLength..];
        if (!body.Span.SequenceEqual(expectedPayload)) return false;
        payload = body;
        return true;
    }

    internal static ushort ComputeChecksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int index = 0;
        while (index + 1 < data.Length)
        {
            sum += (uint)((data[index] << 8) | data[index + 1]);
            index += 2;
        }
        if (index < data.Length) sum += (uint)(data[index] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    internal static ushort ComputeIpv6Checksum(IPAddress source, IPAddress destination, ReadOnlySpan<byte> message)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        byte[] sourceBytes = source.GetAddressBytes();
        byte[] destinationBytes = destination.GetAddressBytes();
        if (source.AddressFamily != AddressFamily.InterNetworkV6 || destination.AddressFamily != AddressFamily.InterNetworkV6
            || sourceBytes.Length != 16 || destinationBytes.Length != 16)
            throw new ArgumentException("The IPv6 checksum requires IPv6 source and destination addresses.");
        uint sum = 0;
        AddWords(ref sum, sourceBytes);
        AddWords(ref sum, destinationBytes);
        sum += (uint)((message.Length >> 16) & 0xFFFF);
        sum += (uint)(message.Length & 0xFFFF);
        sum += 58;
        AddWords(ref sum, message);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static void AddWords(ref uint sum, ReadOnlySpan<byte> data)
    {
        int index = 0;
        while (index + 1 < data.Length)
        {
            sum += (uint)((data[index] << 8) | data[index + 1]);
            index += 2;
        }
        if (index < data.Length) sum += (uint)(data[index] << 8);
    }
}