using System.Net;
using System.Net.Sockets;

namespace Lingran.FastTcp.Appearance;

/// <summary>
/// IPv4/IPv6 + TCP appearance framing for FastTCP v2. One StreamCore datagram is carried whole as the TCP payload;
/// sequence and acknowledgment numbers advance only for appearance and demultiplexing. This layer never retransmits,
/// reorders, paces, performs congestion control or reassembles a byte stream. The optional outer TLS application-data
/// record look lives in <see cref="FakeTcpTlsRecordLook"/> and is enabled through flow capability negotiation.
/// </summary>
public static class FakeTcpAppearanceCodec
{
    public const int DefaultMss = 1460;
    public const ushort DefaultWindow = 64240;
    public const byte DefaultWindowScale = 7;

    public static byte[] BuildSynOptions(int mss = DefaultMss, int windowScale = DefaultWindowScale, bool sackPermitted = true, uint? timestampValue = null, uint? timestampEcho = null)
        => FastTcpPacketWriter.BuildSynOptions(mss, windowScale, sackPermitted, timestampValue, timestampEcho);

    public static byte[] BuildPacket(
        IPEndPoint source, IPEndPoint destination, uint sequenceNumber, uint acknowledgmentNumber,
        FastTcpFlags flags, ReadOnlySpan<byte> payload = default, ushort window = DefaultWindow, ReadOnlySpan<byte> options = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);
        return FastTcpPacketWriter.Build(source.Address, source.Port, destination.Address, destination.Port,
            sequenceNumber, acknowledgmentNumber, flags, window, payload, options);
    }

    /// <summary>Writes one packet into a reusable destination buffer and returns its exact byte length.</summary>
    public static int BuildPacket(
        Span<byte> destination, IPEndPoint source, IPEndPoint destinationEndPoint, uint sequenceNumber, uint acknowledgmentNumber,
        FastTcpFlags flags, ReadOnlySpan<byte> payload = default, ushort window = DefaultWindow, ReadOnlySpan<byte> options = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destinationEndPoint);
        return FastTcpPacketWriter.Write(destination, source.Address, source.Port, destinationEndPoint.Address, destinationEndPoint.Port,
            sequenceNumber, acknowledgmentNumber, flags, window, payload, options);
    }

    public static byte[] BuildData(IPEndPoint source, IPEndPoint destination, uint sequenceNumber, uint acknowledgmentNumber,
        ReadOnlySpan<byte> payload, ushort window = DefaultWindow, ReadOnlySpan<byte> options = default)
        => BuildPacket(source, destination, sequenceNumber, acknowledgmentNumber, FastTcpFlags.Ack | FastTcpFlags.Psh, payload, window, options);

    public static byte[] BuildTimestampOptions(uint timestampValue, uint timestampEcho)
        => FastTcpPacketWriter.BuildTimestampOptions(timestampValue, timestampEcho);

    /// <summary>Writes one data packet into a reusable destination buffer and returns its exact byte length.</summary>
    public static int BuildData(Span<byte> destination, IPEndPoint source, IPEndPoint destinationEndPoint, uint sequenceNumber,
        uint acknowledgmentNumber, ReadOnlySpan<byte> payload, ushort window = DefaultWindow)
        => BuildPacket(destination, source, destinationEndPoint, sequenceNumber, acknowledgmentNumber,
            FastTcpFlags.Ack | FastTcpFlags.Psh, payload, window);

    public static bool TryParse(ReadOnlyMemory<byte> raw, out FastTcpPacket packet, out FastTcpParseError error)
        => FastTcpPacketCodec.TryParse(raw, out packet, out error);

    public static bool IsAppearanceData(FastTcpPacket packet)
        => packet.Payload.Length > 0 && packet.HasFlag(FastTcpFlags.Ack) && !packet.HasFlag(FastTcpFlags.Syn) && !packet.HasFlag(FastTcpFlags.Rst);

    internal static bool IsAppearanceData(FastTcpFlags flags, int payloadLength)
        => payloadLength > 0 && (flags & FastTcpFlags.Ack) != 0 && (flags & (FastTcpFlags.Syn | FastTcpFlags.Rst)) == 0;
}
