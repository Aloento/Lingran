using TsubasaSharp.Exit;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Wire constants and codecs for the optional RFC 9221 DATAGRAM UDP exit carried by
/// QUIC-STREAM/1. A UDP association is a reliable client-initiated bidirectional control
/// stream that starts with <see cref="ControlStreamTag"/> followed by the unchanged
/// <see cref="UdpExitProtocol.EncodeOpen(UdpExitRequest)"/> bytes, and receives the unchanged
/// three-byte <see cref="UdpExitProtocol.EncodeStatus(UdpExitStatus)"/> status. Data moves in
/// sibling DATAGRAM frames as <c>u32 big-endian flow_id | u8 version=1 | u8 kind=0x02 | payload</c>.
/// </summary>
public static class QuicStreamDatagramProtocol
{
    /// <summary>Fixed first byte of a UDP control stream; TCP flow streams carry no tag.</summary>
    public const byte ControlStreamTag = 0x02;

    /// <summary>The DATAGRAM payload version byte (same value as <see cref="UdpExitProtocol.Version"/>).</summary>
    public const byte Version = UdpExitProtocol.Version;

    /// <summary>The DATAGRAM payload kind for UDP data (same value as <see cref="UdpExitProtocol.DataKind"/>).</summary>
    public const byte DataKind = UdpExitProtocol.DataKind;

    /// <summary>The fixed DATAGRAM header length: four-byte flow id, version and kind.</summary>
    public const int DatagramHeaderLength = 6;

    /// <summary>Bounded receive queue used to drain datagrams before admission and to buffer QUIC DATAGRAM frames.</summary>
    public const int ReceiveQueueCapacity = 32;

    /// <summary>Encodes a UDP control-stream opening: one tag byte followed by the unchanged UdpExitProtocol OPEN.</summary>
    /// <param name="request">The validated numeric UDP destination.</param>
    /// <returns>A new 10-byte IPv4 or 22-byte IPv6 control-stream prefix.</returns>
    public static byte[] EncodeControlOpen(UdpExitRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] body = UdpExitProtocol.EncodeOpen(request);
        byte[] encoded = new byte[1 + body.Length];
        encoded[0] = ControlStreamTag;
        body.CopyTo(encoded, 1);
        return encoded;
    }

    /// <summary>Strictly decodes a complete tagged UDP control-stream opening.</summary>
    /// <param name="controlOpen">Exactly the one-byte tag plus the 9-byte IPv4 or 21-byte IPv6 OPEN.</param>
    /// <param name="request">The decoded destination when the method returns true; otherwise null.</param>
    /// <param name="error">The codec failure, or <see cref="UdpExitProtocolError.None"/> on success.</param>
    /// <returns>True when the bytes are a valid tagged UDP OPEN.</returns>
    public static bool TryDecodeControlOpen(ReadOnlySpan<byte> controlOpen, out UdpExitRequest? request, out UdpExitProtocolError error)
    {
        request = null;
        if (controlOpen.Length == 0)
        {
            error = UdpExitProtocolError.Truncated;
            return false;
        }
        if (controlOpen[0] != ControlStreamTag)
        {
            error = UdpExitProtocolError.InvalidKind;
            return false;
        }
        if (!UdpExitProtocol.TryDecodeClientMessage(controlOpen[1..], out UdpExitClientMessage? message, out error))
            return false;
        if (message is not UdpExitClientMessage.Open open)
        {
            error = UdpExitProtocolError.InvalidKind;
            return false;
        }
        request = open.Request;
        return true;
    }

    /// <summary>Returns the largest UDP payload that fits one DATAGRAM frame with the six-byte header.</summary>
    /// <param name="maxDatagramSendSize">The negotiated QUIC DATAGRAM send size, including the header.</param>
    /// <returns>Zero when no datagram can carry even the header, otherwise at most 65507 bytes.</returns>
    public static int GetMaxUdpPayload(int maxDatagramSendSize)
    {
        if (maxDatagramSendSize <= DatagramHeaderLength) return 0;
        return Math.Min(UdpExitProtocol.MaxDatagramPayloadBytes, maxDatagramSendSize - DatagramHeaderLength);
    }

    /// <summary>Encodes one DATAGRAM payload with the six-byte flow id/version/kind header.</summary>
    /// <param name="flowId">The association's control-stream QUIC stream id.</param>
    /// <param name="payload">Zero to 65507 opaque UDP payload bytes.</param>
    /// <returns>A new array with the header followed by the exact payload.</returns>
    public static byte[] EncodeDatagram(uint flowId, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > UdpExitProtocol.MaxDatagramPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(payload), "A UDP payload cannot exceed 65507 bytes.");
        byte[] encoded = new byte[DatagramHeaderLength + payload.Length];
        WriteDatagramHeader(flowId, encoded);
        payload.CopyTo(encoded.AsSpan(DatagramHeaderLength));
        return encoded;
    }

    /// <summary>Writes the six-byte flow id/version/kind DATAGRAM header into an existing buffer without allocating.</summary>
    /// <param name="flowId">The association's control-stream QUIC stream id.</param>
    /// <param name="destination">A span of at least <see cref="DatagramHeaderLength"/> bytes.</param>
    public static void WriteDatagramHeader(uint flowId, Span<byte> destination)
    {
        if (destination.Length < DatagramHeaderLength)
            throw new ArgumentException("A DATAGRAM header needs six bytes.", nameof(destination));
        destination[0] = (byte)(flowId >> 24);
        destination[1] = (byte)(flowId >> 16);
        destination[2] = (byte)(flowId >> 8);
        destination[3] = (byte)flowId;
        destination[4] = Version;
        destination[5] = DataKind;
    }

    /// <summary>Decodes the fixed DATAGRAM header, leaving unknown-flow and lifecycle checks to the owner.</summary>
    /// <param name="datagram">The complete RFC 9221 DATAGRAM frame payload.</param>
    /// <param name="flowId">The decoded big-endian flow id when valid; otherwise zero.</param>
    /// <param name="payloadOffset">Six when valid; otherwise zero.</param>
    /// <returns>True only for a datagram with a complete header, version 1 and kind 0x02.</returns>
    public static bool TryDecodeDatagram(ReadOnlySpan<byte> datagram, out uint flowId, out int payloadOffset)
    {
        flowId = 0;
        payloadOffset = 0;
        if (datagram.Length < DatagramHeaderLength) return false;
        if (datagram[4] != Version || datagram[5] != DataKind) return false;
        flowId = ((uint)datagram[0] << 24) | ((uint)datagram[1] << 16) | ((uint)datagram[2] << 8) | datagram[3];
        payloadOffset = DatagramHeaderLength;
        return true;
    }
}
