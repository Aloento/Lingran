using System.Buffers.Binary;

namespace Lingran.TunnelCore;

/// <summary>Frame kinds carried inside a reliable byte-stream tunnel (TLS-TCP and FastTCP share these wire constants).</summary>
public enum TunnelFrameType : byte
{
    Open = 1,
    OpenResult = 2,
    Data = 3,
    WindowUpdate = 4,
    Fin = 5,
    Reset = 6,
}

/// <summary>Decoded 10-byte frame header. Flags are reserved and must be zero.</summary>
public readonly record struct TunnelFrameHeader(TunnelFrameType Type, byte Flags, uint FlowId, int PayloadLength);

/// <summary>Thrown when a peer violates the tunnel framing, state or flow-control rules; the session fails closed.</summary>
public sealed class TunnelProtocolException : IOException
{
    public TunnelProtocolException(string code, string message) : base(message) => Code = code;

    /// <summary>Stable machine-readable violation code (never contains peer data).</summary>
    public string Code { get; }
}

/// <summary>Raised when the remote exit answered an OPEN with a non-Success TcpExitStatus.</summary>
public sealed class TunnelOpenRejectedException : Exception
{
    public TunnelOpenRejectedException(Lingran.Exit.TcpExitStatus status)
        : base("The tunnel exit rejected the flow with status " + status + ".") => Status = status;

    public Lingran.Exit.TcpExitStatus Status { get; }
}

/// <summary>
/// Shared tunnel wire framing. The protocol runs inside an authenticated TLS 1.3 stream of a real reliable
/// transport (kernel TCP for TLS-TCP and FastTCP for the raw carrier). It deliberately defines no transport reliability, window
/// scaling, congestion control or retransmission: the carrier owns those. Every frame is a 10-byte big-endian
/// header (type, flags, flowId, payloadLength) followed by payload; flow credit is bounded per flow.
/// </summary>
public static class TunnelProtocol
{
    /// <summary>Frame header length in bytes.</summary>
    public const int HeaderSize = 10;

    /// <summary>Maximum DATA payload carried in one frame.</summary>
    public const int MaxDataPayload = 64 * 1024;

    // Outbound DATA frames carry at most one TLS record worth of header+payload: .NET 11 SslStream
    // writes at most 16354 plaintext bytes per record (16384 - 5 header - 16 tag - 9 nonce/inner type),
    // and 16354 also fits one 16384-byte BouncyCastle portable record. One frame per record write makes
    // every frame a single stream write, so the shared writer can put a queued control frame ahead of
    // the next frame without ever splitting a frame, and limits how long a control frame can wait behind
    // carrier backpressure to one TLS record. Receivers still accept the full 65536-byte MaxDataPayload;
    // the wire protocol and framing are unchanged.
    // The TLS-TCP multi-carrier striped stream adds a 12-byte sequence/length header per chunk; sizing the mux
    // frame to 16354 - 12 keeps one DATA frame + its striped header equal to exactly one TLS record on one
    // carrier (no tiny tail chunk, no extra record per frame). Non-striped TLS-TCP carriers simply see a frame
    // that still fits one record.
    internal const int StripedChunkHeaderSize = 12;
    internal const int OutboundDataPayload = 16354 - StripedChunkHeaderSize - HeaderSize;

    // One flow write is sliced into up to four one-record frames per writer hand-off so the single writer
    // re-checks the control queue between frames without a producer round trip per record.
    internal const int OutboundDataChunk = 4 * OutboundDataPayload;

    /// <summary>Upper bound on credit either side may grant to a single flow.</summary>
    public const int MaxFlowWindowBytes = 32 * 1024 * 1024;

    /// <summary>Exact payload length of a WindowUpdate frame (u32 big-endian credit).</summary>
    public const int WindowUpdatePayloadLength = 4;

    /// <summary>Exact payload length of an OpenResult frame (existing 2-byte TcpExit response).</summary>
    public const int OpenResultPayloadLength = Lingran.Exit.TcpExitProtocol.ResponseLength;

    /// <summary>Encodes a frame header into the first 10 bytes of <paramref name="destination"/>.</summary>
    public static void WriteHeader(Span<byte> destination, TunnelFrameType type, uint flowId, int payloadLength)
    {
        if (destination.Length < HeaderSize) throw new ArgumentException("The destination is shorter than a tunnel header.", nameof(destination));
        if (payloadLength < 0) throw new ArgumentOutOfRangeException(nameof(payloadLength));
        destination[0] = (byte)type;
        destination[1] = 0;
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(2, 4), flowId);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(6, 4), checked((uint)payloadLength));
    }

    /// <summary>Decodes a 10-byte header without trusting its payload.</summary>
    public static TunnelFrameHeader ReadHeader(ReadOnlySpan<byte> source)
    {
        if (source.Length < HeaderSize) throw new TunnelProtocolException("frame.header_truncated", "The tunnel frame header is truncated.");
        byte rawType = source[0];
        if (rawType is < (byte)TunnelFrameType.Open or > (byte)TunnelFrameType.Reset)
            throw new TunnelProtocolException("frame.unknown_type", "The tunnel frame type is unknown.");
        byte flags = source[1];
        if (flags != 0) throw new TunnelProtocolException("frame.flags_nonzero", "Tunnel frame flags are reserved and must be zero.");
        uint flowId = BinaryPrimitives.ReadUInt32BigEndian(source.Slice(2, 4));
        uint length = BinaryPrimitives.ReadUInt32BigEndian(source.Slice(6, 4));
        if (length > int.MaxValue) throw new TunnelProtocolException("frame.length_invalid", "The tunnel frame payload length is out of range.");
        return new TunnelFrameHeader((TunnelFrameType)rawType, flags, flowId, (int)length);
    }

    /// <summary>Encodes a u32 big-endian WindowUpdate payload.</summary>
    public static byte[] EncodeWindowUpdate(uint credit)
    {
        if (credit == 0) throw new ArgumentOutOfRangeException(nameof(credit), "A window update must grant positive credit.");
        byte[] payload = new byte[WindowUpdatePayloadLength];
        BinaryPrimitives.WriteUInt32BigEndian(payload, credit);
        return payload;
    }

    /// <summary>Decodes a WindowUpdate payload; zero is a protocol violation.</summary>
    public static uint DecodeWindowUpdate(ReadOnlySpan<byte> payload)
    {
        if (payload.Length != WindowUpdatePayloadLength)
            throw new TunnelProtocolException("window.length_invalid", "A WindowUpdate payload must be exactly four bytes.");
        uint credit = BinaryPrimitives.ReadUInt32BigEndian(payload);
        if (credit == 0) throw new TunnelProtocolException("window.zero_credit", "A WindowUpdate must grant positive credit.");
        return credit;
    }
}
