using System.Buffers.Binary;
using System.Net.Security;
using Lingran.Exit;

namespace Lingran.TlsTcp;

/// <summary>Frame kinds carried inside the TLS 1.3 T1 tunnel. Values are wire constants.</summary>
public enum TlsTcpFrameType : byte
{
    Open = 1,
    OpenResult = 2,
    Data = 3,
    WindowUpdate = 4,
    Fin = 5,
    Reset = 6,
}

/// <summary>Decoded 10-byte frame header. Flags are reserved and must be zero.</summary>
public readonly record struct TlsTcpFrameHeader(TlsTcpFrameType Type, byte Flags, uint FlowId, int PayloadLength);

/// <summary>Thrown when a peer violates the T1 framing, state or flow-control rules; the connection is failed closed.</summary>
public sealed class TlsTcpProtocolException : IOException
{
    public TlsTcpProtocolException(string code, string message) : base(message) => Code = code;

    /// <summary>Stable machine-readable violation code (never contains peer data).</summary>
    public string Code { get; }
}

/// <summary>Raised when the remote exit answered an OPEN with a non-Success TcpExitStatus.</summary>
public sealed class TlsTcpOpenRejectedException : Exception
{
    public TlsTcpOpenRejectedException(TcpExitStatus status) : base("The T1 exit rejected the TCP flow with status " + status + ".")
        => Status = status;

    public TcpExitStatus Status { get; }
}

/// <summary>
/// T1 wire constants and helpers. The protocol runs only inside a real TLS 1.3 stream over TCP with ALPN
/// <see cref="Alpn"/>. It deliberately defines no TCP header, ACK, SACK or retransmission scheme: TCP and the
/// kernel congestion controller own reliability and capacity; T1 only multiplexes flows with bounded receiver
/// credit. Every frame is a 10-byte big-endian header (type, flags, flowId, payloadLength) followed by payload.
/// </summary>
public static class TlsTcpProtocol
{
    /// <summary>Exact ALPN identifier for T1.</summary>
    public const string Alpn = "ts1-tls-tcp/1";

    /// <summary>Prebuilt ALPN value for <see cref="SslApplicationProtocol"/> options.</summary>
    public static SslApplicationProtocol ApplicationProtocol { get; } = new(Alpn);

    /// <summary>TS1Q admission version reused unchanged inside TLS.</summary>
    public const byte AdmissionVersion = 1;

    /// <summary>Frame header length in bytes.</summary>
    public const int HeaderSize = 10;

    /// <summary>Maximum DATA payload carried in one frame.</summary>
    public const int MaxDataPayload = 64 * 1024;

    /// <summary>Upper bound on credit either side may grant to a single flow (matches the largest configurable window).</summary>
    // Advertised flow credit is capped at 16 MiB per flow; config/options may choose 4 KiB..16 MiB.
    public const int MaxFlowWindowBytes = 16 * 1024 * 1024;

    /// <summary>Exact payload length of a WindowUpdate frame (u32 big-endian credit).</summary>
    public const int WindowUpdatePayloadLength = 4;

    /// <summary>Exact payload length of an OpenResult frame (existing 2-byte TcpExit response).</summary>
    public const int OpenResultPayloadLength = TcpExitProtocol.ResponseLength;

    /// <summary>Encodes a frame header into the first 10 bytes of <paramref name="destination"/>.</summary>
    public static void WriteHeader(Span<byte> destination, TlsTcpFrameType type, uint flowId, int payloadLength)
    {
        if (destination.Length < HeaderSize) throw new ArgumentException("The destination is shorter than a T1 header.", nameof(destination));
        if (payloadLength < 0) throw new ArgumentOutOfRangeException(nameof(payloadLength));
        destination[0] = (byte)type;
        destination[1] = 0;
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(2, 4), flowId);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(6, 4), checked((uint)payloadLength));
    }

    /// <summary>Decodes a 10-byte header without trusting its payload.</summary>
    public static TlsTcpFrameHeader ReadHeader(ReadOnlySpan<byte> source)
    {
        if (source.Length < HeaderSize) throw new TlsTcpProtocolException("frame.header_truncated", "The T1 frame header is truncated.");
        byte rawType = source[0];
        if (rawType is < (byte)TlsTcpFrameType.Open or > (byte)TlsTcpFrameType.Reset)
            throw new TlsTcpProtocolException("frame.unknown_type", "The T1 frame type is unknown.");
        byte flags = source[1];
        if (flags != 0) throw new TlsTcpProtocolException("frame.flags_nonzero", "T1 frame flags are reserved and must be zero.");
        uint flowId = BinaryPrimitives.ReadUInt32BigEndian(source.Slice(2, 4));
        uint length = BinaryPrimitives.ReadUInt32BigEndian(source.Slice(6, 4));
        if (length > int.MaxValue) throw new TlsTcpProtocolException("frame.length_invalid", "The T1 frame payload length is out of range.");
        return new TlsTcpFrameHeader((TlsTcpFrameType)rawType, flags, flowId, (int)length);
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
            throw new TlsTcpProtocolException("window.length_invalid", "A T1 WindowUpdate payload must be exactly four bytes.");
        uint credit = BinaryPrimitives.ReadUInt32BigEndian(payload);
        if (credit == 0) throw new TlsTcpProtocolException("window.zero_credit", "A T1 WindowUpdate must grant positive credit.");
        return credit;
    }
}
