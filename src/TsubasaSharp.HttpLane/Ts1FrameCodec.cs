using System.Buffers;
using System.Buffers.Binary;

namespace TsubasaSharp.HttpLane;

/// <summary>Wire-level errors detected while decoding the T1 frame envelope.</summary>
public enum Ts1FrameError
{
    /// <summary><c>frame_len</c> was zero, so the frame does not even contain a kind byte.</summary>
    ZeroFrameLength,

    /// <summary>The kind byte is not defined by the v1 T1 frame format.</summary>
    UnknownFrameKind,

    /// <summary>The frame is <c>CODED_BLOCK</c> (0x11), which this pass-through implementation does not accept.</summary>
    UnsupportedFrameKind,

    /// <summary><c>frame_len</c> exceeds <c>Mps + 1</c> for the configured session.</summary>
    FrameTooLarge,

    /// <summary>The byte stream ended in the middle of a header or payload.</summary>
    TruncatedFrame,
}

/// <summary>A T1 frame-envelope protocol error. The malformed frame is never delivered to the packet callback.</summary>
public sealed class Ts1ProtocolException : Exception
{
    /// <summary>Creates a protocol error with its machine-readable classification.</summary>
    public Ts1ProtocolException(
        Ts1FrameError error,
        string message,
        uint? frameLength = null,
        byte? frameKind = null)
        : base(message)
    {
        Error = error;
        FrameLength = frameLength;
        FrameKind = frameKind;
    }

    /// <summary>The classification of the malformed frame envelope.</summary>
    public Ts1FrameError Error { get; }

    /// <summary>The declared <c>frame_len</c>, when at least four header bytes were available.</summary>
    public uint? FrameLength { get; }

    /// <summary>The declared kind byte, when it was available and relevant.</summary>
    public byte? FrameKind { get; }
}

/// <summary>Receives a decoded TS1 packet payload. The span is only valid for the duration of the callback.</summary>
public delegate void Ts1PacketHandler(ReadOnlySpan<byte> payload);

/// <summary>
/// Codec for the T1 <c>TS1_PACKET</c> frame envelope: big-endian u32 <c>frame_len</c> (bytes after the length),
/// u8 <c>frame_kind</c> = 0x01, then the opaque TS1 packet payload. The frame is independent of HTTP/2 DATA
/// frame boundaries. <c>CODED_BLOCK</c> (0x11) is not implemented in this pass-through slice and is rejected.
/// </summary>
public sealed class Ts1FrameCodec
{
    /// <summary>Size of the T1 frame header (u32 length plus u8 kind).</summary>
    public const int HeaderSize = 5;

    /// <summary>Frame kind for one pass-through TS1 packet.</summary>
    public const byte PacketKind = 0x01;

    /// <summary>Frame kind reserved for the optional model-2 coded block format; unsupported here.</summary>
    public const byte CodedBlockKind = 0x11;

    /// <summary>Minimum payload size of a valid TS1 packet (its fixed header is eight bytes).</summary>
    public const int MinimumPacketSize = 8;

    /// <summary>Default session Mps used when a caller does not choose one explicitly.</summary>
    public const int DefaultMaxPacketSize = 16 * 1024;

    /// <summary>Smallest Mps allowed by the TS1 carrier contract.</summary>
    public const int MinimumMaxPacketSize = 64;

    /// <summary>Largest Mps representable by the TS1 session-wide uint16 Mps field.</summary>
    public const int MaximumMaxPacketSize = ushort.MaxValue;

    /// <summary>Creates a frame codec for a session with the supplied fixed maximum TS1 packet size (Mps).</summary>
    /// <param name="maxPacketSize">The session Mps, in bytes, in the range 64..65535.</param>
    public Ts1FrameCodec(int maxPacketSize = DefaultMaxPacketSize)
    {
        if (maxPacketSize is < MinimumMaxPacketSize or > MaximumMaxPacketSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxPacketSize),
                maxPacketSize,
                $"Mps must be between {MinimumMaxPacketSize} and {MaximumMaxPacketSize} bytes.");
        }

        MaxPacketSize = maxPacketSize;
    }

    /// <summary>The session-wide maximum TS1 packet payload size (Mps), excluding the five-byte T1 frame header.</summary>
    public int MaxPacketSize { get; }

    /// <summary>The largest legal value of <c>frame_len</c> (<c>Mps + 1</c>).</summary>
    public int MaxFrameLength => checked(MaxPacketSize + 1);

    /// <summary>Bounded body-read scratch size: normally 64 KiB, growing only when one header-inclusive maximum frame is larger.</summary>
    internal int GetReceiveBufferSize() => Math.Max(64 * 1024, checked(HeaderSize + MaxFrameLength));

    /// <summary>Creates an independent incremental decoder for this frame format.</summary>
    public Ts1FrameDecoder CreateDecoder() => new(MaxPacketSize);

    /// <summary>
    /// Encodes exactly one TS1 packet as one <c>TS1_PACKET</c> frame and returns a new byte array.
    /// The sender contract requires packet lengths of 8..Mps; shorter and larger packets are rejected here.
    /// </summary>
    public byte[] EncodePacket(ReadOnlySpan<byte> packet)
    {
        ValidatePacketForSending(packet);
        byte[] frame = new byte[checked(HeaderSize + packet.Length)];
        WriteFrame(frame, packet);
        return frame;
    }

    /// <summary>
    /// Encodes exactly one TS1 packet as one <c>TS1_PACKET</c> frame into <paramref name="destination"/>.
    /// </summary>
    public void EncodePacket(ReadOnlySpan<byte> packet, IBufferWriter<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ValidatePacketForSending(packet);
        Span<byte> frame = destination.GetSpan(checked(HeaderSize + packet.Length));
        WriteFrame(frame, packet);
        destination.Advance(HeaderSize + packet.Length);
    }

    internal PooledFrame EncodePacketPooled(ReadOnlySpan<byte> packet)
    {
        ValidatePacketForSending(packet);
        int frameLength = checked(HeaderSize + packet.Length);
        byte[] frame = ArrayPool<byte>.Shared.Rent(frameLength);
        try
        {
            WriteFrame(frame, packet);
            return new PooledFrame(frame, frameLength);
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(frame);
            throw;
        }
    }

    private void WriteFrame(Span<byte> frame, ReadOnlySpan<byte> packet)
    {
        BinaryPrimitives.WriteUInt32BigEndian(frame, checked((uint)(packet.Length + 1)));
        frame[4] = PacketKind;
        packet.CopyTo(frame[HeaderSize..]);
    }

    private void ValidatePacketForSending(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < MinimumPacketSize || packet.Length > MaxPacketSize)
        {
            throw new ArgumentOutOfRangeException(
                nameof(packet),
                packet.Length,
                $"A sent TS1 packet must contain between {MinimumPacketSize} and {MaxPacketSize} bytes.");
        }
    }
}
