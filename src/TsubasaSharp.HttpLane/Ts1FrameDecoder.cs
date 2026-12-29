using System.Buffers.Binary;

namespace TsubasaSharp.HttpLane;

/// <summary>
/// Incremental, single-frame-bounded decoder for T1 <c>TS1_PACKET</c> frames. Call <see cref="Feed(ReadOnlySpan{byte}, Ts1PacketHandler)"/> with
/// arbitrary byte chunks from the HTTP/2 body, then <see cref="Complete"/> at stream EOF. A malformed header is
/// rejected before any payload buffer is allocated, and malformed payloads are never passed to the handler.
/// </summary>
public sealed class Ts1FrameDecoder
{
    private readonly int _maxPacketSize;
    private readonly int _maxFrameLength;
    private readonly byte[] _header = new byte[Ts1FrameCodec.HeaderSize];
    private int _headerCount;
    private uint _frameLength;
    private int _payloadLength;
    private int _payloadReceived;
    private byte[]? _payloadBuffer;
    private bool _awaitingPayload;
    private bool _failed;
    private bool _completed;
    private ReadOnlyMemory<byte> _currentPayload;

    internal Ts1FrameDecoder(int maxPacketSize)
    {
        _maxPacketSize = maxPacketSize;
        _maxFrameLength = checked(maxPacketSize + 1);
    }

    /// <summary>True once a protocol error or an incomplete frame at EOF has permanently stopped this decoder.</summary>
    public bool IsFailed => _failed;

    /// <summary>True after a clean <see cref="Complete"/> call.</summary>
    public bool IsCompleted => _completed;

    /// <summary>True while a validated frame is waiting for payload bytes or arriving in fragments.</summary>
    public bool HasIncompleteFrame => _headerCount != 0 || _awaitingPayload;

    /// <summary>
    /// Consumes the next chunk of body bytes. Every complete, valid <c>TS1_PACKET</c> payload invokes
    /// <paramref name="onPacket"/> once with a span valid only during that callback. A protocol error throws
    /// <see cref="Ts1ProtocolException"/>, permanently fails the decoder, and never invokes the callback for the
    /// offending frame.
    /// </summary>
    public void Feed(ReadOnlySpan<byte> bytes, Ts1PacketHandler onPacket)
    {
        ArgumentNullException.ThrowIfNull(onPacket);
        FeedCore(bytes, ReadOnlyMemory<byte>.Empty, onPacket);
    }

    /// <summary>
    /// Internal zero-copy form for a body read buffer. The callback receives memory valid only during that callback.
    /// </summary>
    internal void Feed(ReadOnlyMemory<byte> bytes, Action<ReadOnlyMemory<byte>> onPacket)
    {
        ArgumentNullException.ThrowIfNull(onPacket);
        try
        {
            FeedCore(bytes.Span, bytes, _ => onPacket(_currentPayload));
        }
        finally
        {
            // Never retain a caller's read buffer after the feed returns or throws.
            _currentPayload = ReadOnlyMemory<byte>.Empty;
        }
    }

    private void FeedCore(ReadOnlySpan<byte> bytes, ReadOnlyMemory<byte> backingMemory, Ts1PacketHandler onPacket)
    {
        ThrowIfUnusable();

        int offset = 0;
        while (offset < bytes.Length)
        {
            if (!_awaitingPayload)
            {
                while (_headerCount < Ts1FrameCodec.HeaderSize && offset < bytes.Length)
                {
                    _header[_headerCount++] = bytes[offset++];
                    if (_headerCount == 4)
                    {
                        ValidateLength();
                    }
                }

                if (_headerCount < Ts1FrameCodec.HeaderSize)
                {
                    return;
                }

                ValidateKind();
                _headerCount = 0;
                _payloadLength = checked((int)_frameLength - 1);
                _payloadReceived = 0;
                _awaitingPayload = true;

                if (_payloadLength == 0)
                {
                    ResetFrame();
                    _currentPayload = ReadOnlyMemory<byte>.Empty;
                    onPacket(ReadOnlySpan<byte>.Empty);
                    continue;
                }
            }

            int remaining = _payloadLength - _payloadReceived;
            int available = bytes.Length - offset;

            if (_payloadBuffer is null && available >= remaining)
            {
                ReadOnlySpan<byte> payload = bytes.Slice(offset, remaining);
                _currentPayload = backingMemory.IsEmpty ? ReadOnlyMemory<byte>.Empty : backingMemory.Slice(offset, remaining);
                offset += remaining;
                ResetFrame();
                onPacket(payload);
                continue;
            }

            _payloadBuffer ??= new byte[_maxPacketSize];
            int take = Math.Min(remaining, available);
            bytes.Slice(offset, take).CopyTo(_payloadBuffer.AsSpan(_payloadReceived, take));
            _payloadReceived += take;
            offset += take;

            if (_payloadReceived == _payloadLength)
            {
                int payloadLength = _payloadLength;
                byte[] payloadBuffer = _payloadBuffer;
                _currentPayload = payloadBuffer.AsMemory(0, payloadLength);
                ResetFrame();
                onPacket(payloadBuffer.AsSpan(0, payloadLength));
            }
        }
    }

    /// <summary>
    /// Signals body EOF. Throws <see cref="Ts1ProtocolException"/> if the stream ended in the middle of a header
    /// or payload; a clean EOF is idempotent.
    /// </summary>
    public void Complete()
    {
        if (_failed)
        {
            throw new InvalidOperationException("The T1 frame decoder has already failed and cannot be reused.");
        }

        if (_completed)
        {
            return;
        }

        if (_headerCount != 0 || _awaitingPayload)
        {
            _failed = true;
            uint? frameLength = _headerCount >= 4 || _awaitingPayload ? _frameLength : null;
            byte? frameKind = _awaitingPayload ? Ts1FrameCodec.PacketKind : null;
            ResetFrame();
            throw new Ts1ProtocolException(
                Ts1FrameError.TruncatedFrame,
                "The HTTP/2 body ended in the middle of a T1 frame.",
                frameLength,
                frameKind);
        }

        _completed = true;
    }

    private void ValidateLength()
    {
        _frameLength = BinaryPrimitives.ReadUInt32BigEndian(_header.AsSpan(0, 4));
        if (_frameLength == 0)
        {
            Fail(Ts1FrameError.ZeroFrameLength, "T1 frame_len must not be zero.", _frameLength, frameKind: null);
        }

        if (_frameLength > (uint)_maxFrameLength)
        {
            Fail(
                Ts1FrameError.FrameTooLarge,
                $"T1 frame_len {_frameLength} exceeds the configured maximum of {_maxFrameLength}.",
                _frameLength,
                frameKind: null);
        }
    }

    private void ValidateKind()
    {
        byte kind = _header[4];
        if (kind == Ts1FrameCodec.PacketKind)
        {
            return;
        }

        if (kind == Ts1FrameCodec.CodedBlockKind)
        {
            Fail(
                Ts1FrameError.UnsupportedFrameKind,
                "CODED_BLOCK (0x11) frames are not supported by this pass-through T1 implementation.",
                _frameLength,
                kind);
        }

        Fail(
            Ts1FrameError.UnknownFrameKind,
            $"Unknown T1 frame kind 0x{kind:X2}.",
            _frameLength,
            kind);
    }

    private void Fail(Ts1FrameError error, string message, uint? frameLength, byte? frameKind)
    {
        _failed = true;
        ResetFrame();
        throw new Ts1ProtocolException(error, message, frameLength, frameKind);
    }

    private void ResetFrame()
    {
        _headerCount = 0;
        _frameLength = 0;
        _payloadLength = 0;
        _payloadReceived = 0;
        _awaitingPayload = false;
    }

    private void ThrowIfUnusable()
    {
        if (_failed)
        {
            throw new InvalidOperationException("The T1 frame decoder has already failed and cannot be reused.");
        }

        if (_completed)
        {
            throw new InvalidOperationException("The T1 frame decoder has already reached a clean EOF.");
        }
    }
}
