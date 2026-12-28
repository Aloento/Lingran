using System.Buffers.Binary;

namespace TsubasaSharp.V1.H3Bridge;

internal enum FabricFrameType : byte
{
    Open = 1,
    Data = 2,
    Close = 3,
}

internal readonly struct FabricFrame
{
    public FabricFrame(FabricFrameType type, ReadOnlyMemory<byte> payload)
    {
        Type = type;
        Payload = payload;
    }

    public FabricFrameType Type { get; }

    public ReadOnlyMemory<byte> Payload { get; }
}

/// <summary>Reads and writes the fixed-header fabric frames. Internal; the public surface is the lane.</summary>
internal static class FabricFrameCodec
{
    public static ValueTask<FabricFrame> ReadOpenAsync(Stream stream, CancellationToken cancellationToken)
    {
        return ReadFrameAsync(stream, firstFrame: true, maxDatagramPayload: 0, cancellationToken);
    }

    public static ValueTask<FabricFrame> ReadNextAsync(Stream stream, int maxDatagramPayload, CancellationToken cancellationToken)
    {
        return ReadFrameAsync(stream, firstFrame: false, maxDatagramPayload, cancellationToken);
    }

    public static byte[] Encode(FabricFrameType type, ReadOnlyMemory<byte> payload)
    {
        byte[] frame = new byte[FabricProtocol.FrameHeaderSize + payload.Length];
        frame[0] = FabricProtocol.Version;
        frame[1] = (byte)type;
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(4, 4), (uint)payload.Length);
        payload.Span.CopyTo(frame.AsSpan(FabricProtocol.FrameHeaderSize));
        return frame;
    }

    private static async ValueTask<FabricFrame> ReadFrameAsync(
        Stream stream,
        bool firstFrame,
        int maxDatagramPayload,
        CancellationToken cancellationToken)
    {
        byte[] header = new byte[FabricProtocol.FrameHeaderSize];
        int headerBytes = await stream.ReadAtLeastAsync(header, header.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        if (headerBytes == 0)
        {
            throw new FabricLaneClosedException(firstFrame
                ? "The fabric peer closed before sending OPEN."
                : "The fabric peer closed the transport before CLOSE.");
        }

        if (headerBytes != header.Length)
        {
            throw new FabricLaneClosedException("The fabric peer closed the transport in the middle of a frame header.");
        }

        if (header[0] != FabricProtocol.Version)
        {
            throw new FabricProtocolException("The fabric frame version is not supported.");
        }

        if (header[2] != 0 || header[3] != 0)
        {
            throw new FabricProtocolException("The fabric frame reserved field must be zero.");
        }

        FabricFrameType type = (FabricFrameType)header[1];
        uint length = BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(4, 4));

        if (firstFrame)
        {
            if (type != FabricFrameType.Open)
            {
                throw new FabricProtocolException("The first fabric frame must be OPEN.");
            }

            if (length is < 1 or > FabricProtocol.MaxOpenPayloadSize)
            {
                throw new FabricProtocolException("The OPEN payload length is out of range.");
            }

            ReadOnlyMemory<byte> openPayload = await ReadPayloadAsync(stream, (int)length, cancellationToken).ConfigureAwait(false);
            return new FabricFrame(type, openPayload);
        }

        switch (type)
        {
            case FabricFrameType.Data:
                if (length == 0)
                {
                    throw new FabricProtocolException("A DATA frame must not be empty.");
                }

                if (length > (uint)maxDatagramPayload)
                {
                    throw new FabricProtocolException("The DATA payload exceeds the lane limit.");
                }

                ReadOnlyMemory<byte> payload = await ReadPayloadAsync(stream, (int)length, cancellationToken).ConfigureAwait(false);
                return new FabricFrame(type, payload);
            case FabricFrameType.Close:
                if (length != 0)
                {
                    throw new FabricProtocolException("A CLOSE frame must not carry a payload.");
                }

                return new FabricFrame(type, ReadOnlyMemory<byte>.Empty);
            case FabricFrameType.Open:
                throw new FabricProtocolException("A second OPEN frame is not allowed.");
            default:
                throw new FabricProtocolException("The fabric frame type is not known.");
        }
    }

    private static async ValueTask<ReadOnlyMemory<byte>> ReadPayloadAsync(Stream stream, int length, CancellationToken cancellationToken)
    {
        byte[] payload = new byte[length];
        int bytes = await stream.ReadAtLeastAsync(payload, length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        if (bytes != length)
        {
            throw new FabricLaneClosedException("The fabric peer closed the transport in the middle of a frame payload.");
        }

        return payload;
    }
}
