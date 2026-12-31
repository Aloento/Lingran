using System.Text;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public abstract record QuicFrame;
public sealed record QuicPaddingFrame(int Length) : QuicFrame;
public sealed record QuicPingFrame : QuicFrame;
public sealed record QuicAckRange(ulong Smallest, ulong Largest);
public sealed record QuicAckFrame(ulong LargestAcknowledged, ulong AckDelay, ulong RangeCount, ulong FirstRange, IReadOnlyList<QuicAckRange>? Ranges = null) : QuicFrame;
public sealed record QuicCryptoFrame(ulong Offset, byte[] Data) : QuicFrame;
public sealed record QuicStreamFrame(ulong StreamId, ulong Offset, bool Fin, byte[] Data) : QuicFrame;
public sealed record QuicResetStreamFrame(ulong StreamId, ulong ErrorCode, ulong FinalSize) : QuicFrame;
public sealed record QuicStopSendingFrame(ulong StreamId, ulong ErrorCode) : QuicFrame;
public sealed record QuicMaxDataFrame(ulong MaximumData) : QuicFrame;
public sealed record QuicMaxStreamDataFrame(ulong StreamId, ulong MaximumStreamData) : QuicFrame;
public sealed record QuicMaxStreamsFrame(bool Bidirectional, ulong MaximumStreams) : QuicFrame;
public sealed record QuicDataBlockedFrame(ulong DataLimit) : QuicFrame;
public sealed record QuicStreamDataBlockedFrame(ulong StreamId, ulong StreamDataLimit) : QuicFrame;
public sealed record QuicStreamsBlockedFrame(bool Bidirectional, ulong StreamLimit) : QuicFrame;
public sealed record QuicRetireConnectionIdFrame(ulong SequenceNumber) : QuicFrame;
public sealed record QuicDatagramFrame(bool HasLength, byte[] Data) : QuicFrame;
public sealed record QuicConnectionCloseFrame(bool IsApplication, ulong ErrorCode, ulong? FrameType, string Reason) : QuicFrame;
public sealed record QuicHandshakeDoneFrame : QuicFrame;
public sealed record QuicNewConnectionIdFrame(ulong SequenceNumber, ulong RetirePriorTo, byte[] ConnectionId, byte[] ResetToken) : QuicFrame;
public sealed record QuicPathFrame(byte Type, byte[] Data) : QuicFrame;
public sealed record QuicOtherFrame(byte Type) : QuicFrame;

public static class QuicFrameParser
{
    public static IReadOnlyList<QuicFrame> Parse(ReadOnlySpan<byte> plaintext)
    {
        var frames = new List<QuicFrame>();
        int position = 0;
        while (position < plaintext.Length)
        {
            byte type = plaintext[position];
            if (type == 0x00)
            {
                int start = position;
                while (position < plaintext.Length && plaintext[position] == 0x00) position++;
                frames.Add(new QuicPaddingFrame(position - start));
                continue;
            }
            position++;
            switch (type)
            {
                case 0x01:
                    frames.Add(new QuicPingFrame());
                    break;
                case 0x02:
                case 0x03:
                {
                    (ulong largest, position) = ReadVarInt(plaintext, position, "ACK largest acknowledged");
                    (ulong delay, position) = ReadVarInt(plaintext, position, "ACK delay");
                    (ulong rangeCount, position) = ReadVarInt(plaintext, position, "ACK range count");
                    (ulong firstRange, position) = ReadVarInt(plaintext, position, "ACK first range");
                    if (rangeCount > 4096) throw new QuicProtocolException("QUIC ACK range count is unreasonably large.");
                    if (firstRange > largest) throw new QuicProtocolException("QUIC ACK first range exceeds largest acknowledged.");
                    var ranges = new List<QuicAckRange> { new(checked(largest - firstRange), largest) };
                    ulong previousSmallest = checked(largest - firstRange);
                    for (ulong i = 0; i < rangeCount; i++)
                    {
                        (ulong gap, int afterGap) = ReadVarInt(plaintext, position, "ACK gap");
                        position = afterGap;
                        (ulong additional, int afterAdditional) = ReadVarInt(plaintext, position, "ACK additional range");
                        position = afterAdditional;
                        if (previousSmallest < gap + 2) throw new QuicProtocolException("QUIC ACK gap underflows the packet number space.");
                        ulong nextLargest = previousSmallest - gap - 2;
                        if (additional > nextLargest) throw new QuicProtocolException("QUIC ACK additional range underflows the packet number space.");
                        ulong nextSmallest = nextLargest - additional;
                        ranges.Add(new QuicAckRange(nextSmallest, nextLargest));
                        previousSmallest = nextSmallest;
                    }
                    if (type == 0x03)
                    {
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK ECN ect0");
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK ECN ect1");
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK ECN ce");
                    }
                    frames.Add(new QuicAckFrame(largest, delay, rangeCount, firstRange, ranges));
                    break;
                }
                case 0x04:
                {
                    (ulong streamId, int p1) = ReadVarInt(plaintext, position, "RESET_STREAM id");
                    (ulong errorCode, int p2) = ReadVarInt(plaintext, p1, "RESET_STREAM error code");
                    (ulong finalSize, int p3) = ReadVarInt(plaintext, p2, "RESET_STREAM final size");
                    position = p3;
                    frames.Add(new QuicResetStreamFrame(streamId, errorCode, finalSize));
                    break;
                }
                case 0x05:
                {
                    (ulong streamId, int p1) = ReadVarInt(plaintext, position, "STOP_SENDING id");
                    (ulong errorCode, int p2) = ReadVarInt(plaintext, p1, "STOP_SENDING error code");
                    position = p2;
                    frames.Add(new QuicStopSendingFrame(streamId, errorCode));
                    break;
                }
                case 0x06:
                {
                    (ulong offset, position) = ReadVarInt(plaintext, position, "CRYPTO offset");
                    (ulong length, position) = ReadVarInt(plaintext, position, "CRYPTO length");
                    if (length > (ulong)(plaintext.Length - position)) throw new QuicProtocolException("Truncated QUIC CRYPTO frame.");
                    byte[] data = plaintext.Slice(position, (int)length).ToArray();
                    position += (int)length;
                    frames.Add(new QuicCryptoFrame(offset, data));
                    break;
                }
                case 0x07:
                {
                    (ulong length, position) = ReadVarInt(plaintext, position, "NEW_TOKEN length");
                    if (length > (ulong)(plaintext.Length - position)) throw new QuicProtocolException("Truncated QUIC NEW_TOKEN frame.");
                    position += (int)length;
                    frames.Add(new QuicOtherFrame(type));
                    break;
                }
                case >= 0x08 and <= 0x0f:
                {
                    (ulong streamId, position) = ReadVarInt(plaintext, position, "STREAM id");
                    ulong offset = 0;
                    if ((type & 0x04) != 0) (offset, position) = ReadVarInt(plaintext, position, "STREAM offset");
                    ulong length;
                    if ((type & 0x02) != 0)
                    {
                        (length, position) = ReadVarInt(plaintext, position, "STREAM length");
                        if (length > (ulong)(plaintext.Length - position)) throw new QuicProtocolException("Truncated QUIC STREAM frame.");
                    }
                    else length = (ulong)(plaintext.Length - position);
                    byte[] data = plaintext.Slice(position, (int)length).ToArray();
                    position += (int)length;
                    frames.Add(new QuicStreamFrame(streamId, offset, (type & 0x01) != 0, data));
                    break;
                }
                case 0x10:
                {
                    (ulong maximumData, int p1) = ReadVarInt(plaintext, position, "MAX_DATA");
                    position = p1;
                    frames.Add(new QuicMaxDataFrame(maximumData));
                    break;
                }
                case 0x11:
                {
                    (ulong streamId, int p1) = ReadVarInt(plaintext, position, "MAX_STREAM_DATA id");
                    (ulong maximumStreamData, int p2) = ReadVarInt(plaintext, p1, "MAX_STREAM_DATA limit");
                    position = p2;
                    frames.Add(new QuicMaxStreamDataFrame(streamId, maximumStreamData));
                    break;
                }
                case 0x12:
                case 0x13:
                {
                    (ulong maximumStreams, int p1) = ReadVarInt(plaintext, position, "MAX_STREAMS");
                    position = p1;
                    frames.Add(new QuicMaxStreamsFrame(type == 0x12, maximumStreams));
                    break;
                }
                case 0x14:
                {
                    (ulong dataLimit, int p1) = ReadVarInt(plaintext, position, "DATA_BLOCKED");
                    position = p1;
                    frames.Add(new QuicDataBlockedFrame(dataLimit));
                    break;
                }
                case 0x15:
                {
                    (ulong streamId, int p1) = ReadVarInt(plaintext, position, "STREAM_DATA_BLOCKED id");
                    (ulong streamDataLimit, int p2) = ReadVarInt(plaintext, p1, "STREAM_DATA_BLOCKED limit");
                    position = p2;
                    frames.Add(new QuicStreamDataBlockedFrame(streamId, streamDataLimit));
                    break;
                }
                case 0x16:
                case 0x17:
                {
                    (ulong streamLimit, int p1) = ReadVarInt(plaintext, position, "STREAMS_BLOCKED");
                    position = p1;
                    frames.Add(new QuicStreamsBlockedFrame(type == 0x16, streamLimit));
                    break;
                }
                case 0x18:
                {
                    (ulong sequence, position) = ReadVarInt(plaintext, position, "NEW_CONNECTION_ID sequence");
                    (ulong retirePriorTo, position) = ReadVarInt(plaintext, position, "NEW_CONNECTION_ID retire_prior_to");
                    if (position >= plaintext.Length) throw new QuicProtocolException("Truncated QUIC NEW_CONNECTION_ID frame.");
                    int cidLength = plaintext[position++];
                    if (cidLength < 1 || cidLength > 20 || position + cidLength + 16 > plaintext.Length) throw new QuicProtocolException("Invalid QUIC NEW_CONNECTION_ID frame.");
                    byte[] cid = plaintext.Slice(position, cidLength).ToArray();
                    position += cidLength;
                    byte[] resetToken = plaintext.Slice(position, 16).ToArray();
                    position += 16;
                    frames.Add(new QuicNewConnectionIdFrame(sequence, retirePriorTo, cid, resetToken));
                    break;
                }
                case 0x19:
                {
                    (ulong sequenceNumber, int p1) = ReadVarInt(plaintext, position, "RETIRE_CONNECTION_ID");
                    position = p1;
                    frames.Add(new QuicRetireConnectionIdFrame(sequenceNumber));
                    break;
                }
                case 0x1a:
                case 0x1b:
                {
                    if (plaintext.Length - position < 8) throw new QuicProtocolException("Truncated QUIC PATH frame.");
                    byte[] data = plaintext.Slice(position, 8).ToArray();
                    position += 8;
                    frames.Add(new QuicPathFrame(type, data));
                    break;
                }
                case 0x1c:
                {
                    (ulong errorCode, position) = ReadVarInt(plaintext, position, "CONNECTION_CLOSE error code");
                    (ulong frameType, position) = ReadVarInt(plaintext, position, "CONNECTION_CLOSE frame type");
                    (ulong reasonLength, position) = ReadVarInt(plaintext, position, "CONNECTION_CLOSE reason length");
                    if (reasonLength > (ulong)(plaintext.Length - position)) throw new QuicProtocolException("Truncated QUIC CONNECTION_CLOSE reason.");
                    string reason = Encoding.UTF8.GetString(plaintext.Slice(position, (int)reasonLength));
                    position += (int)reasonLength;
                    frames.Add(new QuicConnectionCloseFrame(false, errorCode, frameType, reason));
                    break;
                }
                case 0x1d:
                {
                    (ulong errorCode, position) = ReadVarInt(plaintext, position, "APPLICATION_CLOSE error code");
                    (ulong reasonLength, position) = ReadVarInt(plaintext, position, "APPLICATION_CLOSE reason length");
                    if (reasonLength > (ulong)(plaintext.Length - position)) throw new QuicProtocolException("Truncated QUIC APPLICATION_CLOSE reason.");
                    string reason = Encoding.UTF8.GetString(plaintext.Slice(position, (int)reasonLength));
                    position += (int)reasonLength;
                    frames.Add(new QuicConnectionCloseFrame(true, errorCode, null, reason));
                    break;
                }
                case 0x1e:
                    frames.Add(new QuicHandshakeDoneFrame());
                    break;
                case 0x30:
                case 0x31:
                {
                    ulong length;
                    if (type == 0x31)
                    {
                        (length, position) = ReadVarInt(plaintext, position, "DATAGRAM length");
                        if (length > (ulong)(plaintext.Length - position)) throw new QuicProtocolException("Truncated QUIC DATAGRAM frame.");
                    }
                    else length = (ulong)(plaintext.Length - position);
                    byte[] data = plaintext.Slice(position, (int)length).ToArray();
                    position += (int)length;
                    frames.Add(new QuicDatagramFrame(type == 0x31, data));
                    break;
                }
                default:
                    throw new QuicProtocolException("Unknown QUIC frame type 0x" + type.ToString("x2") + ".");
            }
        }
        return frames;
    }

    public static byte[] BuildAckFrame(ulong largestAcknowledged, ulong ackDelay = 0)
    {
        using var stream = new MemoryStream();
        stream.WriteByte(0x02);
        stream.Write(QuicVarInt.Encode(largestAcknowledged));
        stream.Write(QuicVarInt.Encode(ackDelay));
        stream.Write(QuicVarInt.Encode(0));
        stream.Write(QuicVarInt.Encode(0));
        return stream.ToArray();
    }

    public static byte[] BuildBoundedAckFrame(IReadOnlyList<QuicAckRange> rangesLargestFirst, int maxFrameBytes, ulong ackDelay = 0)
    {
        ArgumentNullException.ThrowIfNull(rangesLargestFirst);
        if (rangesLargestFirst.Count == 0) throw new ArgumentException("At least one ACK range is required.", nameof(rangesLargestFirst));
        if (maxFrameBytes < 32) throw new ArgumentOutOfRangeException(nameof(maxFrameBytes));
        QuicAckRange first = rangesLargestFirst[0];
        if (first.Smallest > first.Largest) throw new ArgumentException("Invalid ACK range.", nameof(rangesLargestFirst));
        int budget = maxFrameBytes - (1 + QuicVarInt.GetLength(first.Largest) + QuicVarInt.GetLength(ackDelay) + 8 + QuicVarInt.GetLength(first.Largest - first.Smallest));
        var selected = new List<QuicAckRange>(Math.Min(rangesLargestFirst.Count, 64)) { first };
        ulong previousSmallest = first.Smallest;
        for (int i = 1; i < rangesLargestFirst.Count; i++)
        {
            QuicAckRange range = rangesLargestFirst[i];
            if (range.Smallest > range.Largest || range.Largest >= previousSmallest || range.Largest + 2 > previousSmallest) break;
            int cost = QuicVarInt.GetLength(previousSmallest - range.Largest - 2) + QuicVarInt.GetLength(range.Largest - range.Smallest);
            if (cost > budget) break;
            selected.Add(range);
            budget -= cost;
            previousSmallest = range.Smallest;
        }
        return BuildAckFrame(selected, ackDelay);
    }

    /// <summary>Writes an ACK frame directly into a scratch buffer, selecting the largest prefix that fits the budget.</summary>
    internal static int BuildBoundedAckFrameInto(Span<byte> destination, ReadOnlySpan<QuicAckRange> rangesLargestFirst, int maxFrameBytes, ulong ackDelay = 0)
    {
        if (rangesLargestFirst.Length == 0) throw new ArgumentException("At least one ACK range is required.", nameof(rangesLargestFirst));
        if (maxFrameBytes < 32) throw new ArgumentOutOfRangeException(nameof(maxFrameBytes));
        QuicAckRange first = rangesLargestFirst[0];
        if (first.Smallest > first.Largest) throw new ArgumentException("Invalid ACK range.", nameof(rangesLargestFirst));
        int budget = maxFrameBytes - (1 + QuicVarInt.GetLength(first.Largest) + QuicVarInt.GetLength(ackDelay) + 8 + QuicVarInt.GetLength(first.Largest - first.Smallest));
        int count = 1;
        ulong previousSmallest = first.Smallest;
        for (int i = 1; i < rangesLargestFirst.Length; i++)
        {
            QuicAckRange range = rangesLargestFirst[i];
            if (range.Smallest > range.Largest || range.Largest >= previousSmallest || range.Largest + 2 > previousSmallest) break;
            int cost = QuicVarInt.GetLength(previousSmallest - range.Largest - 2) + QuicVarInt.GetLength(range.Largest - range.Smallest);
            if (cost > budget) break;
            count++;
            budget -= cost;
            previousSmallest = range.Smallest;
        }
        return WriteAckFrameCore(destination, rangesLargestFirst, count, ackDelay);
    }

    /// <summary>Writes an ACK frame directly into a scratch buffer.</summary>
    internal static int BuildAckFrameInto(Span<byte> destination, ReadOnlySpan<QuicAckRange> rangesLargestFirst, ulong ackDelay = 0)
    {
        if (rangesLargestFirst.Length == 0) throw new ArgumentException("At least one ACK range is required.", nameof(rangesLargestFirst));
        QuicAckRange first = rangesLargestFirst[0];
        if (first.Smallest > first.Largest) throw new ArgumentException("Invalid ACK range.", nameof(rangesLargestFirst));
        return WriteAckFrameCore(destination, rangesLargestFirst, rangesLargestFirst.Length, ackDelay);
    }

    private static int WriteAckFrameCore(Span<byte> destination, ReadOnlySpan<QuicAckRange> ranges, int count, ulong ackDelay)
    {
        QuicAckRange first = ranges[0];
        int position = 0;
        destination[position++] = 0x02;
        position += QuicVarInt.Write(first.Largest, destination[position..]);
        position += QuicVarInt.Write(ackDelay, destination[position..]);
        position += QuicVarInt.Write((ulong)(count - 1), destination[position..]);
        position += QuicVarInt.Write(first.Largest - first.Smallest, destination[position..]);
        ulong previousSmallest = first.Smallest;
        for (int i = 1; i < count; i++)
        {
            QuicAckRange range = ranges[i];
            if (range.Smallest > range.Largest || range.Largest >= previousSmallest) throw new ArgumentException("ACK ranges must be descending and disjoint.");
            if (range.Largest + 2 > previousSmallest) throw new ArgumentException("ACK ranges must be separated by at least one missing packet.");
            ulong gap = previousSmallest - range.Largest - 2;
            position += QuicVarInt.Write(gap, destination[position..]);
            position += QuicVarInt.Write(range.Largest - range.Smallest, destination[position..]);
            previousSmallest = range.Smallest;
        }
        return position;
    }

    public static byte[] BuildAckFrame(IReadOnlyList<QuicAckRange> rangesLargestFirst, ulong ackDelay = 0)
    {
        ArgumentNullException.ThrowIfNull(rangesLargestFirst);
        if (rangesLargestFirst.Count == 0) throw new ArgumentException("At least one ACK range is required.", nameof(rangesLargestFirst));
        QuicAckRange first = rangesLargestFirst[0];
        if (first.Smallest > first.Largest) throw new ArgumentException("Invalid ACK range.", nameof(rangesLargestFirst));
        using var stream = new MemoryStream();
        stream.WriteByte(0x02);
        stream.Write(QuicVarInt.Encode(first.Largest));
        stream.Write(QuicVarInt.Encode(ackDelay));
        stream.Write(QuicVarInt.Encode((ulong)(rangesLargestFirst.Count - 1)));
        stream.Write(QuicVarInt.Encode(first.Largest - first.Smallest));
        ulong previousSmallest = first.Smallest;
        for (int i = 1; i < rangesLargestFirst.Count; i++)
        {
            QuicAckRange range = rangesLargestFirst[i];
            if (range.Smallest > range.Largest || range.Largest >= previousSmallest) throw new ArgumentException("ACK ranges must be descending and disjoint.", nameof(rangesLargestFirst));
            if (range.Largest + 2 > previousSmallest) throw new ArgumentException("ACK ranges must be separated by at least one missing packet.", nameof(rangesLargestFirst));
            ulong gap = previousSmallest - range.Largest - 2;
            stream.Write(QuicVarInt.Encode(gap));
            stream.Write(QuicVarInt.Encode(range.Largest - range.Smallest));
            previousSmallest = range.Smallest;
        }
        return stream.ToArray();
    }

    public static byte[] BuildStreamFrame(ulong streamId, ulong offset, bool fin, ReadOnlySpan<byte> data)
    {
        bool hasOffset = offset != 0;
        byte type = (byte)(0x0a | (hasOffset ? 0x04 : 0) | (fin ? 0x01 : 0));
        int length = 1 + QuicVarInt.GetLength(streamId) + (hasOffset ? QuicVarInt.GetLength(offset) : 0) + QuicVarInt.GetLength((ulong)data.Length) + data.Length;
        byte[] frame = new byte[length];
        int written = BuildStreamFrameInto(frame, streamId, offset, fin, data);
        if (written != length) throw new InvalidOperationException("STREAM frame length calculation diverged.");
        return frame;
    }

    /// <summary>Writes a STREAM frame directly into a scratch buffer and returns the bytes written.</summary>
    internal static int BuildStreamFrameInto(Span<byte> destination, ulong streamId, ulong offset, bool fin, ReadOnlySpan<byte> data)
    {
        bool hasOffset = offset != 0;
        int length = 1 + QuicVarInt.GetLength(streamId) + (hasOffset ? QuicVarInt.GetLength(offset) : 0) + QuicVarInt.GetLength((ulong)data.Length) + data.Length;
        if (destination.Length < length) throw new ArgumentException("Destination STREAM frame buffer is too small.", nameof(destination));
        int position = 0;
        destination[position++] = (byte)(0x0a | (hasOffset ? 0x04 : 0) | (fin ? 0x01 : 0));
        position += QuicVarInt.Write(streamId, destination[position..]);
        if (hasOffset) position += QuicVarInt.Write(offset, destination[position..]);
        position += QuicVarInt.Write((ulong)data.Length, destination[position..]);
        data.CopyTo(destination[position..]);
        return length;
    }

    public static byte[] BuildResetStreamFrame(ulong streamId, ulong errorCode, ulong finalSize)
        => Concat(new byte[] { 0x04 }, QuicVarInt.Encode(streamId), QuicVarInt.Encode(errorCode), QuicVarInt.Encode(finalSize));

    public static byte[] BuildStopSendingFrame(ulong streamId, ulong errorCode)
        => Concat(new byte[] { 0x05 }, QuicVarInt.Encode(streamId), QuicVarInt.Encode(errorCode));

    public static byte[] BuildMaxDataFrame(ulong maximumData) => Concat(new byte[] { 0x10 }, QuicVarInt.Encode(maximumData));

    public static byte[] BuildMaxStreamDataFrame(ulong streamId, ulong maximumStreamData)
        => Concat(new byte[] { 0x11 }, QuicVarInt.Encode(streamId), QuicVarInt.Encode(maximumStreamData));

    public static byte[] BuildMaxStreamsFrame(bool bidirectional, ulong maximumStreams)
        => Concat(new byte[] { bidirectional ? (byte)0x12 : (byte)0x13 }, QuicVarInt.Encode(maximumStreams));

    public static byte[] BuildDataBlockedFrame(ulong limit) => Concat(new byte[] { 0x14 }, QuicVarInt.Encode(limit));

    public static byte[] BuildStreamDataBlockedFrame(ulong streamId, ulong limit)
        => Concat(new byte[] { 0x15 }, QuicVarInt.Encode(streamId), QuicVarInt.Encode(limit));

    public static byte[] BuildStreamsBlockedFrame(bool bidirectional, ulong limit)
        => Concat(new byte[] { bidirectional ? (byte)0x16 : (byte)0x17 }, QuicVarInt.Encode(limit));

    public static byte[] BuildConnectionCloseFrame(bool application, ulong errorCode, ulong? frameType, string reason)
    {
        byte[] reasonBytes = Encoding.UTF8.GetBytes(reason ?? string.Empty);
        using var stream = new MemoryStream();
        stream.WriteByte(application ? (byte)0x1d : (byte)0x1c);
        stream.Write(QuicVarInt.Encode(errorCode));
        if (!application) stream.Write(QuicVarInt.Encode(frameType ?? 0));
        stream.Write(QuicVarInt.Encode((ulong)reasonBytes.Length));
        stream.Write(reasonBytes);
        return stream.ToArray();
    }

    public static byte[] BuildHandshakeDoneFrame() => [0x1e];
    public static byte[] BuildPingFrame() => [0x01];

    private static byte[] Concat(params byte[][] parts)
    {
        int length = 0; foreach (byte[] part in parts) length += part.Length;
        byte[] result = new byte[length]; int offset = 0;
        foreach (byte[] part in parts) { part.CopyTo(result, offset); offset += part.Length; }
        return result;
    }

    public static byte[] BuildCryptoFrame(ulong offset, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        byte[] offsetBytes = QuicVarInt.Encode(offset);
        byte[] lengthBytes = QuicVarInt.Encode((ulong)data.Length);
        byte[] frame = new byte[1 + offsetBytes.Length + lengthBytes.Length + data.Length];
        frame[0] = 0x06;
        offsetBytes.CopyTo(frame, 1);
        lengthBytes.CopyTo(frame, 1 + offsetBytes.Length);
        data.CopyTo(frame, 1 + offsetBytes.Length + lengthBytes.Length);
        return frame;
    }

    private static int SkipVarInts(ReadOnlySpan<byte> plaintext, int position, int count, string frameName)
    {
        for (int i = 0; i < count; i++) (ulong _, position) = ReadVarInt(plaintext, position, frameName);
        return position;
    }

    private static (ulong Value, int NextOffset) ReadVarInt(ReadOnlySpan<byte> plaintext, int position, string field)
    {
        try { return QuicVarInt.Read(plaintext, position); }
        catch (InvalidDataException ex) { throw new QuicProtocolException("Malformed QUIC " + field + " varint: " + ex.Message, ex); }
    }
}
