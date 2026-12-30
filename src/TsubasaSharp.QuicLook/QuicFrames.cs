using System.Text;
using TsubasaSharp.QuicLook.Probe;

namespace TsubasaSharp.QuicLook;

public abstract record QuicFrame;
public sealed record QuicPaddingFrame(int Length) : QuicFrame;
public sealed record QuicPingFrame : QuicFrame;
public sealed record QuicAckFrame(ulong LargestAcknowledged, ulong AckDelay, ulong RangeCount, ulong FirstRange) : QuicFrame;
public sealed record QuicCryptoFrame(ulong Offset, byte[] Data) : QuicFrame;
public sealed record QuicStreamFrame(ulong StreamId, ulong Offset, bool Fin, byte[] Data) : QuicFrame;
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
                    for (ulong i = 0; i < rangeCount; i++)
                    {
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK gap");
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK additional range");
                    }
                    if (type == 0x03)
                    {
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK ECN ect0");
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK ECN ect1");
                        (ulong _, position) = ReadVarInt(plaintext, position, "ACK ECN ce");
                    }
                    frames.Add(new QuicAckFrame(largest, delay, rangeCount, firstRange));
                    break;
                }
                case 0x04:
                    position = SkipVarInts(plaintext, position, 3, "RESET_STREAM");
                    frames.Add(new QuicOtherFrame(type));
                    break;
                case 0x05:
                    position = SkipVarInts(plaintext, position, 2, "STOP_SENDING");
                    frames.Add(new QuicOtherFrame(type));
                    break;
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
                    position = SkipVarInts(plaintext, position, 1, "MAX_DATA");
                    frames.Add(new QuicOtherFrame(type));
                    break;
                case 0x11:
                    position = SkipVarInts(plaintext, position, 2, "MAX_STREAM_DATA");
                    frames.Add(new QuicOtherFrame(type));
                    break;
                case 0x12:
                case 0x13:
                    position = SkipVarInts(plaintext, position, 1, "MAX_STREAMS");
                    frames.Add(new QuicOtherFrame(type));
                    break;
                case 0x14:
                    position = SkipVarInts(plaintext, position, 1, "DATA_BLOCKED");
                    frames.Add(new QuicOtherFrame(type));
                    break;
                case 0x15:
                    position = SkipVarInts(plaintext, position, 2, "STREAM_DATA_BLOCKED");
                    frames.Add(new QuicOtherFrame(type));
                    break;
                case 0x16:
                case 0x17:
                    position = SkipVarInts(plaintext, position, 1, "STREAMS_BLOCKED");
                    frames.Add(new QuicOtherFrame(type));
                    break;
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
                    position = SkipVarInts(plaintext, position, 1, "RETIRE_CONNECTION_ID");
                    frames.Add(new QuicOtherFrame(type));
                    break;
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