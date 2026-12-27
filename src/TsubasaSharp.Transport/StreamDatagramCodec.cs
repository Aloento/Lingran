using System.Buffers.Binary;

namespace TsubasaSharp.Transport;

/// <summary>One stream-layer datagram carried as outer application data (CapDatagramPacket, protocol 5.13).</summary>
public readonly record struct StreamPacketDatagram(uint Token, ulong StreamId, byte[] Datagram);

/// <summary>Codec for protocol 5.13: version 1, big-endian stream token, LEB128 stream id, and the datagram bytes.</summary>
public static class StreamDatagramCodec
{
    public const byte Version = 1;
    public const int MaxPrefixLength = 1 + 4 + 10;
    public const int MaxDatagramLength = ushort.MaxValue - MaxPrefixLength;

    public static byte[] Build(uint token, ulong streamId, ReadOnlySpan<byte> datagram)
    {
        if (token == 0) throw new ArgumentOutOfRangeException(nameof(token), "stream-layer connection tokens are non-zero");
        if (datagram.Length > MaxDatagramLength) throw new ArgumentOutOfRangeException(nameof(datagram), "stream datagram exceeds the application payload limit");
        int prefix = 1 + 4 + VarintLength(streamId);
        byte[] result = new byte[prefix + datagram.Length];
        result[0] = Version;
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(1, 4), token);
        int at = 5;
        ulong value = streamId;
        while (value >= 0x80)
        {
            result[at++] = (byte)(value | 0x80);
            value >>= 7;
        }
        result[at++] = (byte)value;
        datagram.CopyTo(result.AsSpan(prefix));
        return result;
    }

    public static bool TryParse(ReadOnlySpan<byte> framed, out StreamPacketDatagram datagram)
    {
        datagram = default;
        if (framed.Length < 6 || framed[0] != Version) return false;
        uint token = BinaryPrimitives.ReadUInt32BigEndian(framed.Slice(1, 4));
        if (token == 0) return false;
        int at = 5;
        ulong streamId = 0;
        int shift = 0;
        for (int i = 0; i < 10; i++)
        {
            if (at >= framed.Length) return false;
            byte part = framed[at++];
            if (i == 9 && part > 1) return false;
            streamId |= (ulong)(part & 0x7f) << shift;
            if ((part & 0x80) == 0)
            {
                datagram = new StreamPacketDatagram(token, streamId, framed[at..].ToArray());
                return true;
            }
            shift += 7;
        }
        return false;
    }

    private static int VarintLength(ulong value)
    {
        int length = 1;
        while (value >= 0x80) { value >>= 7; length++; }
        return length;
    }
}
