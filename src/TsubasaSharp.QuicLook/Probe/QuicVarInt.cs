using System.Buffers.Binary;

namespace TsubasaSharp.QuicLook.Probe;

/// <summary>RFC 9000 variable-length integer codec shared by the probe decoder and look packetizer.</summary>
public static class QuicVarInt
{
    public static int GetLength(ulong value) => value switch
    {
        <= 63 => 1,
        <= 16383 => 2,
        <= 1073741823 => 4,
        <= 4611686018427387903 => 8,
        _ => throw new ArgumentOutOfRangeException(nameof(value), "QUIC varint exceeds 62 bits."),
    };

    public static int Write(ulong value, Span<byte> destination)
    {
        int length = GetLength(value);
        if (destination.Length < length) throw new ArgumentException("Destination is too small.", nameof(destination));
        switch (length)
        {
            case 1:
                destination[0] = (byte)value;
                break;
            case 2:
                BinaryPrimitives.WriteUInt16BigEndian(destination, (ushort)(value | 0x4000UL));
                break;
            case 4:
                BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)(value | 0x80000000UL));
                break;
            default:
                BinaryPrimitives.WriteUInt64BigEndian(destination, value | 0xC000000000000000UL);
                break;
        }
        return length;
    }

    public static byte[] Encode(ulong value)
    {
        byte[] bytes = new byte[GetLength(value)];
        Write(value, bytes);
        return bytes;
    }

    public static (ulong Value, int NextOffset) Read(ReadOnlySpan<byte> source, int offset)
    {
        if ((uint)offset >= (uint)source.Length) throw new InvalidDataException("QUIC varint offset is out of range.");
        byte first = source[offset];
        int length = 1 << (first >> 6);
        if (offset + length > source.Length) throw new InvalidDataException("QUIC varint is truncated.");
        ulong value = (ulong)(first & 0x3F);
        for (int i = 1; i < length; i++) value = (value << 8) | source[offset + i];
        return (value, offset + length);
    }
}