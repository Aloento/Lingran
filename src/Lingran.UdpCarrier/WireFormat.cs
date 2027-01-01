using System.Buffers.Binary;

namespace Lingran.UdpCarrier;

/// <summary>Decoded LUC/1 header. All multi-byte fields are little-endian for cheap parsing.</summary>
public readonly record struct LucFrameHeader(byte Version, LucFrameType Type, byte Flags, ushort BodyLength, uint SessionId, uint FlowId, uint Seq, uint Aux, uint WireSeq)
{
    public static bool TryRead(ReadOnlySpan<byte> packet, out LucFrameHeader header)
    {
        header = default;
        if (packet.Length < LucProtocol.HeaderLength) return false;
        byte version = (byte)(packet[0] >> 4);
        byte type = (byte)(packet[0] & 0x0F);
        if (version != LucProtocol.Version || type is < 1 or > 15) return false;
        ushort bodyLength = BinaryPrimitives.ReadUInt16LittleEndian(packet.Slice(2, 2));
        if (packet.Length < LucProtocol.HeaderLength + bodyLength) return false;
        header = new LucFrameHeader(
            version,
            (LucFrameType)type,
            packet[1],
            bodyLength,
            BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(4, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(8, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(12, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(16, 4)),
            BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(20, 4)));
        return true;
    }

    public static void WriteHeader(Span<byte> destination, LucFrameType type, byte flags, int bodyLength, uint sessionId, uint flowId, uint seq, uint aux, uint wireSeq)
    {
        if (destination.Length < LucProtocol.HeaderLength) throw new ArgumentException("Header buffer too small.", nameof(destination));
        if (bodyLength is < 0 or > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(bodyLength));
        destination[0] = (byte)((LucProtocol.Version << 4) | ((int)type & 0x0F));
        destination[1] = flags;
        BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(2, 2), (ushort)bodyLength);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(4, 4), sessionId);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(8, 4), flowId);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(12, 4), seq);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(16, 4), aux);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(20, 4), wireSeq);
    }

    /// <summary>True when bodyLength covers only the declared plaintext length and any protector tag fits in the packet.</summary>
    public bool FitsPacket(int packetLength, int tagBytes) => packetLength == LucProtocol.HeaderLength + BodyLength + tagBytes;
}

public static class LucWire
{
    public static ushort ReadU16(ReadOnlySpan<byte> span, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(span.Slice(offset, 2));
    public static uint ReadU32(ReadOnlySpan<byte> span, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(offset, 4));
    public static ulong ReadU64(ReadOnlySpan<byte> span, int offset) => BinaryPrimitives.ReadUInt64LittleEndian(span.Slice(offset, 8));
    public static void WriteU16(Span<byte> span, int offset, ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(span.Slice(offset, 2), value);
    public static void WriteU32(Span<byte> span, int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(span.Slice(offset, 4), value);
    public static void WriteU64(Span<byte> span, int offset, ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(span.Slice(offset, 8), value);
}
