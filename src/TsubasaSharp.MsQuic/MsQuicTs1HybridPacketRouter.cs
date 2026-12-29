using System.Buffers.Binary;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.MsQuic;

/// <summary>
/// Pure packet-boundary helper for the hybrid direct-MsQuic carrier. It only classifies/clones
/// records at their encoded wire boundaries; TS1 owns all record semantics and flow ordering.
/// </summary>
internal static class MsQuicTs1HybridPacketRouter
{
    /// <summary>Validates the 8-byte packet header and record boundaries and classifies record types.</summary>
    internal static bool TryClassify(ReadOnlySpan<byte> packet, int mps, out bool hasReliableRecords, out bool hasDataMessageRecords)
    {
        hasReliableRecords = false;
        hasDataMessageRecords = false;
        if (packet.Length < 8 || packet.Length > mps || packet[0] != 1) return false;
        int offset = 8;
        int count = 0;
        while (offset < packet.Length)
        {
            if (count >= 256 || packet.Length - offset < 4) return false;
            int bodyLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            if (bodyLength > packet.Length - offset - 4) return false;
            if (packet[offset] == (byte)RecordType.DataMessage) hasDataMessageRecords = true;
            else hasReliableRecords = true;
            offset += 4 + bodyLength;
            count++;
        }
        return offset == packet.Length;
    }

    /// <summary>
    /// Splits a validated packet into a reliable-record packet and a DataMessage-only packet.
    /// Both retain the original 8-byte header (including packet sequence), and records are copied
    /// byte-for-byte without changing order within either side. Null means that side has no records.
    /// </summary>
    internal static void Split(ReadOnlySpan<byte> packet, int mps, out byte[]? reliablePacket, out byte[]? datagramPacket)
    {
        if (!TryClassify(packet, mps, out _, out bool hasData)) throw new ArgumentException("The TS1 packet is not structurally valid.", nameof(packet));
        if (!hasData)
        {
            reliablePacket = packet.ToArray();
            datagramPacket = null;
            return;
        }
        int reliableLength = 8;
        int datagramLength = 8;
        int offset = 8;
        while (offset < packet.Length)
        {
            int bodyLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            int recordLength = 4 + bodyLength;
            if (packet[offset] == (byte)RecordType.DataMessage) datagramLength += recordLength;
            else reliableLength += recordLength;
            offset += recordLength;
        }
        reliablePacket = reliableLength == 8 ? null : new byte[reliableLength];
        datagramPacket = new byte[datagramLength];
        if (reliablePacket is not null) packet[..8].CopyTo(reliablePacket);
        packet[..8].CopyTo(datagramPacket);
        int reliableCursor = 8;
        int datagramCursor = 8;
        offset = 8;
        while (offset < packet.Length)
        {
            int bodyLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            int recordLength = 4 + bodyLength;
            if (packet[offset] == (byte)RecordType.DataMessage)
            {
                packet.Slice(offset, recordLength).CopyTo(datagramPacket.AsSpan(datagramCursor));
                datagramCursor += recordLength;
            }
            else if (reliablePacket is not null)
            {
                packet.Slice(offset, recordLength).CopyTo(reliablePacket.AsSpan(reliableCursor));
                reliableCursor += recordLength;
            }
            offset += recordLength;
        }
    }
}
