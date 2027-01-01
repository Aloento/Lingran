using System.Buffers.Binary;
using System.Numerics;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

internal readonly record struct TestReportEntry(
    uint BlockId,
    byte DataCount,
    byte ReceivedData,
    byte ReceivedParity,
    byte Flags,
    uint ValidAppBytes,
    ulong DataMask,
    uint ParityMask)
{
    public static TestReportEntry Valid(uint blockId, byte dataCount, ulong dataMask, uint parityMask, uint validAppBytes)
        => new(blockId, dataCount, (byte)BitOperations.PopCount(dataMask), (byte)BitOperations.PopCount(parityMask), 0, validAppBytes, dataMask, parityMask);
}

internal static class WireTestPackets
{
    public const int HeaderBytes = StreamCoreWire.HeaderBytes;

    public static void WriteHeader(
        Span<byte> datagram,
        StreamCorePacketKind kind,
        StreamCoreSessionId sessionId,
        StreamCoreRole direction,
        ushort payloadLength,
        byte flags = 0,
        uint sequence = 1,
        uint blockId = 0,
        uint aux = 0,
        ushort index = 0,
        byte dataCount = 0,
        byte baseParityRows = 0)
    {
        datagram[0] = (byte)'T';
        datagram[1] = (byte)'S';
        datagram[2] = StreamCoreWire.Version;
        datagram[3] = (byte)kind;
        sessionId.WriteTo(datagram.Slice(4, StreamCoreWire.SessionIdBytes));
        datagram[20] = (byte)direction;
        datagram[21] = flags;
        BinaryPrimitives.WriteUInt16LittleEndian(datagram.Slice(22, 2), payloadLength);
        BinaryPrimitives.WriteUInt32LittleEndian(datagram.Slice(24, 4), sequence);
        BinaryPrimitives.WriteUInt32LittleEndian(datagram.Slice(28, 4), blockId);
        BinaryPrimitives.WriteUInt32LittleEndian(datagram.Slice(32, 4), aux);
        BinaryPrimitives.WriteUInt16LittleEndian(datagram.Slice(36, 2), index);
        datagram[38] = dataCount;
        datagram[39] = baseParityRows;
    }

    public static byte[] DataPacket(
        StreamCoreSessionId sessionId,
        StreamCoreRole direction,
        uint sequence,
        uint blockId,
        ushort index,
        int symbolBytes,
        byte dataCount = 8,
        byte baseParityRows = 2,
        byte fill = 0xAB)
    {
        var datagram = new byte[HeaderBytes + symbolBytes];
        WriteHeader(datagram, StreamCorePacketKind.Data, sessionId, direction, (ushort)symbolBytes, 0, sequence, blockId, 0, index, dataCount, baseParityRows);
        datagram.AsSpan(HeaderBytes).Fill(fill);
        return datagram;
    }

    public static byte[] HeaderOnly(
        StreamCorePacketKind kind,
        StreamCoreSessionId sessionId,
        StreamCoreRole direction,
        int payloadLength = 0,
        byte flags = 0,
        uint sequence = 1,
        uint blockId = 0,
        uint aux = 0,
        ushort index = 0,
        byte dataCount = 0,
        byte baseParityRows = 0)
    {
        var datagram = new byte[HeaderBytes + payloadLength];
        WriteHeader(datagram, kind, sessionId, direction, (ushort)payloadLength, flags, sequence, blockId, aux, index, dataCount, baseParityRows);
        return datagram;
    }

    public static byte[] ReportPacket(
        StreamCoreSessionId sessionId,
        StreamCoreRole direction,
        uint reportSeq,
        uint largestPacketSeq,
        IReadOnlyList<TestReportEntry> entries,
        byte flags = 0,
        uint receivedPackets = 0,
        uint deliveredBlockId = 0,
        ulong deliveredAppBytes = 0,
        uint reserved = 0)
    {
        int payloadLength = StreamCoreWire.ReportFixedBytes + entries.Count * StreamCoreWire.ReportEntryBytes;
        var datagram = new byte[HeaderBytes + payloadLength];
        WriteHeader(
            datagram,
            StreamCorePacketKind.Report,
            sessionId,
            direction,
            (ushort)payloadLength,
            flags,
            reportSeq,
            largestPacketSeq,
            0,
            0,
            (byte)entries.Count,
            0);
        Span<byte> body = datagram.AsSpan(HeaderBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(0, 4), receivedPackets);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(4, 4), deliveredBlockId);
        BinaryPrimitives.WriteUInt64LittleEndian(body.Slice(8, 8), deliveredAppBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(16, 4), reserved);
        for (int i = 0; i < entries.Count; i++)
        {
            TestReportEntry entry = entries[i];
            int offset = StreamCoreWire.ReportFixedBytes + i * StreamCoreWire.ReportEntryBytes;
            BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(offset, 4), entry.BlockId);
            body[offset + 4] = entry.DataCount;
            body[offset + 5] = entry.ReceivedData;
            body[offset + 6] = entry.ReceivedParity;
            body[offset + 7] = entry.Flags;
            BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(offset + 8, 4), entry.ValidAppBytes);
            BinaryPrimitives.WriteUInt64LittleEndian(body.Slice(offset + 12, 8), entry.DataMask);
            BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(offset + 20, 4), entry.ParityMask);
        }
        return datagram;
    }

    public static byte[] SingleEntryValidReport(
        StreamCoreSessionId sessionId,
        StreamCoreRole direction,
        uint reportSeq,
        uint largestPacketSeq,
        uint blockId,
        int dataCount,
        int symbolBytes,
        ulong dataMask)
    {
        uint validAppBytes = (uint)(dataCount * symbolBytes);
        TestReportEntry entry = TestReportEntry.Valid(blockId, (byte)dataCount, dataMask, 0, validAppBytes);
        return ReportPacket(sessionId, direction, reportSeq, largestPacketSeq, [entry]);
    }
}
