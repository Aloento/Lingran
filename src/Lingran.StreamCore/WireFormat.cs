using System.Buffers.Binary;
using System.Numerics;

namespace Lingran.StreamCore;

internal struct PacketHeader
{
    public StreamCorePacketKind Kind;
    public byte DataCount;
    public ushort PayloadLength;
    public uint Seq;
    public uint BlockId;
    public uint Aux;
    public ushort Index;
    public byte BaseParityRows;
    public byte Flags;
    public StreamCoreSessionId SessionId;
    public StreamCoreRole Direction;
}

internal struct ReportEntry
{
    public uint BlockId;
    public byte DataCount;
    public byte ReceivedData;
    public byte ReceivedParity;
    public byte Flags;
    public uint ValidAppBytes;
    public ulong DataMask;
    public uint ParityMask;
}

internal struct ReportData
{
    public uint ReportSeq;
    public uint LargestPacketSeq;
    public uint EntryCount;
    public uint ReceivedPackets;
    public uint DeliveredBlockId;
    public ulong DeliveredAppBytes;
    public byte Flags;
}

/// <summary>Wire v2 header/report codec. See public StreamCoreWire constants for the 40-byte layout.</summary>
internal static class WireFormat
{
    public const byte FlagEndAcknowledged = StreamCoreWire.FlagEndAcknowledged;
    public const byte FlagReportAuthenticated = StreamCoreWire.FlagReportAuthenticated;
    public const byte EntryFlagGap = StreamCoreWire.EntryFlagGap;
    public const int HeaderBytes = StreamCoreWire.HeaderBytes;
    public const int ReportFixedBytes = StreamCoreWire.ReportFixedBytes;
    public const int ReportEntryBytes = StreamCoreWire.ReportEntryBytes;
    public const int MaxReportEntries = StreamCoreWire.MaxReportEntries;
    public const int ReportHeaderTotalBytes = HeaderBytes + ReportFixedBytes;
    public const int WireMaxSymbolBytes = 1400;

    public static int ReportLength(int entryCount) => StreamCoreWire.ReportLength(entryCount);

    public static bool IsKnownKind(byte kind) => kind is (byte)StreamCorePacketKind.Data or (byte)StreamCorePacketKind.Parity
        or (byte)StreamCorePacketKind.Report or (byte)StreamCorePacketKind.RepairData or (byte)StreamCorePacketKind.End
        or (byte)StreamCorePacketKind.KeepAlive or (byte)StreamCorePacketKind.Hello or (byte)StreamCorePacketKind.Retry
        or (byte)StreamCorePacketKind.Accept;

    public static void WriteHeader(Span<byte> destination, StreamCorePacketKind kind, StreamCoreSessionContext context, byte flags,
        ushort payloadLength, uint seq, uint blockId, uint aux, ushort index, byte dataCount, byte baseParityRows)
    {
        if (destination.Length < HeaderBytes) throw new ArgumentException("Destination too small.", nameof(destination));
        destination[0] = (byte)'T';
        destination[1] = (byte)'S';
        destination[2] = StreamCoreWire.Version;
        destination[3] = (byte)kind;
        context.SessionId.WriteTo(destination.Slice(4, 16));
        destination[20] = (byte)context.LocalRole;
        destination[21] = flags;
        BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(22, 2), payloadLength);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(24, 4), seq);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(28, 4), blockId);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(32, 4), aux);
        BinaryPrimitives.WriteUInt16LittleEndian(destination.Slice(36, 2), index);
        destination[38] = dataCount;
        destination[39] = baseParityRows;
    }

    public static bool TryParseHeader(ReadOnlySpan<byte> packet, out PacketHeader header)
    {
        header = default;
        if (packet.Length < HeaderBytes) return false;
        if (packet[0] != (byte)'T' || packet[1] != (byte)'S' || packet[2] != StreamCoreWire.Version) return false;
        byte kind = packet[3];
        if (!IsKnownKind(kind)) return false;
        byte direction = packet[20];
        if (direction > 1) return false;
        ushort payloadLength = BinaryPrimitives.ReadUInt16LittleEndian(packet.Slice(22, 2));
        if (payloadLength != packet.Length - HeaderBytes) return false;
        header = new PacketHeader
        {
            Kind = (StreamCorePacketKind)kind,
            DataCount = packet[38],
            PayloadLength = payloadLength,
            Seq = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(24, 4)),
            BlockId = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(28, 4)),
            Aux = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(32, 4)),
            Index = BinaryPrimitives.ReadUInt16LittleEndian(packet.Slice(36, 2)),
            BaseParityRows = packet[39],
            Flags = packet[21],
            SessionId = new StreamCoreSessionId(packet.Slice(4, 16)),
            Direction = (StreamCoreRole)direction,
        };
        return true;
    }

    public static void WriteReportFixed(Span<byte> report, int entryCount, StreamCoreSessionContext context, byte flags,
        uint reportSeq, uint largestPacketSeq, uint receivedPackets, uint deliveredBlockId, ulong deliveredAppBytes)
    {
        if (report.Length != ReportLength(entryCount)) throw new ArgumentException("Report buffer size does not match entry count.", nameof(report));
        if (entryCount < 0 || entryCount > MaxReportEntries) throw new ArgumentOutOfRangeException(nameof(entryCount));
        WriteHeader(report, StreamCorePacketKind.Report, context, flags, (ushort)(ReportFixedBytes + entryCount * ReportEntryBytes), reportSeq,
            largestPacketSeq, 0, 0, (byte)entryCount, 0);
        Span<byte> body = report.Slice(HeaderBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(0, 4), receivedPackets);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(4, 4), deliveredBlockId);
        BinaryPrimitives.WriteUInt64LittleEndian(body.Slice(8, 8), deliveredAppBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(16, 4), 0);
    }

    public static void WriteReportEntry(Span<byte> report, int entryIndex, in ReportEntry entry)
    {
        if (entryIndex < 0 || entryIndex >= report[38]) throw new ArgumentOutOfRangeException(nameof(entryIndex));
        int offset = ReportHeaderTotalBytes + entryIndex * ReportEntryBytes;
        BinaryPrimitives.WriteUInt32LittleEndian(report.Slice(offset, 4), entry.BlockId);
        report[offset + 4] = entry.DataCount;
        report[offset + 5] = entry.ReceivedData;
        report[offset + 6] = entry.ReceivedParity;
        report[offset + 7] = entry.Flags;
        BinaryPrimitives.WriteUInt32LittleEndian(report.Slice(offset + 8, 4), entry.ValidAppBytes);
        BinaryPrimitives.WriteUInt64LittleEndian(report.Slice(offset + 12, 8), entry.DataMask);
        BinaryPrimitives.WriteUInt32LittleEndian(report.Slice(offset + 20, 4), entry.ParityMask);
    }

    public static ReportEntry ReadReportEntry(ReadOnlySpan<byte> packet, int entryIndex)
    {
        int count = packet[38];
        if (entryIndex < 0 || entryIndex >= count) throw new ArgumentOutOfRangeException(nameof(entryIndex));
        int offset = ReportHeaderTotalBytes + entryIndex * ReportEntryBytes;
        return new ReportEntry
        {
            BlockId = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(offset, 4)),
            DataCount = packet[offset + 4],
            ReceivedData = packet[offset + 5],
            ReceivedParity = packet[offset + 6],
            Flags = packet[offset + 7],
            ValidAppBytes = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(offset + 8, 4)),
            DataMask = BinaryPrimitives.ReadUInt64LittleEndian(packet.Slice(offset + 12, 8)),
            ParityMask = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(offset + 20, 4)),
        };
    }

    /// <summary>Parses and structurally validates a REPORT: header, flags, exact length, every entry's masks/counters/metadata.</summary>
    public static bool TryParseReport(ReadOnlySpan<byte> packet, out ReportData report)
    {
        report = default;
        if (!TryParseHeader(packet, out PacketHeader header)) return false;
        if (header.Kind != StreamCorePacketKind.Report) return false;
        if (header.Seq == 0 || header.Index != 0 || header.BaseParityRows != 0 || header.Aux != 0) return false;
        if ((header.Flags & ~(FlagEndAcknowledged | FlagReportAuthenticated)) != 0) return false;
        bool authenticated = (header.Flags & FlagReportAuthenticated) != 0;
        int entryCount = header.DataCount;
        if (entryCount > MaxReportEntries) return false;
        int expectedPayload = ReportFixedBytes + entryCount * ReportEntryBytes + (authenticated ? StreamCoreWire.ReportAuthTagBytes : 0);
        if (header.PayloadLength != expectedPayload) return false;
        ReadOnlySpan<byte> body = packet.Slice(HeaderBytes);
        if (BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(16, 4)) != 0) return false;
        uint previousBlockId = 0;
        bool havePrevious = false;
        for (int i = 0; i < entryCount; i++)
        {
            ReportEntry entry = ReadReportEntry(packet, i);
            if (havePrevious && entry.BlockId <= previousBlockId) return false;
            previousBlockId = entry.BlockId;
            havePrevious = true;
            if (entry.DataCount < 1 || entry.DataCount > 64) return false;
            if (entry.ReceivedData > entry.DataCount || entry.ReceivedParity > 32) return false;
            if ((entry.Flags & ~EntryFlagGap) != 0) return false;
            bool gap = (entry.Flags & EntryFlagGap) != 0;
            if (gap)
            {
                if (entry.ReceivedData != 0 || entry.ReceivedParity != 0 || entry.DataMask != 0 || entry.ParityMask != 0 || entry.ValidAppBytes != 0) return false;
                continue;
            }
            ulong validMask = entry.DataCount == 64 ? ulong.MaxValue : (1UL << entry.DataCount) - 1UL;
            if ((entry.DataMask & ~validMask) != 0) return false;
            if (entry.ReceivedData != BitOperations.PopCount(entry.DataMask)) return false;
            if (entry.ReceivedParity != BitOperations.PopCount(entry.ParityMask)) return false;
            if (entry.ValidAppBytes == 0 || entry.ValidAppBytes <= (uint)(entry.DataCount - 1) * 32u || entry.ValidAppBytes > (uint)entry.DataCount * WireMaxSymbolBytes) return false;
        }
        report = new ReportData
        {
            ReportSeq = header.Seq,
            LargestPacketSeq = header.BlockId,
            EntryCount = (uint)entryCount,
            ReceivedPackets = BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(0, 4)),
            DeliveredBlockId = BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(4, 4)),
            DeliveredAppBytes = BinaryPrimitives.ReadUInt64LittleEndian(body.Slice(8, 8)),
            Flags = header.Flags,
        };
        return true;
    }
}
