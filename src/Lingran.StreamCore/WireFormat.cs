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
    public byte Version;
    public int HeaderLength;
    public ulong SessionTag;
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

/// <summary>Wire v2/v3 header and report codec. v2 is the 40-byte header (full 16-byte session id, handshake and
/// fallback); v3 is the 27-byte compact header (8-byte derived session tag, no direction/length fields: the payload
/// length is the datagram length minus the compact header). REPORT flags move into the aux field for v3.</summary>
internal static class WireFormat
{
    public const byte FlagEndAcknowledged = StreamCoreWire.FlagEndAcknowledged;
    public const byte FlagReportAuthenticated = StreamCoreWire.FlagReportAuthenticated;
    public const byte EntryFlagGap = StreamCoreWire.EntryFlagGap;
    public const int HeaderBytes = StreamCoreWire.HeaderBytes;
    public const int CompactHeaderBytes = StreamCoreWire.CompactHeaderBytes;
    public const byte Version = StreamCoreWire.Version;
    public const byte Version3 = StreamCoreWire.Version3;
    public const int ReportFixedBytes = StreamCoreWire.ReportFixedBytes;
    public const int ReportEntryBytes = StreamCoreWire.ReportEntryBytes;
    public const int MaxReportEntries = StreamCoreWire.MaxReportEntries;
    public const int ReportHeaderTotalBytes = HeaderBytes + ReportFixedBytes;
    public const int WireMaxSymbolBytes = StreamCoreWire.WireMaxSymbolBytes;

    public static int ReportLength(int entryCount, byte version = Version) => (version == Version3 ? CompactHeaderBytes : HeaderBytes) + ReportFixedBytes + entryCount * ReportEntryBytes;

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

    /// <summary>Writes the 27-byte compact v3 header. Data/Parity/RepairData/End/KeepAlive/Report only; the payload
    /// length is implicit in the datagram length. REPORT flags are stored in the low byte of aux (other kinds carry
    /// flags = 0). Index/dataCount/baseParityRows must fit in one byte (index &lt; 256, dataCount/baseParityRows &lt; 256).</summary>
    public static void WriteCompactHeader(Span<byte> destination, StreamCorePacketKind kind, ulong sessionTag, byte flags,
        uint seq, uint blockId, uint aux, ushort index, byte dataCount, byte baseParityRows)
    {
        if (destination.Length < CompactHeaderBytes) throw new ArgumentException("Destination too small.", nameof(destination));
        if (kind is StreamCorePacketKind.Hello or StreamCorePacketKind.Retry or StreamCorePacketKind.Accept) throw new ArgumentException("Handshake frames are always wire v2.", nameof(kind));
        if (sessionTag == 0) throw new ArgumentException("Session tag must not be zero.", nameof(sessionTag));
        if (index > byte.MaxValue) throw new ArgumentOutOfRangeException(nameof(index));
        if (kind == StreamCorePacketKind.Report)
        {
            if (aux != 0) throw new ArgumentException("REPORT aux must be zero in v3 (flags travel there).", nameof(aux));
            aux = flags;
        }
        else if (flags != 0)
        {
            throw new ArgumentException("Only REPORT frames carry flags.", nameof(flags));
        }
        destination[0] = (byte)'T';
        destination[1] = (byte)'S';
        destination[2] = Version3;
        destination[3] = (byte)kind;
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(4, 8), sessionTag);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(12, 4), seq);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(16, 4), blockId);
        BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(20, 4), aux);
        destination[24] = (byte)index;
        destination[25] = dataCount;
        destination[26] = baseParityRows;
    }

    public static void WriteHeaderForVersion(Span<byte> destination, byte version, StreamCorePacketKind kind, StreamCoreSessionContext context,
        ulong sessionTag, byte flags, ushort payloadLength, uint seq, uint blockId, uint aux, ushort index, byte dataCount, byte baseParityRows)
    {
        if (version == Version3)
            WriteCompactHeader(destination, kind, sessionTag, flags, seq, blockId, aux, index, dataCount, baseParityRows);
        else
            WriteHeader(destination, kind, context, flags, payloadLength, seq, blockId, aux, index, dataCount, baseParityRows);
    }

    public static bool TryParseHeader(ReadOnlySpan<byte> packet, out PacketHeader header)
    {
        if (packet.Length >= 3 && packet[2] == Version3) return TryParseCompactHeader(packet, out header);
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
            Version = Version,
            HeaderLength = HeaderBytes,
        };
        return true;
    }

    /// <summary>Parses a compact v3 packet header. Does not validate the session tag against a session (callers do),
    /// only rejects zero tags, unknown/handshake kinds and malformed field widths.</summary>
    public static bool TryParseCompactHeader(ReadOnlySpan<byte> packet, out PacketHeader header)
    {
        header = default;
        if (packet.Length < CompactHeaderBytes) return false;
        if (packet[0] != (byte)'T' || packet[1] != (byte)'S' || packet[2] != Version3) return false;
        byte kind = packet[3];
        if (!IsKnownKind(kind)) return false;
        if (kind is (byte)StreamCorePacketKind.Hello or (byte)StreamCorePacketKind.Retry or (byte)StreamCorePacketKind.Accept) return false;
        ulong tag = BinaryPrimitives.ReadUInt64BigEndian(packet.Slice(4, 8));
        if (tag == 0) return false;
        int payloadLength = packet.Length - CompactHeaderBytes;
        if (payloadLength > ushort.MaxValue) return false;
        uint rawAux = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(20, 4));
        byte flags = 0;
        uint aux = rawAux;
        if (kind == (byte)StreamCorePacketKind.Report)
        {
            if (rawAux > byte.MaxValue) return false;
            flags = (byte)rawAux;
            aux = 0;
        }
        header = new PacketHeader
        {
            Kind = (StreamCorePacketKind)kind,
            DataCount = packet[25],
            PayloadLength = (ushort)payloadLength,
            Seq = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(12, 4)),
            BlockId = BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(16, 4)),
            Aux = aux,
            Index = packet[24],
            BaseParityRows = packet[26],
            Flags = flags,
            SessionTag = tag,
            Version = Version3,
            HeaderLength = CompactHeaderBytes,
        };
        return true;
    }

    /// <summary>Returns true when a REPORT frame (v2 or v3) carries the authenticated flag.</summary>
    public static bool IsReportAuthenticatedFlagged(ReadOnlySpan<byte> packet)
    {
        if (packet.Length >= 3 && packet[2] == Version3)
            return packet.Length >= CompactHeaderBytes && (packet[20] & FlagReportAuthenticated) != 0;
        return packet.Length >= 22 && (packet[21] & FlagReportAuthenticated) != 0;
    }

    private static int ReportHeaderLength(ReadOnlySpan<byte> report) => report.Length >= 3 && report[2] == Version3 ? CompactHeaderBytes : HeaderBytes;
    private static int ReportEntryCount(ReadOnlySpan<byte> report) => report.Length >= 3 && report[2] == Version3 ? report[25] : report[38];

    public static void WriteReportFixed(Span<byte> report, int entryCount, StreamCoreSessionContext context, byte flags,
        uint reportSeq, uint largestPacketSeq, uint receivedPackets, uint deliveredBlockId, ulong deliveredAppBytes,
        byte version = Version, ulong sessionTag = 0)
    {
        int headerLength = version == Version3 ? CompactHeaderBytes : HeaderBytes;
        int length = headerLength + ReportFixedBytes + entryCount * ReportEntryBytes;
        if (report.Length != length) throw new ArgumentException("Report buffer size does not match entry count.", nameof(report));
        if (entryCount < 0 || entryCount > MaxReportEntries) throw new ArgumentOutOfRangeException(nameof(entryCount));
        if (version == Version3)
            WriteCompactHeader(report, StreamCorePacketKind.Report, sessionTag, flags, reportSeq, largestPacketSeq, 0, 0, (byte)entryCount, 0);
        else
            WriteHeader(report, StreamCorePacketKind.Report, context, flags, (ushort)(ReportFixedBytes + entryCount * ReportEntryBytes), reportSeq,
                largestPacketSeq, 0, 0, (byte)entryCount, 0);
        Span<byte> body = report.Slice(headerLength);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(0, 4), receivedPackets);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(4, 4), deliveredBlockId);
        BinaryPrimitives.WriteUInt64LittleEndian(body.Slice(8, 8), deliveredAppBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(body.Slice(16, 4), 0);
    }

    public static void WriteReportEntry(Span<byte> report, int entryIndex, in ReportEntry entry)
    {
        if (entryIndex < 0 || entryIndex >= ReportEntryCount(report)) throw new ArgumentOutOfRangeException(nameof(entryIndex));
        int offset = ReportHeaderLength(report) + ReportFixedBytes + entryIndex * ReportEntryBytes;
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
        int count = ReportEntryCount(packet);
        if (entryIndex < 0 || entryIndex >= count) throw new ArgumentOutOfRangeException(nameof(entryIndex));
        int offset = ReportHeaderLength(packet) + ReportFixedBytes + entryIndex * ReportEntryBytes;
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

    /// <summary>Parses and structurally validates a v2 or v3 REPORT: header, flags, exact length, every entry's masks/counters/metadata.</summary>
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
        ReadOnlySpan<byte> body = packet.Slice(header.HeaderLength);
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