using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec;

/// <summary>Control-frame types carried on an accepted flow's reliable bidirectional stream.</summary>
public enum FecControlFrameType : byte
{
    /// <summary>End of one sending direction.</summary>
    Fin = 0x01,
    /// <summary>Abort the flow/direction.</summary>
    Abort = 0x02,
    /// <summary>TCP CDRL delivery and repair report.</summary>
    Report = 0x03,
    /// <summary>UDP CDF loss-estimation report.</summary>
    UdpReport = 0x04,
    /// <summary>TCP block closure metadata.</summary>
    Block = 0x05,
    /// <summary>Sender clock sample used to reject stale feedback snapshots.</summary>
    Sync = 0x06,
    /// <summary>TCP feedback v2: available/raw counts and completed raw block samples.</summary>
    ReportV2 = 0x07,
}

/// <summary>Base type for QUIC-FEC/1 control frames.</summary>
public abstract record FecControlFrame;

/// <summary>FIN: lastBlockId, lastSymbolIndex, lastDataLen, reserved.</summary>
public sealed record FecFinFrame(uint LastBlockId, ushort LastSymbolIndex, ushort LastDataLen, ushort Reserved = 0) : FecControlFrame;

/// <summary>ABORT: an application error code (typically 0x2001 or 0x2002).</summary>
public sealed record FecAbortFrame(uint ErrorCode) : FecControlFrame;

/// <summary>One block entry in a TCP REPORT (16 bytes on the wire).</summary>
public readonly record struct FecReportEntry(uint BlockId, ulong DataReceivedMask, ushort ParityReceivedCount, ushort Reserved = 0);

/// <summary>REPORT: delivered byte count, cumulative block id, RTT and up to 64 block entries.</summary>
public sealed record FecReportFrame(ulong DeliveredBytes, uint CumBlockId, ushort RttMs, FecReportEntry[] Entries) : FecControlFrame
{
    /// <summary>Structural equality including the entry array (records otherwise compare arrays by reference).</summary>
    public bool Equals(FecReportFrame? other)
    {
        if (other is null || Entries is null || other.Entries is null) return ReferenceEquals(this, other);
        return DeliveredBytes == other.DeliveredBytes && CumBlockId == other.CumBlockId && RttMs == other.RttMs
            && Entries.AsSpan().SequenceEqual(other.Entries);
    }

    /// <inheritdoc />
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(DeliveredBytes);
        hash.Add(CumBlockId);
        hash.Add(RttMs);
        if (Entries is not null)
        {
            foreach (FecReportEntry entry in Entries) hash.Add(entry);
        }
        return hash.ToHashCode();
    }
}

/// <summary>UDP_REPORT: completed/failed block counts, received symbol counts and RTT.</summary>
public sealed record FecUdpReportFrame(uint BlocksCompleted, uint BlocksFailed, uint DataRx, uint ParityRx, ushort RttMs) : FecControlFrame;

/// <summary>BLOCK: final block size and planned repair count for a closed TCP block.</summary>
public sealed record FecBlockFrame(uint BlockId, byte BlockK, byte ParityPlanned) : FecControlFrame;

/// <summary>SYNC: sender monotonic clock in milliseconds, offset by one so zero means absent.</summary>
public sealed record FecSyncFrame(uint SentAtMs) : FecControlFrame;

/// <summary>One live block entry in a TCP REPORT_V2 (16 bytes on the wire).</summary>
public readonly record struct FecReportV2Entry(
    uint BlockId,
    ulong DataReceivedMask,
    ushort ParityReceivedCount,
    byte RawDataReceivedCount,
    byte RawParityReceivedCount);

/// <summary>One completed raw block sample in a TCP REPORT_V2 (16 bytes on the wire).</summary>
public readonly record struct FecRawBlockReport(uint BlockId, ulong RawDataReceivedMask, ushort RawParityReceivedCount, ushort Reserved = 0);

/// <summary>
/// REPORT_V2: consumed/delivered credit, cumulative cursor, receiver RTT, echoed sender clock,
/// live block state for HARQ and raw completed samples used for unbiased loss estimation.
/// </summary>
public sealed record FecReportV2Frame(
    ulong DeliveredBytes,
    uint CumBlockId,
    ushort RttMs,
    uint EchoSentAtMs,
    FecReportV2Entry[] Entries,
    FecRawBlockReport[] CompletedEntries) : FecControlFrame
{
    /// <summary>Structural equality including both entry arrays.</summary>
    public bool Equals(FecReportV2Frame? other)
    {
        if (other is null || Entries is null || other.Entries is null || CompletedEntries is null || other.CompletedEntries is null)
            return ReferenceEquals(this, other);
        return DeliveredBytes == other.DeliveredBytes && CumBlockId == other.CumBlockId && RttMs == other.RttMs
            && EchoSentAtMs == other.EchoSentAtMs
            && Entries.AsSpan().SequenceEqual(other.Entries)
            && CompletedEntries.AsSpan().SequenceEqual(other.CompletedEntries);
    }

    /// <inheritdoc />
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(DeliveredBytes); hash.Add(CumBlockId); hash.Add(RttMs); hash.Add(EchoSentAtMs);
        if (Entries is not null) foreach (FecReportV2Entry entry in Entries) hash.Add(entry);
        if (CompletedEntries is not null) foreach (FecRawBlockReport entry in CompletedEntries) hash.Add(entry);
        return hash.ToHashCode();
    }
}

/// <summary>Strict codec for QUIC-FEC/1 control frames: u16 frameLen, u8 type, u8 flags=0, body.</summary>
public static class FecControlFrameCodec
{
    /// <summary>Validates a frame and returns its total wire length including the u16 prefix.</summary>
    public static int GetWireLength(FecControlFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        FecProtocolError error = Validate(frame);
        if (error != FecProtocolError.None) throw new ArgumentException("Invalid QUIC-FEC/1 control frame: " + error + ".", nameof(frame));
        return 2 + 2 + GetBodyLength(frame);
    }

    /// <summary>Encodes a validated frame into destination and returns the bytes written.</summary>
    public static int Encode(FecControlFrame frame, Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(frame);
        FecProtocolError error = Validate(frame);
        if (error != FecProtocolError.None) throw new ArgumentException("Invalid QUIC-FEC/1 control frame: " + error + ".", nameof(frame));
        int bodyLength = GetBodyLength(frame);
        int payloadLength = 2 + bodyLength;
        int totalLength = 2 + payloadLength;
        if (destination.Length < totalLength) throw new ArgumentException("The destination is shorter than the encoded control frame.", nameof(destination));
        BinaryPrimitives.WriteUInt16BigEndian(destination[..2], (ushort)payloadLength);
        destination[2] = (byte)GetType(frame);
        destination[3] = 0;
        Span<byte> body = destination[4..];
        switch (frame)
        {
            case FecFinFrame fin:
                BinaryPrimitives.WriteUInt32BigEndian(body[..4], fin.LastBlockId);
                BinaryPrimitives.WriteUInt16BigEndian(body[4..6], fin.LastSymbolIndex);
                BinaryPrimitives.WriteUInt16BigEndian(body[6..8], fin.LastDataLen);
                BinaryPrimitives.WriteUInt16BigEndian(body[8..10], fin.Reserved);
                break;
            case FecAbortFrame abort:
                BinaryPrimitives.WriteUInt32BigEndian(body[..4], abort.ErrorCode);
                break;
            case FecReportFrame report:
                BinaryPrimitives.WriteUInt64BigEndian(body[..8], report.DeliveredBytes);
                BinaryPrimitives.WriteUInt32BigEndian(body[8..12], report.CumBlockId);
                BinaryPrimitives.WriteUInt16BigEndian(body[12..14], (ushort)report.Entries.Length);
                BinaryPrimitives.WriteUInt16BigEndian(body[14..16], report.RttMs);
                for (int i = 0; i < report.Entries.Length; i++)
                {
                    FecReportEntry entry = report.Entries[i];
                    Span<byte> e = body.Slice(16 + i * 16, 16);
                    BinaryPrimitives.WriteUInt32BigEndian(e[..4], entry.BlockId);
                    BinaryPrimitives.WriteUInt64BigEndian(e[4..12], entry.DataReceivedMask);
                    BinaryPrimitives.WriteUInt16BigEndian(e[12..14], entry.ParityReceivedCount);
                    BinaryPrimitives.WriteUInt16BigEndian(e[14..16], entry.Reserved);
                }
                break;
            case FecUdpReportFrame udp:
                BinaryPrimitives.WriteUInt32BigEndian(body[..4], udp.BlocksCompleted);
                BinaryPrimitives.WriteUInt32BigEndian(body[4..8], udp.BlocksFailed);
                BinaryPrimitives.WriteUInt32BigEndian(body[8..12], udp.DataRx);
                BinaryPrimitives.WriteUInt32BigEndian(body[12..16], udp.ParityRx);
                BinaryPrimitives.WriteUInt16BigEndian(body[16..18], udp.RttMs);
                BinaryPrimitives.WriteUInt16BigEndian(body[18..20], 0);
                break;
            case FecBlockFrame block:
                BinaryPrimitives.WriteUInt32BigEndian(body[..4], block.BlockId);
                body[4] = block.BlockK;
                body[5] = block.ParityPlanned;
                BinaryPrimitives.WriteUInt16BigEndian(body[6..8], 0);
                break;
            case FecSyncFrame sync:
                BinaryPrimitives.WriteUInt32BigEndian(body[..4], sync.SentAtMs);
                break;
            case FecReportV2Frame report:
                BinaryPrimitives.WriteUInt64BigEndian(body[..8], report.DeliveredBytes);
                BinaryPrimitives.WriteUInt32BigEndian(body[8..12], report.CumBlockId);
                BinaryPrimitives.WriteUInt16BigEndian(body[12..14], (ushort)report.Entries.Length);
                BinaryPrimitives.WriteUInt16BigEndian(body[14..16], report.RttMs);
                BinaryPrimitives.WriteUInt16BigEndian(body[16..18], (ushort)report.CompletedEntries.Length);
                BinaryPrimitives.WriteUInt16BigEndian(body[18..20], 0);
                BinaryPrimitives.WriteUInt32BigEndian(body[20..24], report.EchoSentAtMs);
                int offset = 24;
                for (int i = 0; i < report.Entries.Length; i++, offset += 16)
                {
                    FecReportV2Entry entry = report.Entries[i];
                    Span<byte> e = body.Slice(offset, 16);
                    BinaryPrimitives.WriteUInt32BigEndian(e[..4], entry.BlockId);
                    BinaryPrimitives.WriteUInt64BigEndian(e[4..12], entry.DataReceivedMask);
                    BinaryPrimitives.WriteUInt16BigEndian(e[12..14], entry.ParityReceivedCount);
                    e[14] = entry.RawDataReceivedCount;
                    e[15] = entry.RawParityReceivedCount;
                }
                for (int i = 0; i < report.CompletedEntries.Length; i++, offset += 16)
                {
                    FecRawBlockReport entry = report.CompletedEntries[i];
                    Span<byte> e = body.Slice(offset, 16);
                    BinaryPrimitives.WriteUInt32BigEndian(e[..4], entry.BlockId);
                    BinaryPrimitives.WriteUInt64BigEndian(e[4..12], entry.RawDataReceivedMask);
                    BinaryPrimitives.WriteUInt16BigEndian(e[12..14], entry.RawParityReceivedCount);
                    BinaryPrimitives.WriteUInt16BigEndian(e[14..16], entry.Reserved);
                }
                break;
        }
        return totalLength;
    }

    /// <summary>Encodes a validated frame into a newly allocated array (control-plane convenience).</summary>
    public static byte[] Encode(FecControlFrame frame)
    {
        byte[] encoded = new byte[GetWireLength(frame)];
        Encode(frame, encoded);
        return encoded;
    }

    /// <summary>
    /// Reads at most one control frame from the head of source (a reliable stream buffer).
    /// Returns true with consumed bytes; on truncated input returns false with NeedMoreData
    /// and consumed 0; on a complete but invalid frame returns false with the validation error.
    /// </summary>
    public static bool TryRead(ReadOnlySpan<byte> source, out FecControlFrame? frame, out int bytesConsumed, out FecProtocolError error)
    {
        frame = null;
        bytesConsumed = 0;
        if (source.Length < 2) { error = FecProtocolError.NeedMoreData; return false; }
        int frameLength = BinaryPrimitives.ReadUInt16BigEndian(source[..2]);
        if (frameLength is < 2 or > QuicFecProtocol.MaxControlFramePayload) { error = FecProtocolError.InvalidFrameLength; return false; }
        int totalLength = 2 + frameLength;
        if (source.Length < totalLength) { error = FecProtocolError.NeedMoreData; return false; }
        ReadOnlySpan<byte> payload = source.Slice(2, frameLength);
        ReadOnlySpan<byte> body = payload[2..];
        byte flags = payload[1];
        if (flags != 0) { error = FecProtocolError.InvalidFlags; return false; }
        error = FecProtocolError.None;
        byte type = payload[0];
        switch ((FecControlFrameType)type)
        {
            case FecControlFrameType.Fin:
                if (body.Length != 10) { error = FecProtocolError.InvalidBodyLength; break; }
                uint lastBlockId = BinaryPrimitives.ReadUInt32BigEndian(body[..4]);
                ushort lastSymbolIndex = BinaryPrimitives.ReadUInt16BigEndian(body[4..6]);
                ushort lastDataLen = BinaryPrimitives.ReadUInt16BigEndian(body[6..8]);
                ushort finReserved = BinaryPrimitives.ReadUInt16BigEndian(body[8..10]);
                if (finReserved != 0) { error = FecProtocolError.ReservedNonZero; break; }
                bool emptyFin = lastBlockId == 0 && lastSymbolIndex == QuicFecProtocol.EmptyFinSymbolIndex && lastDataLen == 0;
                if (!emptyFin)
                {
                    if (lastSymbolIndex >= CauchyReedSolomon.MaxBlockK) { error = FecProtocolError.InvalidSymbolIndex; break; }
                    if (lastDataLen is < 1 or > CauchyReedSolomon.MaxSymbolBytes) { error = FecProtocolError.InvalidDataLength; break; }
                }
                frame = new FecFinFrame(lastBlockId, lastSymbolIndex, lastDataLen, finReserved);
                break;
            case FecControlFrameType.Abort:
                if (body.Length != 4) { error = FecProtocolError.InvalidBodyLength; break; }
                frame = new FecAbortFrame(BinaryPrimitives.ReadUInt32BigEndian(body[..4]));
                break;
            case FecControlFrameType.Report:
                if (body.Length < 16) { error = FecProtocolError.InvalidBodyLength; break; }
                int entryCount = BinaryPrimitives.ReadUInt16BigEndian(body[12..14]);
                if (entryCount > QuicFecProtocol.MaxReportEntries) { error = FecProtocolError.InvalidField; break; }
                if (body.Length != 16 + entryCount * 16) { error = FecProtocolError.InvalidBodyLength; break; }
                var entries = new FecReportEntry[entryCount];
                bool entryError = false;
                for (int i = 0; i < entryCount; i++)
                {
                    ReadOnlySpan<byte> e = body.Slice(16 + i * 16, 16);
                    var entry = new FecReportEntry(
                        BinaryPrimitives.ReadUInt32BigEndian(e[..4]),
                        BinaryPrimitives.ReadUInt64BigEndian(e[4..12]),
                        BinaryPrimitives.ReadUInt16BigEndian(e[12..14]),
                        BinaryPrimitives.ReadUInt16BigEndian(e[14..16]));
                    if (entry.ParityReceivedCount > CauchyReedSolomon.MaxParityR) { error = FecProtocolError.InvalidField; entryError = true; break; }
                    if (entry.Reserved != 0) { error = FecProtocolError.ReservedNonZero; entryError = true; break; }
                    entries[i] = entry;
                }
                if (entryError) break;
                frame = new FecReportFrame(
                    BinaryPrimitives.ReadUInt64BigEndian(body[..8]),
                    BinaryPrimitives.ReadUInt32BigEndian(body[8..12]),
                    BinaryPrimitives.ReadUInt16BigEndian(body[14..16]),
                    entries);
                break;
            case FecControlFrameType.UdpReport:
                if (body.Length != 20) { error = FecProtocolError.InvalidBodyLength; break; }
                if (BinaryPrimitives.ReadUInt16BigEndian(body[18..20]) != 0) { error = FecProtocolError.ReservedNonZero; break; }
                frame = new FecUdpReportFrame(
                    BinaryPrimitives.ReadUInt32BigEndian(body[..4]),
                    BinaryPrimitives.ReadUInt32BigEndian(body[4..8]),
                    BinaryPrimitives.ReadUInt32BigEndian(body[8..12]),
                    BinaryPrimitives.ReadUInt32BigEndian(body[12..16]),
                    BinaryPrimitives.ReadUInt16BigEndian(body[16..18]));
                break;
            case FecControlFrameType.Block:
                if (body.Length != 8) { error = FecProtocolError.InvalidBodyLength; break; }
                byte blockK = body[4];
                byte parityPlanned = body[5];
                if (BinaryPrimitives.ReadUInt16BigEndian(body[6..8]) != 0) { error = FecProtocolError.ReservedNonZero; break; }
                if (blockK is < 1 or > CauchyReedSolomon.MaxBlockK) { error = FecProtocolError.InvalidBlockSize; break; }
                if (parityPlanned > CauchyReedSolomon.MaxParityR) { error = FecProtocolError.InvalidField; break; }
                if (blockK + parityPlanned > CauchyReedSolomon.MaxTotalSymbols) { error = FecProtocolError.InvalidField; break; }
                frame = new FecBlockFrame(BinaryPrimitives.ReadUInt32BigEndian(body[..4]), blockK, parityPlanned);
                break;
            case FecControlFrameType.Sync:
                if (body.Length != 4) { error = FecProtocolError.InvalidBodyLength; break; }
                frame = new FecSyncFrame(BinaryPrimitives.ReadUInt32BigEndian(body[..4]));
                break;
            case FecControlFrameType.ReportV2:
                if (body.Length < 24) { error = FecProtocolError.InvalidBodyLength; break; }
                int liveCount = BinaryPrimitives.ReadUInt16BigEndian(body[12..14]);
                int rawCount = BinaryPrimitives.ReadUInt16BigEndian(body[16..18]);
                if (BinaryPrimitives.ReadUInt16BigEndian(body[18..20]) != 0) { error = FecProtocolError.ReservedNonZero; break; }
                if (liveCount > QuicFecProtocol.MaxReportEntries || rawCount > QuicFecProtocol.MaxRawReportEntries) { error = FecProtocolError.InvalidField; break; }
                if (body.Length != 24 + (liveCount + rawCount) * 16) { error = FecProtocolError.InvalidBodyLength; break; }
                var liveEntries = new FecReportV2Entry[liveCount];
                var rawEntries = new FecRawBlockReport[rawCount];
                bool v2Error = false;
                for (int i = 0, o = 24; i < liveCount; i++, o += 16)
                {
                    ReadOnlySpan<byte> e = body.Slice(o, 16);
                    ushort parityReceived = BinaryPrimitives.ReadUInt16BigEndian(e[12..14]);
                    byte rawData = e[14];
                    byte rawParity = e[15];
                    if (parityReceived > CauchyReedSolomon.MaxParityR || rawData > CauchyReedSolomon.MaxBlockK || rawParity > CauchyReedSolomon.MaxParityR)
                    { error = FecProtocolError.InvalidField; v2Error = true; break; }
                    liveEntries[i] = new FecReportV2Entry(
                        BinaryPrimitives.ReadUInt32BigEndian(e[..4]),
                        BinaryPrimitives.ReadUInt64BigEndian(e[4..12]),
                        parityReceived, rawData, rawParity);
                }
                if (v2Error) break;
                for (int i = 0, o = 24 + liveCount * 16; i < rawCount; i++, o += 16)
                {
                    ReadOnlySpan<byte> e = body.Slice(o, 16);
                    ushort rawParity = BinaryPrimitives.ReadUInt16BigEndian(e[12..14]);
                    ushort rawReserved = BinaryPrimitives.ReadUInt16BigEndian(e[14..16]);
                    if (rawReserved != 0) { error = FecProtocolError.ReservedNonZero; v2Error = true; break; }
                    if (rawParity > CauchyReedSolomon.MaxParityR) { error = FecProtocolError.InvalidField; v2Error = true; break; }
                    rawEntries[i] = new FecRawBlockReport(
                        BinaryPrimitives.ReadUInt32BigEndian(e[..4]),
                        BinaryPrimitives.ReadUInt64BigEndian(e[4..12]),
                        rawParity, rawReserved);
                }
                if (v2Error) break;
                frame = new FecReportV2Frame(
                    BinaryPrimitives.ReadUInt64BigEndian(body[..8]),
                    BinaryPrimitives.ReadUInt32BigEndian(body[8..12]),
                    BinaryPrimitives.ReadUInt16BigEndian(body[14..16]),
                    BinaryPrimitives.ReadUInt32BigEndian(body[20..24]),
                    liveEntries, rawEntries);
                break;
            default:
                error = FecProtocolError.UnknownFrameType;
                break;
        }
        if (error != FecProtocolError.None) { bytesConsumed = 0; return false; }
        bytesConsumed = totalLength;
        return true;
    }

    private static FecControlFrameType GetType(FecControlFrame frame) => frame switch
    {
        FecFinFrame => FecControlFrameType.Fin,
        FecAbortFrame => FecControlFrameType.Abort,
        FecReportFrame => FecControlFrameType.Report,
        FecUdpReportFrame => FecControlFrameType.UdpReport,
        FecBlockFrame => FecControlFrameType.Block,
        FecSyncFrame => FecControlFrameType.Sync,
        FecReportV2Frame => FecControlFrameType.ReportV2,
        _ => throw new ArgumentException("Unknown control frame type.", nameof(frame)),
    };

    private static int GetBodyLength(FecControlFrame frame) => frame switch
    {
        FecFinFrame => 10,
        FecAbortFrame => 4,
        FecReportFrame report => 16 + report.Entries.Length * 16,
        FecUdpReportFrame => 20,
        FecBlockFrame => 8,
        FecSyncFrame => 4,
        FecReportV2Frame report => 24 + (report.Entries.Length + report.CompletedEntries.Length) * 16,
        _ => 0,
    };

    private static FecProtocolError Validate(FecControlFrame frame)
    {
        switch (frame)
        {
            case FecFinFrame fin:
                if (fin.Reserved != 0) return FecProtocolError.ReservedNonZero;
                if (fin.LastBlockId == 0 && fin.LastSymbolIndex == QuicFecProtocol.EmptyFinSymbolIndex && fin.LastDataLen == 0)
                    return FecProtocolError.None;
                if (fin.LastSymbolIndex >= CauchyReedSolomon.MaxBlockK) return FecProtocolError.InvalidSymbolIndex;
                if (fin.LastDataLen is < 1 or > CauchyReedSolomon.MaxSymbolBytes) return FecProtocolError.InvalidDataLength;
                return FecProtocolError.None;
            case FecAbortFrame:
                return FecProtocolError.None;
            case FecReportFrame report:
                if (report.Entries is null) return FecProtocolError.InvalidField;
                if (report.Entries.Length > QuicFecProtocol.MaxReportEntries) return FecProtocolError.InvalidField;
                if (2 + 16 + report.Entries.Length * 16 > QuicFecProtocol.MaxControlFramePayload) return FecProtocolError.InvalidFrameLength;
                foreach (FecReportEntry entry in report.Entries)
                {
                    if (entry.ParityReceivedCount > CauchyReedSolomon.MaxParityR) return FecProtocolError.InvalidField;
                    if (entry.Reserved != 0) return FecProtocolError.ReservedNonZero;
                }
                return FecProtocolError.None;
            case FecUdpReportFrame:
                return FecProtocolError.None;
            case FecBlockFrame block:
                if (block.BlockK is < 1 or > CauchyReedSolomon.MaxBlockK) return FecProtocolError.InvalidBlockSize;
                if (block.ParityPlanned > CauchyReedSolomon.MaxParityR) return FecProtocolError.InvalidField;
                if (block.BlockK + block.ParityPlanned > CauchyReedSolomon.MaxTotalSymbols) return FecProtocolError.InvalidField;
                return FecProtocolError.None;
            case FecSyncFrame:
                return FecProtocolError.None;
            case FecReportV2Frame report:
                if (report.Entries is null || report.CompletedEntries is null) return FecProtocolError.InvalidField;
                if (report.Entries.Length > QuicFecProtocol.MaxReportEntries || report.CompletedEntries.Length > QuicFecProtocol.MaxRawReportEntries) return FecProtocolError.InvalidField;
                if (24 + (report.Entries.Length + report.CompletedEntries.Length) * 16 > QuicFecProtocol.MaxControlFramePayload) return FecProtocolError.InvalidFrameLength;
                foreach (FecReportV2Entry entry in report.Entries)
                {
                    if (entry.ParityReceivedCount > CauchyReedSolomon.MaxParityR || entry.RawDataReceivedCount > CauchyReedSolomon.MaxBlockK || entry.RawParityReceivedCount > CauchyReedSolomon.MaxParityR)
                        return FecProtocolError.InvalidField;
                }
                foreach (FecRawBlockReport entry in report.CompletedEntries)
                {
                    if (entry.Reserved != 0) return FecProtocolError.ReservedNonZero;
                    if (entry.RawParityReceivedCount > CauchyReedSolomon.MaxParityR) return FecProtocolError.InvalidField;
                }
                return FecProtocolError.None;
            default:
                return FecProtocolError.UnknownFrameType;
        }
    }
}
