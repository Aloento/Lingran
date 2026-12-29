using System.Buffers.Binary;

namespace TsubasaSharp.TS1.Wire;

/// <summary>An outgoing TS1 Packet: header packet_seq plus an ordered list of records.</summary>
public sealed class Ts1Packet
{
    public Ts1Packet(uint packetSeq, IReadOnlyList<Ts1Record> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        PacketSeq = packetSeq;
        Records = records;
    }

    public uint PacketSeq { get; }

    public IReadOnlyList<Ts1Record> Records { get; }
}

/// <summary>Top-level result of decoding one carrier datagram as a TS1 Packet.</summary>
public enum PacketDecodeStatus
{
    /// <summary>Packet header and all record frames are structurally valid; inspect Entries for flow-level errors.</summary>
    Ok = 0,

    /// <summary>Fewer than 8 bytes: ignore and count (spec §4.1).</summary>
    ShortDatagram = 1,

    /// <summary>Packet version is not 0x01: session-level UNSUPPORTED_VERSION (spec §11.2).</summary>
    UnsupportedVersion = 2,

    /// <summary>Datagram longer than MPS: drop, count, session-level PROTOCOL_ERROR.</summary>
    TooLarge = 3,

    /// <summary>Session-level framing failure: trailing bytes, truncated record, unknown record type.</summary>
    Malformed = 4,

    /// <summary>More than 256 records in a packet: session-level TOO_MANY_RECORDS.</summary>
    TooManyRecords = 5,
}

/// <summary>One ordered entry of a decoded packet: either a valid record or an attributable flow-level error.</summary>
public readonly struct DecodedPacketEntry
{
    private DecodedPacketEntry(Ts1Record? record, Ts1RecordError? error)
    {
        Record = record;
        Error = error;
    }

    public Ts1Record? Record { get; }

    public Ts1RecordError? Error { get; }

    public bool IsError => Error is not null;

    public static DecodedPacketEntry FromRecord(Ts1Record record) => new(record, null);

    public static DecodedPacketEntry FromError(Ts1RecordError error) => new(null, error);
}

/// <summary>Result of <see cref="PacketCodec.Decode"/>: a session-level status plus ordered entries on success.</summary>
public sealed class DecodedPacket
{
    private DecodedPacket(
        PacketDecodeStatus status,
        Ts1ErrorCode errorCode,
        byte flags,
        ushort reserved,
        uint packetSeq,
        IReadOnlyList<DecodedPacketEntry> entries)
    {
        Status = status;
        ErrorCode = errorCode;
        Flags = flags;
        Reserved = reserved;
        PacketSeq = packetSeq;
        Entries = entries;
    }

    public PacketDecodeStatus Status { get; }

    /// <summary>Session-level error classification; NO_ERROR for Ok and for ignored ShortDatagram.</summary>
    public Ts1ErrorCode ErrorCode { get; }

    public byte Flags { get; }

    public ushort Reserved { get; }

    public uint PacketSeq { get; }

    /// <summary>Ordered valid records and attributable flow-level body errors. Empty unless Status == Ok.</summary>
    public IReadOnlyList<DecodedPacketEntry> Entries { get; }

    public bool IsOk => Status == PacketDecodeStatus.Ok;

    /// <summary>Valid records only, preserving packet order.</summary>
    public IEnumerable<Ts1Record> Records
    {
        get
        {
            foreach (DecodedPacketEntry entry in Entries)
            {
                if (entry.Record is { } record)
                {
                    yield return record;
                }
            }
        }
    }

    /// <summary>Attributable flow-level body errors, preserving packet order.</summary>
    public IEnumerable<Ts1RecordError> RecordErrors
    {
        get
        {
            foreach (DecodedPacketEntry entry in Entries)
            {
                if (entry.Error is { } error)
                {
                    yield return error;
                }
            }
        }
    }

    internal static DecodedPacket Ok(byte flags, ushort reserved, uint packetSeq, IReadOnlyList<DecodedPacketEntry> entries)
        => new(PacketDecodeStatus.Ok, Ts1ErrorCode.NoError, flags, reserved, packetSeq, entries);

    internal static DecodedPacket Fail(PacketDecodeStatus status, Ts1ErrorCode errorCode, byte flags, ushort reserved, uint packetSeq)
        => new(status, errorCode, flags, reserved, packetSeq, Array.Empty<DecodedPacketEntry>());
}

/// <summary>
/// TS1 v1 Packet / Record wire codec (spec §4–§5). Decoding never throws for untrusted bytes:
/// session-level framing errors invalidate the whole packet; body errors with a readable flow_id
/// become ordered <see cref="Ts1RecordError"/> entries for the state machine to reset/refuse.
/// </summary>
public static class PacketCodec
{
    /// <summary>Encodes a packet, enforcing MPS, the 256-record limit and record body rules.</summary>
    /// <exception cref="Ts1ProtocolException">A record or the overall packet violates an outgoing constraint.</exception>
    public static byte[] Encode(Ts1Packet packet, int mps)
    {
        ArgumentNullException.ThrowIfNull(packet);
        ValidateMps(mps);
        IReadOnlyList<Ts1Record> records = packet.Records;
        if (records.Count > Ts1Limits.MaxRecordsPerPacket)
        {
            throw new Ts1ProtocolException(
                Ts1ErrorScope.Session,
                Ts1ErrorCode.TooManyRecords,
                message: "A TS1 packet may contain at most 256 records.");
        }

        long total = Ts1Limits.PacketHeaderSize;
        for (int i = 0; i < records.Count; i++)
        {
            Ts1Record record = records[i] ?? throw new ArgumentException("Record list contains null.", nameof(packet));
            int bodyLength = ValidateRecordForEncode(record, mps);
            total += Ts1Limits.RecordHeaderSize + bodyLength;
            if (total > mps)
            {
                throw new Ts1ProtocolException(
                    Ts1ErrorScope.Session,
                    Ts1ErrorCode.ProtocolError,
                    message: $"Encoded TS1 packet exceeds MPS ({mps}).");
            }
        }

        byte[] buffer = new byte[(int)total];
        buffer[0] = Ts1Limits.ProtocolVersion;
        // buffer[1] (flags), buffer[2..3] (reserved) stay zero on send (spec §4.1, §5.15).
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(4, 4), packet.PacketSeq);
        int offset = Ts1Limits.PacketHeaderSize;
        for (int i = 0; i < records.Count; i++)
        {
            Ts1Record record = records[i];
            int bodyLength = record.BodyLength;
            buffer[offset] = (byte)record.Type;
            buffer[offset + 1] = record is DataReliableRecord ? (byte)(record.HeaderFlags & 0x01) : (byte)0;
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset + 2, 2), (ushort)bodyLength);
            Span<byte> destination = buffer.AsSpan(offset + Ts1Limits.RecordHeaderSize, bodyLength);
            if (record.RawBody is { } raw)
            {
                raw.CopyTo(destination);
            }
            else
            {
                record.WriteBody(destination);
            }

            offset += Ts1Limits.RecordHeaderSize + bodyLength;
        }

        return buffer;
    }

    /// <summary>Validates a packet for encoding and returns its exact encoded byte length.</summary>
    public static int MeasurePacketLength(Ts1Packet packet, int mps)
    {
        ArgumentNullException.ThrowIfNull(packet);
        ValidateMps(mps);
        IReadOnlyList<Ts1Record> records = packet.Records;
        if (records.Count > Ts1Limits.MaxRecordsPerPacket)
        {
            throw new Ts1ProtocolException(
                Ts1ErrorScope.Session,
                Ts1ErrorCode.TooManyRecords,
                message: "A TS1 packet may contain at most 256 records.");
        }

        long total = Ts1Limits.PacketHeaderSize;
        for (int i = 0; i < records.Count; i++)
        {
            Ts1Record record = records[i] ?? throw new ArgumentException("Record list contains null.", nameof(packet));
            total += Ts1Limits.RecordHeaderSize + ValidateRecordForEncode(record, mps);
            if (total > mps)
            {
                throw new Ts1ProtocolException(
                    Ts1ErrorScope.Session,
                    Ts1ErrorCode.ProtocolError,
                    message: $"Encoded TS1 packet exceeds MPS ({mps}).");
            }
        }

        return (int)total;
    }

    /// <summary>Returns the canonical body bytes of a record (the received body bytes when available).</summary>
    internal static byte[] GetBodyBytes(Ts1Record record)
    {
        if (record.RawBody is { } raw)
        {
            return raw;
        }

        byte[] body = new byte[record.BodyLength];
        record.WriteBody(body);
        return body;
    }

    /// <summary>
    /// Decodes one carrier datagram. Never throws for malformed wire bytes; inspect the returned status.
    /// A non-Ok status is session-level: the caller must not process any record from that packet.
    /// </summary>
    public static DecodedPacket Decode(ReadOnlySpan<byte> datagram, int mps)
    {
        ValidateMps(mps);
        if (datagram.Length < Ts1Limits.PacketHeaderSize)
        {
            return DecodedPacket.Fail(PacketDecodeStatus.ShortDatagram, Ts1ErrorCode.NoError, 0, 0, 0);
        }

        byte flags = datagram[1];
        ushort reserved = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(2, 2));
        uint packetSeq = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(4, 4));
        if (datagram.Length > mps)
        {
            return DecodedPacket.Fail(PacketDecodeStatus.TooLarge, Ts1ErrorCode.ProtocolError, flags, reserved, packetSeq);
        }

        if (datagram[0] != Ts1Limits.ProtocolVersion)
        {
            return DecodedPacket.Fail(PacketDecodeStatus.UnsupportedVersion, Ts1ErrorCode.UnsupportedVersion, flags, reserved, packetSeq);
        }

        int offset = Ts1Limits.PacketHeaderSize;
        // Pre-size the decoded list from the (already length-validated) record
        // headers. This is a capacity hint only: the main pass below still
        // performs every validation and reports the same failures in order.
        int capacity = 0;
        int scan = offset;
        while (scan < datagram.Length && capacity < Ts1Limits.MaxRecordsPerPacket)
        {
            if (datagram.Length - scan < Ts1Limits.RecordHeaderSize)
            {
                break;
            }

            int scanBodyLength = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(scan + 2, 2));
            if (scanBodyLength > datagram.Length - scan - Ts1Limits.RecordHeaderSize)
            {
                break;
            }

            scan += Ts1Limits.RecordHeaderSize + scanBodyLength;
            capacity++;
        }

        var entries = new List<DecodedPacketEntry>(capacity);
        int recordIndex = 0;
        while (offset < datagram.Length)
        {
            if (recordIndex >= Ts1Limits.MaxRecordsPerPacket)
            {
                return DecodedPacket.Fail(PacketDecodeStatus.TooManyRecords, Ts1ErrorCode.TooManyRecords, flags, reserved, packetSeq);
            }

            if (datagram.Length - offset < Ts1Limits.RecordHeaderSize)
            {
                return Malformed(flags, reserved, packetSeq);
            }

            byte typeRaw = datagram[offset];
            byte headerFlags = datagram[offset + 1];
            int bodyLength = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(offset + 2, 2));
            if (bodyLength > datagram.Length - offset - Ts1Limits.RecordHeaderSize)
            {
                return Malformed(flags, reserved, packetSeq);
            }

            if (!TryGetRecordType(typeRaw, out RecordType type))
            {
                return Malformed(flags, reserved, packetSeq);
            }

            ReadOnlySpan<byte> body = datagram.Slice(offset + Ts1Limits.RecordHeaderSize, bodyLength);
            offset += Ts1Limits.RecordHeaderSize + bodyLength;
            if (TryDecodeBody(type, headerFlags, body, out Ts1Record? record, out Ts1ErrorCode error))
            {
                entries.Add(DecodedPacketEntry.FromRecord(record!));
            }
            else if (IsFlowScoped(type) && body.Length >= 4)
            {
                uint flowId = BinaryPrimitives.ReadUInt32BigEndian(body);
                entries.Add(DecodedPacketEntry.FromError(new Ts1RecordError(recordIndex, type, flowId, error)));
            }
            else
            {
                // A body error without an attributable flow_id (or in a session control record) is session-level.
                return Malformed(flags, reserved, packetSeq);
            }

            recordIndex++;
        }

        return DecodedPacket.Ok(flags, reserved, packetSeq, entries);
    }

    private static DecodedPacket Malformed(byte flags, ushort reserved, uint packetSeq)
        => DecodedPacket.Fail(PacketDecodeStatus.Malformed, Ts1ErrorCode.ProtocolError, flags, reserved, packetSeq);

    private static void ValidateMps(int mps)
    {
        if (mps < Ts1Limits.MinMps)
        {
            throw new ArgumentOutOfRangeException(nameof(mps), "MPS must be at least 64 bytes.");
        }
    }

    private static bool IsFlowScoped(RecordType type) => type switch
    {
        RecordType.FlowOpen => true,
        RecordType.FlowAccept => true,
        RecordType.FlowRefuse => true,
        RecordType.FlowFinish => true,
        RecordType.FlowReset => true,
        RecordType.FlowReport => true,
        RecordType.DataReliable => true,
        RecordType.RepairReliable => true,
        RecordType.DataMessage => true,
        _ => false,
    };

    private static bool TryGetRecordType(byte value, out RecordType type)
    {
        switch (value)
        {
            case 0x00: type = RecordType.Padding; return true;
            case 0x01: type = RecordType.FlowOpen; return true;
            case 0x02: type = RecordType.FlowAccept; return true;
            case 0x03: type = RecordType.FlowRefuse; return true;
            case 0x04: type = RecordType.FlowFinish; return true;
            case 0x05: type = RecordType.FlowReset; return true;
            case 0x06: type = RecordType.FlowReport; return true;
            case 0x07: type = RecordType.SessionClose; return true;
            case 0x08: type = RecordType.Ping; return true;
            case 0x09: type = RecordType.Pong; return true;
            case 0x0A: type = RecordType.Error; return true;
            case 0x10: type = RecordType.DataReliable; return true;
            case 0x11: type = RecordType.RepairReliable; return true;
            case 0x20: type = RecordType.DataMessage; return true;
            default: type = default; return false;
        }
    }

    private static bool TryDecodeBody(
        RecordType type,
        byte headerFlags,
        ReadOnlySpan<byte> body,
        out Ts1Record? record,
        out Ts1ErrorCode error)
    {
        error = Ts1ErrorCode.NoError;
        record = null;
        switch (type)
        {
            case RecordType.Padding:
                record = new PaddingRecord(body.ToArray()) { HeaderFlags = headerFlags };
                return true;

            case RecordType.FlowOpen:
            {
                if (body.Length != FlowOpenRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                byte[] raw = body.ToArray();
                record = new FlowOpenRecord(
                    BinaryPrimitives.ReadUInt32BigEndian(body),
                    body[4],
                    body[5],
                    ReadFlowParameters(body.Slice(8, 18)),
                    body[6],
                    body[7],
                    BinaryPrimitives.ReadUInt16BigEndian(body.Slice(26, 2)))
                {
                    HeaderFlags = headerFlags,
                    RawBody = raw,
                };
                return true;
            }

            case RecordType.FlowAccept:
            {
                if (body.Length != FlowAcceptRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                byte[] raw = body.ToArray();
                record = new FlowAcceptRecord(
                    BinaryPrimitives.ReadUInt32BigEndian(body),
                    body[4],
                    ReadFlowParameters(body.Slice(8, 18)),
                    body[5],
                    BinaryPrimitives.ReadUInt16BigEndian(body.Slice(6, 2)),
                    BinaryPrimitives.ReadUInt16BigEndian(body.Slice(26, 2)))
                {
                    HeaderFlags = headerFlags,
                    RawBody = raw,
                };
                return true;
            }

            case RecordType.FlowRefuse:
            {
                if (body.Length != FlowRefuseRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                uint reserved24 = ((uint)body[5] << 16) | ((uint)body[6] << 8) | body[7];
                record = new FlowRefuseRecord(BinaryPrimitives.ReadUInt32BigEndian(body), body[4], reserved24)
                {
                    HeaderFlags = headerFlags,
                };
                return true;
            }

            case RecordType.FlowFinish:
            {
                if (body.Length != FlowFinishRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                record = new FlowFinishRecord(
                    BinaryPrimitives.ReadUInt32BigEndian(body),
                    BinaryPrimitives.ReadUInt64BigEndian(body.Slice(4, 8)),
                    BinaryPrimitives.ReadUInt64BigEndian(body.Slice(12, 8)))
                {
                    HeaderFlags = headerFlags,
                };
                return true;
            }

            case RecordType.FlowReset:
            {
                if (body.Length != FlowResetRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                record = new FlowResetRecord(
                    BinaryPrimitives.ReadUInt32BigEndian(body),
                    BinaryPrimitives.ReadUInt16BigEndian(body.Slice(4, 2)),
                    BinaryPrimitives.ReadUInt16BigEndian(body.Slice(6, 2)))
                {
                    HeaderFlags = headerFlags,
                };
                return true;
            }

            case RecordType.FlowReport:
                return TryDecodeFlowReport(headerFlags, body, out record, out error);

            case RecordType.SessionClose:
            {
                if (body.Length != SessionCloseRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                record = new SessionCloseRecord(
                    BinaryPrimitives.ReadUInt16BigEndian(body),
                    BinaryPrimitives.ReadUInt16BigEndian(body.Slice(2, 2)))
                {
                    HeaderFlags = headerFlags,
                };
                return true;
            }

            case RecordType.Ping:
            {
                if (body.Length != PingRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                record = new PingRecord(BinaryPrimitives.ReadUInt32BigEndian(body)) { HeaderFlags = headerFlags };
                return true;
            }

            case RecordType.Pong:
            {
                if (body.Length != PongRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                record = new PongRecord(BinaryPrimitives.ReadUInt32BigEndian(body)) { HeaderFlags = headerFlags };
                return true;
            }

            case RecordType.Error:
            {
                if (body.Length != ErrorRecord.BodySize)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                record = new ErrorRecord(
                    BinaryPrimitives.ReadUInt16BigEndian(body),
                    BinaryPrimitives.ReadUInt16BigEndian(body.Slice(2, 2)))
                {
                    HeaderFlags = headerFlags,
                };
                return true;
            }

            case RecordType.DataReliable:
            {
                if (body.Length < DataReliableRecord.BaseBodySize + 1)
                {
                    error = Ts1ErrorCode.FrameError;
                    return false;
                }

                record = new DataReliableRecord(
                    BinaryPrimitives.ReadUInt32BigEndian(body),
                    BinaryPrimitives.ReadUInt64BigEndian(body.Slice(4, 8)),
                    body.Slice(12).ToArray())
                {
                    HeaderFlags = headerFlags,
                };
                return true;
            }

            case RecordType.RepairReliable:
                return TryDecodeRepair(headerFlags, body, out record, out error);

            case RecordType.DataMessage:
                return TryDecodeDataMessage(headerFlags, body, out record, out error);

            default:
                error = Ts1ErrorCode.ProtocolError;
                return false;
        }
    }

    private static bool TryDecodeFlowReport(
        byte headerFlags,
        ReadOnlySpan<byte> body,
        out Ts1Record? record,
        out Ts1ErrorCode error)
    {
        record = null;
        error = Ts1ErrorCode.NoError;
        if (body.Length < FlowReportRecord.BaseBodySize)
        {
            error = Ts1ErrorCode.FrameError;
            return false;
        }

        int rangeCount = body[9];
        if (rangeCount > Ts1Limits.MaxReportRanges)
        {
            error = Ts1ErrorCode.ReportError;
            return false;
        }

        if (body.Length != FlowReportRecord.BaseBodySize + 16 * rangeCount)
        {
            error = Ts1ErrorCode.FrameError;
            return false;
        }

        var ranges = new UnitRange[rangeCount];
        for (int i = 0; i < rangeCount; i++)
        {
            int offset = FlowReportRecord.BaseBodySize + 16 * i;
            ulong start = BinaryPrimitives.ReadUInt64BigEndian(body.Slice(offset, 8));
            ulong end = BinaryPrimitives.ReadUInt64BigEndian(body.Slice(offset + 8, 8));
            ranges[i] = new UnitRange(start, end);
        }

        var report = new FlowReportRecord(
            BinaryPrimitives.ReadUInt32BigEndian(body),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4, 4)),
            body[8],
            BinaryPrimitives.ReadUInt16BigEndian(body.Slice(10, 2)),
            BinaryPrimitives.ReadUInt64BigEndian(body.Slice(12, 8)),
            BinaryPrimitives.ReadUInt64BigEndian(body.Slice(20, 8)),
            BinaryPrimitives.ReadUInt64BigEndian(body.Slice(28, 8)),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(36, 4)),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(40, 4)),
            ranges)
        {
            HeaderFlags = headerFlags,
        };
        Ts1ErrorCode validation = RecordRules.ValidateFlowReport(report);
        if (validation != Ts1ErrorCode.NoError)
        {
            error = validation;
            return false;
        }

        record = report;
        return true;
    }

    private static bool TryDecodeRepair(
        byte headerFlags,
        ReadOnlySpan<byte> body,
        out Ts1Record? record,
        out Ts1ErrorCode error)
    {
        record = null;
        error = Ts1ErrorCode.NoError;
        if (body.Length < RepairReliableRecord.HeaderBodySize)
        {
            error = Ts1ErrorCode.FrameError;
            return false;
        }

        byte k = body[12];
        byte codec = body[13];
        ushort padLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(14, 2));
        if (k == 0)
        {
            error = Ts1ErrorCode.FrameError;
            return false;
        }

        int expectedLength = RepairReliableRecord.HeaderBodySize + 3 * k + padLen;
        if (body.Length != expectedLength)
        {
            error = Ts1ErrorCode.FrameError;
            return false;
        }

        var lens = new ushort[k];
        int offset = RepairReliableRecord.HeaderBodySize;
        for (int i = 0; i < k; i++)
        {
            lens[i] = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset, 2));
            offset += 2;
        }

        byte[] coefficients = body.Slice(offset, k).ToArray();
        offset += k;
        byte[] payload = body.Slice(offset, padLen).ToArray();
        var repair = new RepairReliableRecord(
            BinaryPrimitives.ReadUInt32BigEndian(body),
            BinaryPrimitives.ReadUInt64BigEndian(body.Slice(4, 8)),
            k,
            codec,
            padLen,
            lens,
            coefficients,
            payload)
        {
            HeaderFlags = headerFlags,
        };
        Ts1ErrorCode validation = RecordRules.ValidateRepair(repair);
        if (validation != Ts1ErrorCode.NoError)
        {
            error = validation;
            return false;
        }

        record = repair;
        return true;
    }

    private static bool TryDecodeDataMessage(
        byte headerFlags,
        ReadOnlySpan<byte> body,
        out Ts1Record? record,
        out Ts1ErrorCode error)
    {
        record = null;
        error = Ts1ErrorCode.NoError;
        if (body.Length < DataMessageRecord.BaseBodySize)
        {
            error = Ts1ErrorCode.FrameError;
            return false;
        }

        var message = new DataMessageRecord(
            BinaryPrimitives.ReadUInt32BigEndian(body),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4, 4)),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(8, 4)),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(12, 4)),
            body.Slice(16).ToArray())
        {
            HeaderFlags = headerFlags,
        };
        Ts1ErrorCode validation = RecordRules.ValidateDataMessage(message);
        if (validation != Ts1ErrorCode.NoError)
        {
            error = validation;
            return false;
        }

        record = message;
        return true;
    }

    private static FlowReceiveParameters ReadFlowParameters(ReadOnlySpan<byte> body)
    {
        return new FlowReceiveParameters(
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(0, 4)),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(4, 4)),
            BinaryPrimitives.ReadUInt16BigEndian(body.Slice(8, 2)),
            BinaryPrimitives.ReadUInt16BigEndian(body.Slice(10, 2)),
            BinaryPrimitives.ReadUInt32BigEndian(body.Slice(12, 4)),
            BinaryPrimitives.ReadUInt16BigEndian(body.Slice(16, 2)));
    }

    private static int ValidateRecordForEncode(Ts1Record record, int mps)
    {
        long bodyLength = record.BodyLength;
        if (record.RawBody is { } raw && raw.Length != bodyLength)
        {
            throw new ArgumentException("RawBody length does not match the record body length.", nameof(record));
        }

        if (bodyLength > Ts1Limits.MaxRecordBodySize)
        {
            ThrowRecord(record, Ts1ErrorCode.FrameError, $"Record body length {bodyLength} exceeds the u16 header limit.");
        }

        switch (record)
        {
            case PaddingRecord:
            case FlowRefuseRecord:
            case FlowFinishRecord:
            case FlowResetRecord:
            case SessionCloseRecord:
            case PingRecord:
            case PongRecord:
            case ErrorRecord:
                break;

            case FlowOpenRecord open:
            {
                FlowParameterValidation validation = FlowParameters.ValidateOpen(open, mps);
                if (validation == FlowParameterValidation.UnsupportedFlowType)
                {
                    throw new Ts1ProtocolException(
                        Ts1ErrorScope.Flow, Ts1ErrorCode.NotSupported, open.FlowId, "Unknown flow_type in FLOW_OPEN.");
                }

                if (validation == FlowParameterValidation.Invalid)
                {
                    throw new Ts1ProtocolException(
                        Ts1ErrorScope.Flow, Ts1ErrorCode.ParameterError, open.FlowId, "Invalid FLOW_OPEN parameters.");
                }

                break;
            }

            case FlowAcceptRecord accept:
                if (accept.PriorityGranted > Ts1Limits.MaxPriority
                    || !FlowParameters.MatchesAnyKnownKind(accept.Rx, mps))
                {
                    throw new Ts1ProtocolException(
                        Ts1ErrorScope.Flow, Ts1ErrorCode.ParameterError, accept.FlowId, "Invalid FLOW_ACCEPT parameters.");
                }

                break;

            case FlowReportRecord report:
                ThrowIf(RecordRules.ValidateFlowReport(report), report.FlowId);
                break;

            case DataReliableRecord reliable:
                ThrowIf(RecordRules.ValidateDataReliable(reliable), reliable.FlowId);
                break;

            case RepairReliableRecord repair:
                ThrowIf(RecordRules.ValidateRepair(repair), repair.FlowId);
                break;

            case DataMessageRecord message:
                ThrowIf(RecordRules.ValidateDataMessage(message), message.FlowId);
                break;

            default:
                throw new ArgumentException($"Unsupported record type {record.GetType().Name}.", nameof(record));
        }

        return (int)bodyLength;
    }

    private static void ThrowIf(Ts1ErrorCode code, uint flowId)
    {
        if (code != Ts1ErrorCode.NoError)
        {
            throw new Ts1ProtocolException(Ts1ErrorScope.Flow, code, flowId, $"Record violates TS1 body rules ({code}).");
        }
    }

    private static void ThrowRecord(Ts1Record record, Ts1ErrorCode code, string message)
    {
        uint? flowId = record switch
        {
            FlowOpenRecord r => r.FlowId,
            FlowAcceptRecord r => r.FlowId,
            FlowRefuseRecord r => r.FlowId,
            FlowFinishRecord r => r.FlowId,
            FlowResetRecord r => r.FlowId,
            FlowReportRecord r => r.FlowId,
            DataReliableRecord r => r.FlowId,
            RepairReliableRecord r => r.FlowId,
            DataMessageRecord r => r.FlowId,
            _ => null,
        };
        if (flowId is { } id)
        {
            throw new Ts1ProtocolException(Ts1ErrorScope.Flow, code, id, message);
        }

        throw new Ts1ProtocolException(Ts1ErrorScope.Session, Ts1ErrorCode.ProtocolError, message: message);
    }
}
