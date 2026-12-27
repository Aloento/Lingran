using System.Buffers.Binary;

namespace TsubasaSharp.TS1.Wire;

/// <summary>Base class for an immutable TS1 v1 Record (header fields plus a typed body).</summary>
public abstract class Ts1Record
{
    /// <summary>Record type byte written to the record header.</summary>
    public abstract RecordType Type { get; }

    /// <summary>Record-header flags exactly as received; receivers ignore undefined bits.</summary>
    public byte HeaderFlags { get; init; }

    /// <summary>Body bytes exactly as received, when this record came from <see cref="PacketCodec.Decode"/>.</summary>
    public byte[]? RawBody { get; init; }

    /// <summary>Length of the record body in bytes (without the 4-byte record header).</summary>
    public abstract int BodyLength { get; }

    internal abstract void WriteBody(Span<byte> destination);
}

/// <summary>PADDING (type 0x00): opaque bytes ignored by receivers.</summary>
public sealed class PaddingRecord : Ts1Record
{
    public static PaddingRecord Empty { get; } = new(Array.Empty<byte>());

    public PaddingRecord(byte[] data)
    {
        Data = data ?? throw new ArgumentNullException(nameof(data));
    }

    public byte[] Data { get; }

    public override RecordType Type => RecordType.Padding;

    public override int BodyLength => Data.Length;

    internal override void WriteBody(Span<byte> destination) => Data.CopyTo(destination);
}

/// <summary>FLOW_OPEN (type 0x01, body 28 bytes). See spec §5.1.</summary>
public sealed class FlowOpenRecord : Ts1Record
{
    public const int BodySize = 28;

    public FlowOpenRecord(
        uint flowId,
        byte flowType,
        byte priority,
        FlowReceiveParameters rx,
        byte bodyFlags = 0,
        byte reserved = 0,
        ushort reserved2 = 0)
    {
        FlowId = flowId;
        FlowType = flowType;
        Priority = priority;
        Rx = rx;
        BodyFlags = bodyFlags;
        Reserved = reserved;
        Reserved2 = reserved2;
    }

    public uint FlowId { get; }

    public byte FlowType { get; }

    /// <summary>Typed view of <see cref="FlowType"/>; null when the value is not a v1 flow kind.</summary>
    public FlowKind? Kind => FlowType switch
    {
        1 => FlowKind.ReliableIpPackets,
        2 => FlowKind.ReliableBytes,
        3 => FlowKind.UnreliableMessages,
        _ => null,
    };

    public byte Priority { get; }

    /// <summary>The body's reserved flags byte (ignored by receivers).</summary>
    public byte BodyFlags { get; }

    public byte Reserved { get; }

    public FlowReceiveParameters Rx { get; }

    public ushort Reserved2 { get; }

    public override RecordType Type => RecordType.FlowOpen;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        destination[4] = FlowType;
        destination[5] = Priority;
        destination[6] = BodyFlags;
        destination[7] = Reserved;
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(8, 4), Rx.WindowBytes);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(12, 4), Rx.WindowUnits);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(16, 2), Rx.SymbolSize);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(18, 2), Rx.BlockSymbols);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(20, 4), Rx.MaxMessageSize);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(24, 2), Rx.MessageTtlMs);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(26, 2), Reserved2);
    }
}

/// <summary>FLOW_ACCEPT (type 0x02, body 28 bytes). See spec §5.2.</summary>
public sealed class FlowAcceptRecord : Ts1Record
{
    public const int BodySize = 28;

    public FlowAcceptRecord(
        uint flowId,
        byte priorityGranted,
        FlowReceiveParameters rx,
        byte bodyFlags = 0,
        ushort reserved = 0,
        ushort reserved2 = 0)
    {
        FlowId = flowId;
        PriorityGranted = priorityGranted;
        Rx = rx;
        BodyFlags = bodyFlags;
        Reserved = reserved;
        Reserved2 = reserved2;
    }

    public uint FlowId { get; }

    public byte PriorityGranted { get; }

    public FlowReceiveParameters Rx { get; }

    /// <summary>The body's reserved flags byte (ignored by receivers).</summary>
    public byte BodyFlags { get; }

    public ushort Reserved { get; }

    public ushort Reserved2 { get; }

    public override RecordType Type => RecordType.FlowAccept;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        destination[4] = PriorityGranted;
        destination[5] = BodyFlags;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(6, 2), Reserved);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(8, 4), Rx.WindowBytes);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(12, 4), Rx.WindowUnits);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(16, 2), Rx.SymbolSize);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(18, 2), Rx.BlockSymbols);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(20, 4), Rx.MaxMessageSize);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(24, 2), Rx.MessageTtlMs);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(26, 2), Reserved2);
    }
}

/// <summary>FLOW_REFUSE (type 0x03, body 8 bytes). See spec §5.3.</summary>
public sealed class FlowRefuseRecord : Ts1Record
{
    public const int BodySize = 8;

    public FlowRefuseRecord(uint flowId, byte reason, uint reserved = 0)
    {
        FlowId = flowId;
        Reason = reason;
        Reserved = reserved;
    }

    public uint FlowId { get; }

    /// <summary>Low byte of the §5.14 error code; unknown low bytes mean REFUSED.</summary>
    public byte Reason { get; }

    /// <summary>Decoded error code for <see cref="Reason"/> (unknown low bytes become REFUSED).</summary>
    public Ts1ErrorCode ReasonCode => Ts1ErrorCodes.FromRefuseReason(Reason);

    /// <summary>Remaining 24 reserved bits (ignored by receivers).</summary>
    public uint Reserved { get; }

    public override RecordType Type => RecordType.FlowRefuse;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        destination[4] = Reason;
        destination[5] = (byte)(Reserved >> 16);
        destination[6] = (byte)(Reserved >> 8);
        destination[7] = (byte)Reserved;
    }
}

/// <summary>FLOW_FINISH (type 0x04, body 20 bytes). See spec §5.4.</summary>
public sealed class FlowFinishRecord : Ts1Record
{
    public const int BodySize = 20;

    public FlowFinishRecord(uint flowId, ulong finalUnits, ulong finalBytes)
    {
        FlowId = flowId;
        FinalUnits = finalUnits;
        FinalBytes = finalBytes;
    }

    public uint FlowId { get; }

    public ulong FinalUnits { get; }

    public ulong FinalBytes { get; }

    public override RecordType Type => RecordType.FlowFinish;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(4, 8), FinalUnits);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(12, 8), FinalBytes);
    }
}

/// <summary>FLOW_RESET (type 0x05, body 8 bytes). See spec §5.5.</summary>
public sealed class FlowResetRecord : Ts1Record
{
    public const int BodySize = 8;

    public FlowResetRecord(uint flowId, ushort reason, ushort reserved = 0)
    {
        FlowId = flowId;
        Reason = reason;
        Reserved = reserved;
    }

    public FlowResetRecord(uint flowId, Ts1ErrorCode reason)
        : this(flowId, (ushort)reason)
    {
    }

    public uint FlowId { get; }

    /// <summary>Full 16-bit error code; unknown values are preserved for the application.</summary>
    public ushort Reason { get; }

    /// <summary>Reserved bits (ignored by receivers).</summary>
    public ushort Reserved { get; }

    public override RecordType Type => RecordType.FlowReset;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(4, 2), Reason);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(6, 2), Reserved);
    }
}

/// <summary>FLOW_REPORT (type 0x06, body 44 + 16×range_count bytes). See spec §5.6.</summary>
public sealed class FlowReportRecord : Ts1Record
{
    public const int BaseBodySize = 44;
    public const byte FinReceivedFlag = 0x01;
    public const byte AcceptReceivedFlag = 0x02;
    public const int MaxRanges = 32;

    public FlowReportRecord(
        uint flowId,
        uint reportSeq,
        byte reportFlags,
        ushort reserved,
        ulong ackUnit,
        ulong creditUnit,
        ulong creditBytes,
        uint windowBytes,
        uint windowUnits,
        UnitRange[] ranges)
    {
        FlowId = flowId;
        ReportSeq = reportSeq;
        ReportFlags = reportFlags;
        Reserved = reserved;
        AckUnit = ackUnit;
        CreditUnit = creditUnit;
        CreditBytes = creditBytes;
        WindowBytes = windowBytes;
        WindowUnits = windowUnits;
        Ranges = ranges ?? throw new ArgumentNullException(nameof(ranges));
    }

    public uint FlowId { get; }

    public uint ReportSeq { get; }

    public byte ReportFlags { get; }

    public ushort Reserved { get; }

    public ulong AckUnit { get; }

    public ulong CreditUnit { get; }

    public ulong CreditBytes { get; }

    public uint WindowBytes { get; }

    public uint WindowUnits { get; }

    public UnitRange[] Ranges { get; }

    public byte RangeCount => (byte)Ranges.Length;

    public bool FinReceived => (ReportFlags & FinReceivedFlag) != 0;

    public bool AcceptReceived => (ReportFlags & AcceptReceivedFlag) != 0;

    public override RecordType Type => RecordType.FlowReport;

    public override int BodyLength => BaseBodySize + 16 * Ranges.Length;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(4, 4), ReportSeq);
        destination[8] = ReportFlags;
        destination[9] = RangeCount;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(10, 2), Reserved);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(12, 8), AckUnit);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(20, 8), CreditUnit);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(28, 8), CreditBytes);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(36, 4), WindowBytes);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(40, 4), WindowUnits);
        int offset = BaseBodySize;
        foreach (UnitRange range in Ranges)
        {
            BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(offset, 8), range.StartUnit);
            BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(offset + 8, 8), range.EndUnit);
            offset += 16;
        }
    }
}

/// <summary>SESSION_CLOSE (type 0x07, body 4 bytes). See spec §5.7.</summary>
public sealed class SessionCloseRecord : Ts1Record
{
    public const int BodySize = 4;

    public SessionCloseRecord(ushort reason, ushort reserved = 0)
    {
        Reason = reason;
        Reserved = reserved;
    }

    public ushort Reason { get; }

    public ushort Reserved { get; }

    public override RecordType Type => RecordType.SessionClose;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt16BigEndian(destination, Reason);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2, 2), Reserved);
    }
}

/// <summary>PING (type 0x08, body 4 bytes). See spec §5.8.</summary>
public sealed class PingRecord : Ts1Record
{
    public const int BodySize = 4;

    public PingRecord(uint pingId)
    {
        PingId = pingId;
    }

    public uint PingId { get; }

    public override RecordType Type => RecordType.Ping;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination) =>
        BinaryPrimitives.WriteUInt32BigEndian(destination, PingId);
}

/// <summary>PONG (type 0x09, body 4 bytes). See spec §5.8.</summary>
public sealed class PongRecord : Ts1Record
{
    public const int BodySize = 4;

    public PongRecord(uint pingId)
    {
        PingId = pingId;
    }

    public uint PingId { get; }

    public override RecordType Type => RecordType.Pong;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination) =>
        BinaryPrimitives.WriteUInt32BigEndian(destination, PingId);
}

/// <summary>ERROR (type 0x0A, body 4 bytes). See spec §5.9.</summary>
public sealed class ErrorRecord : Ts1Record
{
    public const int BodySize = 4;

    public ErrorRecord(ushort code, ushort reserved = 0)
    {
        Code = code;
        Reserved = reserved;
    }

    public ErrorRecord(Ts1ErrorCode code)
        : this((ushort)code)
    {
    }

    /// <summary>Full 16-bit error code; unknown values are preserved for the application.</summary>
    public ushort Code { get; }

    public ushort Reserved { get; }

    public override RecordType Type => RecordType.Error;

    public override int BodyLength => BodySize;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt16BigEndian(destination, Code);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2, 2), Reserved);
    }
}

/// <summary>DATA_RELIABLE (type 0x10, body 12 + data_len bytes). See spec §5.10.</summary>
public sealed class DataReliableRecord : Ts1Record
{
    public const int BaseBodySize = 12;

    public DataReliableRecord(uint flowId, ulong unitSeq, byte[] data)
    {
        FlowId = flowId;
        UnitSeq = unitSeq;
        Data = data ?? throw new ArgumentNullException(nameof(data));
    }

    public uint FlowId { get; }

    public ulong UnitSeq { get; }

    public byte[] Data { get; }

    /// <summary>Header flag bit 0: a pure diagnostic hint that this is a retransmission.</summary>
    public bool Retransmit => (HeaderFlags & 0x01) != 0;

    public override RecordType Type => RecordType.DataReliable;

    public override int BodyLength => BaseBodySize + Data.Length;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(4, 8), UnitSeq);
        Data.CopyTo(destination.Slice(12));
    }
}

/// <summary>REPAIR_RELIABLE (type 0x11, body 16 + 3×k + pad_len bytes). See spec §5.11/§7.4/§7.6.</summary>
public sealed class RepairReliableRecord : Ts1Record
{
    public const int HeaderBodySize = 16;

    public RepairReliableRecord(
        uint flowId,
        ulong blockStartSeq,
        byte k,
        byte codec,
        ushort padLen,
        ushort[] lens,
        byte[] coefficients,
        byte[] payload)
    {
        FlowId = flowId;
        BlockStartSeq = blockStartSeq;
        K = k;
        Codec = codec;
        PadLen = padLen;
        Lens = lens ?? throw new ArgumentNullException(nameof(lens));
        Coefficients = coefficients ?? throw new ArgumentNullException(nameof(coefficients));
        Payload = payload ?? throw new ArgumentNullException(nameof(payload));
    }

    public uint FlowId { get; }

    public ulong BlockStartSeq { get; }

    public byte K { get; }

    public byte Codec { get; }

    /// <summary>Zero-padded length L of every source unit in this block.</summary>
    public ushort PadLen { get; }

    public ushort[] Lens { get; }

    public byte[] Coefficients { get; }

    public byte[] Payload { get; }

    public override RecordType Type => RecordType.RepairReliable;

    public override int BodyLength => HeaderBodySize + 3 * K + PadLen;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        BinaryPrimitives.WriteUInt64BigEndian(destination.Slice(4, 8), BlockStartSeq);
        destination[12] = K;
        destination[13] = Codec;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(14, 2), PadLen);
        int offset = HeaderBodySize;
        for (int i = 0; i < K; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset, 2), Lens[i]);
            offset += 2;
        }

        Coefficients.CopyTo(destination.Slice(offset));
        offset += K;
        Payload.CopyTo(destination.Slice(offset));
    }
}

/// <summary>DATA_MESSAGE (type 0x20, body 16 + data_len bytes). See spec §5.12.</summary>
public sealed class DataMessageRecord : Ts1Record
{
    public const int BaseBodySize = 16;

    public DataMessageRecord(uint flowId, uint messageId, uint offset, uint totalLen, byte[] data)
    {
        FlowId = flowId;
        MessageId = messageId;
        Offset = offset;
        TotalLen = totalLen;
        Data = data ?? throw new ArgumentNullException(nameof(data));
    }

    public uint FlowId { get; }

    public uint MessageId { get; }

    public uint Offset { get; }

    public uint TotalLen { get; }

    public byte[] Data { get; }

    public override RecordType Type => RecordType.DataMessage;

    public override int BodyLength => BaseBodySize + Data.Length;

    internal override void WriteBody(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, FlowId);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(4, 4), MessageId);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(8, 4), Offset);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(12, 4), TotalLen);
        Data.CopyTo(destination.Slice(16));
    }
}
