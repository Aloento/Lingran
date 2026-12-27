using System.Buffers.Binary;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public class WireCodecTests
{
    private const int Mps = 1200;

    private static byte[] Hex(string s) => Convert.FromHexString(s);

    internal static FlowReceiveParameters ReliableRx(uint winBytes = 8192, uint winUnits = 64, ushort c = 256, ushort k = 4) =>
        new(winBytes, winUnits, c, k, 0, 0);

    internal static FlowReceiveParameters UnreliableRx(uint maxMessage = 1024, ushort ttl = 2000) =>
        new(0, 0, 0, 0, maxMessage, ttl);

    [Fact]
    public void Decode_FlowOpenVector()
    {
        byte[] packet = Hex("01000000000000000100001c00000002020400000000200000000040010000040000000000000000");
        DecodedPacket decoded = PacketCodec.Decode(packet, Mps);
        Assert.Equal(PacketDecodeStatus.Ok, decoded.Status);
        Assert.Equal(0u, decoded.PacketSeq);
        FlowOpenRecord open = Assert.IsType<FlowOpenRecord>(Assert.Single(decoded.Entries).Record);
        Assert.Equal(2u, open.FlowId);
        Assert.Equal((byte)2, open.FlowType);
        Assert.Equal(FlowKind.ReliableBytes, open.Kind);
        Assert.Equal((byte)4, open.Priority);
        Assert.Equal(8192u, open.Rx.WindowBytes);
        Assert.Equal(64u, open.Rx.WindowUnits);
        Assert.Equal((ushort)256, open.Rx.SymbolSize);
        Assert.Equal((ushort)4, open.Rx.BlockSymbols);
        Assert.Equal(0u, open.Rx.MaxMessageSize);
        Assert.Equal((ushort)0, open.Rx.MessageTtlMs);
    }

    [Fact]
    public void Decode_DataReliableVector()
    {
        byte[] packet = Hex("01000000000000071001001c000000020000000000000001000102030405060708090a0b0c0d0e0f");
        DecodedPacket decoded = PacketCodec.Decode(packet, Mps);
        Assert.True(decoded.IsOk);
        Assert.Equal(7u, decoded.PacketSeq);
        DataReliableRecord data = Assert.IsType<DataReliableRecord>(Assert.Single(decoded.Records));
        Assert.Equal(2u, data.FlowId);
        Assert.Equal(1ul, data.UnitSeq);
        Assert.True(data.Retransmit);
        Assert.Equal(Convert.FromHexString("000102030405060708090a0b0c0d0e0f"), data.Data);
    }

    [Fact]
    public void Decode_VersionReject_DoesNotParseRecords()
    {
        byte[] packet = Hex("02000000000000000100001c00000002020400000000200000000040010000040000000000000000");
        DecodedPacket decoded = PacketCodec.Decode(packet, Mps);
        Assert.Equal(PacketDecodeStatus.UnsupportedVersion, decoded.Status);
        Assert.Equal(Ts1ErrorCode.UnsupportedVersion, decoded.ErrorCode);
        Assert.Empty(decoded.Entries);
    }

    [Fact]
    public void Decode_UnknownRecord_DiscardsWholePacket()
    {
        byte[] packet = Hex("01000000000000030100001c000000020204000000002000000000400100000400000000000000007f0000000800000400000001");
        DecodedPacket decoded = PacketCodec.Decode(packet, Mps);
        Assert.Equal(PacketDecodeStatus.Malformed, decoded.Status);
        Assert.Equal(Ts1ErrorCode.ProtocolError, decoded.ErrorCode);
        Assert.Empty(decoded.Entries);
    }

    [Fact]
    public void Decode_ShortAndOversize()
    {
        Assert.Equal(PacketDecodeStatus.ShortDatagram, PacketCodec.Decode(ReadOnlySpan<byte>.Empty, Mps).Status);
        Assert.Equal(PacketDecodeStatus.ShortDatagram, PacketCodec.Decode(new byte[7], Mps).Status);
        Assert.Empty(PacketCodec.Decode(new byte[7], Mps).Entries);
        DecodedPacket big = PacketCodec.Decode(new byte[Mps + 1], Mps);
        Assert.Equal(PacketDecodeStatus.TooLarge, big.Status);
        Assert.Equal(Ts1ErrorCode.ProtocolError, big.ErrorCode);
    }

    [Fact]
    public void Decode_TrailingGarbage_IsMalformed()
    {
        byte[] packet = PacketCodec.Encode(new Ts1Packet(0, []), Mps);
        Assert.Equal(PacketDecodeStatus.Ok, PacketCodec.Decode(packet, Mps).Status);
        foreach (int extra in new[] { 1, 2, 3, 4 })
        {
            byte[] bad = new byte[8 + extra];
            packet.CopyTo(bad, 0);
            if (extra == 4)
            {
                bad[8] = 0; // PADDING with body length 0 would have been valid; force nonzero length
                BinaryPrimitives.WriteUInt16BigEndian(bad.AsSpan(10), 1);
            }

            DecodedPacket decoded = PacketCodec.Decode(bad, Mps);
            Assert.Equal(PacketDecodeStatus.Malformed, decoded.Status);
            Assert.Equal(Ts1ErrorCode.ProtocolError, decoded.ErrorCode);
        }
    }

    [Fact]
    public void TooManyRecords_IsSessionError_AndEncodeRejects()
    {
        var records = new List<Ts1Record>();
        for (int i = 0; i < 256; i++) records.Add(PaddingRecord.Empty);
        byte[] ok = PacketCodec.Encode(new Ts1Packet(1, records), Mps);
        Assert.Equal(8 + 256 * 4, ok.Length);
        Assert.True(PacketCodec.Decode(ok, Mps).IsOk);

        records.Add(PaddingRecord.Empty);
        Ts1ProtocolException ex = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(1, records), Mps));
        Assert.Equal(Ts1ErrorScope.Session, ex.Scope);
        Assert.Equal(Ts1ErrorCode.TooManyRecords, ex.Code);

        byte[] tooMany = PacketCodec.Encode(new Ts1Packet(1, new List<Ts1Record>(records.Take(256))), Mps);
        byte[] withExtra = [.. tooMany, 0, 0, 0, 0];
        DecodedPacket decoded = PacketCodec.Decode(withExtra, Mps);
        Assert.Equal(PacketDecodeStatus.TooManyRecords, decoded.Status);
        Assert.Equal(Ts1ErrorCode.TooManyRecords, decoded.ErrorCode);
    }

    [Fact]
    public void ReservedBitsAndFlags_AreIgnored()
    {
        byte[] packet = Hex("01000000000000000100001c00000002020400000000200000000040010000040000000000000000");
        packet[1] = 0xA5;
        packet[2] = 0xFF; packet[3] = 0xFF;
        packet[9] = 0x01; // record header flags
        packet[8 + 4 + 6] = 0x77;
        packet[8 + 4 + 7] = 0x88;
        packet[8 + 4 + 26] = 0x99; packet[8 + 4 + 27] = 0xAA;
        DecodedPacket decoded = PacketCodec.Decode(packet, Mps);
        Assert.True(decoded.IsOk);
        Assert.Equal((byte)0xA5, decoded.Flags);
        Assert.Equal((ushort)0xFFFF, decoded.Reserved);
        FlowOpenRecord open = Assert.IsType<FlowOpenRecord>(Assert.Single(decoded.Records));
        Assert.Equal((byte)0x77, open.BodyFlags);
        Assert.Equal((byte)0x88, open.Reserved);
        Assert.Equal((ushort)0x99AA, open.Reserved2);
        Assert.Equal((byte)1, open.HeaderFlags);
    }

    [Fact]
    public void AllRecordTypes_Roundtrip()
    {
        var open = new FlowOpenRecord(2, 3, 5, UnreliableRx(100000, 3000), 1, 2, 3) { HeaderFlags = 0x80 };
        var accept = new FlowAcceptRecord(2, 5, ReliableRx(16384, 128, 200, 8), 4, 5, 6);
        var refuse = new FlowRefuseRecord(4, 0x17, 0x010203);
        var finish = new FlowFinishRecord(2, 12, 3456);
        var reset = new FlowResetRecord(2, (ushort)Ts1ErrorCode.ReportError, 0xABCD);
        var report = new FlowReportRecord(2, 7, FlowReportRecord.FinReceivedFlag | 0x80, 0x1234, 30, 20, 5000, 8192, 64,
            [new UnitRange(30, 32), new UnitRange(40, 48)]);
        var close = new SessionCloseRecord((ushort)Ts1ErrorCode.SessionTimeout, 0x1111);
        var ping = new PingRecord(99);
        var pong = new PongRecord(99);
        var error = new ErrorRecord((ushort)Ts1ErrorCode.UnsupportedVersion, 0x2222);
        var padding = new PaddingRecord([1, 2, 3, 4, 5]);
        var data = new DataReliableRecord(2, 0x0102030405060708, [9, 8, 7]) { HeaderFlags = 1 };
        var repair = new RepairReliableRecord(2, 4, 2, 1, 6, [3, 5], [1, 2], [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        var message = new DataMessageRecord(6, 3, 0, 4, [1, 2, 3, 4]);
        Ts1Record[] records = [open, accept, refuse, finish, reset, report, close, ping, pong, error, padding, data, repair, message];
        byte[] encoded = PacketCodec.Encode(new Ts1Packet(0x11223344, records), 1200);
        Assert.Equal(encoded.Length, PacketCodec.MeasurePacketLength(new Ts1Packet(0x11223344, records), 1200));
        DecodedPacket decoded = PacketCodec.Decode(encoded, 1200);
        Assert.True(decoded.IsOk);
        Assert.Equal(0x11223344u, decoded.PacketSeq);
        Assert.Equal(records.Length, decoded.Entries.Count);
        Assert.Empty(decoded.RecordErrors);

        FlowOpenRecord dOpen = Assert.IsType<FlowOpenRecord>(decoded.Entries[0].Record);
        Assert.Equal((open.FlowId, open.FlowType, open.Priority, open.Rx, open.BodyFlags, open.Reserved, open.Reserved2), (dOpen.FlowId, dOpen.FlowType, dOpen.Priority, dOpen.Rx, dOpen.BodyFlags, dOpen.Reserved, dOpen.Reserved2));
        FlowAcceptRecord dAccept = Assert.IsType<FlowAcceptRecord>(decoded.Entries[1].Record);
        Assert.Equal((accept.FlowId, accept.PriorityGranted, accept.Rx, accept.BodyFlags, accept.Reserved, accept.Reserved2), (dAccept.FlowId, dAccept.PriorityGranted, dAccept.Rx, dAccept.BodyFlags, dAccept.Reserved, dAccept.Reserved2));
        FlowRefuseRecord dRefuse = Assert.IsType<FlowRefuseRecord>(decoded.Entries[2].Record);
        Assert.Equal((refuse.FlowId, refuse.Reason, refuse.Reserved), (dRefuse.FlowId, dRefuse.Reason, dRefuse.Reserved));
        FlowFinishRecord dFinish = Assert.IsType<FlowFinishRecord>(decoded.Entries[3].Record);
        Assert.Equal((finish.FlowId, finish.FinalUnits, finish.FinalBytes), (dFinish.FlowId, dFinish.FinalUnits, dFinish.FinalBytes));
        FlowResetRecord dReset = Assert.IsType<FlowResetRecord>(decoded.Entries[4].Record);
        Assert.Equal((reset.FlowId, reset.Reason, reset.Reserved), (dReset.FlowId, dReset.Reason, dReset.Reserved));
        FlowReportRecord dReport = Assert.IsType<FlowReportRecord>(decoded.Entries[5].Record);
        Assert.Equal((report.FlowId, report.ReportSeq, report.ReportFlags, report.Reserved, report.AckUnit, report.CreditUnit, report.CreditBytes, report.WindowBytes, report.WindowUnits), (dReport.FlowId, dReport.ReportSeq, dReport.ReportFlags, dReport.Reserved, dReport.AckUnit, dReport.CreditUnit, dReport.CreditBytes, dReport.WindowBytes, dReport.WindowUnits));
        Assert.Equal(report.Ranges, dReport.Ranges);
        SessionCloseRecord dClose = Assert.IsType<SessionCloseRecord>(decoded.Entries[6].Record);
        Assert.Equal((close.Reason, close.Reserved), (dClose.Reason, dClose.Reserved));
        Assert.Equal(((PingRecord)decoded.Entries[7].Record!).PingId, ping.PingId);
        Assert.Equal(((PongRecord)decoded.Entries[8].Record!).PingId, pong.PingId);
        ErrorRecord dError = Assert.IsType<ErrorRecord>(decoded.Entries[9].Record);
        Assert.Equal((error.Code, error.Reserved), (dError.Code, dError.Reserved));
        Assert.Equal(padding.Data, ((PaddingRecord)decoded.Entries[10].Record!).Data);
        DataReliableRecord dData = Assert.IsType<DataReliableRecord>(decoded.Entries[11].Record);
        Assert.Equal((data.FlowId, data.UnitSeq), (dData.FlowId, dData.UnitSeq));
        Assert.Equal(data.Data, dData.Data);
        Assert.True(dData.Retransmit);
        Assert.Equal(data.HeaderFlags, dData.HeaderFlags);
        RepairReliableRecord dRepair = Assert.IsType<RepairReliableRecord>(decoded.Entries[12].Record);
        Assert.Equal((repair.FlowId, repair.BlockStartSeq, repair.K, repair.Codec, repair.PadLen), (dRepair.FlowId, dRepair.BlockStartSeq, dRepair.K, dRepair.Codec, dRepair.PadLen));
        Assert.Equal(repair.Lens, dRepair.Lens);
        Assert.Equal(repair.Coefficients, dRepair.Coefficients);
        Assert.Equal(repair.Payload, dRepair.Payload);
        DataMessageRecord dMessage = Assert.IsType<DataMessageRecord>(decoded.Entries[13].Record);
        Assert.Equal((message.FlowId, message.MessageId, message.Offset, message.TotalLen, message.Data.Length), (dMessage.FlowId, dMessage.MessageId, dMessage.Offset, dMessage.TotalLen, dMessage.Data.Length));
        Assert.Equal(message.Data, dMessage.Data);
    }

    [Fact]
    public void FlowScopedBodyErrors_AreEntriesNotSessionFailure()
    {
        // malformed ACCEPT body length (27) followed by a valid PING: status Ok with one attributable error.
        byte[] packet = MakePacket((byte)RecordType.FlowAccept, new byte[27], flowId: 2);
        DecodedPacket decoded = PacketCodec.Decode(packet, Mps);
        Assert.True(decoded.IsOk);
        Ts1RecordError error = Assert.Single(decoded.RecordErrors);
        Assert.Equal(2u, error.FlowId);
        Assert.Equal(Ts1ErrorCode.FrameError, error.Code);
        Assert.Equal(RecordType.FlowAccept, error.RecordType);

        var badReport = new FlowReportRecord(2, 0, 0, 0, 3, 4, 0, 100, 10, []);
        Ts1ProtocolException ex = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [badReport]), Mps));
        Assert.Equal(Ts1ErrorCode.ReportError, ex.Code);

        // Wire decode maps report relation violations to REPORT_ERROR entries.
        byte[] raw = PacketCodec.Encode(new Ts1Packet(0, [new FlowReportRecord(2, 0, 0, 0, 3, 3, 0, 100, 10, [])]), Mps);
        BinaryPrimitives.WriteUInt64BigEndian(raw.AsSpan(8 + 4 + 20), 4); // credit_unit > ack_unit
        DecodedPacket d2 = PacketCodec.Decode(raw, Mps);
        Assert.True(d2.IsOk);
        Assert.Equal(Ts1ErrorCode.ReportError, Assert.Single(d2.RecordErrors).Code);
    }

    [Fact]
    public void RecordBodyRules_AreEnforced()
    {
        // unknown codec
        Ts1ProtocolException c = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [new RepairReliableRecord(2, 4, 2, 2, 4, [1, 2], [1, 2], new byte[4])]), Mps));
        Assert.Equal(Ts1ErrorCode.FrameError, c.Code);
        // all-zero coefficients
        c = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [new RepairReliableRecord(2, 4, 2, 1, 4, [1, 2], [0, 0], new byte[4])]), Mps));
        Assert.Equal(Ts1ErrorCode.FrameError, c.Code);
        // lens exceed padLen
        c = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [new RepairReliableRecord(2, 4, 2, 1, 4, [1, 5], [1, 2], new byte[4])]), Mps));
        Assert.Equal(Ts1ErrorCode.FrameError, c.Code);
        // zero length reliable unit
        c = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [new DataReliableRecord(2, 0, [])]), Mps));
        Assert.Equal(Ts1ErrorCode.FrameError, c.Code);
        // empty non-zero message disallowed
        c = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [new DataMessageRecord(2, 0, 1, 4, [])]), Mps));
        Assert.Equal(Ts1ErrorCode.FrameError, c.Code);
        // offset+len beyond total
        c = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [new DataMessageRecord(2, 0, 2, 4, [1, 2, 3])]), Mps));
        Assert.Equal(Ts1ErrorCode.FrameError, c.Code);
        // zero-total empty message is legal
        byte[] ok = PacketCodec.Encode(new Ts1Packet(0, [new DataMessageRecord(2, 0, 0, 0, [])]), Mps);
        Assert.True(PacketCodec.Decode(ok, Mps).IsOk);
    }

    [Fact]
    public void FlowParameterValidation_Table()
    {
        Assert.Equal(FlowParameterValidation.Ok, FlowParameters.Validate(FlowKind.ReliableBytes, ReliableRx(), Mps));
        Assert.Equal(FlowParameterValidation.Ok, FlowParameters.Validate(FlowKind.ReliableIpPackets, ReliableRx(), Mps));
        Assert.Equal(FlowParameterValidation.Ok, FlowParameters.Validate(FlowKind.UnreliableMessages, UnreliableRx(), Mps));
        // min MPS: C+3K+28 <= MPS
        FlowReceiveParameters minReliable = new(100, 1, 12, 1, 0, 0);
        Assert.Equal(FlowParameterValidation.Ok, FlowParameters.Validate(FlowKind.ReliableBytes, minReliable, 64)); // 12+3+28=43 <= 64
        Assert.Equal(FlowParameterValidation.Ok, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(100, 1, 33, 1, 0, 0), 64)); // 33+3+28=64 exactly
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(100, 1, 34, 1, 0, 0), 64)); // 34+3+28=65
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, ReliableRx(winBytes: 8, c: 256), Mps)); // window < C
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, ReliableRx(winBytes: 100), Mps)); // < C=256
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(8192, 0, 256, 4, 0, 0), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(8192, 64, 256, 4, 1, 0), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(8192, 64, 256, 0, 0, 0), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(8192, 64, 7, 4, 0, 0), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(8192, 64, 4097, 4, 0, 0), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.ReliableBytes, new FlowReceiveParameters(67_108_865, 64, 256, 4, 0, 0), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.UnreliableMessages, new FlowReceiveParameters(0, 0, 0, 0, 0, 100), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.UnreliableMessages, new FlowReceiveParameters(0, 0, 0, 0, 100, 0), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.UnreliableMessages, new FlowReceiveParameters(1, 0, 0, 0, 100, 100), Mps));
        Assert.Equal(FlowParameterValidation.Invalid, FlowParameters.Validate(FlowKind.UnreliableMessages, new FlowReceiveParameters(0, 0, 0, 0, 100, 60001), Mps));
        Assert.Equal(FlowParameterValidation.UnsupportedFlowType, FlowParameters.Validate((FlowKind)99, ReliableRx(), Mps));
    }

    [Fact]
    public void PacketSizeBoundary_IsExact()
    {
        int padLen = Mps - 12;
        byte[] encoded = PacketCodec.Encode(new Ts1Packet(0, [new PaddingRecord(new byte[padLen])]), Mps);
        Assert.Equal(Mps, encoded.Length);
        Assert.True(PacketCodec.Decode(encoded, Mps).IsOk);
        Ts1ProtocolException ex = Assert.Throws<Ts1ProtocolException>(() => PacketCodec.Encode(new Ts1Packet(0, [new PaddingRecord(new byte[padLen + 1])]), Mps));
        Assert.Equal(Ts1ErrorCode.ProtocolError, ex.Code);
        Assert.Throws<ArgumentOutOfRangeException>(() => PacketCodec.Decode(encoded, 63));
        Assert.Throws<ArgumentOutOfRangeException>(() => PacketCodec.Encode(new Ts1Packet(0, []), 63));
    }

    [Fact]
    public void ErrorCodeMapping_RefuseLowByteAndUnknownCodes()
    {
        Assert.Equal(Ts1ErrorCode.ParameterError, Ts1ErrorCodes.FromRefuseReason(0x17));
        Assert.Equal(Ts1ErrorCode.Refused, Ts1ErrorCodes.FromRefuseReason(0x99));
        Assert.Equal((byte)0x17, Ts1ErrorCodes.ToRefuseReason(Ts1ErrorCode.ParameterError));
        Assert.True(Ts1ErrorCodes.IsSessionLevel(Ts1ErrorCode.UnsupportedVersion));
        Assert.False(Ts1ErrorCodes.IsSessionLevel(Ts1ErrorCode.FrameError));
        Assert.False(Ts1ErrorCodes.IsDefined(0x7777));
        Assert.True(Ts1ErrorCodes.IsDefined(0x0016));
        Assert.Equal((ushort)0x7777, new FlowResetRecord(1, 0x7777).Reason);
    }

    internal static byte[] MakePacket(byte recordType, byte[] body, uint flowId = 0, uint packetSeq = 0)
    {
        byte[] packet = new byte[12 + body.Length];
        packet[0] = 1;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(4), packetSeq);
        packet[8] = recordType;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), (ushort)body.Length);
        body.CopyTo(packet, 12);
        if (flowId != 0 && body.Length >= 4) BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12), flowId);
        return packet;
    }
}
