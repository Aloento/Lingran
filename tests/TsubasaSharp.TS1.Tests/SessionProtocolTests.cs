using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class SessionProtocolTests
{
    [Fact]
    public void ShortDatagrams_AreIgnoredAndCounted()
    {
        Harness h = new();
        h.B.OnPacketReceived(Array.Empty<byte>());
        h.B.OnPacketReceived(new byte[7]);
        Assert.False(h.B.IsClosed);
        Assert.Equal(2, h.B.GetCounter("short_packets"));
        Assert.Empty(h.CarrierB.Sent);
    }

    [Fact]
    public async Task UnsupportedVersion_SendsSingleError_ClosesFlowsAndStops()
    {
        Harness h = new();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        h.CarrierA.ClearInbox();
        h.CarrierB.ClearInbox();
        h.CarrierA.Sent.Clear();

        byte[] bad = RawTestHelpers.RawPacket(h.Mps, Array.Empty<Ts1Record>());
        bad[0] = 2;
        h.A.OnPacketReceived(bad);

        Assert.True(h.A.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.UnsupportedVersion, h.A.CloseReason);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.UnsupportedVersion, a.CloseReason);
        Assert.Equal(1, h.A.GetCounter("version_rejects"));

        await h.A.PumpAsync();
        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        Assert.Single(sent);
        ErrorRecord err = Assert.IsType<ErrorRecord>(sent[0]);
        Assert.Equal((ushort)Ts1ErrorCode.UnsupportedVersion, err.Code);
        Assert.DoesNotContain(sent, r => r is SessionCloseRecord);

        h.A.OnPacketReceived(RawTestHelpers.RawPacket(h.Mps, Array.Empty<Ts1Record>()));
        Assert.Equal(1, h.A.GetCounter("rx_after_close_dropped"));
        await h.A.PumpAsync();
        Assert.Single(RawTestHelpers.SentRecords(h.CarrierA, h.Mps));
    }

    [Fact]
    public async Task OversizePacket_ClosesWithProtocolError()
    {
        Harness h = new();
        h.A.OnPacketReceived(new byte[h.Mps + 1]);
        Assert.True(h.A.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, h.A.CloseReason);
        Assert.Equal(1, h.A.GetCounter("oversize_packets"));
        await h.A.PumpAsync();
        ErrorRecord err = Assert.IsType<ErrorRecord>(Assert.Single(RawTestHelpers.SentRecords(h.CarrierA, h.Mps)));
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, err.Code);
    }

    [Fact]
    public async Task TruncatedRecord_IsAtomicSessionProtocolError()
    {
        Harness h = new();
        byte[] pkt = new byte[13];
        pkt[0] = 1;
        pkt[8] = (byte)RecordType.Padding;
        pkt[10] = 0;
        pkt[11] = 5;
        h.A.OnPacketReceived(pkt);
        Assert.True(h.A.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, h.A.CloseReason);
        Assert.Equal(1, h.A.GetCounter("malformed_packets"));
        await h.A.PumpAsync();
        ErrorRecord err = Assert.IsType<ErrorRecord>(Assert.Single(RawTestHelpers.SentRecords(h.CarrierA, h.Mps)));
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, err.Code);
    }

    [Fact]
    public async Task UnknownRecordType_DiscardsWholePacketBeforeEarlierRecordsApply()
    {
        Harness h = new();
        h.B.OnPacketReceived(RawTestHelpers.RawPacket(h.Mps, Array.Empty<Ts1Record>()));
        byte[] open = RawTestHelpers.RawPacket(h.Mps, new FlowOpenRecord(0, (byte)FlowKind.ReliableBytes, 4, Harness.ReliableRx));
        byte[] pkt = new byte[open.Length + 4];
        open.CopyTo(pkt, 0);
        pkt[open.Length] = 0x7E;
        pkt[open.Length + 1] = 0;
        pkt[open.Length + 2] = 0;
        pkt[open.Length + 3] = 0;

        h.B.OnPacketReceived(pkt);
        Assert.True(h.B.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, h.B.CloseReason);
        Assert.Empty(h.B.PendingAcceptFlowIds);
        Assert.False(h.B.TryGetFlow(0, out _));
        await h.B.PumpAsync();
        ErrorRecord err = Assert.IsType<ErrorRecord>(Assert.Single(RawTestHelpers.SentRecords(h.CarrierB, h.Mps)));
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, err.Code);
    }

    [Fact]
    public async Task TooManyRecords_ReportsTooManyRecordsCode()
    {
        Harness h = new(mps: 1200);
        byte[] pkt = new byte[8 + 257 * 4];
        pkt[0] = 1;
        h.B.OnPacketReceived(pkt);
        Assert.True(h.B.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.TooManyRecords, h.B.CloseReason);
        Assert.Equal(1, h.B.GetCounter("too_many_records"));
        await h.B.PumpAsync();
        ErrorRecord err = Assert.IsType<ErrorRecord>(Assert.Single(RawTestHelpers.SentRecords(h.CarrierB, 1200)));
        Assert.Equal((ushort)Ts1ErrorCode.TooManyRecords, err.Code);
    }

    [Fact]
    public async Task FlowLevelBodyError_ResetsOnlyThatFlow_OtherRecordsStillApply()
    {
        Harness h = new();
        (ReliableBytesFlow a0, ReliableBytesFlow b0) = await h.OpenReliableBytesAsync(0);
        (ReliableBytesFlow a2, ReliableBytesFlow b2) = await h.OpenReliableBytesAsync(2);

        h.B.OnPacketReceived(RawTestHelpers.RawPacket(h.Mps,
            new DataReliableRecord(0, 0, new byte[65]),
            new DataReliableRecord(2, 0, new byte[] { 1, 2, 3 })));

        Assert.Equal(FlowPhase.Closed, b0.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, b0.CloseReason);
        Assert.Equal(FlowPhase.Established, b2.State);
        Assert.Equal(3, b2.ReadableBytes);
        Assert.True(h.B.GetCounter("flow_record_errors") >= 1);

        await h.B.PumpAsync();
        FlowResetRecord reset = Assert.Single(RawTestHelpers.SentRecords(h.CarrierB, h.Mps).OfType<FlowResetRecord>());
        Assert.Equal(0u, reset.FlowId);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, reset.Reason);
        h.CarrierA.ClearInbox();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, reset);
        Assert.Equal(FlowPhase.Closed, a0.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, a0.CloseReason);
        Assert.True(a0.ClosedByPeer);
        Assert.Equal(FlowPhase.Established, a2.State);
    }

    [Fact]
    public void UnknownFlowMalformedBody_IsIgnoredAndCounted()
    {
        Harness h = new();
        byte[] pkt = RawTestHelpers.RawRecordPacket(RecordType.DataReliable, RawTestHelpers.MalformedFlowRecordBody(0));
        h.B.OnPacketReceived(pkt);
        Assert.False(h.B.IsClosed);
        Assert.Equal(1, h.B.GetCounter("unknown_flow_records_ignored"));
        Assert.DoesNotContain(h.B.GetCountersSnapshot(), kv => kv.Key.StartsWith("session_error", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(9, 0x17)]
    [InlineData(4, 0x17)]
    [InlineData(4, 0x05)]
    public async Task InvalidUnknownOpen_IsStatelessRefuse_AndRepeatable(byte priority, byte expectedReason)
    {
        Harness h = new();
        FlowReceiveParameters rx = expectedReason == (byte)Ts1ErrorCode.ParameterError && priority == 4
            ? new FlowReceiveParameters(8, 8, 64, 4, 0, 0)
            : Harness.ReliableRx;
        byte flowType = expectedReason == (byte)Ts1ErrorCode.NotSupported ? (byte)99 : (byte)FlowKind.ReliableBytes;
        byte[] pkt = RawTestHelpers.RawFlowOpenPacket(0, flowType, priority, rx, h.Mps);

        h.B.OnPacketReceived(pkt);
        await h.B.PumpAsync();
        FlowRefuseRecord refuse = Assert.IsType<FlowRefuseRecord>(Assert.Single(RawTestHelpers.SentRecords(h.CarrierB, h.Mps)));
        Assert.Equal(0u, refuse.FlowId);
        Assert.Equal(expectedReason, refuse.Reason);
        Assert.False(h.B.TryGetFlow(0, out _));
        Assert.Empty(h.B.PendingAcceptFlowIds);

        h.B.OnPacketReceived(pkt);
        await h.B.PumpAsync();
        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierB, h.Mps);
        Assert.Equal(2, sent.Count(r => r is FlowRefuseRecord));
        Assert.False(h.B.IsClosed);
    }

    [Fact]
    public async Task MalformedOpenLength_IsStatelessParameterErrorRefuse_AndRepeatable()
    {
        Harness h = new();
        byte[] body = new byte[27];
        byte[] pkt = RawTestHelpers.RawRecordPacket(RecordType.FlowOpen, body);
        h.B.OnPacketReceived(pkt);
        await h.B.PumpAsync();
        FlowRefuseRecord refuse = Assert.IsType<FlowRefuseRecord>(Assert.Single(RawTestHelpers.SentRecords(h.CarrierB, h.Mps)));
        Assert.Equal(0u, refuse.FlowId);
        Assert.Equal((byte)Ts1ErrorCode.ParameterError, refuse.Reason);
        h.B.OnPacketReceived(pkt);
        await h.B.PumpAsync();
        Assert.Equal(2, RawTestHelpers.SentRecords(h.CarrierB, h.Mps).Count(r => r is FlowRefuseRecord));
        Assert.Empty(h.B.PendingAcceptFlowIds);
    }

    [Fact]
    public void OwnParityOpen_IsSessionProtocolError()
    {
        Harness h = new();
        FlowOpenRecord rec = new(1, (byte)FlowKind.ReliableBytes, 4, Harness.ReliableRx);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, rec);
        Assert.True(h.B.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.ProtocolError, h.B.CloseReason);
        Assert.Empty(h.B.PendingAcceptFlowIds);
    }

    [Fact]
    public async Task OpenSent_Data_ResetsFlowWithStreamStateError()
    {
        Harness h = new();
        ReliableBytesFlow a = h.A.OpenReliableBytes();
        await h.A.PumpAsync();
        Assert.Equal(FlowPhase.OpenSent, a.State);

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new DataReliableRecord(0, 0, new byte[] { 1 }));
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.StreamStateError, a.CloseReason);
        Assert.False(h.A.IsClosed);
    }

    [Fact]
    public async Task OpenSent_MalformedAccept_ResetsFlowWithParameterError()
    {
        Harness h = new();
        ReliableBytesFlow a = h.A.OpenReliableBytes();
        await h.A.PumpAsync();
        byte[] pkt = RawTestHelpers.RawRecordPacket(RecordType.FlowAccept, new byte[27]);
        h.A.OnPacketReceived(pkt);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.ParameterError, a.CloseReason);
        Assert.False(h.A.IsClosed);
    }

    [Fact]
    public async Task OpenSent_AcceptsInvalidPriorityGranted_ResetsWithParameterError()
    {
        Harness h = new();
        ReliableBytesFlow a = h.A.OpenReliableBytes(priority: 5);
        await h.A.PumpAsync();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowAcceptRecord(0, 4, Harness.ReliableRx));
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.ParameterError, a.CloseReason);
    }

    [Fact]
    public void AcceptPending_DuplicateOpen_SameIgnored_DifferentResetsFrameError()
    {
        Harness h = new();
        FlowOpenRecord open = new(0, (byte)FlowKind.ReliableBytes, 4, Harness.ReliableRx);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, open);
        Assert.Single(h.B.PendingAcceptFlowIds);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new FlowOpenRecord(0, (byte)FlowKind.ReliableBytes, 4, Harness.ReliableRx));
        Assert.Single(h.B.PendingAcceptFlowIds);
        Assert.True(h.B.GetCounter("duplicate_opens_ignored") >= 1);
        Assert.False(h.B.IsClosed);

        RawTestHelpers.DeliverRecords(h.B, h.Mps, new FlowOpenRecord(0, (byte)FlowKind.ReliableBytes, 5, Harness.ReliableRx));
        Assert.Empty(h.B.PendingAcceptFlowIds);
        Assert.False(h.B.TryGetFlow(0, out _));
        Assert.False(h.B.IsClosed);
    }

    [Fact]
    public async Task Established_AcceptorDuplicateOpen_ResendsOriginalAccept_DifferentResetsFrameError()
    {
        Harness h = new();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        h.CarrierB.ClearInbox();
        int acceptBefore = RawTestHelpers.SentRecords(h.CarrierB, h.Mps).Count(r => r is FlowAcceptRecord);

        RawTestHelpers.DeliverRecords(h.B, h.Mps, new FlowOpenRecord(0, (byte)FlowKind.ReliableBytes, 4, Harness.ReliableRx));
        await h.B.PumpAsync();
        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierB, h.Mps);
        Assert.Equal(acceptBefore + 1, sent.Count(r => r is FlowAcceptRecord));
        FlowAcceptRecord accept = Assert.IsType<FlowAcceptRecord>(sent[^1]);
        Assert.Equal(0u, accept.FlowId);
        Assert.Equal(4, accept.PriorityGranted);
        Assert.Equal(FlowPhase.Established, b.State);

        RawTestHelpers.DeliverRecords(h.B, h.Mps, new FlowOpenRecord(0, (byte)FlowKind.ReliableBytes, 5, Harness.ReliableRx));
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, b.CloseReason);
    }

    [Fact]
    public async Task Established_DuplicateAccept_SameIgnored_DifferentResetsFrameError()
    {
        Harness h = new();
        (ReliableBytesFlow a, _) = await h.OpenReliableBytesAsync();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowAcceptRecord(0, 4, Harness.ReliableRx));
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.False(h.A.IsClosed);
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowAcceptRecord(0, 5, Harness.ReliableRx));
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.FrameError, a.CloseReason);
        Assert.False(h.A.IsClosed);
    }

    [Fact]
    public async Task Established_AcceptorReceivingAccept_ResetsStreamStateError()
    {
        Harness h = new();
        (_, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        RawTestHelpers.DeliverRecords(h.B, h.Mps, new FlowAcceptRecord(0, 4, Harness.ReliableRx));
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.StreamStateError, b.CloseReason);
    }

    [Theory]
    [InlineData((byte)0x7E, Ts1ErrorCode.Refused)]
    [InlineData((byte)0x17, Ts1ErrorCode.ParameterError)]
    public async Task Refuse_ClosesOpener_MappingUnknownReasonToRefused(byte wireReason, Ts1ErrorCode expected)
    {
        Harness h = new();
        ReliableBytesFlow a = h.A.OpenReliableBytes();
        await h.A.PumpAsync();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowRefuseRecord(0, wireReason));
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.True(a.ClosedByPeer);
        Assert.Equal((ushort)expected, a.CloseReason);
        Assert.False(h.A.IsClosed);
    }

    [Fact]
    public async Task IncomingReset_PreservesUnknownCode_AndLaterRecordsForClosedFlowAreIgnored()
    {
        Harness h = new();
        (ReliableBytesFlow a, _) = await h.OpenReliableBytesAsync();
        h.CarrierA.ClearInbox();
        h.CarrierA.Sent.Clear();
        int sentBefore = h.CarrierA.Sent.Count;
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowResetRecord(0, 0x1234));
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)0x1234, a.CloseReason);
        Assert.True(a.ClosedByPeer);
        Assert.False(h.A.IsClosed);

        await h.A.PumpAsync();
        Assert.Equal(sentBefore, h.CarrierA.Sent.Count);

        long ignored = h.A.GetCounter("unknown_flow_records_ignored");
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new DataReliableRecord(0, 0, new byte[] { 9 }));
        Assert.Equal(ignored + 1, h.A.GetCounter("unknown_flow_records_ignored"));
        Assert.Equal(sentBefore, h.CarrierA.Sent.Count);
    }

    [Fact]
    public async Task LocalReset_SentOnceAndPropagatesToPeer()
    {
        Harness h = new();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        h.CarrierB.ClearInbox();
        h.CarrierA.ClearInbox();
        h.CarrierA.Sent.Clear();
        h.CarrierB.Sent.Clear();
        a.Reset(Ts1ErrorCode.Cancelled);
        a.Reset(Ts1ErrorCode.Cancelled);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.Cancelled, a.CloseReason);
        await h.A.PumpAsync();
        h.CarrierB.DeliverTo(h.B);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.Cancelled, b.CloseReason);
        Assert.True(b.ClosedByPeer);
        Assert.False(h.A.IsClosed || h.B.IsClosed);
        Assert.Equal(1, RawTestHelpers.SentRecords(h.CarrierA, h.Mps).Count(r => r is FlowResetRecord));
    }

    [Fact]
    public async Task LocalClose_NoError_SendsSessionClose_AndPeerFlowsReportSessionClosed()
    {
        Harness h = new();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        h.CarrierA.ClearInbox();
        h.CarrierB.ClearInbox();
        h.CarrierA.Sent.Clear();
        h.CarrierB.Sent.Clear();
        h.A.Close();
        Assert.True(h.A.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.NoError, h.A.CloseReason);
        Assert.Equal((ushort)Ts1ErrorCode.SessionClosed, a.CloseReason);
        await h.A.PumpAsync();
        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        SessionCloseRecord close = Assert.IsType<SessionCloseRecord>(Assert.Single(sent));
        Assert.Equal((ushort)Ts1ErrorCode.NoError, close.Reason);

        h.CarrierB.DeliverTo(h.B);
        Assert.True(h.B.IsClosed);
        Assert.True(h.B.ClosedByPeer);
        Assert.Equal((ushort)Ts1ErrorCode.NoError, h.B.CloseReason);
        Assert.Equal((ushort)Ts1ErrorCode.SessionClosed, b.CloseReason);
        h.CarrierB.ClearInbox();
        await h.B.PumpAsync();
        Assert.Empty(h.CarrierB.Sent);
    }

    [Fact]
    public async Task RemoteSessionClose_PreservesReasonForApp_FlowsSeeSessionClosed()
    {
        Harness h = new();
        (ReliableBytesFlow a, _) = await h.OpenReliableBytesAsync();
        h.CarrierA.ClearInbox();
        h.CarrierA.Sent.Clear();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new SessionCloseRecord((ushort)Ts1ErrorCode.Busy));
        Assert.True(h.A.IsClosed);
        Assert.True(h.A.ClosedByPeer);
        Assert.Equal((ushort)Ts1ErrorCode.Busy, h.A.CloseReason);
        Assert.Equal((ushort)Ts1ErrorCode.SessionClosed, a.CloseReason);
        await h.A.PumpAsync();
        Assert.Empty(h.CarrierA.Sent);
    }

    [Fact]
    public async Task RemoteError_ClosesFlowsWithErrorCode_NoReply()
    {
        Harness h = new();
        (ReliableBytesFlow a, _) = await h.OpenReliableBytesAsync();
        h.CarrierA.ClearInbox();
        h.CarrierA.Sent.Clear();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new ErrorRecord((ushort)0x2345));
        Assert.True(h.A.IsClosed);
        Assert.True(h.A.ClosedByPeer);
        Assert.Equal((ushort)0x2345, h.A.CloseReason);
        Assert.Equal((ushort)0x2345, a.CloseReason);
        await h.A.PumpAsync();
        Assert.Empty(h.CarrierA.Sent);
    }

    [Fact]
    public async Task CarrierClosedDuringSend_ClosesSessionAndFlowsWithoutTerminal()
    {
        Harness h = new();
        ReliableBytesFlow a = h.A.OpenReliableBytes();
        h.CarrierA.Closed = true;
        await h.A.PumpAsync();
        Assert.True(h.A.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.CarrierLost, h.A.CloseReason);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.CarrierLost, a.CloseReason);
        Assert.Empty(h.CarrierA.Sent);
    }

    [Fact]
    public void ReservedHeaderFieldsAndFlags_AreIgnored()
    {
        Harness h = new();
        Ts1Record open = new FlowOpenRecord(0, (byte)FlowKind.ReliableBytes, 4, Harness.ReliableRx,
            bodyFlags: 0xFF, reserved: 0xAA, reserved2: 0xBEEF) { HeaderFlags = 0xFF };
        byte[] pkt = RawTestHelpers.RawPacket(h.Mps, open);
        pkt[1] = 0xFF;
        pkt[2] = 0xAA;
        pkt[3] = 0x55;
        h.B.OnPacketReceived(pkt);
        Assert.False(h.B.IsClosed);
        Assert.Contains(0u, h.B.PendingAcceptFlowIds);

        Flow accepted = h.B.AcceptFlow(0, new FlowReceiveParameters(512, 8, 64, 4, 0, 0), 4);
        Assert.Equal(FlowPhase.Established, accepted.State);
    }

    [Fact]
    public async Task SessionCloseWithUnknownCode_PreservedForApp()
    {
        Harness h = new();
        (ReliableBytesFlow a, _) = await h.OpenReliableBytesAsync();
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new SessionCloseRecord(0x3456));
        Assert.Equal((ushort)0x3456, h.A.CloseReason);
        Assert.Equal((ushort)Ts1ErrorCode.SessionClosed, a.CloseReason);
    }
}
