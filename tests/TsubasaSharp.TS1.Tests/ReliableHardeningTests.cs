using TsubasaSharp.TS1.Coding;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class ReliableHardeningTests
{
    private static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++)
        {
            data[i] = (byte)(seed + i * 7);
        }

        return data;
    }

    [Fact]
    public void Decoder_PreFinishTailEquations_SolveWhenFinalTailIsConfirmed()
    {
        byte[] tail0 = Pattern(9, 0x30);
        byte[] tail1 = Pattern(17, 0x50);
        byte[][] sources = [tail0, tail1];
        var decoder = new RepairBlockDecoder(4, 4, 32);

        byte[] coeff0 = [1, 1];
        byte[] coeff1 = [1, 2];
        byte[] payload0 = GfRepairEncoder.Encode(sources, coeff0, 17);
        byte[] payload1 = GfRepairEncoder.Encode(sources, coeff1, 17);
        Assert.Equal(RepairIngestStatus.Added, decoder.AddRepair(coeff0, [9, 17], 17, payload0));
        Assert.Equal(RepairIngestStatus.Added, decoder.AddRepair(coeff1, [9, 17], 17, payload1));

        // Before FINISH the tail width is provisional (k may be 1..4), so k=2 must wait.
        Assert.False(decoder.IsSolved);
        Assert.Empty(decoder.DrainDecoded());
        Assert.False(decoder.ConfirmFinal(6));
        Assert.True(decoder.IsSolved);

        DecodedSourceUnit[] decoded = decoder.DrainDecoded();
        Assert.Equal(2, decoded.Length);
        Assert.Equal(0, decoded[0].Index);
        Assert.Equal(tail0, decoded[0].Data);
        Assert.Equal(1, decoded[1].Index);
        Assert.Equal(tail1, decoded[1].Data);
    }

    [Fact]
    public async Task Session_PreFinishTailRepairs_AreDeliveredAfterFinish()
    {
        var rx = new FlowReceiveParameters(8192, 64, 32, 4, 0, 0);
        var h = new Harness(mps: 1200, reliableRx: rx);
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync(flowId: 2);
        byte[] u0 = Pattern(5, 0x40);
        byte[] u1 = Pattern(7, 0x51);
        byte[] u2 = Pattern(3, 0x62);
        byte[] u3 = Pattern(11, 0x73);
        Assert.Equal(5, a.Write(u0));
        Assert.Equal(7, a.Write(u1));
        Assert.Equal(3, a.Write(u2));
        Assert.Equal(11, a.Write(u3));
        await h.PumpAsync();
        Assert.Equal(26, b.ReadableBytes);

        byte[] tail0 = Pattern(9, 0x84);
        byte[] tail1 = Pattern(17, 0x95);
        byte[] coeff0 = [1, 1];
        byte[] coeff1 = [1, 2];
        var r0 = new RepairReliableRecord(2, 4, 2, 0x01, 17, [9, 17], coeff0,
            GfRepairEncoder.Encode(new[] { tail0, tail1 }, coeff0, 17));
        var r1 = new RepairReliableRecord(2, 4, 2, 0x01, 17, [9, 17], coeff1,
            GfRepairEncoder.Encode(new[] { tail0, tail1 }, coeff1, 17));
        RawTestHelpers.DeliverRecords(h.B, h.Mps, r0);
        RawTestHelpers.DeliverRecords(h.B, h.Mps, r1);
        Assert.Equal(26, b.ReadableBytes);
        Assert.Equal(FlowPhase.Established, b.State);

        RawTestHelpers.DeliverRecords(h.B, h.Mps, new FlowFinishRecord(2, 6, 52));
        Assert.True(b.State == FlowPhase.Established, "tail finish closed: reason=" + b.CloseReason + " resets=" + h.B.GetCounter("flow_resets_sent") + " outwin=" + h.B.GetCounter("repairs_out_of_window") + " badtail=" + h.B.GetCounter("repairs_bad_tail_k") + " applied=" + h.B.GetCounter("repairs_applied") + " decoded=" + h.B.GetCounter("repairs_decoded_units") + " recv=" + h.B.GetCounter("units_received"));
        Assert.Equal(52, b.ReadableBytes);
        byte[] received = new byte[52];
        Assert.Equal(52, b.Read(received));
        Assert.Equal([.. u0, .. u1, .. u2, .. u3, .. tail0, .. tail1], received);
        Assert.Equal(2, h.B.GetCounter("repairs_decoded_units"));
        Assert.Equal(2, h.B.GetCounter("repaired_units_recovered"));
        Assert.Equal(0, h.B.GetCounter("repairs_bad_tail_k"));
        Assert.Equal(0, h.B.GetCounter("repairs_out_of_window"));
        Assert.Equal(0, h.B.GetCounter("flow_resets_sent"));
    }

    [Fact]
    public async Task FinalFinReportLoss_RetransmittedFinishGetsStoredReportFromClosedTombstone()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        byte[] payload = Pattern(40, 0x11);
        Assert.Equal(payload.Length, a.Write(payload));
        await h.PumpAsync();
        byte[] got = new byte[payload.Length];
        Assert.Equal(payload.Length, b.Read(got));
        Assert.Equal(payload, got);
        await h.PumpAsync();

        a.Finish();
        await h.A.PumpAsync();
        Assert.True(h.CarrierB.DeliverTo(h.B) > 0);
        await h.B.PumpAsync();
        h.CarrierA.Inbox.Clear(); // Lose B's final FIN_RECEIVED report in flight.
        Assert.Equal(1, h.B.GetCounter("reports_sent_fin_received"));

        b.Finish();
        await h.B.PumpAsync();
        Assert.True(h.CarrierA.DeliverTo(h.A) > 0);
        await h.A.PumpAsync();
        Assert.True(h.CarrierB.DeliverTo(h.B) > 0);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.True(b.ClosedNormally);
        Assert.Equal(FlowPhase.Established, a.State);

        h.Clock.Advance(250);
        h.A.Tick();
        Assert.Equal(1, h.A.GetCounter("finish_retransmits"));
        await h.A.PumpAsync();
        Assert.True(h.CarrierB.DeliverTo(h.B) > 0);
        await h.B.PumpAsync();
        Assert.True(h.CarrierA.DeliverTo(h.A) > 0);

        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.True(a.ClosedNormally);
        Assert.Equal(1, h.B.GetCounter("finish_dup_on_closed"));
        Assert.Equal(1, h.B.GetCounter("final_report_resends"));
        Assert.Equal(1, h.B.GetCounter("reports_sent_fin_received"));
        Assert.Equal(1, h.A.GetCounter("reports_sent_fin_received"));
        Assert.Equal(1, h.A.GetCounter("finish_retransmits"));
    }

    [Fact]
    public async Task FlowReset_WhilePacketWaitsForAllowance_RequeuesOtherFlowsRecords()
    {
        var h = new Harness();
        (ReliableBytesFlow a1, ReliableBytesFlow b1) = await h.OpenReliableBytesAsync(flowId: 0);
        (ReliableBytesFlow a2, ReliableBytesFlow b2) = await h.OpenReliableBytesAsync(flowId: 2);
        await h.PumpAsync();
        h.CarrierA.Inbox.Clear();
        h.CarrierB.Inbox.Clear();
        h.CarrierA.Allowance = 0;
        Assert.Equal(3, a1.Write("one"u8));
        Assert.Equal(3, a2.Write("two"u8));
        await h.A.PumpAsync();
        Assert.True(h.A.HasOutboundBacklog);
        Assert.Equal(6, h.A.PendingSendBytes);
        Assert.Equal(2, h.A.PendingSendUnits);
        Assert.Equal(3, a2.PendingSendBytes);
        Assert.Equal(1, a2.PendingSendUnits);

        a1.Reset(Ts1ErrorCode.Cancelled);
        Assert.False(h.A.TryGetFlow(0, out _));
        Assert.True(h.A.TryGetFlow(2, out Flow? stillActive));
        Assert.Same(a2, stillActive);
        Assert.Equal(3, h.A.PendingSendBytes);
        Assert.Equal(1, h.A.PendingSendUnits);

        h.CarrierA.Allowance = int.MaxValue;
        await h.A.PumpAsync();
        h.CarrierB.DeliverTo(h.B);
        byte[] bytes = new byte[3];
        Assert.Equal(3, b2.ReadableBytes);
        Assert.Equal(3, b2.Read(bytes));
        Assert.Equal("two"u8.ToArray(), bytes);
        Assert.Equal(FlowPhase.Closed, b1.State);
        Assert.Equal(Ts1ErrorCode.Cancelled, (Ts1ErrorCode)(b1.CloseReason ?? 0));
        await h.PumpAsync();
        Assert.False(h.A.HasOutboundBacklog);
        Assert.Equal(0, h.A.PendingSendBytes);
        Assert.Equal(0, h.A.PendingSendUnits);
    }

    [Fact]
    public async Task ClosedFlowOutcomes_AreBoundedPayloadFreeAndDequeued()
    {
        var h = new Harness();
        (ReliableBytesFlow _, ReliableBytesFlow b) = await h.OpenReliableBytesAsync(flowId: 4);
        await h.PumpAsync();
        b.Reset(Ts1ErrorCode.Policy);
        await h.PumpAsync();
        Assert.True(h.B.TryDequeueClosedFlow(out Ts1FlowClosedInfo first));
        Assert.Equal((uint)4, first.FlowId);
        Assert.Equal(FlowKind.ReliableBytes, first.Kind);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, first.CloseReason);
        Assert.False(first.ClosedNormally);
        Assert.True(first.EverAccepted);
        Assert.False(h.B.TryDequeueClosedFlow(out _));
        Assert.True(h.A.TryDequeueClosedFlow(out Ts1FlowClosedInfo remote));
        Assert.True(remote.ClosedByPeer);
        Assert.Equal((ushort)Ts1ErrorCode.Policy, remote.CloseReason);
    }

    [Fact]
    public async Task Report_AckBeyondActuallyCoveredPrefix_ResetsWithReportError()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow _) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        Assert.Equal(256, a.Write(new byte[256]));
        // Four units are allocated but nothing has been handed to the carrier yet, so none
        // is confirmable. A REPORT acknowledging unit 0 must not free its queued SendUnit.
        var report = new FlowReportRecord(0, 0, 0, 0, 1, 1, 64, 512, 8, []);
        RawTestHelpers.DeliverRecords(h.A, h.Mps, report);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.ReportError, a.CloseReason);
        Assert.Equal(4, h.A.GetCounter("units_allocated"));
        Assert.Equal(0, h.A.GetCounter("units_acked"));
    }

    [Fact]
    public async Task SessionReceiveBudget_IsEnforcedAcrossFlowWindow()
    {
        var h = new Harness(configure: o => o with { SessionReceiveBufferBytes = 64 });
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        Assert.Equal(100, a.Write(new byte[100]));
        await h.A.PumpAsync();
        h.CarrierB.DeliverTo(h.B);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.Equal((ushort)Ts1ErrorCode.Limit, b.CloseReason);
        Assert.Equal(1, h.B.GetCounter("flow_resets_sent"));
        Assert.Equal(0, b.ReadableBytes);
    }
}
