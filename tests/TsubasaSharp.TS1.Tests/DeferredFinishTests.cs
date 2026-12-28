using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class DeferredFinishTests
{
    private static byte[] ValidIpv4(int length)
    {
        byte[] packet = new byte[length];
        packet[0] = 0x45;
        packet[2] = (byte)(length >> 8);
        packet[3] = (byte)length;
        return packet;
    }

    private static int RecordIndex(List<Ts1Record> records, Func<Ts1Record, bool> predicate)
        => records.FindIndex(record => predicate(record));

    [Fact]
    public async Task ReliableIpPackets_FinishImmediatelyAfterSend_EmitsPacketThenFinishAndCloses()
    {
        Harness h = new();
        (ReliableIpPacketsFlow a, ReliableIpPacketsFlow b) = await h.OpenReliableIpAsync();
        h.CarrierA.Sent.Clear();
        h.CarrierB.Sent.Clear();
        h.CarrierB.Inbox.Clear();
        byte[] ipv4 = ValidIpv4(42);

        Assert.True(a.TrySendPacket(ipv4));
        a.Finish();

        // This is the gateway-flow repro: send and finish in the same turn, before any pump.
        await h.PumpAsync(3);

        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        int dataIndex = RecordIndex(sent, r => r is DataReliableRecord d && d.FlowId == 0);
        int finishIndex = RecordIndex(sent, r => r is FlowFinishRecord f && f.FlowId == 0);
        Assert.True(dataIndex >= 0, "the accepted IP packet must be handed to the carrier");
        Assert.True(finishIndex > dataIndex, "FLOW_FINISH must follow the data record it closes");
        Assert.True(b.TryReceivePacket(out byte[]? received));
        Assert.Equal(ipv4, received);
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.True(b.PeerFinReceived);
        Assert.Equal(1UL, b.PeerFinalUnits);
        Assert.Equal((ulong)ipv4.Length, b.PeerFinalBytes);

        b.Finish();
        await h.PumpAsync(4);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.True(a.ClosedNormally);
        Assert.True(b.ClosedNormally);
    }

    [Fact]
    public async Task ReliableBytes_WriteThenFinishImmediately_DeliversBytesInOrderBeforeFinish()
    {
        Harness h = new();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        h.CarrierA.Sent.Clear();
        h.CarrierB.Sent.Clear();
        h.CarrierB.Inbox.Clear();
        byte[] payload = new byte[100];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 3 + 1);

        Assert.Equal(payload.Length, a.Write(payload));
        a.Finish();
        // A timer tick before the first pump must not move FINISH ahead of already queued data.
        h.A.Tick();
        Assert.True(a._finishDeferred);
        await h.PumpAsync(3);

        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        List<DataReliableRecord> data = sent.OfType<DataReliableRecord>().Where(r => r.FlowId == 0).ToList();
        int finishIndex = RecordIndex(sent, r => r is FlowFinishRecord f && f.FlowId == 0);
        Assert.Equal(payload.Length, data.Sum(r => r.Data.Length));
        Assert.Equal(0UL, data[0].UnitSeq);
        Assert.Equal((ulong)(data[0].UnitSeq + 1), data[1].UnitSeq);
        Assert.True(finishIndex > RecordIndex(sent, r => ReferenceEquals(r, data[^1])));
        Assert.Equal(payload, data.SelectMany(r => r.Data).ToArray());

        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, b.ReadableBytes);
        Assert.Equal(payload.Length, b.Read(received));
        Assert.Equal(payload, received);
        Assert.True(b.PeerFinReceived);
        b.Finish();
        await h.PumpAsync(4);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.True(a.ClosedNormally);
        Assert.True(b.ClosedNormally);
    }

    [Fact]
    public async Task UnreliableMessages_SendThenFinishImmediately_QueuesAllFragmentsBeforeFinish()
    {
        Harness h = new();
        (UnreliableMessageFlow a, UnreliableMessageFlow b) = await h.OpenUnreliableAsync();
        h.CarrierA.Sent.Clear();
        h.CarrierB.Sent.Clear();
        h.CarrierB.Inbox.Clear();
        byte[] message = new byte[600];
        for (int i = 0; i < message.Length; i++) message[i] = (byte)(i % 239);

        Assert.True(a.TrySendMessage(message));
        a.Finish();
        await h.PumpAsync(3);

        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        List<DataMessageRecord> fragments = sent.OfType<DataMessageRecord>().Where(r => r.FlowId == 0).ToList();
        Assert.Equal(3, fragments.Count);
        Assert.All(fragments, r => Assert.Equal(600u, r.TotalLen));
        Assert.Equal(new uint[] { 0, 228, 456 }, fragments.Select(r => r.Offset).ToArray());
        int finishIndex = RecordIndex(sent, r => r is FlowFinishRecord f && f.FlowId == 0);
        Assert.True(finishIndex > RecordIndex(sent, r => ReferenceEquals(r, fragments[^1])));
        Assert.True(b.TryReceiveMessage(out byte[]? received));
        Assert.Equal(message, received);
        Assert.False(b.TryReceiveMessage(out _));
        Assert.True(b.PeerFinReceived);

        b.Finish();
        await h.PumpAsync(3);
        h.Clock.Advance(h.B.Options.UnreliableReceiveParameters!.Value.MessageTtlMs);
        h.A.Tick();
        h.B.Tick();
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.True(a.ClosedNormally);
        Assert.True(b.ClosedNormally);
    }

    [Fact]
    public async Task PendingPacketInvalidation_DoesNotPromoteFinishAheadOfRequeuedData()
    {
        Harness h = new();
        (ReliableBytesFlow a0, ReliableBytesFlow b0) = await h.OpenReliableBytesAsync(flowId: 0);
        (ReliableBytesFlow a2, ReliableBytesFlow b2) = await h.OpenReliableBytesAsync(flowId: 2);
        h.CarrierA.Sent.Clear();
        h.CarrierB.Sent.Clear();
        h.CarrierB.Inbox.Clear();
        byte[] payload = new byte[64];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(255 - i);

        // Build a data packet and leave it pending behind an empty carrier allowance.
        h.CarrierA.Allowance = 0;
        Assert.Equal(payload.Length, a0.Write(payload));
        await h.A.PumpAsync();
        Assert.Empty(a0._dataQueue);
        Assert.True(h.A.GetCounter("allowance_blocked") > 0);
        Assert.Empty(h.CarrierA.Sent);

        // FINISH initially sees no queued data: only the pending packet owns it right now.
        a0.Finish();
        h.A.Tick();
        Assert.True(a0._finishDeferred);
        Assert.DoesNotContain(a0._controlQueue, r => r is FlowFinishRecord);

        // Closing the unrelated flow invalidates the shared pending packet and returns its data to the queue.
        a2.Reset(Ts1ErrorCode.Cancelled);
        Assert.Equal(FlowPhase.Closed, a2.State);
        Assert.Single(a0._dataQueue);
        Assert.True(a0._finishDeferred);
        h.CarrierA.Allowance = int.MaxValue;

        await h.PumpAsync(4);

        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        int dataIndex = RecordIndex(sent, r => r is DataReliableRecord d && d.FlowId == 0);
        int finishIndex = RecordIndex(sent, r => r is FlowFinishRecord f && f.FlowId == 0);
        Assert.True(dataIndex >= 0);
        Assert.True(finishIndex > dataIndex, "invalidation must not let FINISH overtake requeued data");
        Assert.False(a0._finishDeferred);
        Assert.True(b0.PeerFinReceived);
        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, b0.Read(received));
        Assert.Equal(payload, received);
        Assert.Equal(FlowPhase.Closed, b2.State);
        Assert.Equal((ushort)Ts1ErrorCode.Cancelled, b2.CloseReason);
    }

    [Fact]
    public async Task Pump_PromotesFinishAfterStaleRetransmissionIsDiscardedWithoutAnEarlierSend()
    {
        Harness h = new();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        h.CarrierA.Sent.Clear();
        h.CarrierB.Sent.Clear();
        h.CarrierB.Inbox.Clear();
        byte[] payload = Enumerable.Range(0, 10).Select(i => (byte)(i + 7)).ToArray();
        Assert.Equal(payload.Length, a.Write(payload));

        // Send data without letting B send an acknowledgement yet.
        await h.A.PumpAsync();
        Assert.True(h.CarrierB.DeliverTo(h.B) > 0);
        h.Clock.Advance(h.A.Options.InitialSrtoMs);
        h.A.Tick();
        DataReliableRecord retransmit = Assert.IsType<DataReliableRecord>(Assert.Single(a._dataQueue));
        Assert.True(retransmit.Retransmit);

        // B's report acknowledges the unit before A ever sends the queued retransmission.
        // It is now a stale retransmit: Finish defers because it is still in the data queue.
        await h.B.PumpAsync();
        Assert.True(h.CarrierA.DeliverTo(h.A) > 0);
        Assert.Single(a._dataQueue);
        a.Finish();
        Assert.True(a._finishDeferred);
        h.CarrierA.Sent.Clear();
        h.CarrierB.Inbox.Clear();

        // One pump must discard the stale retransmit, promote FINISH and send it without a Tick.
        await h.A.PumpAsync();
        Assert.False(a._finishDeferred);
        Assert.True(h.CarrierB.Inbox.Count > 0, "promotion after a discard-only pass must send FINISH in the same pump");
        Assert.True(h.CarrierB.DeliverTo(h.B) > 0);
        Assert.True(b.PeerFinReceived);
        Assert.DoesNotContain(RawTestHelpers.SentRecords(h.CarrierA, h.Mps), r => r is DataReliableRecord);
        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, b.Read(received));
        Assert.Equal(payload, received);
        b.Finish();
        await h.PumpAsync(4);
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.True(a.ClosedNormally);
        Assert.True(b.ClosedNormally);
    }
}
