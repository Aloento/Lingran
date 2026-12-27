using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public sealed class Round2ContractTests
{
    [Fact]
    public async Task Report_ZeroWindowsBackpressure_IsLegalAndStickyFlagsCannotClear()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        Assert.Equal(512, a.Write(new byte[512]));
        await h.PumpAsync();
        byte[] first = new byte[512];
        Assert.Equal(512, b.Read(first));
        await h.PumpAsync();

        // A second window's worth fills the receiver's credit so that a zero-window report
        // keeps the right edge unchanged rather than shrinking it.
        Assert.Equal(512, a.Write(new byte[512]));
        await h.PumpAsync();
        byte[] second = new byte[512];
        Assert.Equal(512, b.Read(second));
        long appliedBefore = h.A.GetCounter("reports_applied");

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1000, 0, 0, 16, 16, 1024, 0, 0, []));
        Assert.Equal(appliedBefore + 1, h.A.GetCounter("reports_applied"));
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.Equal(0, a.Write(new byte[1]));
        Assert.Equal(0, a.PendingSendBytes);

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1001, FlowReportRecord.AcceptReceivedFlag, 0, 16, 16, 1024, 0, 0, []));
        Assert.Equal(FlowPhase.Established, a.State);

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(
            0, 1002, 0, 0, 16, 16, 1024, 0, 0, []));
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal((ushort)Ts1ErrorCode.ReportError, a.CloseReason);

        Assert.True(FlowParameters.AreReportWindowFieldsInRange(0, 0));
        Assert.False(FlowParameters.AreReportWindowFieldsInRange(64u * 1024 * 1024 + 1, 0));
        Assert.False(FlowParameters.AreReportWindowFieldsInRange(0, Ts1Limits.MaxWindowUnits + 1));
    }

    [Fact]
    public async Task ReliableBytes_LostFirstPacket_SackBeyondGapDrivesSelectiveRetransmitAndDelivery()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        byte[] payload = new byte[512];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 13 + 7);
        Assert.Equal(512, a.Write(payload));
        await h.A.PumpAsync();
        Assert.True(h.CarrierB.Inbox.Count >= 3);

        // Lose the first packet (units 0..2). The three later packets cover units 3..7.
        byte[] lostPacket = h.CarrierB.Inbox.Dequeue();
        Assert.True(lostPacket.Length > 0);
        Assert.True(h.CarrierB.DeliverTo(h.B) >= 2);
        Assert.Equal(5, h.B.GetCounter("units_received"));
        Assert.Equal(0, b.ReadableBytes);
        await h.B.PumpAsync();
        Assert.True(h.CarrierA.Inbox.Count > 0);
        h.CarrierA.DeliverTo(h.A);
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));

        await h.A.PumpAsync();
        h.CarrierB.DeliverTo(h.B);
        Assert.Equal(3, h.A.GetCounter("data_units_retransmitted"));
        Assert.Equal(8, h.B.GetCounter("units_received"));
        byte[] got = new byte[512];
        Assert.Equal(512, b.Read(got));
        Assert.Equal(payload, got);
        Assert.Equal(8, h.B.GetCounter("units_delivered"));
        await h.PumpAsync();
        Assert.Equal(8, h.A.GetCounter("units_acked"));
        Assert.Equal(512, h.A.GetCounter("bytes_credited"));
        Assert.Equal(0L, a.PendingSendBytes);
    }

    [Fact]
    public async Task Scheduler_HighPriorityLargeRecord_IsSentWithoutStarvation()
    {
        var largeRx = new FlowReceiveParameters(8192, 16, 4096, 1, 0, 0);
        var h = new Harness(mps: 4200, reliableRx: largeRx);
        ReliableBytesFlow a = h.A.OpenReliableBytes(priority: 7, flowId: 0);
        await h.PumpAsync();
        Flow remote = h.B.AcceptFlow(0, priorityGranted: 7);
        ReliableBytesFlow b = Assert.IsType<ReliableBytesFlow>(remote);
        await h.PumpAsync();
        await h.PumpAsync(); // Drain the opener's handshake report and its ACCEPT_RECEIVED report.

        byte[] payload = new byte[4096];
        Random.Shared.NextBytes(payload);
        Assert.Equal(4096, a.Write(payload));
        h.CarrierA.Allowance = 0;
        int packetsBefore = h.CarrierA.Sent.Count;
        await h.A.PumpAsync();
        await h.A.PumpAsync();
        Assert.Equal(packetsBefore, h.CarrierA.Sent.Count);

        h.CarrierA.Allowance = 100000;
        await h.A.PumpAsync();
        Assert.True(h.CarrierA.Sent.Count > packetsBefore);
        List<Ts1Record> sent = RawTestHelpers.SentRecords(h.CarrierA, h.Mps);
        DataReliableRecord data = Assert.Single(sent.OfType<DataReliableRecord>());
        Assert.Equal(4096, data.Data.Length);
        h.CarrierB.DeliverTo(h.B);
        byte[] got = new byte[4096];
        Assert.Equal(4096, b.Read(got));
        Assert.Equal(payload, got);
    }

    [Fact]
    public async Task Ping_ValidInboundPacketCancelsQueuedPing_ThenPongCompletesRoundTrip()
    {
        var h = new Harness();
        h.Clock.Advance(2000);
        h.A.Tick(); // Queues a PING that has not been handed to the carrier yet.
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new PingRecord(77));
        await h.A.PumpAsync();
        Assert.Equal(0, h.A.GetCounter("pings_sent"));
        Assert.Equal(1, h.A.GetCounter("pongs_sent"));
        Assert.Contains(RawTestHelpers.SentRecords(h.CarrierA, h.Mps).OfType<PongRecord>(), p => p.PingId == 77);

        h.Clock.Advance(1999);
        h.A.Tick();
        await h.A.PumpAsync();
        Assert.Equal(0, h.A.GetCounter("pings_sent"));
        h.Clock.Advance(1);
        h.A.Tick();
        await h.A.PumpAsync();
        Assert.Equal(1, h.A.GetCounter("pings_sent"));
        PingRecord ping = Assert.Single(RawTestHelpers.SentRecords(h.CarrierA, h.Mps).OfType<PingRecord>());
        Assert.Equal(1u, ping.PingId);

        RawTestHelpers.DeliverRecords(h.A, h.Mps, new PongRecord(ping.PingId));
        Assert.Equal(1, h.A.GetCounter("pong_received"));
        Assert.False(h.A.IsClosed);
    }

    [Fact]
    public async Task Ping_ThreeUnansweredAttempts_CloseSessionWithSessionTimeout()
    {
        var h = new Harness();
        for (int i = 1; i <= 3; i++)
        {
            h.Clock.Advance(2000);
            h.A.Tick();
            await h.A.PumpAsync();
            Assert.Equal(i, h.A.GetCounter("pings_sent"));
            Assert.False(h.A.IsClosed);
        }

        h.Clock.Advance(2000);
        h.A.Tick();
        Assert.True(h.A.IsClosed);
        Assert.Equal((ushort)Ts1ErrorCode.SessionTimeout, h.A.CloseReason);
        Assert.Equal(1, h.A.GetCounter("ping_timeouts"));
        await h.A.PumpAsync();
        SessionCloseRecord close = Assert.Single(RawTestHelpers.SentRecords(h.CarrierA, h.Mps).OfType<SessionCloseRecord>());
        Assert.Equal((ushort)Ts1ErrorCode.SessionTimeout, close.Reason);
    }
}
