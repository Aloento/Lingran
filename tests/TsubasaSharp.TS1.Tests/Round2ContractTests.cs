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
    public async Task ReliableBytes_OldReportsAfterRto_DoNotExpediteWithoutNewAckEvidence()
    {
        var h = new Harness();
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        byte[] payload = new byte[512];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 29 + 3);
        Assert.Equal(512, a.Write(payload));

        // A first send, then a gap report: units 0..2 are reported missing while
        // units 3..7 were received. The report expedites exactly those three units.
        await h.A.PumpAsync();
        byte[] first = h.CarrierB.Inbox.Dequeue();
        Assert.NotEmpty(first);
        Assert.True(h.CarrierB.DeliverTo(h.B) >= 2);
        await h.B.PumpAsync();
        h.CarrierA.DeliverTo(h.A);
        await h.A.PumpAsync();
        long firstGapBytes = h.A.GetCounter("data_bytes_retransmitted");
        long firstGapUnits = h.A.GetCounter("data_units_retransmitted");
        Assert.True(firstGapUnits > 0);
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
        h.CarrierB.ClearInbox();

        FlowReportRecord observed = RawTestHelpers.SentRecords(h.CarrierB, h.Mps)
            .OfType<FlowReportRecord>().Last(r => r.FlowId == 0);
        uint nextReportSeq = observed.ReportSeq;
        FlowReportRecord NextReport()
        {
            nextReportSeq = unchecked(nextReportSeq + 1);
            return new FlowReportRecord(observed.FlowId, nextReportSeq, observed.ReportFlags,
                observed.Reserved, observed.AckUnit, observed.CreditUnit, observed.CreditBytes,
                observed.WindowBytes, observed.WindowUnits, observed.Ranges);
        }

        // The expedited retransmission was lost too. More SACKs (one per 50 ms)
        // must neither re-expedite it nor consume MaxUnitRetransmits: backoff,
        // and only backoff, owns recovery after the single gap expedite.
        long queuedAfterFirstGap = h.A.GetCounter("retransmits_queued");
        for (int i = 0; i < 24; i++)
        {
            h.Clock.Advance(50);
            RawTestHelpers.DeliverRecords(h.A, h.Mps, NextReport());
            await h.A.PumpAsync();
            Assert.Equal(firstGapUnits, h.A.GetCounter("data_units_retransmitted"));
            Assert.Equal(firstGapBytes, h.A.GetCounter("data_bytes_retransmitted"));
            Assert.Equal(queuedAfterFirstGap, h.A.GetCounter("retransmits_queued"));
        }
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
        Assert.Empty(h.CarrierB.Inbox);

        // RTO is still live and actually hands a retransmission to the carrier.
        // Old ACK/SACK evidence is not re-armed by that transmission.
        h.A.Tick();
        await h.A.PumpAsync();
        long afterRto = h.A.GetCounter("data_units_retransmitted");
        Assert.True(afterRto > firstGapUnits);
        long queuedAfterRto = h.A.GetCounter("retransmits_queued");
        h.CarrierB.ClearInbox();
        for (int i = 0; i < 4; i++)
        {
            h.Clock.Advance(50);
            RawTestHelpers.DeliverRecords(h.A, h.Mps, NextReport());
            await h.A.PumpAsync();
            Assert.Equal(afterRto, h.A.GetCounter("data_units_retransmitted"));
            Assert.Equal(queuedAfterRto, h.A.GetCounter("retransmits_queued"));
        }
        Assert.Equal(FlowPhase.Established, a.State);
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));

        // Backoff eventually delivers the missing prefix without any more gap
        // reports. The receiver then has every byte exactly once, in order.
        h.Clock.Advance(6000);
        h.A.Tick();
        await h.A.PumpAsync();
        Assert.True(h.A.GetCounter("data_units_retransmitted") > afterRto);
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
        h.CarrierB.DeliverTo(h.B);
        byte[] received = new byte[512];
        Assert.Equal(512, b.Read(received));
        Assert.Equal(payload, received);
        // The synthetic loop advanced the report sequence beyond the real
        // receiver's next counter. Report its known fully delivered state
        // with the next valid sequence to check the sender's ack/credit
        // accounting without depending on an actual retransmitted report.
        nextReportSeq = unchecked(nextReportSeq + 1);
        RawTestHelpers.DeliverRecords(h.A, h.Mps, new FlowReportRecord(observed.FlowId, nextReportSeq, observed.ReportFlags,
            observed.Reserved, 8, 8, 512, observed.WindowBytes, observed.WindowUnits, Array.Empty<UnitRange>()));
        await h.A.PumpAsync();
        Assert.Equal(8, h.A.GetCounter("units_acked"));
        Assert.Equal(512, h.A.GetCounter("bytes_credited"));
        Assert.Equal(0, a.PendingSendUnits);
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
        Assert.Equal(FlowPhase.Established, a.State);
    }

    [Fact]
    public async Task ReliableBytes_CreditOnlyReports_DoNotRepeatGapRetransmitOrBurnBudget()
    {
        var rx = new FlowReceiveParameters(1_000_000, 256, 64, 4, 0, 0);
        var h = new Harness(mps: 128, reliableRx: rx);
        (ReliableBytesFlow a, ReliableBytesFlow b) = await h.OpenReliableBytesAsync();
        await h.PumpAsync();
        byte[] payload = new byte[40 * 64];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 31 + 19);
        Assert.Equal(payload.Length, a.Write(payload));
        await h.A.PumpAsync();
        byte[][] firstPackets = h.CarrierB.Inbox.ToArray();
        h.CarrierB.ClearInbox();
        int dropped = 0;
        foreach (byte[] packet in firstPackets)
        {
            bool isMissingUnit = PacketCodec.Decode(packet, h.Mps).Records
                .OfType<DataReliableRecord>().Any(r => r.FlowId == 0 && r.UnitSeq == 20);
            if (isMissingUnit) { dropped++; continue; }
            h.B.OnPacketReceived(packet);
        }
        Assert.Equal(1, dropped);
        Assert.Equal(39, h.B.GetCounter("units_received"));
        await h.B.PumpAsync();
        h.CarrierA.DeliverTo(h.A);
        await h.A.PumpAsync();
        Assert.Equal(1, h.A.GetCounter("reports_applied"));
        Assert.Equal(1, h.A.GetCounter("data_units_retransmitted"));
        Assert.Equal(39, h.A.GetCounter("units_acked"));
        int held = h.CarrierB.Inbox.Count;
        Assert.True(held > 0);

        // No clock advance and no Tick. The only retransmission stays in the
        // carrier; every fresh report below changes credit only. The receiver
        // has no new ACK or SACK and never even sees that retransmission.
        for (int i = 0; i < 16; i++)
        {
            byte[] piece = new byte[64];
            Assert.Equal(64, b.Read(piece));
            Assert.True(piece.AsSpan().SequenceEqual(payload.AsSpan(i * 64, 64)));
            await h.B.PumpAsync();
            Assert.Equal(1, h.CarrierA.DeliverTo(h.A));
            await h.A.PumpAsync();
            Assert.Equal(2 + i, h.A.GetCounter("reports_applied"));
            Assert.Equal(1, h.A.GetCounter("data_units_retransmitted"));
            Assert.Equal(1, h.A.GetCounter("retransmits_queued"));
            Assert.Equal(39, h.A.GetCounter("units_acked"));
            Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
            Assert.Equal(FlowPhase.Established, a.State);
            Assert.Equal(held, h.CarrierB.Inbox.Count);
        }

        // A real RTO handoff starts a new send attempt. Acknowledgement
        // evidence from the earlier report is still old, so four more genuine
        // credit-only reports cannot immediately expedite the flow again.
        h.Clock.Advance(6000);
        h.A.Tick();
        await h.A.PumpAsync();
        Assert.Equal(2, h.A.GetCounter("data_units_retransmitted"));
        Assert.Equal(2, h.A.GetCounter("retransmits_queued"));
        for (int i = 0; i < 4; i++)
        {
            byte[] piece = new byte[64];
            Assert.Equal(64, b.Read(piece));
            Assert.True(piece.AsSpan().SequenceEqual(payload.AsSpan((16 + i) * 64, 64)));
            await h.B.PumpAsync();
            Assert.Equal(1, h.CarrierA.DeliverTo(h.A));
            await h.A.PumpAsync();
            Assert.Equal(18 + i, h.A.GetCounter("reports_applied"));
            Assert.Equal(2, h.A.GetCounter("data_units_retransmitted"));
            Assert.Equal(2, h.A.GetCounter("retransmits_queued"));
            Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
            Assert.Equal(FlowPhase.Established, a.State);
        }

        // The first real RTO handoff was sent above, and the later receiver reads
        // changed credit only. Drop the held retransmissions and let the sender
        // allocate three new higher units whose first ACKs arrive after that RTO.
        h.CarrierB.ClearInbox();
        byte[] newer = new byte[3 * 64];
        for (int i = 0; i < newer.Length; i++) newer[i] = (byte)(i * 53 + 7);
        Assert.Equal(newer.Length, a.Write(newer));
        await h.A.PumpAsync();
        Assert.True(h.CarrierB.DeliverTo(h.B) >= 1);
        Assert.Equal(42, h.B.GetCounter("units_received"));
        await h.B.PumpAsync();
        Assert.Equal(1, h.CarrierA.DeliverTo(h.A));
        await h.A.PumpAsync();
        long afterNewEvidence = h.A.GetCounter("data_units_retransmitted");
        Assert.Equal(2 + 1, afterNewEvidence);
        Assert.Equal(3, h.A.GetCounter("retransmits_queued"));
        Assert.Equal(42, h.A.GetCounter("units_acked"));
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
        Assert.Equal(FlowPhase.Established, a.State);

        // Release the one evidence-driven gap retransmission. It fills the gap;
        // the remaining twenty original units and three new units drain normally.
        Assert.True(h.CarrierB.Inbox.Count > 0);
        h.CarrierB.DeliverTo(h.B);
        byte[] rest = new byte[20 * 64 + newer.Length];
        int read = 0;
        while (read < rest.Length)
        {
            int n = b.Read(rest.AsSpan(read));
            Assert.True(n > 0);
            read += n;
        }
        byte[] expected = new byte[rest.Length];
        Buffer.BlockCopy(payload, 20 * 64, expected, 0, 20 * 64);
        Buffer.BlockCopy(newer, 0, expected, 20 * 64, newer.Length);
        Assert.Equal(expected, rest);
        for (int i = 0; i < 3 && h.A.GetCounter("bytes_credited") < expected.Length + 1280; i++)
        {
            await h.B.PumpAsync();
            h.CarrierA.DeliverTo(h.A);
            await h.A.PumpAsync();
        }
        Assert.Equal(43, h.A.GetCounter("units_acked"));
        Assert.Equal(43 * 64, h.A.GetCounter("bytes_credited"));
        Assert.Equal(afterNewEvidence, h.A.GetCounter("data_units_retransmitted"));
        Assert.Equal(0, a.PendingSendUnits);
        Assert.Equal(0, h.A.GetCounter("unit_retransmit_limit"));
        Assert.Equal(FlowPhase.Established, a.State);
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
