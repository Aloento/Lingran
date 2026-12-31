namespace TsubasaSharp.QuicFec.Tests;

public sealed class HarqBoundingTests
{
    private static QuicFecOptions Options(byte maxBlockK, int reportIntervalMs = 20, bool harq = true, bool direct = false)
    {
        return new QuicFecOptions
        {
            Enabled = true, TcpFec = true, UdpFec = false,
            MaxBlockK = maxBlockK, MaxParityR = 96, MaxSymbolBytes = 64,
            BlockFlushMs = 10, TargetResidual = 0.002, MaxOverheadRatio = 1.25,
            ReportIntervalMs = reportIntervalMs, HarqEnabled = harq, DirectRetransmitEnabled = direct,
            FlowWindowBytes = 1024 * 1024, ConnectionWindowBytes = 1024 * 1024, MaxBlocksAhead = 64,
        };
    }

    private static FecReportFrame Report(uint blockId, ulong dataMask, ushort parityReceived) =>
        new(0, 0, 120, [new FecReportEntry(blockId, dataMask, parityReceived)]);

    [Fact]
    public void Stale_reports_cannot_exceed_parity_budget_or_round_gate()
    {
        QuicFecOptions options = Options(maxBlockK: 64);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 64, 96, 64);
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.05);
        byte[] payload = new byte[64 * 64];
        new Random(11).NextBytes(payload);
        sender.Write(payload, 0);
        long initial = FecRedundancy.ChooseRepairCount(64, 0.05, 0.002, 96, 1.25);
        Assert.Equal(initial, sender.InitialRepairSymbolsSent);
        Assert.Equal(initial, sender.RepairSymbolsSent);
        Assert.Equal(0, sender.HarqRounds);

        // A stale report stamped into the sender's first round trip (before any symbol could
        // return) must not trigger HARQ; settled instant is 0 + 120 + 20 + 10 = 150 ms.
        for (long now = 0; now < 150; now += 5)
        {
            sender.OnControlFrame(Report(0, 0, 0), now);
            sender.Tick(now);
        }
        Assert.Equal(0, sender.HarqRounds);
        Assert.Equal(initial, sender.RepairSymbolsSent);

        // Settled report asks for 64 missing symbols; the first round is bounded to 16.
        sender.OnControlFrame(Report(0, 0, 0), 150);
        Assert.Equal(1, sender.HarqRounds);
        Assert.Equal(initial + 16, sender.RepairSymbolsSent);
        Assert.Equal(16, sender.HarqRepairSymbolsSent);
        Assert.Equal(initial + 16, sender.MaxParitySentPerBlock);

        // Reports arriving during the next round trip are stale snapshots and cannot add parity.
        for (long now = 155; now < 300; now += 5)
        {
            sender.OnControlFrame(Report(0, 0, 0), now);
            sender.Tick(now);
        }
        Assert.Equal(1, sender.HarqRounds);
        Assert.Equal(initial + 16, sender.RepairSymbolsSent);

        // Every new round is gated by a full feedback round trip and bounded by the per-block
        // parity budget min(rMax=96, floor(1.25*64)=80, 255-64). A peer repeatedly reporting
        // zero parity cannot push the block beyond 80 total parity rows.
        foreach (long now in new long[] { 300, 450, 600, 750, 900, 1500 })
        {
            sender.OnControlFrame(Report(0, 0, 0), now);
            sender.Tick(now);
        }
        Assert.Equal(80, sender.MaxParitySentPerBlock);
        Assert.Equal(80, sender.RepairSymbolsSent);
        Assert.Equal(70, sender.HarqRepairSymbolsSent);
        Assert.Equal(5, sender.HarqRounds);
        Assert.Equal(0, sender.DirectRetransmits);
        Assert.Equal(0, sender.RetransmitExhaustionAborts);
        Assert.False(sender.IsAborted);
        Assert.Equal(30 + 1 + 29 + 6, sender.ReportsReceived);
    }

    [Fact]
    public void Zero_symbol_cursor_report_triggers_bounded_harq_after_settlement()
    {
        QuicFecOptions options = Options(maxBlockK: 8);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 8, 8, 64);
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.0);
        sender.Write(new byte[8 * 64], 0);
        Assert.Contains(controls, frame => frame is FecSyncFrame);
        Assert.Equal(0, sender.HarqRounds);

        // The receiver announces that it observed the cursor block but retained zero symbols.
        // Before the settlement instant this is not actionable; after it, HARQ must repair it.
        var cursorReport = new FecReportV2Frame(0, 0, 120, 1,
            [new FecReportV2Entry(0, 0, 0, 0, 0)], []);
        sender.OnControlFrame(cursorReport, 149);
        Assert.Equal(0, sender.HarqRounds);
        sender.OnControlFrame(cursorReport, 150);
        Assert.Equal(1, sender.HarqRounds);
        Assert.Equal(8, sender.HarqRepairSymbolsSent);
        Assert.Equal(8, sender.RepairSymbolsSent);
    }

    [Fact]
    public void Only_settled_feedback_biases_loss_estimate_and_triggers_harq()
    {
        QuicFecOptions options = Options(maxBlockK: 8);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 8, 96, 64);
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 40, _ => { }, _ => { }, initialLossProbability: 0.0);
        sender.Write(new byte[8 * 64], 0);
        Assert.Equal(0, sender.RepairSymbolsSent);
        Assert.Equal(0.0, sender.LossEstimate);

        // Partial in-flight snapshot: only four of eight DATA symbols have arrived yet.
        ulong partial = (1UL << 4) - 1;
        sender.OnControlFrame(Report(0, partial, 0), 20);
        sender.OnControlFrame(Report(0, partial, 0), 69);
        Assert.Equal(0.0, sender.LossEstimate);
        Assert.Equal(0, sender.HarqRounds);
        Assert.Equal(0, sender.RepairSymbolsSent);

        // At settled instant 70 ms, six direct DATA symbols arrived and two are really lost.
        ulong sixArrived = (1UL << 6) - 1;
        sender.OnControlFrame(Report(0, sixArrived, 0), 70);
        Assert.True(sender.LossEstimate > 2.0 / 8.0);
        Assert.True(sender.LossEstimate <= FecLossEstimator.MaxEstimate);
        Assert.Equal(1, sender.HarqRounds);
        Assert.Equal(2, sender.HarqRepairSymbolsSent);
        Assert.Equal(2, sender.RepairSymbolsSent);
        Assert.Equal(2, sender.MaxParitySentPerBlock);
    }

    [Fact]
    public void Direct_retransmission_is_deferred_until_an_in_flight_harq_round_can_be_observed()
    {
        QuicFecOptions options = Options(maxBlockK: 8, direct: true);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 8, 96, 64);
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 40, _ => { }, _ => { }, initialLossProbability: 0.05);
        sender.Write(new byte[8 * 64], 0);
        Assert.Equal(0, sender.DirectRetransmits);
        ulong full = (1UL << 8) - 1;
        ulong oneMissing = full & ~(1UL << 3);

        // First HARQ round at 70 ms; its feedback gate is 70 + 40 + 20 + 10 = 140 ms.
        sender.OnControlFrame(Report(0, oneMissing, 0), 70);
        Assert.Equal(1, sender.HarqRounds);
        Assert.Equal(1, sender.HarqRepairSymbolsSent);
        // Direct retry deadline is max(close + 160, last HARQ + 70) = 160 ms.
        sender.Tick(159);
        Assert.Equal(0, sender.DirectRetransmits);

        // A fresh round at 140 ms defers direct retransmission to 210 ms.
        sender.OnControlFrame(Report(0, oneMissing, 0), 140);
        Assert.Equal(2, sender.HarqRounds);
        Assert.Equal(2, sender.HarqRepairSymbolsSent);
        sender.Tick(160);
        sender.Tick(209);
        Assert.Equal(0, sender.DirectRetransmits);
        sender.Tick(210);
        Assert.Equal(1, sender.DirectRetransmits);
        Assert.Equal(1, sender.DirectRetransmitRounds);
        Assert.False(sender.IsAborted);
    }

    [Fact]
    public void Single_symbol_block_gets_bounded_harq_reserve_after_initial_parity()
    {
        QuicFecOptions options = Options(maxBlockK: 8);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 8, 96, 64);
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 40, _ => { }, _ => { }, initialLossProbability: 0.05);
        sender.Write([1, 2, 3, 4, 5], 0);
        sender.Tick(10);
        Assert.Equal(1L, sender.InitialRepairSymbolsSent);
        Assert.Equal(1L, sender.RepairSymbolsSent);
        Assert.Equal(0L, sender.HarqRounds);

        // k=1 settled instant is 10 + 40 + 20 + 10 = 80 ms; each HARQ round is gated by 70 ms.
        for (int round = 0; round < 10; round++)
        {
            long now = 80 + 70 * round;
            sender.OnControlFrame(new FecReportFrame(0, 0, 40, [new FecReportEntry(0, 0, 0)]), now);
        }
        // The small-block reserve raises the k=1 ratio budget from 1 to min(8, 255-1)=8 total rows.
        Assert.Equal(8, sender.MaxParitySentPerBlock);
        Assert.Equal(8L, sender.RepairSymbolsSent);
        Assert.Equal(7L, sender.HarqRepairSymbolsSent);
        Assert.Equal(7L, sender.HarqRounds);
        Assert.Equal(0L, sender.DirectRetransmits);
        Assert.False(sender.IsAborted);
    }

    [Fact]
    public void Direct_retransmit_waits_for_settled_feedback_at_high_srt()
    {
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 8, 96, 64);
        QuicFecOptions options = Options(maxBlockK: 8, harq: false, direct: true);
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 6000, _ => { }, _ => { }, initialLossProbability: 0.0);
        sender.Write(new byte[8 * 64], 0);
        // SRT 6000: feedbackRoundTrip = 6000 + 20 + 10 = 6030 ms, while the clamp(4*SRT,150,2000)
        // direct value is only 2000 ms. Direct retry must wait for the settled instant AND for
        // a settled REPORT entry to supply the missing-symbol mask.
        Assert.Equal(0, sender.GetDueDirectRetransmitCount(2000));
        Assert.Equal(0, sender.GetDueDirectRetransmitCount(6029));
        sender.Tick(2000);
        sender.Tick(6029);
        Assert.Equal(0, sender.DirectRetransmits);
        Assert.Equal(0, sender.GetDueDirectRetransmitCount(6030));
        sender.Tick(6030);
        Assert.Equal(0, sender.DirectRetransmits);
        ulong oneMissingAtHighSrt = ((1UL << 8) - 1) & ~(1UL << 3);
        sender.OnControlFrame(Report(0, oneMissingAtHighSrt, 0), 6030);
        Assert.Equal(1, sender.GetDueDirectRetransmitCount(6030));
        sender.Tick(6030);
        Assert.Equal(1, sender.DirectRetransmits);
        Assert.Equal(1, sender.DirectRetransmitRounds);
        Assert.False(sender.IsAborted);

        // A cumulative-progress reset must not pull a block's direct retry in front of its
        // in-flight HARQ feedback gate either. Two k=8 blocks close at 0; the settled report
        // advances cumBlockId past block 0 and triggers HARQ for incomplete block 1.
        QuicFecOptions harqOptions = Options(maxBlockK: 8, direct: true);
        var harqSender = new CodedDatagramSender(8, harqOptions, negotiated, 64, 6000, _ => { }, _ => { }, initialLossProbability: 0.05);
        harqSender.Write(new byte[16 * 64], 0);
        ulong oneMissing = ((1UL << 8) - 1) & ~(1UL << 3);
        harqSender.OnControlFrame(new FecReportFrame(0, 1, 6000, [new FecReportEntry(1, oneMissing, 0)]), 6030);
        Assert.Equal(1L, harqSender.HarqRounds);
        Assert.Equal(0L, harqSender.DirectRetransmits);
        harqSender.Tick(8030);
        harqSender.Tick(12059);
        Assert.Equal(0L, harqSender.DirectRetransmits);
        harqSender.Tick(12060);
        Assert.Equal(1L, harqSender.DirectRetransmits);
        Assert.Equal(1L, harqSender.DirectRetransmitRounds);
        Assert.False(harqSender.IsAborted);
    }

    [Fact]
    public void No_direct_retransmit_before_a_settled_report_supplies_the_missing_mask()
    {
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 8, 96, 64);
        QuicFecOptions options = Options(maxBlockK: 8, harq: false, direct: true);
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 0, _ => { }, _ => { }, initialLossProbability: 0.0);
        byte[] payload = new byte[8 * 64];
        new Random(17).NextBytes(payload);
        sender.Write(payload, 0);
        // SRT 0 => feedbackRoundTrip = max(20, 0+20+10) = 30 ms; direct deadline = max(150, 30) = 150 ms.
        // Without settled feedback the block has no retransmit mask and must never blind-resend all 8 symbols.
        Assert.Equal(0, sender.GetDueDirectRetransmitCount(150));
        sender.Tick(149);
        sender.Tick(150);
        Assert.Equal(0, sender.DirectRetransmits);
        Assert.Equal(0, sender.DirectRetransmitRounds);

        // A settled entry reports exactly one missing symbol. Only that symbol is retried.
        ulong oneMissing = ((1UL << 8) - 1) & ~(1UL << 3);
        sender.OnControlFrame(Report(0, oneMissing, 0), 160);
        Assert.Equal(1, sender.GetDueDirectRetransmitCount(160));
        sender.Tick(160);
        Assert.Equal(1, sender.DirectRetransmits);
        Assert.Equal(1, sender.DirectRetransmitRounds);
        Assert.False(sender.IsAborted);

        // A clean block released by cumBlockId/full-mask feedback never enters direct retransmission.
        var clean = new CodedDatagramSender(8, options, negotiated, 64, 0, _ => { }, _ => { }, initialLossProbability: 0.0);
        clean.Write(payload, 0);
        clean.Tick(150);
        Assert.Equal(0, clean.DirectRetransmits);
        clean.OnControlFrame(new FecReportFrame(0, 1, 0, []), 160);
        Assert.Equal(0, clean.UnackedBlockCount);
        Assert.Equal(0, clean.DirectRetransmits);
        clean.Tick(1000);
        Assert.Equal(0, clean.DirectRetransmits);
        Assert.Equal(0, clean.UnackedBlockCount);

        // A settled report with an empty entry list confirms block 0 is still outstanding in
        // its report window. This models a block whose DATA was entirely lost: it has no
        // receiver state/entry, yet must become eligible for all-symbol direct recovery.
        var invisible = new CodedDatagramSender(9, options, negotiated, 64, 0, _ => { }, _ => { }, initialLossProbability: 0.0);
        invisible.Write(payload, 0);
        invisible.Tick(150);
        Assert.Equal(0, invisible.DirectRetransmits);
        invisible.OnControlFrame(new FecReportFrame(0, 0, 0, []), 160);
        Assert.Equal(8, invisible.GetDueDirectRetransmitCount(160));
        invisible.Tick(160);
        Assert.Equal(8, invisible.DirectRetransmits);
        Assert.Equal(1, invisible.DirectRetransmitRounds);
        Assert.False(invisible.IsAborted);
    }
}
