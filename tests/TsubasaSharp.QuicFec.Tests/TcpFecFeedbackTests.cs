namespace TsubasaSharp.QuicFec.Tests;

public sealed class TcpFecFeedbackTests
{
    private static readonly FecCapabilities Negotiated = new(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 64, 96, 1400);

    private static QuicFecOptions Options(int maxBlockK = 64, int maxParityR = 96, int symbolBytes = 1400, int reportIntervalMs = 20, bool direct = true)
        => new()
        {
            Enabled = true, TcpFec = true, UdpFec = false,
            MaxBlockK = (byte)maxBlockK, MaxParityR = (byte)maxParityR, MaxSymbolBytes = (ushort)symbolBytes,
            BlockFlushMs = 10, TargetResidual = 0.002, MaxOverheadRatio = 1.25,
            ReportIntervalMs = reportIntervalMs, HarqEnabled = true, DirectRetransmitEnabled = direct,
            FlowWindowBytes = 32 * 1024 * 1024, ConnectionWindowBytes = 64 * 1024 * 1024, MaxBlocksAhead = 512,
        };

    private sealed class FeedbackSim
    {
        private readonly List<(long Due, byte[] Datagram)> _datagrams = new();
        private readonly List<(long Due, FecControlFrame Frame)> _senderControl = new();
        private readonly List<(long Due, FecControlFrame Frame)> _receiverControl = new();
        private readonly Random _dataRandom;
        private readonly Random _senderControlRandom;
        private readonly Random _receiverControlRandom;
        private readonly MemoryStream _received = new();
        private readonly double _dataLoss;
        private readonly double _controlLoss;
        private readonly int _oneWayMs;
        private readonly int _retransmitMs;
        private readonly Dictionary<uint, int> _maxParityPerBlock = new();
        private readonly Func<FecDatagramHeader, bool>? _dropPredicate;

        public FeedbackSim(QuicFecOptions options, int symbolBytes, int rttMs, int seed, double dataLoss, double controlLoss, int retransmitMs, double initialLoss = 0.0, Func<FecDatagramHeader, bool>? dropPredicate = null)
        {
            Options = options;
            SymbolBytes = symbolBytes;
            SrtMs = rttMs;
            _dataRandom = new Random(seed);
            _senderControlRandom = new Random(seed + 101);
            _receiverControlRandom = new Random(seed + 202);
            _dataLoss = dataLoss;
            _controlLoss = controlLoss;
            _oneWayMs = Math.Max(1, rttMs / 2);
            _retransmitMs = retransmitMs;
            _dropPredicate = dropPredicate;
            Receiver = new CodedDatagramReceiver(7, options, Negotiated, rttMs,
                data => { _received.Write(data); return true; },
                () => Eof = true,
                SendReceiverControl,
                new FecReceiveCredit(options.ConnectionWindowBytes));
            Sender = new CodedDatagramSender(7, options, Negotiated, symbolBytes, rttMs, SendDatagram, SendSenderControl, initialLoss);
        }

        public QuicFecOptions Options { get; }
        public int SymbolBytes { get; }
        public int SrtMs { get; }
        public CodedDatagramSender Sender { get; }
        public CodedDatagramReceiver Receiver { get; }
        public long Now { get; private set; }
        public bool Eof { get; private set; }
        public long DatagramsSent { get; private set; }
        public long DatagramsDropped { get; private set; }
        public long WireBytes { get; private set; }
        public long ControlFramesSent { get; private set; }
        public long InitialParityPlanned { get; private set; }
        public long BlocksPlanned { get; private set; }
        public long ReportFramesSent { get; private set; }
        public long ReportEntriesSent { get; private set; }
        public long CompletedRawEntriesSent { get; private set; }
        public int MaxParityObserved { get; private set; }
        public byte[] Received => _received.ToArray();

        private void SendDatagram(ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            WireBytes += copy.Length;
            DatagramsSent++;
            bool decoded = FecDatagramCodec.TryDecode(copy, out FecDatagramHeader header, out _);
            if (decoded && _dropPredicate is not null && _dropPredicate(header)) { DatagramsDropped++; return; }
            if (_dataLoss > 0 && _dataRandom.NextDouble() < _dataLoss) { DatagramsDropped++; return; }
            if (decoded)
            {
                int parity = header.Type == FecDatagramType.Repair ? header.ParitySeq + 1 : 0;
                if (!_maxParityPerBlock.TryGetValue(header.BlockId, out int old) || parity > old) _maxParityPerBlock[header.BlockId] = parity;
                if (parity > MaxParityObserved) MaxParityObserved = parity;
            }
            _datagrams.Add((Now + _oneWayMs, copy));
        }

        private void SendSenderControl(FecControlFrame frame)
        {
            ControlFramesSent++;
            if (frame is FecBlockFrame block) { InitialParityPlanned += block.ParityPlanned; BlocksPlanned++; }
            _senderControl.Add((Now + _oneWayMs, frame));
        }

        private void SendReceiverControl(FecControlFrame frame)
        {
            ControlFramesSent++;
            if (frame is FecReportV2Frame report)
            {
                ReportFramesSent++;
                ReportEntriesSent += report.Entries.Length;
                CompletedRawEntriesSent += report.CompletedEntries.Length;
            }
            _receiverControl.Add((Now + _oneWayMs, frame));
        }

        private bool TryDeliverControlHead(List<(long Due, FecControlFrame Frame)> queue, Random random, bool toReceiver)
        {
            if (queue.Count == 0 || queue[0].Due > Now) return false;
            if (_controlLoss > 0 && random.NextDouble() < _controlLoss)
            {
                queue[0] = (Now + _retransmitMs, queue[0].Frame);
                return false;
            }
            FecControlFrame frame = queue[0].Frame;
            queue.RemoveAt(0);
            if (toReceiver) Receiver.OnControlFrame(frame, Now);
            else Sender.OnControlFrame(frame, Now);
            return true;
        }

        public void Advance(int stepMs = 1)
        {
            Now += stepMs;
            while (true)
            {
                int datagramIndex = _datagrams.FindIndex(item => item.Due <= Now);
                if (datagramIndex >= 0)
                {
                    byte[] datagram = _datagrams[datagramIndex].Datagram;
                    _datagrams.RemoveAt(datagramIndex);
                    Receiver.OnDatagram(datagram, Now);
                    continue;
                }
                if (TryDeliverControlHead(_senderControl, _senderControlRandom, toReceiver: true)) continue;
                if (TryDeliverControlHead(_receiverControl, _receiverControlRandom, toReceiver: false)) continue;
                break;
            }
            Sender.Tick(Now);
            Receiver.Tick(Now);
        }
    }

    private static (FeedbackSim Sim, byte[] Payload) RunScenario(double loss, int rttMs, double controlLoss, int blocks = 160, int intervalMs = 10, double initialLoss = 0.0)
    {
        var options = Options();
        var sim = new FeedbackSim(options, symbolBytes: 1400, rttMs, seed: 20261231, loss, controlLoss, retransmitMs: rttMs, initialLoss);
        int blockBytes = 64 * 1400;
        byte[] payload = new byte[blocks * blockBytes];
        new Random(99).NextBytes(payload);
        int chunk = blockBytes / intervalMs;
        for (int b = 0; b < blocks; b++)
        {
            for (int t = 0; t < intervalMs; t++)
            {
                sim.Sender.Write(payload.AsSpan(b * blockBytes + t * chunk, chunk), sim.Now);
                sim.Advance(1);
            }
        }
        sim.Sender.CompleteWrite(sim.Now);
        long limit = sim.Now + 12000;
        while (sim.Now < limit && !(sim.Eof && sim.Sender.UnackedBlockCount == 0)) sim.Advance(1);
        return (sim, payload);
    }

    [Theory]
    [InlineData(0.0, 120, 0.0, 12, 30, 60)]
    [InlineData(0.05, 60, 0.0, 16, 35, 60)]
    [InlineData(0.05, 120, 0.0, 16, 35, 60)]
    [InlineData(0.05, 120, 0.05, 24, 50, 40)]
    [InlineData(0.05, 230, 0.0, 16, 35, 60)]
    [InlineData(0.10, 230, 0.05, 42, 80, 30)]
    public void Feedback_converges_unbiased_and_recovers_across_loss_rtt_and_control_loss(double loss, int rttMs, double controlLoss, int maxAveragePlanned, int maxParityCap, int minSamples)
    {
        var (sim, payload) = RunScenario(loss, rttMs, controlLoss);
        double wireOverApp = (double)sim.WireBytes / payload.Length;
        double averagePlanned = (double)sim.InitialParityPlanned / Math.Max(1, sim.BlocksPlanned);
        string diag = $"loss={loss} rtt={rttMs} controlLoss={controlLoss} elapsed={sim.Now} delivered={sim.Received.Length} eof={sim.Eof} aborted={sim.Sender.IsAborted} unacked={sim.Sender.UnackedBlockCount} blocks={sim.BlocksPlanned} avgPlanned={averagePlanned:F2} initialPlanned={sim.InitialParityPlanned} initialSent={sim.Sender.InitialRepairSymbolsSent} harqExtra={sim.Sender.HarqRepairSymbolsSent} harqRounds={sim.Sender.HarqRounds} data={sim.Sender.DataSymbolsSent} repair={sim.Sender.RepairSymbolsSent} directRounds={sim.Sender.DirectRetransmitRounds} exhaustion={sim.Sender.RetransmitExhaustionAborts} maxParity={sim.Sender.MaxParitySentPerBlock} observedMax={sim.MaxParityObserved} estimate={sim.Sender.LossEstimate:F4} lastLoss={sim.Sender.LastObservedLoss:F4} lastLost={sim.Sender.LastObservedLost}/{sim.Sender.LastObservedTotal} samples={sim.Sender.LossSamplesObserved} window={sim.Sender.LossWindowLost}/{sim.Sender.LossWindowTotal} burst={sim.Sender.LossBurstGuard:F3} freshReports={sim.Sender.FreshReportsAccepted} staleReports={sim.Sender.StaleReportsRejected} lastReportAge={sim.Sender.LastReportAgeMs} reports={sim.ReportFramesSent} entries={sim.ReportEntriesSent} rawEntries={sim.CompletedRawEntriesSent} control={sim.ControlFramesSent} dataDropped={sim.DatagramsDropped} wireOverApp={wireOverApp:F3} targetMisses={sim.Sender.TargetMisses}";
        Assert.True(payload.AsSpan().SequenceEqual(sim.Received), diag);
        Assert.True(sim.Eof, diag);
        Assert.False(sim.Sender.IsAborted, diag);
        Assert.Equal(0, sim.Sender.UnackedBlockCount);
        Assert.Equal(0L, sim.Receiver.MalformedDrops);
        Assert.False(sim.Receiver.ProtocolViolation);
        Assert.True(averagePlanned <= maxAveragePlanned, diag);
        Assert.True(sim.Sender.MaxParitySentPerBlock <= maxParityCap, diag);
        Assert.Equal(sim.Sender.MaxParitySentPerBlock, sim.MaxParityObserved);
        Assert.True(sim.Sender.LossSamplesObserved >= minSamples, diag);
        Assert.True(sim.Sender.LossEstimate >= loss * 0.5 && sim.Sender.LossEstimate <= Math.Min(0.35, loss * 3.0 + 0.05), diag);
        if (controlLoss == 0) Assert.Equal(0L, sim.Sender.StaleReportsRejected);
    }

    [Fact]
    public void Lost_last_data_symbol_recovered_by_parity_with_unknown_length_is_retransmitted_without_fin()
    {
        // The last DATA symbol carries the only copy of its length. Parity can reconstruct its
        // bytes before FIN/higher-block knowledge exists, but the receiver must keep reporting
        // that symbol as missing so the sender retains the block and directly resends DATA.
        // Otherwise the sender sees missingCount==0, drops the unacked block, and both sides
        // wait forever: the receiver for a length, the sender for a K=15 partial echo.
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 8, symbolBytes: 64, reportIntervalMs: 20, direct: true);
        bool dropped = false;
        var sim = new FeedbackSim(options, symbolBytes: 64, rttMs: 120, seed: 7, dataLoss: 0.0, controlLoss: 0.0,
            retransmitMs: 120, initialLoss: 0.05, dropPredicate: header =>
            {
                if (dropped || header.Mode != FecDatagramMode.Tcp || header.Type != FecDatagramType.Data
                    || header.BlockId != 0 || header.SymbolIndex != 7) return false;
                dropped = true;
                return true;
            });
        byte[] payload = new byte[8 * 64];
        new Random(7).NextBytes(payload);
        sim.Sender.Write(payload, sim.Now);
        while (sim.Now < 1500 && (sim.Received.Length < payload.Length || sim.Sender.UnackedBlockCount != 0)) sim.Advance(1);
        string diag = $"dropped={dropped} elapsed={sim.Now} received={sim.Received.Length}/{payload.Length} completed={sim.Receiver.BlocksCompleted} decoded={sim.Receiver.BlocksDecoded} unacked={sim.Sender.UnackedBlockCount} direct={sim.Sender.DirectRetransmits} directRounds={sim.Sender.DirectRetransmitRounds} report={sim.ReportFramesSent} aborted={sim.Sender.IsAborted}";
        Assert.True(dropped, diag);
        Assert.False(sim.Eof, diag);
        Assert.False(sim.Sender.IsAborted, diag);
        Assert.Equal(payload, sim.Received);
        Assert.Equal(1L, sim.Receiver.BlocksCompleted);
        Assert.True(sim.Sender.DirectRetransmits > 0, diag);
        Assert.Equal(0, sim.Sender.UnackedBlockCount);
    }

    [Fact]
    public void Estimator_ages_burst_guard_and_target_miss_is_explicit()
    {
        var estimator = new FecLossEstimator(0.0);
        for (int i = 0; i < 8; i++) estimator.ObserveBlock(26, 74);
        double armed = estimator.BurstGuard;
        Assert.True(armed > 0.3);
        estimator.Age(2000);
        Assert.True(estimator.BurstGuard < armed * 0.35);
        for (int i = 0; i < 64; i++) estimator.ObserveBlock(0, 74);
        Assert.Equal(0L, estimator.WindowLost);
        Assert.Equal(0.0, estimator.Estimate);

        int infeasible = FecRedundancy.ChooseRepairCount(64, 0.6, 0.002, 96, 1.25, out bool infeasibleMet);
        Assert.Equal(80, infeasible);
        Assert.False(infeasibleMet);
        int feasible = FecRedundancy.ChooseRepairCount(64, 0.05, 0.002, 96, 1.25, out bool feasibleMet);
        Assert.True(feasibleMet);
        Assert.InRange(feasible, 1, 15);

        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, Options(direct: false), Negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.6);
        sender.Write(new byte[64 * 64], 0);
        Assert.False(sender.LastPlannedTargetMet);
        Assert.Equal(1L, sender.TargetMisses);
        Assert.Equal(80, sender.LastPlannedParity);
    }

    [Fact]
    public void Stale_reports_are_rejected_by_echo_age_while_fresh_reports_trigger_harq()
    {
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, Options(direct: false), Negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.05);
        sender.Write(new byte[64 * 64], 0);
        FecSyncFrame firstSync = controls.OfType<FecSyncFrame>().First();
        FecReportV2Entry[] missing = [new FecReportV2Entry(0, 0, 10, 0, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, firstSync.SentAtMs, missing, []), 160);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(1L, sender.LiveEntrySamples);
        long repairsAfterFirst = sender.RepairSymbolsSent;
        // A report carrying the same old SYNC echo arriving after an extra HOL delay is stale.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, firstSync.SentAtMs, missing, []), 300);
        Assert.Equal(1L, sender.StaleReportsRejected);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.Equal(repairsAfterFirst, sender.RepairSymbolsSent);
        Assert.Equal(0L, sender.LossSamplesObserved);
        sender.Tick(300);
        FecSyncFrame latestSync = controls.OfType<FecSyncFrame>().Last();
        Assert.True(latestSync.SentAtMs != firstSync.SentAtMs);
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, latestSync.SentAtMs, missing, []), 320);
        Assert.Equal(2L, sender.HarqRounds);
        Assert.True(sender.FreshReportsAccepted >= 2);
        Assert.Equal(0L, sender.LossSamplesObserved);
    }

    [Fact]
    public void Dynamic_rtt_recomputes_settlement_and_direct_deadlines()
    {
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, Options(direct: false), Negotiated, 64, 60, _ => { }, controls.Add, initialLossProbability: 0.05);
        Assert.Equal(90L, sender.FeedbackRoundTripMs);
        Assert.Equal(240L, sender.DirectRetransmitAfterMs);
        sender.Write(new byte[64 * 64], 0);
        sender.UpdateRttMs(300);
        Assert.Equal(330L, sender.FeedbackRoundTripMs);
        Assert.Equal(1200L, sender.DirectRetransmitAfterMs);
        FecReportV2Entry[] missing = [new FecReportV2Entry(0, 0, 10, 0, 0)];
        FecSyncFrame sync = controls.OfType<FecSyncFrame>().Last();
        // Fresh by echo age but still before the newly enlarged settlement gate: no HARQ.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 300, sync.SentAtMs, missing, []), 200);
        Assert.Equal(0L, sender.HarqRounds);
        sender.Tick(340);
        FecSyncFrame current = controls.OfType<FecSyncFrame>().Last();
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 300, current.SentAtMs, missing, []), 340);
        Assert.Equal(1L, sender.HarqRounds);
    }

    [Fact]
    public void Early_report_snapshot_with_fresh_echo_age_is_ignored_for_its_block_until_a_post_close_sync()
    {
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, Options(direct: false), Negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.05);
        sender.Write(new byte[64 * 64 - 1], 140);
        sender.Tick(140);
        FecSyncFrame earlySync = controls.OfType<FecSyncFrame>().Single();
        sender.Write(new byte[1], 160);
        FecSyncFrame postCloseSync = controls.OfType<FecSyncFrame>().Last();
        Assert.NotEqual(earlySync.SentAtMs, postCloseSync.SentAtMs);
        FecReportV2Entry[] missing = [new FecReportV2Entry(0, 0, 10, 0, 0)];
        // Echo is fresh by age at t=315 and the block is settled, but this SYNC predates its close.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, earlySync.SentAtMs, missing, []), 315);
        Assert.Equal(0L, sender.HarqRounds);
        Assert.Equal(0L, sender.LossSamplesObserved);
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, postCloseSync.SentAtMs, missing, []), 320);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.Equal(0L, sender.LossSamplesObserved);
    }

    [Fact]
    public void Absence_inference_recovers_an_unobserved_cursor_block_and_still_tracks_later_progress()
    {
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, Options(direct: false), Negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.0);
        sender.Write(new byte[2 * 64 * 64], 0);
        FecSyncFrame sync = controls.OfType<FecSyncFrame>().Last();
        // A fresh SYNC reply with an empty live list proves the receiver's cursor is still at
        // block 0; the absent cursor block must enter HARQ even though no later block exists.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, sync.SentAtMs, [], []), 160);
        Assert.Equal(1L, sender.AbsenceSamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.True(sender.HarqRepairSymbolsSent > 0);
        FecReportV2Entry[] later = [new FecReportV2Entry(1, ulong.MaxValue, 0, 64, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, sync.SentAtMs, later, []), 160);
        Assert.Equal(1L, sender.AbsenceSamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.CompletedEntrySamples);
    }

    [Fact]
    public void Lost_final_block_is_recovered_from_cursor_reports_while_waiting_for_fin()
    {
        var options = Options(maxBlockK: 16, symbolBytes: 1400);
        const int blockBytes = 16 * 1400;
        byte[] payload = new byte[2 * blockBytes];
        new Random(4242).NextBytes(payload);
        var sim = new FeedbackSim(options, symbolBytes: 1400, rttMs: 120, seed: 20261231,
            dataLoss: 0.0, controlLoss: 0.0, retransmitMs: 120,
            dropPredicate: header => header.BlockId == 1 && header.Type == FecDatagramType.Data);
        sim.Sender.Write(payload, 0);
        // No FIN yet: the final block is absent from every live list (it was never retained).
        // Sender SYNCs must still elicit empty cursor reports and drive absence HARQ before FIN.
        for (int i = 0; i < 1000 && sim.Sender.HarqRounds == 0; i++) sim.Advance(1);
        Assert.True(sim.Sender.HarqRounds > 0, "No cursor absence HARQ was triggered while waiting for FIN.");
        Assert.False(sim.Eof);
        sim.Sender.CompleteWrite(sim.Now);
        for (int i = 0; i < 2000 && !(sim.Eof && sim.Sender.UnackedBlockCount == 0); i++) sim.Advance(1);
        string diag = $"eof={sim.Eof} unacked={sim.Sender.UnackedBlockCount} received={sim.Received.Length} dropped={sim.DatagramsDropped} harq={sim.Sender.HarqRounds} absence={sim.Sender.AbsenceSamples} syncs={sim.Receiver.SyncFramesReceived} reports={sim.ReportFramesSent}";
        Assert.True(payload.AsSpan().SequenceEqual(sim.Received), diag);
        Assert.True(sim.Eof, diag);
        Assert.Equal(0, sim.Sender.UnackedBlockCount);
        Assert.True(sim.DatagramsDropped > 0, diag);
        Assert.True(sim.Sender.HarqRounds > 0, diag);
        Assert.True(sim.Sender.LiveEntrySamples > 0 || sim.Sender.AbsenceSamples > 0, diag);
        Assert.True(sim.ReportEntriesSent > 0, diag);
        Assert.True(sim.Sender.HarqRepairSymbolsSent >= 16, diag);
    }

    [Fact]
    public void Echo_zero_report_only_releases_credit_and_never_samples_or_triggers_harq()
    {
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, Options(direct: false), Negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.05);
        sender.Write(new byte[64 * 64], 0);
        FecSyncFrame sync = Assert.Single(controls.OfType<FecSyncFrame>());
        Assert.NotEqual(0u, sync.SentAtMs);
        long initialRepairs = sender.RepairSymbolsSent;
        FecReportV2Entry[] missing = [new FecReportV2Entry(0, 0, 0, 0, 0)];
        FecRawBlockReport[] raw = [new FecRawBlockReport(0, 0, 0)];
        // Echo-less report arriving long after close: only credit/cumulative release is allowed.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, 0, missing, raw), 1000);
        Assert.Equal(0L, sender.FreshReportsAccepted);
        Assert.Equal(0L, sender.StaleReportsRejected);
        Assert.Equal(1L, sender.EchoLessReportsRejected);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.HarqRounds);
        Assert.Equal(initialRepairs, sender.RepairSymbolsSent);

        // A fresh nonzero echo at the settled instant is actionable.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, sync.SentAtMs, missing, raw), 150);
        Assert.Equal(1L, sender.FreshReportsAccepted);
        Assert.Equal(0L, sender.StaleReportsRejected);
        Assert.Equal(1L, sender.EchoLessReportsRejected);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.True(sender.HarqRepairSymbolsSent > 0);
    }

    [Fact]
    public void Pre_close_tick_sync_cannot_authorize_an_early_snapshot_at_settled_time()
    {
        var controls = new List<FecControlFrame>();
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec, 8, 96, 64);
        var sender = new CodedDatagramSender(7, Options(maxBlockK: 8, direct: false), negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.05);
        sender.Write(new byte[2 * 64], 100);
        sender.Tick(100);
        FecSyncFrame earlySync = Assert.Single(controls.OfType<FecSyncFrame>());
        // The remaining six symbols close a k=8 block in the same millisecond as the pre-close SYNC.
        sender.Write(new byte[6 * 64], 100);
        Assert.Equal(1, sender.UnackedBlockCount);
        FecReportV2Entry[] partial = [new FecReportV2Entry(0, 3, 0, 2, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, earlySync.SentAtMs, partial, []), 260);
        Assert.Equal(1L, sender.FreshReportsAccepted);
        Assert.Equal(0L, sender.StaleReportsRejected);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.HarqRounds);
    }

    [Fact]
    public void Estimator_clears_wilson_window_and_decays_guard_after_observation_gap()
    {
        var estimator = new FecLossEstimator(0.0);
        for (int i = 0; i < 8; i++) estimator.ObserveBlock(26, 74);
        double armed = estimator.Estimate;
        Assert.True(armed > 0.3);
        Assert.True(estimator.WindowLost > 0);
        estimator.Age(2000);
        Assert.Equal(0L, estimator.WindowLost);
        Assert.Equal(0L, estimator.WindowTotal);
        Assert.False(estimator.HasSample);
        Assert.True(estimator.Estimate < armed * 0.5);
        estimator.Age(3_600_000);
        Assert.Equal(0.0, estimator.Estimate);
        Assert.Equal(0.0, estimator.BurstGuard);
        estimator.ObserveBlock(0, 74);
        Assert.True(estimator.HasSample);
        Assert.Equal(0.0, estimator.Estimate);
    }

    [Fact]
    public void Settling_shadow_samples_prunes_the_shadow_order_queue()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 0, symbolBytes: 64, direct: false);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 0, 64);
        var datagrams = new List<byte[]>();
        var controls = new List<FecControlFrame>();
        var reports = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 120, span => datagrams.Add(span.ToArray()), controls.Add);
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 120, _ => true, null, reports.Add, new FecReceiveCredit(options.ConnectionWindowBytes));
        sender.Write(new byte[300 * 8 * 64], 0);
        foreach (FecControlFrame control in controls) receiver.OnControlFrame(control, 0);
        foreach (byte[] datagram in datagrams) receiver.OnDatagram(datagram, 0);
        Assert.Equal(300L, receiver.BlocksCompleted);
        receiver.Tick(500);
        Assert.Equal(0, receiver.PendingShadowSampleCount);
        Assert.Equal(0, receiver.PendingShadowOrderCount);
        Assert.Equal(0, receiver.ReadyRawSampleCount);
    }

    [Fact]
    public void Eof_drains_more_than_64_raw_samples_across_bounded_reports()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 0, symbolBytes: 64, direct: false);
        options.BlockFlushMs = 1;
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 0, 64);
        var datagrams = new List<byte[]>();
        var controls = new List<FecControlFrame>();
        var reports = new List<FecReportV2Frame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 120, span => datagrams.Add(span.ToArray()), controls.Add);
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 120, _ => true, null, frame => reports.Add(Assert.IsType<FecReportV2Frame>(frame)), new FecReceiveCredit(options.ConnectionWindowBytes));
        for (int i = 0; i < 70; i++)
        {
            sender.Write(new byte[64], i);
            sender.Tick(i + 1);
        }
        sender.CompleteWrite(70);
        foreach (FecControlFrame control in controls) receiver.OnControlFrame(control, 70);
        foreach (byte[] datagram in datagrams) receiver.OnDatagram(datagram, 70);
        Assert.True(receiver.EndOfStreamDelivered);
        receiver.Tick(1000);
        var ids = reports.SelectMany(report => report.CompletedEntries).Select(entry => entry.BlockId).ToList();
        Assert.Equal(70, ids.Count);
        Assert.Equal(70, ids.Distinct().Count());
        Assert.True(reports.Count >= 2);
        Assert.Equal(0, receiver.ReadyRawSampleCount);
        Assert.Equal(0, receiver.PendingShadowSampleCount);
        Assert.Equal(0, receiver.PendingShadowOrderCount);
        Assert.False(receiver.FinalReportPending);
    }

    [Fact]
    public void Deferred_repairs_encode_outside_the_sender_and_sync_follows_completion()
    {
        QuicFecOptions options = Options(symbolBytes: 64, direct: false);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 64, 96, 1400);
        var wire = new List<byte[]>();
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 120, span => wire.Add(span.ToArray()), controls.Add, initialLossProbability: 0.05, deferRepairEncoding: true);
        sender.SendInitialSync(1);
        FecSyncFrame initialSync = Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Write(new byte[64 * 64], 25);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        Assert.True(block.ParityPlanned > 0);
        Assert.DoesNotContain(wire, datagram => FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _) && header.Type == FecDatagramType.Repair);
        Assert.Single(controls.OfType<FecSyncFrame>());
        FecRepairJob[] jobs = sender.TakeDeferredRepairs();
        Assert.Equal(block.ParityPlanned, jobs.Length);
        Assert.Equal(0L, sender.RepairSymbolsSent);
        var encoded = new List<byte[]>();
        Span<byte> buffer = stackalloc byte[QuicFecProtocol.DatagramHeaderLength + 64];
        foreach (FecRepairJob job in jobs)
        {
            int length = job.Encode(buffer);
            Assert.Equal(job.EncodedLength, length);
            encoded.Add(buffer[..length].ToArray());
        }
        sender.CompleteDeferredRepairs(30, jobs.Length);
        Assert.Equal(block.ParityPlanned, sender.RepairSymbolsSent);
        // DATA and repair datagrams have only been enqueued, not started. SYNC must wait
        // for every emitted initial symbol, including the deferred repair rows.
        Assert.Single(controls.OfType<FecSyncFrame>());
        for (int symbol = 0; symbol < 64; symbol++) sender.MarkDataOutputStarted(0, (ushort)symbol, 31);
        Assert.Single(controls.OfType<FecSyncFrame>());
        foreach (FecRepairJob job in jobs) sender.MarkRepairOutputStarted(job.BlockId, job.K, job.ParitySeq, 32);
        FecSyncFrame post = controls.OfType<FecSyncFrame>().Last();
        Assert.NotEqual(initialSync.SentAtMs, post.SentAtMs);
        Assert.True(controls.IndexOf(block) < controls.IndexOf(post));
        foreach (byte[] datagram in encoded)
        {
            Assert.True(FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _));
            Assert.Equal(FecDatagramType.Repair, header.Type);
            Assert.Equal(0u, header.BlockId);
        }
    }

    [Fact]
    public void Feedback_and_raw_samples_wait_for_initial_outputs_to_start_and_authoritative_raw_replaces_live()
    {
        var controls = new List<FecControlFrame>();
        var wire = new List<byte[]>();
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 96, 64);
        var sender = new CodedDatagramSender(7, Options(maxBlockK: 8, symbolBytes: 64, direct: false), negotiated, 64, 120,
            span => wire.Add(span.ToArray()), controls.Add, initialLossProbability: 0.05, deferRepairEncoding: true);
        sender.SendInitialSync(1);
        FecSyncFrame initialSync = Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Write(new byte[8 * 64], 2);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        Assert.True(block.ParityPlanned > 0);
        Assert.Single(controls.OfType<FecSyncFrame>());
        FecRepairJob[] jobs = sender.TakeDeferredRepairs();
        Assert.Equal(block.ParityPlanned, jobs.Length);
        Span<byte> buffer = stackalloc byte[QuicFecProtocol.DatagramHeaderLength + 64];
        foreach (FecRepairJob job in jobs) Assert.Equal(job.EncodedLength, job.Encode(buffer));
        sender.CompleteDeferredRepairs(10, jobs.Length);
        Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Tick(50);
        Assert.Single(controls.OfType<FecSyncFrame>());

        FecReportV2Entry[] partial = [new FecReportV2Entry(0, 0, 0, 0, 0)];
        FecRawBlockReport[] clean = [new FecRawBlockReport(0, 0xFF, (ushort)block.ParityPlanned)];
        // Even a fabricated-fresh post-close echo cannot trigger HARQ until every emitted initial
        // DATA and parity datagram has started. A raw sample captured before that point is discarded.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, unchecked((uint)(310 + 1)), partial, clean), 320);
        Assert.Equal(0L, sender.HarqRounds);
        Assert.Equal(0L, sender.LiveEntrySamples);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.AbsenceSamples + sender.LiveEntrySamples + sender.HarqRounds);

        for (int symbol = 0; symbol < 7; symbol++) sender.MarkDataOutputStarted(0, (ushort)symbol, 330);
        Assert.Single(controls.OfType<FecSyncFrame>());
        Assert.Equal(0L, sender.CompletedEntrySamples);
        sender.MarkDataOutputStarted(0, 7, 330);
        Assert.Single(controls.OfType<FecSyncFrame>());
        Assert.Equal(0L, sender.CompletedEntrySamples);
        foreach (FecRepairJob job in jobs) sender.MarkRepairOutputStarted(job.BlockId, job.K, job.ParitySeq, 340);
        FecSyncFrame post = Assert.Single(controls.OfType<FecSyncFrame>(), sync => sync.SentAtMs != initialSync.SentAtMs);
        Assert.True(post.SentAtMs != initialSync.SentAtMs);
        Assert.Equal(1L, sender.CompletedRawSamplesProcessed);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0.05, sender.LossEstimate);

        // A raw count captured after the block's initial outputs have all started is accepted.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, post.SentAtMs, [], clean), 360);
        Assert.Equal(1L, sender.CompletedEntrySamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(0, sender.LastObservedLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LastObservedTotal);
        Assert.Equal(0.0, sender.LossEstimate);

        // The preceding fresh report at t=360 had an empty live list with the cursor at block 0,
        // so cursor absence recovery already scheduled one HARQ round after all outputs started.
        Assert.Equal(1L, sender.HarqRounds);
        // The clean raw sample already sampled this block, so the absence recovery path must
        // schedule HARQ without double-counting AbsenceSamples or the estimator observation.
        Assert.Equal(0L, sender.AbsenceSamples);
        FecRepairJob[] recoveryJobs = sender.TakeDeferredRepairs();
        Assert.NotEmpty(recoveryJobs);
        foreach (FecRepairJob job in recoveryJobs) sender.MarkRepairOutputStarted(job.BlockId, job.K, job.ParitySeq, 365);
        sender.CompleteDeferredRepairs(365, recoveryJobs.Length);
        sender.Tick(370);
        FecSyncFrame recoverySync = controls.OfType<FecSyncFrame>().Last();
        Assert.NotEqual(post.SentAtMs, recoverySync.SentAtMs);
        // The partial live list now echoes a SYNC after that HARQ round, so it is sampled; the
        // next HARQ round is still gated by the feedback round trip.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, recoverySync.SentAtMs, partial, []), 410);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.Equal(1L, sender.LiveEntrySamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(0.0, sender.LossEstimate);
    }

    [Fact]
    public void Completed_raw_sample_is_authoritative_after_a_partial_live_sample()
    {
        var controls = new List<FecControlFrame>();
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 96, 64);
        var sender = new CodedDatagramSender(7, Options(maxBlockK: 8, symbolBytes: 64, direct: false), negotiated, 64, 120,
            _ => { }, controls.Add, initialLossProbability: 0.05);
        sender.Write(new byte[8 * 64], 0);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        FecSyncFrame sync = controls.OfType<FecSyncFrame>().Last();
        FecReportV2Entry[] partial = [new FecReportV2Entry(0, 0x3, 0, 2, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, sync.SentAtMs, partial, []), 200);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.Equal(1L, sender.LiveEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0.05, sender.LossEstimate);
        FecRawBlockReport[] clean = [new FecRawBlockReport(0, 0xFF, (ushort)block.ParityPlanned)];
        // A stale report still carries authoritative completed raw counts; stale live/absence/HARQ do not apply.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, sync.SentAtMs, partial, clean), 1000);
        Assert.Equal(1L, sender.CompletedEntrySamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(0, sender.LastObservedLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LastObservedTotal);
        Assert.Equal(0.0, sender.LossEstimate);
        Assert.True(sender.StaleReportsRejected >= 1);
    }

    [Fact]
    public void Raw_sample_captured_before_initial_parity_starts_is_discarded_not_held_and_applied()
    {
        var controls = new List<FecControlFrame>();
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 96, 64);
        var sender = new CodedDatagramSender(7, Options(maxBlockK: 8, symbolBytes: 64, direct: false), negotiated, 64, 120,
            _ => { }, controls.Add, initialLossProbability: 0.05, deferRepairEncoding: true);
        sender.SendInitialSync(1);
        FecSyncFrame initialSync = Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Write(new byte[8 * 64], 2);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        Assert.Equal(3, block.ParityPlanned);
        FecRepairJob[] jobs = sender.TakeDeferredRepairs();
        Assert.Equal(3, jobs.Length);
        Span<byte> buffer = stackalloc byte[QuicFecProtocol.DatagramHeaderLength + 64];
        foreach (FecRepairJob job in jobs) Assert.Equal(job.EncodedLength, job.Encode(buffer));
        sender.CompleteDeferredRepairs(10, jobs.Length);
        sender.Tick(50);
        Assert.Single(controls.OfType<FecSyncFrame>());
        for (int symbol = 0; symbol < 8; symbol++) sender.MarkDataOutputStarted(0, (ushort)symbol, 100);
        // All DATA started, no parity started: SYNC is still held behind the deferred parity rows.
        Assert.Single(controls.OfType<FecSyncFrame>());

        // Probe H: receiver completed the block from DATA and settled raw (8 DATA, 0 parity)
        // before any initial parity started. This must not be held and applied after parity starts.
        FecRawBlockReport[] early = [new FecRawBlockReport(0, 0xFF, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, unchecked((uint)(1100 + 1)), [], early), 1100);
        Assert.Equal(1L, sender.CompletedRawSamplesProcessed);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.LossWindowLost);
        Assert.Equal(0L, sender.LossWindowTotal);
        Assert.Equal(0.05, sender.LossEstimate);

        foreach (FecRepairJob job in jobs) sender.MarkRepairOutputStarted(job.BlockId, job.K, job.ParitySeq, 1200);
        FecSyncFrame post = Assert.Single(controls.OfType<FecSyncFrame>(), sync => sync.SentAtMs != initialSync.SentAtMs);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.LossWindowLost);
        Assert.Equal(0L, sender.LossWindowTotal);
        Assert.Equal(0.05, sender.LossEstimate);

        // A sample captured after every initial output started remains authoritative and clean.
        FecRawBlockReport[] clean = [new FecRawBlockReport(0, 0xFF, (ushort)block.ParityPlanned)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, post.SentAtMs, [], clean), 1250);
        Assert.Equal(2L, sender.CompletedRawSamplesProcessed);
        Assert.Equal(1L, sender.CompletedEntrySamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(0, sender.LastObservedLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LastObservedTotal);
        Assert.Equal(0L, sender.LossWindowLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LossWindowTotal);
        Assert.Equal(0.0, sender.LossEstimate);
    }


    [Fact]
    public void Raw_report_captured_before_start_but_delivered_after_parity_starts_is_rejected_by_echo_epoch()
    {
        var controls = new List<FecControlFrame>();
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 96, 64);
        var sender = new CodedDatagramSender(7, Options(maxBlockK: 8, symbolBytes: 64, direct: false), negotiated, 64, 120,
            _ => { }, controls.Add, initialLossProbability: 0.05, deferRepairEncoding: true);
        sender.SendInitialSync(1);
        FecSyncFrame preStartSync = Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Write(new byte[8 * 64], 2);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        Assert.Equal(3, block.ParityPlanned);
        FecRepairJob[] jobs = sender.TakeDeferredRepairs();
        Span<byte> buffer = stackalloc byte[QuicFecProtocol.DatagramHeaderLength + 64];
        foreach (FecRepairJob job in jobs) Assert.Equal(job.EncodedLength, job.Encode(buffer));
        sender.CompleteDeferredRepairs(10, jobs.Length);
        sender.Tick(21);
        Assert.Single(controls.OfType<FecSyncFrame>());
        for (int symbol = 0; symbol < 8; symbol++) sender.MarkDataOutputStarted(0, (ushort)symbol, 100);
        Assert.Single(controls.OfType<FecSyncFrame>());
        foreach (FecRepairJob job in jobs) sender.MarkRepairOutputStarted(job.BlockId, job.K, job.ParitySeq, 120);
        FecSyncFrame postStartSync = Assert.Single(controls.OfType<FecSyncFrame>(), sync => sync.SentAtMs != preStartSync.SentAtMs);

        // Probe J: the raw report (8 DATA, 0 parity) was captured at the pre-start SYNC, but
        // control HOL/retransmission delays it until after parity has started. The report is
        // still fresh by wall-clock age, yet its echo predates the post-start causal epoch.
        FecRawBlockReport[] early = [new FecRawBlockReport(0, 0xFF, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, preStartSync.SentAtMs, [], early), 125);
        Assert.Equal(1L, sender.CompletedRawSamplesProcessed);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.LossWindowLost);
        Assert.Equal(0L, sender.LossWindowTotal);
        Assert.Equal(0.05, sender.LossEstimate);

        FecRawBlockReport[] clean = [new FecRawBlockReport(0, 0xFF, (ushort)block.ParityPlanned)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, postStartSync.SentAtMs, [], clean), 130);
        Assert.Equal(2L, sender.CompletedRawSamplesProcessed);
        Assert.Equal(1L, sender.CompletedEntrySamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(0, sender.LastObservedLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LastObservedTotal);
        Assert.Equal(0L, sender.LossWindowLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LossWindowTotal);
        Assert.Equal(0.0, sender.LossEstimate);
    }


    [Fact]
    public void Cumulative_release_before_initial_parity_starts_keeps_deferred_sync_until_post_start_epoch()
    {
        var controls = new List<FecControlFrame>();
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 96, 64);
        var sender = new CodedDatagramSender(7, Options(maxBlockK: 8, symbolBytes: 64, direct: false), negotiated, 64, 120,
            _ => { }, controls.Add, initialLossProbability: 0.05, deferRepairEncoding: true);
        sender.SendInitialSync(1);
        FecSyncFrame preStartSync = Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Write(new byte[8 * 64], 2);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        Assert.Equal(3, block.ParityPlanned);
        FecRepairJob[] jobs = sender.TakeDeferredRepairs();
        Span<byte> buffer = stackalloc byte[QuicFecProtocol.DatagramHeaderLength + 64];
        foreach (FecRepairJob job in jobs) Assert.Equal(job.EncodedLength, job.Encode(buffer));
        sender.CompleteDeferredRepairs(10, jobs.Length);
        sender.Tick(21);
        Assert.Single(controls.OfType<FecSyncFrame>());
        for (int symbol = 0; symbol < 8; symbol++) sender.MarkDataOutputStarted(0, (ushort)symbol, 100);
        Assert.Single(controls.OfType<FecSyncFrame>());

        // Probe I: the receiver delivers block0 from DATA and sends CumBlockId=1 plus its
        // pre-parity raw (8 DATA, 0 parity) before any initial parity row has started. The
        // cumulative report removes block0 from _unacked, but its unstarted parity is still
        // locally emitted and must continue to hold the deferred post-close SYNC.
        FecRawBlockReport[] early = [new FecRawBlockReport(0, 0xFF, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 1, 120, preStartSync.SentAtMs, [], early), 110);
        Assert.Equal(0, sender.UnackedBlockCount);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.LossWindowTotal);
        Assert.Equal(0.05, sender.LossEstimate);
        Assert.Single(controls.OfType<FecSyncFrame>());

        for (int j = 0; j < jobs.Length; j++)
        {
            sender.MarkRepairOutputStarted(jobs[j].BlockId, jobs[j].K, jobs[j].ParitySeq, 120);
            if (j < jobs.Length - 1) Assert.Single(controls.OfType<FecSyncFrame>());
        }
        FecSyncFrame postStartSync = Assert.Single(controls.OfType<FecSyncFrame>(), sync => sync.SentAtMs != preStartSync.SentAtMs);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0.05, sender.LossEstimate);

        // A post-start raw count echoing the SYNC emitted after the last parity row started is
        // accepted even though cumulative ACK already removed the block from _unacked.
        FecRawBlockReport[] clean = [new FecRawBlockReport(0, 0xFF, (ushort)block.ParityPlanned)];
        sender.OnControlFrame(new FecReportV2Frame(0, 1, 120, postStartSync.SentAtMs, [], clean), 130);
        Assert.Equal(2L, sender.CompletedRawSamplesProcessed);
        Assert.Equal(1L, sender.CompletedEntrySamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(0, sender.LastObservedLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LastObservedTotal);
        Assert.Equal(0L, sender.LossWindowLost);
        Assert.Equal(8 + block.ParityPlanned, sender.LossWindowTotal);
        Assert.Equal(0.0, sender.LossEstimate);
    }


    [Fact]
    public void Real_receiver_raw_sample_captured_before_post_start_sync_is_not_relabeled_after_sync_arrives()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 96, symbolBytes: 64, direct: false);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 96, 64);
        var datagrams = new List<byte[]>();
        var controls = new List<FecControlFrame>();
        var reports = new List<FecReportV2Frame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 120, span => datagrams.Add(span.ToArray()), controls.Add,
            initialLossProbability: 0.05, deferRepairEncoding: true);
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 120, _ => true, null,
            frame => reports.Add(Assert.IsType<FecReportV2Frame>(frame)), new FecReceiveCredit(options.ConnectionWindowBytes));
        sender.SendInitialSync(1);
        FecSyncFrame preSync = Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Write(new byte[8 * 64], 2);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        Assert.Equal(3, block.ParityPlanned);
        FecRepairJob[] jobs = sender.TakeDeferredRepairs();
        receiver.OnControlFrame(preSync, 1);
        receiver.OnControlFrame(block, 10);
        foreach (byte[] datagram in datagrams)
        {
            if (FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _) && header.Type == FecDatagramType.Data)
                receiver.OnDatagram(datagram, 10);
        }
        receiver.Tick(10);
        Assert.Equal(1L, receiver.BlocksCompleted);
        Assert.Equal(1, receiver.PendingShadowSampleCount);
        Assert.Equal(0, receiver.ReadyRawSampleCount);
        Assert.Equal(preSync.SentAtMs, receiver.LastSyncedSentAtMs);

        Span<byte> buffer = stackalloc byte[QuicFecProtocol.DatagramHeaderLength + 64];
        foreach (FecRepairJob job in jobs) Assert.Equal(job.EncodedLength, job.Encode(buffer));
        sender.CompleteDeferredRepairs(15, jobs.Length);
        for (int symbol = 0; symbol < 8; symbol++) sender.MarkDataOutputStarted(0, (ushort)symbol, 20);
        foreach (FecRepairJob job in jobs) sender.MarkRepairOutputStarted(job.BlockId, job.K, job.ParitySeq, 30);
        FecSyncFrame postSync = Assert.Single(controls.OfType<FecSyncFrame>(), sync => sync.SentAtMs != preSync.SentAtMs);

        // R6-1: post-start SYNC arrives at receiver BEFORE the pre-start sample settles.
        receiver.OnControlFrame(postSync, 31);
        receiver.Tick(200);

        // The early 8/0 sample must stay bound to the pre-start echo it actually observed, not
        // be relabeled with the post-start echo at report-emission time.
        FecReportV2Frame rawFrame = Assert.Single(reports, report => report.CompletedEntries.Length > 0);
        Assert.Equal(preSync.SentAtMs, rawFrame.EchoSentAtMs);
        Assert.Empty(rawFrame.Entries);
        FecRawBlockReport raw = Assert.Single(rawFrame.CompletedEntries);
        Assert.Equal(0xFFUL, raw.RawDataReceivedMask);
        Assert.Equal((ushort)0, raw.RawParityReceivedCount);
        Assert.DoesNotContain(reports, report => report.EchoSentAtMs == postSync.SentAtMs && report.CompletedEntries.Length > 0);
        foreach (FecReportV2Frame report in reports) sender.OnControlFrame(report, 210);
        Assert.Equal(0L, sender.CompletedEntrySamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        Assert.Equal(0L, sender.LossWindowTotal);
        Assert.Equal(0.05, sender.LossEstimate);
    }

    [Fact]
    public void Real_receiver_raw_sample_captured_after_post_start_sync_applies_with_its_capture_echo()
    {
        QuicFecOptions options = Options(maxBlockK: 8, maxParityR: 96, symbolBytes: 64, direct: false);
        var negotiated = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 8, 96, 64);
        var datagrams = new List<byte[]>();
        var repairDatagrams = new List<byte[]>();
        var controls = new List<FecControlFrame>();
        var reports = new List<FecReportV2Frame>();
        var sender = new CodedDatagramSender(7, options, negotiated, 64, 120, span => datagrams.Add(span.ToArray()), controls.Add,
            initialLossProbability: 0.05, deferRepairEncoding: true);
        var receiver = new CodedDatagramReceiver(7, options, negotiated, 120, _ => true, null,
            frame => reports.Add(Assert.IsType<FecReportV2Frame>(frame)), new FecReceiveCredit(options.ConnectionWindowBytes));
        sender.SendInitialSync(1);
        FecSyncFrame preSync = Assert.Single(controls.OfType<FecSyncFrame>());
        sender.Write(new byte[8 * 64], 2);
        FecBlockFrame block = Assert.Single(controls.OfType<FecBlockFrame>());
        FecRepairJob[] jobs = sender.TakeDeferredRepairs();
        Span<byte> buffer = stackalloc byte[QuicFecProtocol.DatagramHeaderLength + 64];
        foreach (FecRepairJob job in jobs)
        {
            int length = job.Encode(buffer);
            Assert.Equal(job.EncodedLength, length);
            repairDatagrams.Add(buffer[..length].ToArray());
        }
        sender.CompleteDeferredRepairs(15, jobs.Length);
        for (int symbol = 0; symbol < 8; symbol++) sender.MarkDataOutputStarted(0, (ushort)symbol, 20);
        foreach (FecRepairJob job in jobs) sender.MarkRepairOutputStarted(job.BlockId, job.K, job.ParitySeq, 30);
        FecSyncFrame postSync = Assert.Single(controls.OfType<FecSyncFrame>(), sync => sync.SentAtMs != preSync.SentAtMs);

        // Positive control: receiver has observed the block's post-start SYNC before the block
        // completes and its raw sample is captured.
        receiver.OnControlFrame(preSync, 1);
        receiver.OnControlFrame(postSync, 31);
        receiver.OnControlFrame(block, 32);
        foreach (byte[] datagram in datagrams)
        {
            if (FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _) && header.Type == FecDatagramType.Data)
                receiver.OnDatagram(datagram, 32);
        }
        foreach (byte[] datagram in repairDatagrams) receiver.OnDatagram(datagram, 32);
        receiver.Tick(200);

        FecReportV2Frame rawFrame = Assert.Single(reports, report => report.CompletedEntries.Length > 0);
        Assert.Equal(postSync.SentAtMs, rawFrame.EchoSentAtMs);
        FecRawBlockReport raw = Assert.Single(rawFrame.CompletedEntries);
        Assert.Equal(0xFFUL, raw.RawDataReceivedMask);
        Assert.Equal((ushort)3, raw.RawParityReceivedCount);
        foreach (FecReportV2Frame report in reports) sender.OnControlFrame(report, 210);
        Assert.Equal(1L, sender.CompletedEntrySamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(0, sender.LastObservedLost);
        Assert.Equal(11, sender.LastObservedTotal);
        Assert.Equal(0L, sender.LossWindowLost);
        Assert.Equal(11L, sender.LossWindowTotal);
        Assert.Equal(0.0, sender.LossEstimate);
    }

}
