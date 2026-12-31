namespace TsubasaSharp.QuicFec.Tests;

public sealed class TcpFecFeedbackTests
{
    private static readonly FecCapabilities Negotiated = new(1, FecCapabilityFlags.TcpFec, 64, 96, 1400);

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

        public FeedbackSim(QuicFecOptions options, int symbolBytes, int rttMs, int seed, double dataLoss, double controlLoss, int retransmitMs, double initialLoss = 0.0)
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
            if (_dataLoss > 0 && _dataRandom.NextDouble() < _dataLoss) { DatagramsDropped++; return; }
            if (FecDatagramCodec.TryDecode(copy, out FecDatagramHeader header, out _))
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

    private static (FeedbackSim Sim, byte[] Payload) RunScenario(double loss, int rttMs, double controlLoss, int blocks = 96, int intervalMs = 10, double initialLoss = 0.0)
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
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(74, sender.LastObservedLost);
        Assert.Equal(74, sender.LastObservedTotal);
        long repairsAfterFirst = sender.RepairSymbolsSent;
        // A report carrying the same old SYNC echo arriving after an extra HOL delay is stale.
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, firstSync.SentAtMs, missing, []), 300);
        Assert.Equal(1L, sender.StaleReportsRejected);
        Assert.Equal(1L, sender.HarqRounds);
        Assert.Equal(repairsAfterFirst, sender.RepairSymbolsSent);
        Assert.Equal(1L, sender.LossSamplesObserved);
        sender.Tick(300);
        FecSyncFrame latestSync = controls.OfType<FecSyncFrame>().Last();
        Assert.True(latestSync.SentAtMs != firstSync.SentAtMs);
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, latestSync.SentAtMs, missing, []), 320);
        Assert.Equal(2L, sender.HarqRounds);
        Assert.True(sender.FreshReportsAccepted >= 2);
        Assert.Equal(1L, sender.LossSamplesObserved);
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
        Assert.Equal(1L, sender.LossSamplesObserved);
    }

    [Fact]
    public void Absence_inference_requires_later_block_progress_and_handles_a_long_missing_cursor()
    {
        var controls = new List<FecControlFrame>();
        var sender = new CodedDatagramSender(7, Options(direct: false), Negotiated, 64, 120, _ => { }, controls.Add, initialLossProbability: 0.0);
        sender.Write(new byte[2 * 64 * 64], 0);
        FecSyncFrame sync = controls.OfType<FecSyncFrame>().Last();
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, sync.SentAtMs, [], []), 160);
        Assert.Equal(0L, sender.AbsenceSamples);
        Assert.Equal(0L, sender.LossSamplesObserved);
        FecReportV2Entry[] later = [new FecReportV2Entry(1, ulong.MaxValue, 0, 64, 0)];
        sender.OnControlFrame(new FecReportV2Frame(0, 0, 120, sync.SentAtMs, later, []), 160);
        Assert.Equal(1L, sender.AbsenceSamples);
        Assert.Equal(1L, sender.LossSamplesObserved);
        Assert.Equal(64, sender.LastObservedLost);
        Assert.Equal(64, sender.LastObservedTotal);
    }
}
