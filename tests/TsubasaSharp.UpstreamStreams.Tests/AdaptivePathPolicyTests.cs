using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

/// <summary>Deterministic main/trial/helper selection, shared-line yield, and restart learning.</summary>
public sealed class AdaptivePathPolicyTests
{
    private static StreamPathObservation Obs(byte id, double rtt = 100, double minRtt = 100, double rate = 100_000,
        long cwnd = 1_000_000, long inflight = 0, double loss = 0, long sent = 0, long delivered = 0,
        double queueDelay = 0, bool available = true, bool doubt = false) =>
        new(id, available, doubt, rtt, minRtt, rate, cwnd, inflight, loss, sent, delivered, queueDelay);

    private static StreamPathView View(byte id, double rtt = 100, double rate = 100_000, double yield = 1,
        long cwnd = 100_000, long inflight = 0, double tokens = 10_000, bool pacing = true,
        bool main = false, bool helps = false, bool trial = false) =>
        new(id, true, rtt, rtt, rate, tokens, pacing, 1.0, cwnd, inflight, 0, 0, 0)
        {
            IsMainPath = main,
            IsHelpingPath = helps,
            IsTrialPath = trial,
            YieldFraction = yield,
        };

    [Fact]
    public void MainPathMovesOnlyOnSignificantPredictionGainAndMovesBack()
    {
        AdaptivePathPolicy policy = new();
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 115, minRtt: 115) }, 0);
        Assert.Equal((byte)0, policy.MainPathId);
        Assert.True(policy.TryGetDecision(0, out AdaptiveLaneDecision first) && first.IsMain);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision second) && !second.IsMain && second.IsTrial);

        // The alternative predicts 92 ms against the main route's 112 ms; that is below
        // the 25 percent hysteresis margin, so the incumbent stays.
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 80, minRtt: 80) }, 10);
        Assert.Equal((byte)0, policy.MainPathId);

        policy.Observe(new[] { Obs(0), Obs(1, rtt: 60, minRtt: 60) }, 20);
        Assert.Equal((byte)1, policy.MainPathId);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision moved) && moved.IsMain);
        Assert.False(policy.TryGetDecision(0, out AdaptiveLaneDecision old) && old.IsMain);

        policy.Observe(new[] { Obs(0, rtt: 90, minRtt: 90), Obs(1, rtt: 200, minRtt: 200) }, 30);
        Assert.Equal((byte)0, policy.MainPathId);
    }

    [Fact]
    public void SecondaryTrialBecomesHelperAfterDeliveryReports()
    {
        AdaptivePathPolicy policy = new();
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120) }, 0);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision before) && before.IsTrial && !before.Helps);
        policy.OnBulkPacketSent(1, 10);

        for (int i = 1; i <= 2; i++)
        {
            long now = 10 + i * 20;
            policy.OnAck(1, now, deliveredBytes: 800, lostPackets: 0, queueDelayMilliseconds: 0, deliveryRateBytesPerSecond: 50_000);
            policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, sent: i, delivered: i * 800) }, now);
        }

        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision after) && after.Helps && !after.IsMain && !after.IsTrial);
        Assert.Equal(1.0, after.YieldFraction);
        StreamPathMemory memory = policy.CaptureMemory();
        Assert.Equal((byte)0, memory.MainPathId);
        Assert.True(memory.Paths.Single(entry => entry.PathId == 1).Helps);
    }

    [Fact]
    public void FailedTrialWaitsAndDoublesItsRetryCooldown()
    {
        AdaptivePathPolicy policy = new();
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120) }, 0);
        policy.OnBulkPacketSent(1, 100);
        policy.OnAck(1, 110, 0, 1, 0, 0);
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 1) }, 120);
        policy.OnAck(1, 130, 0, 1, 0, 0);
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 2) }, 140);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision stillTrying) && stillTrying.IsTrial);

        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 2) }, 5_100);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision backedOff) && !backedOff.IsTrial && !backedOff.Helps);
        Assert.Equal(15_100, policy.CaptureMemory().Paths.Single(entry => entry.PathId == 1).RetryAtMilliseconds);
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 2) }, 15_099);
        Assert.False(policy.Decisions[1].IsTrial);
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 2) }, 15_100);
        Assert.True(policy.Decisions[1].IsTrial);

        policy.OnBulkPacketSent(1, 15_100);
        policy.OnAck(1, 15_110, 0, 1, 0, 0);
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 2) }, 15_120);
        policy.OnAck(1, 15_130, 0, 1, 0, 0);
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 2) }, 15_140);
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 120, minRtt: 120, rate: 50_000, loss: 0.5, sent: 2) }, 20_100);
        Assert.Equal(40_100, policy.CaptureMemory().Paths.Single(entry => entry.PathId == 1).RetryAtMilliseconds);
        Assert.False(policy.Decisions[1].IsTrial);
    }

    [Fact]
    public void CorrelatedQueueGrowthYieldsHelperAndSustainedFloorDropsHelp()
    {
        AdaptivePathPolicy policy = new(new AdaptivePathPolicyOptions
        {
            YieldCycleRounds = 2,
            LineMinimumIntervalMilliseconds = 31.25,
        });
        policy.Observe(new[] { Obs(0), Obs(1, rtt: 110, minRtt: 110) }, 0);
        policy.OnBulkPacketSent(1, 10);
        for (int i = 1; i <= 2; i++)
        {
            long now = 10 + i * 20;
            policy.OnAck(1, now, 800, 0, 0, 100_000);
            policy.Observe(new[] { Obs(0), Obs(1, rtt: 110, minRtt: 110, sent: i, delivered: i * 800) }, now);
        }
        Assert.True(policy.Decisions[1].Helps);

        double[] mainDelay = { 5, 20, 80, 10, 60 };
        double[] laneDelay = { 7, 22, 95, 13, 70 };
        for (int i = 0; i < mainDelay.Length; i++)
        {
            long now = 100 + i * 40;
            policy.OnAck(0, now, 0, 0, mainDelay[i], 100_000);
            policy.OnAck(1, now, 0, 0, laneDelay[i], 100_000);
        }
        StreamPathObservation[] congested =
        {
            Obs(0, sent: 0, queueDelay: 60),
            Obs(1, rtt: 110, minRtt: 110, sent: 2, delivered: 1_600, queueDelay: 70),
        };
        policy.Observe(congested, 300);
        AdaptiveLaneDecision yielded = policy.Decisions[1];
        Assert.True(yielded.Helps);
        Assert.True(yielded.SharedLine);
        Assert.Equal(1.0 / 16.0, yielded.YieldFraction, 6);

        // Another fully loaded cycle at the floor retires the helper's role; it must stay
        // quiet through its retry cooldown instead of immediately probing again.
        policy.Observe(congested, 600);
        AdaptiveLaneDecision retired = policy.Decisions[1];
        Assert.False(retired.Helps);
        Assert.False(retired.SharedLine);
        Assert.False(retired.IsTrial);
        Assert.Equal(1.0, retired.YieldFraction);
        Assert.Equal(10_600, policy.CaptureMemory().Paths.Single(entry => entry.PathId == 1).RetryAtMilliseconds);
    }

    [Fact]
    public void RestartBurstLearnsRateAcrossConnectionsAndBacksOffAfterLoss()
    {
        AdaptivePathPolicyOptions options = new() { FirstBurstBytes = 100_000 };
        AdaptivePathPolicy policy = new(options);
        policy.Observe(new[] { Obs(0, rate: 0, cwnd: 100_000) }, 0);
        long startup = policy.OnRestart(0, 10, minimumRoundTripMilliseconds: 100, baseRateBytesPerSecond: 100_000);
        Assert.Equal(5_000, startup);
        policy.OnAck(0, 20, deliveredBytes: 12_000, lostPackets: 0, queueDelayMilliseconds: 0,
            deliveryRateBytesPerSecond: 2_000_000);
        StreamPathMemory memory = policy.CaptureMemory();
        Assert.Equal(2_000_000, memory.Paths.Single().RestartRateBytesPerSecond);

        AdaptivePathPolicy resumed = new(options, memory);
        long learned = resumed.OnRestart(0, 100, 100, 100_000);
        Assert.Equal(62_500, learned);
        Assert.True(learned > startup);
        resumed.OnAck(0, 110, deliveredBytes: 0, lostPackets: 2, queueDelayMilliseconds: 0);
        long backedOff = resumed.OnRestart(0, 200, 100, 100_000);
        Assert.Equal(46_875, backedOff);
        Assert.True(backedOff < learned);

        AdaptivePathPolicy capped = new(new AdaptivePathPolicyOptions { FirstBurstBytes = 10_000 }, memory);
        Assert.Equal(10_000, capped.OnRestart(0, 0, 100, 100_000));
    }

    [Fact]
    public void SchedulerPrefersMainForBulkButFastestForUrgentAndHonoursTrialOverflow()
    {
        PriorityLatencyScheduler scheduler = new();
        StreamSendDemand bulk = new(false, false, true, 1_200, 200);
        StreamPathView main = View(0, main: true);
        StreamPathView fasterTrial = View(1, rtt: 10, rate: 1_000_000, trial: true);
        StreamSendDecision ordinary = scheduler.Choose(bulk, new[] { main, fasterTrial });
        Assert.Equal(StreamSendClass.Bulk, ordinary.Class);
        Assert.Equal(0, ordinary.PathId);

        StreamPathView fullMain = View(0, cwnd: 1_000, inflight: 1_000, main: true);
        StreamSendDecision overflow = scheduler.Choose(bulk, new[] { fullMain, fasterTrial });
        Assert.Equal(StreamSendClass.Bulk, overflow.Class);
        Assert.Equal(1, overflow.PathId);

        StreamSendDemand urgent = new(true, false, true, 1_200, 200);
        StreamSendDecision express = scheduler.Choose(urgent, new[] { main, fasterTrial });
        Assert.Equal(StreamSendClass.Urgent, express.Class);
        Assert.Equal(1, express.PathId);
        Assert.True(express.BypassCongestionWindow);

        StreamPathView fullHelper = View(4, inflight: 100_000, helps: true);
        StreamSendDecision fullOverflow = scheduler.Choose(bulk, new[] { View(2, inflight: 100_000), fullHelper });
        Assert.Equal(StreamSendClass.None, fullOverflow.Class);
        Assert.Equal(-1, fullOverflow.PathId);

        // Equal raw capacity, but one lane yields to a shared queue; it neither wins a
        // latency-sensitive tie nor receives the same borrowing allowance.
        StreamPathView fullRate = View(4, tokens: 0);
        StreamPathView yielded = View(5, tokens: 0, yield: 1.0 / 16.0);
        StreamSendDemand smallUrgent = new(true, false, false, 600, 200);
        StreamSendDecision borrowed = scheduler.Choose(smallUrgent, new[] { yielded, fullRate });
        Assert.Equal(StreamSendClass.Urgent, borrowed.Class);
        Assert.Equal(4, borrowed.PathId);
        Assert.Equal(600, borrowed.PacingBorrowAllowanceBytes);
        Assert.Equal(StreamSendClass.None, scheduler.Choose(smallUrgent, new[] { yielded }).Class);
    }

    [Fact]
    public async Task ConnectionAppliesSeededHelperRoleAndRetainsItUntilMainDisappears()
    {
        long now = 0;
        List<(byte Path, byte[] Bytes)> sent = new();
        List<StreamPathEndpoint> endpoints = new()
        {
            new StreamPathEndpoint(0, data => sent.Add(((byte)0, data.ToArray()))),
            new StreamPathEndpoint(1, data => sent.Add(((byte)1, data.ToArray()))),
        };
        StreamPathMemory learned = new((byte)0, new[]
        {
            new StreamPathMemoryEntry(0, Helps: false, RestartRateBytesPerSecond: 0, RetryAtMilliseconds: 0),
            new StreamPathMemoryEntry(1, Helps: true, RestartRateBytesPerSecond: 500_000, RetryAtMilliseconds: 0),
        });
        StreamConnection connection = new(new StreamConnectionOptions
        {
            Reads312 = true,
            NowMilliseconds = () => now,
            PathProvider = () => endpoints,
            MaxPacketCopies = 0,
            PathMemory = learned,
        }, _ => throw new InvalidOperationException("the fallback sender must stay idle with offered paths"));
        StreamChannel channel = connection.Open("adaptive");
        await channel.WriteAsync(new byte[120]);

        IReadOnlyList<StreamPathStatistics> initial = connection.GetPathStatistics();
        StreamPathStatistics main = initial.Single(item => item.PathId == 0);
        StreamPathStatistics helper = initial.Single(item => item.PathId == 1);
        Assert.True(main.IsMainPath);
        Assert.True(helper.IsHelpingPath);
        Assert.False(helper.IsTrialPath);
        Assert.Equal(1.0, helper.YieldFraction);
        Assert.All(initial, item => Assert.True(item.PacketsSent >= 0));
        Assert.Single(initial, item => item.IsMainPath);

        int originalSent = sent.Count;
        endpoints[0] = endpoints[0] with { Available = false };
        long helperPackets = helper.PacketsSent;
        now = 100;
        await channel.WriteAsync(new byte[200]);
        IReadOnlyList<StreamPathStatistics> after = connection.GetPathStatistics();
        Assert.False(after.Single(item => item.PathId == 0).Available);
        Assert.True(after.Single(item => item.PathId == 1).IsMainPath);
        Assert.False(after.Single(item => item.PathId == 1).IsHelpingPath);
        Assert.True(after.Single(item => item.PathId == 1).PacketsSent > helperPackets);
        Assert.Equal((byte)1, connection.CapturePathMemory().MainPathId);
        Assert.NotEmpty(sent.Skip(originalSent));
        Assert.All(sent.Skip(originalSent), item => Assert.Equal((byte)1, item.Path));
    }

    [Fact]
    public async Task ConnectionPromotesOverflowTrialAfterDeliveryReports()
    {
        long now = 0;
        List<(byte Path, byte[] Bytes)> sent = new();
        List<StreamPathEndpoint> endpoints = new()
        {
            new StreamPathEndpoint(0, data => sent.Add(((byte)0, data.ToArray()))),
            new StreamPathEndpoint(1, data => sent.Add(((byte)1, data.ToArray()))),
        };
        StreamConnection client = new(new StreamConnectionOptions
        {
            Reads312 = true, MaxPacketCopies = 0, NowMilliseconds = () => now,
            PathProvider = () => endpoints,
            AdaptivePathPolicy = new AdaptivePathPolicyOptions { MainSwitchImprovement = 1.0 },
        }, _ => throw new InvalidOperationException("unexpected fallback"));
        StreamChannel channel = client.Open("adaptive");
        await channel.WriteAsync(new byte[128 * 1024]);

        static List<StreamPacket> PathPackets(List<(byte Path, byte[] Bytes)> wire, byte path) =>
            wire.Where(item => item.Path == path)
                .Select(item => StreamPacket.Parse(item.Bytes))
                .Where(packet => packet.PacketNumber != 0)
                .OrderBy(packet => packet.PacketNumber).ToList();

        List<StreamPacket> firstFlight = PathPackets(sent, 1);
        Assert.True(firstFlight.Count >= 2, string.Join(" | ", client.GetPathStatistics()));
        StreamPathStatistics before = client.GetPathStatistics().Single(path => path.PathId == 1);
        Assert.True(before.IsTrialPath);
        Assert.False(before.IsHelpingPath);
        Assert.True(client.GetPathStatistics().Single(path => path.PathId == 0).IsMainPath);

        // Two delivery reports acknowledge separate batches of trial packets. The reports
        // also acknowledge the main route's lower numbers, as a peer tally does.
        now = 100;
        ulong firstTarget = firstFlight[firstFlight.Count / 2].PacketNumber;
        client.ReceivePacket(StreamPacket.ReportOnly(
            new TallyFrame(firstTarget, firstTarget + 1, firstTarget + 1, Array.Empty<TallyStripe>())).Encode());
        Assert.False(client.GetPathStatistics().Single(path => path.PathId == 1).IsHelpingPath);

        now = 200;
        List<StreamPacket> remaining = PathPackets(sent, 1);
        Assert.True(remaining.Count >= 2, string.Join(" | ", client.GetPathStatistics()));
        ulong secondTarget = remaining[^1].PacketNumber;
        Assert.True(secondTarget > firstTarget);
        client.ReceivePacket(StreamPacket.ReportOnly(
            new TallyFrame(secondTarget, secondTarget + 1, secondTarget + 1, Array.Empty<TallyStripe>())).Encode());

        IReadOnlyList<StreamPathStatistics> stats = client.GetPathStatistics();
        StreamPathStatistics main = stats.Single(path => path.PathId == 0);
        StreamPathStatistics helper = stats.Single(path => path.PathId == 1);
        Assert.True(main.IsMainPath, string.Join(" | ", stats));
        Assert.True(helper.IsHelpingPath, string.Join(" | ", stats));
        Assert.False(helper.IsTrialPath, string.Join(" | ", stats));
        Assert.True(helper.PacketsSent > 0, string.Join(" | ", stats));
        Assert.True(helper.EstimatedBandwidthBytesPerSecond > 0, string.Join(" | ", stats));
        StreamPathMemory memory = client.CapturePathMemory();
        Assert.True(memory.Paths.Single(entry => entry.PathId == 1).Helps);
    }
}
