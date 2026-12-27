using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

/// <summary>Deterministic main/trial/helper selection, paired statistics, shared-line yield, and restart learning.</summary>
public sealed class AdaptivePathPolicyTests
{
    private static StreamPathObservation Obs(byte id, double rtt = 100, double minRtt = 100, double rate = 100_000,
        long cwnd = 1_000_000, long inflight = 0, double loss = 0, long sent = 0, long delivered = 0,
        double queueDelay = 0, bool available = true, bool doubt = false, bool steady = false,
        long deliveredAt = -1, long backlog = -1) =>
        new(id, available, doubt, rtt, minRtt, rate, cwnd, inflight, loss, sent, delivered, queueDelay)
        {
            Steady = steady,
            DeliveredAtMilliseconds = deliveredAt,
            BacklogBytes = backlog,
        };

    private static StreamPathObservation MainObs(long delivered, long at) =>
        Obs(0, rate: 100_000, delivered: delivered, steady: true, deliveredAt: at, backlog: 5_000_000);

    private static StreamPathObservation TrialObs(long delivered, long at) =>
        Obs(1, rtt: 120, minRtt: 120, rate: 50_000, delivered: delivered, steady: true,
            deliveredAt: at, backlog: 5_000_000);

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

    private static void BeginTrialMeasurement(AdaptivePathPolicy policy)
    {
        policy.Observe(new[] { MainObs(0, 0), TrialObs(0, 0) }, 0);
        policy.Observe(new[] { MainObs(0, 10), TrialObs(0, 10) }, 10);
        Assert.True(policy.TrialIsMeasuring);
    }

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
    public void WidenWaitsForSustainedBacklogAndSteadyComparablePaths()
    {
        AdaptivePathPolicy policy = new();
        policy.Observe(new[]
        {
            Obs(0, steady: true, deliveredAt: 0, backlog: 10_000),
            Obs(1, rtt: 120, minRtt: 120, rate: 50_000, steady: true, deliveredAt: 0, backlog: 10_000),
        }, 0);
        Assert.False(policy.IsWidening);
        Assert.Null(policy.ActiveTrialPathId);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision eligible)
            && eligible.IsTrial && !eligible.IsTrialActive);
        Assert.Equal(0, eligible.TrialRateShareBytesPerSecond);

        // Sustained backlog alone is not enough while the incumbent's rate is recovering.
        policy.Observe(new[]
        {
            Obs(0, rate: 100_000, steady: false, deliveredAt: 10, backlog: 50_000_000),
            Obs(1, rtt: 120, minRtt: 120, rate: 50_000, steady: true, deliveredAt: 10, backlog: 50_000_000),
        }, 10);
        Assert.True(policy.IsWidening);
        Assert.Null(policy.ActiveTrialPathId);

        policy.Observe(new[] { MainObs(0, 20), TrialObs(0, 20) }, 20);
        Assert.Equal((byte)0, policy.MainPathId);
        Assert.Equal(1, policy.ActiveTrialPathId);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision selected)
            && selected.IsTrialActive && !selected.Helps && !selected.IsTrialMeasuring);
        Assert.Equal(25_000, selected.TrialRateShareBytesPerSecond, 3);
    }

    [Fact]
    public void PairedTopExcessMustExceedSamplingErrorToBecomeHelper()
    {
        AdaptivePathPolicy policy = new();
        BeginTrialMeasurement(policy);
        long now = 10;
        long mainDelivered = 0, trialDelivered = 0;
        for (int pair = 0; pair < 2; pair++)
        {
            // First interval in each pair: beside main, with the trial lane limited to
            // a quarter of main's delivery rate. The on-top interval adds 5 KB of trial
            // delivery per 100 ms; half of that is discounted as the trial's own share.
            now += 100;
            mainDelivered += 10_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
            Assert.True(policy.TrialIsOnTop);
            policy.OnBulkPacketSent(1, now + 1, 1_000);
            policy.OnBulkPacketSent(1, now + 2, 1_000);

            now += 100;
            mainDelivered += 10_000;
            trialDelivered += 5_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
            if (pair == 0)
            {
                Assert.True(policy.TrialIsMeasuring);
                Assert.Equal(1, policy.TrialPairsCompleted);
                Assert.Equal(2_000, policy.TrialLoanBytes);
                Assert.False(policy.Decisions[1].Helps);
            }
        }
        Assert.Equal(2, policy.TrialPairsCompleted);
        Assert.Equal(25_000, policy.TrialMeanExcessBytesPerSecond, 3);
        Assert.Equal(0, policy.TrialStandardErrorBytesPerSecond, 3);
        Assert.Null(policy.ActiveTrialPathId);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision helper)
            && helper.Helps && !helper.IsMain && !helper.IsTrial && !helper.IsTrialActive);
        Assert.Equal(1.0, helper.YieldFraction);
        Assert.Equal(0, policy.TakeTrialLoanRepayment());
        StreamPathMemory memory = policy.CaptureMemory();
        Assert.Equal((byte)0, memory.MainPathId);
        Assert.True(memory.Paths.Single(entry => entry.PathId == 1).Helps);
    }

    [Fact]
    public void LosingTrialRepaysTopLoanAndDoublesStatisticallyEarnedCooldown()
    {
        AdaptivePathPolicy policy = new();
        BeginTrialMeasurement(policy);
        long now = 10;
        long mainDelivered = 0, trialDelivered = 0;
        for (int pair = 0; pair < 2; pair++)
        {
            now += 100;
            mainDelivered += 10_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
            Assert.True(policy.TrialIsOnTop);
            policy.OnBulkPacketSent(1, now + 1, 1_000);
            policy.OnBulkPacketSent(1, now + 2, 1_000);

            // On top, the extra 2 KB from the trial coincides with 4 KB less main
            // delivery: the excess is -3 KB/sample after discounting half the trial rate.
            now += 100;
            mainDelivered += 6_000;
            trialDelivered += 2_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
            if (pair == 0)
            {
                Assert.True(policy.TrialIsMeasuring);
                Assert.Equal(1, policy.TrialPairsCompleted);
                Assert.Equal(2_000, policy.TrialLoanBytes);
            }
        }
        Assert.Equal(2, policy.TrialPairsCompleted);
        Assert.Equal(-30_000, policy.TrialMeanExcessBytesPerSecond, 3);
        Assert.True(policy.TrialStandardErrorBytesPerSecond >= 0);
        Assert.Null(policy.ActiveTrialPathId);
        Assert.Equal(4_000, policy.PendingTrialRepaymentBytes);
        Assert.Equal(4_000, policy.TakeTrialLoanRepayment());
        Assert.Equal(0, policy.TakeTrialLoanRepayment());
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision backedOff)
            && !backedOff.IsTrial && !backedOff.Helps && !backedOff.IsTrialActive);
        long firstRetryAt = now + 10_000;
        Assert.Equal(firstRetryAt, policy.CaptureMemory().Paths.Single(entry => entry.PathId == 1).RetryAtMilliseconds);
        policy.Observe(new[] { MainObs(mainDelivered, firstRetryAt - 1), TrialObs(trialDelivered, firstRetryAt - 1) }, firstRetryAt - 1);
        Assert.Null(policy.ActiveTrialPathId);
        policy.Observe(new[] { MainObs(mainDelivered, firstRetryAt), TrialObs(trialDelivered, firstRetryAt) }, firstRetryAt);
        Assert.Equal(1, policy.ActiveTrialPathId);
        Assert.True(policy.Decisions[1].IsTrialActive);
        policy.Observe(new[] { MainObs(mainDelivered, firstRetryAt + 10), TrialObs(trialDelivered, firstRetryAt + 10) }, firstRetryAt + 10);
        Assert.True(policy.TrialIsMeasuring);
        now = firstRetryAt + 10;
        for (int pair = 0; pair < 2; pair++)
        {
            now += 100;
            mainDelivered += 10_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
            now += 100;
            mainDelivered += 6_000;
            trialDelivered += 2_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
        }
        Assert.Null(policy.ActiveTrialPathId);
        Assert.Equal(now + 20_000, policy.CaptureMemory().Paths.Single(entry => entry.PathId == 1).RetryAtMilliseconds);
        Assert.False(policy.Decisions[1].IsTrial);
    }

    [Fact]
    public void UnresolvedNoisyTrialStopsAtEightPairsAndTakesFavorableOwnLineFallback()
    {
        AdaptivePathPolicy policy = new();
        BeginTrialMeasurement(policy);
        long now = 10;
        long mainDelivered = 0, trialDelivered = 0;
        for (int pair = 0; pair < 8; pair++)
        {
            now += 100;
            mainDelivered += 10_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
            now += 100;
            mainDelivered += pair % 2 == 0 ? 13_000 : 7_000;
            policy.Observe(new[] { MainObs(mainDelivered, now), TrialObs(trialDelivered, now) }, now);
            if (pair == 1)
            {
                Assert.Equal(2, policy.TrialPairsCompleted);
                Assert.Equal(0, policy.TrialMeanExcessBytesPerSecond, 3);
                Assert.True(policy.TrialStandardErrorBytesPerSecond > 0);
                Assert.True(policy.TrialIsMeasuring);
            }
            if (pair < 7) Assert.NotNull(policy.ActiveTrialPathId);
        }
        Assert.Equal(8, policy.TrialPairsCompleted);
        Assert.Equal(0, policy.TrialMeanExcessBytesPerSecond, 3);
        Assert.Null(policy.ActiveTrialPathId);
        Assert.True(policy.TryGetDecision(1, out AdaptiveLaneDecision helper)
            && helper.Helps && !helper.IsTrial && !helper.IsTrialActive);
    }

    [Fact]
    public void CorrelatedQueueGrowthYieldsHelperAndSustainedFloorDropsHelp()
    {
        StreamPathMemory memory = new((byte)0, new[]
        {
            new StreamPathMemoryEntry(0, Helps: false, RestartRateBytesPerSecond: 0, RetryAtMilliseconds: 0),
            new StreamPathMemoryEntry(1, Helps: true, RestartRateBytesPerSecond: 0, RetryAtMilliseconds: 0),
        });
        AdaptivePathPolicy policy = new(new AdaptivePathPolicyOptions
        {
            YieldCycleRounds = 2,
            LineMinimumIntervalMilliseconds = 31.25,
        }, memory);
        policy.Observe(new[] { Obs(0, rtt: 110, minRtt: 110), Obs(1, rtt: 110, minRtt: 110) }, 0);
        Assert.True(policy.Decisions[1].Helps);
        double[] mainDelay = { 5, 20, 80, 10, 60 };
        double[] laneDelay = { 7, 22, 95, 13, 70 };
        for (int i = 0; i < mainDelay.Length; i++)
        {
            long now = 100 + i * 40;
            policy.OnAck(0, now, 0, 0, mainDelay[i], 100_000);
            policy.OnAck(1, now, 0, 0, laneDelay[i], 100_000);
        }
        policy.Observe(new[] { Obs(0, rtt: 110, minRtt: 110, queueDelay: 60), Obs(1, rtt: 110, minRtt: 110, queueDelay: 70) }, 300);
        AdaptiveLaneDecision yielded = policy.Decisions[1];
        Assert.True(yielded.Helps);
        Assert.True(yielded.SharedLine);
        Assert.Equal(1.0 / 16.0, yielded.YieldFraction, 6);

        // Another fully loaded cycle at the floor retires the helper's role; it must stay
        // quiet through its retry cooldown instead of immediately probing again.
        policy.Observe(new[] { Obs(0, rtt: 110, minRtt: 110, queueDelay: 60), Obs(1, rtt: 110, minRtt: 110, queueDelay: 70) }, 600);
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
        StreamPathView activeTrial = fasterTrial with { IsTrialActive = true, IsTrialMeasuring = true };
        StreamSendDecision overflow = scheduler.Choose(bulk, new[] { fullMain, activeTrial });
        Assert.Equal(StreamSendClass.Bulk, overflow.Class);
        Assert.Equal(1, overflow.PathId);
        Assert.Equal(StreamSendClass.None, scheduler.Choose(bulk, new[] { fullMain, fasterTrial }).Class);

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
    public void SchedulerRoutesBesideTrialThroughMainBudgetAndLendsOnTopOnlyWithBacklog()
    {
        PriorityLatencyScheduler scheduler = new();
        StreamSendDemand bulk = new(false, false, true, 1_200, 200) { PendingBulkBytes = 100_000 };
        StreamPathView main = View(0, main: true, tokens: 5_000);
        StreamPathView trial = View(1, rtt: 20, rate: 500_000, tokens: 100_000, trial: true);
        trial = trial with
        {
            IsTrialActive = true,
            IsTrialMeasuring = true,
            TrialIsOnTop = false,
            TrialRateShareBytesPerSecond = 50_000,
        };
        StreamSendDecision beside = scheduler.Choose(bulk, new[] { main, trial });
        Assert.Equal(StreamSendClass.Bulk, beside.Class);
        Assert.Equal(1, beside.PathId);

        // The trial's own tokens are not enough authority: the main path's pacer must
        // also be able to pay for a packet sent in place of main traffic.
        StreamSendDecision unpaid = scheduler.Choose(bulk, new[] { main with { PacingTokens = 500 }, trial });
        Assert.Equal(StreamSendClass.None, unpaid.Class);

        StreamPathView onTop = trial with { TrialIsOnTop = true };
        StreamSendDecision lent = scheduler.Choose(bulk, new[] { main, onTop });
        Assert.Equal(StreamSendClass.Bulk, lent.Class);
        Assert.Equal(1, lent.PathId);
        StreamSendDecision noBacklog = scheduler.Choose(new StreamSendDemand(false, false, true, 1_200, 200),
            new[] { main, onTop });
        Assert.Equal(StreamSendClass.Bulk, noBacklog.Class);
        Assert.Equal(0, noBacklog.PathId);
    }

    [Fact]
    public void FailedTrialRepaymentCreatesRealPacerDebtPaidByLaterRefills()
    {
        PacingShaper pacer = new(1_000);
        pacer.Prime(0);
        pacer.TryReserve(0, 100_000, 1_500);
        pacer.Repay(1_000);
        double tokensAfterDebt = pacer.Tokens;
        Assert.True(tokensAfterDebt < 0);
        Assert.False(pacer.TryReserve(10, 100_000, 1_000));
        Assert.True(pacer.TryReserve(100, 100_000, 1_000));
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
}
