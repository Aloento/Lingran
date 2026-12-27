using System;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class CongestionAdvancedTests
{
    private const int Mss = CongestionEstimator.DefaultMss;
    private static readonly DateTime BaseTime = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static TimeSpan Ms(double value) => TimeSpan.FromMilliseconds(value);

    private static (CongestionRateController Rate, DateTime Now, ulong Delivered) EnterProbeBandwidth(int seed = 1)
    {
        var rate = new CongestionRateController(Mss, new Random(seed));
        DateTime now = BaseTime;
        ulong delivered = 0;
        for (int i = 0; i < 20; i++)
        {
            now = BaseTime + Ms(i * 50);
            ulong prior = delivered;
            delivered += 40_000;
            rate.ObserveAck(now, new CongestionRateSample(1_000_000, prior, delivered, false, Ms(40), Ms(40), TimeSpan.Zero, now - Ms(40), true), 0);
            if (rate.Mode == CongestionRateMode.ProbeBandwidth) return (rate, now, delivered);
        }
        throw new Xunit.Sdk.XunitException("controller did not reach ProbeBandwidth");
    }

    [Fact]
    public void LossComparison_MatchesTheOneSidedFisherTail()
    {
        double exact = 1.0 / 184756.0;
        Assert.InRange(CongestionStatistics.MoreThan(10, 10, 10, 0), exact * 0.999, exact * 1.001);
        Assert.True(CongestionStatistics.MoreThan(10, 5, 10, 5) > 0.5);
        Assert.Equal(1.0, CongestionStatistics.MoreThan(20, 0, 20, 20));
    }

    [Fact]
    public void Rate_StartupOverrun_EndsWhenTwoAlikeRoundsLoseMoreThanTheyDeliver()
    {
        var rate = new CongestionRateController(Mss, new Random(2));
        DateTime t = BaseTime;
        rate.ObserveAck(t, new CongestionRateSample(1_000_000, 0, 1000, false, Ms(40), Ms(40), TimeSpan.Zero, t - Ms(40), true), 0);
        Assert.Equal(CongestionRateMode.Startup, rate.Mode);
        Assert.InRange(rate.Bandwidth, 999_000, 1_001_000);
        ulong last = 1000;
        for (int round = 1; round <= 2; round++)
        {
            rate.ObserveFate(3, 12_000, 48_000);
            t += Ms(50);
            ulong delivered = last + 12_000;
            rate.ObserveAck(t, new CongestionRateSample(0, last, delivered, false, Ms(40), Ms(40), TimeSpan.Zero, t - Ms(50), true), 0);
            last = delivered;
        }
        CongestionRateSnapshot snap = rate.Snapshot(Ms(40));
        Assert.True(snap.Filled);
        Assert.Equal(CongestionRateMode.Drain, snap.Mode);
        Assert.Equal(2, snap.LossRounds);
        Assert.InRange(snap.LastRound, 239_000, 241_000);
        Assert.InRange(snap.PrevRound, 239_000, 241_000);
        Assert.InRange(snap.Bandwidth, 238_000, 242_000);
    }

    [Fact]
    public void Rate_CruiseLossWithALostProbeSetsAKneeAndCapsTheBandwidthEstimate()
    {
        (CongestionRateController rate, DateTime now, ulong delivered) = EnterProbeBandwidth(3);
        int lastCycle = 0;
        bool sawKnee = false;
        for (int step = 0; step < 200 && !sawKnee; step++)
        {
            now += Ms(50);
            ulong prior = delivered;
            delivered += 40_000;
            rate.ObserveAck(now, new CongestionRateSample(1_000_000, prior, delivered, false, Ms(40), Ms(40), TimeSpan.Zero, now - Ms(40), true), 0);
            CongestionRateSnapshot snap = rate.Snapshot(Ms(40));
            if (snap.Cycles != lastCycle && snap.CycleIndex == 0 && snap.Mode == CongestionRateMode.ProbeBandwidth)
            {
                lastCycle = snap.Cycles;
                byte id = rate.CycleMark(false);
                Assert.NotEqual(0, id);
                rate.ObserveCycleFate(id, 0, 120_000, 0);
                rate.ObserveCycleFate(id, 1, 96_000, 24_000);
                rate.ObserveCycleFate(id, 2, 0, 180_000);
            }
            sawKnee = snap.Knee > 0;
        }
        Assert.True(sawKnee, "a full cycle losing its probe and cruise should establish a knee");
        CongestionRateSnapshot knee = rate.Snapshot(Ms(40));
        Assert.InRange(knee.Knee, 100_000, 1_000_000);
        Assert.InRange(knee.Bandwidth, knee.Knee * 0.999, knee.Knee * 1.001);
        Assert.Equal(CongestionRateMode.ProbeBandwidth, knee.Mode);
    }

    [Fact]
    public void Rate_GiveWay_LowersTheEstimateWhenQueueGrowsAcrossThreeThirds()
    {
        (CongestionRateController rate, DateTime now, ulong delivered) = EnterProbeBandwidth(4);
        double before = rate.Bandwidth;
        Assert.InRange(before, 990_000, 1_010_000);
        // The controller classifies reports about packets from the preceding round.
        DateTime from = now - Ms(50);
        TimeSpan[] queues = { TimeSpan.Zero, Ms(20), Ms(40) };
        double[] positions = { 0.10, 0.50, 0.90 };
        for (int i = 0; i < 3; i++)
        {
            DateTime sentAt = from + TimeSpan.FromTicks((long)(Ms(50).Ticks * positions[i]));
            rate.ObserveAck(now + Ms(1 + i), new CongestionRateSample(0, 0, delivered, false, TimeSpan.Zero, Ms(40), queues[i], sentAt, true), 0);
        }
        rate.ObserveAck(now + Ms(50), new CongestionRateSample(0, delivered, delivered, false, TimeSpan.Zero, TimeSpan.Zero, TimeSpan.Zero, now + Ms(50), true), 0);
        double expected = before / (1 + 3 * 0.020 / 0.050);
        Assert.InRange(rate.Bandwidth, expected * 0.95, expected * 1.05);
    }

    [Fact]
    public void LossTallyAndEstimatorMarks_FollowCurrentIntervalAndAge()
    {
        var tally = new CongestionLossTally();
        tally.Add(100, 100, BaseTime);
        tally.Add(200, 180, BaseTime + Ms(10));
        var current = tally.Loss;
        Assert.True(current.HasValue);
        Assert.Equal(0.2, current.Loss, 3);
        Assert.Equal(100, current.Packets, 3);
        Assert.Equal(100, tally.Counted, 3);
        tally.Add(200, 180, BaseTime + TimeSpan.FromSeconds(45));
        tally.Add(400, 380, BaseTime + TimeSpan.FromSeconds(45) + Ms(1));
        Assert.True(tally.Loss.Loss < 0.02);
        Assert.Equal(300, tally.Counted, 3);
        tally.Reset();
        Assert.False(tally.Loss.HasValue);

        var estimator = new CongestionEstimator(Mss, BaseTime);
        foreach (ulong c in new ulong[] { 1, 2, 3, 4, 5, 6 })
        {
            DateTime at = BaseTime + TimeSpan.FromMilliseconds(c * 10);
            estimator.OnSend(c, 1000, at, false);
            ulong kept = c - (c >= 3 ? 1UL : 0UL);
            estimator.OnAck(new CongestionAck(c, c, kept, kept * 1000, c * 10_000, 0), at + TimeSpan.FromMilliseconds(50));
            if (c == 2) estimator.Mark(0);
        }
        var since = estimator.LossSince(0);
        Assert.True(since.Packets > 0);
        Assert.True(since.Loss > 0.1);
        Assert.True(estimator.LossCounted >= 6);
        Assert.Throws<ArgumentOutOfRangeException>(() => estimator.Mark(16));
        estimator.Reset();
        Assert.Equal(0, estimator.LossSince(0).Packets);
        Assert.Equal(0, estimator.LossCounted);
    }

    [Fact]
    public void Rate_GiveWay_BeginsAProbeWhenTheQueueShrinksAcrossAllThirds()
    {
        (CongestionRateController rate, DateTime now, ulong delivered) = EnterProbeBandwidth(5);
        int cyclesBefore = rate.Snapshot(Ms(40)).Cycles;
        DateTime from = now - Ms(50);
        TimeSpan[] queues = { Ms(40), Ms(20), TimeSpan.Zero };
        double[] positions = { 0.10, 0.50, 0.90 };
        for (int i = 0; i < 3; i++)
        {
            DateTime sentAt = from + TimeSpan.FromTicks((long)(Ms(50).Ticks * positions[i]));
            rate.ObserveAck(now + Ms(1 + i), new CongestionRateSample(0, 0, delivered, false, TimeSpan.Zero, Ms(40), queues[i], sentAt, true), 0);
        }
        rate.ObserveAck(now + Ms(50), new CongestionRateSample(0, delivered, delivered, false, TimeSpan.Zero, TimeSpan.Zero, TimeSpan.Zero, now + Ms(50), true), 0);
        CongestionRateSnapshot snap = rate.Snapshot(Ms(40));
        Assert.Equal(0, snap.CycleIndex);
        Assert.InRange(snap.PacingGain, 1.24, 1.26);
        Assert.True(snap.Cycles > cyclesBefore);
    }

    [Fact]
    public void Rate_AfterStartupOverrun_RandomLossBelowTheRateRestartsStartupInsteadOfHoldingAKnee()
    {
        var rate = new CongestionRateController(Mss, new Random(6));
        DateTime t = BaseTime;
        rate.ObserveAck(t, new CongestionRateSample(1_000_000, 0, 1000, false, Ms(40), Ms(40), TimeSpan.Zero, t - Ms(40), true), 0);
        ulong last = 1000;
        for (int round = 1; round <= 2; round++)
        {
            rate.ObserveFate(3, 12_000, 48_000);
            t += Ms(50);
            ulong delivered = last + 12_000;
            rate.ObserveAck(t, new CongestionRateSample(0, last, delivered, false, Ms(40), Ms(40), TimeSpan.Zero, t - Ms(50), true), 0);
            last = delivered;
        }
        Assert.Equal(CongestionRateMode.Drain, rate.Mode);
        t += Ms(10);
        rate.ObserveAck(t, new CongestionRateSample(0, 0, last, false, Ms(40), Ms(40), TimeSpan.Zero, t - Ms(40), true), 0);
        Assert.Equal(CongestionRateMode.Drain, rate.Mode);
        Assert.Equal(0, rate.SendPhase(false));
        Assert.InRange(rate.Snapshot(Ms(40)).PacingGain, 0.74, 0.76);
        rate.ObserveFate(0, 20_000, 50_000);
        CongestionRateSnapshot snap = rate.Snapshot(Ms(40));
        Assert.Equal(CongestionRateMode.Startup, snap.Mode);
        Assert.False(snap.Filled);
        Assert.InRange(snap.LossDown, 0.74, 0.80);
        Assert.Equal(CongestionRateController.StartupGain, snap.PacingGain);
    }

    [Fact]
    public void Estimator_ReportsFromGainCycles_FoldFateIntoTheirCycleBuckets()
    {
        var estimator = new CongestionEstimator(Mss, BaseTime);
        var pending = new System.Collections.Generic.List<(ulong Counter, TimeSpan At)>();
        const int packetsToSend = 800;
        int sent = 0, acked = 0;
        ulong packets = 0, bytes = 0;
        TimeSpan clockAhead = TimeSpan.FromMinutes(42);
        for (int step = 0; step <= 1200 && acked < packetsToSend; step++)
        {
            TimeSpan elapsed = TimeSpan.FromMilliseconds(step * 5);
            if (sent < packetsToSend)
            {
                sent++;
                pending.Add(((ulong)sent, elapsed));
                estimator.OnSend((ulong)sent, 1200, BaseTime + elapsed, false);
            }
            while (acked < pending.Count && pending[acked].At + Ms(40) <= elapsed)
            {
                var entry = pending[acked++];
                packets++;
                bytes += 1200;
                TimeSpan arrived = entry.At + Ms(20);
                ulong receivedAt = (ulong)((clockAhead + arrived).Ticks / 10);
                estimator.OnAck(new CongestionAck(entry.Counter, entry.Counter, packets, bytes, receivedAt, 0), BaseTime + elapsed);
            }
        }
        CongestionRateSnapshot rate = estimator.View().Rate;
        Assert.Equal(CongestionRateMode.ProbeBandwidth, rate.Mode);
        Assert.True(rate.Cycles > 0);
        Assert.True(rate.CycleFatedBytes > 0);
    }
}
