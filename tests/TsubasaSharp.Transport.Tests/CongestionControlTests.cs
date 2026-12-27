using System;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class CongestionControlTests
{
    private const int Mss = CongestionEstimator.DefaultMss;
    private static readonly TimeSpan ReceiverClockAhead = TimeSpan.FromMilliseconds(7 * 60 * 60 * 1000 + 123);
    private static readonly DateTime BaseTime = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static TimeSpan Ms(double value) => TimeSpan.FromMilliseconds(value);
    private static ulong Micros(TimeSpan value) => (ulong)(value.Ticks / 10);

    private sealed class SimPath
    {
        public readonly CongestionEstimator Estimator;
        public readonly DateTime Base = BaseTime;
        private readonly System.Collections.Generic.Dictionary<ulong, TimeSpan> _sentAt = new();
        private readonly System.Collections.Generic.Dictionary<ulong, int> _size = new();
        public ulong Packets;
        public ulong Bytes;

        public SimPath(Random? random = null, int mss = Mss)
        {
            Estimator = new CongestionEstimator(mss, Base, random);
        }

        public void Send(ulong counter, int size, TimeSpan at, bool filler = false)
        {
            Estimator.OnSend(counter, size, Base + at, filler);
            _sentAt[counter] = at;
            _size[counter] = size;
        }

        public CongestionSample Ack(ulong counter, TimeSpan outDelay, TimeSpan hold, TimeSpan back, params ulong[] alsoCounted)
        {
            foreach (ulong c in alsoCounted)
            {
                Packets++;
                Bytes += (ulong)_size[c];
            }
            Packets++;
            Bytes += (ulong)_size[counter];
            TimeSpan arrived = _sentAt[counter] + outDelay;
            return Estimator.OnAck(
                new CongestionAck(counter, counter, Packets, Bytes, Micros(arrived + ReceiverClockAhead), (uint)(hold.Ticks / 10)),
                Base + arrived + hold + back);
        }

        public void Flow(ulong first, int count, int size, TimeSpan start, TimeSpan gap, TimeSpan outDelay, Func<int, TimeSpan> back)
        {
            int next = 0;
            for (int i = 0; i < count; i++)
            {
                TimeSpan at = start + gap * i;
                for (; next < i && start + gap * next + outDelay + back(next) <= at; next++)
                    Ack(first + (ulong)next, outDelay, TimeSpan.Zero, back(next));
                Send(first + (ulong)i, size, at);
            }
            for (; next < count; next++)
                Ack(first + (ulong)next, outDelay, TimeSpan.Zero, back(next));
        }
    }

    [Fact]
    public void Estimator_MeasuresRttWithoutHold_AndQueueOnlyOnWayOut()
    {
        var p = new SimPath();
        p.Send(1, 1000, TimeSpan.Zero);
        CongestionSample first = p.Ack(1, Ms(20), Ms(15), Ms(20));
        Assert.Equal(Ms(40), first.Rtt);
        Assert.Equal(Ms(40), p.Estimator.MinRtt);

        p.Send(2, 1000, Ms(1));
        CongestionSample second = p.Ack(2, Ms(10), Ms(80), Ms(20));
        Assert.Equal(Ms(30), second.Rtt);
        Assert.Equal(Ms(30), p.Estimator.MinRtt);

        p = new SimPath();
        TimeSpan at = TimeSpan.Zero;
        ulong counter = 0;
        CongestionSample Next(TimeSpan outDelay, TimeSpan back)
        {
            at += Ms(10);
            counter++;
            p.Send(counter, 1000, at);
            return p.Ack(counter, outDelay, TimeSpan.Zero, back);
        }
        for (int i = 0; i < 5; i++) Assert.Equal(TimeSpan.Zero, Next(Ms(20), Ms(20)).Queue);
        for (int i = 0; i < 5; i++)
        {
            CongestionSample delayedBack = Next(Ms(20), Ms(120));
            Assert.Equal(TimeSpan.Zero, delayedBack.Queue);
            Assert.Equal(Ms(140), delayedBack.Rtt);
        }
        for (int i = 0; i < 5; i++) Assert.Equal(Ms(50), Next(Ms(70), Ms(20)).Queue);
        Assert.Equal(Ms(50), p.Estimator.View().Queue);
    }

    [Fact]
    public void Estimator_QueueBaselineFollowsRouteAfterWindowExpires()
    {
        var p = new SimPath();
        TimeSpan at = TimeSpan.Zero;
        ulong ctr = 0;
        CongestionSample Step(TimeSpan outDelay)
        {
            at += Ms(500);
            ctr++;
            p.Send(ctr, 1000, at);
            return p.Ack(ctr, outDelay, TimeSpan.Zero, Ms(20));
        }
        Step(Ms(20));
        Assert.Equal(Ms(30), Step(Ms(50)).Queue);
        CongestionSample sample = default;
        for (int i = 0; i < 30; i++) sample = Step(Ms(50));
        Assert.Equal(Ms(30), sample.Queue);
        for (int i = 0; i < 60; i++) sample = Step(Ms(50));
        Assert.Equal(TimeSpan.Zero, sample.Queue);
    }

    [Fact]
    public void Estimator_UsesReceiverClockForRate_AndIgnoresOvertakenReportForRate()
    {
        foreach (bool slowingBack in new[] { false, true })
        {
            var p = new SimPath();
            p.Flow(1, 400, 1000, TimeSpan.Zero, Ms(10), Ms(25), i => Ms(25 + (slowingBack ? i : 0)));
            Assert.InRange(p.Estimator.Bandwidth, 98_500, 101_500);
        }

        var q = new SimPath();
        q.Flow(1, 100, 1000, TimeSpan.Zero, Ms(10), Ms(25), _ => Ms(25));
        double before = q.Estimator.Bandwidth;
        q.Send(101, 1000, Ms(1000));
        q.Send(102, 1000, Ms(1010));
        q.Ack(102, Ms(25), TimeSpan.Zero, Ms(25), 101);
        CongestionSample overtaken = q.Estimator.OnAck(
            new CongestionAck(101, 101, 101, 101_000, Micros(Ms(1025) + ReceiverClockAhead), 0),
            q.Base + Ms(1070) + TimeSpan.FromTicks(50));
        Assert.Equal(Ms(70) + TimeSpan.FromTicks(50), overtaken.Rtt);
        Assert.Equal(before, q.Estimator.Bandwidth);
        Assert.Equal(102_000UL, q.Estimator.View().Delivered);
        Assert.Equal(102UL, q.Estimator.View().Fated);
        Assert.Equal(0UL, q.Estimator.View().Lost);
    }

    [Fact]
    public void Estimator_ShortLoopbackDelivery_ClampsToHalfRttInsteadOfDiscardingTheRateSample()
    {
        var p = new SimPath();
        TimeSpan micro = TimeSpan.FromMicroseconds(100);
        p.Send(1, 1000, TimeSpan.Zero);
        // The whole exchange takes 0.2 ms. Before the first sample the rate controller
        // has no path minimum RTT, so its floor is 1 ms and the sample interval is smaller
        // than half that floor. It must be counted over that half-floor, not skipped.
        p.Ack(1, micro, TimeSpan.Zero, micro);
        Assert.Equal(2_000_000, p.Estimator.Bandwidth, 0);
        Assert.True(p.Estimator.View().Rate.PathSampled);

        // A zero-length interval carries no timing information and is still ignored.
        var zero = new SimPath();
        zero.Send(1, 1000, TimeSpan.Zero);
        zero.Ack(1, TimeSpan.Zero, TimeSpan.Zero, TimeSpan.Zero);
        Assert.Equal(0.0, zero.Estimator.Bandwidth);
    }

    [Fact]
    public void Estimator_LossFigure_TracksLossAndRecoversAfterLossStops()
    {
        var p = new SimPath();
        ulong ctr = 0;
        TimeSpan at = TimeSpan.Zero;
        void Run(int packets, Func<int, bool> lose)
        {
            for (int i = 0; i < packets; i++)
            {
                ctr++;
                at += Ms(5);
                p.Send(ctr, 500, at);
                if (!lose(i)) p.Ack(ctr, Ms(20), TimeSpan.Zero, Ms(20));
            }
        }

        Run(30, _ => false);
        Assert.False(p.Estimator.Loss.HasValue);
        Run(2000, i => i % 20 < 3);
        Assert.True(p.Estimator.Loss.HasValue);
        Assert.InRange(p.Estimator.Loss.Loss, 0.13, 0.17);
        Run(18000, _ => false);
        Assert.True(p.Estimator.Loss.HasValue);
        Assert.InRange(p.Estimator.Loss.Loss, 0, 0.005);
    }

    [Fact]
    public void Estimator_SkipOutage_ForgetsWhatWasSentIntoTheSilence()
    {
        var p = new SimPath();
        ulong ctr = 0;
        TimeSpan at = TimeSpan.Zero;
        void Run(int packets, bool arrive)
        {
            for (int i = 0; i < packets; i++)
            {
                ctr++;
                at += Ms(5);
                p.Send(ctr, 500, at);
                if (arrive) p.Ack(ctr, Ms(20), TimeSpan.Zero, Ms(20));
            }
        }

        Run(1000, true);
        Run(400, false);
        p.Estimator.SkipOutage();
        Run(200, true);
        Assert.True(p.Estimator.Loss.HasValue);
        Assert.InRange(p.Estimator.Loss.Loss, 0, 0.01);
        Assert.True(p.Estimator.OwnLoss.Packets >= 800);
    }

    [Fact]
    public void Estimator_SendRing_ForgetsOldSends_AndRepeatedReportMeasuresNothing()
    {
        var e = new CongestionEstimator(Mss, BaseTime);
        ulong sends = 3UL * CongestionEstimator.InitialSendRing;
        for (ulong c = 1; c <= sends; c++)
            e.OnSend(c, 1000, BaseTime + TimeSpan.FromMilliseconds(c), false);

        CongestionSample old = e.OnAck(
            new CongestionAck(sends - CongestionEstimator.InitialSendRing, sends - CongestionEstimator.InitialSendRing,
                sends - CongestionEstimator.InitialSendRing, (sends - CongestionEstimator.InitialSendRing) * 1000, 20_000, 0),
            BaseTime + TimeSpan.FromMilliseconds(sends - CongestionEstimator.InitialSendRing) + Ms(50));
        Assert.Equal(TimeSpan.Zero, old.Rtt);

        int found = 0;
        ulong firstKept = sends - CongestionEstimator.InitialSendRing + 1;
        for (ulong c = firstKept; c <= sends; c++)
        {
            CongestionSample s = e.OnAck(
                new CongestionAck(c, c, c, c * 1000, 20_000 + (uint)(c - firstKept), 0),
                BaseTime + TimeSpan.FromMilliseconds(c) + Ms(50));
            if (s.Rtt == Ms(50)) found++;
            else Assert.Equal(TimeSpan.Zero, s.Rtt);
        }
        Assert.Equal(CongestionEstimator.InitialSendRing, found);
        CongestionSample repeat = e.OnAck(
            new CongestionAck(sends, sends, sends, sends * 1000, 20_000, 0),
            BaseTime + TimeSpan.FromMilliseconds(sends) + Ms(50));
        Assert.Equal(TimeSpan.Zero, repeat.Rtt);
    }

    [Fact]
    public void Estimator_UnknownReportAndSeed_AreWellDefined()
    {
        var empty = new CongestionEstimator();
        CongestionSample unknown = empty.OnAck(new CongestionAck(999, 999, 1, 500, 0, 0), BaseTime + Ms(20));
        Assert.Equal(TimeSpan.Zero, unknown.Rtt);
        Assert.Equal(TimeSpan.Zero, empty.MinRtt);
        Assert.Equal(0.0, empty.Bandwidth);

        var seeded = new CongestionEstimator(Mss, BaseTime);
        seeded.Seed(Ms(900));
        seeded.OnSend(1, 1000, BaseTime, false);
        seeded.OnAck(new CongestionAck(1, 1, 1, 1000, 20_000, 0), BaseTime + Ms(60));
        Assert.Equal(Ms(60), seeded.Srtt);
    }

    [Fact]
    public void Offer_AppLimitedSamples_DoNotReduceTheInitialWindow_AndOfferClearsAfterFeedback()
    {
        var p = new SimPath();
        Assert.True(p.Estimator.Offer(0, p.Base));
        p.Send(1, 1000, TimeSpan.Zero);
        p.Ack(1, Ms(20), TimeSpan.Zero, Ms(20));
        CongestionView limited = p.Estimator.View();
        Assert.True(limited.HaveReport);
        Assert.True(limited.Told);
        Assert.False(limited.Rate.PathSampled);
        Assert.InRange(limited.Bandwidth, 20_000, 30_000);
        Assert.Equal(p.Estimator.InitialWindow, limited.Window);
        Assert.False(p.Estimator.Offer(1 << 20, p.Base + Ms(45)));
        p.Send(2, 1000, Ms(50));
        p.Ack(2, Ms(20), TimeSpan.Zero, Ms(20));
        // The first post-idle sample spans no receiver-clock time; a run of packets provides the path sample.
        p.Flow(3, 20, 1000, Ms(100), Ms(10), Ms(25), _ => Ms(25));
        Assert.True(p.Estimator.View().Rate.PathSampled);
    }

    [Fact]
    public void Rate_ProgressesFromStartupToDrainProbeBwAndProbeRtt()
    {
        var rate = new CongestionRateController(Mss, new Random(1));
        Assert.Equal(CongestionRateMode.Startup, rate.Mode);
        DateTime now = BaseTime;
        ulong delivered = 0;
        CongestionRateSample Sample() => new(1_000_000, delivered, delivered + 40_000, false, Ms(40), Ms(40), TimeSpan.Zero, now - Ms(40), false);
        for (int i = 0; i < 10; i++)
        {
            now = BaseTime + Ms(i * 50);
            delivered = (ulong)i * 40_000;
            rate.ObserveAck(now, Sample(), 0);
        }
        CongestionRateSnapshot steady = rate.Snapshot(Ms(40));
        Assert.InRange(steady.Bandwidth, 900_000, 1_100_000);
        Assert.True(steady.Filled);
        Assert.Equal(CongestionRateMode.ProbeBandwidth, steady.Mode);
        Assert.True(steady.Cwnd >= 4 * Mss);
        Assert.InRange(steady.Bdp, 35_000, 45_000);
        Assert.True(rate.PacingRate(Ms(40)) > 0);

        now = now + Ms(11_000);
        ulong before = delivered;
        delivered = 10UL * 40_000;
        rate.ObserveAck(now, new CongestionRateSample(1_000_000, before, delivered + 40_000, false, Ms(40), Ms(40), TimeSpan.Zero, now - Ms(40), false), 0);
        Assert.Equal(CongestionRateMode.ProbeRtt, rate.Mode);
        Assert.True(rate.Cwnd <= 2 * Mss + (int)(1_100_000 * 0.04 * 0.5));

        for (int i = 0; i < 3 && rate.Mode == CongestionRateMode.ProbeRtt; i++)
        {
            now = now + Ms(50);
            ulong prior = delivered;
            delivered += 40_000;
            rate.ObserveAck(now, new CongestionRateSample(1_000_000, prior, delivered, false, Ms(40), Ms(40), TimeSpan.Zero, now - Ms(40), false), 0);
        }
        Assert.Equal(CongestionRateMode.ProbeBandwidth, rate.Mode);
    }

    [Fact]
    public void Rate_WeighsLossBelowAgainstCruise_AndOnlyCongestionRemovesLossCompensation()
    {
        var rate = new CongestionRateController(Mss, new Random(1));
        Assert.Equal(1.0, rate.LossFactor);
        rate.ObserveFate(0, 90_000, 10_000);
        CongestionRateSnapshot randomLoss = rate.Snapshot(TimeSpan.Zero);
        Assert.False(randomLoss.Congested);
        Assert.Equal(0.1, randomLoss.LossDown, 3);
        Assert.InRange(rate.LossFactor, 1.10, 1.12);

        DateTime start = BaseTime;
        rate.ObserveAck(start, new CongestionRateSample(0, 0, 1000, false, Ms(20), Ms(20), TimeSpan.Zero, start, false), 0);
        Assert.False(rate.Snapshot(TimeSpan.Zero).Congested);
        Assert.InRange(rate.LossFactor, 1.10, 1.12);

        rate.ObserveFate(1, 16_000, 4_000);
        rate.ObserveAck(start + Ms(10), new CongestionRateSample(0, 1000, 2000, false, Ms(20), Ms(20), TimeSpan.Zero, start + Ms(10), false), 0);
        CongestionRateSnapshot congested = rate.Snapshot(TimeSpan.Zero);
        Assert.True(congested.Congested);
        Assert.Equal(1.0, rate.LossFactor);
    }

    [Fact]
    public void Pacer_GrantsRefillsDelaysAndSheds_AndSpendChargesWireOverhead()
    {
        var pacer = new CongestionDatagramPacer(100_000);
        DateTime t = BaseTime;
        Assert.Equal(CongestionPaceOutcome.Delayed, pacer.Begin(100_000, 1000, t, Ms(50), out TimeSpan wait));
        Assert.Equal(Ms(10), wait);
        Assert.True(pacer.Held);
        pacer.FinishDelay(100_000, 1000, t + wait);
        Assert.Equal(CongestionPaceOutcome.Delayed, pacer.Begin(100_000, 500, t + Ms(11), Ms(50), out wait));
        Assert.Equal(Ms(4), wait);

        Assert.Equal(CongestionPaceOutcome.Dropped, pacer.Begin(100_000, 500, t + Ms(11), Ms(1), out _));
        Assert.True(pacer.Held);
        Assert.Equal(CongestionPaceOutcome.Allowed, pacer.Begin(100_000, 50, t + Ms(11), Ms(1), out _));
        Assert.False(pacer.Held);
        pacer.Spend(100);
        Assert.Equal(CongestionPaceOutcome.Allowed, pacer.Begin(100_000, 50, t + Ms(12), Ms(1), out _));
        Assert.Equal(CongestionPaceOutcome.Allowed, pacer.Begin(0, 1_000_000, t + Ms(12), TimeSpan.Zero, out _));
        pacer.Reset();
        Assert.False(pacer.HasSent);
    }

    [Fact]
    public void SlidingMinimum_BandwidthWindowAndLossMood_HaveBoundedMemory()
    {
        var minimum = new CongestionWindowedMinimum(Ms(10_000));
        DateTime t = BaseTime;
        minimum.Add(Ms(20), t);
        minimum.Add(Ms(50), t + Ms(5000));
        Assert.Equal(Ms(20), minimum.Minimum.Value);
        minimum.Add(Ms(50), t + Ms(15_000));
        Assert.Equal(Ms(20), minimum.Minimum.Value);
        minimum.Add(Ms(50), t + Ms(26_000));
        Assert.Equal(Ms(50), minimum.Minimum.Value);
        minimum.Reset();
        Assert.False(minimum.Minimum.HasValue);

        var filter = new CongestionBandwidthMaxFilter();
        filter.Update(0, 100);
        filter.Update(5, 50);
        filter.Update(9, 70);
        Assert.Equal(100, filter.Maximum);
        filter.Update(10, 60);
        Assert.Equal(70, filter.Maximum);
        filter.Update(12, 80);
        Assert.Equal(80, filter.Maximum);

        var mood = new CongestionLossMood();
        for (int i = 0; i < 24; i++)
        {
            mood.Delivered = i % 2 == 0 ? 24_000 : 40_000;
            mood.Lost = i % 2 == 0 ? 16_000 : 0;
            mood.Round(Mss);
        }
        Assert.Equal(24, mood.Rounds);
        Assert.InRange(mood.Mean, 0.18, 0.22);
        Assert.True(mood.Variance > 0.03);
        mood.Delivered = 10_000;
        mood.Lost = 10_000;
        mood.Round(Mss);
        Assert.Equal(24, mood.Rounds);
        mood.Reset();
        Assert.Equal(0, mood.Rounds);
    }

    [Fact]
    public void LengthTracker_ReportsAVanishedLengthAfterThreeConsistentReports()
    {
        var tracker = new CongestionLengthTracker();
        for (int report = 0; report < 2; report++)
        {
            for (int i = 0; i < 10; i++) tracker.Add(1000, false);
            for (int i = 0; i < 10; i++) tracker.Add(1500, false);
            Assert.Equal(0, tracker.Judge(10, 15_000));
        }
        for (int i = 0; i < 10; i++) tracker.Add(1000, false);
        for (int i = 0; i < 10; i++) tracker.Add(1500, false);
        Assert.Equal(46 * 32, tracker.Judge(10, 15_000));
        Assert.Equal(0, tracker.Judge(-1, 0));
        Assert.True(tracker.Drops >= 1472);

        var passing = new CongestionLengthTracker();
        for (int i = 0; i < 10; i++) passing.Add(1000, false);
        for (int i = 0; i < 10; i++) passing.Add(1500, false);
        Assert.Equal(0, passing.Judge(0, 0));
        passing.Came(1500);
        Assert.True(passing.Passes >= 1500);
        Assert.Equal(0, passing.Drops);
        Assert.True(CongestionStatistics.TooMany(100, 40, 0.1));
        Assert.False(CongestionStatistics.TooMany(100, 12, 0.1));
    }

    [Fact]
    public void OutEstimate_IsComparableAcrossPathsWithDifferentStarts_AndResetClearsIt()
    {
        var a = new SimPath(random: new Random(1));
        var b = new SimPath(random: new Random(2));
        for (int i = 1; i <= 5; i++)
        {
            TimeSpan at = Ms(i * 10);
            a.Send((ulong)i, 1000, at);
            a.Ack((ulong)i, Ms(60), TimeSpan.Zero, Ms(20));
            b.Send((ulong)i, 1000, at + Ms(3000));
            b.Ack((ulong)i, Ms(30), TimeSpan.Zero, Ms(70));
        }
        var outA = a.Estimator.Out;
        var outB = b.Estimator.Out;
        Assert.True(outA.Known && outB.Known);
        Assert.Equal(Ms(30), outA.Least - outB.Least);
        Assert.Equal(outA.Least, outA.Most);
        Assert.Equal(outB.Least, outB.Most);
        Assert.Equal(Ms(80), a.Estimator.MinRtt);
        Assert.Equal(Ms(100), b.Estimator.MinRtt);

        a.Send(6, 1000, Ms(60));
        a.Ack(6, Ms(95), TimeSpan.Zero, Ms(20));
        var laterA = a.Estimator.Out;
        Assert.Equal(outA.Least, laterA.Least);
        Assert.Equal(outA.Least + Ms(35), laterA.Most);

        b.Estimator.Reset();
        Assert.False(b.Estimator.Out.Known);
        Assert.Equal(TimeSpan.Zero, b.Estimator.MinRtt);
        Assert.False(b.Estimator.View().HaveReport);
    }

    [Fact]
    public void Rate_CarefulResume_WaitsForAFullWindowAndJumpsOnlyWithinTheRememberedRoundTrip()
    {
        static CongestionRateSample CleanSample(DateTime time) => new(200_000, 0, 1200, false, Ms(40), Ms(40), TimeSpan.Zero, time, false);
        var now = BaseTime;
        var wrongPath = new CongestionRateController(Mss, new Random(1));
        wrongPath.ObserveAck(now, CleanSample(now), 0);
        Assert.Equal(Ms(40), wrongPath.MinRtt);
        wrongPath.StartResume(new CongestionResumeHint(500_000, Ms(10), 0, 0, false));
        Assert.Equal(CongestionResumeState.Reconnaissance, wrongPath.ResumeState);
        wrongPath.CheckResume(now + Ms(1), wrongPath.InitialWindow);
        Assert.Equal(CongestionResumeState.Reconnaissance, wrongPath.ResumeState);
        wrongPath.CheckResume(now + Ms(2), wrongPath.InitialWindow + 1);
        Assert.Equal(CongestionResumeState.Done, wrongPath.ResumeState);
        Assert.Contains("differ", wrongPath.ResumeOutcome);
        Assert.Equal(CongestionRateMode.Startup, wrongPath.Mode);
        Assert.NotEqual(4, wrongPath.SendPhase(false));

        var correct = new CongestionRateController(Mss, new Random(2));
        correct.ObserveAck(now, CleanSample(now), 0);
        correct.StartResume(new CongestionResumeHint(500_000, Ms(40), 0.01, 0.01, false));
        correct.CheckResume(now + Ms(1), correct.InitialWindow + 1);
        Assert.Equal(CongestionResumeState.Unvalidated, correct.ResumeState);
        Assert.Equal("jumped", correct.ResumeOutcome);
        Assert.InRange(correct.Bandwidth, 250_000, 250_001);
        var jumped = correct.Snapshot(Ms(40));
        Assert.Equal(CongestionRateMode.Startup, jumped.Mode);
        Assert.Equal(1.0, jumped.PacingGain);
        Assert.Equal(4, correct.SendPhase(false));

        correct.NoteResumeSend(1200);
        correct.CheckResume(now + Ms(50), 0);
        Assert.Equal(CongestionResumeState.Validating, correct.ResumeState);
        correct.NoteResumeFate(1200, 0);
        Assert.Equal(CongestionResumeState.Done, correct.ResumeState);
        Assert.Equal("validated", correct.ResumeOutcome);
        Assert.Equal(CongestionRateMode.Startup, correct.Mode);
        Assert.Equal(CongestionRateController.StartupGain, correct.Snapshot(Ms(40)).PacingGain);
        Assert.NotEqual(4, correct.SendPhase(false));
    }

    [Fact]
    public void Rate_CarefulResume_RetreatsOnExcessLossOrQueueAndOutage()
    {
        static CongestionRateController Jumped(out DateTime now)
        {
            now = BaseTime;
            var rate = new CongestionRateController(Mss, new Random(3));
            rate.ObserveAck(now, new CongestionRateSample(200_000, 0, 1200, false, Ms(40), Ms(40), TimeSpan.Zero, now, false), 0);
            rate.StartResume(new CongestionResumeHint(500_000, Ms(40), 0, 0, false));
            rate.CheckResume(now + Ms(1), rate.InitialWindow + 1);
            rate.NoteResumeSend(1200);
            return rate;
        }

        var lossy = Jumped(out DateTime at);
        lossy.CheckResume(at + Ms(50), 0);
        Assert.Equal(CongestionResumeState.Validating, lossy.ResumeState);
        lossy.NoteResumeFate(1000, 200);
        Assert.Equal(CongestionResumeState.Done, lossy.ResumeState);
        Assert.Equal("retreated", lossy.ResumeOutcome);
        Assert.Equal(CongestionRateMode.Startup, lossy.Mode);
        Assert.Equal(CongestionRateController.StartupGain, lossy.Snapshot(Ms(40)).PacingGain);
        Assert.InRange(lossy.Bandwidth, 10_000, 20_000);

        var queued = Jumped(out at);
        queued.CheckResume(at + Ms(50), 0);
        queued.NoteResumeRtt(Ms(80));
        queued.NoteResumeFate(1200, 0);
        Assert.Equal(CongestionResumeState.Done, queued.ResumeState);
        Assert.Equal("retreated", queued.ResumeOutcome);

        var silent = Jumped(out at);
        silent.AbandonResumeOnOutage();
        Assert.Equal(CongestionResumeState.Done, silent.ResumeState);
        Assert.Equal("retreated", silent.ResumeOutcome);
        Assert.Equal(CongestionRateController.StartupGain, silent.Snapshot(Ms(40)).PacingGain);
    }

    [Fact]
    public void Estimator_RetainsAResumeHint_ThenValidatesAnUnvalidatedRoundFromReports()
    {
        var first = new SimPath(new Random(7));
        first.Flow(1, 80, 1000, TimeSpan.Zero, Ms(10), Ms(25), _ => Ms(25));
        Assert.True(first.Estimator.TryRetainResume(out CongestionResumeHint hint));
        Assert.True(hint.Bandwidth > 0);
        Assert.Equal(Ms(50), hint.MinRtt);
        Assert.False(hint.More);

        var next = new SimPath(new Random(8));
        next.Estimator.Resume(hint);
        next.Send(1, 1200, TimeSpan.Zero);
        next.Ack(1, Ms(25), TimeSpan.Zero, Ms(25));
        Assert.False(next.Estimator.Offer(next.Estimator.InitialWindow + 1, next.Base + Ms(50)));
        CongestionView view = next.Estimator.View();
        Assert.Equal(CongestionResumeState.Unvalidated, view.Rate.ResumeState);
        Assert.Equal("jumped", view.Rate.ResumeOutcome);
        Assert.Equal(1.0, view.Rate.PacingGain);

        next.Send(2, 1200, Ms(50));
        next.Ack(2, Ms(25), TimeSpan.Zero, Ms(25));
        Assert.Equal(CongestionResumeState.Unvalidated, next.Estimator.View().Rate.ResumeState);
        next.Estimator.Offer(1, next.Base + Ms(100));
        view = next.Estimator.View();
        Assert.Equal(CongestionResumeState.Done, view.Rate.ResumeState);
        Assert.Equal("validated", view.Rate.ResumeOutcome);
        Assert.Equal(CongestionRateMode.Startup, view.Rate.Mode);
        Assert.Equal(CongestionRateController.StartupGain, view.Rate.PacingGain);
    }
}
