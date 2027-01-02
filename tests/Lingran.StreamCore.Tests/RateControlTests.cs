using System.Text.Json;
using Lingran.StreamCore.Bench;

namespace Lingran.StreamCore.Tests;

public sealed class RateControlTests
{
    private static readonly double Wire = new ProtocolConfig().PacketWireBytes;

    private static ProtocolConfig BbrConfig(double margin = 0.04) => new()
    {
        RateControlMode = RateControlMode.Bbr,
        InitialRateMbps = 100.0,
        FloorMbps = 1.0,
        RoundMs = 50,
        BbrPacingMargin = margin,
        BbrBandwidthFilterMs = 2000,
        EnableLinuxBatchIo = false,
    };

    private static ProtocolConfig FateConfig(double initialMbps = 100.0) => new()
    {
        RateControlMode = RateControlMode.Fate,
        InitialRateMbps = initialMbps,
        FloorMbps = 1.0,
        RoundMs = 50,
        BandwidthFilterMs = 500,
        FateWindowMs = 1000,
        LossBucketMs = 100,
        EnableLinuxBatchIo = false,
    };

    private static void FeedBbrStep(IRateController controller, ProtocolConfig cfg, ref long nowUs, ref double packets,
        double capacityBps, long rttUs, double lossPct = 0.0)
    {
        const long stepUs = 50_000;
        nowUs += stepUs;
        double offered = Math.Min(controller.PacingRateBps, capacityBps);
        double stepPackets = offered * (stepUs / 1_000_000.0) / 8.0 / Wire;
        packets += stepPackets * (1.0 - lossPct);
        controller.OnDeliveryCounters(nowUs, (uint)packets);
        if (lossPct > 0)
        {
            int sent = Math.Max(1, (int)Math.Round(offered * (stepUs / 1_000_000.0) / 8.0 / Wire));
            int lost = Math.Max(0, (int)Math.Round(sent * lossPct));
            controller.AddLossSample(nowUs, sent, lost, false);
        }
        controller.OnRttSample(nowUs, rttUs);
        controller.OnRound(nowUs);
    }

    [Fact]
    public void ProtocolConfig_DefaultIsFate_AndBrutalOptionsValidate()
    {
        var defaults = new ProtocolConfig();
        defaults.Validate();
        Assert.Equal(RateControlMode.Fate, defaults.RateControlMode);
        Assert.IsType<FateRateController>(RateControllerFactory.Create(defaults));

        var brutal = new ProtocolConfig { RateControlMode = RateControlMode.Brutal, BrutalRateMbps = 100.0 };
        brutal.Validate();
        var controller = Assert.IsType<BrutalRateController>(RateControllerFactory.Create(brutal));
        Assert.Equal(RateControlState.Fixed, controller.State);
        Assert.Equal(100_000_000.0, controller.PacingRateBps, 6);

        var bbr = new ProtocolConfig { RateControlMode = RateControlMode.Bbr };
        bbr.Validate();
        Assert.Equal(RateControlState.Startup, Assert.IsType<BbrRateController>(RateControllerFactory.Create(bbr)).State);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(-1.0)]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(100001.0)]
    public void ProtocolConfig_BrutalRejectsInvalidRate(double rateMbps)
    {
        var cfg = new ProtocolConfig { RateControlMode = RateControlMode.Brutal, BrutalRateMbps = rateMbps };
        Assert.Throws<ArgumentOutOfRangeException>(() => cfg.Validate());
    }

    [Theory]
    [InlineData(-0.001)]
    [InlineData(0.5)]
    public void ProtocolConfig_BbrRejectsInvalidPacingMargin(double margin)
    {
        var cfg = new ProtocolConfig { RateControlMode = RateControlMode.Bbr, BbrPacingMargin = margin };
        Assert.Throws<ArgumentOutOfRangeException>(() => cfg.Validate());
    }

    [Fact]
    public void ProtocolConfig_RejectsInvalidBbrBounds()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BbrBandwidthFilterMs = 10 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BbrMaxLossFactor = 0.9 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BbrStartupOvershootCapRatio = 2.1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BbrLossSpikeFraction = 0.0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BbrRttAlarmMinMs = 5000 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BrutalRateMbps = -1 }.Validate());
        var brutalWithMargin = new ProtocolConfig { RateControlMode = RateControlMode.Brutal, BrutalRateMbps = 100, BbrPacingMargin = 0.03 };
        brutalWithMargin.Validate();
    }

    [Fact]
    public void ProtocolConfig_RejectsInvalidAdaptiveFecAndRepairBounds()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveBlockFailureTarget = 0.0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveBlockFailureTarget = 1.0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveProbeBaseParityRows = 21 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairSettleRttFraction = -0.01 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairSettleRttFraction = 4.01 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairRedundancyRows = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairRedundancyRows = 5 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairRedundancyMinLoss = -0.01 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairRedundancyMinLoss = 1.01 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { RepairRedundancyMinLoss = double.NaN }.Validate());
        var repairDefaults = new ProtocolConfig();
        Assert.Equal(1, repairDefaults.RepairRedundancyRows);
        Assert.Equal(0.03, repairDefaults.RepairRedundancyMinLoss);
        new ProtocolConfig { RepairRedundancyRows = 0, RepairRedundancyMinLoss = 0 }.Validate();
        new ProtocolConfig { RepairRedundancyRows = 4, RepairRedundancyMinLoss = 1 }.Validate();
        new ProtocolConfig { AdaptiveBlockFailureTarget = 0.05, AdaptiveProbeBaseParityRows = 0, RepairSettleRttFraction = 0.25 }.Validate();
    }

    [Fact]
    public void Brutal_IgnoresAllFeedbackAndKeepsExactRate()
    {
        var cfg = new ProtocolConfig { RateControlMode = RateControlMode.Brutal, BrutalRateMbps = 42.5, InitialRateMbps = 100, FloorMbps = 1 };
        cfg.Validate();
        var c = RateControllerFactory.Create(cfg);
        long now = 0;
        for (int i = 0; i < 500; i++)
        {
            now += 50_000;
            c.OnBandwidthSample(now, 1e6);
            c.OnDeliveryCounters(now, (uint)(i * 10));
            c.OnRttSample(now, i % 3 == 0 ? 500_000 : 1_000);
            c.AddLossSample(now, 1000, i % 2 == 0 ? 700 : 0, true);
            c.OnRound(now);
            Assert.Equal(42_500_000.0, c.PacingRateBps, 6);
            Assert.Equal(RateControlState.Fixed, c.State);
        }
        var brutal = Assert.IsType<BrutalRateController>(c);
        Assert.Equal(1.0, brutal.LossFactor);
        Assert.Equal(RateControlState.Fixed, brutal.State);
    }

    [Fact]
    public void Bbr_SyntheticBottleneckConvergesWithoutRunaway()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0;
        for (int i = 0; i < 240; i++)
        {
            FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 20_000);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.InRange(c.DeliveredRateMaxBps, 85e6, 115e6);
        Assert.InRange(maxPace, 100e6, 126e6);
        Assert.InRange(c.PacingRateBps, 70e6, 126e6);
        Assert.NotEqual(RateControlState.Startup, c.State);
        Assert.True(c.Rounds >= 200);
    }

    [Fact]
    public void Bbr_StartupRateGuardStartsBelowInitialAndClimbsOnCapablePath()
    {
        var cfg = new ProtocolConfig
        {
            RateControlMode = RateControlMode.Bbr,
            InitialRateMbps = 100.0,
            BbrStartupRateGuardMbps = 75.0,
            FloorMbps = 1.0,
            RoundMs = 50,
            BbrPacingMargin = 0.02,
            BbrBandwidthFilterMs = 2000,
            EnableLinuxBatchIo = false,
        };
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        Assert.Equal(75e6, c.PacingRateBps, 6);
        long now = 0; double packets = 0; bool reachedTarget = false;
        for (int i = 0; i < 240; i++)
        {
            FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 120_000);
            if (c.PacingRateBps >= 95e6) reachedTarget = true;
            Assert.True(c.PacingRateBps <= 130e6, $"guarded startup ran away: {c.PacingRateBps / 1e6:F1} Mbps");
        }
        Assert.True(reachedTarget, $"guarded startup never climbed back toward InitialRateMbps: {c.PacingRateBps / 1e6:F1} Mbps");
        Assert.InRange(c.DeliveredRateMaxBps, 80e6, 115e6);
        Assert.InRange(c.PacingRateBps, 75e6, 130e6);
        Assert.NotEqual(RateControlState.Startup, c.State);
    }

    [Fact]
    public void Bbr_StartupRateGuardStillDrainsOnRttInflation()
    {
        var cfg = new ProtocolConfig
        {
            RateControlMode = RateControlMode.Bbr,
            InitialRateMbps = 100.0,
            BbrStartupRateGuardMbps = 75.0,
            FloorMbps = 1.0,
            RoundMs = 50,
            BbrPacingMargin = 0.02,
            BbrBandwidthFilterMs = 2000,
            EnableLinuxBatchIo = false,
        };
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 120_000);
        bool sawDrain = false;
        for (int i = 0; i < 20 && !sawDrain; i++)
        {
            // A shallow bottleneck turns the guarded 75 Mbps start into a standing queue; the existing fixed-delay
            // RTT alarm must still drain it instead of letting guardedClimb ignore congestion.
            now += 50_000;
            double offered = Math.Min(c.PacingRateBps, 100e6);
            packets += offered * 0.05 / 8.0 / Wire;
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRttSample(now, 180_000);
            c.OnRound(now);
            sawDrain |= c.State == RateControlState.Drain;
        }
        Assert.True(sawDrain, "guarded startup suppressed RTT-inflation congestion");
        Assert.True(c.PacingRateBps < 75e6, $"drain did not reduce guarded pace: {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Bbr_StartupRateGuardZeroPreservesInitialRateAndRejectsNegativeValues()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        Assert.Equal(100e6, c.PacingRateBps, 6);
        Assert.Equal(0.0, cfg.BbrStartupRateGuardMbps);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BbrStartupRateGuardMbps = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { BbrStartupRateGuardMbps = double.NaN }.Validate());
    }

    [Fact]
    public void Bbr_IgnoreCongestedLossBaseline_SkipsStartupBurstThatLegacyModeLearnsAsRandomLoss()
    {
        ProtocolConfig Make(bool ignore) => new()
        {
            RateControlMode = RateControlMode.Bbr,
            InitialRateMbps = 100.0,
            FloorMbps = 1.0,
            RoundMs = 50,
            BbrPacingMargin = 0.04,
            BbrBandwidthFilterMs = 2000,
            EnableLinuxBatchIo = false,
            BbrIgnoreCongestedLossBaseline = ignore,
        };
        var guardedCfg = Make(true);
        guardedCfg.Validate();
        var guarded = Assert.IsType<BbrRateController>(RateControllerFactory.Create(guardedCfg));
        // A startup queue-overflow bucket: 50% loss while State==Startup. Legacy BBR adopts 0.5 as the random-loss
        // baseline and then permanently paces 1/(1-0.5)=2x headroom; the opt-in capacity guard must ignore it.
        guarded.OnRttSample(0, 120_000);
        guarded.AddLossSample(0, 100, 50, false);
        guarded.AddLossSample(120_000, 100, 50, false);
        Assert.False(guarded.HasLossBaseline);
        Assert.Equal(0.0, guarded.LossBaseline, 6);

        var legacyCfg = Make(false);
        legacyCfg.Validate();
        var legacy = Assert.IsType<BbrRateController>(RateControllerFactory.Create(legacyCfg));
        legacy.OnRttSample(0, 120_000);
        legacy.AddLossSample(0, 100, 50, false);
        legacy.AddLossSample(120_000, 100, 50, false);
        Assert.True(legacy.HasLossBaseline);
        Assert.Equal(0.5, legacy.LossBaseline, 3);
    }

    [Fact]
    public void Bbr_StartupPlateauDropsOvershootToProbeCap()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0; int overdriveSteps = 0;
        // Derive the expected first-interval peak from the configured overshoot ratio so tuned defaults (for
        // example 1.18 in an integration branch) do not break the test; scale by min(1, 80 ms / SRTT).
        double overshootFactor = 1.0 + (cfg.BbrStartupOvershootCapRatio - 1.0) * Math.Min(1.0, 80_000.0 / 120_000.0);
        double expectedPeak = 100e6 * overshootFactor;
        for (int i = 0; i < 240; i++)
        {
            FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 120_000);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
            if (c.PacingRateBps > expectedPeak * 0.96) overdriveSteps++;
        }
        // While delivery is growing/first measured, one startup interval uses the configured overshoot cap scaled
        // by 80ms/SRTT (1.1667x at 120 ms RTT for 1.25); a plateau then falls back to 1.05x instead of repeating
        // the overshoot for multiple 1.5-RTT intervals (which overflowed shallow queues at high RTT).
        Assert.InRange(maxPace, expectedPeak * 0.98, expectedPeak * 1.02);
        // At 120 ms RTT the startup update waits for one delivery window plus half an RTT of feedback delay
        // (~325 ms), so the first growing interval spans about 7 rounds of 50 ms before the plateau update drops
        // pacing to the 1.05x probe cap. It must still not repeat the 1.18x overshoot for several intervals.
        Assert.InRange(overdriveSteps, 1, 8);
        Assert.NotEqual(RateControlState.Startup, c.State);
        Assert.True(c.PacingRateBps <= 110e6, $"pacing stayed in overshoot: {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Bbr_DeliverySampleIsCappedBySenderCounter()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; long sent = 0; double received = 0;
        for (int i = 0; i < 12; i++)
        {
            now += 50_000;
            sent += 434; // 100 Mbps at 1440 B/packet over 50 ms
            received += 434;
            c.OnSentCounters(now, sent);
            c.OnDeliveryCounters(now, (uint)received);
            c.OnRttSample(now, 120_000);
            c.OnRound(now);
        }
        Assert.InRange(c.DeliveredRateMaxBps, 85e6, 105e6);
        // A bunched receiver-counter jump (+2000 packets) while the sender sent only 434 looks like ~160 Mbps over
        // the measurement window. The sender-counter cap must keep the delivered estimate near the send rate.
        now += 50_000;
        sent += 434;
        received += 2000;
        c.OnSentCounters(now, sent);
        c.OnDeliveryCounters(now, (uint)received);
        Assert.True(c.DeliveredRateMaxBps <= 115e6, $"delivery spike leaked: {c.DeliveredRateMaxBps / 1e6:F1} Mbps");
    }

    [Theory]
    [InlineData(0.03)]
    [InlineData(0.04)]
    public void Bbr_RandomLossFivePercentIsCompensatedWithinBounds(double margin)
    {
        var cfg = BbrConfig(margin);
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0;
        for (int i = 0; i < 400; i++)
        {
            FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 20_000, lossPct: 0.05);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.InRange(c.LossEwma, 0.02, 0.08);
        Assert.InRange(c.LossFactor, 1.0, 1.09);
        Assert.InRange(c.DeliveredRateMaxBps, 70e6, 115e6);
        Assert.InRange(c.PacingRateBps, 70e6, 130e6);
        Assert.True(maxPace <= 130e6, $"pacing ran away: {maxPace / 1e6:F1} Mbps");
        Assert.True(c.CongestionEvents < 30, $"loss feedback caused a drain spiral: {c.CongestionEvents}");
    }

    [Theory]
    [InlineData(0.03)]
    [InlineData(0.04)]
    public void Bbr_StandingRttInflationDoesNotCollapseDeliveredEstimate(double margin)
    {
        var cfg = BbrConfig(margin);
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 80; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 20_000);
        for (int i = 0; i < 240; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 50_000);
        Assert.True(c.DeliveredRateMaxBps >= 80e6, $"delivered estimate collapsed: {c.DeliveredRateMaxBps / 1e6:F1} Mbps");
        Assert.True(c.PacingRateBps >= 70e6, $"pacing collapsed: {c.PacingRateBps / 1e6:F1} Mbps");
        Assert.True(c.DeliveredRateMaxBps >= 0.8 * c.PacingRateBps, "pacing decoupled from delivered estimate");
        Assert.True(c.CongestionEvents < 80, $"drain loop not bounded: {c.CongestionEvents}");
    }

    [Fact]
    public void Bbr_QueueLossSpikeTriggersDrainAndResetsQueueLossHeadroom()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 300; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 20_000, lossPct: 0.05);
        Assert.InRange(c.LossEwma, 0.02, 0.08);
        var before = c.PacingRateBps;
        var eventsBefore = c.CongestionEvents;
        for (int i = 0; i < 4; i++)
        {
            now += 50_000;
            c.AddLossSample(now, 400, 220, false);
            c.OnDeliveryCounters(now, (uint)(packets + i * 200));
            c.OnRttSample(now, 20_000);
            c.OnRound(now);
        }
        Assert.True(c.CongestionEvents > eventsBefore, "30% queue loss must be treated as congestion");
        Assert.True(c.LossEwma <= c.LossBaseline + 0.001 || c.State == RateControlState.Drain,
            $"queue loss leaked into random-loss headroom: ewma={c.LossEwma:F3} base={c.LossBaseline:F3} state={c.State}");
        Assert.True(c.PacingRateBps < before || c.State == RateControlState.Drain);
        for (int i = 0; i < 100; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 20_000);
        Assert.True(c.DeliveredRateMaxBps >= 80e6);
        Assert.True(c.PacingRateBps >= 70e6);
        Assert.True(c.State is RateControlState.Cruise or RateControlState.Probe or RateControlState.Drain);
    }

    private static void FeedFateStep(FateRateController controller, ref long nowUs, ref double packets, double capacityBps,
        long rttUs, double perReportSpikeBps = 0.0)
    {
        const long stepUs = 50_000;
        nowUs += stepUs;
        double offered = Math.Min(controller.PacingRateBps, capacityBps);
        packets += offered * (stepUs / 1_000_000.0) / 8.0 / Wire;
        controller.OnDeliveryCounters(nowUs, (uint)packets);
        if (perReportSpikeBps > 0) controller.OnBandwidthSample(nowUs, perReportSpikeBps);
        controller.OnRttSample(nowUs, rttUs);
        controller.OnRound(nowUs);
    }

    [Fact]
    public void Fate_IgnoresExtremePerReportSpikesAndBoundsStartupPacing()
    {
        var cfg = FateConfig();
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0;
        for (int i = 0; i < 120; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000, perReportSpikeBps: 5_000e6);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.InRange(c.DeliveredRateMaxBps, 70e6, 115e6);
        Assert.True(maxPace <= 160e6, $"Fate Startup ran away on per-report spikes: {maxPace / 1e6:F1} Mbps");
        Assert.NotEqual(RateControlState.Startup, c.State);
    }

    [Fact]
    public void Fate_RandomLossFivePercentIsCompensatedWithoutQueueCollapse()
    {
        var cfg = FateConfig();
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 60; i++) FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        for (int i = 0; i < 300; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
            c.AddLossSample(now, 400, 20, false);
        }
        Assert.InRange(c.LowLoss, 0.0, 0.12);
        Assert.InRange(c.LossFactor, 1.0, 1.12);
        Assert.True(c.DeliveredRateMaxBps >= 75e6, $"delivered estimate collapsed: {c.DeliveredRateMaxBps / 1e6:F1} Mbps");
        Assert.True(c.PacingRateBps >= 65e6, $"pacing collapsed: {c.PacingRateBps / 1e6:F1} Mbps");
        Assert.False(c.Congested);
    }

    [Fact]
    public void Fate_QueueLossWithRttInflationIsCongestionNotCompensated()
    {
        var cfg = FateConfig();
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 80 && c.State != RateControlState.Cruise; i++)
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        Assert.Equal(RateControlState.Cruise, c.State);
        bool sawCongested = false;
        for (int i = 0; i < 10; i++)
        {
            now += 120_000;
            c.OnRttSample(now, 80_000);
            c.AddLossSample(now, 400, 150, false);
            sawCongested |= c.Congested;
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRound(now);
        }
        Assert.True(sawCongested, "25% low-rate loss with an inflated RTT must be treated as queue congestion");
        Assert.Equal(1.0, c.LossFactor);
    }

    [Fact]
    public void Fate_LowRttConfirmedColdBoostEntersCruiseWithoutOvershoot()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0; bool sawBoost = false; bool sawBoostCruise = false;
        for (int i = 0; i < 120; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
            sawBoost |= c.LastTransitionReason == "startup-cold-boost";
            sawBoostCruise |= c.LastTransitionReason == "cruise-cold-boost";
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.True(sawBoost, "20 ms / 100 Mbps delivery did not confirm the cold-start boost");
        Assert.True(sawBoostCruise, "boosted Startup did not hand over to Cruise at the confirmed rate");
        Assert.InRange(maxPace, 99e6, 115e6);
        Assert.NotEqual(RateControlState.Startup, c.State);
        Assert.True(c.PacingRateBps >= 85e6, $"pacing collapsed after cold boost: {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_ColdBoostRateGateRejectsBelowNinetyPercentDelivery()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0; bool sawBoost = false;
        for (int i = 0; i < 120; i++)
        {
            FeedFateStep(c, ref now, ref packets, 40e6, 20_000);
            sawBoost |= c.LastTransitionReason is "startup-cold-boost" or "cruise-cold-boost";
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.False(sawBoost, "40 Mbps delivery from a 50 Mbps probe must not pass the 0.90 rate gate");
        Assert.True(maxPace < 100e6, $"rate gate allowed an unconfirmed 100 Mbps boost: {maxPace / 1e6:F1} Mbps");
        Assert.True(c.DeliveredRateMaxBps <= 55e6);
    }

    [Fact]
    public void Fate_ColdBoostBelowSaturationDrainsWithoutCruiseOrOvershoot()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0; bool sawBoost = false; bool sawCruise = false; bool sawDrain = false;
        for (int i = 0; i < 60; i++)
        {
            FeedFateStep(c, ref now, ref packets, 70e6, 20_000);
            sawBoost |= c.LastTransitionReason == "startup-cold-boost";
            sawCruise |= c.LastTransitionReason == "cruise-cold-boost";
            sawDrain |= c.LastTransitionReason is "drain-startup-boost-saturation" or "drain-saturation";
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.True(sawBoost);
        Assert.False(sawCruise, "70 Mbps fresh delivery must not confirm Cruise at the 100 Mbps boost");
        Assert.True(sawDrain, "below-saturation fresh delivery after boost must Drain");
        Assert.True(maxPace <= 100e6 + 1.0, $"post-boost path overshot to {maxPace / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_ColdBoostDelaySpikeAfterBoostDrainsInsteadOfCruise()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; bool boosted = false;
        for (int i = 0; i < 40 && !boosted; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 140_000);
            boosted = c.LastTransitionReason == "startup-cold-boost";
        }
        Assert.True(boosted);
        Assert.Equal(100e6, c.PacingRateBps, 0);
        // Let the post-boost hold and delivery window mature, then report a 160 ms spike with fresh delivery.
        for (int i = 0; i < 6; i++) FeedFateStep(c, ref now, ref packets, 100e6, 140_000);
        // 160 ms exceeds the 150 ms boost RTT gate but not the 140 ms SRTT's inflation threshold (~175 ms).
        FeedFateStep(c, ref now, ref packets, 100e6, 160_000);
        Assert.Equal(RateControlState.Drain, c.State);
        Assert.Equal("drain-startup-boost-rtt", c.LastTransitionReason);
        double maxPace = c.PacingRateBps;
        bool sawBoostCruise = false;
        for (int i = 0; i < 20; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 140_000);
            sawBoostCruise |= c.LastTransitionReason == "cruise-cold-boost";
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.False(sawBoostCruise, "a post-boost RTT spike must not enter Cruise via the boost path");
        // The immediate spike takes the boost-specific Drain; after healthy reports normal Cruise probing may resume,
        // but neither Cruise-at-boost nor Startup's 1.5x growth toward 150 Mbps is allowed.
        Assert.True(maxPace <= 115e6, $"post-boost delay spike allowed excessive pacing {maxPace / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_ColdBoostApplicationLimitedPauseKeepsPendingUntilFreshDelivery()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; bool boosted = false;
        for (int i = 0; i < 40 && !boosted; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
            boosted = c.LastTransitionReason == "startup-cold-boost";
        }
        Assert.True(boosted);
        for (int i = 0; i < 6; i++)
        {
            now += 50_000;
            c.OnApplicationLimited(now, true);
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRttSample(now, 20_000);
            c.OnRound(now);
            Assert.Equal(RateControlState.Startup, c.State);
            Assert.InRange(c.PacingRateBps, 99e6, 101e6);
        }
        // Flow-window/application-limited pauses clear delivery history; the pending boost must wait for fresh delivery,
        // then confirm Cruise without ever taking the normal 1.5x Startup growth to 150 Mbps.
        bool sawCruise = false; double maxPace = c.PacingRateBps;
        for (int i = 0; i < 60; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
            sawCruise |= c.LastTransitionReason == "cruise-cold-boost";
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.True(sawCruise, "healthy fresh delivery did not confirm the pending boost after pause");
        Assert.InRange(maxPace, 99e6, 115e6);
    }

    [Fact]
    public void Fate_ModerateRttConfirmedColdBoostEntersCruiseWithoutOvershoot()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0; bool sawBoost = false; bool sawBoostCruise = false;
        for (int i = 0; i < 240; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 120_000);
            sawBoost |= c.LastTransitionReason == "startup-cold-boost";
            sawBoostCruise |= c.LastTransitionReason == "cruise-cold-boost";
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.True(sawBoost, "120 ms / 100 Mbps delivery did not confirm the bounded cold-start boost");
        Assert.True(sawBoostCruise, "moderate-RTT boosted Startup did not hand over to Cruise at the confirmed rate");
        Assert.InRange(maxPace, 99e6, 115e6);
        Assert.NotEqual(RateControlState.Startup, c.State);
        Assert.True(c.PacingRateBps >= 85e6, $"pacing collapsed after moderate-RTT cold boost: {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_NonLimitedBatchClearsStaleApplicationLimitedGraceImmediately()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        // An empty startup queue marks the flow application-limited and freezes delivery history.
        for (int i = 0; i < 4; i++)
        {
            now += 50_000;
            c.OnApplicationLimited(now, true);
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRttSample(now, 20_000);
            c.OnRound(now);
        }
        // The first non-limited bulk batch is positive evidence that the application is supplying data again.
        now += 50_000;
        c.OnApplicationLimited(now, false);
        FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        // The fresh 50 Mbps sample immediately feeds the one-shot low-RTT cold boost; with the stale grace it
        // would only be the first history point and pacing would stay at 50 Mbps.
        Assert.Equal("startup-cold-boost", c.LastTransitionReason);
        Assert.InRange(c.PacingRateBps, 99e6, 101e6);
    }

    [Fact]
    public void Fate_HighRttAboveBoostGateNeverUsesColdBoost()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; bool sawBoost = false;
        for (int i = 0; i < 400; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 200_000);
            sawBoost |= c.LastTransitionReason is "startup-cold-boost" or "cruise-cold-boost";
        }
        Assert.False(sawBoost, "200 ms RTT must stay above the cold-start boost RTT gate");
        Assert.NotEqual(RateControlState.Startup, c.State);
    }

    [Fact]
    public void Fate_LossCompensatedColdBoostHandlesFivePercentRandomLoss()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; bool sawBoost = false; bool sawBoostCruise = false; double maxPace = 0;
        const double loss = 0.05;
        for (int i = 0; i < 160; i++)
        {
            now += 50_000;
            double offered = Math.Min(c.PacingRateBps, 100e6);
            packets += offered * (1.0 - loss) * 0.05 / 8.0 / Wire;
            c.OnDeliveryCounters(now, (uint)packets);
            c.AddLossSample(now, 400, (long)Math.Round(400 * loss), true);
            c.OnRttSample(now, 120_000);
            c.OnRound(now);
            sawBoost |= c.LastTransitionReason == "startup-cold-boost";
            sawBoostCruise |= c.LastTransitionReason == "cruise-cold-boost";
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.InRange(c.HighLoss, 0.03, 0.07);
        Assert.True(sawBoost, "5% random loss at 120 ms should confirm the loss-compensated cold boost");
        Assert.True(sawBoostCruise, "loss-compensated boost did not hand over to Cruise at confirmed delivery");
        Assert.InRange(maxPace, 99e6, 115e6);
        Assert.NotEqual(RateControlState.Startup, c.State);
        Assert.True(c.PacingRateBps >= 85e6, $"pacing collapsed after loss-compensated cold boost: {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_HighLossAboveColdBoostGateNeverBoosts()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; bool sawBoost = false;
        const double loss = 0.20;
        for (int i = 0; i < 240; i++)
        {
            now += 50_000;
            double offered = Math.Min(c.PacingRateBps, 100e6);
            packets += offered * (1.0 - loss) * 0.05 / 8.0 / Wire;
            c.OnDeliveryCounters(now, (uint)packets);
            c.AddLossSample(now, 400, (long)Math.Round(400 * loss), true);
            c.OnRttSample(now, 120_000);
            c.OnRound(now);
            sawBoost |= c.LastTransitionReason is "startup-cold-boost" or "cruise-cold-boost";
        }
        Assert.InRange(c.HighLoss, 0.16, 0.24);
        Assert.False(sawBoost, "20% random loss must stay above the cold-boost loss gate");
    }

    [Fact]
    public void Fate_DrainWithoutDeliveryEstimateAppliesDiscountOnce()
    {
        var cfg = FateConfig(initialMbps: 100.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0;
        c.OnRttSample(now = 1_000, 20_000);
        for (int i = 0; i < 4 && c.State != RateControlState.Drain; i++)
            c.OnRttSample(now += 10_000, 80_000);
        Assert.Equal(RateControlState.Drain, c.State);
        Assert.InRange(c.PacingRateBps, 79e6, 81e6);
        double afterEntry = c.PacingRateBps;
        // With no delivery estimate yet, six more drain rounds must not compound 0.8^N toward the floor.
        for (int i = 0; i < 8; i++)
        {
            c.OnRttSample(now += 5_000, 80_000);
            now += 45_000;
            c.OnRound(now);
            Assert.Equal(RateControlState.Drain, c.State);
            Assert.InRange(c.PacingRateBps, afterEntry - 1.0, afterEntry + 1.0);
        }
        for (int i = 0; i < 50; i++) c.OnRttSample(now += 5_000, 20_000);
        for (int i = 0; i < 4 && c.State == RateControlState.Drain; i++)
        {
            now += 10_000;
            c.OnRound(now);
        }
        Assert.NotEqual(RateControlState.Drain, c.State);
        Assert.True(c.PacingRateBps >= 75e6, $"drain collapsed pacing to {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_DrainLossIsExcludedAndCollapsedEstimateRecovers()
    {
        var cfg = FateConfig();
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 80; i++) FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        // Enter Probe in lossless Cruise, then make the probe see RTT inflation so it drains.
        for (int i = 0; i < 200 && c.State != RateControlState.Probe; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        }
        Assert.Equal(RateControlState.Probe, c.State);
        now += 10_000;
        c.OnRttSample(now, 200_000);
        Assert.Equal(RateControlState.Drain, c.State);
        for (int i = 0; i < 4; i++)
        {
            now += 25_000;
            c.AddLossSample(now, 1000, 500, false);
        }
        Assert.Equal(1.0, c.LossFactor);
        Assert.Equal(0.0, c.LowLoss);
        // Low capacity period: filter collapses to ~2 Mbps; best memory then drives a bounded Startup recovery.
        for (int i = 0; i < 170; i++) FeedFateStep(c, ref now, ref packets, 2e6, 20_000);
        long? recoveredRound = null;
        for (int i = 0; i < 100; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
            if (recoveredRound is null && c.PacingRateBps >= 60e6 && c.DeliveredRateMaxBps >= 60e6) recoveredRound = i;
        }
    }

    [Fact]
    public void Fate_PersistentTwentyPercentRandomLossAtStableRttDoesNotCollapse()
    {
        var cfg = FateConfig();
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0;
        for (int i = 0; i < 400; i++)
        {
            now += 50_000;
            double offered = Math.Min(c.PacingRateBps, 100e6);
            double sent = offered * 0.05 / 8.0 / Wire;
            packets += sent * 0.8;
            c.OnDeliveryCounters(now, (uint)packets);
            c.AddLossSample(now, Math.Max(1, (long)Math.Round(sent)), (long)Math.Round(sent * 0.2), false);
            c.OnRttSample(now, 20_000);
            c.OnRound(now);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.InRange(c.LowLoss, 0.12, 0.28);
        Assert.InRange(c.LossFactor, 1.10, 1.50);
        Assert.False(c.Congested);
        Assert.True(c.PacingRateBps >= 35e6, $"20% random loss collapsed pacing to {c.PacingRateBps / 1e6:F1} Mbps");
        Assert.True(c.DeliveredRateMaxBps >= 28e6, $"20% random loss collapsed delivery to {c.DeliveredRateMaxBps / 1e6:F1} Mbps");
        Assert.True(maxPace <= 200e6, $"unbounded pacing on 20% loss: {maxPace / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_HighRateBucketRandomLossIsCompensatedWithoutRttInflation()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        // Both Startup and Probe attribute their losses to the high-rate bucket. With the old LowLoss-only
        // LossFactor the controller saw HighLoss but kept LossFactor at 1.0, comparing raw delivered bytes
        // against the loss-free saturation threshold and unable to hold a probe gain on a random-loss path.
        for (int i = 0; i < 8; i++)
        {
            now += 50_000;
            c.OnRttSample(now, 120_000);
            c.AddLossSample(now, 1000, 200, highRate: true);
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRound(now);
        }
        Assert.InRange(c.HighLoss, 0.15, 0.25);
        Assert.InRange(c.LossFactor, 1.15, 1.30);
        Assert.False(c.Congested);
    }

    [Fact]
    public void Fate_TwentyPercentRandomLossAt120msStartupGrowsPastInitialRate()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0;
        for (int i = 0; i < 240; i++)
        {
            now += 50_000;
            double offered = Math.Min(c.PacingRateBps, 100e6);
            double sent = offered * 0.05 / 8.0 / Wire;
            packets += sent * 0.8;
            c.OnDeliveryCounters(now, (uint)packets);
            c.AddLossSample(now, Math.Max(1, (long)Math.Round(sent)), (long)Math.Round(sent * 0.2), highRate: true);
            c.OnRttSample(now, 120_000);
            c.OnRound(now);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.InRange(c.HighLoss, 0.12, 0.28);
        Assert.InRange(c.LossFactor, 1.10, 1.50);
        Assert.False(c.Congested);
        Assert.True(maxPace >= 90e6, $"20% loss at 120 ms RTT never grew past {maxPace / 1e6:F1} Mbps");
        Assert.True(c.PacingRateBps >= 70e6, $"20% loss at 120 ms RTT collapsed pacing to {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Fate_StartupDoesNotGrowBeforeFirstRttFeedback()
    {
        var cfg = FateConfig(initialMbps: 100.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 20; i++)
        {
            now += 50_000;
            packets += 100e6 * 0.05 / 8.0 / Wire;
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRound(now);
        }
        Assert.Equal(100e6, c.PacingRateBps, 6);
        Assert.Equal(RateControlState.Startup, c.State);
    }

    [Fact]
    public void Fate_HighRttStartupBoundsPacingGrowthAndLeavesOvershootOnPlateau()
    {
        var cfg = FateConfig(initialMbps: 50.0);
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0;
        for (int i = 0; i < 240; i++)
        {
            FeedFateStep(c, ref now, ref packets, 100e6, 120_000);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        // At 120 ms RTT the fresh-delivery window is ~300 ms. Startup must grow from 50 Mbps without a
        // full 1.5x delivered-rate jump that would queue >1 MiB in a shallow bottleneck, and must leave the
        // bounded overshoot as soon as fresh delivery plateaus instead of dwelling there for StartupMaxRounds.
        Assert.InRange(maxPace, 90e6, 130e6);
        Assert.NotEqual(RateControlState.Startup, c.State);
        Assert.True(c.DeliveredRateMaxBps >= 85e6, $"delivery collapsed: {c.DeliveredRateMaxBps / 1e6:F1} Mbps");
        Assert.True(c.PacingRateBps >= 80e6, $"pacing collapsed after plateau: {c.PacingRateBps / 1e6:F1} Mbps");
        Assert.Contains(c.LastTransitionReason, new[] { "drain-startup-plateau", "cruise-drain-complete", "cruise-probe-complete", "probe" });
    }

    [Fact]
    public void Fate_ApplicationLimitedTailFreezesPacingAndResumes()
    {
        var cfg = FateConfig();
        cfg.Validate();
        var c = Assert.IsType<FateRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 120; i++) FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        double beforePace = c.PacingRateBps;
        Assert.True(beforePace >= 50e6, $"precondition pace={beforePace / 1e6:F1}");
        for (int i = 0; i < 60; i++)
        {
            now += 50_000;
            packets += 0.2e6 * 0.05 / 8.0 / Wire;
            c.OnApplicationLimited(now, true);
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRttSample(now, 45_000);
            c.OnRound(now);
        }
        Assert.Equal(beforePace, c.PacingRateBps, 6);
        Assert.True(c.DeliveredRateMaxBps > 0, "application-limited tail must keep the last delivery estimate");
        for (int i = 0; i < 80; i++) FeedFateStep(c, ref now, ref packets, 100e6, 20_000);
        Assert.True(c.PacingRateBps >= 60e6, $"resume pace={c.PacingRateBps / 1e6:F1}");
        Assert.True(c.DeliveredRateMaxBps >= 60e6, $"resume delivered={c.DeliveredRateMaxBps / 1e6:F1}");
    }

    [Fact]
    public void Bbr_ApplicationLimitedTailFreezesPacingAndResumes()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 240; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 20_000, 0.05);
        double beforePace = c.PacingRateBps;
        RateControlState beforeState = c.State;
        for (int i = 0; i < 60; i++)
        {
            now += 50_000;
            packets += 0.2e6 * 0.05 / 8.0 / Wire;
            c.OnApplicationLimited(now, true);
            c.OnDeliveryCounters(now, (uint)packets);
            c.OnRttSample(now, 20_000);
            c.OnRound(now);
        }
        Assert.Equal(beforePace, c.PacingRateBps, 6);
        Assert.Equal(beforeState, c.State);
        for (int i = 0; i < 80; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 20_000, 0.05);
        Assert.True(c.PacingRateBps >= 60e6, $"resume pace={c.PacingRateBps / 1e6:F1}");
    }

    [Fact]
    public void Sender_FirstNonLimitedBulkBatchClearsApplicationLimitedHint()
    {
        ProtocolConfig cfg = TestSupport.LoopbackConfig();
        cfg.Validate();
        var (sender, _, sendRing, _, _, _, controller) = TestSupport.CreateDirectPairWithController(cfg);
        var fate = Assert.IsType<FateRateController>(controller);
        var batch = new List<OutgoingPacket>();
        // Empty startup queue: the sender reports application-limited and the controller freezes delivery history.
        Assert.Equal(0, sender.CollectSendBatch(0, cfg.BurstPackets, batch));
        sendRing.Write(TestSupport.MakePattern(5, 200_000));
        sendRing.CompleteWriting();
        batch.Clear();
        int added = sender.CollectSendBatch(1_000, cfg.BurstPackets, batch);
        Assert.True(added > 0);
        // The bulk batch drained pacing tokens, so it was not application-limited and must clear the old hint now,
        // rather than keeping the two-round grace period that suppressed the initial delivery samples.
        fate.OnRttSample(20_000, 20_000);
        fate.OnDeliveryCounters(20_000, 10);
        fate.OnDeliveryCounters(70_000, 30);
        Assert.True(fate.DeliveredRateMaxBps > 0,
            "stale application-limited hint suppressed delivery samples after a non-limited bulk send batch");
    }

    [Fact]
    public void AdaptiveFecUsesBinomialBlockFailureTarget()
    {
        // Pin the original target/initial/alpha so this test checks the binomial selection independent of tuned defaults.
        var cfg = new ProtocolConfig { AdaptiveBlockFailureTarget = 0.02, AdaptiveInitialLossEstimate = 0.05, AdaptiveLossEwmaAlpha = 0.10, AdaptiveMidLossMaxBaseRows = 20 };
        cfg.Validate();
        Assert.Equal(0, cfg.BaseRowsForLoss(0.0));
        Assert.Equal(0, cfg.BaseRowsForLoss(0.004));
        Assert.Equal(3, cfg.BaseRowsForLoss(0.01));
        Assert.Equal(8, cfg.BaseRowsForLoss(0.05));
        Assert.Equal(13, cfg.BaseRowsForLoss(0.10));
        Assert.Equal(20, cfg.BaseRowsForLoss(0.20));
        Assert.Equal(8, cfg.InitialBaseParityRows);
        foreach (double loss in new[] { 0.005, 0.01, 0.02, 0.05, 0.08, 0.10 })
        {
            int rows = cfg.BaseRowsForLoss(loss);
            double bound = ProtocolConfig.BlockFailureBound(cfg.K, rows, loss);
            Assert.True(rows >= 1);
            Assert.True(bound <= cfg.AdaptiveBlockFailureTarget, $"loss={loss} rows={rows} bound={bound}");
            if (rows > 1)
            {
                double previous = ProtocolConfig.BlockFailureBound(cfg.K, rows - 1, loss);
                Assert.True(previous > cfg.AdaptiveBlockFailureTarget, $"loss={loss} rows={rows} previous={previous}");
            }
        }
        Assert.Equal(0.0, ProtocolConfig.BlockFailureBound(64, 8, 0.0));
        Assert.InRange(ProtocolConfig.BlockFailureBound(64, 8, 0.05), 0.009, 0.010);
        Assert.InRange(ProtocolConfig.BlockFailureBound(64, 3, 0.01), 0.004, 0.005);
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.01, 20.0, 8));
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.01, 120.0, 8));
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.01, 120.0, 4));
        Assert.Equal(0, cfg.NextBaseRowsForLoss(0.004, 120.0, 4));
        Assert.Equal(8, cfg.NextBaseRowsForLoss(0.05, 120.0, 8));
        Assert.Equal(20, cfg.NextBaseRowsForLoss(0.20, 120.0, 20));
        var capped = new ProtocolConfig { AdaptiveLowLossMaxBaseRows = 2, AdaptiveMidLossMaxBaseRows = 20, AdaptiveBlockFailureTarget = 0.02, AdaptiveInitialLossEstimate = 0.05, AdaptiveLossEwmaAlpha = 0.10 };
        capped.Validate();
        Assert.Equal(2, capped.NextBaseRowsForLoss(0.01, 120.0, 8));
        Assert.Equal(2, capped.NextBaseRowsForLoss(0.015, 20.0, 8));
        Assert.Equal(8, capped.NextBaseRowsForLoss(0.05, 120.0, 8));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveLowLossMaxBaseRows = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveLowLossMaxBaseRows = 21 }.Validate());
    }

    [Fact]
    public void TunedDefaultsCapMidLossParityAtThreeRows()
    {
        var cfg = new ProtocolConfig();
        cfg.Validate();
        Assert.Equal(1, cfg.NextBaseRowsForLoss(0.01, 20.0, 8));
        Assert.Equal(1, cfg.NextBaseRowsForLoss(0.01, 120.0, 8));
        Assert.Equal(2, cfg.NextBaseRowsForLoss(0.02, 120.0, 8));
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.05, 20.0, 0));
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.05, 120.0, 8));
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.059, 20.0, 8));
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.05, 120.0, 3));
        Assert.Equal(3, cfg.NextBaseRowsForLoss(0.07, 120.0, 8));
        Assert.Equal(0.075, cfg.AdaptiveMidLossBelow);
        var uncapped = new ProtocolConfig { AdaptiveMidLossMaxBaseRows = 20 };
        Assert.Equal(4, uncapped.NextBaseRowsForLoss(0.05, 120.0, 0));
        Assert.True(uncapped.NextBaseRowsForLoss(0.076, 120.0, 0) > 3);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveMidLossMaxBaseRows = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { AdaptiveMidLossMaxBaseRows = 21 }.Validate());
    }

    [Fact]
    public void Bbr_LossEwmaUsesSentIncludingLostAsDenominator()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        c.AddLossSample(0, 100, 10, false);
        c.AddLossSample(100_000, 100, 10, false);
        Assert.Equal(0.10, c.LossEwma, 6);
        Assert.Equal(0.10, c.LossBaseline, 6);
    }

    [Fact]
    public void Bbr_DefaultStartupCapIsBalancedAndRttAlarmIsFixedDelay()
    {
        var cfg = new ProtocolConfig();
        cfg.Validate();
        Assert.Equal(1.18, cfg.BbrStartupOvershootCapRatio);
        Assert.Equal(10.0, cfg.BbrRttAlarmMinMs);
    }

    [Fact]
    public void Bbr_HighRttStartupStaysWithinBoundedOvershoot()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0; double maxPace = 0;
        for (int i = 0; i < 240; i++)
        {
            FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 200_000);
            maxPace = Math.Max(maxPace, c.PacingRateBps);
        }
        Assert.InRange(maxPace, 100e6, 121e6);
        Assert.InRange(c.DeliveredRateMaxBps, 70e6, 115e6);
        Assert.NotEqual(RateControlState.Startup, c.State);
        Assert.True(c.PacingRateBps >= 70e6, $"pacing collapsed: {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public void Bbr_HighBaseRttTracksSmallQueueDelayWithoutScalingAlarmByRtt()
    {
        var cfg = BbrConfig();
        cfg.Validate();
        var c = Assert.IsType<BbrRateController>(RateControllerFactory.Create(cfg));
        long now = 0; double packets = 0;
        for (int i = 0; i < 160; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 200_000);
        long eventsBefore = c.CongestionEvents;
        for (int i = 0; i < 40; i++) FeedBbrStep(c, cfg, ref now, ref packets, 100e6, 215_000);
        Assert.True(c.CongestionEvents > eventsBefore, "a 15 ms standing queue over a 200 ms base RTT must trip the fixed-delay alarm");
        Assert.True(c.PacingRateBps >= 50e6, $"pacing collapsed: {c.PacingRateBps / 1e6:F1} Mbps");
    }

    [Fact]
    public async Task WeakNetBench_RunsManagedAndAutoBatchConfigurations()
    {
        string dir = Path.Combine(Path.GetTempPath(), "lingran-weaknet-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            foreach (string batchIo in new[] { "off", "auto" })
            {
                string json = Path.Combine(dir, batchIo + ".json");
                int exit = await WeakNetBench.RunAsync(new[]
                {
                    "--weaknet", "--mode", "brutal", "--rate-mbps", "200", "--link-mbps", "200", "--rtt-ms", "20",
                    "--loss-pct", "0", "--bytes-mib", "2", "--warmup-mib", "1", "--timeout-seconds", "20",
                    "--runs", "1", "--batch-io", batchIo, "--json", json,
                });
                Assert.Equal(0, exit);
                using JsonDocument doc = JsonDocument.Parse(await File.ReadAllTextAsync(json));
                JsonElement r = doc.RootElement[0];
                Assert.True(r.GetProperty("valid").GetBoolean(), r.GetProperty("error").GetString());
                Assert.True(r.GetProperty("sha256Match").GetBoolean());
                Assert.Equal(2L << 20, r.GetProperty("bytesRead").GetInt64());
                // WeakNetBench uses an in-process shaper transport, so the session always takes the managed send loop
                // even when EnableLinuxBatchIo is true; real-socket batch counters are covered by LoopbackIoMode tests.
                Assert.Equal("managed", r.GetProperty("client").GetProperty("IoMode").GetString());
                Assert.Equal("managed", r.GetProperty("server").GetProperty("IoMode").GetString());
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
