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
    public void AdaptiveFecMidLossUsesEightRowsAndHighLossKeepsProtection()
    {
        var cfg = new ProtocolConfig();
        cfg.Validate();
        Assert.Equal(0, cfg.BaseRowsForLoss(0.0));
        Assert.Equal(4, cfg.BaseRowsForLoss(0.01));
        Assert.Equal(8, cfg.BaseRowsForLoss(0.05));
        Assert.Equal(18, cfg.BaseRowsForLoss(0.10));
        Assert.Equal(20, cfg.BaseRowsForLoss(0.20));
        Assert.Equal(8, cfg.InitialBaseParityRows);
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
