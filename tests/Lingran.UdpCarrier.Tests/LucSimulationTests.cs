namespace Lingran.UdpCarrier.Tests;

/// <summary>
/// Virtual-time simulator tests. These drive the real LucSession code over the modelled FIFO/loss link;
/// they are simulation evidence, not real-network or A1 measurements.
/// </summary>
public sealed class LucSimulationTests
{
    private static LucSimOptions DatagramOptions(double lossPercent, double linkMbps = 500, double rttMs = 60, bool echo = false)
    {
        return new LucSimOptions
        {
            Label = "test-datagram",
            FlowKind = LucFlowKind.Datagram,
            LinkMbps = linkMbps,
            RttMs = rttMs,
            LossPercent = lossPercent,
            Echo = echo,
            WarmupUs = 1_500_000,
            MeasureUs = 1_500_000,
            DrainUs = 1_200_000,
            InitialRateMbps = 100,
            Seed = 7,
        };
    }

    [Fact]
    public void Sim_Datagram_Loss0_DeliversNearlyAllOfferedBytes_NearCapacity()
    {
        LucRunResult result = LucSimulator.Run(DatagramOptions(0));
        Assert.Null(result.Error);
        Assert.False(result.IsNetworkResult);
        Assert.True(result.ForwardDeliveryRatioBytes >= 0.999, $"delivery {result.ForwardDeliveryRatioBytes:F4}");
        Assert.Equal(0, result.CorruptedUnitsTotalRun);
        double payloadCapacityMbps = 500.0 * 1100.0 / 1154.0;
        Assert.True(result.ForwardAppMbps > payloadCapacityMbps * 0.80, $"forward {result.ForwardAppMbps:F1} Mbps");
        Assert.Equal(0, result.LinkFramesQueueDropped);
    }

    [Fact]
    public void Sim_Datagram_Loss0_SteadyStateSendsNoParity()
    {
        LucRunResult result = LucSimulator.Run(DatagramOptions(0));
        Assert.Null(result.Error);
        Assert.True(result.FecSymbolOverheadRatio <= 0.01, $"fec overhead {result.FecSymbolOverheadRatio:F4}");
        Assert.True(result.FecLossEstimateAtMeasureEnd <= 0.002, $"loss estimate {result.FecLossEstimateAtMeasureEnd:F4}");
    }

    [Fact]
    public void Sim_Datagram_Loss5_FecRecoversBlocks_AndDeliveryStaysHigh()
    {
        LucRunResult result = LucSimulator.Run(DatagramOptions(5));
        Assert.Null(result.Error);
        Assert.True(result.BlocksDecoded > 0);
        Assert.True(result.FecRecoveredUnits > 0);
        Assert.True(result.ForwardDeliveryRatioBytes >= 0.99, $"delivery {result.ForwardDeliveryRatioBytes:F4}");
        Assert.Equal(0, result.CorruptedUnitsTotalRun);
        Assert.True(result.FecSymbolOverheadRatio > 0.05, $"fec overhead {result.FecSymbolOverheadRatio:F4}");
        Assert.True(result.FecSymbolOverheadRatio < 0.40, $"fec overhead {result.FecSymbolOverheadRatio:F4}");
    }

    [Fact]
    public void Sim_Datagram_Loss20_FecExtendsRecoveryBeyondSystematicLoss()
    {
        LucRunResult result = LucSimulator.Run(DatagramOptions(20, linkMbps: 300, rttMs: 60));
        Assert.Null(result.Error);
        Assert.True(result.BlocksDecoded > 0);
        Assert.True(result.FecRecoveredUnits > 0);
        Assert.True(result.FecSymbolOverheadRatio > 0.15, $"fec overhead {result.FecSymbolOverheadRatio:F4}");
        Assert.Equal(0, result.CorruptedUnitsTotalRun);
    }

    [Fact]
    public void Sim_Stream_Loss5_ReliableOrderedDelivery()
    {
        var options = new LucSimOptions
        {
            Label = "test-stream",
            FlowKind = LucFlowKind.Stream,
            LinkMbps = 300,
            RttMs = 60,
            LossPercent = 5,
            Echo = true,
            WarmupUs = 1_500_000,
            MeasureUs = 1_000_000,
            DrainUs = 3_000_000,
            InitialRateMbps = 100,
            Seed = 11,
        };
        LucRunResult result = LucSimulator.Run(options);
        Assert.Null(result.Error);
        Assert.True(result.DeliveryRatioBytes >= 0.999, $"echo delivery {result.DeliveryRatioBytes:F4}");
        Assert.True(result.ForwardDeliveryRatioBytes >= 0.999, $"forward delivery {result.ForwardDeliveryRatioBytes:F4}");
        Assert.Equal(0, result.CorruptedUnitsTotalRun);
        Assert.True(result.ForwardAppMbps > 50, $"forward {result.ForwardAppMbps:F1} Mbps");
    }

    [Fact]
    public void Sim_FixedSeed_IsDeterministic()
    {
        LucRunResult a = LucSimulator.Run(DatagramOptions(5, linkMbps: 300));
        LucRunResult b = LucSimulator.Run(DatagramOptions(5, linkMbps: 300));
        Assert.Null(a.Error);
        Assert.Equal(a.ForwardDeliveryRatioBytes, b.ForwardDeliveryRatioBytes);
        Assert.Equal(a.ForwardAppMbps, b.ForwardAppMbps);
        Assert.Equal(a.BlocksDecoded, b.BlocksDecoded);
        Assert.Equal(a.FecRecoveredUnits, b.FecRecoveredUnits);
        Assert.Equal(a.LinkFramesLost, b.LinkFramesLost);
    }

    [Fact]
    public void Sim_Aead_Datagram_Loss5_DeliveryComplete()
    {
        LucSimOptions options = DatagramOptions(5, linkMbps: 400);
        options.UseAead = true;
        LucRunResult result = LucSimulator.Run(options);
        Assert.Null(result.Error);
        Assert.Equal("aes-256-gcm", result.Protector);
        Assert.True(result.ForwardDeliveryRatioBytes >= 0.99, $"delivery {result.ForwardDeliveryRatioBytes:F4}");
        Assert.Equal(0, result.CorruptedUnitsTotalRun);
        Assert.Equal(0, result.PacketsDroppedAuth);
    }

    [Fact]
    public void Loopback_RealUdpSockets_Aead_Datagram_Smoke()
    {
        var options = new LucLoopbackOptions
        {
            Label = "test-loopback",
            UseAead = true,
            FlowKind = LucFlowKind.Datagram,
            // Fixed pacing keeps this real-socket smoke test from flaking when the auto CC
            // startup rate lags the echo path under host load (baseline failed 2/5 solo runs
            // with window delivery 0.75-0.77). Throughput is covered by the loopback benchmarks.
            WarmupMs = 500,
            MeasureMs = 1000,
            DrainMs = 300,
            FixedRate = true,
            FixedRateMbps = 100,
            SocketBufferMegabytes = 16,
        };
        LucRunResult result = LucLoopback.Run(options);
        Assert.Null(result.Error);
        Assert.True(result.IsProcessCpuMeasured);
        Assert.True(result.DeliveredBytes > 0);
        Assert.True(result.DeliveryRatioUnits >= 0.9, $"delivery {result.DeliveryRatioUnits:F4}");
        Assert.Equal(0, result.CorruptedUnitsTotalRun);
        Assert.True(result.StrictCpuSecondsPerGb > 0);
    }
}
