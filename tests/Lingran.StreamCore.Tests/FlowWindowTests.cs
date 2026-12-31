using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class FlowWindowTests
{
    [Fact]
    public void DefaultsAndAutoTwoBdpWindowAtHighRtt()
    {
        var cfg = new ProtocolConfig();
        cfg.Validate();
        Assert.Equal(1024, cfg.WindowBlocks);
        Assert.Equal(32L << 20, cfg.FlowWindowBytes);
        Assert.Equal(2.0, cfg.FlowWindowBdpMultiple);
        Assert.Equal(64L << 20, cfg.MaxFlowWindowBytes);
        // 120 ms at 1 Gbps: 2*BDP=30,000,000 B < 32 MiB base, so no expansion and no change at the A1-like cell.
        Assert.Equal(cfg.FlowWindowBytes, StreamSender.EffectiveFlowWindowBytes(cfg, 120, 1_000_000_000));
        // 200 ms at 1 Gbps: 2*BDP=50,000,000 B > 32 MiB base, allowed up to 64 MiB.
        long at200 = StreamSender.EffectiveFlowWindowBytes(cfg, 200, 1_000_000_000);
        Assert.InRange(at200, 49_999_000, 50_001_000);
        // 230 ms at 1 Gbps: 2*BDP=57,500,000 B, still under the 64 MiB cap.
        long at230 = StreamSender.EffectiveFlowWindowBytes(cfg, 230, 1_000_000_000);
        Assert.InRange(at230, 57_499_000, 57_501_000);
        // Very high RTT expands only to MaxFlowWindowBytes (64 MiB), never unbounded.
        Assert.Equal(cfg.MaxFlowWindowBytes, StreamSender.EffectiveFlowWindowBytes(cfg, 500, 1_000_000_000));
        // Low rate remains at the base window even with high RTT.
        Assert.Equal(cfg.FlowWindowBytes, StreamSender.EffectiveFlowWindowBytes(cfg, 230, 100_000_000));
    }

    [Fact]
    public void AutoWindowCanBeDisabledAndIsCappedByWindowBlocks()
    {
        var disabled = new ProtocolConfig { FlowWindowBdpMultiple = 0 };
        disabled.Validate();
        Assert.Equal(disabled.FlowWindowBytes, StreamSender.EffectiveFlowWindowBytes(disabled, 230, 1_000_000_000));
        var small = new ProtocolConfig { K = 8, SymbolBytes = 100, FlowWindowBytes = 64 * 1024, MaxFlowWindowBytes = 256 * 1024, WindowBlocks = 8, FlowWindowBdpMultiple = 2 };
        small.Validate();
        long blockCapacity = 8 * small.AppBytesPerBlock;
        Assert.Equal(blockCapacity, StreamSender.EffectiveFlowWindowBytes(small, 230, 1_000_000_000));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { MaxFlowWindowBytes = 16L << 20 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowBdpMultiple = -0.1 }.Validate());
    }

    [Fact]
    public void SenderUsesExpandedFlowWindowBeyondLegacyBaseAtHighRtt()
    {
        // Scaled configuration: 800-byte blocks. Base window 32 KiB would seal only 40 full blocks; the automatic
        // 2x-BDP target is capped at 64 KiB, which permits 81 full blocks (64800 B) before blocking.
        var cfg = new ProtocolConfig
        {
            K = 8, SymbolBytes = 100, BaseParityRows = 4, MaxExtraRepairRows = 2, AdaptiveParity = false,
            WindowBlocks = 1024, FlowWindowBytes = 32 * 1024, MaxFlowWindowBytes = 64 * 1024, FlowWindowBdpMultiple = 2.0,
            MaxSendBufferBytes = 1 << 20, MaxReceiveBufferBytes = 1 << 20, PrequeuePackets = 192, BurstPackets = 128,
            InitialRateMbps = 100, FloorMbps = 10, ReportIntervalMs = 5, TailFlushMs = 10, KeepAliveIntervalMs = 1000,
            WarmupDurationMs = 0, CloseTimeoutMs = 500,
        };
        cfg.Validate();
        var (sender, _, sendRing, _, _, _) = TestSupport.CreateDirectPair(cfg);
        sender.Controller.OnRttSample(0, 200_000);
        Assert.Equal(200, sender.Controller.SrttMs, 3);
        byte[] payload = TestSupport.MakePattern(71, 80_000);
        sendRing.Write(payload);
        sendRing.CompleteWriting();
        var batch = new List<OutgoingPacket>();
        for (int i = 0; i < 200 && sendRing.Available > 0; i++)
        {
            sender.CollectSendBatch((i + 1) * 1_000_000L, cfg.BurstPackets, batch);
            batch.Clear();
        }
        Assert.True(sender.SealedBlocks > 40, $"expanded window sealed too few blocks: {sender.SealedBlocks}");
        Assert.InRange(sender.SealedBlocks, 60UL, 100UL);
        Assert.True(sender.FlowWindowBlockedCount > 0);
    }
}
