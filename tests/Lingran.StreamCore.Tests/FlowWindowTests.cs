using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class FlowWindowTests
{
    private static ProtocolConfig FlowConfig(long max, long min, double factor, double rateMbps = 100) => new()
    {
        RateControlMode = RateControlMode.Brutal,
        BrutalRateMbps = rateMbps,
        K = 64,
        SymbolBytes = 1400,
        BaseParityRows = 4,
        MaxExtraRepairRows = 4,
        AdaptiveParity = false,
        WindowBlocks = 64,
        FlowWindowBytes = max,
        FlowWindowMinBytes = min,
        FlowWindowRttFactor = factor,
        PrequeuePackets = 192,
        BurstPackets = 32,
        InitialRateMbps = 100,
        FloorMbps = 10,
        ReportIntervalMs = 5,
        TailFlushMs = 2,
        KeepAliveIntervalMs = 1000,
        WarmupDurationMs = 0,
        MaxSendBufferBytes = 256 << 10,
        MaxReceiveBufferBytes = 1 << 20,
        CloseTimeoutMs = 500,
    };

    private static StreamSender CreateSender(ProtocolConfig cfg)
    {
        cfg.Validate();
        var ring = new ByteRingBuffer(cfg.MaxSendBufferBytes);
        var ctx = new StreamCoreSessionContext(StreamCoreSessionId.CreateRandom(), StreamCoreRole.Initiator);
        return new StreamSender(cfg, ring, RateControllerFactory.Create(cfg), ctx);
    }

    [Fact]
    public void Defaults_bound_short_path_backlog_and_validate_flow_window_knobs()
    {
        var config = new ProtocolConfig();
        config.Validate();
        Assert.Equal(512 << 10, config.MaxSendBufferBytes);
        Assert.Equal(0, config.FlowWindowMinBytes);
        Assert.Equal(1.25, config.FlowWindowRttFactor);
        Assert.Equal(32L << 20, config.FlowWindowBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowMinBytes = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowMinBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowMinBytes = (32L << 20) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowRttFactor = 0.99 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowRttFactor = 4.01 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ProtocolConfig { FlowWindowMinBytes = 80000, FlowWindowBytes = 100000 }.Validate());
    }

    [Fact]
    public void Automatic_floor_applies_before_rtt_and_is_capped_by_max_flow_window()
    {
        ProtocolConfig small = FlowConfig(max: 1 << 20, min: 0, factor: 1.25);
        StreamSender sender = CreateSender(small);
        Assert.Equal(768 << 10, sender.CurrentFlowWindowBytes());
        sender.Controller.OnRttSample(0, 120_000);
        Assert.Equal(1 << 20, sender.CurrentFlowWindowBytes());
    }

    [Fact]
    public void Flow_window_grows_with_rate_times_srtt_and_never_exceeds_configured_maximum()
    {
        ProtocolConfig cfg = FlowConfig(max: 4 << 20, min: 512 << 10, factor: 2.0);
        StreamSender sender = CreateSender(cfg);
        Assert.Equal(512 << 10, sender.CurrentFlowWindowBytes());
        // 100 Mbps * (120 ms SRTT + 2*5 ms report cadence) / 8 = 1,625,000 bytes; factor 2 => 3,250,000 bytes.
        sender.Controller.OnRttSample(0, 120_000);
        Assert.Equal(3_250_000, sender.CurrentFlowWindowBytes());
        // Large RTT grows the target above max; the configured cap still bounds buffering.
        sender.Controller.OnRttSample(1_000, 2_000_000);
        Assert.Equal(4 << 20, sender.CurrentFlowWindowBytes());
    }

    [Fact]
    public void Pacing_rate_change_moves_flow_window_with_bdp()
    {
        ProtocolConfig cfg = FlowConfig(max: 8 << 20, min: 0, factor: 1.25, rateMbps: 200);
        StreamSender sender = CreateSender(cfg);
        sender.Controller.OnRttSample(0, 40_000);
        // 200 Mbps * (40 ms SRTT + 2*5 ms report cadence) / 8 = 1,250,000 bytes; factor 1.25 => 1,562,500 bytes.
        Assert.Equal(1_562_500, sender.CurrentFlowWindowBytes());
    }
}
