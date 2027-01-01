namespace Lingran.StreamCore;

/// <summary>Protocol, buffer, repair-safety and timing configuration for StreamCore wire v2.</summary>
public sealed class ProtocolConfig
{
    /// <summary>Pacing/congestion strategy; <see cref="RateControlMode.Fate"/> is the default and now uses the
    /// smoothed-delivery, feedback-collapse-resistant Fate implementation. Brutal and Bbr are explicit opt-ins.</summary>
    public RateControlMode RateControlMode { get; init; } = RateControlMode.Fate;
    /// <summary>Fixed sending rate for <see cref="RateControlMode.Brutal"/> in megabits per second. Must be positive in Brutal mode and is ignored otherwise. This is the only fixed-rate control knob; there is no separate FixedRateMbps property.</summary>
    public double BrutalRateMbps { get; init; } = 0.0;
    /// <summary>Max-filter retention for the BBR-style controller's delivered-rate estimate; long enough to survive a congestion epoch without collapsing to the reduced drain rate.</summary>
    public int BbrBandwidthFilterMs { get; init; } = 2000;
    /// <summary>Minimum RTT inflation (above the observed min RTT) that signals a standing queue in the BBR-style controller.</summary>
    public double BbrRttAlarmMinMs { get; init; } = 10.0;
    /// <summary>Upper bound on random-loss delivery-rate compensation in the BBR-style controller.</summary>
    public double BbrMaxLossFactor { get; init; } = 2.5;
    /// <summary>Startup overdrive cap relative to measured delivered rate times loss compensation.</summary>
    public double BbrStartupOvershootCapRatio { get; init; } = 1.25;
    /// <summary>Loss EWMA increase above the slow random-loss baseline that is treated as queue overflow.</summary>
    public double BbrLossSpikeFraction { get; init; } = 0.08;
    /// <summary>Steady-state pacing margin below the estimated delivered rate for the BBR-style controller.</summary>
    public double BbrPacingMargin { get; init; } = 0.04;
    public int K { get; init; } = 64;
    public int SymbolBytes { get; init; } = 1400;
    public int MtuBytes { get; init; } = 1500;
    public int BaseParityRows { get; init; } = 12;
    public int MaxExtraRepairRows { get; init; } = 8;
    public int WindowBlocks { get; init; } = 512;
    public long FlowWindowBytes { get; init; } = 32L << 20;
    public int PrequeuePackets { get; init; } = 192;
    public int BurstPackets { get; init; } = 128;
    public int ReportIntervalMs { get; init; } = 5;
    public int MaxReportEntries { get; init; } = 32;
    public double PacingMargin { get; init; } = 0.012;
    public double ProbeGain { get; init; } = 1.10;
    public int ProbeIntervalRounds { get; init; } = 8;
    public int RoundMs { get; init; } = 50;
    public double InitialRateMbps { get; init; } = 50.0;
    public double FloorMbps { get; init; } = 1.0;
    public double LossAlarmFraction { get; init; } = 0.02;
    public double RttAlarmFraction { get; init; } = 0.25;
    public double RttAlarmMinMs { get; init; } = 15.0;
    public double MaxLossFactor { get; init; } = 1.5;
    public int MinHighRatePackets { get; init; } = 40;
    public int MinLowRatePackets { get; init; } = 100;
    public double StartupExtremeLossFraction { get; init; } = 0.15;
    public double DrainGain { get; init; } = 0.80;
    public double StartupGain { get; init; } = 1.5;
    public double StartupSaturationRatio { get; init; } = 0.80;
    public double StartupOvershootCapRatio { get; init; } = 1.5;
    public int DrainMinRounds { get; init; } = 2;
    public int DrainMaxRounds { get; init; } = 12;
    public int BandwidthFilterMs { get; init; } = 500;
    public int FateWindowMs { get; init; } = 1000;
    public int LossBucketMs { get; init; } = 100;
    public int StartupMaxRounds { get; init; } = 12;
    public int CongestionCooldownRounds { get; init; } = 4;
    public int RepairMinIntervalMs { get; init; } = 25;
    public int RepairMaxPerReport { get; init; } = 4;
    public bool AdaptiveParity { get; init; } = true;
    public int AdaptiveMaxBaseParityRows { get; init; } = 20;
    public double AdaptiveInitialLossEstimate { get; init; } = 0.05;
    public double AdaptiveLossEwmaAlpha { get; init; } = 0.10;
    public int AdaptiveMinDeltaPackets { get; init; } = 64;
    public double AdaptiveZeroLossBelow { get; init; } = 0.005;
    public double AdaptiveLowLossBelow { get; init; } = 0.02;
    public double AdaptiveMidLossBelow { get; init; } = 0.06;
    public double AdaptiveHighLossBelow { get; init; } = 0.12;
    public double AdaptiveZeroLossPacingMargin { get; init; } = 0.004;
    /// <summary>Flush a partial block after this many milliseconds with at least one buffered byte; 0 disables timer flush (still flushes at EOF).</summary>
    public int TailFlushMs { get; init; } = 10;
    /// <summary>Fixed warm-up/keepalive cadence in milliseconds; 0 disables the keepalive timer.</summary>
    public int KeepAliveIntervalMs { get; init; } = 20;
    public int WarmupDurationMs { get; init; } = 1000;
    public int MaxSendBufferBytes { get; init; } = 4 << 20;
    public int MaxReceiveBufferBytes { get; init; } = 4 << 20;
    public int MaxRepairQueueItems { get; init; } = 1024;
    public int MaxRepairQueueBytes { get; init; } = 2 << 20;
    public int RepairBytesPerReport { get; init; } = 8 << 10;
    public int RepairBytesPerSecond { get; init; } = 8 << 20;
    public int MaxDataRepairsBeforeParity { get; init; } = 4;
    public int CloseTimeoutMs { get; init; } = 2000;
    /// <summary>Use Linux sendmmsg/recvmmsg batching for owned connected UDP sockets when the native ABI is available; otherwise fall back to managed per-datagram socket calls.</summary>
    public bool EnableLinuxBatchIo { get; init; } = true;
    /// <summary>Opt-in Linux UDP_SEGMENT (GSO) and UDP_GRO receive offload for owned connected UDP sockets when <see cref="EnableLinuxBatchIo"/> is true; default false. Feature-probe/send failure falls back to sendmmsg/recvmmsg or managed I/O.</summary>
    public bool EnableLinuxUdpOffload { get; init; }

    public int TotalParityRows => (AdaptiveParity ? AdaptiveMaxBaseParityRows : BaseParityRows) + MaxExtraRepairRows;
    public int InitialBaseParityRows => AdaptiveParity ? BaseRowsForLoss(AdaptiveInitialLossEstimate) : BaseParityRows;
    public int BaseRowsForLoss(double lossEstimate)
    {
        if (!AdaptiveParity) return BaseParityRows;
        if (lossEstimate < AdaptiveZeroLossBelow) return 0;
        if (lossEstimate < AdaptiveLowLossBelow) return Math.Min(4, AdaptiveMaxBaseParityRows);
        // Mid-loss (2–6%) uses 8 base rows (12.5% overhead) instead of 12 (18.75%): HARQ parity repairs cover the
        // rare blocks with more than 8 losses, while measured 5% loss improves goodput without decode failures.
        if (lossEstimate < AdaptiveMidLossBelow) return Math.Min(8, AdaptiveMaxBaseParityRows);
        if (lossEstimate < AdaptiveHighLossBelow) return Math.Min(18, AdaptiveMaxBaseParityRows);
        return AdaptiveMaxBaseParityRows;
    }
    public int Stride => (SymbolBytes + 63) & ~63;
    public int PacketWireBytes => StreamCoreWire.HeaderBytes + SymbolBytes;
    public int IpUdpHeaderBytes => 28;
    public int DatagramBytes => PacketWireBytes + IpUdpHeaderBytes;
    public int Ipv6UdpHeaderBytes => 48;
    public int Ipv6DatagramBytes => PacketWireBytes + Ipv6UdpHeaderBytes;
    public int EthernetFrameBytes => DatagramBytes + 14;
    public long AppBytesPerBlock => (long)K * SymbolBytes;

    public void Validate()
    {
        if (RateControlMode is not (RateControlMode.Fate or RateControlMode.Brutal or RateControlMode.Bbr))
            throw new ArgumentOutOfRangeException(nameof(RateControlMode));
        if (RateControlMode == RateControlMode.Brutal && !(BrutalRateMbps > 0 && BrutalRateMbps <= 100_000 && double.IsFinite(BrutalRateMbps)))
            throw new ArgumentOutOfRangeException(nameof(BrutalRateMbps), "BrutalRateMbps must be in (0, 100000] in Brutal mode.");
        if (RateControlMode != RateControlMode.Brutal && !(BrutalRateMbps >= 0 && double.IsFinite(BrutalRateMbps)))
            throw new ArgumentOutOfRangeException(nameof(BrutalRateMbps));
        if (BbrBandwidthFilterMs < RoundMs || BbrBandwidthFilterMs > 60000) throw new ArgumentOutOfRangeException(nameof(BbrBandwidthFilterMs));
        if (!(BbrRttAlarmMinMs >= 0 && BbrRttAlarmMinMs < 5000)) throw new ArgumentOutOfRangeException(nameof(BbrRttAlarmMinMs));
        if (!(BbrMaxLossFactor >= 1.0 && BbrMaxLossFactor <= 4.0)) throw new ArgumentOutOfRangeException(nameof(BbrMaxLossFactor));
        if (!(BbrStartupOvershootCapRatio >= 1.0 && BbrStartupOvershootCapRatio <= 2.0)) throw new ArgumentOutOfRangeException(nameof(BbrStartupOvershootCapRatio));
        if (!(BbrLossSpikeFraction > 0 && BbrLossSpikeFraction <= 0.5)) throw new ArgumentOutOfRangeException(nameof(BbrLossSpikeFraction));
        if (!(BbrPacingMargin >= 0 && BbrPacingMargin < 0.5)) throw new ArgumentOutOfRangeException(nameof(BbrPacingMargin));
        if (K < 1 || K > 64) throw new ArgumentOutOfRangeException(nameof(K), "K must be in 1..64 for the 64-bit mask layout.");
        if (SymbolBytes < 32 || SymbolBytes > 1400) throw new ArgumentOutOfRangeException(nameof(SymbolBytes));
        if (MtuBytes < 576 || MtuBytes > 9000) throw new ArgumentOutOfRangeException(nameof(MtuBytes));
        if (DatagramBytes > MtuBytes) throw new ArgumentOutOfRangeException(nameof(SymbolBytes), $"IPv4+UDP datagram {DatagramBytes} exceeds MTU {MtuBytes}.");
        if (Ipv6DatagramBytes > MtuBytes) throw new ArgumentOutOfRangeException(nameof(SymbolBytes), $"IPv6+UDP datagram {Ipv6DatagramBytes} exceeds MTU {MtuBytes}.");
        if (BaseParityRows < 1 || BaseParityRows > 32) throw new ArgumentOutOfRangeException(nameof(BaseParityRows));
        if (MaxExtraRepairRows < 0 || MaxExtraRepairRows > 32) throw new ArgumentOutOfRangeException(nameof(MaxExtraRepairRows));
        if (AdaptiveParity && (AdaptiveMaxBaseParityRows < 1 || AdaptiveMaxBaseParityRows > 32)) throw new ArgumentOutOfRangeException(nameof(AdaptiveMaxBaseParityRows));
        if (AdaptiveParity && !(AdaptiveInitialLossEstimate >= 0 && AdaptiveInitialLossEstimate < 1)) throw new ArgumentOutOfRangeException(nameof(AdaptiveInitialLossEstimate));
        if (AdaptiveParity && !(AdaptiveLossEwmaAlpha > 0 && AdaptiveLossEwmaAlpha <= 0.5)) throw new ArgumentOutOfRangeException(nameof(AdaptiveLossEwmaAlpha));
        if (AdaptiveParity && AdaptiveMinDeltaPackets < 1) throw new ArgumentOutOfRangeException(nameof(AdaptiveMinDeltaPackets));
        if (AdaptiveParity && !(AdaptiveZeroLossPacingMargin >= 0 && AdaptiveZeroLossPacingMargin < 0.5)) throw new ArgumentOutOfRangeException(nameof(AdaptiveZeroLossPacingMargin));
        if (AdaptiveParity && !(0 <= AdaptiveZeroLossBelow && AdaptiveZeroLossBelow <= AdaptiveLowLossBelow && AdaptiveLowLossBelow <= AdaptiveMidLossBelow && AdaptiveMidLossBelow <= AdaptiveHighLossBelow && AdaptiveHighLossBelow <= 1)) throw new ArgumentOutOfRangeException(nameof(AdaptiveZeroLossBelow), "Adaptive loss thresholds must be nondecreasing in [0,1].");
        if (TotalParityRows > 32) throw new ArgumentOutOfRangeException(nameof(MaxExtraRepairRows), "Total parity rows must be <= 32 for the 32-bit parity mask.");
        if (K + TotalParityRows > 255) throw new ArgumentOutOfRangeException(nameof(BaseParityRows), "K + rows must be <= 255.");
        if (WindowBlocks < 4 || (WindowBlocks & (WindowBlocks - 1)) != 0) throw new ArgumentOutOfRangeException(nameof(WindowBlocks), "WindowBlocks must be a power of two >= 4.");
        if (FlowWindowBytes < AppBytesPerBlock) throw new ArgumentOutOfRangeException(nameof(FlowWindowBytes));
        if (PrequeuePackets < K + (AdaptiveParity ? AdaptiveMaxBaseParityRows : BaseParityRows)) throw new ArgumentOutOfRangeException(nameof(PrequeuePackets));
        if (BurstPackets < 1 || BurstPackets > 1024) throw new ArgumentOutOfRangeException(nameof(BurstPackets));
        if (ReportIntervalMs < 1 || ReportIntervalMs > 1000) throw new ArgumentOutOfRangeException(nameof(ReportIntervalMs));
        if (MaxReportEntries < 1 || MaxReportEntries > StreamCoreWire.MaxReportEntries) throw new ArgumentOutOfRangeException(nameof(MaxReportEntries));
        if (!(PacingMargin >= 0 && PacingMargin < 0.5)) throw new ArgumentOutOfRangeException(nameof(PacingMargin));
        if (!(ProbeGain >= 1.0 && ProbeGain < 2.0)) throw new ArgumentOutOfRangeException(nameof(ProbeGain));
        if (ProbeIntervalRounds < 2 || ProbeIntervalRounds > 1000) throw new ArgumentOutOfRangeException(nameof(ProbeIntervalRounds));
        if (RoundMs < 5 || RoundMs > 1000) throw new ArgumentOutOfRangeException(nameof(RoundMs));
        if (!(InitialRateMbps > 0) || !(FloorMbps > 0)) throw new ArgumentOutOfRangeException(nameof(InitialRateMbps));
        if (!(LossAlarmFraction > 0 && LossAlarmFraction < 1)) throw new ArgumentOutOfRangeException(nameof(LossAlarmFraction));
        if (!(RttAlarmFraction >= 0 && RttAlarmFraction < 2)) throw new ArgumentOutOfRangeException(nameof(RttAlarmFraction));
        if (!(RttAlarmMinMs >= 0)) throw new ArgumentOutOfRangeException(nameof(RttAlarmMinMs));
        if (!(MaxLossFactor >= 1.0 && MaxLossFactor <= 4.0)) throw new ArgumentOutOfRangeException(nameof(MaxLossFactor));
        if (MinHighRatePackets < 1) throw new ArgumentOutOfRangeException(nameof(MinHighRatePackets));
        if (MinLowRatePackets < 1) throw new ArgumentOutOfRangeException(nameof(MinLowRatePackets));
        if (!(StartupExtremeLossFraction > 0 && StartupExtremeLossFraction < 1)) throw new ArgumentOutOfRangeException(nameof(StartupExtremeLossFraction));
        if (!(DrainGain > 0.2 && DrainGain <= 1.0)) throw new ArgumentOutOfRangeException(nameof(DrainGain));
        if (!(StartupGain > 1.0 && StartupGain <= 2.0)) throw new ArgumentOutOfRangeException(nameof(StartupGain));
        if (!(StartupSaturationRatio > 0.5 && StartupSaturationRatio <= 1.0)) throw new ArgumentOutOfRangeException(nameof(StartupSaturationRatio));
        if (!(StartupOvershootCapRatio >= 1.0 && StartupOvershootCapRatio <= 2.0)) throw new ArgumentOutOfRangeException(nameof(StartupOvershootCapRatio));
        if (DrainMinRounds < 1 || DrainMaxRounds < DrainMinRounds || DrainMaxRounds > 64) throw new ArgumentOutOfRangeException(nameof(DrainMinRounds));
        if (BandwidthFilterMs < RoundMs) throw new ArgumentOutOfRangeException(nameof(BandwidthFilterMs));
        if (FateWindowMs < RoundMs) throw new ArgumentOutOfRangeException(nameof(FateWindowMs));
        if (LossBucketMs < 10 || LossBucketMs > FateWindowMs) throw new ArgumentOutOfRangeException(nameof(LossBucketMs));
        if (StartupMaxRounds < 1) throw new ArgumentOutOfRangeException(nameof(StartupMaxRounds));
        if (CongestionCooldownRounds < 0) throw new ArgumentOutOfRangeException(nameof(CongestionCooldownRounds));
        if (RepairMinIntervalMs < 1) throw new ArgumentOutOfRangeException(nameof(RepairMinIntervalMs));
        if (RepairMaxPerReport < 1) throw new ArgumentOutOfRangeException(nameof(RepairMaxPerReport));
        if (TailFlushMs < 0 || TailFlushMs > 5000) throw new ArgumentOutOfRangeException(nameof(TailFlushMs));
        if (KeepAliveIntervalMs < 0 || KeepAliveIntervalMs > 60000) throw new ArgumentOutOfRangeException(nameof(KeepAliveIntervalMs));
        if (WarmupDurationMs < 0 || WarmupDurationMs > 600000) throw new ArgumentOutOfRangeException(nameof(WarmupDurationMs));
        if (MaxSendBufferBytes < SymbolBytes || MaxSendBufferBytes > 256 << 20) throw new ArgumentOutOfRangeException(nameof(MaxSendBufferBytes));
        if (MaxReceiveBufferBytes < AppBytesPerBlock || MaxReceiveBufferBytes > 256 << 20) throw new ArgumentOutOfRangeException(nameof(MaxReceiveBufferBytes), "Receive buffer must hold at least one complete block.");
        if (MaxRepairQueueItems < 1 || MaxRepairQueueItems > 1_000_000) throw new ArgumentOutOfRangeException(nameof(MaxRepairQueueItems));
        if (MaxRepairQueueBytes < PacketWireBytes * 4 || MaxRepairQueueBytes > 256 << 20) throw new ArgumentOutOfRangeException(nameof(MaxRepairQueueBytes));
        if (RepairBytesPerReport < PacketWireBytes || RepairBytesPerReport > 1 << 20) throw new ArgumentOutOfRangeException(nameof(RepairBytesPerReport));
        if (RepairBytesPerSecond < PacketWireBytes * 10 || RepairBytesPerSecond > 256 << 20) throw new ArgumentOutOfRangeException(nameof(RepairBytesPerSecond));
        if (MaxDataRepairsBeforeParity < 1 || MaxDataRepairsBeforeParity > 1024) throw new ArgumentOutOfRangeException(nameof(MaxDataRepairsBeforeParity));
        if (CloseTimeoutMs < 1 || CloseTimeoutMs > 60000) throw new ArgumentOutOfRangeException(nameof(CloseTimeoutMs));
    }
}
