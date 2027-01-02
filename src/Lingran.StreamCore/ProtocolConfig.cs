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
    public double BbrStartupOvershootCapRatio { get; init; } = 1.18;
    /// <summary>Loss EWMA increase above the slow random-loss baseline that is treated as queue overflow.</summary>
    public double BbrLossSpikeFraction { get; init; } = 0.08;
    /// <summary>Steady-state pacing margin below the estimated delivered rate for the BBR-style controller.</summary>
    public double BbrPacingMargin { get; init; } = 0.04;
    public int K { get; init; } = 64;
    public int SymbolBytes { get; init; } = 1412;
    public int MtuBytes { get; init; } = 1500;
    /// <summary>Enables wire-v3 negotiation (default true): the session announces v3 capability with a reserved-sequence
    /// v2 KeepAlive and switches its own send direction to the compact 27-byte header once the peer announces too.
    /// Receivers always accept v2 and v3 frames; false forces v2-only interop/fallback.</summary>
    public bool EnableWireV3 { get; init; } = true;
    /// <summary>Use the zero-copy shared-listener batch receive path when the transport implements
    /// <see cref="IStreamCoreSyncBatchReceiveTransport"/> (default true). One wait drains up to 32 pooled-buffer
    /// leases and dispatch takes the session gate/timestamp once per batch; false keeps async ReceiveAsync.</summary>
    public bool EnableSharedBatchReceive { get; init; } = true;
    public int BaseParityRows { get; init; } = 12;
    public int MaxExtraRepairRows { get; init; } = 8;
    public int WindowBlocks { get; init; } = 512;
    public long FlowWindowBytes { get; init; } = 32L << 20;
    /// <summary>Minimum sender-side application flow window in bytes; 0 selects the automatic floor (256 KiB, clamped to <see cref="FlowWindowBytes"/>). The effective window grows with pacing rate x SRTT x <see cref="FlowWindowRttFactor"/> up to <see cref="FlowWindowBytes"/>, bounding warmup/application backlog on short paths while keeping high-BDP paths full.</summary>
    public long FlowWindowMinBytes { get; init; } = 0;
    /// <summary>Multiplier applied to pacing-rate x SRTT (BDP) when growing the sender flow window above its floor; must be in [1,4].</summary>
    public double FlowWindowRttFactor { get; init; } = 3.0;
    public int PrequeuePackets { get; init; } = 192;
    public int BurstPackets { get; init; } = 128;
    public int ReportIntervalMs { get; init; } = 5;
    /// <summary>Build reports from the paced send loop and packet receive loops when the report interval elapses, with the timer as an idle fallback. Disable to keep timer-only report cadence (about 15.6 ms on Windows).</summary>
    public bool LoopDrivenReports { get; init; } = true;
    public int MaxReportEntries { get; init; } = 32;
    public double PacingMargin { get; init; } = 0.012;
    public double ProbeGain { get; init; } = 1.10;
    public int ProbeIntervalRounds { get; init; } = 8;
    public int RoundMs { get; init; } = 50;
    public double InitialRateMbps { get; init; } = 50.0;
    /// <summary>Optional BBR startup guard: when positive, Startup begins at min(InitialRateMbps, this rate) and may
    /// climb back toward InitialRateMbps using the configured startup overshoot while feedback stays uncongested.
    /// Zero disables the guard and preserves the historical initial-rate behavior.</summary>
    public double BbrStartupRateGuardMbps { get; init; }
    /// <summary>Opt-in BBR capacity guard: Startup/Drain/queue-inflated loss buckets are not learned as the random path loss baseline.</summary>
    public bool BbrIgnoreCongestedLossBaseline { get; init; }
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
    public int RepairMinIntervalMs { get; init; } = 10;
    /// <summary>Fraction of SRTT used by the repair settle guard; the guard is max(RepairMinIntervalMs, 2*ReportIntervalMs, this*SRTT).</summary>
    public double RepairSettleRttFraction { get; init; } = 0.5;
    public int RepairMaxPerReport { get; init; } = 8;
    /// <summary>Additional parity rows emitted with a reported extra-repair deficit so one lost repair packet does
    /// not force another full round trip. Active only when the adaptive loss estimate is at least
    /// <see cref="RepairRedundancyMinLoss"/>; zero disables the hedge.</summary>
    public int RepairRedundancyRows { get; init; } = 1;
    /// <summary>Minimum adaptive loss EWMA for <see cref="RepairRedundancyRows"/>; default 0.03 keeps zero/one-percent
    /// paths on exact-deficit repair while hedging lossy links where repair packets can themselves be dropped.</summary>
    public double RepairRedundancyMinLoss { get; init; } = 0.03;
    public bool AdaptiveParity { get; init; } = true;
    /// <summary>Scale adaptive base parity rows down for partial blocks that contain fewer than K data symbols.
    /// Flow-window backpressure and tail flushes can seal many short blocks; charging them the full K-symbol row
    /// count turns 8 rows into a large fraction of a 10-30 symbol block and wastes scarce congestion headroom.
    /// Off by default until the opt-in lossyWan profile is A/B validated; full blocks and zero-parity blocks are unchanged.</summary>
    public bool AdaptivePartialBlockParityScaling { get; init; }
    /// <summary>When true, adaptive parity ignores loss samples that would increase base rows while the rate controller
    /// signals congestion (drain/RTT inflation/loss spike). Queue-overflow loss must not be mistaken for random path loss
    /// and converted into extra permanent FEC overhead; zero-loss row reductions still apply. Off by default pending A/B.</summary>
    public bool AdaptiveParitySuppressCongestionExpansion { get; init; }
    public int AdaptiveMaxBaseParityRows { get; init; } = 20;
    public double AdaptiveInitialLossEstimate { get; init; } = 0.02;
    public double AdaptiveLossEwmaAlpha { get; init; } = 0.20;
    public int AdaptiveMinDeltaPackets { get; init; } = 64;
    public double AdaptiveZeroLossBelow { get; init; } = 0.005;
    /// <summary>Legacy tier boundary retained for configuration compatibility; adaptive base rows are selected by <see cref="AdaptiveBlockFailureTarget"/>.</summary>
    public double AdaptiveLowLossBelow { get; init; } = 0.02;
    /// <summary>Upper bound of the mid-loss band that is capped by <see cref="AdaptiveMidLossMaxBaseRows"/>; default 0.075 leaves headroom above a 5% estimate so EWMA sampling noise cannot push the row count into the uncapped high-loss band.</summary>
    public double AdaptiveMidLossBelow { get; init; } = 0.075;
    /// <summary>Legacy tier boundary retained for configuration compatibility; adaptive base rows are selected by <see cref="AdaptiveBlockFailureTarget"/>.</summary>
    public double AdaptiveHighLossBelow { get; init; } = 0.12;
    /// <summary>Target upper bound on the probability that a full block cannot be decoded from its received data plus base parity rows. Rows are the smallest count whose binomial tail P(Binomial(K+rows, loss) &gt; rows) meets this bound (up to AdaptiveMaxBaseParityRows).</summary>
    public double AdaptiveBlockFailureTarget { get; init; } = 0.30;
    /// <summary>Upper bound on adaptive base parity rows while the loss estimate is in [AdaptiveZeroLossBelow, AdaptiveLowLossBelow); default 3. At 1% loss a 3-row block has ~0.5% FEC miss rate and repairs via HARQ, saving one row (~1.5% wire) versus a 4-row high-RTT floor while keeping repair latency bounded.</summary>
    public int AdaptiveLowLossMaxBaseRows { get; init; } = 3;
    /// <summary>Upper bound on adaptive base parity rows while the loss estimate is in [AdaptiveLowLossBelow, AdaptiveMidLossBelow); default 3. At 5% loss a 3-row block uses more extra repair rows than a 5-row block but sends 2-3 fewer base rows per block; local 10-seed WeakNetBench at 120 ms showed higher steady goodput and slightly lower receive CPU with 3 rows than with the target-driven 4-5 rows. The 1% band is unaffected (target-driven one row with the tuned target).</summary>
    public int AdaptiveMidLossMaxBaseRows { get; init; } = 3;
    /// <summary>Base parity rows sealed while the rate controller is in a high-rate regime (Startup/Probe) and the loss-based count is zero. Hedges controller overshoot against zero-parity HARQ tail stalls without adding steady-state zero-loss overhead.</summary>
    public int AdaptiveProbeBaseParityRows { get; init; } = 1;
    public double AdaptiveZeroLossPacingMargin { get; init; } = 0.004;
    /// <summary>Flush a partial block after this many milliseconds with at least one buffered byte; 0 disables timer flush (still flushes at EOF).</summary>
    public int TailFlushMs { get; init; } = 10;
    /// <summary>Fixed warm-up/keepalive cadence in milliseconds; 0 disables the keepalive timer.</summary>
    public int KeepAliveIntervalMs { get; init; } = 20;
    public int WarmupDurationMs { get; init; } = 1000;
    public int MaxSendBufferBytes { get; init; } = 128 << 10;
    public int MaxReceiveBufferBytes { get; init; } = 4 << 20;
    public int MaxRepairQueueItems { get; init; } = 1024;
    public int MaxRepairQueueBytes { get; init; } = 2 << 20;
    public int RepairBytesPerReport { get; init; } = 32 << 10;
    public int RepairBytesPerSecond { get; init; } = 32 << 20;
    public int MaxDataRepairsBeforeParity { get; init; } = 4;
    public int CloseTimeoutMs { get; init; } = 2000;
    /// <summary>Use Linux sendmmsg/recvmmsg batching for owned connected UDP sockets when the native ABI is available; otherwise fall back to managed per-datagram socket calls.</summary>
    public bool EnableLinuxBatchIo { get; init; } = true;
    /// <summary>Opt-in Linux UDP_SEGMENT (GSO) and UDP_GRO receive offload for owned connected UDP sockets when <see cref="EnableLinuxBatchIo"/> is true; default false. Feature-probe/send failure falls back to sendmmsg/recvmmsg or managed I/O.</summary>
    public bool EnableLinuxUdpOffload { get; init; }

    public int TotalParityRows => (AdaptiveParity ? AdaptiveMaxBaseParityRows : BaseParityRows) + MaxExtraRepairRows;
    public int InitialBaseParityRows => AdaptiveParity
        ? RowsForLossTarget(AdaptiveInitialLossEstimate, Math.Max(1e-6, AdaptiveBlockFailureTarget * 0.5))
        : BaseParityRows;
    public int BaseRowsForLoss(double lossEstimate)
        => RowsForLossTarget(lossEstimate, AdaptiveBlockFailureTarget);

    /// <summary>Next adaptive base-row count from the current loss estimate. The EWMA itself supplies smoothing;
    /// the old stricter lowering target kept 5% loss pinned at 7 rows and high RTT forced at least 4 rows at 1%,
    /// which both cost more wire bytes than the repaired HARQ path after the watermark/flow-window fixes.
    /// Below AdaptiveLowLossBelow the row count is still capped by AdaptiveLowLossMaxBaseRows (default 3):
    /// WeakNetBench at 1% loss showed fixed 3 rows beats adaptive/4 rows on both steady goodput and p95, while
    /// 1-2 rows lose to HARQ repair latency unless the failure target itself is raised.</summary>
    internal int NextBaseRowsForLoss(double lossEstimate, double srttMs, int currentRows)
    {
        _ = srttMs;
        _ = currentRows;
        int desiredRows = BaseRowsForLoss(lossEstimate);
        bool lowLossBand = lossEstimate >= AdaptiveZeroLossBelow && lossEstimate < AdaptiveLowLossBelow;
        if (lowLossBand) desiredRows = Math.Min(desiredRows, Math.Max(1, AdaptiveLowLossMaxBaseRows));
        else if (lossEstimate >= AdaptiveLowLossBelow && lossEstimate < AdaptiveMidLossBelow)
            desiredRows = Math.Min(desiredRows, Math.Max(1, AdaptiveMidLossMaxBaseRows));
        return desiredRows;
    }

    /// <summary>Smallest base-row count (up to AdaptiveMaxBaseParityRows) whose block failure bound meets <paramref name="failureTarget"/>.</summary>
    internal int RowsForLossTarget(double lossEstimate, double failureTarget)
    {
        if (!AdaptiveParity) return BaseParityRows;
        if (lossEstimate < AdaptiveZeroLossBelow) return 0;
        // Choose the smallest base-row count whose block failure probability stays below the target. A block
        // decodes when the total lost symbols among its K data symbols and base parity rows do not exceed the
        // parity rows (data losses must not outnumber received parity), hence the binomial tail on K+rows trials.
        // The old coarse tiers over-provisioned (for example 18 rows at 10% loss for a 0.001% failure rate) and
        // under-provisioned 1% loss relative to its wire budget; a quantile target tracks the actual loss estimate.
        double probability = Math.Clamp(lossEstimate, 0.0, 0.99);
        for (int rows = 1; rows <= AdaptiveMaxBaseParityRows; rows++)
        {
            if (BlockFailureBound(K, rows, probability) <= failureTarget) return rows;
        }
        return AdaptiveMaxBaseParityRows;
    }
    /// <summary>Exact binomial upper tail P(Binomial(dataCount + parityRows, lossEstimate) &gt; parityRows).</summary>
    internal static double BlockFailureBound(int dataCount, int parityRows, double lossEstimate)
    {
        if (parityRows < 0) throw new ArgumentOutOfRangeException(nameof(parityRows));
        if (dataCount < 1) throw new ArgumentOutOfRangeException(nameof(dataCount));
        if (!(lossEstimate > 0)) return 0.0;
        if (lossEstimate >= 1.0) return 1.0;
        int trials = dataCount + parityRows;
        double logP = Math.Log(lossEstimate);
        double logOneMinusP = Math.Log(1.0 - lossEstimate);
        double logFactorialTrials = LogFactorial(trials);
        double tail = 0.0;
        for (int lost = parityRows + 1; lost <= trials; lost++)
        {
            double logProbability = logFactorialTrials - LogFactorial(lost) - LogFactorial(trials - lost)
                + lost * logP + (trials - lost) * logOneMinusP;
            tail += Math.Exp(logProbability);
        }
        return Math.Min(1.0, tail);
    }

    private static double LogFactorial(int n)
    {
        double sum = 0.0;
        for (int i = 2; i <= n; i++) sum += Math.Log(i);
        return sum;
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
        // 1412 is the largest payload that fits a 1500-byte IPv6+UDP path with the 40-byte v2 header (40+1412+48=1500); with the v3 compact header the IPv4 datagram is 27+1412+28=1467 bytes.
        if (SymbolBytes < 32 || SymbolBytes > StreamCoreWire.WireMaxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(SymbolBytes));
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
        if (AdaptiveParity && !(AdaptiveBlockFailureTarget > 0 && AdaptiveBlockFailureTarget < 1)) throw new ArgumentOutOfRangeException(nameof(AdaptiveBlockFailureTarget), "AdaptiveBlockFailureTarget must be in (0,1).");
        if (AdaptiveParity && (AdaptiveLowLossMaxBaseRows < 1 || AdaptiveLowLossMaxBaseRows > AdaptiveMaxBaseParityRows)) throw new ArgumentOutOfRangeException(nameof(AdaptiveLowLossMaxBaseRows), "AdaptiveLowLossMaxBaseRows must be in [1, AdaptiveMaxBaseParityRows].");
        if (AdaptiveParity && (AdaptiveMidLossMaxBaseRows < 1 || AdaptiveMidLossMaxBaseRows > AdaptiveMaxBaseParityRows)) throw new ArgumentOutOfRangeException(nameof(AdaptiveMidLossMaxBaseRows), "AdaptiveMidLossMaxBaseRows must be in [1, AdaptiveMaxBaseParityRows].");
        if (AdaptiveParity && (AdaptiveProbeBaseParityRows < 0 || AdaptiveProbeBaseParityRows > AdaptiveMaxBaseParityRows)) throw new ArgumentOutOfRangeException(nameof(AdaptiveProbeBaseParityRows), "AdaptiveProbeBaseParityRows must be in [0, AdaptiveMaxBaseParityRows].");
        if (TotalParityRows > 32) throw new ArgumentOutOfRangeException(nameof(MaxExtraRepairRows), "Total parity rows must be <= 32 for the 32-bit parity mask.");
        if (K + TotalParityRows > 255) throw new ArgumentOutOfRangeException(nameof(BaseParityRows), "K + rows must be <= 255.");
        if (WindowBlocks < 4 || (WindowBlocks & (WindowBlocks - 1)) != 0) throw new ArgumentOutOfRangeException(nameof(WindowBlocks), "WindowBlocks must be a power of two >= 4.");
        if (FlowWindowBytes < AppBytesPerBlock) throw new ArgumentOutOfRangeException(nameof(FlowWindowBytes));
        if (FlowWindowMinBytes < 0 || FlowWindowMinBytes > FlowWindowBytes) throw new ArgumentOutOfRangeException(nameof(FlowWindowMinBytes));
        if (FlowWindowMinBytes > 0 && FlowWindowMinBytes < AppBytesPerBlock) throw new ArgumentOutOfRangeException(nameof(FlowWindowMinBytes), "Explicit flow-window floor must hold at least one complete block.");
        if (!(FlowWindowRttFactor >= 1.0 && FlowWindowRttFactor <= 4.0)) throw new ArgumentOutOfRangeException(nameof(FlowWindowRttFactor));
        if (PrequeuePackets < K + (AdaptiveParity ? AdaptiveMaxBaseParityRows : BaseParityRows)) throw new ArgumentOutOfRangeException(nameof(PrequeuePackets));
        if (BurstPackets < 1 || BurstPackets > 1024) throw new ArgumentOutOfRangeException(nameof(BurstPackets));
        if (ReportIntervalMs < 1 || ReportIntervalMs > 1000) throw new ArgumentOutOfRangeException(nameof(ReportIntervalMs));
        if (MaxReportEntries < 1 || MaxReportEntries > StreamCoreWire.MaxReportEntries) throw new ArgumentOutOfRangeException(nameof(MaxReportEntries));
        if (!(PacingMargin >= 0 && PacingMargin < 0.5)) throw new ArgumentOutOfRangeException(nameof(PacingMargin));
        if (!(ProbeGain >= 1.0 && ProbeGain < 2.0)) throw new ArgumentOutOfRangeException(nameof(ProbeGain));
        if (ProbeIntervalRounds < 2 || ProbeIntervalRounds > 1000) throw new ArgumentOutOfRangeException(nameof(ProbeIntervalRounds));
        if (RoundMs < 5 || RoundMs > 1000) throw new ArgumentOutOfRangeException(nameof(RoundMs));
        if (!(InitialRateMbps > 0) || !(FloorMbps > 0)) throw new ArgumentOutOfRangeException(nameof(InitialRateMbps));
        if (!double.IsFinite(BbrStartupRateGuardMbps) || BbrStartupRateGuardMbps < 0)
            throw new ArgumentOutOfRangeException(nameof(BbrStartupRateGuardMbps));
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
        if (!(RepairSettleRttFraction >= 0 && RepairSettleRttFraction <= 4)) throw new ArgumentOutOfRangeException(nameof(RepairSettleRttFraction));
        if (RepairMaxPerReport < 1) throw new ArgumentOutOfRangeException(nameof(RepairMaxPerReport));
        if (RepairRedundancyRows < 0 || RepairRedundancyRows > 4) throw new ArgumentOutOfRangeException(nameof(RepairRedundancyRows));
        if (!(RepairRedundancyMinLoss >= 0 && RepairRedundancyMinLoss <= 1)) throw new ArgumentOutOfRangeException(nameof(RepairRedundancyMinLoss));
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
