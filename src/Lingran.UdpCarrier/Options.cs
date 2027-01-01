namespace Lingran.UdpCarrier;

/// <summary>Immutable-after-use configuration for a LUC/1 session. Every value is explicit; nothing is silently negotiated below the configured geometry.</summary>
public sealed class LucCarrierOptions
{
    /// <summary>Block data slots (logical sequence space per block). 1..64.</summary>
    public int BlockK { get; init; } = 64;
    /// <summary>Bytes in one DATA/PARITY plaintext body (DATA carries a 2-byte inner length prefix).</summary>
    public int SymbolBytes { get; init; } = 1202;
    /// <summary>Maximum delay before a partially filled block is sealed and sent, microseconds.</summary>
    public int BlockFlushUs { get; init; } = 4_000;
    public bool FecEnabled { get; init; } = true;
    public double TargetResidual { get; init; } = 0.002;
    public int MaxParityR { get; init; } = 32;
    public double MaxOverheadRatio { get; init; } = 0.5;
    public int LossWindowBlocks { get; init; } = 64;

    /// <summary>Fixed-rate (Brutal-like) ablation control. Production-facing mode is auto; fixed ignores bandwidth discovery.</summary>
    public bool FixedRate { get; init; }
    public double FixedRateMbps { get; init; } = 950;
    public double InitialRateMbps { get; init; } = 50;
    public double MinRateMbps { get; init; } = 2;
    public double MaxRateMbps { get; init; } = 2000;
    public double StartupGain { get; init; } = 1.65;
    /// <summary>Minimum receiver-rate growth per round that keeps Startup searching; must be below StartupGain - 1 for slow, conservative startup probes.</summary>
    public double StartupMinGrowthFraction { get; init; } = 0.05;
    public double DrainGain { get; init; } = 0.95;
    public double CruiseGain { get; init; } = 0.98;
    public double ProbeGain { get; init; } = 1.01;
    public int CruiseRounds { get; init; } = 6;
    public double BandwidthWindowRtts { get; init; } = 2.0;
    public long MinBandwidthWindowUs { get; init; } = 300_000;
    public long MinRateSampleIntervalUs { get; init; } = 2000;
    public double CwndGain { get; init; } = 2.0;
    /// <summary>Inflight cap during Startup, expressed as a fraction of BDP. Kept near 1 so the startup probe cannot dump a full extra BDP into a shallow bottleneck queue before RTT feedback arrives.</summary>
    public double StartupCwndGain { get; init; } = 1.05;
    /// <summary>Hold-off after a congestion drain before loss-compensated rate normalization or random-loss samples are trusted again, microseconds (scaled up to 4x SRTT).</summary>
    public long LossNormalizationHoldoffUs { get; init; } = 500_000;
    /// <summary>AEAD wire-sequence count at which the sender starts an authenticated key rotation (must stay well below uint.MaxValue). Test-only overrides may lower it.</summary>
    public uint RekeyThresholdPackets { get; init; } = 0x20000000U;
    /// <summary>How long the sender keeps the old epoch key to retransmit the Rekey control frame, microseconds.</summary>
    public long RekeyTxGraceUs { get; init; } = 2_000_000;
    /// <summary>Interval between Rekey control retransmissions under the old key, microseconds.</summary>
    public long RekeyRetransmitUs { get; init; } = 20_000;
    /// <summary>How long the receiver accepts late frames from the previous epoch key after switching, microseconds.</summary>
    public long RekeyRxGraceUs { get; init; } = 4_000_000;
    /// <summary>Idle timeout for an established session with no received datagram, microseconds. 0 disables.</summary>
    public long IdleTimeoutUs { get; init; } = 120_000_000;
    /// <summary>Upper clamp for 1/(1-loss) rate normalization; bounds any residual misclassification of congestion loss as random loss.</summary>
    public double MaxLossNormalization { get; init; } = 1.25;
    public double MinCwndBytes { get; init; } = 512 * 1024;
    /// <summary>Hard ceiling on congestion window / in-flight bytes (bounds per-session sender memory).</summary>
    public double MaxCwndBytes { get; init; } = 64 * 1024 * 1024;
    public double QueueDelayMinUs { get; init; } = 1_500;
    public double QueueDelayMinRttFraction { get; init; } = 0.015;

    public int PacerBurstUs { get; init; } = 250;
    public long FeedbackMinIntervalUs { get; init; } = 500;
    public int MaxFeedbackEntriesPerFrame { get; init; } = LucProtocol.MaxFeedbackEntriesPerFrame;
    public int MaxPendingFeedbackEntries { get; init; } = 96;
    public int BlockDeadlineMinUs { get; init; } = 40_000;
    public int BlockDeadlineMaxUs { get; init; } = 500_000;
    public long HandshakeTimeoutUs { get; init; } = 5_000_000;
    public long HandshakeRetransmitUs { get; init; } = 200_000;
    public long ControlRetransmitUs { get; init; } = 150_000;
    public long PingIntervalUs { get; init; } = 500_000;
    public long SenderBlockTimeoutMinUs { get; init; } = 200_000;
    /// <summary>Receiver re-NACK period for reliable Stream gaps (lost NACKs or lost retransmissions are retried until filled).</summary>
    public long NackRetryIntervalUs { get; init; } = 100_000;
    public int RttRingSize { get; init; } = 65_536;
    public int MaxActiveRecvBlocks { get; init; } = 1024;
    public int MaxReassemblyUnits { get; init; } = 65_536;
    public int MaxPendingRetransmits { get; init; } = 4096;
    public int ReceiveWindowUnits { get; init; } = 65_536;
    public uint ReceiveCreditWindowBytes { get; init; } = LucProtocol.DefaultReceiveCreditWindowBytes;

    /// <summary>Use AES-256-GCM after handshake. False selects the test-only Null protector and is rejected by product wiring.</summary>
    public bool UseAead { get; init; } = true;
    /// <summary>Pre-shared authentication/derivation token; at least 16 bytes.</summary>
    public byte[] Psk { get; init; } = Array.Empty<byte>();
    /// <summary>Static session id for the client role. Zero asks for a random id; tests may pin it.</summary>
    public uint ClientSessionId { get; init; }
    /// <summary>Deterministic nonce seed for tests. Null uses RandomNumberGenerator.</summary>
    public ulong? FixedClientNonce { get; init; }
    public ulong? FixedServerNonce { get; init; }

    /// <summary>Server-side flow admission seam. Null means deny all (safe default for a prototype).</summary>
    public Func<LucFlowOpenRequest, LucFlowOpenStatus>? Authorizer { get; init; }

    public int MaxDatagramPayloadBytes => SymbolBytes - 2;
    public int MaxWirePacketBytes => LucProtocol.HeaderLength + SymbolBytes + LucProtocol.AeadTagLength;

    public void Validate()
    {
        if (BlockK is < 1 or > LucProtocol.MaxBlockK) throw new ArgumentOutOfRangeException(nameof(BlockK), "BlockK must be 1..64.");
        if (SymbolBytes is < LucProtocol.MinSymbolBytes or > LucProtocol.MaxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(SymbolBytes), "SymbolBytes must be 32..1400.");
        if (MaxParityR is < 0 or > LucProtocol.MaxParityR) throw new ArgumentOutOfRangeException(nameof(MaxParityR), "MaxParityR must be 0..32.");
        if (TargetResidual is <= 0 or >= 0.5) throw new ArgumentOutOfRangeException(nameof(TargetResidual));
        if (MaxOverheadRatio is <= 0 or > 1.0) throw new ArgumentOutOfRangeException(nameof(MaxOverheadRatio));
        if (LossWindowBlocks is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(LossWindowBlocks));
        if (!(InitialRateMbps > 0) || !(MinRateMbps > 0) || !(MaxRateMbps >= MinRateMbps)) throw new ArgumentOutOfRangeException(nameof(InitialRateMbps));
        if (!(StartupGain > 0) || !(DrainGain > 0) || !(CruiseGain > 0) || !(ProbeGain > 0)) throw new ArgumentOutOfRangeException(nameof(StartupGain));
        if (CruiseRounds < 1) throw new ArgumentOutOfRangeException(nameof(CruiseRounds));
        if (MaxFeedbackEntriesPerFrame is < 1 or > LucProtocol.MaxFeedbackEntriesPerFrame) throw new ArgumentOutOfRangeException(nameof(MaxFeedbackEntriesPerFrame));
        if (BlockFlushUs < 0 || FeedbackMinIntervalUs < 0) throw new ArgumentOutOfRangeException(nameof(BlockFlushUs));
        if (Psk.Length < 16) throw new ArgumentException("Psk must be at least 16 bytes for the prototype handshake.", nameof(Psk));
        if (RttRingSize < 1024 || (RttRingSize & (RttRingSize - 1)) != 0) throw new ArgumentOutOfRangeException(nameof(RttRingSize), "RttRingSize must be a power of two >= 1024.");
        if (BlockDeadlineMinUs < 1000 || BlockDeadlineMaxUs < BlockDeadlineMinUs) throw new ArgumentOutOfRangeException(nameof(BlockDeadlineMinUs));
        if (FixedRateMbps <= 0) throw new ArgumentOutOfRangeException(nameof(FixedRateMbps));
        if (RekeyThresholdPackets < 8) throw new ArgumentOutOfRangeException(nameof(RekeyThresholdPackets), "RekeyThresholdPackets must be >= 8.");
        if (RekeyTxGraceUs <= 0 || RekeyRetransmitUs <= 0 || RekeyRxGraceUs <= RekeyTxGraceUs) throw new ArgumentOutOfRangeException(nameof(RekeyTxGraceUs));
        if (IdleTimeoutUs < 0) throw new ArgumentOutOfRangeException(nameof(IdleTimeoutUs));
        if (MaxCwndBytes < MinCwndBytes || MaxCwndBytes <= 0) throw new ArgumentOutOfRangeException(nameof(MaxCwndBytes));
        if (!(StartupMinGrowthFraction > 0) || StartupMinGrowthFraction >= 1.0) throw new ArgumentOutOfRangeException(nameof(StartupMinGrowthFraction));
    }
}
