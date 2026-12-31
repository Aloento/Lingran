namespace TsubasaSharp.QuicFec;

/// <summary>Protection mode requested for a QUIC-UDP-FEC/1 flow.</summary>
public enum UdpFecMode
{
    /// <summary>Only small datagrams are duplicated with k=1, r=1; bulk traffic stays PLAIN.</summary>
    Tail = 0,
    /// <summary>Adaptive block parity: large datagrams enter DATA/REPAIR blocks when loss is detected.</summary>
    Block = 1,
    /// <summary>Small datagrams use tail repetition; remaining datagrams use block parity.</summary>
    Both = 2
}

/// <summary>Options of the UDP-only best-effort FEC profile. Disabled by default.</summary>
public sealed class UdpFecOptions
{
    /// <summary>Explicit opt-in for <c>ts1-quic-udp-fec/1</c>; default <see langword="false"/>.</summary>
    public bool Enabled { get; init; }
    /// <summary>Protection mode: tail repetition, adaptive block parity, or both.</summary>
    public UdpFecMode Mode { get; init; } = UdpFecMode.Both;
    /// <summary>Largest UDP payload in bytes eligible for tail repetition; 0 disables tail repetition.</summary>
    public int SmallDatagramBytes { get; init; } = UdpFecProtocol.DefaultSmallDatagramBytes;
    /// <summary>Per-flow token-bucket quota for tail-replicated packets per second.</summary>
    public int SmallMaxPacketsPerSecond { get; init; } = UdpFecProtocol.DefaultSmallMaxPacketsPerSecond;
    /// <summary>Minimum estimated loss probability required before tail repetition is emitted.</summary>
    public double TailMinLoss { get; init; } = UdpFecProtocol.DefaultTailMinLoss;
    /// <summary>Client-only fallback to the ordinary v1 UDP profile on strict ALPN rejection 0x178 before bearer.</summary>
    public bool AllowPlainFallback { get; init; }
    /// <summary>Maximum data symbols per block; range 8..64, default 64.</summary>
    public int MaxBlockK { get; init; } = UdpFecProtocol.DefaultMaxBlockK;
    /// <summary>Maximum repair symbols per block; range 0..96, default 96.</summary>
    public int MaxParityR { get; init; } = UdpFecProtocol.DefaultMaxParityR;
    /// <summary>Maximum symbol width; range 64..1400, default 1400.</summary>
    public int MaxSymbolBytes { get; init; } = UdpFecProtocol.DefaultMaxSymbolBytes;
    /// <summary>Block flush delay from the first DATA symbol; range 1..20 ms, default 5.</summary>
    public int BlockFlushMs { get; init; } = UdpFecProtocol.DefaultBlockFlushMs;
    /// <summary>Target residual block failure probability; range 0.0001..0.05, default 0.002.</summary>
    public double TargetResidual { get; init; } = UdpFecProtocol.DefaultTargetResidual;
    /// <summary>Maximum repair/data ratio per block; range 0..1.25, default 1.25.</summary>
    public double MaxOverheadRatio { get; init; } = UdpFecProtocol.DefaultMaxOverheadRatio;
    /// <summary>Reserved report interval for future UDP_FEC_REPORT; range 20..200 ms, default 50.</summary>
    public int ReportIntervalMs { get; init; } = UdpFecProtocol.DefaultReportIntervalMs;
    /// <summary>Per-flow per-direction receive memory window; 256 KiB..16 MiB, default 1 MiB.</summary>
    public int FlowWindowBytes { get; init; } = UdpFecProtocol.DefaultFlowWindowBytes;
    /// <summary>Per-connection shared receive memory window; 1..64 MiB and at least FlowWindowBytes.</summary>
    public int ConnectionWindowBytes { get; init; } = UdpFecProtocol.DefaultConnectionWindowBytes;
    /// <summary>Maximum active/ahead coded blocks retained per receiver; range 1..32, default 8.</summary>
    public int MaxBlocksAhead { get; init; } = UdpFecProtocol.DefaultMaxBlocksAhead;

    /// <summary>Validates every option value, negotiated capability limits and memory-window relation.</summary>
    public void Validate()
    {
        if (!Enum.IsDefined(Mode)) throw new ArgumentOutOfRangeException(nameof(Mode), "UdpFec mode is not defined.");
        if (SmallDatagramBytes is < 0 or > 1400)
            throw new ArgumentOutOfRangeException(nameof(SmallDatagramBytes), "SmallDatagramBytes must be in 0..1400.");
        if (SmallMaxPacketsPerSecond is < 1 or > 10000)
            throw new ArgumentOutOfRangeException(nameof(SmallMaxPacketsPerSecond), "SmallMaxPacketsPerSecond must be in 1..10000.");
        if (double.IsNaN(TailMinLoss) || double.IsInfinity(TailMinLoss) || TailMinLoss is < 0 or > 0.2)
            throw new ArgumentOutOfRangeException(nameof(TailMinLoss), "TailMinLoss must be a finite value in 0..0.2.");
        if (MaxBlockK is < 8 or > 64)
            throw new ArgumentOutOfRangeException(nameof(MaxBlockK), "MaxBlockK must be in 8..64.");
        if (MaxParityR is < 0 or > 96)
            throw new ArgumentOutOfRangeException(nameof(MaxParityR), "MaxParityR must be in 0..96.");
        if (MaxBlockK + MaxParityR > 255)
            throw new ArgumentOutOfRangeException(nameof(MaxParityR), "MaxBlockK + MaxParityR must not exceed 255.");
        if (MaxSymbolBytes is < 64 or > 1400)
            throw new ArgumentOutOfRangeException(nameof(MaxSymbolBytes), "MaxSymbolBytes must be in 64..1400.");
        if (BlockFlushMs is < 1 or > 20)
            throw new ArgumentOutOfRangeException(nameof(BlockFlushMs), "BlockFlushMs must be in 1..20.");
        if (!double.IsFinite(TargetResidual) || TargetResidual is < 0.0001 or > 0.05)
            throw new ArgumentOutOfRangeException(nameof(TargetResidual), "TargetResidual must be a finite value in 0.0001..0.05.");
        if (!double.IsFinite(MaxOverheadRatio) || MaxOverheadRatio is < 0 or > 1.25)
            throw new ArgumentOutOfRangeException(nameof(MaxOverheadRatio), "MaxOverheadRatio must be a finite value in 0..1.25.");
        if (ReportIntervalMs is < 20 or > 200)
            throw new ArgumentOutOfRangeException(nameof(ReportIntervalMs), "ReportIntervalMs must be in 20..200.");
        if (FlowWindowBytes is < 256 * 1024 or > 16 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(FlowWindowBytes), "FlowWindowBytes must be in 256 KiB..16 MiB.");
        if (ConnectionWindowBytes is < 1024 * 1024 or > 64 * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(ConnectionWindowBytes), "ConnectionWindowBytes must be in 1 MiB..64 MiB.");
        if (ConnectionWindowBytes < FlowWindowBytes)
            throw new ArgumentOutOfRangeException(nameof(ConnectionWindowBytes), "ConnectionWindowBytes must be at least FlowWindowBytes.");
        if (MaxBlocksAhead is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(MaxBlocksAhead), "MaxBlocksAhead must be in 1..32.");
        ToCapabilities().Validate();
    }

    /// <summary>Builds the six-byte capability record advertised for this profile.</summary>
    public FecCapabilities ToCapabilities() => new(
        QuicFecProtocol.Version, FecCapabilityFlags.UdpFec,
        (byte)MaxBlockK, (byte)MaxParityR, (ushort)MaxSymbolBytes);
}
