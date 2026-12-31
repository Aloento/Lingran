namespace TsubasaSharp.Config;

/// <summary>Protection mode for the opt-in QUIC-UDP-FEC/1 profile.</summary>
public enum QuicStreamUdpFecMode
{
    /// <summary>Only small datagrams are duplicated with k=1, r=1; bulk traffic stays PLAIN.</summary>
    Tail = 0,
    /// <summary>Adaptive block parity: large datagrams use systematic Cauchy DATA/REPAIR when loss is detected.</summary>
    Block = 1,
    /// <summary>Small datagrams use tail repetition; remaining datagrams use adaptive block parity.</summary>
    Both = 2,
}

/// <summary>
/// Opt-in QUIC-UDP-FEC/1 tuning (ALPN <c>ts1-quic-udp-fec/1</c>) for best-effort UDP exit
/// datagrams. Disabled by default; modes tail, block and both are supported.
/// </summary>
public sealed record QuicStreamUdpFecConfig
{
    /// <summary>Enable the QUIC-UDP-FEC/1 profile. Default false keeps QUIC-STREAM/1 behavior unchanged.</summary>
    public bool Enabled { get; init; }
    /// <summary>Protection mode; default Both. Tail repeats small datagrams, Block adds adaptive Cauchy parity, Both combines them.</summary>
    public QuicStreamUdpFecMode Mode { get; init; } = QuicStreamUdpFecMode.Both;
    /// <summary>Largest UDP payload eligible for tail repetition; 0 disables tail repetition. Range 0..1400, default 128.</summary>
    public int SmallDatagramBytes { get; init; } = 128;
    /// <summary>Per-flow tail-repetition token-bucket quota in packets per second. Range 1..10000, default 200.</summary>
    public int SmallMaxPacketsPerSecond { get; init; } = 200;
    /// <summary>Minimum upper-bound loss estimate that enables tail repetition. Range 0..0.2, default 0.005.</summary>
    public double TailMinLoss { get; init; } = 0.005;
    /// <summary>Client-only: retry plain QUIC-STREAM/1 once after strict ALPN refusal 0x178 before bearer. Default false.</summary>
    public bool AllowPlainFallback { get; init; }
    /// <summary>Maximum data symbols per block; range 8..64, default 64.</summary>
    public int MaxBlockK { get; init; } = 64;
    /// <summary>Maximum repair symbols per block; range 0..96, default 96.</summary>
    public int MaxParityR { get; init; } = 96;
    /// <summary>Maximum symbol width in bytes; range 64..1400, default 1400.</summary>
    public int MaxSymbolBytes { get; init; } = 1400;
    /// <summary>Block flush delay from the first DATA symbol; range 1..20 ms, default 5.</summary>
    public int BlockFlushMs { get; init; } = 5;
    /// <summary>Target residual block failure probability; range 0.0001..0.05, default 0.002.</summary>
    public double TargetResidual { get; init; } = 0.002;
    /// <summary>Maximum repair-to-data ratio per block; range 0..1.25, default 1.25 (allows r=70 for a full k=64 block at exact 40% loss/0.002; partial or high-loss blocks are best effort).</summary>
    public double MaxOverheadRatio { get; init; } = 1.25;
    /// <summary>Reserved report interval for future UDP_FEC_REPORT; range 20..200 ms, default 50.</summary>
    public int ReportIntervalMs { get; init; } = 50;
    /// <summary>Per-flow per-direction receive memory window in bytes; range 256 KiB..16 MiB, default 1 MiB.</summary>
    public int FlowWindowBytes { get; init; } = 1024 * 1024;
    /// <summary>Per-connection shared receive memory window in bytes; 1..64 MiB and at least FlowWindowBytes, default 8 MiB.</summary>
    public int ConnectionWindowBytes { get; init; } = 8 * 1024 * 1024;
    /// <summary>Maximum active/ahead coded blocks retained per receiver; range 1..32, default 8.</summary>
    public int MaxBlocksAhead { get; init; } = 8;
}
