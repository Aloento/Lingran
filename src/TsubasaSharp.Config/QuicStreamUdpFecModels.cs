namespace TsubasaSharp.Config;

/// <summary>Protection mode for the opt-in QUIC-UDP-FEC/1 profile.</summary>
public enum QuicStreamUdpFecMode
{
    /// <summary>Only small datagrams are duplicated with k=1, r=1; bulk traffic stays PLAIN.</summary>
    Tail = 0,
    /// <summary>Block mode is reserved for a later milestone and is rejected by this build.</summary>
    Block = 1,
    /// <summary>Combined tail and block mode is reserved for a later milestone and is rejected by this build.</summary>
    Both = 2,
}

/// <summary>
/// Opt-in QUIC-UDP-FEC/1 tuning (ALPN <c>ts1-quic-udp-fec/1</c>) for best-effort UDP exit
/// datagrams. Disabled by default; this build implements tail repetition (k=1, r=1) only.
/// </summary>
public sealed record QuicStreamUdpFecConfig
{
    /// <summary>Enable the QUIC-UDP-FEC/1 profile. Default false keeps QUIC-STREAM/1 behavior unchanged.</summary>
    public bool Enabled { get; init; }
    /// <summary>Protection mode; default Tail. Block and Both are reserved and rejected by this build.</summary>
    public QuicStreamUdpFecMode Mode { get; init; } = QuicStreamUdpFecMode.Tail;
    /// <summary>Largest UDP payload eligible for tail repetition; 0 disables tail repetition. Range 0..1400, default 128.</summary>
    public int SmallDatagramBytes { get; init; } = 128;
    /// <summary>Per-flow tail-repetition token-bucket quota in packets per second. Range 1..10000, default 200.</summary>
    public int SmallMaxPacketsPerSecond { get; init; } = 200;
    /// <summary>Minimum upper-bound loss estimate that enables tail repetition. Range 0..0.2, default 0.005.</summary>
    public double TailMinLoss { get; init; } = 0.005;
    /// <summary>Client-only: retry plain QUIC-STREAM/1 once after strict ALPN refusal 0x178 before bearer. Default false.</summary>
    public bool AllowPlainFallback { get; init; }
}
