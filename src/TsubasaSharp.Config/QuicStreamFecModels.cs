namespace TsubasaSharp.Config;

/// <summary>
/// Opt-in QUIC-FEC/1 tuning (ALPN <c>ts1-quic-fec/1</c>). Disabled by default and only
/// effective when enabled; the M2 profile implements TCP CDRL over QUIC DATAGRAM only.
/// </summary>
public sealed record QuicStreamFecConfig
{
    /// <summary>Enable the QUIC-FEC/1 profile. Default false keeps QUIC-STREAM/1 behavior unchanged.</summary>
    public bool Enabled { get; init; }

    /// <summary>Offer TCP CDRL flows. Default true; this profile requires TCP FEC when enabled.</summary>
    public bool TcpFec { get; init; } = true;

    /// <summary>Offer UDP CDF associations. Default false; UDP CDF is not implemented, so true is rejected at validation.</summary>
    public bool UdpFec { get; init; }

    /// <summary>Maximum data symbols per block, 8..64. Default 64.</summary>
    public int MaxBlockK { get; init; } = 64;

    /// <summary>Maximum repair symbols per block, 0..96. Default 96.</summary>
    public int MaxParityR { get; init; } = 96;

    /// <summary>Maximum logical symbol size in bytes, 64..1400. Default 1400.</summary>
    public int MaxSymbolBytes { get; init; } = 1400;

    /// <summary>Partial-block flush timer in milliseconds, 1..50. Default 10.</summary>
    public int BlockFlushMs { get; init; } = 10;

    /// <summary>Target residual block failure probability, 0.0001..0.05. Default 0.002.</summary>
    public double TargetResidual { get; init; } = 0.002;

    /// <summary>Maximum repair-to-data ratio allowed by adaptive tuning, 0..1.5. Default 1.25.</summary>
    public double MaxOverheadRatio { get; init; } = 1.25;

    /// <summary>Receiver REPORT interval in milliseconds, 5..100. Default 20.</summary>
    public int ReportIntervalMs { get; init; } = 20;

    /// <summary>Allow feedback-driven additional parity (HARQ). Default true.</summary>
    public bool HarqEnabled { get; init; } = true;

    /// <summary>Allow deadline-driven direct DATA retransmission. Default true.</summary>
    public bool DirectRetransmitEnabled { get; init; } = true;

    /// <summary>Per-direction application receive window in bytes, 1 MiB..64 MiB. Default 32 MiB.</summary>
    public int FlowWindowBytes { get; init; } = 32 * 1024 * 1024;

    /// <summary>Per-connection application window, at least FlowWindowBytes and at most 256 MiB. Default 64 MiB.</summary>
    public int ConnectionWindowBytes { get; init; } = 64 * 1024 * 1024;

    /// <summary>Maximum block states ahead of delivery, 1..512. Default 512.</summary>
    public int MaxBlocksAhead { get; init; } = 512;

    /// <summary>Client-only: retry plain QUIC-STREAM/1 once after ALPN 0x178 refusal before any bearer. Default false.</summary>
    public bool AllowPlainFallback { get; init; }
}
