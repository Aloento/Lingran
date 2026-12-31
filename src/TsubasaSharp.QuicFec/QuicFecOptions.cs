namespace TsubasaSharp.QuicFec;

/// <summary>
/// Default-disabled configuration surface for the QUIC-FEC/1 profile. Production
/// QUIC-STREAM/1 behavior stays untouched unless Enabled is explicitly opted in.
/// Enabled defaults to false; UdpFec defaults to false until the CDF kernel exists.
/// </summary>
public sealed class QuicFecOptions
{
    /// <summary>Master switch; false keeps the production v1 stream profile untouched.</summary>
    public bool Enabled { get; set; }

    /// <summary>Offer TCP CDRL flows when enabled.</summary>
    public bool TcpFec { get; set; } = true;

    /// <summary>Offer UDP CDF associations. Reserved and not implemented: runtime validation rejects an enabled UDP FEC profile; UDP associations fail closed under QUIC-FEC/1.</summary>
    public bool UdpFec { get; set; }

    /// <summary>Advertised maximum data symbols per block (8..64).</summary>
    public byte MaxBlockK { get; set; } = QuicFecProtocol.DefaultMaxBlockK;

    /// <summary>Advertised maximum repair rows per block (0..96).</summary>
    public byte MaxParityR { get; set; } = QuicFecProtocol.DefaultMaxParityR;

    /// <summary>Advertised maximum symbol size (64..1400).</summary>
    public ushort MaxSymbolBytes { get; set; } = QuicFecProtocol.DefaultMaxSymbolBytes;

    /// <summary>TCP partial-block flush timer in milliseconds (1..50).</summary>
    public int BlockFlushMs { get; set; } = QuicFecProtocol.DefaultBlockFlushMs;

    /// <summary>Target residual block failure probability (0.0001..0.05).</summary>
    public double TargetResidual { get; set; } = 0.002;

    /// <summary>Maximum parity-to-data ratio r/k allowed by tuning (0..1.5).</summary>
    public double MaxOverheadRatio { get; set; } = 1.25;

    /// <summary>REPORT interval in milliseconds (5..100).</summary>
    public int ReportIntervalMs { get; set; } = QuicFecProtocol.DefaultReportIntervalMs;

    /// <summary>Enable feedback-driven additional parity.</summary>
    public bool HarqEnabled { get; set; } = true;

    /// <summary>Enable deadline-driven direct retransmission of missing DATA.</summary>
    public bool DirectRetransmitEnabled { get; set; } = true;

    /// <summary>Per-direction application window in bytes (1..64 MiB).</summary>
    public int FlowWindowBytes { get; set; } = QuicFecProtocol.DefaultFlowWindowBytes;

    /// <summary>Per-connection application window in bytes (&gt;= FlowWindowBytes, &lt;=256 MiB).</summary>
    public int ConnectionWindowBytes { get; set; } = QuicFecProtocol.DefaultConnectionWindowBytes;

    /// <summary>Maximum number of block states ahead of the delivery cursor (1..512).</summary>
    public int MaxBlocksAhead { get; set; } = QuicFecProtocol.DefaultMaxBlocksAhead;

    /// <summary>Allow explicit legacy fallback only on ALPN 0x178 before any bearer is sent.</summary>
    public bool AllowPlainFallback { get; set; }

    /// <summary>Returns the capability record implied by this options instance.</summary>
    public FecCapabilities ToCapabilities() => new(
        QuicFecProtocol.Version,
        FecCapabilityFlags.FeedbackV2
        | (TcpFec ? FecCapabilityFlags.TcpFec : FecCapabilityFlags.None)
        | (UdpFec ? FecCapabilityFlags.UdpFec : FecCapabilityFlags.None),
        MaxBlockK,
        MaxParityR,
        MaxSymbolBytes);

    /// <summary>Validates bounds and cross-field invariants; throws on invalid configuration.</summary>
    public void Validate()
    {
        var helloError = ToCapabilities().Validate();
        if (helloError != FecProtocolError.None) throw new ArgumentOutOfRangeException(nameof(MaxBlockK), "Invalid FEC capability limits: " + helloError + ".");
        if (!TcpFec && !UdpFec) throw new ArgumentOutOfRangeException(nameof(TcpFec), "At least one of TcpFec or UdpFec must be enabled when Enabled is true.");
        if (BlockFlushMs is < 1 or > 50) throw new ArgumentOutOfRangeException(nameof(BlockFlushMs));
        if (double.IsNaN(TargetResidual) || TargetResidual is < 0.0001 or > 0.05) throw new ArgumentOutOfRangeException(nameof(TargetResidual));
        if (double.IsNaN(MaxOverheadRatio) || MaxOverheadRatio is < 0 or > 1.5) throw new ArgumentOutOfRangeException(nameof(MaxOverheadRatio));
        if (ReportIntervalMs is < 5 or > 100) throw new ArgumentOutOfRangeException(nameof(ReportIntervalMs));
        if (FlowWindowBytes is < 1024 * 1024 or > 64 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(FlowWindowBytes));
        if (ConnectionWindowBytes < FlowWindowBytes || ConnectionWindowBytes > 256 * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(ConnectionWindowBytes));
        if (MaxBlocksAhead is < 1 or > 512) throw new ArgumentOutOfRangeException(nameof(MaxBlocksAhead));
    }
}
