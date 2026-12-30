namespace TsubasaSharp.QuicFec;

/// <summary>Protection mode requested for a QUIC-UDP-FEC/1 flow.</summary>
public enum UdpFecMode
{
    /// <summary>Only small datagrams are duplicated with k=1, r=1; bulk traffic stays PLAIN.</summary>
    Tail = 0,
    /// <summary>Reserved for a later block-profile milestone; rejected by this implementation.</summary>
    Block = 1,
    /// <summary>Reserved for a later combined-profile milestone; rejected by this implementation.</summary>
    Both = 2
}

/// <summary>Options of the UDP-only best-effort FEC profile. Disabled by default.</summary>
public sealed class UdpFecOptions
{
    /// <summary>Explicit opt-in for <c>ts1-quic-udp-fec/1</c>; default <see langword="false"/>.</summary>
    public bool Enabled { get; init; }
    /// <summary>Protection mode; only <see cref="UdpFecMode.Tail"/> is implemented in this milestone.</summary>
    public UdpFecMode Mode { get; init; } = UdpFecMode.Tail;
    /// <summary>Largest UDP payload in bytes eligible for tail repetition; 0 disables tail repetition.</summary>
    public int SmallDatagramBytes { get; init; } = UdpFecProtocol.DefaultSmallDatagramBytes;
    /// <summary>Per-flow token-bucket quota for tail-replicated packets per second.</summary>
    public int SmallMaxPacketsPerSecond { get; init; } = UdpFecProtocol.DefaultSmallMaxPacketsPerSecond;
    /// <summary>Minimum estimated loss probability required before tail repetition is emitted.</summary>
    public double TailMinLoss { get; init; } = UdpFecProtocol.DefaultTailMinLoss;
    /// <summary>Client-only fallback to the ordinary v1 UDP profile on strict ALPN rejection 0x178 before bearer.</summary>
    public bool AllowPlainFallback { get; init; }

    /// <summary>Validates all options and rejects protection modes not implemented by this milestone.</summary>
    public void Validate()
    {
        if (!Enum.IsDefined(Mode)) throw new ArgumentOutOfRangeException(nameof(Mode), "UdpFec mode is not defined.");
        if (Mode != UdpFecMode.Tail)
            throw new NotSupportedException("QUIC-UDP-FEC/1 currently supports only UdpFecMode.Tail; block and both modes are not implemented.");
        if (SmallDatagramBytes is < 0 or > 1400)
            throw new ArgumentOutOfRangeException(nameof(SmallDatagramBytes), "SmallDatagramBytes must be in 0..1400.");
        if (SmallMaxPacketsPerSecond is < 1 or > 10000)
            throw new ArgumentOutOfRangeException(nameof(SmallMaxPacketsPerSecond), "SmallMaxPacketsPerSecond must be in 1..10000.");
        if (double.IsNaN(TailMinLoss) || double.IsInfinity(TailMinLoss) || TailMinLoss is < 0 or > 0.2)
            throw new ArgumentOutOfRangeException(nameof(TailMinLoss), "TailMinLoss must be a finite value in 0..0.2.");
        ToCapabilities().Validate();
    }

    /// <summary>Builds the six-byte capability record advertised for this profile.</summary>
    public FecCapabilities ToCapabilities() => new(
        QuicFecProtocol.Version, FecCapabilityFlags.UdpFec,
        QuicFecProtocol.DefaultMaxBlockK, QuicFecProtocol.DefaultMaxParityR, QuicFecProtocol.DefaultMaxSymbolBytes);
}