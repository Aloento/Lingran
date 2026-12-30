namespace TsubasaSharp.Config;

/// <summary>
/// Optional tuning for the client QUIC-STREAM/1 carrier (ALPN <c>ts1-quic-stream/1</c>).
/// QUIC-STREAM/1 is the v1 client path whenever this section is omitted; omission simply
/// keeps the measured profile defaults. Trust anchors are supplied by the operator with the
/// CLI --trust-root file and are never stored in config.
/// </summary>
public sealed record ClientQuicStreamConfig
{
    /// <summary>Carrier profile used for every configured node. Omitted in JSON means <see cref="QuicStreamProfile.LegacyV0"/>.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.LegacyV0;

    /// <summary>Per-stream QUIC receive window; power of two in 1..64 MiB. Defaults to 16 MiB.</summary>
    public int StreamReceiveWindowBytes { get; init; } = ConfigDefaults.QuicStreamStreamReceiveWindowBytes;

    /// <summary>Per-stream receive buffer in 4 KiB..1 MiB. Defaults to 64 KiB.</summary>
    public int StreamReceiveBufferBytes { get; init; } = ConfigDefaults.QuicStreamStreamReceiveBufferBytes;

    /// <summary>Connection-level QUIC flow-control window; power of two in 4 KiB..256 MiB. Defaults to 64 MiB.</summary>
    public int ConnectionFlowControlWindowBytes { get; init; } = ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes;

    /// <summary>Bounded congestion control algorithm. Defaults to CUBIC; BBR is explicit A/B only.</summary>
    public QuicStreamCongestionControl CongestionControl { get; init; } = QuicStreamCongestionControl.Cubic;

    /// <summary>Opt-in RFC 9221 QUIC DATAGRAM offer for the optional UDP exit. Default false.</summary>
    public bool EnableDatagrams { get; init; }

    /// <summary>Opt-in QUIC-FEC/1 tuning; disabled by default.</summary>
    public QuicStreamFecConfig Fec { get; init; } = new();

    public bool Equals(ClientQuicStreamConfig? other) =>
        other is not null
        && Profile == other.Profile
        && StreamReceiveWindowBytes == other.StreamReceiveWindowBytes
        && StreamReceiveBufferBytes == other.StreamReceiveBufferBytes
        && ConnectionFlowControlWindowBytes == other.ConnectionFlowControlWindowBytes
        && CongestionControl == other.CongestionControl
        && EnableDatagrams == other.EnableDatagrams
        && Equals(Fec, other.Fec);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Profile);
        hash.Add(StreamReceiveWindowBytes);
        hash.Add(StreamReceiveBufferBytes);
        hash.Add(ConnectionFlowControlWindowBytes);
        hash.Add(CongestionControl);
        hash.Add(EnableDatagrams);
        hash.Add(Fec);
        return hash.ToHashCode();
    }
}
