namespace Lingran.Config;

/// <summary>Optional client-only wire-look profile layered on the HTTP/3 exit carrier.</summary>
public enum QuicStreamLookProfile
{
    /// <summary>No look emulation: the platform HTTP/3 client uses its normal TLS/QUIC stack.</summary>
    Default = 0,

    /// <summary>Managed client-only U2 look profile for the HTTP/3 exit carrier.</summary>
    U2Look = 1,
}

/// <summary>
/// Optional tuning for the client QUIC-STREAM/1 carrier (ALPN <c>ts1-quic-stream/1</c>).
/// QUIC-STREAM/1 is the v1 client path whenever this section is omitted; omission simply
/// keeps the measured profile defaults. Trust anchors are supplied by the operator with the
/// CLI --trust-root file and are never stored in config.
/// </summary>
public sealed record ClientQuicStreamConfig
{
    private readonly QuicStreamCongestionControl? _congestionControl;

    /// <summary>Carrier profile used for every configured node. Omitted in JSON means <see cref="QuicStreamProfile.LegacyV0"/>.</summary>
    /// <remarks>
    /// <see cref="QuicStreamProfile.StreamCoreV1"/> selects the explicit per-flow StreamCore+TLS carrier and
    /// rejects QUIC-only opt-ins (<c>enableDatagrams</c>, <c>fec</c>, <c>udpFec</c>, <c>lookProfile</c>);
    /// strict trust anchors still come from the host/CLI <c>--trust-root</c> input and node TLS fields
    /// (<c>endpoint</c>, <c>serverName</c>) are validated exactly as for the other profiles.
    /// </remarks>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.LegacyV0;

    /// <summary>
    /// TLS 1.3 backend for <see cref="QuicStreamProfile.StreamCoreV1"/> only. Omitted means <see cref="QuicStreamTlsBackend.Auto"/>
    /// (native SslStream where TLS 1.3 is supported, portable pure C# TLS 1.3 on Windows 10). A non-Auto value is rejected
    /// for every other profile.
    /// </summary>
    public QuicStreamTlsBackend TlsBackend { get; init; } = QuicStreamTlsBackend.Auto;

    /// <summary>Optional client-only wire-look profile. Omitted in JSON means <see cref="QuicStreamLookProfile.Default"/>; <c>u2Look</c> requires <see cref="QuicStreamProfile.Http3Exit"/>.</summary>
    public QuicStreamLookProfile LookProfile { get; init; } = QuicStreamLookProfile.Default;

    /// <summary>Per-stream QUIC receive window; power of two in 1..64 MiB. Defaults to 16 MiB.</summary>
    public int StreamReceiveWindowBytes { get; init; } = ConfigDefaults.QuicStreamStreamReceiveWindowBytes;

    /// <summary>Per-stream QUIC receive buffer in 4 KiB..1 MiB. Defaults to 64 KiB. Unused by T1 (tlsTcpV1 rejects a non-default value; the legacyV0 primary still consumes it when tcpFallback is true).</summary>
    public int StreamReceiveBufferBytes { get; init; } = ConfigDefaults.QuicStreamStreamReceiveBufferBytes;

    /// <summary>T1/TLS-TCP per-flow receive window in 4 KiB..16 MiB. Defaults to 4 MiB. Used only with tlsTcpV1 or legacyV0+tcpFallback.</summary>
    public int TlsTcpFlowWindowBytes { get; init; } = ConfigDefaults.TlsTcpFlowWindowBytes;

    /// <summary>Connection-level QUIC flow-control window; power of two in 4 KiB..256 MiB. Defaults to 64 MiB.</summary>
    public int ConnectionFlowControlWindowBytes { get; init; } = ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes;

    /// <summary>
    /// Bounded congestion control algorithm. When omitted, <see cref="QuicStreamProfile.LegacyV0"/> uses BBR and
    /// the other profiles use CUBIC. Set <see cref="QuicStreamCongestionControl.Cubic"/> explicitly to opt out of BBR.
    /// </summary>
    public QuicStreamCongestionControl CongestionControl
    {
        get => _congestionControl ?? (Profile == QuicStreamProfile.LegacyV0 ? QuicStreamCongestionControl.Bbr : QuicStreamCongestionControl.Cubic);
        init => _congestionControl = value;
    }

    /// <summary>
    /// Optional BBR sender inflight-guard gain for plain legacyV0 QUIC-STREAM/1 TCP flows. Omitted selects
    /// 1.5 when the effective congestion control is BBR; 0 explicitly disables the guard; 1.0..2.0 enables
    /// it with that gain. The guard only limits how many application bytes the local sender queues in
    /// MsQuic. Explicit non-zero values are rejected for non-legacy profiles or non-BBR congestion control.
    /// </summary>
    public double? BbrInflightGain { get; init; }

    /// <summary>
    /// Explicit UDP-unavailable TCP fallback policy for the legacy QUIC-STREAM/1 primary: when true, the
    /// client composes a QUIC primary exit and a T1/TLS-TCP fallback exit for every node. Fallback is used
    /// only when the UDP carrier is unavailable or loses connectivity (with bounded recovery probes), never
    /// on an ordinary packet loss signal or a target-level exit refusal. Default false keeps the UDP-only
    /// path unchanged; rejected for non-legacy profiles.
    /// </summary>
    public bool TcpFallback { get; init; }

    /// <summary>Opt-in RFC 9221 QUIC DATAGRAM offer for the optional UDP exit. Default false.</summary>
    /// <remarks>Rejected when true under <see cref="QuicStreamProfile.Http3Exit"/> and <see cref="QuicStreamProfile.StreamCoreV1"/>.</remarks>
    public bool EnableDatagrams { get; init; }

    /// <summary>Opt-in QUIC-FEC/1 tuning; disabled by default.</summary>
    /// <remarks>Any non-default value or enablement is rejected under <see cref="QuicStreamProfile.StreamCoreV1"/>.</remarks>
    public QuicStreamFecConfig Fec { get; init; } = new();

    /// <summary>Opt-in QUIC-UDP-FEC/1 tuning for best-effort UDP exit datagrams; disabled by default.</summary>
    /// <remarks>Any non-default value or enablement is rejected under <see cref="QuicStreamProfile.StreamCoreV1"/>.</remarks>
    public QuicStreamUdpFecConfig UdpFec { get; init; } = new();

    public bool Equals(ClientQuicStreamConfig? other) =>
        other is not null
        && Profile == other.Profile
        && TlsBackend == other.TlsBackend
        && LookProfile == other.LookProfile
        && StreamReceiveWindowBytes == other.StreamReceiveWindowBytes
        && StreamReceiveBufferBytes == other.StreamReceiveBufferBytes
        && TlsTcpFlowWindowBytes == other.TlsTcpFlowWindowBytes
        && ConnectionFlowControlWindowBytes == other.ConnectionFlowControlWindowBytes
        && CongestionControl == other.CongestionControl
        && BbrInflightGain == other.BbrInflightGain
        && TcpFallback == other.TcpFallback
        && EnableDatagrams == other.EnableDatagrams
        && Equals(Fec, other.Fec)
        && Equals(UdpFec, other.UdpFec);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Profile);
        hash.Add(TlsBackend);
        hash.Add(LookProfile);
        hash.Add(StreamReceiveWindowBytes);
        hash.Add(StreamReceiveBufferBytes);
        hash.Add(TlsTcpFlowWindowBytes);
        hash.Add(ConnectionFlowControlWindowBytes);
        hash.Add(CongestionControl);
        hash.Add(BbrInflightGain);
        hash.Add(TcpFallback);
        hash.Add(EnableDatagrams);
        hash.Add(Fec);
        hash.Add(UdpFec);
        return hash.ToHashCode();
    }
}
