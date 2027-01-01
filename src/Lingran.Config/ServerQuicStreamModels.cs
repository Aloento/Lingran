using System.Collections.Immutable;

namespace Lingran.Config;

/// <summary>Congestion control algorithm accepted by the opt-in QUIC-STREAM/1 carrier.</summary>
public enum QuicStreamCongestionControl
{
    Cubic = 0,
    Bbr = 1,
}

/// <summary>TLS 1.3 backend selection for the StreamCoreV1 carrier (never negotiates a version below TLS 1.3).</summary>
public enum QuicStreamTlsBackend
{
    /// <summary>Native SslStream where the platform supports TLS 1.3; portable pure C# TLS 1.3 on Windows 10.</summary>
    Auto = 0,
    /// <summary>Require the platform SslStream provider; fails closed when the platform has no TLS 1.3.</summary>
    Platform = 1,
    /// <summary>Require the portable pure C# TLS 1.3 backend (BouncyCastle, explicit roots, no system trust).</summary>
    Portable = 2,
}

/// <summary>Wire/carrier profile selected for the QUIC-STREAM/1 configuration section.</summary>
public enum QuicStreamProfile
{
    /// <summary>Legacy dedicated QUIC-STREAM/1 listener (ALPN <c>ts1-quic-stream/1</c>), including TS1Q admission on stream 0.</summary>
    LegacyV0 = 0,

    /// <summary>HTTP/3 exit profile layered on the public cover endpoint (ALPN <c>h3</c>, standard HTTP/3 requests).</summary>
    Http3Exit = 1,

    /// <summary>
    /// Explicit StreamCoreV1 carrier profile: one independent StreamCore transport session per
    /// proxied TCP flow, carrying TLS 1.3 inside the StreamCore byte stream (ALPN
    /// <c>ts1-streamcore/1</c>, TS1Q admission inside TLS; no mux, no HTTP/3 cover, and no QUIC
    /// UDP exit, DATAGRAM, QUIC FEC or UDP FEC). The section keeps the existing
    /// bind/port/token-store/allow/TLS-config requirements; UDP and FEC opt-ins are rejected.
    /// </summary>
    StreamCoreV1 = 2,

    /// <summary>
    /// Explicit T1 carrier profile: standard platform TLS 1.3 over a real TCP connection
    /// (ALPN <c>ts1-tls-tcp/1</c>) carrying TS1Q admission and length-framed, credit-windowed
    /// multiplexed TCP exit flows. The quicStream section keeps its bind/port/token-store/allow
    /// fields; QUIC-only tuning and UDP exit/FEC options are rejected. This profile is an
    /// explicit fallback candidate and never changes the default UDP path.
    /// </summary>
    TlsTcpV1 = 3,
}

/// <summary>
/// Optional UDP exit authorization for the QUIC-STREAM/1 listener. Presence of the section opts in
/// to RFC 9221 DATAGRAM negotiation and enables UDP associations only for destinations explicitly
/// listed here; TCP allow rules never authorize UDP.
/// </summary>
public sealed record ServerQuicStreamUdpExitConfig
{
    /// <summary>Destination CIDR and UDP port allow rules. An empty list is invalid.</summary>
    public ImmutableArray<ExitAllowRuleConfig> Allow { get; init; } = [];

    /// <summary>
    /// Explicit receive buffer requested (SO_RCVBUF) on every connected server-side UDP exit socket, 64 KiB..16 MiB.
    /// Defaults to 4 MiB. Linux stores twice the requested value (subject to <c>net.core.rmem_max</c>); this never
    /// changes TCP socket buffers or the QUIC listener socket.
    /// </summary>
    public int SocketReceiveBufferBytes { get; init; } = ConfigDefaults.UdpExitSocketReceiveBufferBytes;

    public bool Equals(ServerQuicStreamUdpExitConfig? other) =>
        other is not null
        && ConfigModelEquality.SequenceEqual(Allow, other.Allow)
        && SocketReceiveBufferBytes == other.SocketReceiveBufferBytes;

    public override int GetHashCode() => HashCode.Combine(ConfigModelEquality.SequenceHash(Allow), SocketReceiveBufferBytes);
}

/// <summary>
/// Opt-in QUIC-STREAM/1 exit listener (ALPN <c>ts1-quic-stream/1</c>). Omitting this
/// section leaves the cover-only host unchanged. The listener is separate from the cover HTTPS
/// endpoint and requires a real bearer token store plus an explicit numeric TCP destination
/// allowlist. The optional <see cref="UdpExit"/> section opts in to the UDP DATAGRAM exit with an
/// independent UDP destination allowlist; omitting it keeps UDP fail-closed.
/// </summary>
public sealed record ServerQuicStreamConfig
{
    private readonly QuicStreamCongestionControl? _congestionControl;

    /// <summary>Carrier profile. Omitted in JSON means <see cref="QuicStreamProfile.LegacyV0"/>.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.LegacyV0;

    /// <summary>
    /// TLS 1.3 backend for <see cref="QuicStreamProfile.StreamCoreV1"/> only. Omitted means <see cref="QuicStreamTlsBackend.Auto"/>.
    /// A non-Auto value is rejected for every other profile.
    /// </summary>
    public QuicStreamTlsBackend TlsBackend { get; init; } = QuicStreamTlsBackend.Auto;

    /// <summary>
    /// Opt-in dual-listener server fallback for <see cref="QuicStreamProfile.LegacyV0"/>: in addition to the
    /// QUIC UDP listener, serve the T1/TLS-TCP listener on the same IP literal and numeric TCP port with the
    /// same certificate, bearer token store, numeric allow-list and limits. T1 carries TCP exit flows only;
    /// UDP exits remain on the QUIC listener and are never tunnelled over TCP. Defaults to false.
    /// </summary>
    public bool TcpFallback { get; init; }

    /// <summary>IP literal to bind the QUIC listener on.</summary>
    public required string Bind { get; init; }

    /// <summary>UDP port of the QUIC listener, 1..65535.</summary>
    public required int Port { get; init; }

    /// <summary>Absolute path of the host-local bearer token store directory.</summary>
    public required string TokenStoreDirectory { get; init; }

    /// <summary>Destination CIDR and TCP port allow rules. An empty list is invalid.</summary>
    public ImmutableArray<ExitAllowRuleConfig> Allow { get; init; } = [];

    /// <summary>Optional UDP exit opt-in and independent authorization allowlist. Null leaves UDP disabled.</summary>
    /// <remarks>Rejected under <see cref="QuicStreamProfile.Http3Exit"/> and <see cref="QuicStreamProfile.StreamCoreV1"/>.</remarks>
    public ServerQuicStreamUdpExitConfig? UdpExit { get; init; }

    /// <summary>Opt-in QUIC-FEC/1 tuning; disabled by default.</summary>
    /// <remarks>Any non-default value or enablement is rejected under <see cref="QuicStreamProfile.StreamCoreV1"/>.</remarks>
    public QuicStreamFecConfig Fec { get; init; } = new();

    /// <summary>Opt-in QUIC-UDP-FEC/1 tuning; disabled by default.</summary>
    /// <remarks>Any non-default value or enablement is rejected under <see cref="QuicStreamProfile.StreamCoreV1"/>.</remarks>
    public QuicStreamUdpFecConfig UdpFec { get; init; } = new();

    /// <summary>Per-stream QUIC receive window; power of two in 1..64 MiB. Defaults to 16 MiB.</summary>
    public int StreamReceiveWindowBytes { get; init; } = ConfigDefaults.QuicStreamStreamReceiveWindowBytes;

    /// <summary>Per-stream QUIC receive buffer in 4 KiB..1 MiB. Defaults to 64 KiB. Unused by T1 (tlsTcpV1 rejects a non-default value; the legacyV0 primary still consumes it when tcpFallback is true).</summary>
    public int StreamReceiveBufferBytes { get; init; } = ConfigDefaults.QuicStreamStreamReceiveBufferBytes;

    /// <summary>T1/TLS-TCP per-flow credit window in 4 KiB..16 MiB. Defaults to 4 MiB. Used only with tlsTcpV1 or legacyV0+tcpFallback; bounded by receiveWindowBudgetBytes across concurrent flows.</summary>
    public int TlsTcpFlowWindowBytes { get; init; } = ConfigDefaults.TlsTcpFlowWindowBytes;

    /// <summary>Connection-level QUIC flow-control window; power of two in 4 KiB..256 MiB. Defaults to 64 MiB.</summary>
    public int ConnectionFlowControlWindowBytes { get; init; } = ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes;

    /// <summary>Receive-window budget across concurrent sessions, 64 MiB..long.MaxValue/2. Defaults to 256 MiB.</summary>
    public long ReceiveWindowBudgetBytes { get; init; } = ConfigDefaults.QuicStreamReceiveWindowBudgetBytes;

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

    /// <summary>Maximum concurrently admitted QUIC sessions, 1..32. Defaults to 4.</summary>
    public int MaxConcurrentSessions { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentSessions;

    /// <summary>Maximum concurrent TCP flows per QUIC connection, 1..256. Defaults to 64.</summary>
    public int MaxConcurrentFlowsPerConnection { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentFlowsPerConnection;

    /// <summary>Maximum concurrent TCP flows across the listener, 1..4096. Defaults to 64.</summary>
    public int MaxConcurrentFlows { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentFlows;

    public bool Equals(ServerQuicStreamConfig? other) =>
        other is not null
        && Profile == other.Profile
        && TlsBackend == other.TlsBackend
        && TcpFallback == other.TcpFallback
        && string.Equals(Bind, other.Bind, StringComparison.Ordinal)
        && Port == other.Port
        && string.Equals(TokenStoreDirectory, other.TokenStoreDirectory, StringComparison.Ordinal)
        && ConfigModelEquality.SequenceEqual(Allow, other.Allow)
        && Equals(UdpExit, other.UdpExit)
        && Equals(Fec, other.Fec)
        && Equals(UdpFec, other.UdpFec)
        && StreamReceiveWindowBytes == other.StreamReceiveWindowBytes
        && StreamReceiveBufferBytes == other.StreamReceiveBufferBytes
        && TlsTcpFlowWindowBytes == other.TlsTcpFlowWindowBytes
        && ConnectionFlowControlWindowBytes == other.ConnectionFlowControlWindowBytes
        && ReceiveWindowBudgetBytes == other.ReceiveWindowBudgetBytes
        && CongestionControl == other.CongestionControl
        && BbrInflightGain == other.BbrInflightGain
        && MaxConcurrentSessions == other.MaxConcurrentSessions
        && MaxConcurrentFlowsPerConnection == other.MaxConcurrentFlowsPerConnection
        && MaxConcurrentFlows == other.MaxConcurrentFlows;

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Profile);
        hash.Add(TlsBackend);
        hash.Add(TcpFallback);
        hash.Add(Bind, StringComparer.Ordinal);
        hash.Add(Port);
        hash.Add(TokenStoreDirectory, StringComparer.Ordinal);
        hash.Add(ConfigModelEquality.SequenceHash(Allow));
        hash.Add(UdpExit);
        hash.Add(Fec);
        hash.Add(UdpFec);
        hash.Add(StreamReceiveWindowBytes);
        hash.Add(StreamReceiveBufferBytes);
        hash.Add(TlsTcpFlowWindowBytes);
        hash.Add(ConnectionFlowControlWindowBytes);
        hash.Add(ReceiveWindowBudgetBytes);
        hash.Add(CongestionControl);
        hash.Add(BbrInflightGain);
        hash.Add(MaxConcurrentSessions);
        hash.Add(MaxConcurrentFlowsPerConnection);
        hash.Add(MaxConcurrentFlows);
        return hash.ToHashCode();
    }
}
