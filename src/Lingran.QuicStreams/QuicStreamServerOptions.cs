using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.MsQuic.Hosting;
using Lingran.QuicFec;

namespace Lingran.QuicStreams;

/// <summary>Explicit options for one QUIC-STREAM/1 TCP exit listener (ALPN <c>ts1-quic-stream/1</c>).</summary>
public sealed record QuicStreamServerOptions
{
    private readonly MsQuicCongestionControlAlgorithm? _congestionControlAlgorithm;

    /// <summary>Wire profile. Defaults to the frozen <see cref="QuicStreamProfile.LegacyV0"/>; HTTP/3 is explicit opt-in.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.LegacyV0;

    /// <summary>
    /// Opt-in T1/TLS-TCP fallback listener next to the legacyV0 QUIC listener. When true, the same
    /// certificate, token authenticator, TCP authorizer, connector and flow limits also serve
    /// TLS 1.3 (ALPN ts1-tls-tcp/1) over real TCP on <see cref="ListenEndPoint"/>'s IP literal and numeric
    /// port. TCP exits only; UDP exits stay on QUIC. Default false; rejected for non-legacy profiles.
    /// </summary>
    public bool TcpFallback { get; init; }

    /// <summary>QUIC listener endpoint. Defaults to a loopback ephemeral port for composition and tests.</summary>
    public IPEndPoint ListenEndPoint { get; init; } = new(IPAddress.Loopback, 0);

    /// <summary>Server certificate leaf with its private key. Caller-owned; keep it alive for the server lifetime.</summary>
    public X509Certificate2? ServerCertificate { get; init; }

    /// <summary>Optional server certificate context built from <see cref="ServerCertificate"/> and its intermediates.</summary>
    public SslStreamCertificateContext? ServerCertificateContext { get; init; }

    /// <summary>
    /// Optional per-handshake certificate supplier for live rotation. When set, the server asks for
    /// the current certificate for every new connection and reuses its MsQuic configuration while
    /// the returned <see cref="QuicStreamServerCertificate.Fingerprint"/> is unchanged; existing
    /// connections keep the certificate they negotiated with. <see cref="ServerCertificate"/> and
    /// <see cref="ServerCertificateContext"/> are then not required. The supplier owns and must keep
    /// alive every certificate/context it returns for as long as the listener can use it.
    /// </summary>
    public Func<CancellationToken, ValueTask<QuicStreamServerCertificate>>? CertificateSource { get; init; }

    /// <summary>Existing bearer token service used for the TS1Q admission on client bidirectional stream 0. Required.</summary>
    public BearerTokenService? Authenticator { get; init; }

    /// <summary>Existing per-destination authorizer consulted before every connector call. Default deny-all.</summary>
    public ITcpExitAuthorizer Authorizer { get; init; } = DenyAllTcpExitAuthorizer.Instance;

    /// <summary>Existing TCP exit connector used after authorization. Default plain TCP socket connector.</summary>
    public ITcpExitConnector Connector { get; init; } = new SocketTcpExitConnector();

    /// <summary>
    /// Opt-in RFC 9221 QUIC DATAGRAM support for the optional UDP exit. Default false; when
    /// disabled the peer cannot negotiate UDP and any tagged UDP control open is answered with
    /// <see cref="UdpExitStatus.InvalidRequest"/> and FIN.
    /// </summary>
    public bool EnableDatagrams { get; init; }

    /// <summary>
    /// Opt-in QUIC-FEC/1 profile. Default disabled. When enabled the listener additionally accepts
    /// <c>ts1-quic-fec/1</c> (with QUIC DATAGRAM) for TCP CDRL flows; the existing QUIC-STREAM/1
    /// ALPN and behavior remain unchanged. UdpFec is reserved and rejected in the M2 profile.
    /// </summary>
    public QuicFecOptions Fec { get; init; } = new();

    /// <summary>
    /// Opt-in QUIC-UDP-FEC/1 profile. Default disabled. When enabled the listener additionally accepts
    /// <c>ts1-quic-udp-fec/1</c> for best-effort UDP exit datagrams; QUIC-STREAM/1 and QUIC-FEC/1
    /// behavior remain unchanged. Requires <see cref="EnableDatagrams"/> in runtime options and
    /// cannot be combined with <see cref="Fec"/> or <see cref="QuicStreamProfile.Http3Exit"/>.
    /// </summary>
    public UdpFecOptions UdpFec { get; init; } = new();

    /// <summary>Deadlines and queue bounds for UDP associations. Defaults follow the retired UdpExitServiceOptions.</summary>
    public QuicStreamUdpOptions UdpOptions { get; init; } = new();

    /// <summary>Existing UDP destination authorizer consulted before every UDP connector call. Default deny-all.</summary>
    public IUdpExitAuthorizer UdpAuthorizer { get; init; } = DenyAllUdpExitAuthorizer.Instance;

    /// <summary>UDP exit connector used after authorization. Default real connected UDP socket connector.</summary>
    public IUdpExitConnector UdpConnector { get; init; } = new SocketUdpExitConnector();

    /// <summary>Initial QUIC per-stream receive window advertised to peers. Default 16 MiB.</summary>
    public int StreamReceiveWindowBytes { get; init; } = QuicStreamProtocol.DefaultStreamReceiveWindowBytes;

    /// <summary>Initial QUIC per-stream receive buffer. Default 64 KiB.</summary>
    public int StreamReceiveBufferBytes { get; init; } = QuicStreamProtocol.DefaultStreamReceiveBufferBytes;

    /// <summary>T1/TLS-TCP fallback per-flow receive window used only when <see cref="TcpFallback"/> is true. 4 KiB..16 MiB; defaults to 4 MiB.</summary>
    public int TlsTcpFlowWindowBytes { get; init; } = ConfigDefaults.TlsTcpFlowWindowBytes;

    /// <summary>Initial QUIC connection-level receive window. Default 64 MiB.</summary>
    public int ConnectionFlowControlWindowBytes { get; init; } = QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes;

    /// <summary>Aggregate receive-window budget that <c>MaxConcurrentSessions x ConnectionFlowControlWindowBytes</c> must not exceed. Default 256 MiB.</summary>
    public long ReceiveWindowBudgetBytes { get; init; } = QuicStreamProtocol.DefaultReceiveWindowBudgetBytes;

    /// <summary>
    /// QUIC congestion control algorithm. Defaults to BBR for the LegacyV0 MsQuic listener and CUBIC for the
    /// Http3Exit profile. Set <see cref="MsQuicCongestionControlAlgorithm.Cubic"/> to opt out of BBR.
    /// </summary>
    public MsQuicCongestionControlAlgorithm CongestionControlAlgorithm
    {
        get => _congestionControlAlgorithm ?? (Profile == QuicStreamProfile.LegacyV0 ? MsQuicCongestionControlAlgorithm.Bbr : MsQuicCongestionControlAlgorithm.Cubic);
        init => _congestionControlAlgorithm = value;
    }

    /// <summary>
    /// Optional BBR sender inflight-guard gain for plain legacyV0 QUIC-STREAM/1 TCP flows. Omitted selects
    /// 1.5 when the effective algorithm is BBR; 0 explicitly disables the guard; 1.0..2.0 enables it with
    /// that gain. Explicit non-zero values require the legacyV0 profile with BBR.
    /// </summary>
    public double? BbrInflightGain { get; init; }

    /// <summary>Resolved guard gain, or null when the guard is disabled for this listener.</summary>
    internal double? EffectiveBbrInflightGain =>
        BbrInflightGain == 0
            ? null
            : BbrInflightGain ?? (Profile == QuicStreamProfile.LegacyV0 && CongestionControlAlgorithm == MsQuicCongestionControlAlgorithm.Bbr
                ? QuicStreamProtocol.DefaultBbrInflightGain
                : null);

    /// <summary>Bound on unauthenticated plus active admission slots. Defaults to 4; valid range 1..32.</summary>
    public int MaxConcurrentSessions { get; init; } = QuicStreamProtocol.DefaultMaxConcurrentSessions;

    /// <summary>
    /// Application live-flow bound per connection. Defaults to 64; valid range 1..256. The server
    /// transport advertises max(66, this value + 2) inbound bidirectional streams (66 at the default).
    /// </summary>
    public int MaxConcurrentFlowsPerConnection { get; init; } = QuicStreamProtocol.DefaultMaxConcurrentFlowsPerConnection;

    /// <summary>Global live-flow bound across connections (existing TcpExitService semantic). Defaults to 64.</summary>
    public int MaxConcurrentFlows { get; init; } = QuicStreamProtocol.DefaultMaxConcurrentFlows;

    /// <summary>Malformed flow open threshold at which the connection closes with <see cref="QuicStreamProtocol.ProtocolViolationCloseCode"/>. Default 3.</summary>
    public int MaxMalformedOpenHeaders { get; init; } = QuicStreamProtocol.DefaultMaxMalformedOpenHeaders;

    /// <summary>QUIC handshake timeout. Default 10 seconds.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Deadline for reading the admission preamble and authenticating its bearer token. Default 10 seconds.</summary>
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Deadline for reading one complete TcpExit request header on a flow stream. Default 5 seconds.</summary>
    public TimeSpan HeaderReadTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Deadline for the injected connector to establish the destination connection. Default 10 seconds.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Bounded teardown time for status delivery and flow cleanup. Default 5 seconds.</summary>
    public TimeSpan CleanupTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>QUIC connection idle timeout. Default 120 seconds.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>Bound for connection teardown and server disposal. Default 10 seconds.</summary>
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Per-flow per-direction relay buffer size. Default 16 KiB; 16 KiB through 1 MiB.</summary>
    public int StreamBufferSize { get; init; } = QuicStreamProtocol.DefaultStreamBufferSize;

    /// <summary>Validates the options for starting a QUIC-STREAM/1 server.</summary>
    /// <exception cref="ArgumentException">A required option is missing or invalid.</exception>
    public void Validate() => Validate(requireCertificate: true);

    internal void Validate(bool requireCertificate)
    {
        ArgumentNullException.ThrowIfNull(ListenEndPoint);
        if (!Enum.IsDefined(Profile))
            throw new ArgumentOutOfRangeException(nameof(Profile), Profile, "Profile must be LegacyV0 or Http3Exit.");
        if (Profile == QuicStreamProfile.Http3Exit && EnableDatagrams)
            throw new ArgumentException("UDP datagrams are not supported with the Http3Exit profile.", nameof(EnableDatagrams));
        if (TcpFallback && Profile != QuicStreamProfile.LegacyV0)
            throw new ArgumentException("TcpFallback is supported only with the legacyV0 QUIC-STREAM/1 profile.", nameof(TcpFallback));
        if (Authenticator is null) throw new ArgumentException("A real BearerTokenService authenticator is required.", nameof(Authenticator));
        if (Authorizer is null) throw new ArgumentException("A TCP exit authorizer is required.", nameof(Authorizer));
        if (Connector is null) throw new ArgumentException("A TCP exit connector is required.", nameof(Connector));
        if (UdpAuthorizer is null) throw new ArgumentException("A UDP exit authorizer is required.", nameof(UdpAuthorizer));
        if (UdpConnector is null) throw new ArgumentException("A UDP exit connector is required.", nameof(UdpConnector));
        if (UdpOptions is null) throw new ArgumentException("UDP exit options are required.", nameof(UdpOptions));
        UdpOptions.Validate();
        if (Fec is null) throw new ArgumentException("FEC options are required.", nameof(Fec));
        Fec.Validate();
        if (Fec.Enabled)
        {
            if (!Fec.TcpFec) throw new NotSupportedException("The M2 QUIC-FEC/1 profile supports TCP FEC only.");
            if (Fec.UdpFec) throw new NotSupportedException("UDP FEC (CDF) is not implemented in this profile.");
            if ((long)MaxConcurrentSessions * Fec.ConnectionWindowBytes > ReceiveWindowBudgetBytes)
                throw new ArgumentException("MaxConcurrentSessions * FEC ConnectionWindowBytes must not exceed ReceiveWindowBudgetBytes.", nameof(ReceiveWindowBudgetBytes));
        }
        if (UdpFec is null) throw new ArgumentException("UDP FEC options are required.", nameof(UdpFec));
        UdpFec.Validate();
        if (UdpFec.Enabled)
        {
            if (Profile == QuicStreamProfile.Http3Exit)
                throw new ArgumentException("UDP FEC is not supported with the Http3Exit profile.", nameof(UdpFec));
            if (Fec.Enabled)
                throw new ArgumentException("The QUIC-FEC/1 and QUIC-UDP-FEC/1 profiles cannot both be enabled on one server.", nameof(UdpFec));
            if ((long)MaxConcurrentSessions * UdpFec.ConnectionWindowBytes > ReceiveWindowBudgetBytes)
                throw new ArgumentException("MaxConcurrentSessions * UDP FEC ConnectionWindowBytes must not exceed ReceiveWindowBudgetBytes.", nameof(ReceiveWindowBudgetBytes));
        }
        QuicStreamProtocol.ValidateReceiveSettings(
            StreamReceiveWindowBytes, StreamReceiveBufferBytes, ConnectionFlowControlWindowBytes,
            MaxConcurrentSessions, ReceiveWindowBudgetBytes);
        if (TcpFallback)
        {
            if (TlsTcpFlowWindowBytes is < ConfigLimits.MinTlsTcpFlowWindowBytes or > ConfigLimits.MaxTlsTcpFlowWindowBytes)
                throw new ArgumentOutOfRangeException(nameof(TlsTcpFlowWindowBytes), "TcpFallback: TlsTcpFlowWindowBytes must be in 4096..16777216 bytes.");
            long effectiveFlows = Math.Min(MaxConcurrentFlows, (long)MaxConcurrentSessions * MaxConcurrentFlowsPerConnection);
            if (effectiveFlows * TlsTcpFlowWindowBytes > ReceiveWindowBudgetBytes)
                throw new ArgumentException("TcpFallback: max concurrent flows * TlsTcpFlowWindowBytes must not exceed ReceiveWindowBudgetBytes.", nameof(ReceiveWindowBudgetBytes));
        }
        if (!Enum.IsDefined(CongestionControlAlgorithm))
            throw new ArgumentOutOfRangeException(nameof(CongestionControlAlgorithm), CongestionControlAlgorithm, "CongestionControlAlgorithm must be Default, Cubic or Bbr.");
        QuicStreamProtocol.ValidateBbrInflightGain(BbrInflightGain);
        if (QuicStreamProtocol.HasExplicitBbrInflightGain(BbrInflightGain)
            && (Profile != QuicStreamProfile.LegacyV0 || CongestionControlAlgorithm != MsQuicCongestionControlAlgorithm.Bbr))
            throw new ArgumentException("BbrInflightGain is supported only for plain legacyV0 QUIC-STREAM/1 flows using BBR; set 0 to disable or omit it for automatic selection.", nameof(BbrInflightGain));
        if (Profile == QuicStreamProfile.Http3Exit)
        {
            // Http3Exit serves the tunnel from the cover Kestrel HTTP/3 listener. Kestrel owns
            // the QUIC transport parameters; only StreamBufferSize and flow/session limits are
            // consumed by Http3ExitTunnelHandler. Reject transport tuning that would be ignored.
            if (StreamReceiveWindowBytes != QuicStreamProtocol.DefaultStreamReceiveWindowBytes
                || StreamReceiveBufferBytes != QuicStreamProtocol.DefaultStreamReceiveBufferBytes
                || ConnectionFlowControlWindowBytes != QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes)
                throw new ArgumentException("The http3Exit profile uses the cover Kestrel HTTP/3 listener's fixed transport parameters; explicit receive-window tuning is rejected.", nameof(Profile));
            if (CongestionControlAlgorithm == MsQuicCongestionControlAlgorithm.Bbr)
                throw new ArgumentException("BBR is not implemented for the Kestrel HTTP/3 exit listener; use the legacyV0 profile for MsQuic congestion control.", nameof(CongestionControlAlgorithm));
        }
        if (MaxConcurrentFlowsPerConnection is < 1 or > QuicStreamProtocol.MaximumConcurrentFlowsPerConnection)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlowsPerConnection), MaxConcurrentFlowsPerConnection, "MaxConcurrentFlowsPerConnection must be between 1 and 256.");
        if (MaxConcurrentFlows is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), MaxConcurrentFlows, "MaxConcurrentFlows must be between 1 and 4096.");
        if (MaxMalformedOpenHeaders is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(MaxMalformedOpenHeaders), MaxMalformedOpenHeaders, "MaxMalformedOpenHeaders must be between 1 and 64.");
        MsQuicHostTimeouts.RequireBoundedPositive(HandshakeTimeout, nameof(HandshakeTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(HeaderReadTimeout, nameof(HeaderReadTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(ConnectTimeout, nameof(ConnectTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(CleanupTimeout, nameof(CleanupTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(IdleTimeout, nameof(IdleTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(ShutdownTimeout, nameof(ShutdownTimeout));
        if (StreamBufferSize is < QuicStreamProtocol.MinimumStreamBufferSize or > QuicStreamProtocol.MaximumStreamBufferSize)
            throw new ArgumentOutOfRangeException(nameof(StreamBufferSize), StreamBufferSize, "StreamBufferSize must be between 16384 and 1048576 bytes.");
        if (!requireCertificate) return;
        if (CertificateSource is not null) return;
        if (ServerCertificate is null)
            throw new ArgumentException("A server certificate leaf with its private key is required.", nameof(ServerCertificate));
        if (!ServerCertificate.HasPrivateKey)
            throw new ArgumentException("The server certificate must include its private key.", nameof(ServerCertificate));
    }

    internal QuicStreamServerOptions WithServerCertificate(X509Certificate2 certificate, SslStreamCertificateContext? context)
    {
        return new QuicStreamServerOptions
        {
            Profile = Profile,
            TcpFallback = TcpFallback,
            ListenEndPoint = ListenEndPoint,
            ServerCertificate = certificate,
            ServerCertificateContext = context,
            CertificateSource = CertificateSource,
            Authenticator = Authenticator,
            Authorizer = Authorizer,
            Connector = Connector,
            EnableDatagrams = EnableDatagrams,
            Fec = Fec,
            UdpFec = UdpFec,
            UdpOptions = UdpOptions,
            UdpAuthorizer = UdpAuthorizer,
            UdpConnector = UdpConnector,
            StreamReceiveWindowBytes = StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = StreamReceiveBufferBytes,
            TlsTcpFlowWindowBytes = TlsTcpFlowWindowBytes,
            ConnectionFlowControlWindowBytes = ConnectionFlowControlWindowBytes,
            ReceiveWindowBudgetBytes = ReceiveWindowBudgetBytes,
            CongestionControlAlgorithm = CongestionControlAlgorithm,
            BbrInflightGain = BbrInflightGain,
            MaxConcurrentSessions = MaxConcurrentSessions,
            MaxConcurrentFlowsPerConnection = MaxConcurrentFlowsPerConnection,
            MaxConcurrentFlows = MaxConcurrentFlows,
            MaxMalformedOpenHeaders = MaxMalformedOpenHeaders,
            HandshakeTimeout = HandshakeTimeout,
            AuthenticationTimeout = AuthenticationTimeout,
            HeaderReadTimeout = HeaderReadTimeout,
            ConnectTimeout = ConnectTimeout,
            CleanupTimeout = CleanupTimeout,
            IdleTimeout = IdleTimeout,
            ShutdownTimeout = ShutdownTimeout,
            StreamBufferSize = StreamBufferSize,
        };
    }

    internal QuicStreamServerOptions WithCertificateSource(Func<CancellationToken, ValueTask<QuicStreamServerCertificate>> source)
    {
        return new QuicStreamServerOptions
        {
            Profile = Profile,
            TcpFallback = TcpFallback,
            ListenEndPoint = ListenEndPoint,
            ServerCertificate = null,
            ServerCertificateContext = null,
            CertificateSource = source,
            Authenticator = Authenticator,
            Authorizer = Authorizer,
            Connector = Connector,
            EnableDatagrams = EnableDatagrams,
            Fec = Fec,
            UdpFec = UdpFec,
            UdpOptions = UdpOptions,
            UdpAuthorizer = UdpAuthorizer,
            UdpConnector = UdpConnector,
            StreamReceiveWindowBytes = StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = StreamReceiveBufferBytes,
            TlsTcpFlowWindowBytes = TlsTcpFlowWindowBytes,
            ConnectionFlowControlWindowBytes = ConnectionFlowControlWindowBytes,
            ReceiveWindowBudgetBytes = ReceiveWindowBudgetBytes,
            CongestionControlAlgorithm = CongestionControlAlgorithm,
            BbrInflightGain = BbrInflightGain,
            MaxConcurrentSessions = MaxConcurrentSessions,
            MaxConcurrentFlowsPerConnection = MaxConcurrentFlowsPerConnection,
            MaxConcurrentFlows = MaxConcurrentFlows,
            MaxMalformedOpenHeaders = MaxMalformedOpenHeaders,
            HandshakeTimeout = HandshakeTimeout,
            AuthenticationTimeout = AuthenticationTimeout,
            HeaderReadTimeout = HeaderReadTimeout,
            ConnectTimeout = ConnectTimeout,
            CleanupTimeout = CleanupTimeout,
            IdleTimeout = IdleTimeout,
            ShutdownTimeout = ShutdownTimeout,
            StreamBufferSize = StreamBufferSize,
        };
    }
}

/// <summary>Snapshot of one QUIC-STREAM/1 server's counters.</summary>
public sealed record QuicStreamServerStatistics(
    long AcceptedConnections,
    long DeniedConnections,
    long CapacityDeniedConnections,
    long AuthenticationRejections,
    long AuthenticationTimeouts,
    int ActiveConnections,
    long AcceptedFlows,
    long RefusedFlows,
    long CompletedFlows,
    int ActiveFlows,
    long MalformedOpenHeaders,
    long TimedOutOpenHeaders,
    long ClientAborts,
    long ExitIoErrors)
{
    /// <summary>Client-to-server UDP DATAGRAMs accepted into a flow queue.</summary>
    public long DatagramsReceived { get; init; }

    /// <summary>Client-to-server UDP DATAGRAMs dropped at ingress (malformed, unadmitted, unknown/closed flow or oversized).</summary>
    public long DatagramIngressDropped { get; init; }

    /// <summary>Client-to-server UDP DATAGRAMs that replaced the oldest queued datagram because the flow queue was full.</summary>
    public long DatagramQueueDropped { get; init; }

    /// <summary>Server-to-client UDP DATAGRAMs dropped because all pooled QUIC send slots were in use.</summary>
    public long DatagramPoolFullDropped { get; init; }

    /// <summary>Server-to-client UDP DATAGRAMs dropped because the negotiated QUIC DATAGRAM payload limit was too small.</summary>
    public long DatagramTooLargeDropped { get; init; }

    /// <summary>Upstream exit datagrams that were oversized or otherwise could not be forwarded to the client.</summary>
    public long DatagramExitDropped { get; init; }

    /// <summary>Number of live TCP QUIC-FEC/1 flows included in the aggregate FEC counters below.</summary>
    public int FecLiveFlows { get; init; }

    /// <summary>Aggregate DATA symbols emitted by live FEC flows.</summary>
    public long FecDataSymbolsSent { get; init; }
    /// <summary>Aggregate parity/repair symbols emitted by live FEC flows.</summary>
    public long FecRepairSymbolsSent { get; init; }
    /// <summary>Aggregate initial parity symbols emitted by live FEC flows.</summary>
    public long FecInitialRepairSymbolsSent { get; init; }
    /// <summary>Aggregate feedback-triggered parity symbols emitted by live FEC flows.</summary>
    public long FecHarqRepairSymbolsSent { get; init; }
    /// <summary>Aggregate direct DATA retransmissions.</summary>
    public long FecDirectRetransmits { get; init; }
    /// <summary>Aggregate residual-target misses.</summary>
    public long FecTargetMisses { get; init; }
    /// <summary>Aggregate reports processed by senders.</summary>
    public long FecReportsReceived { get; init; }
    /// <summary>Aggregate fresh reports accepted by senders.</summary>
    public long FecFreshReportsAccepted { get; init; }
    /// <summary>Aggregate stale reports rejected by senders.</summary>
    public long FecStaleReportsRejected { get; init; }
    /// <summary>Aggregate unbiased loss samples observed.</summary>
    public long FecLossSamplesObserved { get; init; }
    /// <summary>Aggregate completed raw pre-decode samples recorded by receivers.</summary>
    public long FecCompletedRawSamplesRecorded { get; init; }
    /// <summary>Aggregate SYNCHRONIZE frames processed by receivers.</summary>
    public long FecSyncFramesReceived { get; init; }
    /// <summary>Aggregate blocks delivered in order by receivers.</summary>
    public long FecBlocksCompleted { get; init; }
    /// <summary>Aggregate blocks reconstructed by FEC receivers.</summary>
    public long FecBlocksDecoded { get; init; }
    /// <summary>Aggregate DATA symbols received.</summary>
    public long FecDataSymbolsReceived { get; init; }
    /// <summary>Aggregate REPAIR symbols received.</summary>
    public long FecParitySymbolsReceived { get; init; }
}
