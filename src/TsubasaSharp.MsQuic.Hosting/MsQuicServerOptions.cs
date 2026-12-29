using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.HttpLane;
using TsubasaSharp.MsQuic;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>Runs one authenticated TS1 server session for the lifetime of one direct MsQuic stream.</summary>
/// <remarks>
/// The handler receives a server-owned TS1 session over an authenticated TLS 1.3 direct QUIC stream.
/// It must return when the cancellation token is signalled or the session closes. The server owns and
/// disposes the session, carrier, stream and connection after the handler returns, fails or is cancelled.
/// </remarks>
public delegate ValueTask MsQuicSessionHandler(Ts1Session session, CancellationToken cancellationToken);

/// <summary>Explicit options for one direct MsQuic TS1 listener and its bounded authenticated session server.</summary>
public sealed class MsQuicServerOptions
{
    /// <summary>Default TS1 Mps for the direct MsQuic listener.</summary>
    public const int DefaultMaxPacketSize = Ts1FrameCodec.DefaultMaxPacketSize;
    /// <summary>Largest accepted concurrent-session bound.</summary>
    public const int MaximumConcurrentSessions = 1024;

    /// <summary>QUIC listener endpoint. Defaults to a loopback ephemeral port for private-carrier composition.</summary>
    public IPEndPoint ListenEndPoint { get; init; } = new(IPAddress.Loopback, 0);

    /// <summary>Server certificate leaf with its private key. Caller-owned; keep it alive for the server lifetime.</summary>
    public X509Certificate2? ServerCertificate { get; init; }

    /// <summary>Optional server certificate context built from <see cref="ServerCertificate"/> and its intermediates.</summary>
    public SslStreamCertificateContext? ServerCertificateContext { get; init; }

    /// <summary>Existing bearer token service used for admission before any TS1 session is constructed.</summary>
    public BearerTokenService? Authenticator { get; init; }

    /// <summary>Exit handler invoked with an authenticated TS1 server session.</summary>
    public MsQuicSessionHandler? Handler { get; init; }

    /// <summary>TS1 Mps for every admitted session.</summary>
    public int MaxPacketSize { get; init; } = DefaultMaxPacketSize;

    /// <summary>
    /// Opt in to the experimental hybrid carrier: TS1 UnreliableMessages DataMessage records use
    /// RFC 9221 QUIC DATAGRAM after authenticated stream admission and all other TS1 records stay
    /// on the framed stream. Default false. The server listens on a separate datagram ALPN only
    /// when enabled; clients that do not opt in use the unchanged stream ALPN. No downgrade.
    /// </summary>
    public bool EnableUnreliableDatagrams { get; init; }

    /// <summary>Explicit bounds for the experimental DATAGRAM path; must be non-null.</summary>
    public MsQuicDatagramOptions DatagramOptions { get; init; } = new();

    /// <summary>
    /// Opt-in initial QUIC stream receive window for every accepted connection, in bytes.
    /// <see langword="null"/> (the default) keeps the MsQuic default (64 KiB, with automatic growth)
    /// exactly as before. A non-null value must be a power of two between
    /// <see cref="MsQuicReceiveWindowLimits.MinimumStreamReceiveWindowBytes"/> (4 KiB) and
    /// <see cref="MsQuicReceiveWindowLimits.MaximumStreamReceiveWindowBytes"/> (64 MiB). It is applied
    /// to the server QUIC configuration before the connection starts and cannot be changed later.
    /// A peer's receive window only affects what this server may send, so configure both peers.
    /// </summary>
    public int? StreamReceiveWindowBytes { get; init; }

    /// <summary>
    /// Opt-in QUIC stream receive buffer size for every accepted connection, in bytes.
    /// <see langword="null"/> (the default) keeps the MsQuic default (4 KiB). A non-null value must be
    /// between <see cref="MsQuicReceiveWindowLimits.MinimumStreamReceiveBufferBytes"/> (4 KiB) and
    /// <see cref="MsQuicReceiveWindowLimits.MaximumStreamReceiveBufferBytes"/> (16 MiB); it need not
    /// be a power of two.
    /// </summary>
    public int? StreamReceiveBufferBytes { get; init; }

    /// <summary>
    /// Opt-in connection-level QUIC flow control window for every accepted connection, in bytes.
    /// <see langword="null"/> (the default) keeps the MsQuic default (16 MiB). A non-null value must
    /// be a power of two between <see cref="MsQuicReceiveWindowLimits.MinimumConnectionFlowControlWindowBytes"/>
    /// (4 KiB) and <see cref="MsQuicReceiveWindowLimits.MaximumConnectionFlowControlWindowBytes"/> (256 MiB).
    /// </summary>
    public int? ConnectionFlowControlWindowBytes { get; init; }

    /// <summary>
    /// QUIC congestion control algorithm. The default <see cref="MsQuicCongestionControlAlgorithm.Default"/>
    /// leaves the MsQuic setting unset so the current behavior (MsQuic's CUBIC) is unchanged.
    /// <see cref="MsQuicCongestionControlAlgorithm.Cubic"/> sets CUBIC explicitly and
    /// <see cref="MsQuicCongestionControlAlgorithm.Bbr"/> selects BBR. Opt-in: only change it for a
    /// measured experiment.
    /// </summary>
    public MsQuicCongestionControlAlgorithm CongestionControlAlgorithm { get; init; } = MsQuicCongestionControlAlgorithm.Default;

    /// <summary>Bound on accepted but not yet authenticated plus active sessions. Defaults to 4; valid range 1..1024.</summary>
    public int MaxConcurrentSessions { get; init; } = 4;

    /// <summary>Bound for receiving the admission preamble and authenticating its bearer token. Defaults to 10 seconds.</summary>
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>QUIC connection idle timeout. Defaults to 120 seconds.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>
    /// Bound for connection teardown after admission or handler exit. Defaults to 10 seconds.
    /// Must be greater than zero and no greater than 30 days.
    /// </summary>
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>TS1 session options passed to <see cref="Ts1ServerSession.Create"/>.</summary>
    public Ts1SessionOptions SessionOptions { get; init; } = new();

    /// <summary>TS1 server session tick interval in milliseconds. Defaults to 25.</summary>
    public int TickIntervalMs { get; init; } = 25;

    /// <summary>Validates the options for starting a direct MsQuic session server.</summary>
    /// <exception cref="ArgumentException">A required option is missing or invalid.</exception>
    public void Validate() => Validate(requireCertificate: true);

    internal void Validate(bool requireCertificate)
    {
        ArgumentNullException.ThrowIfNull(ListenEndPoint);
        if (Authenticator is null) throw new ArgumentException("A real BearerTokenService authenticator is required.", nameof(Authenticator));
        if (Handler is null) throw new ArgumentException("A session handler is required.", nameof(Handler));
        if (MaxPacketSize is < Ts1FrameCodec.MinimumMaxPacketSize or > Ts1FrameCodec.MaximumMaxPacketSize)
            throw new ArgumentOutOfRangeException(nameof(MaxPacketSize), "MaxPacketSize must be between 64 and 65535 bytes.");
        if (MaxConcurrentSessions is < 1 or > MaximumConcurrentSessions)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentSessions), "MaxConcurrentSessions must be between 1 and 1024.");
        MsQuicHostTimeouts.RequireBoundedPositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(IdleTimeout, nameof(IdleTimeout));
        MsQuicHostTimeouts.RequireBoundedPositive(ShutdownTimeout, nameof(ShutdownTimeout));
        if (TickIntervalMs < 1) throw new ArgumentOutOfRangeException(nameof(TickIntervalMs), "TickIntervalMs must be positive.");
        if (SessionOptions is null) throw new ArgumentException("TS1 session options are required.", nameof(SessionOptions));
        if (DatagramOptions is null) throw new ArgumentException("Datagram options are required.", nameof(DatagramOptions));
        DatagramOptions.Validate();
        MsQuicReceiveWindowLimits.Validate(StreamReceiveWindowBytes, StreamReceiveBufferBytes, ConnectionFlowControlWindowBytes);
        if (!Enum.IsDefined(CongestionControlAlgorithm))
            throw new ArgumentOutOfRangeException(nameof(CongestionControlAlgorithm), CongestionControlAlgorithm, "CongestionControlAlgorithm must be Default, Cubic or Bbr.");
        if (EnableUnreliableDatagrams && DatagramOptions.SendWindowBytes < MaxPacketSize)
            throw new ArgumentOutOfRangeException(nameof(DatagramOptions), "Datagram SendWindowBytes must be at least MaxPacketSize when unreliable datagrams are enabled.");
        if (!requireCertificate) return;
        if (ServerCertificate is null)
            throw new ArgumentException("A server certificate leaf with its private key is required.", nameof(ServerCertificate));
        if (!ServerCertificate.HasPrivateKey)
            throw new ArgumentException("The server certificate must include its private key.", nameof(ServerCertificate));
    }

    internal MsQuicServerOptions WithServerCertificate(X509Certificate2 certificate, SslStreamCertificateContext context)
    {
        return new MsQuicServerOptions
        {
            ListenEndPoint = ListenEndPoint,
            ServerCertificate = certificate,
            ServerCertificateContext = context,
            Authenticator = Authenticator,
            Handler = Handler,
            MaxPacketSize = MaxPacketSize,
            EnableUnreliableDatagrams = EnableUnreliableDatagrams,
            DatagramOptions = DatagramOptions,
            StreamReceiveWindowBytes = StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = StreamReceiveBufferBytes,
            ConnectionFlowControlWindowBytes = ConnectionFlowControlWindowBytes,
            CongestionControlAlgorithm = CongestionControlAlgorithm,
            MaxConcurrentSessions = MaxConcurrentSessions,
            AuthenticationTimeout = AuthenticationTimeout,
            IdleTimeout = IdleTimeout,
            ShutdownTimeout = ShutdownTimeout,
            SessionOptions = SessionOptions,
            TickIntervalMs = TickIntervalMs,
        };
    }
}
