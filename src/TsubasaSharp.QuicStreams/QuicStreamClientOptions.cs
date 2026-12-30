using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Config;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// Explicit options for the QUIC-STREAM/1 client (ALPN <c>ts1-quic-stream/1</c>). Defaults are the
/// measured profile defaults: 16 MiB stream receive window, 64 KiB stream receive buffer and
/// 64 MiB connection flow-control window, CUBIC congestion control, TLS 1.3 only, no datagrams
/// unless <see cref="EnableDatagrams"/> is explicitly opted in, no 0-RTT and no inbound streams.
/// </summary>
public sealed class QuicStreamClientOptions
{
    /// <summary>Wire profile. Defaults to the frozen <see cref="QuicStreamProfile.LegacyV0"/>; HTTP/3 is explicit opt-in.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.LegacyV0;

    /// <summary>Maximum number of caller-supplied trust-root certificates in one bundle.</summary>
    public const int MaxTrustRoots = 64;

    /// <summary>Required caller-owned trust roots for the strict certificate validator.</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];

    /// <summary>Initial QUIC stream receive window per connection, in bytes. Power of two in 1..64 MiB.</summary>
    public int StreamReceiveWindowBytes { get; init; } = QuicStreamProtocol.DefaultStreamReceiveWindowBytes;

    /// <summary>QUIC stream receive buffer size per stream, in bytes. 4 KiB..1 MiB.</summary>
    public int StreamReceiveBufferBytes { get; init; } = QuicStreamProtocol.DefaultStreamReceiveBufferBytes;

    /// <summary>Connection-level QUIC flow-control window, in bytes. Power of two, at least the stream window and at most 256 MiB.</summary>
    public int ConnectionFlowControlWindowBytes { get; init; } = QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes;

    /// <summary>QUIC congestion control algorithm. CUBIC is the profile default.</summary>
    public MsQuicCongestionControlAlgorithm CongestionControlAlgorithm { get; init; } = MsQuicCongestionControlAlgorithm.Cubic;

    /// <summary>
    /// Opt-in RFC 9221 QUIC DATAGRAM offer for the optional UDP exit. Default false. UDP opens fail
    /// closed as Unavailable before any control stream is created when this is false or the peer does
    /// not negotiate DATAGRAM.
    /// </summary>
    public bool EnableDatagrams { get; init; }

    /// <summary>
    /// Opt-in QUIC-FEC/1 profile. Default disabled. When enabled the session offers only the
    /// <c>ts1-quic-fec/1</c> ALPN, requires QUIC DATAGRAM, and carries TCP exit flows as coded
    /// DATAGRAM symbols. The M2 profile supports TCP CDRL only (UdpFec is reserved and rejected).
    /// </summary>
    public QuicFecOptions Fec { get; init; } = new();

    /// <summary>Per-flow queue and payload bounds used by established UDP associations.</summary>
    public QuicStreamUdpOptions UdpOptions { get; init; } = new();

    /// <summary>Bound for endpoint resolution and the QUIC/TLS 1.3 handshake.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Bound for writing the admission preamble and reading the one-byte admission response.</summary>
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>QUIC connection idle timeout.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>Bound for graceful stream/connection teardown.</summary>
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Clock used for credential expiry checks.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Validates the receive-window, congestion-control and timeout settings.</summary>
    public void Validate()
    {
        if (!Enum.IsDefined(Profile))
            throw new ArgumentOutOfRangeException(nameof(Profile), Profile, "Profile must be LegacyV0 or Http3Exit.");
        if (Profile == QuicStreamProfile.Http3Exit && EnableDatagrams)
            throw new ArgumentException("EnableDatagrams is not supported with the Http3Exit profile.", nameof(EnableDatagrams));
        QuicStreamProtocol.ValidateReceiveSettings(
            StreamReceiveWindowBytes, StreamReceiveBufferBytes, ConnectionFlowControlWindowBytes,
            maxConcurrentSessions: 1, receiveWindowBudgetBytes: QuicStreamProtocol.DefaultReceiveWindowBudgetBytes);
        if (!Enum.IsDefined(CongestionControlAlgorithm))
            throw new ArgumentOutOfRangeException(nameof(CongestionControlAlgorithm), CongestionControlAlgorithm, "CongestionControlAlgorithm must be Default, Cubic or Bbr.");
        if (UdpOptions is null)
            throw new ArgumentException("UDP options are required.", nameof(UdpOptions));
        UdpOptions.Validate();
        if (Fec is null)
            throw new ArgumentException("FEC options are required.", nameof(Fec));
        Fec.Validate();
        if (Fec.Enabled)
        {
            if (!EnableDatagrams)
                throw new ArgumentException("EnableDatagrams must be true when FEC is enabled.", nameof(EnableDatagrams));
            if (!Fec.TcpFec) throw new NotSupportedException("The M2 QUIC-FEC/1 profile supports TCP FEC only.");
            if (Fec.UdpFec) throw new NotSupportedException("UDP FEC (CDF) is not implemented in this profile.");
            if ((long)Fec.ConnectionWindowBytes > QuicStreamProtocol.DefaultReceiveWindowBudgetBytes)
                throw new ArgumentException("FEC ConnectionWindowBytes must not exceed the receive-window budget for one session.", nameof(Fec));
        }
        if (TimeProvider is null)
            throw new ArgumentException("A time provider is required.", nameof(TimeProvider));
        TsubasaSharp.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(HandshakeTimeout, nameof(HandshakeTimeout));
        TsubasaSharp.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        TsubasaSharp.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(IdleTimeout, nameof(IdleTimeout));
        TsubasaSharp.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(ShutdownTimeout, nameof(ShutdownTimeout));
    }
}
