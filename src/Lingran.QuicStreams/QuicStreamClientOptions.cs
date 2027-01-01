using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using Lingran.Config;
using Lingran.QuicFec;

namespace Lingran.QuicStreams;

/// <summary>
/// Explicit options for the QUIC-STREAM/1 client (ALPN <c>ts1-quic-stream/1</c>). Defaults are the
/// measured profile defaults: 16 MiB stream receive window, 64 KiB stream receive buffer and
/// 64 MiB connection flow-control window, BBR congestion control on the MsQuic LegacyV0 carrier
/// (CUBIC opt-out), TLS 1.3 only, no datagrams
/// unless <see cref="EnableDatagrams"/> is explicitly opted in, no 0-RTT and no inbound streams.
/// </summary>
public sealed class QuicStreamClientOptions
{
    private readonly MsQuicCongestionControlAlgorithm? _congestionControlAlgorithm;

    /// <summary>Wire profile. Defaults to the frozen <see cref="QuicStreamProfile.LegacyV0"/>; HTTP/3 is explicit opt-in.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.LegacyV0;

    /// <summary>Client-only wire-look profile. Default keeps the platform HTTP/3 stack; <see cref="QuicStreamLookProfile.U2Look"/> selects the managed look client and requires <see cref="QuicStreamProfile.Http3Exit"/>.</summary>
    public QuicStreamLookProfile LookProfile { get; init; } = QuicStreamLookProfile.Default;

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

    /// <summary>
    /// QUIC congestion control algorithm. Defaults to BBR for the LegacyV0 MsQuic carrier and CUBIC for the
    /// platform Http3Exit / u2Look profiles. Set <see cref="MsQuicCongestionControlAlgorithm.Cubic"/> to opt out.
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

    /// <summary>Resolved guard gain, or null when the guard is disabled for this session.</summary>
    internal double? EffectiveBbrInflightGain =>
        BbrInflightGain == 0
            ? null
            : BbrInflightGain ?? (Profile == QuicStreamProfile.LegacyV0 && CongestionControlAlgorithm == MsQuicCongestionControlAlgorithm.Bbr
                ? QuicStreamProtocol.DefaultBbrInflightGain
                : null);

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

    /// <summary>
    /// Opt-in QUIC-UDP-FEC/1 profile for best-effort UDP exit datagrams. Default disabled.
    /// When enabled the session offers only <c>ts1-quic-udp-fec/1</c>, requires <see cref="EnableDatagrams"/>,
    /// and cannot be combined with <see cref="Fec"/> or <see cref="QuicStreamProfile.Http3Exit"/>.
    /// </summary>
    public UdpFecOptions UdpFec { get; init; } = new();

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
        if (Profile == QuicStreamProfile.StreamCoreV1)
            throw new ArgumentException("The streamCoreV1 profile is not composed by the QUIC-STREAM/1 MsQuic client; use StreamCoreClientHostComposer.", nameof(Profile));
        if (!Enum.IsDefined(LookProfile))
            throw new ArgumentOutOfRangeException(nameof(LookProfile), LookProfile, "LookProfile must be Default or U2Look.");
        if (Profile == QuicStreamProfile.Http3Exit && EnableDatagrams)
            throw new ArgumentException("EnableDatagrams is not supported with the Http3Exit profile.", nameof(EnableDatagrams));
        if (LookProfile == QuicStreamLookProfile.U2Look)
        {
            if (Profile != QuicStreamProfile.Http3Exit)
                throw new ArgumentException("The u2Look profile requires the Http3Exit carrier profile.", nameof(LookProfile));
            if (StreamReceiveWindowBytes != QuicStreamProtocol.DefaultStreamReceiveWindowBytes
                || StreamReceiveBufferBytes != QuicStreamProtocol.DefaultStreamReceiveBufferBytes
                || ConnectionFlowControlWindowBytes != QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes)
                throw new ArgumentException("The u2Look profile fixes the U2 wire flow-control transport parameters; explicit window tuning is rejected.", nameof(LookProfile));
            if (CongestionControlAlgorithm == MsQuicCongestionControlAlgorithm.Bbr)
                throw new ArgumentException("BBR is not implemented for the managed u2Look client.", nameof(CongestionControlAlgorithm));
        }
        else if (Profile == QuicStreamProfile.Http3Exit)
        {
            // The default Http3Exit client uses the platform HTTP/3 stack (SocketsHttpHandler).
            // It cannot consume thin-QUIC receive-window or congestion-control knobs, so reject
            // them here instead of silently running the platform defaults.
            if (StreamReceiveWindowBytes != QuicStreamProtocol.DefaultStreamReceiveWindowBytes
                || StreamReceiveBufferBytes != QuicStreamProtocol.DefaultStreamReceiveBufferBytes
                || ConnectionFlowControlWindowBytes != QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes)
                throw new ArgumentException("The http3Exit client uses the platform HTTP/3 stack's fixed transport parameters; explicit receive-window tuning is rejected.", nameof(Profile));
            if (CongestionControlAlgorithm == MsQuicCongestionControlAlgorithm.Bbr)
                throw new ArgumentException("BBR is not implemented for the platform HTTP/3 exit client; use the legacyV0 profile for MsQuic congestion control.", nameof(CongestionControlAlgorithm));
        }
        QuicStreamProtocol.ValidateReceiveSettings(
            StreamReceiveWindowBytes, StreamReceiveBufferBytes, ConnectionFlowControlWindowBytes,
            maxConcurrentSessions: 1, receiveWindowBudgetBytes: QuicStreamProtocol.DefaultReceiveWindowBudgetBytes);
        if (!Enum.IsDefined(CongestionControlAlgorithm))
            throw new ArgumentOutOfRangeException(nameof(CongestionControlAlgorithm), CongestionControlAlgorithm, "CongestionControlAlgorithm must be Default, Cubic or Bbr.");
        QuicStreamProtocol.ValidateBbrInflightGain(BbrInflightGain);
        if (QuicStreamProtocol.HasExplicitBbrInflightGain(BbrInflightGain)
            && (Profile != QuicStreamProfile.LegacyV0 || CongestionControlAlgorithm != MsQuicCongestionControlAlgorithm.Bbr))
            throw new ArgumentException("BbrInflightGain is supported only for plain legacyV0 QUIC-STREAM/1 flows using BBR; set 0 to disable or omit it for automatic selection.", nameof(BbrInflightGain));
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
        if (UdpFec is null)
            throw new ArgumentException("UDP FEC options are required.", nameof(UdpFec));
        UdpFec.Validate();
        if (UdpFec.Enabled)
        {
            if (!EnableDatagrams)
                throw new ArgumentException("EnableDatagrams must be true when UDP FEC is enabled.", nameof(EnableDatagrams));
            if (Profile == QuicStreamProfile.Http3Exit)
                throw new ArgumentException("UDP FEC is not supported with the Http3Exit profile.", nameof(UdpFec));
            if (Fec.Enabled)
                throw new ArgumentException("The QUIC-FEC/1 and QUIC-UDP-FEC/1 profiles cannot both be enabled on one client session.", nameof(UdpFec));
            if ((long)UdpFec.ConnectionWindowBytes > QuicStreamProtocol.DefaultReceiveWindowBudgetBytes)
                throw new ArgumentException("UDP FEC ConnectionWindowBytes must not exceed the receive-window budget for one session.", nameof(UdpFec));
        }
        if (TimeProvider is null)
            throw new ArgumentException("A time provider is required.", nameof(TimeProvider));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(HandshakeTimeout, nameof(HandshakeTimeout));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(AuthenticationTimeout, nameof(AuthenticationTimeout));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(IdleTimeout, nameof(IdleTimeout));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(ShutdownTimeout, nameof(ShutdownTimeout));
    }
}
