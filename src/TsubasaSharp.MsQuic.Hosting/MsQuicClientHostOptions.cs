using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.HttpLane;
using TsubasaSharp.MsQuic;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>Explicit options for composing the direct MsQuic carrier into ClientHost.</summary>
public sealed class MsQuicClientHostOptions
{
    /// <summary>Default TS1 Mps (and direct QUIC stream frame limit) for the direct MsQuic carrier.</summary>
    public const int DefaultMaxPacketSize = Ts1FrameCodec.DefaultMaxPacketSize;

    /// <summary>TS1 Mps for every node.</summary>
    public int MaxPacketSize { get; init; } = DefaultMaxPacketSize;

    /// <summary>
    /// Opt in to the experimental hybrid carrier: TS1 UnreliableMessages DataMessage records use
    /// RFC 9221 QUIC DATAGRAM and all other TS1 records stay on the authenticated framed stream.
    /// Default false. Both the client and the server must opt in; there is no fallback or downgrade.
    /// </summary>
    public bool EnableUnreliableDatagrams { get; init; }

    /// <summary>Explicit bounds for the experimental DATAGRAM path; must be non-null.</summary>
    public MsQuicDatagramOptions DatagramOptions { get; init; } = new();

    /// <summary>
    /// Opt-in initial QUIC stream receive window for every direct QUIC connection, in bytes.
    /// <see langword="null"/> (the default) keeps the MsQuic default (64 KiB, with automatic growth)
    /// exactly as before. A non-null value must be a power of two between
    /// <see cref="MsQuicReceiveWindowLimits.MinimumStreamReceiveWindowBytes"/> (4 KiB) and
    /// <see cref="MsQuicReceiveWindowLimits.MaximumStreamReceiveWindowBytes"/> (64 MiB). It is applied
    /// to the client QUIC configuration before the connection starts and cannot be changed later.
    /// The client's receive window only affects what the server may send, so configure both peers.
    /// </summary>
    public int? StreamReceiveWindowBytes { get; init; }

    /// <summary>
    /// Opt-in QUIC stream receive buffer size for every direct QUIC connection, in bytes.
    /// <see langword="null"/> (the default) keeps the MsQuic default (4 KiB). A non-null value must be
    /// between <see cref="MsQuicReceiveWindowLimits.MinimumStreamReceiveBufferBytes"/> (4 KiB) and
    /// <see cref="MsQuicReceiveWindowLimits.MaximumStreamReceiveBufferBytes"/> (16 MiB); it need not
    /// be a power of two.
    /// </summary>
    public int? StreamReceiveBufferBytes { get; init; }

    /// <summary>
    /// Opt-in connection-level QUIC flow control window for every direct QUIC connection, in bytes.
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

    /// <summary>
    /// Bound for resolution, QUIC handshake, opening the stream, and the admission preamble.
    /// Must be greater than zero and no greater than 30 days.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>QUIC connection idle timeout. Must be greater than zero and no greater than 30 days.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);

    /// <summary>Clock used for credential expiry checks.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>
    /// Required caller-owned trust roots. The strict validator bypasses the platform trust store,
    /// requires the serverAuth chain to anchor in exactly these roots, and validates the node
    /// server name (SNI and certificate hostname). Keep these certificates alive while bound.
    /// </summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];

    /// <inheritdoc />
    public override string ToString() =>
        $"MsQuicClientHostOptions {{ MaxPacketSize = {MaxPacketSize}, EnableUnreliableDatagrams = {EnableUnreliableDatagrams}, DatagramOptions = {DatagramOptions}, StreamReceiveWindowBytes = {StreamReceiveWindowBytes}, StreamReceiveBufferBytes = {StreamReceiveBufferBytes}, ConnectionFlowControlWindowBytes = {ConnectionFlowControlWindowBytes}, CongestionControlAlgorithm = {CongestionControlAlgorithm}, HandshakeTimeout = {HandshakeTimeout}, IdleTimeout = {IdleTimeout}, TrustRoots = {TrustRoots?.Count ?? 0}, TimeProvider = {TimeProvider?.GetType().Name ?? "null"} }}";
}
