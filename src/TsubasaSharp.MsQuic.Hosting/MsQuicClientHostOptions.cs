using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.HttpLane;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>Explicit options for composing the direct MsQuic carrier into ClientHost.</summary>
public sealed class MsQuicClientHostOptions
{
    /// <summary>Default TS1 Mps (and direct QUIC stream frame limit) for the direct MsQuic carrier.</summary>
    public const int DefaultMaxPacketSize = Ts1FrameCodec.DefaultMaxPacketSize;

    /// <summary>TS1 Mps for every node.</summary>
    public int MaxPacketSize { get; init; } = DefaultMaxPacketSize;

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
        $"MsQuicClientHostOptions {{ MaxPacketSize = {MaxPacketSize}, HandshakeTimeout = {HandshakeTimeout}, IdleTimeout = {IdleTimeout}, TrustRoots = {TrustRoots?.Count ?? 0}, TimeProvider = {TimeProvider?.GetType().Name ?? "null"} }}";
}