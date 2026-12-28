using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.H3Client;

namespace TsubasaSharp.V1.ClientHost.H3;

/// <summary>
/// Explicit inputs for composing one standards-only HTTP/3 datagram carrier factory per client host node.
/// Every property maps directly to the H3 carrier contract; there is no transport fallback or insecure mode.
/// </summary>
public sealed class H3ClientHostOptions
{
    /// <summary>The default decoded request path of the HTTP/3 TS1 lane, matching the lane/host convention.</summary>
    public const string DefaultLanePath = "/api/stream";

    /// <summary>
    /// The decoded absolute lane path appended below each node's endpoint path. Defaults to
    /// <see cref="DefaultLanePath"/>. The path is validated as a canonical path without query, fragment,
    /// percent-encoded content, dot segments, whitespace, control characters or backslashes.
    /// </summary>
    public string LanePath { get; init; } = DefaultLanePath;

    /// <summary>The Go helper executable used by every owned HTTP/3 carrier factory. Required.</summary>
    public string? HelperExecutablePath { get; init; }

    /// <summary>The session-wide TS1 Mps. Defaults to 1200 bytes and must fit the datagram payload capability.</summary>
    public int MaxPacketSize { get; init; } = H3ClientOptions.DefaultMaxPacketSize;

    /// <summary>The explicit quic-go InitialPacketSize. Defaults to 1280 and must be between 1200 and 1452.</summary>
    public int QuicInitialPacketSize { get; init; } = H3ClientOptions.DefaultQuicInitialPacketSize;

    /// <summary>
    /// Explicit certificate trust roots for every owned HTTP/3 transport. Required: there is no platform
    /// trust-store default, no insecure option and no SNI bypass. TLS 1.3 and hostname validation still apply.
    /// </summary>
    public IReadOnlyList<X509Certificate2>? TrustRoots { get; init; }

    /// <summary>
    /// Time source used to evaluate credential expiry at composition and again at each authorization.
    /// Defaults to <see cref="System.TimeProvider.System"/>.
    /// </summary>
    public TimeProvider TimeProvider { get; init; } = System.TimeProvider.System;

    /// <summary>Bound on helper process startup, TLS handshake and extended CONNECT response; defaults to 10000 ms.</summary>
    public int StartupTimeoutMs { get; init; } = 10_000;

    /// <summary>Bound on clean helper shutdown before its process tree is terminated; defaults to 2000 ms.</summary>
    public int ShutdownTimeoutMs { get; init; } = 2_000;

    /// <summary>The QUIC handshake idle timeout passed to quic-go; defaults to 5000 ms.</summary>
    public int HandshakeTimeoutMs { get; init; } = 5_000;

    /// <summary>The QUIC connection idle timeout; defaults to 30000 ms and must exceed the keep-alive period.</summary>
    public int IdleTimeoutMs { get; init; } = 30_000;

    /// <summary>The QUIC keep-alive period; defaults to 15000 ms.</summary>
    public int KeepAliveMs { get; init; } = 15_000;

    /// <summary>The maximum HTTP/3 SETTINGS wait; defaults to 5000 ms.</summary>
    public int SettingsTimeoutMs { get; init; } = 5_000;

    /// <summary>Returns a diagnostic description that never contains credential material.</summary>
    public override string ToString() =>
        $"H3ClientHostOptions {{ LanePath = {LanePath}, MaxPacketSize = {MaxPacketSize}, " +
        $"QuicInitialPacketSize = {QuicInitialPacketSize}, HelperExecutablePath = {HelperExecutablePath ?? "null"}, " +
        $"TimeProvider = {TimeProvider?.GetType().Name ?? "null"} }}";
}
