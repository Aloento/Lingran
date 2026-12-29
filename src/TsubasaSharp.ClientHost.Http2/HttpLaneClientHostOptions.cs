using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.HttpLane;

namespace TsubasaSharp.ClientHost.Http2;

/// <summary>
/// Explicit inputs for composing one HTTP lane carrier factory per client host node.
/// Every property maps directly to the existing lane/carrier contract; there is no transport override.
/// </summary>
public sealed class HttpLaneClientHostOptions
{
    /// <summary>The default decoded request path of the HTTP lane, matching the lane/host convention.</summary>
    public const string DefaultLanePath = "/api/stream";

    /// <summary>The default bounded outbound lane queue capacity (tuned HTTP lane default).</summary>
    public const int DefaultOutboundQueueCapacity = HttpLaneClientOptions.DefaultOutboundQueueCapacity;

    /// <summary>The default largest coalesced request-body write.</summary>
    public const int DefaultMaxWriteBatchBytes = HttpLaneClientOptions.DefaultMaxWriteBatchBytes;

    /// <summary>The default per-stream HTTP/2 receive window for each owned client handler.</summary>
    public const int DefaultInitialHttp2StreamWindowSize = HttpLaneClientOptions.DefaultInitialHttp2StreamWindowSize;

    /// <summary>
    /// The decoded absolute lane path appended below each node's endpoint path. Defaults to
    /// <see cref="DefaultLanePath"/>. The path is validated as a canonical path (no query, fragment,
    /// percent-encoded content, dot segments, whitespace, control characters, or backslashes).
    /// </summary>
    public string LanePath { get; init; } = DefaultLanePath;

    /// <summary>
    /// Maximum TS1 packet payload size for every lane. Defaults to <see cref="Ts1FrameCodec.DefaultMaxPacketSize"/>.
    /// The existing frame codec/factory validates the range 64..65535.
    /// </summary>
    public int MaxPacketSize { get; init; } = Ts1FrameCodec.DefaultMaxPacketSize;

    /// <summary>
    /// Bounded outbound lane queue capacity for every lane. Defaults to <see cref="DefaultOutboundQueueCapacity"/>.
    /// The existing carrier factory validates the range 1..1024.
    /// </summary>
    public int OutboundQueueCapacity { get; init; } = DefaultOutboundQueueCapacity;

    /// <summary>
    /// Largest coalesced request-body write for every lane. Defaults to <see cref="DefaultMaxWriteBatchBytes"/> (256 KiB).
    /// Must hold at least one encoded frame and be at most 16 MiB; the carrier factory validates the effective bound.
    /// </summary>
    public int MaxWriteBatchBytes { get; init; } = DefaultMaxWriteBatchBytes;

    /// <summary>
    /// Per-stream HTTP/2 receive window for each owned client handler. Defaults to
    /// <see cref="DefaultInitialHttp2StreamWindowSize"/> (16 MiB), the .NET 11 default runtime maximum, so a
    /// high-bandwidth/high-RTT lane is not capped by the 65,535-byte transport default. Must be at least 65,535 bytes;
    /// the carrier factory validates the lower bound and the owned handler enforces the active process-wide maximum.
    /// An explicit 32 MiB experiment additionally requires the operator to set
    /// <c>DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE=33554432</c> before runtime
    /// initialization. That raises the ceiling for every SocketsHttpHandler HTTP/2 stream in the process, including
    /// dynamic window growth and its potential receive memory; the composer never changes process state.
    /// </summary>
    public int InitialHttp2StreamWindowSize { get; init; } = DefaultInitialHttp2StreamWindowSize;

    /// <summary>
    /// Time source used to evaluate credential expiry at composition and again at each authorization.
    /// Defaults to <see cref="System.TimeProvider.System"/>.
    /// </summary>
    public TimeProvider TimeProvider { get; init; } = System.TimeProvider.System;

    /// <summary>
    /// Optional explicit trust roots for the owned HTTPS lane transports. When set, each owned connection
    /// trusts only chains rooted in this list instead of the platform trust store; hostname validation and
    /// TLS 1.3 remain enforced. Intended for a private test or deployment CA. Null keeps platform validation.
    /// </summary>
    public IReadOnlyList<X509Certificate2>? TrustRoots { get; init; }

    /// <summary>Returns a diagnostic description that never contains credential material.</summary>
    public override string ToString() =>
        $"HttpLaneClientHostOptions {{ LanePath = {LanePath}, MaxPacketSize = {MaxPacketSize}, " +
        $"OutboundQueueCapacity = {OutboundQueueCapacity}, MaxWriteBatchBytes = {MaxWriteBatchBytes}, " +
        $"InitialHttp2StreamWindowSize = {InitialHttp2StreamWindowSize}, TimeProvider = {TimeProvider?.GetType().Name ?? "null"} }}";
}
