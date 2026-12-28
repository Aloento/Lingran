using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.V1.HttpLane;

namespace TsubasaSharp.V1.ClientHost.Http2;

/// <summary>
/// Explicit inputs for composing one HTTP lane carrier factory per client host node.
/// Every property maps directly to the existing lane/carrier contract; there is no transport override.
/// </summary>
public sealed class HttpLaneClientHostOptions
{
    /// <summary>The default decoded request path of the HTTP lane, matching the lane/host convention.</summary>
    public const string DefaultLanePath = "/api/stream";

    /// <summary>The default bounded outbound lane queue capacity.</summary>
    public const int DefaultOutboundQueueCapacity = 32;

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
        $"OutboundQueueCapacity = {OutboundQueueCapacity}, TimeProvider = {TimeProvider?.GetType().Name ?? "null"} }}";
}
