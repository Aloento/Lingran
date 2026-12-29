namespace TsubasaSharp.HttpLane;

/// <summary>Configuration for <see cref="HttpLaneServer"/>. The listener itself must provide TLS 1.3 and HTTP/2.</summary>
public sealed class HttpLaneServerOptions
{
    /// <summary>The exact decoded request path for the lane endpoint. Defaults to <c>/api/stream</c>.</summary>
    public string Path { get; init; } = "/api/stream";

    /// <summary>The session-wide Mps in bytes. Both endpoints of a lane must use the same value.</summary>
    public int MaxPacketSize { get; init; } = Ts1FrameCodec.DefaultMaxPacketSize;

    /// <summary>Maximum number of authenticated lanes that this server instance runs at once (v0 placeholder: 4).</summary>
    public int MaxConcurrentLanes { get; init; } = 4;

    /// <summary>Maximum number of encoded response frames waiting to be written to a lane. Full queues apply send backpressure. Defaults to 256.</summary>
    public int OutboundQueueCapacity { get; init; } = 256;

    /// <summary>
    /// Largest coalesced response-body write. Immediately queued frames are copied into one pooled buffer and sent with
    /// one HTTP/2 write and flush; the first frame is never held for a timer. Defaults to 256 KiB and must be at least
    /// one encoded frame and at most 16 MiB.
    /// </summary>
    public int MaxWriteBatchBytes { get; init; } = 256 * 1024;

    /// <summary>
    /// Upper bound between active-credential rechecks for each established lane. Stores implementing
    /// <see cref="TsubasaSharp.Auth.IBearerTokenInvalidationSource"/> additionally invalidate the lane synchronously
    /// after a local revoke, device revoke or rotation commits; this interval covers other stores and out-of-process
    /// changes. Expiry is checked against the record on every recheck and never later than this interval after the
    /// expiry instant. Defaults to one second. Must be between 50 milliseconds and five minutes.
    /// </summary>
    public TimeSpan TokenRevalidationInterval { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Requires the request to be HTTPS and the negotiated TLS handshake protocol to be TLS 1.3. Defaults to true.
    /// The host must also configure Kestrel for TLS 1.3 (and disable/reject 0-RTT); this guards the endpoint
    /// against weakly configured listeners. The tests set this to false only for isolated loopback h2c functional tests.
    /// </summary>
    public bool RequireHttps { get; init; } = true;

    /// <summary>
    /// Opt-in for authenticated lanes that present a valid group presentation (group id, capability, lane index and
    /// count). Defaults to false: ordinary servers reject those headers. Enabling this only admits the presentation;
    /// a composing host must still bind every lane to one principal and enforce whole-group failure semantics.
    /// </summary>
    public bool AllowGroupedLanes { get; init; }

    /// <summary>
    /// Requires every authenticated lane request to carry a complete group presentation. Defaults to false. Valid only
    /// when <see cref="AllowGroupedLanes"/> is also true; a grouped session host sets both so an ungrouped request is
    /// rejected before response headers are sent or any pending-group state is created.
    /// </summary>
    public bool RequireGroupedLanes { get; init; }

    /// <summary>
    /// Invoked after the authenticated 200 response headers have been flushed and before request-body frames are
    /// read. Use this to subscribe to <see cref="HttpLaneServerLane.PacketReceived"/> and
    /// <see cref="HttpLaneServerLane.Closed"/> and optionally start sending. Return promptly; long-running work belongs
    /// in a separate task and must observe lane cancellation. Exceptions close the established lane with CallbackError.
    /// </summary>
    public Func<HttpLaneServerLane, CancellationToken, ValueTask>? OnLaneStartedAsync { get; init; }

    internal void Validate()
    {
        if (string.IsNullOrEmpty(Path) || Path[0] != '/' || Path.Length > 2048 || Path.Contains('?', StringComparison.Ordinal) || Path.Contains('#', StringComparison.Ordinal))
        {
            throw new ArgumentException("Path must be an absolute origin-form path (start with '/' and contain no query or fragment).", nameof(Path));
        }

        foreach (char character in Path)
        {
            if (char.IsControl(character))
            {
                throw new ArgumentException("Path must not contain control characters.", nameof(Path));
            }
        }

        var codec = new Ts1FrameCodec(MaxPacketSize);
        if (MaxConcurrentLanes is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentLanes), MaxConcurrentLanes, "MaxConcurrentLanes must be between 1 and 1024.");
        }

        if (OutboundQueueCapacity is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(OutboundQueueCapacity), OutboundQueueCapacity, "OutboundQueueCapacity must be between 1 and 1024.");
        }

        if (RequireGroupedLanes && !AllowGroupedLanes)
        {
            throw new ArgumentException("RequireGroupedLanes requires AllowGroupedLanes.", nameof(RequireGroupedLanes));
        }

        if (MaxWriteBatchBytes < codec.MaxPacketSize + Ts1FrameCodec.HeaderSize || MaxWriteBatchBytes > 16 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxWriteBatchBytes), MaxWriteBatchBytes, "MaxWriteBatchBytes must hold at least one encoded frame and be at most 16 MiB.");
        }

        if (TokenRevalidationInterval < TimeSpan.FromMilliseconds(50) || TokenRevalidationInterval > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(TokenRevalidationInterval), TokenRevalidationInterval, "TokenRevalidationInterval must be between 50 milliseconds and five minutes.");
        }
    }
}
