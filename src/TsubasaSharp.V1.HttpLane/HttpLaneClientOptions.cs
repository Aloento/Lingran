namespace TsubasaSharp.V1.HttpLane;

/// <summary>Configuration for opening a client HTTP lane. The bearer token is sent only in the request's Authorization header.</summary>
public sealed class HttpLaneClientOptions
{
    /// <summary>The absolute POST endpoint, defaulting to the synthetic documentation origin <c>https://example.com/api/stream</c>.</summary>
    public Uri Endpoint { get; init; } = new("https://example.com/api/stream");

    /// <summary>The opaque bearer token. Required; never logged or stored on the established lane.</summary>
    public string? BearerToken { get; init; }

    /// <summary>The session-wide Mps in bytes. Must match the server lane.</summary>
    public int MaxPacketSize { get; init; } = Ts1FrameCodec.DefaultMaxPacketSize;

    /// <summary>Maximum number of encoded request frames waiting for the HTTP body writer. Full queues apply send backpressure.</summary>
    public int OutboundQueueCapacity { get; init; } = 32;

    /// <summary>
    /// Opt-in for plaintext HTTP/2 (h2c) on a loopback address. Defaults to false. This exists only for local
    /// functional tests; production lanes must use HTTPS, where the built-in client requires TLS 1.3 and normal
    /// platform certificate validation.
    /// </summary>
    public bool AllowInsecureLoopback { get; init; }

    /// <summary>
    /// Optional callback registered before connecting; it receives complete, valid response TS1 packets. Prefer this
    /// over the post-connect event when the server may send or close immediately after the 200 headers.
    /// </summary>
    public Action<HttpLaneClient, ReadOnlyMemory<byte>>? OnPacketReceived { get; init; }

    /// <summary>Optional callback registered before connecting; invoked exactly once when the established lane closes.</summary>
    public Action<HttpLaneClient, HttpLaneClosure>? OnClosed { get; init; }

    internal void Validate()
    {
        if (Endpoint is null || !Endpoint.IsAbsoluteUri || Endpoint.UserInfo.Length != 0)
        {
            throw new ArgumentException("Endpoint must be an absolute URI without embedded user information.", nameof(Endpoint));
        }

        if (Endpoint.Scheme == Uri.UriSchemeHttp)
        {
            if (!AllowInsecureLoopback || !Endpoint.IsLoopback)
            {
                throw new ArgumentException("Plaintext HTTP lanes require AllowInsecureLoopback and a loopback endpoint. Use HTTPS for every other endpoint.", nameof(Endpoint));
            }
        }
        else if (Endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("Endpoint must use https (or explicit loopback http for tests).", nameof(Endpoint));
        }

        if (string.IsNullOrEmpty(BearerToken))
        {
            throw new ArgumentException("BearerToken is required.", nameof(BearerToken));
        }

        _ = new Ts1FrameCodec(MaxPacketSize);
        if (OutboundQueueCapacity is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(OutboundQueueCapacity), OutboundQueueCapacity, "OutboundQueueCapacity must be between 1 and 1024.");
        }
    }
}
