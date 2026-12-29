using System.Security.Cryptography.X509Certificates;

namespace TsubasaSharp.HttpLane;

/// <summary>Configuration for opening a client HTTP lane. The bearer token is sent only in the request's Authorization header.</summary>
public sealed class HttpLaneClientOptions
{
    /// <summary>The absolute POST endpoint, defaulting to the synthetic documentation origin <c>https://example.com/api/stream</c>.</summary>
    public Uri Endpoint { get; init; } = new("https://example.com/api/stream");

    /// <summary>The opaque bearer token. Required; never logged or stored on the established lane.</summary>
    public string? BearerToken { get; init; }

    /// <summary>The session-wide Mps in bytes. Must match the server lane.</summary>
    public int MaxPacketSize { get; init; } = Ts1FrameCodec.DefaultMaxPacketSize;

    /// <summary>Default maximum number of encoded request frames waiting for the HTTP body writer.</summary>
    public const int DefaultOutboundQueueCapacity = 256;

    /// <summary>Default largest coalesced request-body batch.</summary>
    public const int DefaultMaxWriteBatchBytes = 256 * 1024;

    /// <summary>Default per-stream HTTP/2 receive window for the owned handler (the .NET runtime default ceiling).</summary>
    public const int DefaultInitialHttp2StreamWindowSize = 16 * 1024 * 1024;

    /// <summary>Maximum number of encoded request frames waiting for the HTTP body writer. Full queues apply send backpressure. Defaults to 256.</summary>
    public int OutboundQueueCapacity { get; init; } = DefaultOutboundQueueCapacity;

    /// <summary>
    /// Largest coalesced request-body write. Immediately queued frames are copied into one pooled buffer and sent with
    /// one HTTP/2 write and flush; the first frame is never held for a timer. Defaults to 256 KiB and must be at least
    /// one encoded frame including its five-byte header (16,389 bytes at the default MPS) and at most 16 MiB.
    /// </summary>
    public int MaxWriteBatchBytes { get; init; } = DefaultMaxWriteBatchBytes;

    /// <summary>
    /// Per-stream HTTP/2 receive window for the owned <see cref="System.Net.Http.SocketsHttpHandler"/>. Defaults to
    /// 16 MiB so one high-bandwidth/high-RTT lane is not limited to the 65,535-byte initial default. The handler's
    /// connection window is 64 MiB. A caller-supplied HttpClient keeps its own window settings.
    /// <para>
    /// .NET 11 caps this setter at a process-wide runtime maximum of 16 MiB by default. An operator experiment may
    /// set the environment variable <c>DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE</c>
    /// to <c>33554432</c> before the runtime initializes and then explicitly set this option to 32 MiB. That
    /// environment setting raises the ceiling for all SocketsHttpHandler HTTP/2 streams in the process, including
    /// dynamic window growth, and increases their potential receive memory. The lane never changes process state;
    /// requesting a value above the active runtime maximum fails in the handler setter.
    /// </para>
    /// </summary>
    public int InitialHttp2StreamWindowSize { get; init; } = DefaultInitialHttp2StreamWindowSize;

    /// <summary>
    /// Opt-in for plaintext HTTP/2 (h2c) on a loopback address. Defaults to false. This exists only for local
    /// functional tests; production lanes must use HTTPS, where the built-in client requires TLS 1.3 and normal
    /// platform certificate validation.
    /// </summary>
    public bool AllowInsecureLoopback { get; init; }

    /// <summary>
    /// Optional authenticated-lane group presentation. Defaults to null (an ordinary single lane). Grouping is only
    /// meaningful when the server was explicitly constructed with grouped lanes enabled; the bearer token remains
    /// the sole authentication input and the group presentation grants no authority of its own.
    /// </summary>
    public HttpLaneGroupAdmission? Group { get; init; }

    /// <summary>Largest number of explicit trust roots accepted for one owned HTTPS lane.</summary>
    public const int MaxTrustRoots = 64;

    /// <summary>
    /// Optional certificate trust roots for the owned HTTPS transport. When non-null, the owned handler uses
    /// exactly these roots as its custom trust store instead of the platform trust store; hostname validation and
    /// the TLS 1.3 requirement still apply. Each root is copied for one connection and disposed with it. This is
    /// intended for a private test or deployment CA, not for disabling certificate validation. Null keeps normal
    /// platform validation. Caller-supplied <see cref="HttpClient"/> instances and plaintext endpoints must not
    /// combine with this option.
    /// </summary>
    public IReadOnlyList<X509Certificate2>? TrustRoots { get; init; }

    /// <summary>
    /// Optional callback registered before connecting; it receives complete, valid response TS1 packets as a borrowed
    /// view valid only during the callback (copy it to retain it). Prefer this over the post-connect event when the
    /// server may send or close immediately after the 200 headers.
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

        if (Group is not null && Group.LaneCount is not (2 or 4 or 8))
        {
            throw new ArgumentException("Group.LaneCount must be 2, 4 or 8.", nameof(Group));
        }

        if (TrustRoots is not null)
        {
            if (Endpoint.Scheme != Uri.UriSchemeHttps)
            {
                throw new ArgumentException("TrustRoots apply only to HTTPS endpoints.", nameof(TrustRoots));
            }

            if (TrustRoots.Count is < 1 or > MaxTrustRoots)
            {
                throw new ArgumentException("TrustRoots must contain between 1 and MaxTrustRoots certificates.", nameof(TrustRoots));
            }

            foreach (X509Certificate2? root in TrustRoots)
            {
                if (root is null)
                {
                    throw new ArgumentException("TrustRoots must not contain null certificates.", nameof(TrustRoots));
                }
            }
        }

        var codec = new Ts1FrameCodec(MaxPacketSize);
        if (OutboundQueueCapacity is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(OutboundQueueCapacity), OutboundQueueCapacity, "OutboundQueueCapacity must be between 1 and 1024.");
        }

        if (MaxWriteBatchBytes < codec.MaxPacketSize + Ts1FrameCodec.HeaderSize || MaxWriteBatchBytes > 16 * 1024 * 1024)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxWriteBatchBytes), MaxWriteBatchBytes, "MaxWriteBatchBytes must hold at least one encoded frame and be at most 16 MiB.");
        }

        if (InitialHttp2StreamWindowSize < 65_535)
        {
            throw new ArgumentOutOfRangeException(nameof(InitialHttp2StreamWindowSize), InitialHttp2StreamWindowSize, "InitialHttp2StreamWindowSize must be at least 65,535 bytes.");
        }
    }
}
