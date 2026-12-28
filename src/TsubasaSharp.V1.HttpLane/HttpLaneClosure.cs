namespace TsubasaSharp.V1.HttpLane;

/// <summary>Why an established HTTP lane ended. A lane that never passed authentication/status checks never produces a closure.</summary>
public enum HttpLaneCloseReason
{
    /// <summary>Both body directions ended cleanly with complete frame sequences.</summary>
    Completed,

    /// <summary>The peer sent a malformed frame envelope, or ended its body in the middle of a frame.</summary>
    ProtocolError,

    /// <summary>The request/connection was canceled (including transport cancellation by the peer).</summary>
    Canceled,

    /// <summary>An HTTP/2 or transport I/O failure occurred before a clean end of both bodies.</summary>
    TransportError,

    /// <summary>The local application explicitly aborted the lane.</summary>
    LocalAbort,

    /// <summary>The local lane was disposed by its owner.</summary>
    Disposed,

    /// <summary>A packet or closure callback threw; the lane was closed rather than continuing with unknown state.</summary>
    CallbackError,

    /// <summary>
    /// The lane's bearer credential was revoked, rotated, device-revoked or expired while the lane was active.
    /// The lane is hard-closed; this is not a graceful half-close and no further frames are delivered.
    /// </summary>
    TokenInvalidated,
}

/// <summary>The final state delivered to a lane's closed callback. Delivered exactly once for an established lane.</summary>
/// <param name="Reason">The classified close reason.</param>
/// <param name="Error">The underlying protocol/transport/callback error, when available. Never contains bearer credentials.</param>
public sealed record HttpLaneClosure(HttpLaneCloseReason Reason, Exception? Error = null)
{
    /// <summary>True when the closure was caused by a T1 frame/envelope protocol error.</summary>
    public bool IsProtocolError => Reason == HttpLaneCloseReason.ProtocolError;
}

/// <summary>Thrown when sending on a lane whose body directions have already been completed or closed.</summary>
public sealed class HttpLaneClosedException : IOException
{
    /// <summary>Creates a closed-lane exception carrying the final close reason when known.</summary>
    public HttpLaneClosedException(HttpLaneCloseReason? reason, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Reason = reason;
    }

    /// <summary>The classified closure reason, or null if the send direction was completed while the lane was still finishing.</summary>
    public HttpLaneCloseReason? Reason { get; }
}

/// <summary>Thrown when <see cref="HttpLaneClient.ConnectAsync(HttpLaneClientOptions, System.Threading.CancellationToken)"/> receives anything other than an authenticated binary 2xx lane.</summary>
public sealed class HttpLaneRejectedException : Exception
{
    /// <summary>Creates a rejection describing the non-lane HTTP response without exposing its potentially arbitrary error body.</summary>
    public HttpLaneRejectedException(int statusCode, string? mediaType, string message)
        : base(message)
    {
        StatusCode = statusCode;
        MediaType = mediaType;
    }

    /// <summary>The HTTP status code returned by the endpoint.</summary>
    public int StatusCode { get; }

    /// <summary>The response media type, when one was present.</summary>
    public string? MediaType { get; }
}

internal sealed class HttpLaneCallbackException : Exception
{
    public HttpLaneCallbackException(Exception innerException)
        : base("An HTTP lane callback threw an exception.", innerException)
    {
    }
}
