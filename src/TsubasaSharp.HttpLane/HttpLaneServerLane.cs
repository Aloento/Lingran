using System.Security.Claims;
using System.Threading.Channels;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.Auth;

namespace TsubasaSharp.HttpLane;

/// <summary>
/// One authenticated, established server-side HTTP lane. Instances are created by <see cref="HttpLaneServer"/> and
/// passed to <see cref="HttpLaneServerOptions.OnLaneStartedAsync"/> before any request frames are read. The lane
/// carries opaque TS1 packets in both directions; token material is never exposed or logged.
/// </summary>
public sealed class HttpLaneServerLane
{
    private readonly Ts1FrameCodec _codec;
    private readonly Channel<PooledFrame> _outbound;
    private CancellationTokenSource? _lifetimeCts;
    private Action? _abortHttp;
    private int _closed;
    private int _tokenInvalidated;
    private HttpLaneClosure? _closure;
    private int _requestedAbortReason = -1;
    private Exception? _requestedAbortError;

    internal HttpLaneServerLane(HttpLaneServerOptions options, Ts1FrameCodec codec, HttpContext context, ClaimsPrincipal user, HttpLaneGroupAdmission? group = null)
    {
        _codec = codec;
        Group = group;
        User = user;
        ConnectionId = context.Connection.Id;
        TokenId = user.FindFirstValue(BearerTokenClaimTypes.TokenId) ?? string.Empty;
        DeviceId = user.FindFirstValue(BearerTokenClaimTypes.DeviceId) ?? string.Empty;
        DeviceLabel = user.FindFirstValue(BearerTokenClaimTypes.DeviceLabel) ?? string.Empty;
        _outbound = Channel.CreateBounded<PooledFrame>(new BoundedChannelOptions(options.OutboundQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
    }

    /// <summary>The authenticated principal bound to this lane (the bearer handler's claims).</summary>
    public ClaimsPrincipal User { get; }

    /// <summary>The validated optional group presentation for this lane; null for an ordinary single lane.</summary>
    public HttpLaneGroupAdmission? Group { get; }

    /// <summary>The non-secret bearer token identifier bound to this lane.</summary>
    public string TokenId { get; }

    /// <summary>The device identifier bound to this lane.</summary>
    public string DeviceId { get; }

    /// <summary>The human-readable device label from the token record.</summary>
    public string DeviceLabel { get; }

    /// <summary>The Kestrel connection identifier. The v0 server permits at most one lane per connection.</summary>
    public string ConnectionId { get; }

    /// <summary>The session-wide maximum TS1 packet payload size negotiated for this lane's frame codec.</summary>
    public int MaxPacketSize => _codec.MaxPacketSize;

    /// <summary>True until the lane cleanup has transitioned it to its final closed state.</summary>
    public bool IsOpen => Volatile.Read(ref _closed) == 0;

    /// <summary>The final closure when the lane has closed; otherwise null.</summary>
    public HttpLaneClosure? Closure => Volatile.Read(ref _closure);

    /// <summary>
    /// Raised synchronously for each complete, valid <c>TS1_PACKET</c> payload. The memory is a borrowed view of the
    /// lane's read or decoder buffer and is valid only during the callback; copy it to retain it. An exception closes
    /// the lane with CallbackError.
    /// </summary>
    public event Action<HttpLaneServerLane, ReadOnlyMemory<byte>>? PacketReceived;

    /// <summary>Raised exactly once when an established lane closes, after its body loops have stopped.</summary>
    public event Action<HttpLaneServerLane, HttpLaneClosure>? Closed;

    /// <summary>
    /// Encodes one TS1 packet as a <c>TS1_PACKET</c> response frame and queues it. The queue is bounded; this method
    /// waits for room and therefore applies backpressure. Canceling <paramref name="cancellationToken"/> only cancels
    /// this enqueue attempt, not the lane.
    /// </summary>
    public async ValueTask SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ThrowIfUnavailable();
        PooledFrame frame = _codec.EncodePacketPooled(packet.Span);
        bool queued = false;
        try
        {
            ThrowIfUnavailable();
            await _outbound.Writer.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            queued = true;
        }
        catch (ChannelClosedException exception) when (IsTokenInvalidated)
        {
            throw new HttpLaneClosedException(HttpLaneCloseReason.TokenInvalidated, "The lane's bearer credential is no longer active.", exception);
        }
        catch (ChannelClosedException exception)
        {
            throw new HttpLaneClosedException(Closure?.Reason ?? HttpLaneCloseReason.Completed, "The lane send direction is closed.", exception);
        }
        finally
        {
            if (!queued)
            {
                frame.Return();
            }
        }
    }

    /// <summary>
    /// Requests prompt closure of this lane from the host application (for example host shutdown or policy eviction). The lane
    /// resets the HTTP stream if still active and its Closed event fires with LocalAbort after cleanup.
    /// </summary>
    public void Abort()
    {
        if (Volatile.Read(ref _closed) != 0)
        {
            return;
        }

        CancellationTokenSource? lifetime = Volatile.Read(ref _lifetimeCts);
        if (lifetime is null)
        {
            throw new InvalidOperationException("The lane runtime has not been attached yet.");
        }

        if (Interlocked.CompareExchange(ref _requestedAbortReason, (int)HttpLaneCloseReason.LocalAbort, -1) == -1)
        {
            Volatile.Write(ref _requestedAbortError, new OperationCanceledException("The HTTP lane was aborted by the host application."));
        }
        try
        {
            lifetime.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            Volatile.Read(ref _abortHttp)?.Invoke();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    internal ChannelReader<PooledFrame> OutboundReader => _outbound.Reader;

    internal HttpLaneCloseReason? RequestedAbortReason
    {
        get
        {
            int value = Volatile.Read(ref _requestedAbortReason);
            return value < 0 ? null : (HttpLaneCloseReason)value;
        }
    }

    internal Exception? RequestedAbortError => Volatile.Read(ref _requestedAbortError);

    internal bool IsTokenInvalidated => Volatile.Read(ref _tokenInvalidated) != 0;

    internal void AttachRuntime(CancellationTokenSource lifetimeCts, Action abortHttp)
    {
        Volatile.Write(ref _abortHttp, abortHttp);
        Volatile.Write(ref _lifetimeCts, lifetimeCts);
        if (IsTokenInvalidated)
        {
            CancelAndAbort(lifetimeCts, abortHttp);
        }
    }

    internal void PublishPacket(ReadOnlyMemory<byte> packet)
    {
        if (IsTokenInvalidated || Volatile.Read(ref _closed) != 0)
        {
            return;
        }

        PacketReceived?.Invoke(this, packet);
    }

    /// <summary>
    /// Hard-invalidates the lane after a committed credential revocation, rotation, device revocation or expiry.
    /// This is non-throwing before runtime attachment (the attached runtime observes the recorded reason), stops
    /// further sends/queued frame delivery, cancels the lane loops and resets the carrier stream. The final Closed
    /// notification uses <see cref="HttpLaneCloseReason.TokenInvalidated"/>.
    /// </summary>
    internal void InvalidateToken()
    {
        if (Volatile.Read(ref _closed) != 0)
        {
            return;
        }

        Interlocked.Exchange(ref _tokenInvalidated, 1);
        var error = new OperationCanceledException("The lane's bearer credential is no longer active.");
        if (Interlocked.CompareExchange(ref _requestedAbortReason, (int)HttpLaneCloseReason.TokenInvalidated, -1) == -1)
        {
            Volatile.Write(ref _requestedAbortError, error);
        }

        _outbound.Writer.TryComplete(error);
        CancellationTokenSource? lifetime = Volatile.Read(ref _lifetimeCts);
        if (lifetime is not null)
        {
            try
            {
                lifetime.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        try
        {
            Volatile.Read(ref _abortHttp)?.Invoke();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    internal void CompleteOutbound()
    {
        _outbound.Writer.TryComplete();
    }

    internal void FailOutbound(Exception error)
    {
        _outbound.Writer.TryComplete(error);
    }

    internal void CompleteClosed(HttpLaneCloseReason reason, Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }

        HttpLaneClosure closure = new(reason, error);
        Volatile.Write(ref _closure, closure);
        Action<HttpLaneServerLane, HttpLaneClosure>? handlers = Closed;
        if (handlers is null)
        {
            return;
        }

        foreach (Action<HttpLaneServerLane, HttpLaneClosure> handler in handlers.GetInvocationList())
        {
            try
            {
                handler(this, closure);
            }
            catch
            {
                // Closure notification is best-effort; it must not escape the request handler.
            }
        }
    }

    private static void CancelAndAbort(CancellationTokenSource lifetime, Action abortHttp)
    {
        try
        {
            lifetime.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            abortHttp();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void ThrowIfUnavailable()
    {
        if (IsTokenInvalidated)
        {
            throw new HttpLaneClosedException(HttpLaneCloseReason.TokenInvalidated, "The lane's bearer credential is no longer active.");
        }

        if (Volatile.Read(ref _closed) != 0)
        {
            throw new HttpLaneClosedException(Closure?.Reason, "The HTTP lane is closed.");
        }
    }
}
