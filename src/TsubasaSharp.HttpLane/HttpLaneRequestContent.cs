using System.Net;
using System.Net.Http.Headers;
using System.Threading.Channels;

namespace TsubasaSharp.HttpLane;

/// <summary>
/// A duplex-friendly request body that stays pending while no frames are queued, so the HTTP/2 response headers can
/// arrive before any request DATA is written. Immediately available frames are coalesced into bounded pooled batches;
/// the first frame is written without waiting for a timer.
/// </summary>
internal sealed class HttpLaneRequestContent : HttpContent
{
    private readonly ChannelReader<PooledFrame> _frames;
    private readonly int _maxBatchBytes;
    private readonly Action<Exception> _onSerializeFailed;
    private readonly CancellationTokenSource _stop = new();
    private int _serializationCompleted;

    /// <summary>True only after the complete request frame sequence was written and the HTTP body serialization returned normally.</summary>
    internal bool SerializationCompleted => Volatile.Read(ref _serializationCompleted) != 0;

    public HttpLaneRequestContent(ChannelReader<PooledFrame> frames, int maxBatchBytes, Action<Exception> onSerializeFailed)
    {
        _frames = frames;
        _maxBatchBytes = maxBatchBytes;
        _onSerializeFailed = onSerializeFailed;
        Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
    }

    public void AbortSerialization()
    {
        try
        {
            _stop.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    protected override bool TryComputeLength(out long length)
    {
        // No Content-Length: the request body is an open-ended HTTP/2 stream.
        length = 0;
        return false;
    }

    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
    {
        return SerializeToStreamAsync(stream, context, CancellationToken.None);
    }

    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stop.Token);
        try
        {
            // SocketsHttpHandler does not automatically flush HTTP/2 request HEADERS for a custom duplex
            // HttpContent while the content serializer is awaiting its first write. Flush once before
            // waiting so the server can authenticate and answer 200 before any T1 frame is queued.
            // Without this, reused HTTP/2 connections can stall before request headers leave the client.
            await HttpLaneFrameBatcher.WriteAsync(
                _frames,
                stream,
                _maxBatchBytes,
                flushBeforeFirstFrame: true,
                stopBeforeWrite: null,
                linked.Token).ConfigureAwait(false);
            Volatile.Write(ref _serializationCompleted, 1);
        }
        catch (OperationCanceledException)
        {
            // Propagate all cancellation instead of returning normally. Returning would finish the request body
            // with a clean END_STREAM, making a locally aborted/disposed lane look like a successful half-close.
            // Also do not report HttpClient's own cancellation after a response ends as a serializer failure:
            // that would cancel the response reader before it can classify already-buffered frame bytes.
            throw;
        }
        catch (Exception exception)
        {
            _onSerializeFailed(exception);
            throw;
        }
    }
}
