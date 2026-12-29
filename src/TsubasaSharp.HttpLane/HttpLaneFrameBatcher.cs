using System.Buffers;
using System.Threading.Channels;

namespace TsubasaSharp.HttpLane;

/// <summary>
/// Coalesces immediately available encoded frames into one pooled batch, then performs one stream write and flush.
/// The first frame is never delayed for a timer: a frame is written as soon as the bounded queue has no more
/// immediately available frames that fit. Cancellation and transport failures still return every rented buffer.
/// </summary>
internal static class HttpLaneFrameBatcher
{
    public static async ValueTask WriteAsync(
        ChannelReader<PooledFrame> reader,
        Stream stream,
        int maxBatchBytes,
        bool flushBeforeFirstFrame,
        Func<bool>? stopBeforeWrite,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBatchBytes, 1);
        byte[]? batch = null;
        int buffered = 0;
        PooledFrame pending = default;
        bool hasPending = false;
        try
        {
            // Preserve the duplex handshake: SocketsHttpHandler needs this first flush before it will send HTTP/2
            // request HEADERS while a custom streaming HttpContent waits for its first queued frame.
            if (flushBeforeFirstFrame)
            {
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            while (true)
            {
                PooledFrame frame;
                if (hasPending)
                {
                    frame = pending;
                    pending = default;
                    hasPending = false;
                }
                else
                {
                    if (!await reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        break;
                    }

                    if (!reader.TryRead(out frame))
                    {
                        continue;
                    }
                }

                batch ??= ArrayPool<byte>.Shared.Rent(maxBatchBytes);
                if (buffered + frame.Length > maxBatchBytes)
                {
                    if (buffered == 0)
                    {
                        // Defensive path for callers with a batch smaller than one encoded frame. No allocation is
                        // needed: the rented frame is written directly and the normal batch is left empty.
                        if (stopBeforeWrite?.Invoke() == true)
                        {
                            frame.Return();
                            break;
                        }

                        try
                        {
                            await stream.WriteAsync(frame.Memory, cancellationToken).ConfigureAwait(false);
                            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        }
                        finally
                        {
                            frame.Return();
                        }
                        continue;
                    }

                    hasPending = true;
                    pending = frame;
                }
                else
                {
                    frame.Memory.Span.CopyTo(batch.AsSpan(buffered));
                    buffered += frame.Length;
                    frame.Return();

                    // Drain only frames already waiting. Under load this fills up to the byte target without adding
                    // latency to an idle or lightly loaded lane.
                    while (buffered < maxBatchBytes && reader.TryRead(out PooledFrame next))
                    {
                        if (buffered + next.Length > maxBatchBytes)
                        {
                            hasPending = true;
                            pending = next;
                            break;
                        }

                        next.Memory.Span.CopyTo(batch.AsSpan(buffered));
                        buffered += next.Length;
                        next.Return();
                    }
                }

                if (buffered > 0)
                {
                    if (stopBeforeWrite?.Invoke() == true)
                    {
                        break;
                    }

                    await stream.WriteAsync(batch.AsMemory(0, buffered), cancellationToken).ConfigureAwait(false);
                    await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    buffered = 0;
                }
            }
        }
        finally
        {
            if (hasPending) pending.Return();
            while (reader.TryRead(out PooledFrame leftover)) leftover.Return();
            if (batch is not null) ArrayPool<byte>.Shared.Return(batch);
        }
    }
}
