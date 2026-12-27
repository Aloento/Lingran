using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace TsubasaSharp.Client.Relay;

/// <summary>
/// Counts one caller-owned relay stream for look rest decisions and refreshes the idle clock
/// whenever application bytes cross it. Disposal releases the count exactly once after the
/// underlying upstream channel has completed its normal Stream disposal.
/// </summary>
public sealed class RelayTrackedStream : Stream
{
    private readonly Stream _inner;
    private readonly Action _activity;
    private readonly Action _closed;
    private int _released;

    public RelayTrackedStream(Stream inner, Action activity, Action closed)
    {
        _inner = inner;
        _activity = activity;
        _closed = closed;
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanWrite => _inner.CanWrite;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException("relay streams have no known length");
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("use ReadAsync");
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException("use WriteAsync");
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read > 0) _activity();
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (!buffer.IsEmpty) _activity();
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Queues FIN after the bytes already buffered on this upstream stream, but keeps the read side open for the peer's echo.</summary>
    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_inner is not UpstreamStreams.StreamChannelStream channel)
            throw new NotSupportedException("this relay stream does not support half-close");
        return channel.CompleteWritesAsync(cancellationToken);
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _released, 1) != 0) return;
        try { await _inner.DisposeAsync().ConfigureAwait(false); }
        finally { _closed(); }
        GC.SuppressFinalize(this);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) DisposeAsync().AsTask().GetAwaiter().GetResult();
        base.Dispose(disposing);
    }
}
