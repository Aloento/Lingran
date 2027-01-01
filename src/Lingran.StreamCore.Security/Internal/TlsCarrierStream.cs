namespace Lingran.StreamCore.Security;

/// <summary>
/// Stream handed to SslStream. It links every asynchronous read/write to the session lifetime token and
/// optionally taps inbound plaintext handshake bytes for classification. It never converts a short read or
/// short write into EOF. By default disposing it does not dispose the carrier-owned inner stream; the portable
/// backend passes disposeInnerOnDispose=true so an aborted/canceled handshake or read unblocks by disposing the
/// transport, matching PortableTls13's ownership rules (successful streams still leave the carrier to the session).
/// </summary>
internal sealed class TlsCarrierStream : Stream, Lingran.TlsPortable.IPortableTlsWriteBuffered
{
    private readonly Stream _inner;
    private readonly CancellationToken _lifetime;
    private readonly TlsFlightObserver? _observer;
    private readonly bool _disposeInnerOnDispose;
    private int _disposed;

    internal TlsCarrierStream(Stream inner, CancellationToken lifetime, TlsFlightObserver? observer = null, bool disposeInnerOnDispose = false)
    {
        _inner = inner;
        _lifetime = lifetime;
        _observer = observer;
        _disposeInnerOnDispose = disposeInnerOnDispose;
    }

    public override bool CanRead => _inner.CanRead;
    public override bool CanWrite => _inner.CanWrite;
    public override bool CanSeek => false;
    public int WritableBytes => _inner is Lingran.StreamCore.StreamCoreStream stream ? stream.WritableBytes : -1;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ThrowIfUnavailable();
        int read = _inner.Read(buffer, offset, count);
        if (read > 0) _observer?.Observe(buffer.AsSpan(offset, read));
        return read;
    }

    public override int Read(Span<byte> buffer)
    {
        ThrowIfUnavailable();
        int read = _inner.Read(buffer);
        if (read > 0) _observer?.Observe(buffer[..read]);
        return read;
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfUnavailable();
        // SslStream and the relay pumps almost always pass a non-cancelable token (or the session token); skip the
        // per-call linked CancellationTokenSource allocation unless the caller token can actually be canceled.
        if (!cancellationToken.CanBeCanceled) return ReadCoreAsync(buffer, _lifetime);
        return ReadWithLinkedTokenAsync(buffer, cancellationToken);
    }

    private async ValueTask<int> ReadCoreAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        if (read > 0) _observer?.Observe(buffer.Span[..read]);
        return read;
    }

    private async ValueTask<int> ReadWithLinkedTokenAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime);
        int read = await _inner.ReadAsync(buffer, linked.Token).ConfigureAwait(false);
        if (read > 0) _observer?.Observe(buffer.Span[..read]);
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count)
    {
        ThrowIfUnavailable();
        _inner.Write(buffer, offset, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ThrowIfUnavailable();
        _inner.Write(buffer);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfUnavailable();
        if (!cancellationToken.CanBeCanceled) return _inner.WriteAsync(buffer, _lifetime);
        return WriteWithLinkedTokenAsync(buffer, cancellationToken);
    }

    private async ValueTask WriteWithLinkedTokenAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime);
        await _inner.WriteAsync(buffer, linked.Token).ConfigureAwait(false);
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Flush()
    {
        ThrowIfUnavailable();
        _inner.Flush();
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        ThrowIfUnavailable();
        if (!cancellationToken.CanBeCanceled) return _inner.FlushAsync(_lifetime);
        return FlushWithLinkedTokenAsync(cancellationToken);
    }

    private async Task FlushWithLinkedTokenAsync(CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime);
        await _inner.FlushAsync(linked.Token).ConfigureAwait(false);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0 && _disposeInnerOnDispose)
        {
            // Abort path: disposing the transport is what unblocks a blocking record-layer read/write.
            try { _inner.Dispose(); } catch (Exception) { }
        }
        base.Dispose(disposing);
    }

    private void ThrowIfUnavailable()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(StreamCoreTlsSession));
        _lifetime.ThrowIfCancellationRequested();
    }
}