using System.Buffers;
using System.Runtime.InteropServices;
using System.Text;
using Org.BouncyCastle.Tls;

namespace Lingran.TlsPortable;

/// <summary>
/// Full-duplex TLS 1.3 application stream over BouncyCastle's blocking record layer. One reader and one
/// writer may operate concurrently. Dispose sends close_notify; by default it leaves the underlying
/// transport open (see <see cref="LeavesTransportOpen"/>). Cancelling an in-flight asynchronous operation,
/// or disposing while a read/write is in flight, aborts the TLS connection and disposes the transport.
/// <see cref="ShutdownAsync"/> performs a clean output half-close: it sends close_notify once and lets the
/// read side keep accepting peer data until the peer also closes (or the stream is disposed).
/// </summary>
public sealed class PortableTls13Stream : Stream
{
    private readonly TlsProtocol _protocol;
    private readonly HandshakeTransportStream _adapter;
    private readonly bool _leaveTransportOpen;
    private readonly SemaphoreSlim _readLock = new(1, 1);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private int _disposed;
    private int _aborted;
    private int _activeOperations;
    private int _writeCompleted;

    internal PortableTls13Stream(
        TlsProtocol protocol,
        HandshakeTransportStream adapter,
        bool leaveTransportOpen,
        SecurityParameters securityParameters)
    {
        _protocol = protocol;
        _adapter = adapter;
        _leaveTransportOpen = leaveTransportOpen;
        NegotiatedTlsVersion = Tls13Policy.NegotiatedTlsVersion;
        NegotiatedApplicationProtocol = securityParameters.IsApplicationProtocolSet && securityParameters.ApplicationProtocol is not null
            ? Encoding.ASCII.GetString(securityParameters.ApplicationProtocol.GetBytes())
            : string.Empty;
        NegotiatedCipherSuite = Tls13Policy.GetCipherSuiteName(securityParameters.CipherSuite);
    }

    /// <summary>The negotiated TLS version; always 1.3 for a successfully created stream.</summary>
    public Version NegotiatedTlsVersion { get; }

    /// <summary>The negotiated ALPN protocol, or empty when both peers omitted ALPN by explicit option.</summary>
    public string NegotiatedApplicationProtocol { get; }

    /// <summary>The negotiated TLS 1.3 cipher suite name.</summary>
    public string NegotiatedCipherSuite { get; }

    /// <summary>True when an idle stream's Dispose leaves the caller-owned transport open (the default).</summary>
    public bool LeavesTransportOpen => _leaveTransportOpen;

    public override bool CanRead => !IsUnusable && _protocol.IsConnected;
    public override bool CanSeek => false;
    public override bool CanWrite => !IsUnusable && _protocol.IsConnected && Volatile.Read(ref _writeCompleted) == 0;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ThrowIfUnusable();
        _readLock.Wait();
        try
        {
            return ReadCore(buffer, offset, count);
        }
        finally
        {
            _readLock.Release();
        }
    }

    public override int Read(Span<byte> buffer)
    {
        ThrowIfUnusable();
        _readLock.Wait();
        try
        {
            return ReadCore(buffer);
        }
        finally
        {
            _readLock.Release();
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
            return ValueTask.FromCanceled<int>(cancellationToken);
        return ReadAsyncCore(buffer, cancellationToken);
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ThrowIfUnusable();
        _writeLock.Wait();
        try
        {
            WriteCore(buffer, offset, count);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ThrowIfUnusable();
        _writeLock.Wait();
        try
        {
            WriteCore(buffer);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>True once <see cref="ShutdownAsync"/> has completed or started closing the TLS write direction.</summary>
    public bool IsWriteCompleted => Volatile.Read(ref _writeCompleted) != 0;

    /// <summary>
    /// Sends close_notify for the write direction without closing the read direction or the underlying transport.
    /// The operation is idempotent; after it starts, further writes are rejected with InvalidOperationException.
    /// </summary>
    public async ValueTask ShutdownAsync(CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
            throw new OperationCanceledException("The TLS shutdown operation was canceled.", cancellationToken);
        if (_protocol is not IPortableTlsProtocolHalfClose halfClose)
            throw new NotSupportedException("This TLS 1.3 stream does not support output half-close.");
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfUnusable();
            if (Interlocked.Exchange(ref _writeCompleted, 1) != 0)
                return;
            Interlocked.Increment(ref _activeOperations);
            try
            {
                using CancellationTokenRegistration registration = cancellationToken.Register(
                    static state => ((PortableTls13Stream)state!).AbortForCancellation(), this);
                try
                {
                    await Task.Run(() =>
                    {
                        halfClose.ShutdownOutput();
                        _protocol.Flush();
                        _adapter.Flush();
                    }).ConfigureAwait(false);
                }
                catch (Exception exception) when (cancellationToken.IsCancellationRequested)
                {
                    throw new OperationCanceledException("The TLS shutdown operation was canceled.", exception, cancellationToken);
                }
            }
            finally
            {
                Interlocked.Decrement(ref _activeOperations);
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (cancellationToken.IsCancellationRequested)
            return ValueTask.FromCanceled(cancellationToken);
        return WriteAsyncCore(buffer, cancellationToken);
    }

    public override void Flush()
    {
        Interlocked.Increment(ref _activeOperations);
        try
        {
            ThrowIfUnusable();
            _protocol.Flush();
            _adapter.Flush();
        }
        finally
        {
            Interlocked.Decrement(ref _activeOperations);
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
            return Task.FromCanceled(cancellationToken);
        try
        {
            Flush();
            return Task.CompletedTask;
        }
        catch (Exception exception)
        {
            return Task.FromException(exception);
        }
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            base.Dispose(disposing);
            return;
        }

        if (disposing)
        {
            bool aborted = Volatile.Read(ref _aborted) != 0;
            bool hasActiveOperation = Volatile.Read(ref _activeOperations) != 0;
            if (!aborted && !hasActiveOperation && Volatile.Read(ref _writeCompleted) == 0)
            {
                // Send close_notify on a best-effort basis. Dispose must not throw if the peer already vanished.
                try { _protocol.Close(); } catch (Exception) { }
            }
            else if (!aborted)
            {
                // A read/write is blocked in the record layer. Disposing the transport unblocks it; the stream
                // is aborted even when LeaveTransportOpen is true, because the transport can no longer be reused.
                Interlocked.Exchange(ref _aborted, 1);
            }
            if (!_leaveTransportOpen || aborted || hasActiveOperation)
                _adapter.DisposeTransport();
        }
        base.Dispose(disposing);
    }

    private bool IsUnusable => Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _aborted) != 0;

    private void ThrowIfUnusable()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(PortableTls13Stream));
        if (Volatile.Read(ref _aborted) != 0)
            throw new IOException("The TLS 1.3 stream was aborted by a canceled operation.");
    }

    private int ReadCore(byte[] buffer, int offset, int count)
    {
        Interlocked.Increment(ref _activeOperations);
        try
        {
            ThrowIfUnusable();
            return _protocol.ReadApplicationData(buffer, offset, count);
        }
        finally
        {
            Interlocked.Decrement(ref _activeOperations);
        }
    }

    private int ReadCore(Span<byte> buffer)
    {
        Interlocked.Increment(ref _activeOperations);
        try
        {
            ThrowIfUnusable();
            return _protocol.ReadApplicationData(buffer);
        }
        finally
        {
            Interlocked.Decrement(ref _activeOperations);
        }
    }

    private void WriteCore(byte[] buffer, int offset, int count)
    {
        Interlocked.Increment(ref _activeOperations);
        try
        {
            ThrowIfUnusable();
            ThrowIfWriteCompleted();
            _protocol.WriteApplicationData(buffer, offset, count);
        }
        finally
        {
            Interlocked.Decrement(ref _activeOperations);
        }
    }

    private void WriteCore(ReadOnlySpan<byte> buffer)
    {
        Interlocked.Increment(ref _activeOperations);
        try
        {
            ThrowIfUnusable();
            ThrowIfWriteCompleted();
            _protocol.WriteApplicationData(buffer);
        }
        finally
        {
            Interlocked.Decrement(ref _activeOperations);
        }
    }

    private async ValueTask<int> ReadAsyncCore(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        await _readLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        byte[]? rented = null;
        try
        {
            ThrowIfUnusable();
            if (buffer.Length == 0)
                return 0;

            ArraySegment<byte> segment;
            if (!MemoryMarshal.TryGetArray(buffer, out segment) || segment.Array is null)
            {
                rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
                segment = new ArraySegment<byte>(rented, 0, buffer.Length);
            }

            using CancellationTokenRegistration registration = cancellationToken.Register(
                static state => ((PortableTls13Stream)state!).AbortForCancellation(), this);
            int read;
            try
            {
                read = await Task.Run(() => ReadCore(segment.Array!, segment.Offset, segment.Count)).ConfigureAwait(false);
            }
            catch (Exception exception) when (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException("The TLS read operation was canceled.", exception, cancellationToken);
            }

            if (rented is not null)
                rented.AsSpan(0, read).CopyTo(buffer.Span);
            return read;
        }
        finally
        {
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
            _readLock.Release();
        }
    }

    private async ValueTask WriteAsyncCore(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        byte[]? rented = null;
        try
        {
            ThrowIfUnusable();
            if (Volatile.Read(ref _writeCompleted) != 0)
                throw new InvalidOperationException("The TLS write side has been completed.");
            if (buffer.IsEmpty)
                return;

            ArraySegment<byte> segment;
            if (!MemoryMarshal.TryGetArray(buffer, out segment) || segment.Array is null)
            {
                rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
                buffer.Span.CopyTo(rented);
                segment = new ArraySegment<byte>(rented, 0, buffer.Length);
            }

            using CancellationTokenRegistration registration = cancellationToken.Register(
                static state => ((PortableTls13Stream)state!).AbortForCancellation(), this);
            try
            {
                int required = segment.Count + ((segment.Count + 16383) / 16384 + 2) * 32 + 128;
                if (_adapter.WritableBytes >= required)
                {
                    // The carrier has room for every ciphertext record this write can produce, so the
                    // blocking BouncyCastle record write cannot block. Run it inline instead of paying
                    // for a Task.Run hop + closure/Task allocation on every frame.
                    WriteCore(segment.Array!, segment.Offset, segment.Count);
                    return;
                }
                await Task.Run(() => WriteCore(segment.Array!, segment.Offset, segment.Count)).ConfigureAwait(false);
            }
            catch (Exception exception) when (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException("The TLS write operation was canceled.", exception, cancellationToken);
            }
        }
        finally
        {
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
            _writeLock.Release();
        }
    }

    private void AbortForCancellation()
    {
        if (Interlocked.Exchange(ref _aborted, 1) != 0)
            return;
        _adapter.DisposeTransport();
    }

    private void ThrowIfWriteCompleted()
    {
        if (Volatile.Read(ref _writeCompleted) != 0)
            throw new InvalidOperationException("The TLS write side has been completed.");
    }
}
