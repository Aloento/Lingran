using System.Buffers;

namespace Lingran.TlsPortable;

/// <summary>Optional hint for transports that can report free outbound buffer space without blocking.</summary>
internal interface IPortableTlsWriteBuffered
{
    int WritableBytes { get; }
}

/// <summary>
/// Adapter handed to BouncyCastle's blocking TLS protocol. During the handshake all transport I/O is
/// cancelable and bounded by the caller's linked token; after the handshake it becomes a thin pass-through.
/// Disposing this adapter never closes the caller-owned transport; <see cref="Abort"/> does.
/// </summary>
internal sealed class HandshakeTransportStream : Stream
{
    private readonly Stream _transport;
    private CancellationToken _handshakeToken = CancellationToken.None;
    private volatile bool _handshaking;
    private int _transportDisposed;

    public HandshakeTransportStream(Stream transport) => _transport = transport;

    internal int WritableBytes => _transport is IPortableTlsWriteBuffered buffered ? buffered.WritableBytes : -1;

    public void BeginHandshake(CancellationToken token)
    {
        _handshakeToken = token;
        _handshaking = true;
    }

    public void EndHandshake() => _handshaking = false;

    /// <summary>Closes the underlying transport to unblock a pending handshake read or write.</summary>
    public void Abort() => DisposeTransport();

    /// <summary>Disposes the underlying transport at most once across aborts, failed handshakes and stream disposal.</summary>
    public void DisposeTransport()
    {
        if (Interlocked.Exchange(ref _transportDisposed, 1) != 0)
            return;
        try { _transport.Dispose(); } catch (Exception) { }
    }

    public override bool CanRead => _transport.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => _transport.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_handshaking)
            return ReadDuringHandshakeAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        return _transport.Read(buffer, offset, count);
    }

    public override int Read(Span<byte> buffer)
    {
        if (!_handshaking)
            return _transport.Read(buffer);
        if (buffer.Length == 0)
            return 0;
        byte[] rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
        try
        {
            int read = ReadDuringHandshakeAsync(rented.AsMemory(0, buffer.Length)).AsTask().GetAwaiter().GetResult();
            rented.AsSpan(0, read).CopyTo(buffer);
            return read;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        if (_handshaking)
        {
            WriteDuringHandshakeAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
            return;
        }
        _transport.Write(buffer, offset, count);
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (!_handshaking)
        {
            _transport.Write(buffer);
            return;
        }
        if (buffer.Length == 0)
        {
            WriteDuringHandshakeAsync(ReadOnlyMemory<byte>.Empty).AsTask().GetAwaiter().GetResult();
            return;
        }
        byte[] rented = ArrayPool<byte>.Shared.Rent(buffer.Length);
        try
        {
            buffer.CopyTo(rented);
            WriteDuringHandshakeAsync(rented.AsMemory(0, buffer.Length)).AsTask().GetAwaiter().GetResult();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public override void Flush() => _transport.Flush();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        // BouncyCastle closes its record stream when the TLS connection ends. The underlying transport is
        // owned by the caller and is deliberately not disposed here; see Abort() and PortableTls13Stream.
        base.Dispose(disposing);
    }

    private async ValueTask<int> ReadDuringHandshakeAsync(Memory<byte> buffer)
    {
        CancellationToken token = _handshakeToken;
        try
        {
            return await _transport.ReadAsync(buffer, token).ConfigureAwait(false);
        }
        catch (Exception exception) when (token.IsCancellationRequested)
        {
            throw new OperationCanceledException("The TLS 1.3 handshake was canceled.", exception, token);
        }
    }

    private async ValueTask WriteDuringHandshakeAsync(ReadOnlyMemory<byte> buffer)
    {
        CancellationToken token = _handshakeToken;
        try
        {
            await _transport.WriteAsync(buffer, token).ConfigureAwait(false);
        }
        catch (Exception exception) when (token.IsCancellationRequested)
        {
            throw new OperationCanceledException("The TLS 1.3 handshake was canceled.", exception, token);
        }
    }
}
