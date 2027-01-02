using System.Net.Security;
using System.Security.Authentication;
using Lingran.Auth;

namespace Lingran.StreamCore.Security;

/// <summary>
/// Authenticated TLS 1.3-only StreamCore session. Wraps an established TLS 1.3 connection from either the native
/// SslStream backend or the portable Lingran.TlsPortable backend, exposes synchronized encrypted stream operations,
/// supports graceful half-close (close_notify plus carrier write completion), and owns the carrier (and therefore
/// the StreamCore duplex session/transport) for its lifetime.
/// </summary>
public sealed class StreamCoreTlsSession : IAsyncDisposable, IDisposable
{
    private readonly StreamCoreTlsTransport _transport;
    private readonly IStreamCoreTlsCarrier _carrier;
    private readonly CancellationTokenSource _lifetimeCts;
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private int _disposed;
    private int _writeCompleted;
    private int _tlsShutdown;

    internal StreamCoreTlsSession(
        StreamCoreTlsTransport transport,
        IStreamCoreTlsCarrier carrier,
        CancellationTokenSource lifetimeCts,
        SslProtocols protocol,
        SslApplicationProtocol alpn,
        BearerTokenIdentity? identity,
        bool reportAuthenticationEnabled = false)
    {
        _transport = transport;
        _carrier = carrier;
        _lifetimeCts = lifetimeCts;
        SslProtocol = protocol;
        NegotiatedApplicationProtocol = alpn;
        Identity = identity;
        ReportAuthenticationEnabled = reportAuthenticationEnabled;
    }

    /// <summary>
    /// The authenticated SslStream carrying encrypted application bytes when the platform backend is active.
    /// Throws <see cref="NotSupportedException"/> for the portable backend, which is not an SslStream; use
    /// <see cref="Stream"/> or the session read/write methods instead.
    /// </summary>
    public SslStream SslStream => _transport.SslStream
        ?? throw new NotSupportedException("The portable TLS 1.3 backend does not use SslStream; use Stream or the session read/write methods.");

    /// <summary>The authenticated encrypted byte stream (SslStream or PortableTls13Stream, depending on the backend).</summary>
    public Stream Stream => _transport.Stream;

    /// <summary>The TLS protocol negotiated during authentication; always <see cref="SslProtocols.Tls13"/>.</summary>
    public SslProtocols SslProtocol { get; }

    /// <summary>The ALPN protocol negotiated during authentication; always the standard h3 token.</summary>
    public SslApplicationProtocol NegotiatedApplicationProtocol { get; }

    /// <summary>Server-side authenticated bearer identity; null for a client session.</summary>
    public BearerTokenIdentity? Identity { get; }

    /// <summary>True when this TLS session negotiated the post-admission control-plane key and enabled HMAC authentication
    /// for StreamCore REPORT frames. Always true for StreamCoreDuplexSession-backed sessions; false for standalone
    /// stream/carrier authentication that has no StreamCore data plane attached.</summary>
    public bool ReportAuthenticationEnabled { get; }

    /// <summary>True until the session is disposed.</summary>
    public bool IsAuthenticated => Volatile.Read(ref _disposed) == 0;

    /// <summary>True once TLS close_notify and the carrier write half-close have completed.</summary>
    public bool IsWriteCompleted => Volatile.Read(ref _writeCompleted) != 0;

    /// <summary>Point-in-time shared-core data-plane counters for this session; null for standalone TLS carriers.</summary>
    public StreamCoreSessionStats? GetStreamCoreStats() =>
        _carrier is StreamCoreTlsSecurity.SessionCarrier carrier ? carrier.Session.GetStats() : null;

    /// <summary>Reads decrypted application bytes. A zero result means the peer ended its write side.</summary>
    public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        return _transport.Stream.ReadAsync(buffer, cancellationToken);
    }

    /// <summary>Writes encrypted application bytes. Writes are serialized and are rejected after CompleteWriting.</summary>
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (Volatile.Read(ref _writeCompleted) != 0)
                throw new InvalidOperationException("The TLS write side has been completed.");
            await _transport.Stream.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <summary>Flushes pending TLS output. Serialized with writes; a no-op once writing is completed.</summary>
    public async Task FlushAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (Volatile.Read(ref _writeCompleted) != 0)
                return;
            await _transport.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <summary>Gracefully sends TLS close_notify and completes the carrier write side without closing the read side.</summary>
    public void CompleteWriting() => CompleteWritingAsync().GetAwaiter().GetResult();

    /// <summary>
    /// Gracefully sends TLS close_notify and half-closes the carrier write side. Idempotent; the read side remains
    /// usable so the peer can finish sending data. Cancellation is honored while waiting for prior writes and while
    /// completing the carrier write side.
    /// </summary>
    public async Task CompleteWritingAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (Volatile.Read(ref _writeCompleted) != 0)
                return;
            if (Volatile.Read(ref _tlsShutdown) == 0)
            {
                // Platform: SslStream.ShutdownAsync + FlushAsync. Portable: PortableTls13Stream.ShutdownAsync
                // sends exactly one close_notify and keeps the record layer readable until peer close_notify.
                await _transport.ShutdownAsync(cancellationToken).ConfigureAwait(false);
                Volatile.Write(ref _tlsShutdown, 1);
            }
            await _carrier.CompleteWritingAsync(cancellationToken).ConfigureAwait(false);
            Volatile.Write(ref _writeCompleted, 1);
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <summary>Idempotently cancels pending operations, disposes the TLS stream and disposes the owned carrier.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _lifetimeCts.Cancel();
        await _transport.DisposeAsync().ConfigureAwait(false);
        try
        {
            await _carrier.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
        try
        {
            _writeGate.Dispose();
        }
        catch (Exception)
        {
        }
        try
        {
            _lifetimeCts.Dispose();
        }
        catch (Exception)
        {
        }
    }

    /// <summary>Synchronous disposal bridge for <see cref="DisposeAsync"/>.</summary>
    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
            throw new ObjectDisposedException(nameof(StreamCoreTlsSession));
    }
}
