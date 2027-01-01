using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore.Security;

namespace Lingran.TunnelCore;

/// <summary>Performs the carrier-neutral TLS 1.3 client handshake over an already connected byte transport.</summary>
public delegate ValueTask<Stream> TunnelTlsClientAuthenticator(ITunnelByteTransport transport, CancellationToken cancellationToken);

/// <summary>Bounded options for one shared tunnel client session. TLS backend and trust handling stay caller-supplied.</summary>
public sealed class TunnelClientSessionOptions
{
    /// <summary>Runs the TLS 1.3 client handshake and returns the TLS stream that owns the raw transport stream.</summary>
    public required TunnelTlsClientAuthenticator AuthenticateAsync { get; init; }
    /// <summary>Per-session flow-multiplexing bounds.</summary>
    public required TunnelFlowMuxOptions MuxOptions { get; init; }
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Optional callback when the mux closes after a successful start; receives the protocol or transport failure.</summary>
    public Action<Exception?>? OnClosed { get; init; }

    public void Validate()
    {
        if (AuthenticateAsync is null) throw new ArgumentNullException(nameof(AuthenticateAsync));
        if (MuxOptions is null) throw new ArgumentNullException(nameof(MuxOptions));
        MuxOptions.Validate();
        ValidateTimeout(HandshakeTimeout, nameof(HandshakeTimeout));
        ValidateTimeout(AdmissionTimeout, nameof(AdmissionTimeout));
    }

    internal static void ValidateTimeout(TimeSpan value, string name)
    {
        if (value <= TimeSpan.Zero || value > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(name, "The tunnel session timeout must be positive and at most five minutes.");
    }
}

/// <summary>
/// One shared reliable-stream tunnel client session: injects TLS 1.3, exchanges TS1Q admission inside TLS through
/// <see cref="StreamCoreTlsAdmission"/>, then multiplexes TcpExit flows over the shared credit-windowed mux. It has
/// no socket/DNS/T1 or FastTcp type dependency and adds no congestion control or pacing of its own.
/// </summary>
public sealed class TunnelClientSession : IAsyncDisposable
{
    private readonly ITunnelByteTransport _transport;
    private readonly TunnelClientSessionOptions _options;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private TunnelFlowMuxConnection? _mux;
    private Stream? _tlsStream;
    private Exception? _failure;
    private int _started;
    private int _disposed;
    private int _coreDisposed;

    public TunnelClientSession(ITunnelByteTransport transport, TunnelClientSessionOptions options)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _transport = transport;
        _options = options;
        _lifetimeToken = _lifetimeCts.Token;
    }

    /// <summary>The started mux, or null before start / after failure or dispose.</summary>
    public TunnelFlowMuxConnection? Mux => Volatile.Read(ref _mux);

    /// <summary>The terminal failure observed during start or by the mux read loop, if any.</summary>
    public Exception? Failure => Volatile.Read(ref _failure);

    /// <summary>Completes when the started mux has closed; completed when no mux was started.</summary>
    public Task Completion => Volatile.Read(ref _mux)?.Completion ?? Task.CompletedTask;

    /// <summary>Runs TLS 1.3, TS1Q admission and starts the mux reader. Can be called only once.</summary>
    public async ValueTask StartAsync(string admissionToken, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The shared tunnel client session can only be started once.");
        ArgumentNullException.ThrowIfNull(admissionToken);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, cancellationToken))
            {
                handshakeCts.CancelAfter(_options.HandshakeTimeout);
                Stream tls = await _options.AuthenticateAsync(_transport, handshakeCts.Token).ConfigureAwait(false);
                ArgumentNullException.ThrowIfNull(tls);
                Volatile.Write(ref _tlsStream, tls);
            }
            using (var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, cancellationToken))
            {
                admissionCts.CancelAfter(_options.AdmissionTimeout);
                await StreamCoreTlsAdmission.ClientAdmitAsync(Volatile.Read(ref _tlsStream)!, admissionToken, admissionCts.Token).ConfigureAwait(false);
            }
            Stream ownedTls = Volatile.Read(ref _tlsStream)!;
            var mux = new TunnelFlowMuxConnection(ownedTls, isClient: true, _options.MuxOptions, null, OnMuxClosed, () => SafeDispose(ownedTls));
            Volatile.Write(ref _mux, mux);
            mux.Start();
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _failure, exception);
            await DisposeCoreAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Opens one multiplexed TcpExit flow over the started mux with a pre-encoded TcpExit request payload.</summary>
    public ValueTask<TunnelFlow> OpenFlowAsync(ReadOnlyMemory<byte> openPayload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        TunnelFlowMuxConnection? mux = Volatile.Read(ref _mux);
        if (mux is null) throw new InvalidOperationException("The shared tunnel client session is not started.");
        return mux.OpenClientFlowAsync(openPayload, cancellationToken);
    }

    private void OnMuxClosed(Exception? exception)
    {
        if (exception is not null) Volatile.Write(ref _failure, exception);
        _options.OnClosed?.Invoke(exception);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await DisposeCoreAsync().ConfigureAwait(false);
    }

    private async ValueTask DisposeCoreAsync()
    {
        if (Interlocked.Exchange(ref _coreDisposed, 1) != 0) return;
        try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
        TunnelFlowMuxConnection? mux = Interlocked.Exchange(ref _mux, null);
        if (mux is not null)
        {
            try { await mux.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        Stream? tls = Interlocked.Exchange(ref _tlsStream, null);
        if (tls is not null) SafeDispose(tls);
        try { await _transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    private static void SafeDispose(IDisposable disposable)
    {
        try { disposable.Dispose(); } catch (Exception) { }
    }
}
