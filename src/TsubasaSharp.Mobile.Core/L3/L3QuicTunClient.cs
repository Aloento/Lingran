using TsubasaSharp.L3;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.Mobile.Core.Tun;

namespace TsubasaSharp.Mobile.Core.L3;

/// <summary>Internal session seam so adapter lifecycle can be unit-tested without native QUIC.</summary>
internal interface IL3TunSession : IAsyncDisposable
{
    Task<L3LeaseSnapshot> StartAsync(CancellationToken cancellationToken = default);
    ValueTask CloseAsync(CancellationToken cancellationToken = default);
    Task<L3QuicTermination> Closed { get; }
}

internal delegate IL3TunSession L3TunSessionFactory(
    L3QuicClientOptions options,
    IL3TunDevice tun,
    Func<L3LeaseSnapshot, CancellationToken, ValueTask>? beforeConfirm);

internal sealed class L3QuicTunSession : IL3TunSession
{
    private readonly L3QuicClientSession _session;

    public L3QuicTunSession(L3QuicClientSession session) => _session = session;

    public Task<L3LeaseSnapshot> StartAsync(CancellationToken cancellationToken = default) => _session.StartAsync(cancellationToken);

    public ValueTask CloseAsync(CancellationToken cancellationToken = default) => _session.CloseAsync(cancellationToken);

    public Task<L3QuicTermination> Closed => _session.Closed;

    public ValueTask DisposeAsync() => _session.DisposeAsync();
}

/// <summary>
/// Real ts1-quic-l3/1 mobile adapter. Each StartAsync creates a fresh <see cref="L3QuicClientSession"/>
/// from the injected options, gives it a <see cref="DeferredTunDevice"/> placeholder, and forwards the
/// session's beforeConfirm hook to the platform callback: the callback receives the validated
/// L3LeaseSnapshot while Reserved, establishes the OS TUN from the offered families/MTU/addresses,
/// and its returned device is bound into the placeholder before CONFIRM is sent. Start failure or
/// unexpected session termination releases the session and the bound device and publishes Faulted;
/// StopAsync closes gracefully (BYE), disposes the session and then the TUN device.
/// </summary>
public sealed class L3QuicTunClient : IL3TunClient
{
    private readonly Func<L3QuicClientOptions> _optionsFactory;
    private readonly L3TunSessionFactory _sessionFactory;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _statusLock = new();
    private readonly object _runGate = new();
    private CancellationTokenSource? _activeRunCts;
    private long _stopEpoch;
    private L3TunClientStatus _status = new(L3TunClientState.Ready, "The L3 QUIC tunnel client is ready.");
    private IL3TunSession? _session;
    private DeferredTunDevice? _tun;
    private bool _disposed;

    /// <summary>Creates an adapter that always uses the supplied options (the caller keeps trust roots alive).</summary>
    public L3QuicTunClient(L3QuicClientOptions options)
        : this(CreateOptionsFactory(options))
    {
    }

    /// <summary>Creates an adapter resolving connection options for each StartAsync; used by the future shared config path.</summary>
    public L3QuicTunClient(Func<L3QuicClientOptions> optionsFactory)
        : this(optionsFactory, CreateRealSession)
    {
    }

    internal L3QuicTunClient(Func<L3QuicClientOptions> optionsFactory, L3TunSessionFactory sessionFactory)
    {
        ArgumentNullException.ThrowIfNull(optionsFactory);
        ArgumentNullException.ThrowIfNull(sessionFactory);
        _optionsFactory = optionsFactory;
        _sessionFactory = sessionFactory;
    }

    /// <inheritdoc />
    public L3TunClientStatus Status
    {
        get
        {
            lock (_statusLock) return _status;
        }
    }

    /// <inheritdoc />
    public event Action<L3TunClientStatus>? StatusChanged;

    /// <inheritdoc />
    public async ValueTask StartAsync(
        Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(establishTun);
        cancellationToken.ThrowIfCancellationRequested();
        long entryEpoch = Volatile.Read(ref _stopEpoch);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        CancellationTokenSource? runCts = null;
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (Status.State is L3TunClientState.Connecting or L3TunClientState.Running)
                throw new InvalidOperationException("The L3 tunnel client is already running.");
            if (_session is not null || _tun is not null)
                await ReleaseSessionCoreAsync(closeGracefully: true, CancellationToken.None).ConfigureAwait(false);
            if (Volatile.Read(ref _stopEpoch) != entryEpoch)
            {
                Publish(new L3TunClientStatus(L3TunClientState.Stopped, "Tunnel start was cancelled."));
                throw new OperationCanceledException("Tunnel start was cancelled by StopAsync.");
            }

            L3QuicClientOptions options;
            try
            {
                options = _optionsFactory() ?? throw new InvalidOperationException("No L3 server connection settings are configured.");
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                Publish(new L3TunClientStatus(L3TunClientState.Faulted, "L3 configuration failed: " + exception.Message));
                throw;
            }

            long runEpoch = 0;
            lock (_runGate)
            {
                if (_stopEpoch == entryEpoch)
                {
                    runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    _activeRunCts = runCts;
                    runEpoch = _stopEpoch;
                }
            }
            if (runCts is null)
            {
                Publish(new L3TunClientStatus(L3TunClientState.Stopped, "Tunnel start was cancelled."));
                throw new OperationCanceledException("Tunnel start was cancelled by StopAsync.");
            }

            var deferred = new DeferredTunDevice();
            async ValueTask BeforeConfirm(L3LeaseSnapshot lease, CancellationToken token)
            {
                IL3TunDevice device = await establishTun(lease, token).ConfigureAwait(false)
                    ?? throw new InvalidOperationException("The platform TUN callback returned no device.");
                try
                {
                    deferred.Bind(device);
                }
                catch
                {
                    try { await device.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    throw;
                }
            }

            Publish(new L3TunClientStatus(L3TunClientState.Connecting, "Negotiating the L3 lease; the TUN is created before CONFIRM."));
            IL3TunSession? session = null;
            try
            {
                session = _sessionFactory(options, deferred, BeforeConfirm);
                await session.StartAsync(runCts.Token).ConfigureAwait(false);
                if (!deferred.IsBound)
                    throw new InvalidOperationException("The L3 session became active without binding a TUN device.");
                if (Volatile.Read(ref _stopEpoch) != runEpoch || runCts.IsCancellationRequested)
                    throw new OperationCanceledException("Tunnel start was cancelled by StopAsync.", runCts.Token);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                if (session is not null)
                {
                    try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
                try { await deferred.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                bool canceled = exception is OperationCanceledException
                    && (cancellationToken.IsCancellationRequested || runCts.IsCancellationRequested || Volatile.Read(ref _stopEpoch) != runEpoch);
                Publish(canceled
                    ? new L3TunClientStatus(L3TunClientState.Stopped, "Tunnel start was cancelled.")
                    : new L3TunClientStatus(L3TunClientState.Faulted, "L3 tunnel start failed: " + exception.Message));
                throw;
            }

            _session = session;
            _tun = deferred;
            Publish(new L3TunClientStatus(L3TunClientState.Running, "L3 lease confirmed; the tunnel is active."));
            _ = Task.Run(() => ObserveSessionAsync(session));
        }
        finally
        {
            if (runCts is not null)
            {
                lock (_runGate)
                {
                    if (ReferenceEquals(_activeRunCts, runCts)) _activeRunCts = null;
                }
                runCts.Dispose();
            }
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask StopAsync(CancellationToken cancellationToken = default)
    {
        CancelActiveStart();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            bool hadActive = _session is not null || _tun is not null;
            await ReleaseSessionCoreAsync(closeGracefully: true, cancellationToken).ConfigureAwait(false);
            if (hadActive) Publish(new L3TunClientStatus(L3TunClientState.Stopped, "Tunnel stopped."));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        CancelActiveStart();
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            _disposed = true;
            await ReleaseSessionCoreAsync(closeGracefully: true, CancellationToken.None).ConfigureAwait(false);
            Publish(new L3TunClientStatus(L3TunClientState.Stopped, "Tunnel client disposed."));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Cancels an in-flight start before StopAsync/DisposeAsync waits for the client gate.</summary>
    private void CancelActiveStart()
    {
        CancellationTokenSource? active;
        lock (_runGate)
        {
            _stopEpoch++;
            active = _activeRunCts;
        }
        if (active is null) return;
        try { active.Cancel(); } catch (ObjectDisposedException) { }
    }

    private static Func<L3QuicClientOptions> CreateOptionsFactory(L3QuicClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return () => options;
    }

    private static IL3TunSession CreateRealSession(
        L3QuicClientOptions options,
        IL3TunDevice tun,
        Func<L3LeaseSnapshot, CancellationToken, ValueTask>? beforeConfirm) =>
        new L3QuicTunSession(new L3QuicClientSession(options, tun, beforeConfirm));

    private async Task ObserveSessionAsync(IL3TunSession session)
    {
        L3QuicTermination termination;
        try
        {
            termination = await session.Closed.ConfigureAwait(false);
        }
        catch (Exception)
        {
            termination = new L3QuicTermination(L3CloseCodes.HandlerFailure, L3QuicFailureKind.ConnectionClosed, null, "The L3 session closed unexpectedly.");
        }

        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed || !ReferenceEquals(_session, session)) return;
            await ReleaseSessionCoreAsync(closeGracefully: false, CancellationToken.None).ConfigureAwait(false);
            Publish(new L3TunClientStatus(L3TunClientState.Faulted, "L3 tunnel terminated: " + termination.Message));
        }
        catch (Exception)
        {
        }
        finally
        {
            _gate.Release();
        }
    }

    private async ValueTask ReleaseSessionCoreAsync(bool closeGracefully, CancellationToken cancellationToken)
    {
        IL3TunSession? session = _session;
        DeferredTunDevice? tun = _tun;
        _session = null;
        _tun = null;
        if (session is not null)
        {
            if (closeGracefully)
            {
                try { await session.CloseAsync(cancellationToken).ConfigureAwait(false); } catch (Exception) { }
            }
            try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (tun is not null)
        {
            try { await tun.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private void Publish(L3TunClientStatus status)
    {
        lock (_statusLock) { _status = status; }
        Action<L3TunClientStatus>? handlers = StatusChanged;
        if (handlers is null) return;
        foreach (Action<L3TunClientStatus> handler in handlers.GetInvocationList())
        {
            try { handler(status); } catch (Exception) { }
        }
    }
}
