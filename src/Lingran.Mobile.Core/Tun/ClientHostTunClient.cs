using Lingran.L3;
using Lingran.Mobile.Core.L3;

namespace Lingran.Mobile.Core.Tun;

/// <summary>
/// Platform operations required by the global ClientHost TUN data path. The platform builds and
/// owns the OS tunnel for the validated <see cref="MobileGlobalTunPlan"/> before the engine starts
/// reading packets. Implementations must not require an L3 lease or resolve a DNS server.
/// </summary>
public interface IClientHostTunPlatform
{
    /// <summary>Creates the global IPv4+IPv6 TUN and returns its packet device; throws on failure.</summary>
    ValueTask<IL3TunDevice> EstablishGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken);

    /// <summary>Re-applies the already established global TUN settings without creating a second device.</summary>
    ValueTask ReassertGlobalTunAsync(MobileGlobalTunPlan plan, CancellationToken cancellationToken) => ValueTask.CompletedTask;
}

/// <summary>
/// Mobile orchestration seam for the ClientHost global TUN data path. The client owns the shared
/// <see cref="ClientHostTunEngine"/> lifecycle; platform controllers detect this interface to
/// supply a global TUN platform instead of the legacy L3 lease callback.
/// </summary>
public interface IClientHostTunClient : IL3TunClient
{
    /// <summary>The validated global dual-stack plan this client runs on.</summary>
    MobileGlobalTunPlan GlobalPlan { get; }

    /// <summary>Latest non-secret engine snapshot, or null before the first start.</summary>
    ClientHostTunEngineStatus? EngineStatus { get; }

    /// <summary>Starts the global TUN via the platform and runs the packet engine until stopped or faulted.</summary>
    ValueTask StartAsync(IClientHostTunPlatform platform, CancellationToken cancellationToken = default);
}

/// <summary>
/// <see cref="IL3TunClient"/> over the ClientHost TUN engine. Each StartAsync establishes one
/// global dual-stack TUN through the platform, publishes Connecting/Running, then runs the engine's
/// read/write packet loop through <see cref="IClientHostTunDispatcher"/>. Stop and Dispose cancel
/// synchronously, release every UDP flow and dispose the TUN device. An engine or device fault is
/// published as Faulted so the Android controller can reconnect the same client through the normal
/// bounded policy, and iOS can cancel the provider tunnel; a later StartAsync is allowed after a
/// fault. No direct socket, DNS resolver, or legacy L3 fallback exists inside this client: packets
/// for unsupported protocols are dropped by the engine with an explicit drop reason.
/// </summary>
public sealed class ClientHostTunClient : IClientHostTunClient
{
    public const string StartingMessage = "Establishing the global TUN for the ClientHost data plane.";
    public const string RunningMessage = "ClientHost TUN is running with global IPv4/IPv6 capture; unsupported protocols fail closed.";
    public const string StoppedMessage = "ClientHost TUN stopped.";
    public const string DisposedMessage = "ClientHost TUN client disposed.";

    private readonly IClientHostTunDispatcher _dispatcher;
    private readonly MobileGlobalTunPlan _plan;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _runLock = new();
    private readonly object _statusLock = new();
    private L3TunClientStatus _status = new(L3TunClientState.Ready, "The ClientHost TUN client is ready.");
    private ClientHostTunEngineStatus? _engineStatus;
    private CancellationTokenSource? _runCts;
    private ClientHostTunEngine? _engine;
    private IL3TunDevice? _device;
    private Task? _runTask;
    private long _epoch;
    private int _disposed;

    /// <summary>Creates a client over the shared dispatch seam and validated global plan.</summary>
    public ClientHostTunClient(IClientHostTunDispatcher dispatcher, MobileGlobalTunPlan plan)
    {
        ArgumentNullException.ThrowIfNull(dispatcher);
        ArgumentNullException.ThrowIfNull(plan);
        _dispatcher = dispatcher;
        _plan = plan.Validate();
    }

    /// <inheritdoc />
    public MobileGlobalTunPlan GlobalPlan => _plan;

    /// <inheritdoc />
    public ClientHostTunEngineStatus? EngineStatus =>
        Volatile.Read(ref _engine)?.GetStatus() ?? Volatile.Read(ref _engineStatus);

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
    public ValueTask StartAsync(Func<L3LeaseSnapshot, CancellationToken, ValueTask<IL3TunDevice>> establishTun, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(establishTun);
        // An L3 lease is deliberately not accepted by this data plane: the global plan owns the TUN.
        throw new NotSupportedException("The ClientHost TUN client requires IClientHostTunPlatform.StartAsync and a global TUN plan.");
    }

    /// <inheritdoc />
    public async ValueTask StartAsync(IClientHostTunPlatform platform, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(platform);
        cancellationToken.ThrowIfCancellationRequested();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            L3TunClientStatus current = Status;
            if (current.State is L3TunClientState.Connecting or L3TunClientState.Running)
                throw new InvalidOperationException("The ClientHost TUN client is already running.");

            // Defensive cleanup of any resources left by an earlier abnormal path.
            if (_engine is not null || _device is not null || _runTask is not null)
            {
                DetachCore(out ClientHostTunEngine? oldEngine, out IL3TunDevice? oldDevice, out CancellationTokenSource? oldCts, out Task? oldTask);
                await DisposeResourcesAsync(oldEngine, oldDevice, oldCts, disposeCts: oldTask is null).ConfigureAwait(false);
                if (oldTask is not null) { try { await oldTask.ConfigureAwait(false); } catch (Exception) { } }
            }

            var runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            long epoch;
            lock (_runLock)
            {
                _epoch++;
                epoch = _epoch;
                _runCts = runCts;
            }
            Publish(new L3TunClientStatus(L3TunClientState.Connecting, StartingMessage));
            var engine = new ClientHostTunEngine(_dispatcher, _plan.ToEngineOptions());
            engine.StatusChanged += status => Volatile.Write(ref _engineStatus, status);
            Volatile.Write(ref _engineStatus, engine.GetStatus());
            IL3TunDevice? device = null;
            bool launched = false;
            try
            {
                device = await platform.EstablishGlobalTunAsync(_plan, runCts.Token).ConfigureAwait(false)
                    ?? throw new InvalidOperationException("The platform global TUN callback returned no device.");
                bool stale;
                lock (_runLock) stale = _epoch != epoch || runCts.IsCancellationRequested;
                if (stale) throw new OperationCanceledException("Tunnel start was cancelled.", runCts.Token);

                _engine = engine;
                _device = device;
                Publish(new L3TunClientStatus(L3TunClientState.Running, RunningMessage));
                _runTask = Task.Run(() => ObserveEngineAsync(epoch, engine, device, runCts));
                launched = true;
            }
            catch (OperationCanceledException) when (runCts.IsCancellationRequested || IsStale(epoch))
            {
                if (!launched) await DisposeResourcesAsync(engine, device, runCts, disposeCts: true).ConfigureAwait(false);
                ClearStale(epoch, runCts);
                // Only publish if no newer run has superseded this abandoned start.
                if (!IsStale(epoch) || Status.State == L3TunClientState.Connecting)
                    Publish(new L3TunClientStatus(L3TunClientState.Stopped, "Tunnel start was cancelled."));
                throw;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                if (!launched) await DisposeResourcesAsync(engine, device, runCts, disposeCts: true).ConfigureAwait(false);
                ClearStale(epoch, runCts);
                if (!IsStale(epoch) || Status.State == L3TunClientState.Connecting)
                    Publish(new L3TunClientStatus(L3TunClientState.Faulted, "ClientHost TUN start failed: " + exception.Message));
                throw;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask StopAsync(CancellationToken cancellationToken = default)
    {
        CancelActiveRun();
        Task? run;
        bool hadActive;
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            DetachCore(out ClientHostTunEngine? engine, out IL3TunDevice? device, out CancellationTokenSource? cts, out run);
            hadActive = engine is not null || device is not null;
            await DisposeResourcesAsync(engine, device, cts, disposeCts: run is null).ConfigureAwait(false);
            if (engine is not null) Volatile.Write(ref _engineStatus, engine.GetStatus());
            if (hadActive) Publish(new L3TunClientStatus(L3TunClientState.Stopped, StoppedMessage));
        }
        finally
        {
            _gate.Release();
        }
        if (run is not null)
        {
            try { await run.WaitAsync(cancellationToken).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        CancelActiveRun();
        Task? run;
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            Volatile.Write(ref _disposed, 1);
            DetachCore(out ClientHostTunEngine? engine, out IL3TunDevice? device, out CancellationTokenSource? cts, out run);
            await DisposeResourcesAsync(engine, device, cts, disposeCts: run is null).ConfigureAwait(false);
            if (engine is not null) Volatile.Write(ref _engineStatus, engine.GetStatus());
            Publish(new L3TunClientStatus(L3TunClientState.Stopped, DisposedMessage));
        }
        finally
        {
            _gate.Release();
        }
        if (run is not null)
        {
            try { await run.ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private async Task ObserveEngineAsync(long epoch, ClientHostTunEngine engine, IL3TunDevice device, CancellationTokenSource runCts)
    {
        bool faulted = false;
        string message = string.Empty;
        try
        {
            try
            {
                await engine.RunAsync(device, runCts.Token).ConfigureAwait(false);
                if (runCts.IsCancellationRequested)
                {
                    message = "Tunnel was cancelled.";
                }
                else
                {
                    faulted = true;
                    message = "The global TUN device closed unexpectedly.";
                }
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                faulted = true;
                message = exception.Message;
            }
            await FinalizeObservationAsync(epoch, engine, device, faulted, message).ConfigureAwait(false);
        }
        finally
        {
            runCts.Dispose();
        }
    }

    private async Task FinalizeObservationAsync(long epoch, ClientHostTunEngine engine, IL3TunDevice device, bool faulted, string message)
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            lock (_runLock)
            {
                // Stop/Dispose or a newer start owns cleanup once the epoch changed.
                if (_epoch != epoch || !ReferenceEquals(_engine, engine)) return;
            }
            ClientHostTunEngineStatus? finalStatus = engine.GetStatus();
            DetachCore(out ClientHostTunEngine? currentEngine, out IL3TunDevice? currentDevice, out CancellationTokenSource? currentCts, out _);
            await DisposeResourcesAsync(currentEngine, currentDevice, currentCts, disposeCts: false).ConfigureAwait(false);
            Volatile.Write(ref _engineStatus, finalStatus);
            if (faulted)
                Publish(new L3TunClientStatus(L3TunClientState.Faulted, "ClientHost TUN terminated: " + message));
            else
                Publish(new L3TunClientStatus(L3TunClientState.Stopped, "Tunnel stopped: " + message));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Cancels any active start/run synchronously and invalidates its observation epoch.</summary>
    private void CancelActiveRun()
    {
        CancellationTokenSource? active;
        lock (_runLock)
        {
            _epoch++;
            active = _runCts;
        }
        if (active is null) return;
        try { active.Cancel(); } catch (ObjectDisposedException) { }
    }

    private bool IsStale(long epoch)
    {
        lock (_runLock) return _epoch != epoch;
    }

    private void ClearStale(long epoch, CancellationTokenSource runCts)
    {
        lock (_runLock)
        {
            if (_runCts == runCts) _runCts = null;
        }
    }

    /// <summary>Detaches current resources while holding <see cref="_gate"/>; cancels their run token.</summary>
    private void DetachCore(
        out ClientHostTunEngine? engine,
        out IL3TunDevice? device,
        out CancellationTokenSource? cts,
        out Task? task)
    {
        lock (_runLock)
        {
            engine = _engine;
            device = _device;
            task = _runTask;
            cts = _runCts;
            _engine = null;
            _device = null;
            _runTask = null;
            _runCts = null;
        }
        if (cts is not null)
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    private static async ValueTask DisposeResourcesAsync(
        ClientHostTunEngine? engine,
        IL3TunDevice? device,
        CancellationTokenSource? cts,
        bool disposeCts)
    {
        if (cts is not null)
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }
        if (device is not null)
        {
            try { await device.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (engine is not null)
        {
            try { await engine.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (cts is not null && disposeCts)
        {
            try { cts.Dispose(); } catch (ObjectDisposedException) { }
        }
    }

    private void Publish(L3TunClientStatus status)
    {
        lock (_statusLock) _status = status;
        Action<L3TunClientStatus>? handlers = StatusChanged;
        if (handlers is null) return;
        foreach (Action<L3TunClientStatus> handler in handlers.GetInvocationList())
        {
            try { handler(status); } catch (Exception) { }
        }
    }
}
