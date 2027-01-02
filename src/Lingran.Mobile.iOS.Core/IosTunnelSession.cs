using Lingran.L3;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.iOS.Core;

/// <summary>Lifecycle phase of the iOS packet-tunnel session.</summary>
public enum IosTunnelPhase
{
    Stopped,
    Starting,
    Running,
    Reasserting,
    Stopping,
    Faulted,
}

/// <summary>Non-secret iOS tunnel status safe to publish from any thread.</summary>
public sealed record IosTunnelStatus(IosTunnelPhase Phase, string Message);

/// <summary>
/// Platform operations supplied by the NetworkExtension provider extension. All calls are non-blocking
/// or asynchronous; <see cref="CreateTunnelDevice"/> wraps NEPacketTunnelFlow and must fail closed when
/// the packet flow is unavailable. <see cref="Publish"/> and <see cref="SetReasserting"/> run on worker
/// threads and must not call back into the session synchronously.
/// </summary>
public interface IIosTunnelPlatform
{
    /// <summary>Applies NEPacketTunnelNetworkSettings built from the validated plan; throws on failure.</summary>
    ValueTask ApplySettingsAsync(IosTunnelPlan plan, CancellationToken cancellationToken);

    /// <summary>Clears the tunnel network settings (setTunnelNetworkSettings(nil)); throws on failure.</summary>
    ValueTask ClearSettingsAsync(CancellationToken cancellationToken);

    /// <summary>Wraps the provider's NEPacketTunnelFlow in an <see cref="IL3TunDevice"/> for the applied plan.</summary>
    IL3TunDevice CreateTunnelDevice(IosTunnelPlan plan);

    /// <summary>Sets NETunnelProvider.Reasserting.</summary>
    void SetReasserting(bool reasserting);

    /// <summary>Publishes non-secret status for diagnostics and tests.</summary>
    void Publish(IosTunnelStatus status);
}

/// <summary>
/// Platform-neutral lifecycle for the iOS packet tunnel. It reuses <see cref="IL3TunClient"/> as the
/// transport seam: the shared adapter calls establishTun from its beforeConfirm hook while the lease is
/// still Reserved. This session builds the iOS plan from that lease, applies the NetworkExtension
/// settings, creates the packet-flow device, and returns it to the client before CONFIRM. A failure at
/// any point aborts the handshake without a fake success; Stop cancels an in-flight start synchronously,
/// tears settings and client resources down, and a late start completion can never publish Running.
/// Reassert and destructive cleanup share the stop gate: Stop waits for an in-flight reassert apply and
/// then clears settings, so an accepted apply can never outlive a reported Stopped state. Runtime-fault
/// cleanup is generation-owned, checks ownership before side effects, and is awaited by Stop/Dispose.
/// Reasserting re-applies settings for the active lease and is surfaced through the provider flag; it does
/// not by itself migrate or restart the QUIC connection.
/// </summary>
public sealed class IosTunnelSession
{
    public const string NotConfiguredMessage = "No shared L3 server connection settings are configured; the iOS tunnel is fail-closed.";
    public const string StartingMessage = "Negotiating the L3 lease; applying tunnel settings before CONFIRM.";
    public const string RunningMessage = "L3 lease confirmed; NEPacketTunnelFlow is active.";
    public const string ClientHostRunningMessage = "ClientHost TUN is active with global IPv4/IPv6 capture; unsupported protocols fail closed.";
    public const string StoppedMessage = "Tunnel is not running.";
    public const string ReassertingMessage = "Reasserting tunnel network settings.";

    private readonly IIosTunnelPlatform _platform;
    private readonly Func<Func<Task>, Task> _scheduleFaultCleanup;
    private readonly Func<L3LeaseSnapshot, IosTunnelPlan> _planFactory;
    private readonly object _gate = new();
    private readonly SemaphoreSlim _stopGate = new(1, 1);
    private readonly SemaphoreSlim _reassertGate = new(1, 1);
    private IosTunnelStatus _status = new(IosTunnelPhase.Stopped, StoppedMessage);
    private long _generation;
    private bool _disposeStarted;
    private bool _disposed;
    private CancellationTokenSource? _startCts;
    private IL3TunClient? _client;
    private IosTunnelPlan? _plan;
    private MobileGlobalTunPlan? _globalPlan;
    private string? _startupNotice;
    private Task? _faultCleanupTask;

    public IosTunnelSession(IIosTunnelPlatform platform)
        : this(platform, static lease => IosTunnelPlan.Create(lease), static work => Task.Run(work))
    {
    }

    /// <summary>Creates a session that builds each tunnel plan from the negotiated lease and operator capture intent.</summary>
    public IosTunnelSession(IIosTunnelPlatform platform, Func<L3LeaseSnapshot, IosTunnelPlan> planFactory)
        : this(platform, planFactory, static work => Task.Run(work))
    {
    }

    internal IosTunnelSession(IIosTunnelPlatform platform, Func<Func<Task>, Task> scheduleFaultCleanup)
        : this(platform, static lease => IosTunnelPlan.Create(lease), scheduleFaultCleanup)
    {
    }

    internal IosTunnelSession(IIosTunnelPlatform platform, Func<L3LeaseSnapshot, IosTunnelPlan> planFactory, Func<Func<Task>, Task> scheduleFaultCleanup)
    {
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));
        _planFactory = planFactory ?? throw new ArgumentNullException(nameof(planFactory));
        _scheduleFaultCleanup = scheduleFaultCleanup ?? throw new ArgumentNullException(nameof(scheduleFaultCleanup));
    }

    /// <summary>Current non-secret lifecycle status.</summary>
    public IosTunnelStatus Status
    {
        get
        {
            lock (_gate) return _status;
        }
    }

    /// <summary>
    /// Starts a tunnel. The factory returns the configured shared adapter, or null to fail closed.
    /// Throws without applying tunnel settings or sending CONFIRM when no adapter is configured. A client
    /// that faulted before start completion is never published as Running.
    /// </summary>
    public ValueTask StartAsync(Func<IL3TunClient?> clientFactory, CancellationToken cancellationToken = default) =>
        StartCoreAsync(clientFactory, dataPlaneNotice: null, cancellationToken);

    /// <summary>
    /// Starts a tunnel with an optional non-secret data-plane/fallback notice that is surfaced in
    /// Starting, Running and unnecessary-fault statuses. A legacy L3 client remains the only fallback
    /// allowed for explicit clienthost-tun selection; this overload never changes which client runs.
    /// </summary>
    public ValueTask StartAsync(Func<IL3TunClient?> clientFactory, string? dataPlaneNotice, CancellationToken cancellationToken = default) =>
        StartCoreAsync(clientFactory, dataPlaneNotice, cancellationToken);

    private async ValueTask StartCoreAsync(Func<IL3TunClient?> clientFactory, string? dataPlaneNotice, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(clientFactory);
        cancellationToken.ThrowIfCancellationRequested();

        long generation;
        CancellationTokenSource runCts;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || _disposeStarted, this);
            if (_status.Phase is not (IosTunnelPhase.Stopped or IosTunnelPhase.Faulted))
                throw new InvalidOperationException("The iOS tunnel is already starting, running, stopping, or reasserting.");
            generation = ++_generation;
            runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _startCts = runCts;
            _client = null;
            _plan = null;
            _globalPlan = null;
            _startupNotice = string.IsNullOrWhiteSpace(dataPlaneNotice) ? null : dataPlaneNotice;
            _status = new IosTunnelStatus(IosTunnelPhase.Starting, WithNotice(StartingMessage, _startupNotice));
        }
        PublishCurrent();

        IL3TunClient? client = null;
        try
        {
            client = clientFactory() ?? throw new InvalidOperationException(NotConfiguredMessage);
            lock (_gate)
            {
                if (_generation != generation || runCts.IsCancellationRequested)
                    throw new OperationCanceledException("Tunnel start was cancelled.", runCts.Token);
                _client = client;
                _globalPlan = (client as IClientHostTunClient)?.GlobalPlan;
            }
            client.StatusChanged += OnClientStatusChanged;

            async ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken token)
            {
                token.ThrowIfCancellationRequested();
                IosTunnelPlan plan = _planFactory(lease) ?? throw new InvalidOperationException("The iOS tunnel plan factory returned no plan.");
                bool stale;
                lock (_gate)
                {
                    stale = _generation != generation || token.IsCancellationRequested || _status.Phase != IosTunnelPhase.Starting;
                }
                if (stale) throw new OperationCanceledException("Tunnel start was cancelled.", token);

                // NEPacketTunnelNetworkSettings must be accepted by the system before CONFIRM is sent.
                await _platform.ApplySettingsAsync(plan, token).ConfigureAwait(false);

                lock (_gate)
                {
                    stale = _generation != generation || token.IsCancellationRequested || _status.Phase != IosTunnelPhase.Starting;
                    if (!stale) _plan = plan;
                }
                if (stale)
                {
                    throw new OperationCanceledException("Tunnel start was cancelled.", token);
                }

                // Every failure after status enters Starting is cleaned up by CleanupStartFailureAsync
                // while it owns the start generation and the stop gate, so an abandoned start can
                // never clear settings that a newer start has already applied.
                return _platform.CreateTunnelDevice(plan)
                    ?? throw new InvalidOperationException("The iOS packet-flow platform returned no tunnel device.");
            }

            if (client is IClientHostTunClient globalClient)
            {
                if (_platform is not IClientHostTunPlatform globalPlatform)
                    throw new InvalidOperationException("The iOS tunnel platform cannot establish the global TUN required by the ClientHost data plane.");
                await globalClient.StartAsync(globalPlatform, runCts.Token).ConfigureAwait(false);
            }
            else
            {
                await client.StartAsync(EstablishTunAsync, runCts.Token).ConfigureAwait(false);
            }

            bool running = false;
            Exception? startFailure = null;
            lock (_gate)
            {
                if (_generation == generation && !runCts.IsCancellationRequested && _status.Phase == IosTunnelPhase.Starting)
                {
                    // StatusChanged may have delivered Faulted while this continuation was pending and
                    // the Starting handler intentionally ignored it. Re-read the client state here.
                    L3TunClientStatus clientStatus = client.Status;
                    if (clientStatus.State == L3TunClientState.Running)
                    {
                        string message = client is IClientHostTunClient ? ClientHostRunningMessage : RunningMessage;
                        _status = new IosTunnelStatus(IosTunnelPhase.Running, WithNotice(message, _startupNotice));
                        running = true;
                    }
                    else if (clientStatus.State == L3TunClientState.Faulted)
                    {
                        startFailure = new InvalidOperationException("L3 tunnel faulted during start: " + clientStatus.Message);
                    }
                    else
                    {
                        startFailure = new InvalidOperationException("L3 tunnel did not report Running after start: " + clientStatus.State + ".");
                    }
                }
            }
            if (startFailure is not null) throw startFailure;
            if (!running) throw new OperationCanceledException("Tunnel start was cancelled.", runCts.Token);
            PublishCurrent();
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            bool owned;
            bool clientAssigned;
            Task? faultCleanup;
            lock (_gate)
            {
                owned = _generation == generation;
                clientAssigned = client is not null && ReferenceEquals(_client, client);
                faultCleanup = _faultCleanupTask;
            }
            if (client is not null) client.StatusChanged -= OnClientStatusChanged;
            if (owned)
            {
                await CleanupStartFailureAsync(generation, client, exception).ConfigureAwait(false);
            }
            else
            {
                if (faultCleanup is not null)
                {
                    // If a runtime fault superseded this start, do not return to the caller while its
                    // cleanup is still touching client/settings state.
                    try { await faultCleanup.ConfigureAwait(false); } catch (Exception) { }
                }
                if (client is not null && !clientAssigned)
                {
                    // Stop superseded this start after the factory produced a client but before the
                    // session adopted it. Stop cannot see that client, so dispose it here and never
                    // touch tunnel settings from this abandoned start.
                    try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
                    try { await client.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
            }
            throw;
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_startCts, runCts)) _startCts = null;
            }
            runCts.Dispose();
        }
    }

    /// <summary>
    /// Stops the tunnel. Cancels an in-flight start synchronously, stops the shared client (which releases
    /// its session and packet-flow device), clears tunnel settings, resets Reasserting and publishes Stopped.
    /// A runtime-fault cleanup task is awaited before this method returns.
    /// </summary>
    public async ValueTask StopAsync(string reason, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException("A stop reason is required.", nameof(reason));
        CancellationTokenSource? cts;
        IL3TunClient? client;
        Task? faultCleanup;
        bool announceStopping;
        lock (_gate)
        {
            if (_disposed) return;
            _generation++;
            cts = _startCts;
            _startCts = null;
            client = _client;
            faultCleanup = _faultCleanupTask;
            announceStopping = _status.Phase is IosTunnelPhase.Starting or IosTunnelPhase.Running or IosTunnelPhase.Reasserting;
            if (announceStopping) _status = new IosTunnelStatus(IosTunnelPhase.Stopping, reason);
        }
        if (cts is not null)
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }
        if (announceStopping) PublishCurrent();

        await _stopGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (client is not null)
            {
                client.StatusChanged -= OnClientStatusChanged;
                try { await client.StopAsync(cancellationToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
                catch (Exception) { }
            }
            await ClearSettingsBestEffortAsync().ConfigureAwait(false);
            try { _platform.SetReasserting(false); } catch (Exception) { }
            lock (_gate)
            {
                if (client is not null && ReferenceEquals(_client, client)) _client = null;
                _plan = null;
                _globalPlan = null;
                _startupNotice = null;
                _status = new IosTunnelStatus(IosTunnelPhase.Stopped, reason);
            }
            PublishCurrent();
        }
        finally
        {
            _stopGate.Release();
        }

        // Cleanup may have been queued by a fault before stop took ownership. It checks generation
        // ownership before any side effect; await it so no detached task outlives a completed stop.
        if (faultCleanup is not null)
        {
            try { await faultCleanup.ConfigureAwait(false); } catch (Exception) { }
        }
    }

    /// <summary>
    /// Reasserts the active tunnel after a path or settings change: sets Reasserting, re-applies the
    /// same validated plan through NEPacketTunnelNetworkSettings, then clears Reasserting. Only a running
    /// tunnel with an applied plan can be reasserted. Reassert holds the stop gate for its re-check and
    /// apply, so Stop serializes after the native apply and then clears it; if Stop supersedes the reassert
    /// before apply, no apply is issued. A genuine reassert failure tears down under the same gate.
    /// </summary>
    public async ValueTask ReassertAsync(string reason = ReassertingMessage, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException("A reassert reason is required.", nameof(reason));
        await _reassertGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _stopGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                IosTunnelPlan? plan;
                MobileGlobalTunPlan? globalPlan;
                long generation;
                lock (_gate)
                {
                    ObjectDisposedException.ThrowIf(_disposed || _disposeStarted, this);
                    if (_status.Phase != IosTunnelPhase.Running || (_plan is null && _globalPlan is null))
                        throw new InvalidOperationException("Only a running iOS tunnel with an applied plan can be reasserted.");
                    generation = ++_generation;
                    plan = _plan;
                    globalPlan = _globalPlan;
                    _status = new IosTunnelStatus(IosTunnelPhase.Reasserting, reason);
                }
                try
                {
                    _platform.SetReasserting(true);
                    PublishCurrent();

                    // Stop (or a runtime fault) may have superseded this reassert while the flag was
                    // being set. Re-check immediately before issuing the native settings apply.
                    bool superseded;
                    lock (_gate)
                    {
                        superseded = _generation != generation || cancellationToken.IsCancellationRequested || _status.Phase != IosTunnelPhase.Reasserting;
                    }
                    if (superseded) throw new OperationCanceledException("Tunnel reassert was superseded.", cancellationToken);

                    if (globalPlan is not null)
                    {
                        if (_platform is not IClientHostTunPlatform globalPlatform)
                            throw new InvalidOperationException("The iOS tunnel platform cannot reassert the global TUN required by the ClientHost data plane.");
                        await globalPlatform.ReassertGlobalTunAsync(globalPlan, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await _platform.ApplySettingsAsync(plan!, cancellationToken).ConfigureAwait(false);
                    }
                    lock (_gate)
                    {
                        superseded = _generation != generation || cancellationToken.IsCancellationRequested || _status.Phase != IosTunnelPhase.Reasserting;
                        if (!superseded) _status = new IosTunnelStatus(IosTunnelPhase.Running, "Tunnel network settings reasserted.");
                    }
                    if (superseded) throw new OperationCanceledException("Tunnel reassert was superseded.", cancellationToken);
                    _platform.SetReasserting(false);
                    PublishCurrent();
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    long failureGeneration = 0;
                    bool owned;
                    lock (_gate)
                    {
                        owned = _generation == generation && _status.Phase == IosTunnelPhase.Reasserting;
                        if (owned)
                        {
                            failureGeneration = ++_generation;
                            _status = new IosTunnelStatus(IosTunnelPhase.Stopping, "Tunnel reassert failed; cleaning up.");
                        }
                    }
                    if (!owned) throw;
                    PublishCurrent();

                    // Still holding _stopGate: no Stop or newer start can interleave settings cleanup.
                    IL3TunClient? client;
                    lock (_gate) client = _client;
                    if (client is not null)
                    {
                        client.StatusChanged -= OnClientStatusChanged;
                        try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
                    }
                    await ClearSettingsBestEffortAsync().ConfigureAwait(false);
                    try { _platform.SetReasserting(false); } catch (Exception) { }
                    lock (_gate)
                    {
                        if (_generation == failureGeneration)
                        {
                            _client = null;
                            _plan = null;
                            _globalPlan = null;
                            _startupNotice = null;
                            _status = new IosTunnelStatus(IosTunnelPhase.Faulted, "iOS tunnel reassert failed: " + exception.Message);
                        }
                    }
                    PublishCurrent();
                    throw;
                }
            }
            finally
            {
                _stopGate.Release();
            }
        }
        finally
        {
            _reassertGate.Release();
        }
    }

    /// <summary>Stops the tunnel and permanently prevents further starts.</summary>
    public async ValueTask DisposeAsync()
    {
        bool alreadyTerminal;
        lock (_gate)
        {
            if (_disposeStarted || _disposed) return;
            _disposeStarted = true;
            // Stopped/Faulted are only published after client stop and settings cleanup completed;
            // avoid issuing another native clear that could race a newer tunnel on the same provider.
            alreadyTerminal = _status.Phase is IosTunnelPhase.Stopped or IosTunnelPhase.Faulted;
            if (alreadyTerminal) _disposed = true;
        }
        if (alreadyTerminal) return;
        await StopAsync("Tunnel session disposed.", CancellationToken.None).ConfigureAwait(false);
        lock (_gate) _disposed = true;
    }

    private async ValueTask CleanupStartFailureAsync(long generation, IL3TunClient? client, Exception exception)
    {
        // Serialize with StopAsync. If a stop already superseded this start, that stop owns the
        // cleanup; returning here without touching client or settings prevents a late abandoned
        // start from erasing a newer tunnel's settings.
        await _stopGate.WaitAsync().ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                if (_generation != generation) return;
            }
            if (client is not null)
            {
                try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await _platform.ClearSettingsAsync(CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
            lock (_gate)
            {
                if (_generation != generation) return;
                _client = null;
                _plan = null;
                _globalPlan = null;
                string? notice = _startupNotice;
                _startupNotice = null;
                string message = exception is OperationCanceledException
                    ? "Tunnel start was cancelled."
                    : "iOS tunnel start failed: " + exception.Message;
                _status = new IosTunnelStatus(IosTunnelPhase.Faulted, WithNotice(message, notice));
            }
            PublishCurrent();
        }
        finally
        {
            _stopGate.Release();
        }
    }

    private void OnClientStatusChanged(L3TunClientStatus status)
    {
        if (status.State != L3TunClientState.Faulted) return;
        IL3TunClient? client;
        long generation;
        string message;
        lock (_gate)
        {
            // Faulted while Starting is handled by StartAsync re-reading client.Status before
            // publishing Running; only a live Running/Reasserting tunnel schedules runtime cleanup.
            if (_client is null || _status.Phase is not (IosTunnelPhase.Running or IosTunnelPhase.Reasserting)) return;
            client = _client;
            generation = ++_generation;
            string prefix = client is IClientHostTunClient ? "ClientHost TUN terminated: " : "L3 tunnel terminated: ";
            message = WithNotice(prefix + status.Message, _startupNotice);
            _status = new IosTunnelStatus(IosTunnelPhase.Stopping, message);
            // The adapter raises Faulted while holding its own gate; cleanup must run off this
            // thread. Track the task so Stop/Dispose can await it before reporting completion.
            _faultCleanupTask = _scheduleFaultCleanup(() => CleanupRuntimeFaultAsync(client, generation, message));
        }
        PublishCurrent();
    }

    private async Task CleanupRuntimeFaultAsync(IL3TunClient client, long generation, string message)
    {
        await _stopGate.WaitAsync().ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                // Ownership is checked before every side effect: a stale fault cleanup from a
                // previous tunnel generation must never stop/clear settings of a newer tunnel.
                if (_generation != generation || !ReferenceEquals(_client, client)) return;
            }
            client.StatusChanged -= OnClientStatusChanged;
            try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
            await ClearSettingsBestEffortAsync().ConfigureAwait(false);
            try { _platform.SetReasserting(false); } catch (Exception) { }
            lock (_gate)
            {
                if (_generation == generation && ReferenceEquals(_client, client))
                {
                    _client = null;
                    _plan = null;
                    _globalPlan = null;
                    _startupNotice = null;
                    _status = new IosTunnelStatus(IosTunnelPhase.Faulted, message);
                }
            }
            PublishCurrent();
        }
        finally
        {
            _stopGate.Release();
        }
    }

    private async ValueTask ClearSettingsBestEffortAsync()
    {
        try { await _platform.ClearSettingsAsync(CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
    }

    private static string WithNotice(string message, string? notice) =>
        string.IsNullOrWhiteSpace(notice) ? message : message + " " + notice;

    private void PublishCurrent()
    {
        IosTunnelStatus status;
        lock (_gate) status = _status;
        try { _platform.Publish(status); } catch (Exception) { }
    }
}
