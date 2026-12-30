using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.L3;

namespace TsubasaSharp.Mobile.iOS.Core;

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
/// Reasserting re-applies settings for the active lease and is surfaced through the provider flag; it does
/// not by itself migrate or restart the QUIC connection.
/// </summary>
public sealed class IosTunnelSession
{
    public const string NotConfiguredMessage = "No shared L3 server connection settings are configured; the iOS tunnel is fail-closed.";
    public const string StartingMessage = "Negotiating the L3 lease; applying tunnel settings before CONFIRM.";
    public const string RunningMessage = "L3 lease confirmed; NEPacketTunnelFlow is active.";
    public const string StoppedMessage = "Tunnel is not running.";
    public const string ReassertingMessage = "Reasserting tunnel network settings.";

    private readonly IIosTunnelPlatform _platform;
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

    public IosTunnelSession(IIosTunnelPlatform platform) =>
        _platform = platform ?? throw new ArgumentNullException(nameof(platform));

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
    /// Throws without applying tunnel settings or sending CONFIRM when no adapter is configured.
    /// </summary>
    public async ValueTask StartAsync(Func<IL3TunClient?> clientFactory, CancellationToken cancellationToken = default)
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
            _status = new IosTunnelStatus(IosTunnelPhase.Starting, StartingMessage);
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
            }
            client.StatusChanged += OnClientStatusChanged;

            async ValueTask<IL3TunDevice> EstablishTunAsync(L3LeaseSnapshot lease, CancellationToken token)
            {
                token.ThrowIfCancellationRequested();
                IosTunnelPlan plan = IosTunnelPlan.Create(lease);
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

            await client.StartAsync(EstablishTunAsync, runCts.Token).ConfigureAwait(false);

            bool running = false;
            lock (_gate)
            {
                if (_generation == generation && !runCts.IsCancellationRequested && _status.Phase == IosTunnelPhase.Starting)
                {
                    _status = new IosTunnelStatus(IosTunnelPhase.Running, RunningMessage);
                    running = true;
                }
            }
            if (!running) throw new OperationCanceledException("Tunnel start was cancelled.", runCts.Token);
            PublishCurrent();
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            bool owned;
            lock (_gate) owned = _generation == generation;
            if (owned)
            {
                if (client is not null) client.StatusChanged -= OnClientStatusChanged;
                await CleanupStartFailureAsync(generation, client, exception).ConfigureAwait(false);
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
    /// </summary>
    public async ValueTask StopAsync(string reason, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException("A stop reason is required.", nameof(reason));
        CancellationTokenSource? cts;
        IL3TunClient? client;
        bool announceStopping;
        lock (_gate)
        {
            if (_disposed) return;
            _generation++;
            cts = _startCts;
            _startCts = null;
            client = _client;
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
                _status = new IosTunnelStatus(IosTunnelPhase.Stopped, reason);
            }
            PublishCurrent();
        }
        finally
        {
            _stopGate.Release();
        }
    }

    /// <summary>
    /// Reasserts the active tunnel after a path or settings change: sets Reasserting, re-applies the
    /// same validated plan through NEPacketTunnelNetworkSettings, then clears Reasserting. Only a running
    /// tunnel with an applied plan can be reasserted. A stop or runtime fault that takes ownership while
    /// settings are being re-applied suppresses this operation; a genuine reassert failure tears down.
    /// </summary>
    public async ValueTask ReassertAsync(string reason = ReassertingMessage, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException("A reassert reason is required.", nameof(reason));
        await _reassertGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            IosTunnelPlan plan;
            long generation;
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed || _disposeStarted, this);
                if (_status.Phase != IosTunnelPhase.Running || _plan is null)
                    throw new InvalidOperationException("Only a running iOS tunnel with an applied plan can be reasserted.");
                generation = ++_generation;
                plan = _plan;
                _status = new IosTunnelStatus(IosTunnelPhase.Reasserting, reason);
            }
            _platform.SetReasserting(true);
            PublishCurrent();
            try
            {
                await _platform.ApplySettingsAsync(plan, cancellationToken).ConfigureAwait(false);
                bool superseded;
                lock (_gate)
                {
                    superseded = _generation != generation || cancellationToken.IsCancellationRequested || _status.Phase != IosTunnelPhase.Reasserting;
                    if (!superseded) _status = new IosTunnelStatus(IosTunnelPhase.Running, "Tunnel network settings reasserted.");
                }
                if (superseded)
                {
                    throw new OperationCanceledException("Tunnel reassert was superseded.", cancellationToken);
                }
                _platform.SetReasserting(false);
                PublishCurrent();
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                try { _platform.SetReasserting(false); } catch (Exception) { }
                bool owned;
                lock (_gate)
                {
                    owned = _generation == generation && _status.Phase == IosTunnelPhase.Reasserting;
                    if (owned)
                    {
                        _generation++;
                        _status = new IosTunnelStatus(IosTunnelPhase.Stopping, "Tunnel reassert failed; cleaning up.");
                    }
                }
                if (!owned) throw;
                PublishCurrent();
                await _stopGate.WaitAsync(CancellationToken.None).ConfigureAwait(false);
                try
                {
                    IL3TunClient? client;
                    lock (_gate) client = _client;
                    if (client is not null)
                    {
                        client.StatusChanged -= OnClientStatusChanged;
                        try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
                    }
                    await ClearSettingsBestEffortAsync().ConfigureAwait(false);
                    lock (_gate)
                    {
                        if (_generation == generation + 1)
                        {
                            _client = null;
                            _plan = null;
                            _status = new IosTunnelStatus(IosTunnelPhase.Faulted, "iOS tunnel reassert failed: " + exception.Message);
                        }
                    }
                    PublishCurrent();
                }
                finally
                {
                    _stopGate.Release();
                }
                throw;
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
        lock (_gate)
        {
            if (_disposeStarted || _disposed) return;
            _disposeStarted = true;
        }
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
                string message = exception is OperationCanceledException
                    ? "Tunnel start was cancelled."
                    : "iOS tunnel start failed: " + exception.Message;
                _status = new IosTunnelStatus(IosTunnelPhase.Faulted, message);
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
        lock (_gate)
        {
            if (_client is null || _status.Phase is not (IosTunnelPhase.Running or IosTunnelPhase.Reasserting)) return;
            client = _client;
            generation = ++_generation;
            _status = new IosTunnelStatus(IosTunnelPhase.Stopping, "L3 tunnel terminated: " + status.Message);
        }
        PublishCurrent();
        // The adapter raises Faulted while holding its own gate; cleanup must be scheduled after the
        // publisher returns rather than calling StopAsync inline on the same thread.
        _ = Task.Run(async () =>
        {
            await _stopGate.WaitAsync().ConfigureAwait(false);
            try
            {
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
                        _status = new IosTunnelStatus(IosTunnelPhase.Faulted, "L3 tunnel terminated: " + status.Message);
                    }
                }
                PublishCurrent();
            }
            finally
            {
                _stopGate.Release();
            }
        });
    }

    private async ValueTask ClearSettingsBestEffortAsync()
    {
        try { await _platform.ClearSettingsAsync(CancellationToken.None).ConfigureAwait(false); } catch (Exception) { }
    }

    private void PublishCurrent()
    {
        IosTunnelStatus status;
        lock (_gate) status = _status;
        try { _platform.Publish(status); } catch (Exception) { }
    }
}
