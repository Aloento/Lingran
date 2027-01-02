using Lingran.L3;
using Lingran.Mobile.Core.Tun;

namespace Lingran.Mobile.Core.L3;

/// <summary>
/// Serializes the foreground VPN service lifecycle without holding a lock across network waits.
/// Every OnStartCommand delivery (ActionStart and ActionStop) records its delivered start id before
/// any state change: Start commands are coalesced atomically (a duplicate while Starting, Running or
/// Stopping never starts a second session or resets status/notification) while still advancing the
/// latest start id used by StopSelf, so a later fault, user Stop or ActionStop with a fresh start id
/// stops the service with the id Android last delivered. Lifecycle callbacks without a delivered id
/// (OnRevoke/OnDestroy) keep the recorded id and fall back to StopSelf() when none exists. Stop/revoke/
/// destroy cancel the in-flight start token synchronously before queued cleanup, so a stalled L3
/// handshake cannot delay cancellation. Client calls are serialized on a tail queue; all state and
/// foreground/start-id bookkeeping transitions happen under a short lock.
/// </summary>
public sealed class VpnServiceController
{
    public const string StartingNotification = "Starting Lingran VPN\u2026";
    public const string RunningNotification = "Lingran VPN is running.";
    public const string ReconnectingNotification = "Reconnecting Lingran VPN\u2026";
    public const string StartingStatusMessage = "Negotiating the L3 lease; TUN is established only before CONFIRM.";
    public const string RunningStatusMessage = "L3 lease confirmed; the TUN fd is owned by the shared L3 client.";
    public const string ClientHostRunningStatusMessage = ClientHostTunClient.RunningMessage;
    public const string NotConfiguredMessage = "No shared L3 server connection settings are configured; the Android VPN is fail-closed.";

    private enum Phase
    {
        Stopped,
        Starting,
        Running,
        Stopping,
    }

    private readonly IVpnServicePlatform _platform;
    private readonly VpnReconnectPolicy _reconnectPolicy;
    private readonly Func<TimeSpan, CancellationToken, Task> _reconnectDelay;
    private readonly object _gate = new();
    private Task _tail = Task.CompletedTask;
    private Phase _phase = Phase.Stopped;
    private int _latestStartId;
    private bool _hasStartCommand;
    private string _foregroundText = string.Empty;
    private CancellationTokenSource? _runCts;
    private IL3TunClient? _client;
    private IL3TunClient? _observedClient;
    private bool _stopRequested;

    public VpnServiceController(IVpnServicePlatform platform)
        : this(platform, reconnectPolicy: null, reconnectDelay: null)
    {
    }

    /// <summary>
    /// Creates a controller with an explicit runtime reconnect policy. A policy with MaxAttempts=0
    /// preserves the original fail-closed behavior (a runtime fault goes directly to Error and stops
    /// the service). <paramref name="reconnectDelay"/> is an optional test seam for the backoff wait.
    /// </summary>
    public VpnServiceController(
        IVpnServicePlatform platform,
        VpnReconnectPolicy? reconnectPolicy,
        Func<TimeSpan, CancellationToken, Task>? reconnectDelay = null)
    {
        ArgumentNullException.ThrowIfNull(platform);
        _platform = platform;
        _reconnectPolicy = (reconnectPolicy ?? VpnReconnectPolicy.Disabled).Validate();
        _reconnectDelay = reconnectDelay ?? ((delay, cancellationToken) => Task.Delay(delay, cancellationToken));
    }

    /// <summary>
    /// Handles a Start command synchronously (including StartForeground for the new start id) and
    /// returns true once an accepted start attempt has finished, or false immediately when the
    /// command was coalesced/rejected because a session is already starting, running or stopping.
    /// </summary>
    public Task<bool> StartAsync(int startId)
    {
        lock (_gate)
        {
            _latestStartId = startId;
            _hasStartCommand = true;
            if (_phase != Phase.Stopped)
            {
                // Coalesce duplicate/concurrent starts: keep the current session/status, but re-assert
                // the foreground notification so the latest startForegroundService() request is honored.
                _platform.StartForeground(_foregroundText);
                return Task.FromResult(false);
            }

            IL3TunClient? client = _platform.Client;
            var cts = new CancellationTokenSource();
            _runCts = cts;
            _client = client;
            _stopRequested = false;
            _phase = Phase.Starting;
            _foregroundText = StartingNotification;
            _platform.StartForeground(StartingNotification);
            _platform.PublishStatus(VpnControllerPhase.Starting, StartingMessageFor(client, _platform.StartupNotice));
            if (client is not null)
            {
                _observedClient = client;
                client.StatusChanged += OnClientStatusChanged;
            }
            Task operation = EnqueueLocked(() => RunStartAsync(client, cts));
            return ReportAcceptedAsync(operation);
        }
    }

    /// <summary>
    /// Handles an ActionStop intent delivered to OnStartCommand: records <paramref name="startId"/> as
    /// the latest delivered start id before cleanup so StopSelf uses the ActionStop id. Android delivers
    /// RequestStop/notification-stop intents via StartService/PendingIntent.GetService with a new start
    /// id, and rejects StopSelf(id) unless id equals the latest delivered start id.
    /// </summary>
    public Task StopAsync(int startId, string reason, bool stopService) =>
        StopCoreAsync(deliveredStartId: startId, reason, stopService);

    /// <summary>
    /// Handles lifecycle callbacks without a newly delivered start id (OnRevoke, OnDestroy). Keeps the
    /// latest recorded start id and uses StopSelf() when no start command id was ever delivered.
    /// Cancellation of an in-flight start is signaled synchronously before returning; cleanup, Stopped
    /// publication, foreground removal and StopService run asynchronously on the serialized lifecycle queue.
    /// </summary>
    public Task StopAsync(string reason, bool stopService) =>
        StopCoreAsync(deliveredStartId: null, reason, stopService);

    private Task StopCoreAsync(int? deliveredStartId, string reason, bool stopService)
    {
        CancellationTokenSource? cts;
        Task operation;
        lock (_gate)
        {
            if (deliveredStartId is int startId)
            {
                _latestStartId = startId;
                _hasStartCommand = true;
            }
            cts = _runCts;
            if (_phase is Phase.Starting or Phase.Running)
            {
                _stopRequested = true;
                _phase = Phase.Stopping;
                IL3TunClient? clientToStop = _client;
                operation = EnqueueLocked(() => RunStopAsync(clientToStop, reason, stopService, hadActive: true));
            }
            else
            {
                operation = EnqueueLocked(() => RunStopAsync(null, reason, stopService, hadActive: false));
            }
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }
        return operation;
    }

    private static async Task<bool> ReportAcceptedAsync(Task operation)
    {
        await operation.ConfigureAwait(false);
        return true;
    }

    private Task EnqueueLocked(Func<Task> operation)
    {
        Task previous = _tail;
        Task next = RunAfterAsync(previous, operation);
        _tail = next;
        return next;
    }

    private static async Task RunAfterAsync(Task previous, Func<Task> operation)
    {
        try { await previous.ConfigureAwait(false); } catch (Exception) { }
        try { await operation().ConfigureAwait(false); } catch (Exception) { }
    }

    private async Task RunStartAsync(IL3TunClient? client, CancellationTokenSource cts)
    {
        Exception? failure = client is null ? new InvalidOperationException(NotConfiguredMessage) : null;
        if (client is not null)
        {
            try
            {
                await StartClientAsync(client, cts.Token).ConfigureAwait(false);
                if (cts.IsCancellationRequested)
                    failure = new OperationCanceledException("Tunnel start was cancelled.", cts.Token);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                failure = exception;
            }
        }

        if (failure is not null)
        {
            if (client is not null)
            {
                try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            lock (_gate)
            {
                if (_phase == Phase.Stopping || _stopRequested)
                {
                    // Stop/revoke/destroy owns finalization (Stopped status, foreground, StopService).
                    return;
                }
                _phase = Phase.Stopped;
                _runCts = null;
                _client = null;
                _foregroundText = string.Empty;
                _stopRequested = false;
                UnsubscribeLocked(client);
                string message = client is null ? failure.Message : "L3 client failed to start: " + failure.Message;
                _platform.PublishStatus(VpnControllerPhase.Error, message);
                _platform.Notify("Lingran VPN: " + message);
                _platform.StopForeground();
                StopServiceLocked();
            }
            cts.Dispose();
            return;
        }

        bool runtimeFaulted = false;
        string? runtimeFaultMessage = null;
        lock (_gate)
        {
            if (_phase == Phase.Starting && !_stopRequested && !cts.IsCancellationRequested)
            {
                if (client!.Status.State is L3TunClientState.Faulted or L3TunClientState.Stopped)
                {
                    runtimeFaulted = true;
                    runtimeFaultMessage = client.Status.Message;
                }
                else
                {
                    _phase = Phase.Running;
                    _foregroundText = RunningNotification;
                    _platform.PublishStatus(VpnControllerPhase.Running, RunningMessageFor(client!, _platform.StartupNotice));
                    _platform.Notify(RunningNotification);
                }
            }
        }
        if (!runtimeFaulted) return;

        // The client faulted between StartAsync returning and this transition; clean up instead of Running.
        try { await client!.StopAsync().ConfigureAwait(false); } catch (Exception) { }
        lock (_gate)
        {
            if (_phase == Phase.Stopping || _stopRequested) return;
            _phase = Phase.Stopped;
            _runCts = null;
            _client = null;
            _foregroundText = string.Empty;
            _stopRequested = false;
            UnsubscribeLocked(client);
            string message = "L3 tunnel terminated: " + runtimeFaultMessage;
            _platform.PublishStatus(VpnControllerPhase.Error, message);
            _platform.Notify("Lingran VPN: " + message);
            _platform.StopForeground();
            StopServiceLocked();
        }
        cts.Dispose();
    }

    private async Task RunStopAsync(IL3TunClient? clientToStop, string reason, bool stopService, bool hadActive)
    {
        if (!hadActive)
        {
            // A follow-up stop queued while Stopping (or after a failure) must not disturb a newer
            // start that was accepted after the previous stop finalized.
            lock (_gate)
            {
                if (_phase != Phase.Stopped) return;
                _platform.StopForeground();
                if (stopService) StopServiceLocked();
            }
            return;
        }

        if (clientToStop is not null)
        {
            try { await clientToStop.StopAsync().ConfigureAwait(false); } catch (Exception) { }
        }

        CancellationTokenSource? cts;
        lock (_gate)
        {
            cts = _runCts;
            _runCts = null;
            _client = null;
            _foregroundText = string.Empty;
            _stopRequested = false;
            UnsubscribeLocked(_observedClient);
            if (_phase == Phase.Stopping) _phase = Phase.Stopped;
            _platform.PublishStatus(VpnControllerPhase.Stopped, reason);
            _platform.StopForeground();
            if (stopService) StopServiceLocked();
        }
        cts?.Dispose();
    }

    private async Task RunRuntimeFaultAsync(string message)
    {
        IL3TunClient? client;
        lock (_gate) { client = _client; }
        if (client is not null)
        {
            try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
        }

        CancellationTokenSource? cts;
        lock (_gate)
        {
            cts = _runCts;
            _runCts = null;
            _client = null;
            _foregroundText = string.Empty;
            _stopRequested = false;
            UnsubscribeLocked(_observedClient);
            if (_phase == Phase.Stopping) _phase = Phase.Stopped;
            string detail = "L3 tunnel terminated: " + message;
            _platform.PublishStatus(VpnControllerPhase.Error, detail);
            _platform.Notify("Lingran VPN: " + detail);
            _platform.StopForeground();
            StopServiceLocked();
        }
        cts?.Dispose();
    }

    private void OnClientStatusChanged(L3TunClientStatus status)
    {
        if (status.State != L3TunClientState.Faulted) return;
        bool reconnect;
        lock (_gate)
        {
            // Start-time faults are classified by RunStartAsync/reconnect; stop-time events are ignored.
            if (_phase != Phase.Running) return;
            reconnect = _reconnectPolicy.MaxAttempts > 0;
            if (reconnect)
            {
                // Remain in Starting while retrying so duplicate Start commands coalesce and a user
                // Stop/revoke/destroy cancels the in-flight retry token through the normal path.
                _phase = Phase.Starting;
            }
            else
            {
                _stopRequested = true;
                _phase = Phase.Stopping;
            }
            // The adapter raises StatusChanged while holding its own gate, so cleanup must not run
            // inline (StopAsync would wait for that gate on the same thread). Schedule it after the
            // publisher returns and chain it behind any already queued lifecycle operation.
            Task previous = _tail;
            Task next = Task.Run(async () =>
            {
                try { await previous.ConfigureAwait(false); } catch (Exception) { }
                try
                {
                    if (reconnect) await RunRuntimeFaultReconnectAsync(status.Message).ConfigureAwait(false);
                    else await RunRuntimeFaultAsync(status.Message).ConfigureAwait(false);
                }
                catch (Exception) { }
            });
            _tail = next;
        }
    }

    private async Task RunRuntimeFaultReconnectAsync(string initialMessage)
    {
        IL3TunClient? client;
        CancellationTokenSource? runCts;
        lock (_gate)
        {
            client = _client;
            runCts = _runCts;
        }
        if (client is null || runCts is null) return;
        try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }

        string lastMessage = initialMessage;
        int attempts = _reconnectPolicy.MaxAttempts;
        for (int attempt = 1; attempt <= attempts; attempt++)
        {
            lock (_gate)
            {
                if (_phase != Phase.Starting || _stopRequested || runCts.IsCancellationRequested) return;
                string prefix = client is IClientHostTunClient ? "Reconnecting the ClientHost TUN after a fault" : "Reconnecting the L3 tunnel after a fault";
                string statusMessage = WithNotice($"{prefix} (attempt {attempt}/{attempts}): {initialMessage}", _platform.StartupNotice);
                _foregroundText = ReconnectingNotification;
                _platform.PublishStatus(VpnControllerPhase.Starting, statusMessage);
                _platform.Notify("Lingran VPN: reconnecting (attempt " + attempt + "/" + attempts + ").");
            }

            try
            {
                await _reconnectDelay(_reconnectPolicy.DelayForAttempt(attempt), runCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (runCts.IsCancellationRequested)
            {
                return;
            }
            catch (Exception) when (!runCts.IsCancellationRequested)
            {
                // A failing delay seam is treated like a failed attempt rather than crashing cleanup.
            }

            lock (_gate)
            {
                if (_phase != Phase.Starting || _stopRequested || runCts.IsCancellationRequested) return;
            }

            bool started = false;
            try
            {
                await StartClientAsync(client, runCts.Token).ConfigureAwait(false);
                if (runCts.IsCancellationRequested) return;
                lock (_gate)
                {
                    if (_phase != Phase.Starting || _stopRequested) return;
                    L3TunClientStatus clientStatus = client.Status;
                    if (clientStatus.State == L3TunClientState.Running)
                    {
                        _phase = Phase.Running;
                        _foregroundText = RunningNotification;
                        _platform.PublishStatus(VpnControllerPhase.Running, RunningMessageFor(client, _platform.StartupNotice));
                        _platform.Notify(RunningNotification);
                        started = true;
                    }
                    else
                    {
                        lastMessage = clientStatus.Message;
                    }
                }
                if (started) return;
            }
            catch (OperationCanceledException) when (runCts.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                if (runCts.IsCancellationRequested) return;
                lastMessage = exception.Message;
            }
            try { await client.StopAsync().ConfigureAwait(false); } catch (Exception) { }
        }

        CancellationTokenSource? cts;
        lock (_gate)
        {
            if (_phase != Phase.Starting || _stopRequested || runCts.IsCancellationRequested) return;
            cts = _runCts;
            _runCts = null;
            _client = null;
            _foregroundText = string.Empty;
            _stopRequested = false;
            UnsubscribeLocked(_observedClient);
            _phase = Phase.Stopped;
            string detail = "L3 tunnel terminated after " + attempts + " reconnect attempt(s): " + lastMessage;
            _platform.PublishStatus(VpnControllerPhase.Error, detail);
            _platform.Notify("Lingran VPN: " + detail);
            _platform.StopForeground();
            StopServiceLocked();
        }
        cts?.Dispose();
    }

    private async Task StartClientAsync(IL3TunClient client, CancellationToken cancellationToken)
    {
        if (client is IClientHostTunClient globalClient)
        {
            if (_platform is not IClientHostTunPlatform globalPlatform)
                throw new InvalidOperationException("The Android VPN platform cannot establish the global TUN required by the ClientHost data plane.");
            await globalClient.StartAsync(globalPlatform, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await client.StartAsync(_platform.EstablishTunAsync, cancellationToken).ConfigureAwait(false);
        }
    }

    private static string StartingMessageFor(IL3TunClient? client, string? notice) =>
        WithNotice(client is IClientHostTunClient ? ClientHostTunClient.StartingMessage : StartingStatusMessage, notice);

    private static string RunningMessageFor(IL3TunClient client, string? notice) =>
        WithNotice(client is IClientHostTunClient ? ClientHostTunClient.RunningMessage : RunningStatusMessage, notice);

    private static string WithNotice(string message, string? notice) =>
        string.IsNullOrWhiteSpace(notice) ? message : message + " " + notice;

    private void StopServiceLocked() => _platform.StopService(_hasStartCommand ? _latestStartId : null);

    private void UnsubscribeLocked(IL3TunClient? client)
    {
        if (client is null) return;
        client.StatusChanged -= OnClientStatusChanged;
        if (ReferenceEquals(_observedClient, client)) _observedClient = null;
    }
}