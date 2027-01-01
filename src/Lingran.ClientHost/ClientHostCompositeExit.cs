using System.Net;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.ClientHost;

/// <summary>
/// Reusable UDP-first / TCP-fallback adapter that plugs into ClientHost as one direct exit. It changes no
/// ClientHost policy, DNS or destination checks: OpenTcpExitAsync still receives only the already-authorized
/// TcpExitRequest chosen by the host, and every carrier applies its own allow-list and SSRF checks. The
/// composite starts the primary (UDP) carrier first; only when that carrier is unavailable, fails its handshake
/// or is explicitly rejected does it start the fallback (for example T1/TLS-TCP). Existing flows are never
/// migrated or replayed: they remain owned by their original carrier and fail if it dies. Recovery of the
/// primary happens through bounded, exponentially backed-off background probes; a successful probe switches
/// only subsequent new flows back to the primary. There is no per-packet or per-loss switching.
/// </summary>
public sealed class ClientHostCompositeExit : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostDirectUdpExit
{
    private const int NoRole = 0;
    private const int PrimaryRole = 1;
    private const int FallbackRole = 2;

    private readonly record struct CarrierStartResult(
        IClientHostDirectTcpExit? Exit, bool Faulted, string Code, ClientCarrierKind? Kind);

    private readonly string _nodeId;
    private readonly Func<IClientHostDirectTcpExit> _primaryFactory;
    private readonly Func<IClientHostDirectTcpExit> _fallbackFactory;
    private readonly ClientHostCompositeExitOptions _options;
    private readonly object _sync = new();
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private readonly SemaphoreSlim _fallbackGate = new(1, 1);
    private readonly SemaphoreSlim _probeGate = new(1, 1);
    private readonly TaskCompletionSource _closeCompleted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<IClientHostDirectTcpExit> _retired = [];
    private IClientHostDirectTcpExit? _primary;
    private IClientHostDirectTcpExit? _fallback;
    private IClientHostDirectTcpExit? _activeExit;
    private int _activeRole;
    private int _activeCarrier;
    private int _effectiveState = (int)ClientRuntimeState.Idle;
    private int _started;
    private int _running;
    private int _closing;
    private int _disposed;
    private int _supervisorStarted;
    private long _failoverCount;
    private long _probeCount;
    private long _fallbackAttemptCount;
    private TimeSpan _probeDelay;
    private TimeSpan _fallbackDelay;
    private DateTimeOffset? _nextPrimaryProbeAt;
    private DateTimeOffset? _nextFallbackAttemptAt;
    private bool _primaryFaulted;
    private bool _fallbackFaulted;
    private string _lastCode = "idle";
    private Task? _maintenanceTask;

    /// <summary>Creates a composite for one node. Factories are called lazily and again for recovery attempts.</summary>
    public ClientHostCompositeExit(
        string nodeId,
        Func<IClientHostDirectTcpExit> primaryFactory,
        Func<IClientHostDirectTcpExit> fallbackFactory,
        ClientHostCompositeExitOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nodeId);
        ArgumentNullException.ThrowIfNull(primaryFactory);
        ArgumentNullException.ThrowIfNull(fallbackFactory);
        options ??= new ClientHostCompositeExitOptions();
        options.Validate();
        _nodeId = nodeId;
        _primaryFactory = primaryFactory;
        _fallbackFactory = fallbackFactory;
        _options = options;
        _probeDelay = options.InitialProbeDelay;
        _fallbackDelay = options.InitialProbeDelay;
        _activeCarrier = (int)options.InitialCarrierKindHint;
        _lifetimeToken = _lifetimeCts.Token;
    }

    /// <summary>Wraps two single-use carrier instances. Recovery attempts reuse the same instances.</summary>
    public static ClientHostCompositeExit FromInstances(
        IClientHostDirectTcpExit primary, IClientHostDirectTcpExit fallback, ClientHostCompositeExitOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(primary);
        ArgumentNullException.ThrowIfNull(fallback);
        if (!string.Equals(primary.NodeId, fallback.NodeId, StringComparison.Ordinal))
            throw new ArgumentException("The primary and fallback exits must belong to the same node.", nameof(fallback));
        return new ClientHostCompositeExit(primary.NodeId, () => primary, () => fallback, options);
    }

    public string NodeId => _nodeId;

    /// <summary>Reflects the carrier of the active path (changes only for new flows on failover/recovery).</summary>
    public ClientCarrierKind CarrierKind => (ClientCarrierKind)Volatile.Read(ref _activeCarrier);

    /// <summary>
    /// Connected whenever either the primary or fallback is connected and active, so ClientHost can dispatch.
    /// Connecting during initial startup, Unavailable when neither carrier is usable, Faulted when a
    /// security/authentication fault was observed and no carrier is connected, Closed after close.
    /// </summary>
    public ClientRuntimeState State => (ClientRuntimeState)Volatile.Read(ref _effectiveState);

    /// <summary>Connected endpoint of the currently active carrier only (never a stale fallback endpoint).</summary>
    public IPEndPoint? ConnectedRemoteEndPoint =>
        Volatile.Read(ref _activeExit) is IClientHostDirectExitEndpoint endpoint ? endpoint.ConnectedRemoteEndPoint : null;

    /// <summary>UDP datagrams are offered only while the active primary carrier explicitly supports them.</summary>
    public bool IsUdpEnabled =>
        Volatile.Read(ref _closing) == 0 && Volatile.Read(ref _activeExit) is IClientHostDirectUdpExit udp && udp.IsUdpEnabled;

    /// <summary>Returns a safe diagnostic snapshot of internal primary/fallback state and counters.</summary>
    public ClientHostCompositeSnapshot GetSnapshot()
    {
        lock (_sync)
        {
            return new ClientHostCompositeSnapshot(
                _nodeId,
                (ClientRuntimeState)_effectiveState,
                _activeExit?.CarrierKind,
                _activeRole == PrimaryRole,
                _primary?.State,
                _fallback?.State,
                _failoverCount,
                _probeCount,
                _fallbackAttemptCount,
                _lastCode,
                _nextPrimaryProbeAt);
        }
    }

    /// <summary>Starts the primary first and falls back to the secondary only if the primary cannot serve.</summary>
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The composite exit can only be started once.");
        lock (_sync)
        {
            _effectiveState = (int)ClientRuntimeState.Connecting;
            _lastCode = "starting";
        }
        CarrierStartResult primaryResult = await StartCarrierAsync(_primaryFactory, PrimaryRole, timeout: null, cancellationToken).ConfigureAwait(false);
        if (cancellationToken.IsCancellationRequested) { MarkStartCancelled(); cancellationToken.ThrowIfCancellationRequested(); }
        if (primaryResult.Exit is not null)
        {
            bool accepted = false;
            lock (_sync)
            {
                if (Volatile.Read(ref _closing) == 0)
                {
                    _primary = primaryResult.Exit;
                    ActivateLocked(primaryResult.Exit, PrimaryRole);
                    accepted = true;
                }
            }
            if (!accepted) await SafeDisposeExitAsync(primaryResult.Exit).ConfigureAwait(false);
            Emit(accepted ? "primary_connected" : "discarded_after_close", primaryResult.Kind, primaryResult.Code);
        }
        else
        {
            lock (_sync)
            {
                _primaryFaulted = primaryResult.Faulted;
                _lastCode = primaryResult.Code;
                _nextPrimaryProbeAt = Now() + _probeDelay;
            }
            Emit("primary_failed", primaryResult.Kind, primaryResult.Code);
        }
        if (primaryResult.Exit is null && Volatile.Read(ref _closing) == 0)
        {
            CarrierStartResult fallbackResult = await StartCarrierAsync(_fallbackFactory, FallbackRole, timeout: null, cancellationToken).ConfigureAwait(false);
            if (cancellationToken.IsCancellationRequested) { MarkStartCancelled(); cancellationToken.ThrowIfCancellationRequested(); }
            if (fallbackResult.Exit is not null)
            {
                bool accepted = false;
                lock (_sync)
                {
                    if (Volatile.Read(ref _closing) == 0)
                    {
                        _fallback = fallbackResult.Exit;
                        ActivateLocked(fallbackResult.Exit, FallbackRole);
                        accepted = true;
                    }
                }
                if (!accepted) await SafeDisposeExitAsync(fallbackResult.Exit).ConfigureAwait(false);
                Emit(accepted ? "fallback_connected" : "discarded_after_close", fallbackResult.Kind, fallbackResult.Code);
            }
            else
            {
                lock (_sync)
                {
                    _fallbackFaulted = fallbackResult.Faulted;
                    _fallbackDelay = NextDelay(_fallbackDelay);
                    _nextFallbackAttemptAt = Now() + _fallbackDelay;
                    _lastCode = fallbackResult.Code;
                }
                Emit("fallback_failed", fallbackResult.Kind, fallbackResult.Code);
            }
        }
        lock (_sync)
        {
            if (Volatile.Read(ref _closing) == 0)
            {
                _running = 1;
                FinalizeStateLocked();
            }
        }
        StartSupervisor();
    }

    private void MarkStartCancelled()
    {
        lock (_sync)
        {
            if (Volatile.Read(ref _closing) == 0)
            {
                _effectiveState = (int)ClientRuntimeState.Closed;
                _lastCode = "cancelled";
            }
        }
    }

    private async ValueTask<CarrierStartResult> StartCarrierAsync(
        Func<IClientHostDirectTcpExit> factory, int role, TimeSpan? timeout, CancellationToken callerToken)
    {
        IClientHostDirectTcpExit? exit = null;
        bool faulted = false;
        ClientCarrierKind? kind = null;
        try
        {
            exit = factory();
            if (exit is null) return new CarrierStartResult(null, false, "factory_returned_null", null);
            kind = exit.CarrierKind;
            if (!string.Equals(exit.NodeId, _nodeId, StringComparison.Ordinal))
            {
                await SafeDisposeExitAsync(exit).ConfigureAwait(false);
                return new CarrierStartResult(null, false, "node_mismatch", kind);
            }
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, callerToken);
            if (timeout is { } limit) cts.CancelAfter(limit);
            await exit.StartAsync(cts.Token).AsTask().WaitAsync(cts.Token).ConfigureAwait(false);
            if (exit.State == ClientRuntimeState.Connected && exit is IClientHostDirectTcpExitProbe probe)
            {
                TimeSpan probeTimeout = timeout ?? _options.AttemptTimeout;
                bool ready = await probe.ProbeAsync(probeTimeout, cts.Token).AsTask().WaitAsync(cts.Token).ConfigureAwait(false);
                if (!ready || exit.State != ClientRuntimeState.Connected)
                {
                    faulted = exit.State == ClientRuntimeState.Faulted;
                    await SafeDisposeExitAsync(exit).ConfigureAwait(false);
                    return new CarrierStartResult(null, faulted, ready ? "probe_state_changed" : "probe_failed", kind);
                }
            }
            if (exit.State == ClientRuntimeState.Connected)
                return new CarrierStartResult(exit, false, role == PrimaryRole ? "primary_ready" : "fallback_ready", kind);
            faulted = exit.State == ClientRuntimeState.Faulted;
            await SafeDisposeExitAsync(exit).ConfigureAwait(false);
            return new CarrierStartResult(null, faulted, "not_connected", kind);
        }
        catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
        {
            if (exit is not null) { faulted = exit.State == ClientRuntimeState.Faulted; await SafeDisposeExitAsync(exit).ConfigureAwait(false); }
            return new CarrierStartResult(null, faulted, "closing", kind);
        }
        catch (OperationCanceledException) when (callerToken.IsCancellationRequested)
        {
            if (exit is not null) { faulted = exit.State == ClientRuntimeState.Faulted; await SafeDisposeExitAsync(exit).ConfigureAwait(false); }
            return new CarrierStartResult(null, faulted, "cancelled", kind);
        }
        catch (OperationCanceledException)
        {
            if (exit is not null) { faulted = exit.State == ClientRuntimeState.Faulted; await SafeDisposeExitAsync(exit).ConfigureAwait(false); }
            return new CarrierStartResult(null, faulted, "timeout", kind);
        }
        catch (Exception)
        {
            if (exit is not null) { faulted = exit.State == ClientRuntimeState.Faulted; await SafeDisposeExitAsync(exit).ConfigureAwait(false); }
            return new CarrierStartResult(null, faulted, "start_failed", kind);
        }
    }

    private void ActivateLocked(IClientHostDirectTcpExit exit, int role)
    {
        _activeExit = exit;
        _activeRole = role;
        _activeCarrier = (int)exit.CarrierKind;
        _effectiveState = (int)ClientRuntimeState.Connected;
        if (role == PrimaryRole)
        {
            _primaryFaulted = false;
            _probeDelay = _options.InitialProbeDelay;
            _nextPrimaryProbeAt = null;
            _lastCode = "primary_active";
        }
        else
        {
            _fallbackFaulted = false;
            _fallbackDelay = _options.InitialProbeDelay;
            _nextFallbackAttemptAt = null;
            _lastCode = "fallback_active";
        }
    }

    private void FinalizeStateLocked()
    {
        if (Volatile.Read(ref _closing) != 0)
        {
            _effectiveState = (int)ClientRuntimeState.Closed;
            return;
        }
        if (_activeExit is not null && _activeRole != NoRole)
        {
            if (_activeExit.State == ClientRuntimeState.Connected)
            {
                _effectiveState = (int)ClientRuntimeState.Connected;
                return;
            }
        }
        if (_running == 0) return;
        _effectiveState = (int)(_primaryFaulted || _fallbackFaulted ? ClientRuntimeState.Faulted : ClientRuntimeState.Unavailable);
    }

    private void StartSupervisor()
    {
        if (Interlocked.Exchange(ref _supervisorStarted, 1) != 0) return;
        if (_lifetimeToken.IsCancellationRequested) return;
        _maintenanceTask = Task.Run(MaintenanceLoopAsync);
    }

    private async Task MaintenanceLoopAsync()
    {
        while (!_lifetimeToken.IsCancellationRequested)
        {
            try { await MaintenanceTickAsync().ConfigureAwait(false); }
            catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested) { return; }
            catch (Exception) { }
            try { await Task.Delay(_options.MaintenanceInterval, _lifetimeToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch (Exception) { }
        }
    }

    private async ValueTask MaintenanceTickAsync()
    {
        if (Volatile.Read(ref _running) == 0) return;
        DateTimeOffset now = Now();
        bool lostPrimary = false;
        bool lostFallback = false;
        int activatedRole = NoRole;
        ClientCarrierKind? activatedKind = null;
        bool probeDue = false;
        bool fallbackDue = false;
        IClientHostDirectTcpExit? deadKindSource = null;
        lock (_sync)
        {
            if (Volatile.Read(ref _closing) != 0) return;
            IClientHostDirectTcpExit? active = _activeExit;
            if (_activeRole == PrimaryRole && (active is null || active.State != ClientRuntimeState.Connected))
            {
                deadKindSource = active ?? _primary;
                if (_primary is not null) { _retired.Add(_primary); _primary = null; }
                _activeExit = null;
                _activeRole = NoRole;
                _failoverCount++;
                _lastCode = "primary_lost";
                _nextPrimaryProbeAt = now + _probeDelay;
                lostPrimary = true;
            }
            else if (_activeRole == FallbackRole && (active is null || active.State != ClientRuntimeState.Connected))
            {
                deadKindSource = active ?? _fallback;
                if (_fallback is not null) { _retired.Add(_fallback); _fallback = null; }
                _activeExit = null;
                _activeRole = NoRole;
                _lastCode = "fallback_lost";
                _nextFallbackAttemptAt = now + _fallbackDelay;
                lostFallback = true;
            }
            if (_activeRole == NoRole)
            {
                if (_primary is { State: ClientRuntimeState.Connected })
                {
                    ActivateLocked(_primary, PrimaryRole);
                    activatedRole = PrimaryRole;
                    activatedKind = _primary.CarrierKind;
                }
                else if (_fallback is { State: ClientRuntimeState.Connected })
                {
                    ActivateLocked(_fallback, FallbackRole);
                    activatedRole = FallbackRole;
                    activatedKind = _fallback.CarrierKind;
                }
            }
            if (_activeRole != PrimaryRole && (_primary is null || _primary.State != ClientRuntimeState.Connected)
                && _nextPrimaryProbeAt is { } primaryDue && now >= primaryDue)
            {
                probeDue = true;
            }
            if (_activeRole == NoRole && (_fallback is null || _fallback.State != ClientRuntimeState.Connected)
                && (_nextFallbackAttemptAt is null || now >= _nextFallbackAttemptAt.Value))
            {
                fallbackDue = true;
            }
            else if (_activeRole == PrimaryRole && _fallback is not null && _fallback.State != ClientRuntimeState.Connected)
            {
                // The fallback is only needed when the primary fails; a dead standby is replaced lazily at failover.
            }
            FinalizeStateLocked();
        }
        if (lostPrimary) Emit("primary_lost", deadKindSource?.CarrierKind, "primary_lost");
        if (lostFallback) Emit("fallback_lost", deadKindSource?.CarrierKind, "fallback_lost");
        if (activatedRole != NoRole) Emit("activated", activatedKind, activatedRole == PrimaryRole ? "primary_active" : "fallback_active");
        if (fallbackDue) await StartFallbackAttemptAsync("failover").ConfigureAwait(false);
        if (probeDue) await ProbePrimaryAsync().ConfigureAwait(false);
    }

    private async ValueTask StartFallbackAttemptAsync(string trigger)
    {
        if (Volatile.Read(ref _closing) != 0) return;
        try { await _fallbackGate.WaitAsync(_lifetimeToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }
        try
        {
            IClientHostDirectTcpExit? existing = null;
            lock (_sync)
            {
                if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _running) == 0) return;
                if (_activeRole != NoRole) return;
                if (_fallback is { State: ClientRuntimeState.Connected })
                {
                    ActivateLocked(_fallback, FallbackRole);
                    existing = _fallback;
                }
            }
            if (existing is not null)
            {
                Emit("fallback_connected", existing.CarrierKind, trigger);
                return;
            }
            CarrierStartResult result = await StartCarrierAsync(_fallbackFactory, FallbackRole, _options.AttemptTimeout, CancellationToken.None).ConfigureAwait(false);
            bool activated = false;
            IClientHostDirectTcpExit? discard = null;
            lock (_sync)
            {
                _fallbackAttemptCount++;
                if (Volatile.Read(ref _closing) != 0)
                {
                    discard = result.Exit;
                }
                else if (result.Exit is not null)
                {
                    if (_fallback is not null) _retired.Add(_fallback);
                    _fallback = result.Exit;
                    _fallbackFaulted = false;
                    _fallbackDelay = _options.InitialProbeDelay;
                    _nextFallbackAttemptAt = null;
                    if (_activeRole == NoRole)
                    {
                        ActivateLocked(result.Exit, FallbackRole);
                        activated = true;
                    }
                    _lastCode = activated ? "fallback_recovered" : "fallback_ready";
                }
                else
                {
                    _fallbackFaulted = result.Faulted;
                    _fallbackDelay = NextDelay(_fallbackDelay);
                    _nextFallbackAttemptAt = Now() + _fallbackDelay;
                    _lastCode = result.Code;
                }
                FinalizeStateLocked();
            }
            if (discard is not null) await SafeDisposeExitAsync(discard).ConfigureAwait(false);
            Emit(activated ? "fallback_connected" : "fallback_failed", result.Kind, activated ? trigger : result.Code);
        }
        finally
        {
            _fallbackGate.Release();
        }
    }

    private async ValueTask ProbePrimaryAsync()
    {
        if (Volatile.Read(ref _closing) != 0) return;
        try { await _probeGate.WaitAsync(_lifetimeToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }
        try
        {
            lock (_sync)
            {
                if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _running) == 0) return;
                DateTimeOffset now = Now();
                if (_primary is { State: ClientRuntimeState.Connected }) return;
                if (_nextPrimaryProbeAt is { } due && now < due) return;
            }
            CarrierStartResult result = await StartCarrierAsync(_primaryFactory, PrimaryRole, _options.AttemptTimeout, CancellationToken.None).ConfigureAwait(false);
            bool switched = false;
            IClientHostDirectTcpExit? discard = null;
            lock (_sync)
            {
                _probeCount++;
                if (Volatile.Read(ref _closing) != 0)
                {
                    discard = result.Exit;
                }
                else if (result.Exit is not null)
                {
                    if (_primary is not null) _retired.Add(_primary);
                    _primary = result.Exit;
                    _primaryFaulted = false;
                    _probeDelay = _options.InitialProbeDelay;
                    _nextPrimaryProbeAt = null;
                    if (_activeRole != PrimaryRole)
                    {
                        ActivateLocked(result.Exit, PrimaryRole);
                        switched = true;
                    }
                    else
                    {
                        // Defensive: a primary already active must not be replaced underneath existing flows.
                        _retired.Add(result.Exit);
                        _primary = null;
                    }
                    _lastCode = switched ? "primary_recovered" : "primary_ready";
                }
                else
                {
                    _primaryFaulted = result.Faulted;
                    _probeDelay = NextDelay(_probeDelay);
                    _nextPrimaryProbeAt = Now() + _probeDelay;
                    _lastCode = result.Code;
                }
                FinalizeStateLocked();
            }
            if (discard is not null) await SafeDisposeExitAsync(discard).ConfigureAwait(false);
            Emit(switched ? "switch_to_primary" : "probe_failed", result.Kind, switched ? "primary_recovered" : result.Code);
        }
        finally
        {
            _probeGate.Release();
        }
    }

    private async ValueTask RequestFailoverAsync(IClientHostDirectTcpExit expected, string code)
    {
        bool needFallback = false;
        bool activatedExisting = false;
        bool alreadyReported = false;
        ClientCarrierKind? existingKind = null;
        lock (_sync)
        {
            if (Volatile.Read(ref _closing) != 0) return;
            bool ownsActivePrimary = _activeRole == PrimaryRole && ReferenceEquals(_activeExit, expected);
            if (!ownsActivePrimary)
            {
                // A concurrent supervisor tick can notice the dead primary first and hand failover to
                // StartFallbackAttemptAsync. If no carrier is active yet, join that transition below
                // instead of returning while the composite is still Connecting and rejecting the next flow.
                if (_activeRole != NoRole) return;
                alreadyReported = true;
                needFallback = true;
            }
            else
            {
                if (_primary is not null) { _retired.Add(_primary); _primary = null; }
                _activeExit = null;
                _activeRole = NoRole;
                _failoverCount++;
                _lastCode = code;
                _nextPrimaryProbeAt = Now() + _probeDelay;
                if (_fallback is { State: ClientRuntimeState.Connected })
                {
                    ActivateLocked(_fallback, FallbackRole);
                    activatedExisting = true;
                    existingKind = _fallback.CarrierKind;
                }
                else
                {
                    needFallback = true;
                    _nextFallbackAttemptAt = Now();
                }
                FinalizeStateLocked();
            }
        }
        if (!alreadyReported)
        {
            Emit("failover", expected.CarrierKind, code);
            if (activatedExisting) Emit("fallback_connected", existingKind, code);
        }
        if (needFallback) await StartFallbackAttemptAsync(code).ConfigureAwait(false);
    }

    /// <summary>Opens one flow on the currently active carrier with no transparent replay on failure.</summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        IClientHostDirectTcpExit? active = Volatile.Read(ref _activeExit);
        int role = Volatile.Read(ref _activeRole);
        if (active is null || role == NoRole || State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "No composite carrier is connected.");
        try
        {
            IEntryTcpFlow flow = await active.OpenTcpExitAsync(request, cancellationToken).ConfigureAwait(false);
            if (active.State != ClientRuntimeState.Connected || !ReferenceEquals(Volatile.Read(ref _activeExit), active))
            {
                try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The active composite carrier changed while opening the flow.");
            }
            return flow;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EntryFlowDispatchException exception)
        {
            if (role == PrimaryRole && active.State != ClientRuntimeState.Connected
                && exception.Failure is EntryFlowFailure.Unavailable or EntryFlowFailure.Timeout)
            {
                await RequestFailoverAsync(active, "primary_open_unavailable").ConfigureAwait(false);
            }
            throw;
        }
        catch (TimeoutException exception)
        {
            if (role == PrimaryRole) await RequestFailoverAsync(active, "primary_open_timeout").ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The composite exit flow could not be established in time.", exception);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            if (role == PrimaryRole) await RequestFailoverAsync(active, "primary_open_failed").ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The composite exit flow could not be established.", exception);
        }
    }

    /// <summary>
    /// UDP datagrams ride only the active primary carrier. When the composite is using the TCP fallback (or
    /// the primary did not negotiate DATAGRAM), this fails closed as Unavailable; they are never tunnelled over TCP.
    /// </summary>
    public async ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        IClientHostDirectTcpExit? active = Volatile.Read(ref _activeExit);
        int role = Volatile.Read(ref _activeRole);
        if (active is null || State != ClientRuntimeState.Connected
            || active is not IClientHostDirectUdpExit udp || !udp.IsUdpEnabled)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "UDP is not available on the active composite carrier; the T1 fallback carries TCP exit flows only.");
        try
        {
            return await udp.OpenUdpExitAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EntryFlowDispatchException)
        {
            if (role == PrimaryRole && active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, "primary_udp_unavailable").ConfigureAwait(false);
            throw;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            if (role == PrimaryRole && active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, "primary_udp_failed").ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The composite UDP flow could not be established.", exception);
        }
    }

    /// <summary>Stops supervision, closes every current and retired carrier, and fails closed. Idempotent.</summary>
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0)
        {
            await _closeCompleted.Task.ConfigureAwait(false);
            return;
        }
        try
        {
            lock (_sync)
            {
                _effectiveState = (int)ClientRuntimeState.Closed;
                _activeExit = null;
                _activeRole = NoRole;
                _lastCode = "closed";
            }
            try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
            Task? supervisor = _maintenanceTask;
            if (supervisor is not null)
            {
                try { await supervisor.ConfigureAwait(false); } catch (Exception) { }
            }
            List<IClientHostDirectTcpExit> toDispose = [];
            lock (_sync)
            {
                if (_primary is not null) toDispose.Add(_primary);
                if (_fallback is not null) toDispose.Add(_fallback);
                toDispose.AddRange(_retired);
                _primary = null;
                _fallback = null;
                _retired.Clear();
            }
            foreach (IClientHostDirectTcpExit exit in toDispose)
            {
                if (exit is null) continue;
                try { await exit.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
                try { await exit.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            Emit("closed", null, "closed");
        }
        finally
        {
            _closeCompleted.TrySetResult();
        }
    }

    /// <summary>Closes all carriers and releases lifetime resources. Idempotent.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await CloseAsync().ConfigureAwait(false);
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    private DateTimeOffset Now() => _options.TimeProvider.GetUtcNow();

    private TimeSpan NextDelay(TimeSpan current)
    {
        double ticks = current.Ticks * _options.ProbeBackoffMultiplier;
        if (double.IsNaN(ticks) || ticks >= _options.MaxProbeDelay.Ticks) return _options.MaxProbeDelay;
        return TimeSpan.FromTicks(Math.Max(1, (long)ticks));
    }

    private void Emit(string kind, ClientCarrierKind? carrier, string reasonCode)
    {
        if (_options.Observer is null) return;
        try
        {
            _options.Observer(new ClientHostCompositeEvent(Now(), _nodeId, kind, carrier, reasonCode));
        }
        catch (Exception) { }
    }

    private static async ValueTask SafeDisposeExitAsync(IClientHostDirectTcpExit exit)
    {
        try { await exit.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}
