using System.Net;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.ClientHost;

/// <summary>
/// Reusable ordered carrier-fallback adapter that plugs into ClientHost as one direct exit. The legacy
/// two-tier form starts the primary (UDP) carrier first and only when that carrier is unavailable, fails its
/// handshake or is explicitly rejected starts the fallback (for example TLS-TCP). The ordered N-tier form
/// generalizes the same contract to StreamCore → FastTCP → TLS-TCP: tiers are tried in preference order, a lower
/// tier is used only when every better tier is unavailable or lost, and recovery probes (bounded exponential
/// backoff) switch only subsequent new flows back to the best healthy tier. It changes no ClientHost policy,
/// DNS or destination checks: each open still receives only the already-authorized destination, and every
/// carrier applies its own allow-list and SSRF checks. Existing flows are never migrated or replayed: TCP,
/// UDP and ICMP flows remain owned by their original carrier and fail if it dies. There is no per-packet or
/// per-loss switching and no DIRECT path: when every configured tier is down, the composite reports
/// Unavailable/Faulted and refuses all new opens.
/// </summary>
public sealed class ClientHostCompositeExit : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostDirectUdpExit, IClientHostDirectIcmpExit, IClientHostFastTcpCarrier
{
    private readonly record struct CarrierStartResult(
        IClientHostDirectTcpExit? Exit, bool Faulted, string Code, ClientCarrierKind? Kind);

    private sealed class TierRuntime
    {
        public required Func<IClientHostDirectTcpExit> Factory { get; init; }
        public IClientHostDirectTcpExit? Exit;
        public bool Faulted;
        public TimeSpan Delay;
        public DateTimeOffset? NextAttemptAt;
        public long AttemptCount;
        /// <summary>True once a FastTCP bootstrap context has been successfully delivered to a started exit of this tier.</summary>
        public bool FastTcpConfigured;
        /// <summary>Quality-recovery cooldown; zero unless the tier was demoted for measured quality degradation.</summary>
        public TimeSpan QualityBackoff;
        /// <summary>True while this tier is the active tier after a quality demotion and is being re-evaluated.</summary>
        public bool QualityTrial;
    }

    private readonly string _nodeId;
    private readonly TierRuntime[] _tiers;
    private readonly ClientHostCompositeExitOptions _options;
    private readonly object _sync = new();
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private readonly SemaphoreSlim _attemptGate = new(1, 1);
    private readonly TaskCompletionSource _closeCompleted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly List<IClientHostDirectTcpExit> _retired = [];
    private readonly HashSet<TrackedUdpFlow> _udpFlows = [];
    private readonly HashSet<TrackedIcmpFlow> _icmpFlows = [];
    private IClientHostDirectTcpExit? _activeExit;
    private int _activeTier = -1;
    private int _activeCarrier;
    private int _effectiveState = (int)ClientRuntimeState.Idle;
    private int _started;
    private int _running;
    private int _closing;
    private int _disposed;
    private int _supervisorStarted;
    private long _failoverCount;
    private long _qualityFailoverCount;
    private string? _qualityLastReason;
    private string _lastCode = "idle";
    private Task? _maintenanceTask;
    private ClientHostFastTcpBootstrapContext? _fastTcpContext;
    private readonly ClientHostQualityMonitor? _qualityMonitor;

    /// <summary>Creates the legacy two-tier composite (primary then fallback) for one node.</summary>
    public ClientHostCompositeExit(
        string nodeId,
        Func<IClientHostDirectTcpExit> primaryFactory,
        Func<IClientHostDirectTcpExit> fallbackFactory,
        ClientHostCompositeExitOptions? options = null)
        : this(nodeId, [primaryFactory, fallbackFactory], options)
    {
    }

    /// <summary>
    /// Creates an ordered composite for one node. Tier factories are listed best-first (index 0 is the primary);
    /// each factory is called lazily whenever its tier is attempted and again after a failed tier is retired.
    /// Every tier must start connected to become active; tiers are never started speculatively before needed.
    /// </summary>
    public ClientHostCompositeExit(
        string nodeId,
        IReadOnlyList<Func<IClientHostDirectTcpExit>> tierFactories,
        ClientHostCompositeExitOptions? options = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nodeId);
        ArgumentNullException.ThrowIfNull(tierFactories);
        if (tierFactories.Count == 0) throw new ArgumentException("At least one carrier tier is required.", nameof(tierFactories));
        options ??= new ClientHostCompositeExitOptions();
        options.Validate();
        _nodeId = nodeId;
        _options = options;
        _qualityMonitor = options.Quality is null ? null : new ClientHostQualityMonitor(options.Quality);
        _tiers = new TierRuntime[tierFactories.Count];
        for (int index = 0; index < tierFactories.Count; index++)
        {
            Func<IClientHostDirectTcpExit> factory = tierFactories[index]
                ?? throw new ArgumentException("Carrier tier factories must not be null.", nameof(tierFactories));
            _tiers[index] = new TierRuntime { Factory = factory, Delay = options.InitialProbeDelay };
        }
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

    /// <summary>Number of ordered carrier tiers configured for this node.</summary>
    public int TierCount => _tiers.Length;

    /// <summary>Reflects the carrier of the active path (changes only for new flows on failover/recovery).</summary>
    public ClientCarrierKind CarrierKind => (ClientCarrierKind)Volatile.Read(ref _activeCarrier);

    /// <summary>
    /// Connected whenever any tier is connected and active, so ClientHost can dispatch.
    /// Connecting during initial startup, Unavailable when no carrier is usable, Faulted when a
    /// security/authentication fault was observed and no carrier is connected, Closed after close.
    /// </summary>
    public ClientRuntimeState State => (ClientRuntimeState)Volatile.Read(ref _effectiveState);

    /// <summary>Connected endpoint of the currently active carrier only (never a stale fallback endpoint).</summary>
    public IPEndPoint? ConnectedRemoteEndPoint =>
        Volatile.Read(ref _activeExit) is IClientHostDirectExitEndpoint endpoint ? endpoint.ConnectedRemoteEndPoint : null;

    /// <summary>Native UDP datagrams are offered only while the active carrier explicitly supports them.</summary>
    public bool IsUdpEnabled =>
        Volatile.Read(ref _closing) == 0 && Volatile.Read(ref _activeExit) is IClientHostDirectUdpExit udp && udp.IsUdpEnabled;

    /// <summary>ICMP echo is offered only while the active carrier explicitly supports it.</summary>
    public bool IsIcmpEnabled =>
        Volatile.Read(ref _closing) == 0 && Volatile.Read(ref _activeExit) is IClientHostDirectIcmpExit icmp && icmp.IsIcmpEnabled;

    /// <summary>Retains the FastTCP bootstrap context; raw tiers receive it right before they start.</summary>
    public ValueTask ConfigureFastTcpAsync(ClientHostFastTcpBootstrapContext context, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(context);
        lock (_sync)
        {
            if (Volatile.Read(ref _started) != 0)
                throw new InvalidOperationException("The composite exit has already started.");
            _fastTcpContext = context;
        }
        return ValueTask.CompletedTask;
    }

    /// <summary>Returns a safe diagnostic snapshot of internal tier state and counters.</summary>
    public ClientHostCompositeSnapshot GetSnapshot()
    {
        lock (_sync)
        {
            ClientRuntimeState?[] states = new ClientRuntimeState?[_tiers.Length];
            long[] attempts = new long[_tiers.Length];
            long fallbackAttempts = 0;
            for (int index = 0; index < _tiers.Length; index++)
            {
                states[index] = _tiers[index].Exit?.State;
                attempts[index] = _tiers[index].AttemptCount;
                if (index > 0) fallbackAttempts += _tiers[index].AttemptCount;
            }
            ClientHostQualityMetrics? metrics = _qualityMonitor?.Metrics;
            string qualityState = "disabled";
            if (_qualityMonitor is not null)
            {
                if (Volatile.Read(ref _closing) != 0) qualityState = "inactive";
                else if (_activeTier < 0) qualityState = "fail_closed";
                else if (_tiers[_activeTier].QualityTrial) qualityState = "trial";
                else qualityState = _qualityMonitor.HasFreshTelemetry ? "steady" : "waiting_for_telemetry";
            }
            return new ClientHostCompositeSnapshot(
                _nodeId,
                (ClientRuntimeState)_effectiveState,
                _activeExit?.CarrierKind,
                _activeTier == 0,
                _tiers[0].Exit?.State,
                _tiers.Length > 1 ? _tiers[^1].Exit?.State : null,
                _failoverCount,
                _tiers[0].AttemptCount,
                fallbackAttempts,
                _lastCode,
                _tiers[0].NextAttemptAt)
            {
                TierCount = _tiers.Length,
                ActiveTier = _activeTier,
                TierStates = states,
                TierAttemptCounts = attempts,
                QualityMonitoringEnabled = _qualityMonitor is not null,
                QualityState = qualityState,
                QualityLossEwma = metrics?.LossEwma,
                QualityDeliveryMbps = metrics?.DeliveryMbps,
                QualityGoodputMbps = metrics?.GoodputMbps,
                QualityDegradedWindows = _qualityMonitor?.ConsecutiveDegradedWindows ?? 0,
                QualityHealthyWindows = _qualityMonitor?.ConsecutiveHealthyWindows ?? 0,
                QualityFailoverCount = _qualityFailoverCount,
                QualityLastReason = _qualityLastReason,
            };
        }
    }

    /// <summary>Starts tiers in preference order and activates the first one that becomes ready.</summary>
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
        bool activated = false;
        for (int index = 0; index < _tiers.Length; index++)
        {
            CarrierStartResult result = await StartCarrierAsync(_tiers[index].Factory, index, timeout: null, cancellationToken).ConfigureAwait(false);
            if (cancellationToken.IsCancellationRequested)
            {
                if (result.Exit is not null) await SafeDisposeExitAsync(result.Exit).ConfigureAwait(false);
                MarkStartCancelled();
                cancellationToken.ThrowIfCancellationRequested();
            }
            bool accepted = false;
            if (result.Exit is not null)
            {
                lock (_sync)
                {
                    if (Volatile.Read(ref _closing) == 0)
                    {
                        _tiers[index].Exit = result.Exit;
                        ActivateLocked(result.Exit, index);
                        activated = true;
                        accepted = true;
                    }
                }
                if (!accepted) await SafeDisposeExitAsync(result.Exit).ConfigureAwait(false);
            }
            else
            {
                lock (_sync)
                {
                    if (Volatile.Read(ref _closing) == 0)
                    {
                        TierRuntime tier = _tiers[index];
                        tier.Faulted = result.Faulted;
                        if (index == _tiers.Length - 1) tier.Delay = NextDelay(tier.Delay);
                        tier.NextAttemptAt = RetryAt(Now(), tier);
                        _lastCode = result.Code;
                    }
                }
            }
            Emit(accepted ? TierName(index) + "_connected" : TierName(index) + "_failed", result.Kind,
                accepted ? (index == 0 ? "primary_ready" : "fallback_ready") : result.Code);
            if (activated) break;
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
        Func<IClientHostDirectTcpExit> factory, int tier, TimeSpan? timeout, CancellationToken callerToken)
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
            ClientHostFastTcpBootstrapContext? fastTcpContext = null;
            bool fastTcpPreviouslyConfigured = false;
            lock (_sync)
            {
                fastTcpContext = _fastTcpContext;
                fastTcpPreviouslyConfigured = tier >= 0 && tier < _tiers.Length && _tiers[tier].FastTcpConfigured;
            }
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, callerToken);
            if (timeout is { } limit) cts.CancelAfter(limit);
            if (fastTcpContext is not null && exit is IClientHostFastTcpCarrier fastTcpCarrier)
            {
                // A raw FastTCP session consumes the lease's initial one-time bootstrap token on its first flow.
                // A fresh session created after a retired raw tier therefore needs a newly acquired lease;
                // ClientHost's retained bootstrap source options provide it without a second device start.
                ClientHostFastTcpBootstrapContext delivered = fastTcpContext;
                if (fastTcpPreviouslyConfigured && fastTcpContext.BootstrapOptions is { } bootstrapOptions)
                {
                    delivered = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrapOptions, cts.Token)
                        .AsTask().WaitAsync(cts.Token).ConfigureAwait(false);
                }
                await fastTcpCarrier.ConfigureFastTcpAsync(delivered, cts.Token).AsTask().WaitAsync(cts.Token).ConfigureAwait(false);
                lock (_sync)
                {
                    if (tier >= 0 && tier < _tiers.Length) _tiers[tier].FastTcpConfigured = true;
                }
            }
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
                return new CarrierStartResult(exit, false, tier == 0 ? "primary_ready" : "fallback_ready", kind);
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

    private void ActivateLocked(IClientHostDirectTcpExit exit, int tier)
    {
        _activeExit = exit;
        _activeTier = tier;
        _activeCarrier = (int)exit.CarrierKind;
        _effectiveState = (int)ClientRuntimeState.Connected;
        TierRuntime runtime = _tiers[tier];
        runtime.Exit = exit;
        runtime.Faulted = false;
        runtime.Delay = _options.InitialProbeDelay;
        runtime.NextAttemptAt = null;
        // A tier carrying a quality-recovery cooldown is only on probation after it becomes active again:
        // its quality must stay healthy for the configured consecutive windows before the cooldown is cleared.
        runtime.QualityTrial = runtime.QualityBackoff > TimeSpan.Zero;
        _lastCode = runtime.QualityTrial
            ? TierName(tier) + "_quality_trial"
            : (tier == 0 ? "primary_active" : (tier == _tiers.Length - 1 ? "fallback_active" : "secondary_active"));
        _qualityMonitor?.Reset();
    }

    private void FinalizeStateLocked()
    {
        if (Volatile.Read(ref _closing) != 0)
        {
            _effectiveState = (int)ClientRuntimeState.Closed;
            return;
        }
        if (_activeTier >= 0 && _activeExit is not null && _activeExit.State == ClientRuntimeState.Connected)
        {
            _effectiveState = (int)ClientRuntimeState.Connected;
            return;
        }
        if (_running == 0) return;
        bool anyFaulted = false;
        foreach (TierRuntime tier in _tiers)
        {
            if (tier.Faulted && (tier.Exit is null || tier.Exit.State != ClientRuntimeState.Connected))
            {
                anyFaulted = true;
                break;
            }
        }
        _effectiveState = (int)(anyFaulted ? ClientRuntimeState.Faulted : ClientRuntimeState.Unavailable);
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
        int lostTier = -1;
        ClientCarrierKind? lostKind = null;
        int activatedTier = -1;
        int qualityDemotedTier = -1;
        ClientCarrierKind? qualityDemotedKind = null;
        string? qualityReason = null;
        int qualityRecoveredTier = -1;
        lock (_sync)
        {
            if (Volatile.Read(ref _closing) != 0) return;
            if (_activeTier >= 0)
            {
                IClientHostDirectTcpExit? active = _activeExit;
                if (active is null || active.State != ClientRuntimeState.Connected)
                {
                    TierRuntime tier = _tiers[_activeTier];
                    lostTier = _activeTier;
                    lostKind = active?.CarrierKind ?? tier.Exit?.CarrierKind;
                    if (tier.Exit is not null) { _retired.Add(tier.Exit); tier.Exit = null; }
                    tier.QualityTrial = false;
                    _activeExit = null;
                    _activeTier = -1;
                    _failoverCount++;
                    _lastCode = TierName(lostTier) + "_lost";
                    tier.NextAttemptAt = RetryAt(now, tier);
                    _qualityMonitor?.Reset();
                    for (int lower = lostTier + 1; lower < _tiers.Length; lower++)
                        _tiers[lower].NextAttemptAt = now;
                }
            }
            if (_activeTier < 0)
            {
                for (int index = 0; index < _tiers.Length; index++)
                {
                    IClientHostDirectTcpExit? existing = _tiers[index].Exit;
                    if (existing is { State: ClientRuntimeState.Connected })
                    {
                        ActivateLocked(existing, index);
                        activatedTier = index;
                        break;
                    }
                }
            }
            if (_activeTier >= 0 && _qualityMonitor is not null && _activeExit is { State: ClientRuntimeState.Connected } monitored)
            {
                ClientHostQualityVerdict verdict = ClientHostQualityVerdict.None;
                try
                {
                    if (monitored is IClientHostQualityTelemetry telemetry
                        && telemetry.TryGetQualitySample(out ClientHostCarrierQualitySample sample))
                        verdict = _qualityMonitor.OnSample(now, sample, _tiers[_activeTier].QualityTrial);
                    else
                        _qualityMonitor.OnTelemetryUnavailable();
                }
                catch (Exception exception) when (exception is not OutOfMemoryException)
                {
                    // Telemetry is advisory: a broken source must never break data flow or trigger a switch.
                    _qualityMonitor.OnTelemetryUnavailable();
                    verdict = ClientHostQualityVerdict.None;
                }
                if (verdict == ClientHostQualityVerdict.Degrade)
                {
                    TierRuntime tier = _tiers[_activeTier];
                    qualityDemotedTier = _activeTier;
                    qualityDemotedKind = monitored.CarrierKind;
                    if (tier.Exit is not null) { _retired.Add(tier.Exit); tier.Exit = null; }
                    _activeExit = null;
                    _activeTier = -1;
                    _failoverCount++;
                    _qualityFailoverCount++;
                    bool failedTrial = tier.QualityTrial;
                    tier.QualityTrial = false;
                    tier.QualityBackoff = failedTrial
                        ? NextQualityBackoff(tier.QualityBackoff > TimeSpan.Zero ? tier.QualityBackoff : _options.Quality!.InitialCooldown)
                        : _options.Quality!.InitialCooldown;
                    tier.NextAttemptAt = RetryAt(now, tier);
                    qualityReason = TierName(qualityDemotedTier) + "_quality_degraded";
                    _qualityLastReason = qualityReason;
                    _lastCode = qualityReason;
                    for (int lower = qualityDemotedTier + 1; lower < _tiers.Length; lower++)
                        _tiers[lower].NextAttemptAt = now;
                    _qualityMonitor.Reset();
                }
                else if (verdict == ClientHostQualityVerdict.Recover)
                {
                    qualityRecoveredTier = _activeTier;
                    TierRuntime tier = _tiers[_activeTier];
                    tier.QualityTrial = false;
                    tier.QualityBackoff = TimeSpan.Zero;
                    qualityReason = TierName(qualityRecoveredTier) + "_quality_recovered";
                    _qualityLastReason = qualityReason;
                    _lastCode = qualityReason;
                }
            }
            FinalizeStateLocked();
        }
        if (lostTier >= 0 || activatedTier >= 0)
            await CloseTrackedDatagramFlowsAsync().ConfigureAwait(false);
        if (lostTier >= 0) Emit(TierName(lostTier) + "_lost", lostKind, TierName(lostTier) + "_lost");
        if (activatedTier >= 0) Emit("activated", _tiers[activatedTier].Exit?.CarrierKind, TierName(activatedTier) + "_active");
        if (qualityDemotedTier >= 0)
        {
            Emit("quality_failover", qualityDemotedKind, qualityReason ?? TierName(qualityDemotedTier) + "_quality_degraded");
            // Never keep dispatching new flows on a tier measured as degraded: try only the lower tiers.
            // When none becomes healthy the composite fails closed (Unavailable/Faulted) without DIRECT.
            for (int index = qualityDemotedTier + 1; index < _tiers.Length; index++)
            {
                bool better;
                lock (_sync) better = _activeTier < 0 || index < _activeTier;
                if (!better) break;
                if (await AttemptTierAsync(index).ConfigureAwait(false)) break;
            }
        }
        if (qualityRecoveredTier >= 0)
            Emit("quality_recovered", _tiers[qualityRecoveredTier].Exit?.CarrierKind,
                qualityReason ?? TierName(qualityRecoveredTier) + "_quality_recovered");

        List<int> due = [];
        lock (_sync)
        {
            if (Volatile.Read(ref _closing) != 0) return;
            for (int index = 0; index < _tiers.Length; index++)
            {
                if (index == _activeTier) continue;
                TierRuntime tier = _tiers[index];
                if (tier.Exit is { State: ClientRuntimeState.Connected }) continue;
                if (_activeTier >= 0 && index > _activeTier && lostTier < 0) continue;
                if (tier.NextAttemptAt is { } dueAt && now < dueAt) continue;
                due.Add(index);
            }
        }
        foreach (int index in due)
        {
            bool stillBetter;
            lock (_sync) stillBetter = _activeTier < 0 || index < _activeTier;
            if (!stillBetter) break;
            if (await AttemptTierAsync(index).ConfigureAwait(false)) break;
        }
    }

    private async ValueTask<bool> AttemptTierAsync(int index)
    {
        try { await _attemptGate.WaitAsync(_lifetimeToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { return false; }
        try
        {
            TierRuntime tier;
            bool switchedExisting = false;
            bool existingTrial = false;
            lock (_sync)
            {
                if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _running) == 0) return false;
                tier = _tiers[index];
                if (_activeTier == index) return false;
                if (_activeTier >= 0 && index > _activeTier) return false;
                if (tier.Exit is { State: ClientRuntimeState.Connected })
                {
                    if (_activeTier < 0 || index < _activeTier)
                    {
                        ActivateLocked(tier.Exit, index);
                        FinalizeStateLocked();
                        switchedExisting = true;
                        existingTrial = tier.QualityTrial;
                    }
                    else return false;
                }
                else
                {
                    if (tier.NextAttemptAt is { } due && Now() < due) return false;
                    tier.AttemptCount++;
                }
            }
            if (tier.Exit is { State: ClientRuntimeState.Connected })
            {
                if (switchedExisting)
                    await CloseTrackedDatagramFlowsAsync().ConfigureAwait(false);
                Emit("switch_to_" + TierName(index), tier.Exit.CarrierKind, existingTrial ? TierName(index) + "_quality_trial" : TierName(index) + "_recovered");
                return true;
            }
            CarrierStartResult result = await StartCarrierAsync(tier.Factory, index, _options.AttemptTimeout, CancellationToken.None).ConfigureAwait(false);
            bool activated = false;
            bool activatedTrial = false;
            IClientHostDirectTcpExit? discard = null;
            lock (_sync)
            {
                if (Volatile.Read(ref _closing) != 0)
                {
                    discard = result.Exit;
                }
                else if (result.Exit is not null)
                {
                    if (tier.Exit is not null && !ReferenceEquals(tier.Exit, result.Exit)) _retired.Add(tier.Exit);
                    tier.Exit = result.Exit;
                    tier.Faulted = false;
                    tier.Delay = _options.InitialProbeDelay;
                    tier.NextAttemptAt = null;
                    if (_activeTier < 0 || index < _activeTier)
                    {
                        ActivateLocked(result.Exit, index);
                        activated = true;
                        activatedTrial = tier.QualityTrial;
                    }
                    _lastCode = activated
                        ? (activatedTrial ? TierName(index) + "_quality_trial" : TierName(index) + "_recovered")
                        : TierName(index) + "_ready";
                }
                else
                {
                    tier.Faulted = result.Faulted;
                    tier.Delay = NextDelay(tier.Delay);
                    tier.NextAttemptAt = RetryAt(Now(), tier);
                    _lastCode = result.Code;
                }
                FinalizeStateLocked();
            }
            if (activated) await CloseTrackedDatagramFlowsAsync().ConfigureAwait(false);
            if (discard is not null) await SafeDisposeExitAsync(discard).ConfigureAwait(false);
            Emit(activated ? "switch_to_" + TierName(index) : "probe_failed", result.Kind,
                activated
                    ? (activatedTrial ? TierName(index) + "_quality_trial" : TierName(index) + "_recovered")
                    : result.Code);
            return activated;
        }
        finally
        {
            _attemptGate.Release();
        }
    }

    private async ValueTask RequestFailoverAsync(IClientHostDirectTcpExit expected, string code)
    {
        int lostTier = -1;
        int firstCandidate = 0;
        bool needAttempts = false;
        bool report = false;
        lock (_sync)
        {
            if (Volatile.Read(ref _closing) != 0) return;
            int index = -1;
            for (int candidate = 0; candidate < _tiers.Length; candidate++)
                if (ReferenceEquals(_tiers[candidate].Exit, expected)) { index = candidate; break; }
            if (_activeTier < 0)
            {
                // A concurrent supervisor tick can notice the dead carrier first and clear the active tier.
                // If no tier is active, join that transition by attempting any due lower tiers.
                needAttempts = true;
                firstCandidate = 0;
            }
            else if (index != _activeTier || !ReferenceEquals(_activeExit, expected))
            {
                return;
            }
            else
            {
                TierRuntime tier = _tiers[index];
                if (tier.Exit is not null) _retired.Add(tier.Exit);
                tier.Exit = null;
                tier.QualityTrial = false;
                _activeExit = null;
                _activeTier = -1;
                _failoverCount++;
                _lastCode = code;
                tier.NextAttemptAt = RetryAt(Now(), tier);
                _qualityMonitor?.Reset();
                for (int lower = index + 1; lower < _tiers.Length; lower++)
                    _tiers[lower].NextAttemptAt = Now();
                lostTier = index;
                firstCandidate = index + 1;
                needAttempts = true;
                report = true;
                FinalizeStateLocked();
            }
        }
        if (lostTier >= 0) await CloseTrackedDatagramFlowsAsync().ConfigureAwait(false);
        if (report) Emit("failover", expected.CarrierKind, code);
        if (!needAttempts) return;
        for (int index = firstCandidate; index < _tiers.Length; index++)
        {
            bool better;
            lock (_sync) better = _activeTier < 0 || index < _activeTier;
            if (!better) break;
            if (await AttemptTierAsync(index).ConfigureAwait(false)) break;
        }
    }

    /// <summary>Opens one flow on the currently active carrier with no transparent replay on failure.</summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        IClientHostDirectTcpExit? active = Volatile.Read(ref _activeExit);
        int tier = Volatile.Read(ref _activeTier);
        if (active is null || tier < 0 || State != ClientRuntimeState.Connected)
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
            if (active.State != ClientRuntimeState.Connected
                && exception.Failure is EntryFlowFailure.Unavailable or EntryFlowFailure.Timeout)
            {
                await RequestFailoverAsync(active, TierName(tier) + "_open_unavailable").ConfigureAwait(false);
            }
            throw;
        }
        catch (TimeoutException exception)
        {
            if (active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, TierName(tier) + "_open_timeout").ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The composite exit flow could not be established in time.", exception);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            if (active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, TierName(tier) + "_open_failed").ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The composite exit flow could not be established.", exception);
        }
    }

    /// <summary>
    /// UDP associations ride only the active carrier. When that carrier does not offer UDP, this fails closed
    /// as Unavailable. Switching the active carrier closes every UDP association opened through this composite.
    /// </summary>
    public async ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        IClientHostDirectTcpExit? active = Volatile.Read(ref _activeExit);
        int tier = Volatile.Read(ref _activeTier);
        if (active is null || tier < 0 || State != ClientRuntimeState.Connected
            || active is not IClientHostDirectUdpExit udp || !udp.IsUdpEnabled)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "UDP is not available on the active composite carrier.");
        try
        {
            IEntryUdpFlow opened = await udp.OpenUdpExitAsync(request, cancellationToken).ConfigureAwait(false);
            if (active.State != ClientRuntimeState.Connected || !ReferenceEquals(Volatile.Read(ref _activeExit), active) || !udp.IsUdpEnabled)
            {
                try { await opened.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The active composite carrier changed while opening the UDP association.");
            }
            var tracked = new TrackedUdpFlow(this, opened);
            lock (_sync) _udpFlows.Add(tracked);
            return tracked;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EntryFlowDispatchException)
        {
            if (active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, TierName(tier) + "_udp_unavailable").ConfigureAwait(false);
            throw;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            if (active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, TierName(tier) + "_udp_failed").ConfigureAwait(false);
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
                _activeTier = -1;
                _lastCode = "closed";
            }
            try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
            Task? supervisor = _maintenanceTask;
            if (supervisor is not null)
            {
                try { await supervisor.ConfigureAwait(false); } catch (Exception) { }
            }
            await CloseTrackedDatagramFlowsAsync().ConfigureAwait(false);
            List<IClientHostDirectTcpExit> toDispose = [];
            lock (_sync)
            {
                foreach (TierRuntime tier in _tiers)
                {
                    if (tier.Exit is not null) toDispose.Add(tier.Exit);
                    tier.Exit = null;
                }
                toDispose.AddRange(_retired);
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

    /// <summary>
    /// Opens an ICMP or ICMPv6 echo flow on the active carrier. Switching the active carrier closes every
    /// echo flow opened through this composite; existing flows are never migrated to another carrier.
    /// </summary>
    public async ValueTask<IEntryIcmpFlow> OpenIcmpExitAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        IClientHostDirectTcpExit? active = Volatile.Read(ref _activeExit);
        int tier = Volatile.Read(ref _activeTier);
        if (active is null || tier < 0 || State != ClientRuntimeState.Connected
            || active is not IClientHostDirectIcmpExit icmp || !icmp.IsIcmpEnabled)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "ICMP is not available on the active composite carrier.");
        try
        {
            IEntryIcmpFlow opened = await icmp.OpenIcmpExitAsync(request, cancellationToken).ConfigureAwait(false);
            if (active.State != ClientRuntimeState.Connected || !ReferenceEquals(Volatile.Read(ref _activeExit), active) || !icmp.IsIcmpEnabled)
            {
                try { await opened.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The active composite carrier changed while opening the ICMP flow.");
            }
            var tracked = new TrackedIcmpFlow(this, opened);
            lock (_sync) _icmpFlows.Add(tracked);
            return tracked;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (EntryFlowDispatchException)
        {
            if (active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, TierName(tier) + "_icmp_unavailable").ConfigureAwait(false);
            throw;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            if (active.State != ClientRuntimeState.Connected)
                await RequestFailoverAsync(active, TierName(tier) + "_icmp_failed").ConfigureAwait(false);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The composite ICMP flow could not be established.", exception);
        }
    }

    private async ValueTask CloseTrackedDatagramFlowsAsync()
    {
        List<TrackedUdpFlow> toClose;
        List<TrackedIcmpFlow> icmpToClose;
        lock (_sync)
        {
            toClose = [.. _udpFlows];
            _udpFlows.Clear();
            icmpToClose = [.. _icmpFlows];
            _icmpFlows.Clear();
        }
        foreach (TrackedUdpFlow flow in toClose)
        {
            try { await flow.CloseInnerAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        foreach (TrackedIcmpFlow flow in icmpToClose)
        {
            try { await flow.CloseInnerAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    /// <summary>Associates one native UDP flow with the active carrier so a carrier switch closes it.</summary>
    private sealed class TrackedUdpFlow : IEntryUdpFlow
    {
        private readonly ClientHostCompositeExit _owner;
        private readonly IEntryUdpFlow _inner;
        private int _closed;

        internal TrackedUdpFlow(ClientHostCompositeExit owner, IEntryUdpFlow inner)
        {
            _owner = owner;
            _inner = inner;
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
            => _inner.SendAsync(payload, cancellationToken);

        public ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
            => _inner.ReceiveAsync(cancellationToken);

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            lock (_owner._sync) _owner._udpFlows.Remove(this);
            try { await _inner.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }

        internal async ValueTask CloseInnerAsync()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            try { await _inner.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    /// <summary>Associates one ICMP echo flow with the active carrier so a carrier switch closes it.</summary>
    private sealed class TrackedIcmpFlow : IEntryIcmpFlow
    {
        private readonly ClientHostCompositeExit _owner;
        private readonly IEntryIcmpFlow _inner;
        private int _closed;

        internal TrackedIcmpFlow(ClientHostCompositeExit owner, IEntryIcmpFlow inner)
        {
            _owner = owner;
            _inner = inner;
        }

        public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
            => _inner.EchoAsync(payload, cancellationToken);

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            lock (_owner._sync) _owner._icmpFlows.Remove(this);
            try { await _inner.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }

        internal async ValueTask CloseInnerAsync()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            try { await _inner.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private string TierName(int index) => index == 0 ? "primary" : (index == _tiers.Length - 1 ? "fallback" : "secondary");

    private DateTimeOffset Now() => _options.TimeProvider.GetUtcNow();

    /// <summary>Next retry time respecting both carrier-availability backoff and any quality-recovery cooldown.</summary>
    private static DateTimeOffset RetryAt(DateTimeOffset now, TierRuntime tier)
        => now + (tier.QualityBackoff > tier.Delay ? tier.QualityBackoff : tier.Delay);

    private TimeSpan NextQualityBackoff(TimeSpan current)
    {
        ClientHostQualityPolicy policy = _options.Quality!;
        double ticks = current.Ticks * policy.CooldownBackoffMultiplier;
        if (double.IsNaN(ticks) || ticks >= policy.MaxCooldown.Ticks) return policy.MaxCooldown;
        return TimeSpan.FromTicks(Math.Max(1, (long)ticks));
    }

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
