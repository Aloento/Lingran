using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.Session;

/// <summary>
/// Client-side lifecycle around <see cref="Ts1Session"/>. It selects only registered, healthy carrier
/// factories, authenticates before connecting, and replaces a session only after carrier loss or a sustained
/// lack of progress. A replacement is always a new TS1 session: no flow state, sequence numbers or
/// unacknowledged data are carried across the carrier boundary.
/// </summary>
public sealed class Ts1SessionRuntime : IAsyncDisposable
{
    private readonly Dictionary<Ts1CarrierKind, ITs1CarrierFactory> _factories;
    private readonly ITs1AuthenticationGate _authenticationGate;
    private readonly Ts1SessionRuntimeOptions _options;
    private readonly Ts1SessionOptions _sessionOptions;
    private readonly ITs1Clock _clock;
    private readonly bool _allowUnverifiedCarrierTest;
    private readonly SemaphoreSlim _mutex = new(1, 1);
    private readonly Queue<long> _switchTimes = new();

    private Ts1RuntimeStatus _status;
    private Ts1Session? _current;
    private bool _started;
    private bool _everConnected;
    private long _generation;
    private int _attemptCounter;
    private long _connectedAtMs = -1;
    private long _lastProgressAtMs;
    private long _lastProgressSequence = -1;
    private bool _noProgressClockActive;
    private int _failedConnectRounds;
    private int _backoffLevel;
    private long? _nextAttemptAtMs;
    private Ts1SwitchReason? _pendingReason;
    private Ts1CarrierKind? _pendingFromCarrier;
    private bool _switchRecordedForLoss;
    private CancellationTokenSource? _tickerCts;
    private Task? _tickerTask;
    private int _disposeStarted;
    private int _disposed;

    public Ts1SessionRuntime(
        IEnumerable<ITs1CarrierFactory> factories,
        ITs1AuthenticationGate authenticationGate,
        Ts1SessionRuntimeOptions? options = null,
        ITs1Clock? clock = null)
        : this(factories, authenticationGate, options, clock, allowUnverifiedCarrierTest: false)
    {
    }

    /// <summary>Test-only runtime construction; the extra flag is internal and not options-driven.</summary>
    internal Ts1SessionRuntime(
        IEnumerable<ITs1CarrierFactory> factories,
        ITs1AuthenticationGate authenticationGate,
        Ts1SessionRuntimeOptions? options,
        ITs1Clock? clock,
        bool allowUnverifiedCarrierTest)
    {
        ArgumentNullException.ThrowIfNull(factories);
        ArgumentNullException.ThrowIfNull(authenticationGate);

        var map = new Dictionary<Ts1CarrierKind, ITs1CarrierFactory>();
        foreach (ITs1CarrierFactory factory in factories)
        {
            ArgumentNullException.ThrowIfNull(factory);
            if (factory.Kind is not (Ts1CarrierKind.QuicHttp3 or Ts1CarrierKind.T1TlsHttp2 or Ts1CarrierKind.QuicNative))
            {
                throw new ArgumentException("Unknown TS1 carrier kind.", nameof(factories));
            }
            if (!map.TryAdd(factory.Kind, factory))
            {
                throw new ArgumentException($"Duplicate carrier factory for {factory.Kind}.", nameof(factories));
            }
        }

        _factories = map;
        _authenticationGate = authenticationGate;
        _options = options ?? new Ts1SessionRuntimeOptions();
        _sessionOptions = _options.SessionOptions with { IsInitiator = true };
        _clock = clock ?? new StopwatchClock();
        _allowUnverifiedCarrierTest = allowUnverifiedCarrierTest;

        if (_options.PreferredCarrier is { } preferred &&
            preferred is not (Ts1CarrierKind.QuicHttp3 or Ts1CarrierKind.T1TlsHttp2 or Ts1CarrierKind.QuicNative))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Unknown preferred TS1 carrier.");
        }
        if (_options.TickIntervalMs < 0) throw new ArgumentOutOfRangeException(nameof(options), "TickIntervalMs must not be negative.");
        if (_options.NoProgressTimeoutMs <= 0) throw new ArgumentOutOfRangeException(nameof(options), "NoProgressTimeoutMs must be positive.");
        if (_options.SwitchWindowMs <= 0) throw new ArgumentOutOfRangeException(nameof(options), "SwitchWindowMs must be positive.");
        if (_options.MaxSwitchesPerWindow <= 0) throw new ArgumentOutOfRangeException(nameof(options), "MaxSwitchesPerWindow must be positive.");
        if (_options.MaxConnectRounds <= 0) throw new ArgumentOutOfRangeException(nameof(options), "MaxConnectRounds must be positive.");
        if (_options.InitialBackoffMs <= 0) throw new ArgumentOutOfRangeException(nameof(options), "InitialBackoffMs must be positive.");
        if (_options.MaxBackoffMs < _options.InitialBackoffMs) throw new ArgumentOutOfRangeException(nameof(options), "MaxBackoffMs must not be lower than InitialBackoffMs.");
        if (_options.StableConnectionMs < 0) throw new ArgumentOutOfRangeException(nameof(options), "StableConnectionMs must not be negative.");
        if (_options.ConnectTimeoutMs <= 0) throw new ArgumentOutOfRangeException(nameof(options), "ConnectTimeoutMs must be positive.");

        _status = new Ts1RuntimeStatus { State = Ts1RuntimeState.Idle };
    }

    /// <summary>Current connection state and the most recent real carrier switch.</summary>
    public Ts1RuntimeStatus Status => Volatile.Read(ref _status);

    /// <summary>The live session, or null while connecting, reconnecting, unavailable or closed.</summary>
    public Ts1Session? CurrentSession => Volatile.Read(ref _current);

    /// <summary>Starts the runtime. Initial connection failures are reported through <see cref="Status"/>.</summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (_started) throw new InvalidOperationException("The TS1 session runtime has already been started.");
            if (_status.State == Ts1RuntimeState.Closed)
            {
                throw new InvalidOperationException("The TS1 session runtime is closed and cannot be started.");
            }
            _started = true;
            StartTickerLocked();
            await AttemptRoundLockedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _mutex.Release();
        }
    }

    /// <summary>Advances the session, retries due recovery and checks the no-progress threshold.</summary>
    public async Task PulseAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (!_started) return;
            Ts1RuntimeState state = _status.State;
            if (state is Ts1RuntimeState.Idle or Ts1RuntimeState.Closed or Ts1RuntimeState.Faulted) return;

            long now = _clock.NowMs;
            if (PruneSwitchTimes(now))
            {
                _status = _status with { SwitchesInWindow = _switchTimes.Count };
            }

            Ts1Session? session = _current;
            if (session is null)
            {
                if (state == Ts1RuntimeState.Unavailable && _nextAttemptAtMs is { } retryAt && now >= retryAt)
                {
                    await AttemptRoundLockedAsync(cancellationToken).ConfigureAwait(false);
                }
                return;
            }

            await session.PulseAsync(cancellationToken).ConfigureAwait(false);
            Ts1SessionStatus snapshot = session.Status;
            if (snapshot.IsClosed)
            {
                await HandleClosedLockedAsync(session, snapshot, cancellationToken).ConfigureAwait(false);
                return;
            }

            if (snapshot.ProgressSequence != _lastProgressSequence)
            {
                _lastProgressSequence = snapshot.ProgressSequence;
                _lastProgressAtMs = now;
            }

            // Progress can be blocked by peer credit or by this side having nothing queued. Both are
            // legitimate idle behaviour, so the sustained no-progress clock only runs with outstanding
            // send work and enough allowance for at least one whole carrier packet. Unacknowledged
            // reliable data is already in flight even while HasOutboundBacklog is false between RTOs.
            bool hasSendWork = snapshot.HasOutboundBacklog || snapshot.PendingSendBytes > 0 || snapshot.PendingSendUnits > 0;
            bool eligible = hasSendWork && snapshot.TxAllowanceBytes >= snapshot.Mps;
            if (!eligible)
            {
                _lastProgressAtMs = now;
                _noProgressClockActive = false;
            }
            else if (!_noProgressClockActive)
            {
                // Time spent idle or waiting for quota is not no-progress time. With a manual pulse cadence
                // the runtime may first observe new send work long after it was queued, so start a full
                // observation window now instead of charging that unseen interval to the session.
                _noProgressClockActive = true;
                _lastProgressAtMs = now;
            }

            if (now - _connectedAtMs >= _options.StableConnectionMs && _backoffLevel > 0)
            {
                _backoffLevel = 0;
            }

            if (eligible && _noProgressClockActive && now - _lastProgressAtMs >= _options.NoProgressTimeoutMs)
            {
                await ReplaceAfterNoProgressLockedAsync(session, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _mutex.Release();
        }
    }

    /// <summary>Explicitly retries an unavailable runtime and resets the failure/switch budget.</summary>
    public async Task<bool> RetryNowAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (_status.State != Ts1RuntimeState.Unavailable) return false;
            _failedConnectRounds = 0;
            _backoffLevel = 0;
            _switchTimes.Clear();
            _switchRecordedForLoss = false;
            _nextAttemptAtMs = null;
            return await AttemptRoundLockedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _mutex.Release();
        }
    }

    /// <summary>Gracefully closes the live session and stops all recovery. Never reconnects afterwards.</summary>
    public async Task CloseAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        // Once shutdown starts it completes even if the caller later cancels: closing the ticker's
        // token releases any pulse currently holding the mutex, and terminal state needs no retry.
        CancelTickerLocked();
        await _mutex.WaitAsync().ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            await CloseInsideLockAsync(CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _mutex.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeStarted, 1) != 0) return;
        Volatile.Write(ref _disposed, 1);
        CancelTickerLocked();
        await _mutex.WaitAsync().ConfigureAwait(false);
        try
        {
            await CloseInsideLockAsync(CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _mutex.Release();
        }

        Task? ticker = _tickerTask;
        _tickerTask = null;
        if (ticker is not null)
        {
            try { await ticker.ConfigureAwait(false); } catch { }
        }
        _tickerCts?.Dispose();
        _tickerCts = null;
    }

    public Task<Ts1Flow> OpenReliableBytesAsync(
        byte? priority = null, uint? flowId = null, FlowReceiveParameters? receiveParameters = null,
        CancellationToken cancellationToken = default) =>
        RequireCurrent().OpenReliableBytesAsync(priority, flowId, receiveParameters, cancellationToken);

    public Task<Ts1Flow> OpenReliableIpPacketsAsync(
        byte? priority = null, uint? flowId = null, FlowReceiveParameters? receiveParameters = null,
        CancellationToken cancellationToken = default) =>
        RequireCurrent().OpenReliableIpPacketsAsync(priority, flowId, receiveParameters, cancellationToken);

    public Task<Ts1Flow> OpenUnreliableMessagesAsync(
        byte? priority = null, uint? flowId = null, FlowReceiveParameters? receiveParameters = null,
        CancellationToken cancellationToken = default) =>
        RequireCurrent().OpenUnreliableMessagesAsync(priority, flowId, receiveParameters, cancellationToken);

    public Task<Ts1Flow> AcceptFlowAsync(
        uint flowId, FlowReceiveParameters? receiveParameters = null, byte? priorityGranted = null,
        CancellationToken cancellationToken = default) =>
        RequireCurrent().AcceptFlowAsync(flowId, receiveParameters, priorityGranted, cancellationToken);

    public Task RefuseFlowAsync(
        uint flowId, Ts1ErrorCode reason = Ts1ErrorCode.Refused, CancellationToken cancellationToken = default) =>
        RequireCurrent().RefuseFlowAsync(flowId, reason, cancellationToken);

    private Ts1Session RequireCurrent()
    {
        ThrowIfDisposed();
        return Volatile.Read(ref _current) ?? throw new Ts1SessionException(
            Ts1SessionErrorKind.InvalidState,
            $"No TS1 session is connected (state: {Status.State}).");
    }

    private async Task CloseInsideLockAsync(CancellationToken cancellationToken)
    {
        if (_status.State == Ts1RuntimeState.Closed) return;
        Ts1Session? session = _current;
        _current = null;
        _nextAttemptAtMs = null;
        _pendingReason = null;
        _pendingFromCarrier = null;
        _switchRecordedForLoss = false;
        _status = _status with
        {
            State = Ts1RuntimeState.Closed,
            CurrentCarrier = null,
            ActiveSessionId = null,
            ConnectedSinceMs = null,
            NextRetryAtMs = null,
        };
        CancelTickerLocked();

        if (session is not null)
        {
            try { await session.CloseAsync(cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
            catch { }
            try { await session.DisposeAsync().ConfigureAwait(false); } catch { }
        }
    }

    private async Task HandleClosedLockedAsync(Ts1Session session, Ts1SessionStatus snapshot, CancellationToken cancellationToken)
    {
        _current = null;
        Ts1CarrierKind oldKind = session.CarrierKind;
        bool fatal = false;
        Ts1SwitchReason reason;
        string message;

        Ts1CarrierClosure? closure = snapshot.CarrierClosure;
        ushort? closeCode = snapshot.CloseCode;
        bool fatalCode = closeCode is ushort code && IsFatalSessionCode(code);
        bool fatalClosure = closure is { Reason: Ts1CarrierCloseReason.AuthenticationFailed or Ts1CarrierCloseReason.ProtocolError };
        fatal = fatalCode || fatalClosure;
        if (closeCode is ushort sessionCode && sessionCode != (ushort)Ts1ErrorCode.CarrierLost)
        {
            // A protocol or policy close stays fatal even if the carrier also reports a generic closure
            // right after delivering the terminal record. The TS1 terminal record is the explicit cause.
            reason = sessionCode == (ushort)Ts1ErrorCode.SessionTimeout
                ? Ts1SwitchReason.CarrierTimedOut
                : Ts1SwitchReason.SessionClosed;
            message = $"The TS1 session closed with code 0x{sessionCode:X4}.";
        }
        else if (closure is { } carrierClosure)
        {
            reason = carrierClosure.Reason == Ts1CarrierCloseReason.TimedOut
                ? Ts1SwitchReason.CarrierTimedOut
                : Ts1SwitchReason.CarrierClosed;
            message = $"The carrier connection closed: {carrierClosure.Reason}.";
        }
        else if (closeCode is not null)
        {
            // CarrierLost without an accompanying carrier closure is still an unavailable carrier.
            reason = Ts1SwitchReason.CarrierClosed;
            message = "The TS1 carrier was lost.";
        }
        else
        {
            reason = Ts1SwitchReason.SessionClosed;
            message = "The TS1 session closed.";
        }

        _pendingFromCarrier = oldKind;
        _pendingReason = reason;
        _switchRecordedForLoss = false;
        _failedConnectRounds = 0;
        _nextAttemptAtMs = null;
        _status = _status with
        {
            State = Ts1RuntimeState.Reconnecting,
            CurrentCarrier = null,
            ActiveSessionId = null,
            ConnectedSinceMs = null,
            NextRetryAtMs = null,
            LastCarrierCloseReason = snapshot.CarrierClosure?.Reason,
            LastError = message,
        };

        try { await session.DisposeAsync().ConfigureAwait(false); } catch { }
        if (fatal)
        {
            await FaultLockedAsync(message).ConfigureAwait(false);
            return;
        }

        await AttemptRoundLockedAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task ReplaceAfterNoProgressLockedAsync(Ts1Session session, CancellationToken cancellationToken)
    {
        _current = null;
        Ts1CarrierKind oldKind = session.CarrierKind;
        try { await session.TerminateByPolicyAsync().ConfigureAwait(false); } catch { }
        _pendingFromCarrier = oldKind;
        _pendingReason = Ts1SwitchReason.NoProgress;
        _switchRecordedForLoss = false;
        _failedConnectRounds = 0;
        _nextAttemptAtMs = null;
        _status = _status with
        {
            State = Ts1RuntimeState.Reconnecting,
            CurrentCarrier = null,
            ActiveSessionId = null,
            ConnectedSinceMs = null,
            NextRetryAtMs = null,
            LastError = "The TS1 session was replaced after sustained lack of forward progress.",
        };
        try { await session.DisposeAsync().ConfigureAwait(false); } catch { }
        await AttemptRoundLockedAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<bool> AttemptRoundLockedAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await AttemptRoundCoreLockedAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The attempt may already have recorded a replacement. Keep that state and make the
            // retry immediately due instead of leaving Reconnecting with no scheduled wake-up.
            MarkCallerCancellation();
            throw;
        }
    }

    private async Task<bool> AttemptRoundCoreLockedAsync(CancellationToken cancellationToken)
    {
        long now = _clock.NowMs;
        if (PruneSwitchTimes(now))
        {
            _status = _status with { SwitchesInWindow = _switchTimes.Count };
        }

        bool replacement = _pendingReason.HasValue;
        if (replacement && !_switchRecordedForLoss)
        {
            if (_switchTimes.Count >= _options.MaxSwitchesPerWindow)
            {
                _status = _status with
                {
                    State = Ts1RuntimeState.Unavailable,
                    CurrentCarrier = null,
                    ActiveSessionId = null,
                    ConnectedSinceMs = null,
                    NextRetryAtMs = null,
                    SwitchesInWindow = _switchTimes.Count,
                    LastError = $"Carrier replacement budget is exhausted: at most {_options.MaxSwitchesPerWindow} switches per {_options.SwitchWindowMs} ms.",
                };
                return false;
            }
            _switchTimes.Enqueue(now);
            _switchRecordedForLoss = true;
        }

        _nextAttemptAtMs = null;
        _status = _status with
        {
            State = _everConnected ? Ts1RuntimeState.Reconnecting : Ts1RuntimeState.Connecting,
            CurrentCarrier = null,
            ActiveSessionId = null,
            ConnectedSinceMs = null,
            NextRetryAtMs = null,
            SwitchesInWindow = _switchTimes.Count,
        };

        bool anyRegistered = false;
        string? lastError = null;
        foreach (Ts1CarrierKind kind in CandidateOrder())
        {
            if (!_factories.TryGetValue(kind, out ITs1CarrierFactory? factory)) continue;
            anyRegistered = true;

            bool healthy;
            try
            {
                healthy = await factory.IsHealthyAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _status = _status with { LastFailedCarrier = kind };
                lastError = $"{kind} health check failed: {ex.Message}";
                continue;
            }
            if (!healthy)
            {
                _status = _status with { LastFailedCarrier = kind };
                lastError ??= $"{kind} is not healthy.";
                continue;
            }

            int attempt = ++_attemptCounter;
            try
            {
                await _authenticationGate.AuthorizeAsync(
                    new Ts1AuthenticationContext(kind, _generation + 1, attempt),
                    cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                await FaultLockedAsync($"Carrier authentication was rejected for {kind}: {ex.Message}").ConfigureAwait(false);
                return false;
            }

            ITs1CarrierConnection? connection;
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(_options.ConnectTimeoutMs);
                connection = await factory.ConnectAsync(
                    new Ts1CarrierConnectContext(_generation + 1, attempt), timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Ts1CarrierConnectException ex) when (ex.IsFatal)
            {
                await FaultLockedAsync($"Carrier {kind} refused the connection: {ex.Message}").ConfigureAwait(false);
                return false;
            }
            catch (Ts1CarrierConnectException ex)
            {
                lastError = $"{kind}: {ex.Message}";
                _status = _status with { LastFailedCarrier = kind };
                continue;
            }
            catch (Exception ex)
            {
                lastError = $"{kind} connection failed: {ex.Message}";
                _status = _status with { LastFailedCarrier = kind };
                continue;
            }

            if (connection is null)
            {
                lastError = $"{kind} returned no carrier connection.";
                _status = _status with { LastFailedCarrier = kind };
                continue;
            }
            if (connection.Kind != kind)
            {
                await DisposeConnectionAsync(connection).ConfigureAwait(false);
                await FaultLockedAsync($"{kind} returned a {connection.Kind} connection.").ConfigureAwait(false);
                return false;
            }
            if (!Ts1CarrierSecurityPolicy.IsAllowed(connection.Security, _allowUnverifiedCarrierTest))
            {
                await DisposeConnectionAsync(connection).ConfigureAwait(false);
                await FaultLockedAsync($"Carrier {kind} did not prove authenticated TLS 1.3 without 0-RTT.").ConfigureAwait(false);
                return false;
            }

            Ts1Session session;
            try
            {
                session = new Ts1Session(connection, _sessionOptions, _clock, _options.TickIntervalMs, _allowUnverifiedCarrierTest);
            }
            catch (Exception ex)
            {
                await DisposeConnectionAsync(connection).ConfigureAwait(false);
                await FaultLockedAsync($"{kind} connection was rejected: {ex.Message}").ConfigureAwait(false);
                return false;
            }

            long successNow = _clock.NowMs;
            _current = session;
            _generation++;
            _everConnected = true;
            _connectedAtMs = successNow;
            _lastProgressAtMs = successNow;
            _noProgressClockActive = false;
            _lastProgressSequence = session.Status.ProgressSequence;
            _failedConnectRounds = 0;
            _nextAttemptAtMs = null;
            _switchRecordedForLoss = false;
            Ts1SwitchReason? reason = _pendingReason;
            Ts1CarrierKind? previous = _pendingFromCarrier;
            _pendingReason = null;
            _pendingFromCarrier = null;

            Ts1RuntimeStatus connectedStatus = _status with
            {
                State = Ts1RuntimeState.Connected,
                CurrentCarrier = kind,
                ActiveSessionId = session.SessionId,
                Generation = _generation,
                LastError = null,
                NextRetryAtMs = null,
                FailedConnectRounds = 0,
                ConnectedSinceMs = successNow,
                SwitchesInWindow = _switchTimes.Count,
            };
            if (reason is { } reconnectReason)
            {
                connectedStatus = connectedStatus with
                {
                    LastReconnectReason = reconnectReason,
                    LastReconnectAtMs = successNow,
                };
                if (previous is { } oldKind && oldKind != kind)
                {
                    connectedStatus = connectedStatus with
                    {
                        PreviousCarrier = oldKind,
                        LastSwitchReason = reconnectReason,
                        LastSwitchAtMs = successNow,
                    };
                }
            }
            // Publish the connected generation and its reconnect metadata together. Readers such as
            // status monitors and hosting tests otherwise observe Connected before the reason arrives.
            _status = connectedStatus;
            return true;
        }

        _failedConnectRounds++;
        string failureMessage = !anyRegistered
            ? "No registered carrier is available for the requested selection."
            : lastError ?? "No healthy carrier is available.";
        bool exhausted = !anyRegistered || _failedConnectRounds >= _options.MaxConnectRounds;
        if (exhausted)
        {
            _nextAttemptAtMs = null;
            _status = _status with
            {
                State = Ts1RuntimeState.Unavailable,
                CurrentCarrier = null,
                ActiveSessionId = null,
                ConnectedSinceMs = null,
                NextRetryAtMs = null,
                FailedConnectRounds = _failedConnectRounds,
                SwitchesInWindow = _switchTimes.Count,
                LastError = anyRegistered ? $"{failureMessage} Retry budget is exhausted." : failureMessage,
            };
            return false;
        }

        _backoffLevel++;
        long retryAt = _clock.NowMs + BackoffDelay(_backoffLevel);
        _nextAttemptAtMs = retryAt;
        _status = _status with
        {
            State = Ts1RuntimeState.Unavailable,
            CurrentCarrier = null,
            ActiveSessionId = null,
            ConnectedSinceMs = null,
            NextRetryAtMs = retryAt,
            FailedConnectRounds = _failedConnectRounds,
            SwitchesInWindow = _switchTimes.Count,
            LastError = failureMessage,
        };
        return false;
    }

    private IEnumerable<Ts1CarrierKind> CandidateOrder()
    {
        if (_options.PreferredCarrier is { } preferred)
        {
            yield return preferred;
            yield break;
        }

        if (_pendingFromCarrier == Ts1CarrierKind.QuicHttp3)
        {
            yield return Ts1CarrierKind.T1TlsHttp2;
            yield return Ts1CarrierKind.QuicHttp3;
        }
        else
        {
            yield return Ts1CarrierKind.QuicHttp3;
            yield return Ts1CarrierKind.T1TlsHttp2;
        }
    }

    private long BackoffDelay(int level)
    {
        long delay = _options.InitialBackoffMs;
        for (int i = 1; i < level && delay < _options.MaxBackoffMs; i++)
        {
            delay = delay > _options.MaxBackoffMs / 2 ? _options.MaxBackoffMs : delay * 2;
        }
        return Math.Min(delay, _options.MaxBackoffMs);
    }

    private bool PruneSwitchTimes(long now)
    {
        bool changed = false;
        while (_switchTimes.Count > 0 && now - _switchTimes.Peek() >= _options.SwitchWindowMs)
        {
            _switchTimes.Dequeue();
            changed = true;
        }
        return changed;
    }

    private async Task FaultLockedAsync(string message)
    {
        _nextAttemptAtMs = null;
        _pendingReason = null;
        _pendingFromCarrier = null;
        _switchRecordedForLoss = false;
        _status = _status with
        {
            State = Ts1RuntimeState.Faulted,
            CurrentCarrier = null,
            ActiveSessionId = null,
            ConnectedSinceMs = null,
            NextRetryAtMs = null,
            LastError = message,
        };
        CancelTickerLocked();
        Ts1Session? session = _current;
        _current = null;
        if (session is not null)
        {
            try { await session.DisposeAsync().ConfigureAwait(false); } catch { }
        }
    }

    private static async ValueTask DisposeConnectionAsync(ITs1CarrierConnection connection)
    {
        try { connection.Abort(); } catch { }
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch { }
    }

    private static bool IsFatalSessionCode(ushort code) =>
        code is (ushort)Ts1ErrorCode.UnsupportedVersion
            or (ushort)Ts1ErrorCode.ProtocolError
            or (ushort)Ts1ErrorCode.TooManyRecords
            or (ushort)Ts1ErrorCode.Policy;

    private void StartTickerLocked()
    {
        if (_options.TickIntervalMs == 0) return;
        var cts = new CancellationTokenSource();
        _tickerCts = cts;
        _tickerTask = Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(_options.TickIntervalMs));
            try
            {
                while (await timer.WaitForNextTickAsync(cts.Token).ConfigureAwait(false))
                {
                    try
                    {
                        await PulseAsync(cts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cts.IsCancellationRequested)
                    {
                        break;
                    }
                    catch
                    {
                    }
                }
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested)
            {
            }
        });
    }

    private void CancelTickerLocked()
    {
        try { _tickerCts?.Cancel(); } catch (ObjectDisposedException) { }
    }

    private void MarkCallerCancellation()
    {
        _nextAttemptAtMs = _clock.NowMs;
        _status = _status with
        {
            State = Ts1RuntimeState.Unavailable,
            CurrentCarrier = null,
            ActiveSessionId = null,
            ConnectedSinceMs = null,
            NextRetryAtMs = _nextAttemptAtMs,
            LastError = "The carrier connection attempt was canceled.",
        };
    }

    private void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(Ts1SessionRuntime));
    }
}
