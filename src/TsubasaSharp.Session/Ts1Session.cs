using System.Buffers;
using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.Session;

/// <summary>
/// Serializes every <see cref="FabricSession"/> operation on one actor loop, feeds it packets from an
/// <see cref="ITs1CarrierConnection"/>, and exposes transport-independent flow handles to callers.
/// A session is bound to exactly one carrier context. It never migrates or replays state.
/// </summary>
public sealed class Ts1Session : IAsyncDisposable
{
    private static long s_nextSessionId;
    private static readonly string[] ProgressCounterNames =
    [
        "units_acked", "units_credited", "bytes_credited", "units_delivered", "bytes_delivered",
        "repaired_units_recovered", "reports_applied", "flows_established", "flows_accepted",
    ];
    // At most this many consecutive inbound packets share one Tick/Pump/Refresh cycle.
    private const int PacketBatchLimit = 64;

    private readonly long _sessionId;
    private readonly ITs1Clock _clock;
    private readonly ITs1CarrierConnection _connection;
    private readonly CarrierAdapter _adapter;
    private readonly FabricSession _fabric;
    private readonly Channel<ActorWork> _inbox;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Dictionary<uint, Ts1Flow> _flows = new();
    private readonly int _tickIntervalMs;
    private long _lastTickAtMs;
    private bool _hasTicked;
    private long _tickCount;
    private Task? _loopTask;
    private Task? _timerTask;
    private Ts1SessionStatus _status = null!;
    private uint[] _pendingAcceptIds = [];
    private Ts1PendingFlow[] _pendingAcceptFlows = [];
    private long _progressSequence;
    private bool _closedByCarrier;
    private bool _closedLocally;
    private Ts1CarrierClosure? _carrierClosure;
    private int _disposed;
    private int _allowanceWaiterArmed;
    private Task? _allowanceWaiterTask;
    private int _inboundBatchCount;
    private int _maxInboundBatchSize;

    /// <summary>Binds a client (or independently accepted responder) to one authenticated carrier connection.</summary>
    public Ts1Session(
        ITs1CarrierConnection connection,
        Ts1SessionOptions? options = null,
        ITs1Clock? clock = null,
        int tickIntervalMs = 25)
        : this(connection, options, clock, tickIntervalMs, allowUnverifiedCarrierTest: false)
    {
    }

    /// <summary>Test-only overload. The flag is internal and never part of configuration or production entry points.</summary>
    internal Ts1Session(
        ITs1CarrierConnection connection,
        Ts1SessionOptions? options,
        ITs1Clock? clock,
        int tickIntervalMs,
        bool allowUnverifiedCarrierTest)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (tickIntervalMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(tickIntervalMs));
        }

        if (!Ts1CarrierSecurityPolicy.IsAllowed(connection.Security, allowUnverifiedCarrierTest))
        {
            throw new Ts1SessionException(
                Ts1SessionErrorKind.SecurityPolicy,
                "The carrier connection does not prove authenticated TLS 1.3 without 0-RTT.");
        }

        _connection = connection;
        _clock = clock ?? new StopwatchClock();
        _inbox = Channel.CreateUnbounded<ActorWork>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = false,
            AllowSynchronousContinuations = false,
        });
        _tickIntervalMs = tickIntervalMs;
        _sessionId = Interlocked.Increment(ref s_nextSessionId);
        _adapter = new CarrierAdapter(this, connection);
        _fabric = new FabricSession(_adapter, options, _clock);
        RefreshFromFabric();

        try
        {
            connection.Attach(_adapter);
            _loopTask = LoopAsync();
            if (_tickIntervalMs > 0)
            {
                _timerTask = TimerLoopAsync(TimeSpan.FromMilliseconds(_tickIntervalMs));
            }
        }
        catch
        {
            _lifetime.Cancel();
            _inbox.Writer.TryComplete();
            try
            {
                connection.Abort();
            }
            catch
            {
            }

            throw;
        }
    }

    public long SessionId => _sessionId;
    public Ts1CarrierKind CarrierKind => _connection.Kind;
    public Ts1SessionStatus Status => Volatile.Read(ref _status);
    public int Mps => _fabric.Mps;
    public bool IsClosed => Status.IsClosed;
    public IReadOnlyList<uint> PendingAcceptFlowIds => _pendingAcceptIds;
    /// <summary>Pending inbound flows together with their TS1 flow kind, for kind-aware exit admission.</summary>
    public IReadOnlyList<Ts1PendingFlow> PendingAcceptFlows => _pendingAcceptFlows;
    public IReadOnlyDictionary<string, long> GetCountersSnapshot() => _fabric.GetCountersSnapshot();
    public long GetCounter(string name) => _fabric.GetCounter(name);
    // Test-visible observation only; callers cannot rely on scheduler details as a public contract.
    internal int InboundBatchCount => Volatile.Read(ref _inboundBatchCount);
    internal int MaxInboundBatchSize => Volatile.Read(ref _maxInboundBatchSize);
    internal long TickCount => Volatile.Read(ref _tickCount);

    /// <summary>Opens a reliable byte flow. The returned handle completes once the peer accepts it.</summary>
    public Task<Ts1Flow> OpenReliableBytesAsync(
        byte? priority = null,
        uint? flowId = null,
        FlowReceiveParameters? receiveParameters = null,
        CancellationToken cancellationToken = default) =>
        PostAsync(() => Wrap(_fabric.OpenReliableBytes(priority, flowId, receiveParameters)), cancellationToken);

    public Task<Ts1Flow> OpenReliableIpPacketsAsync(
        byte? priority = null,
        uint? flowId = null,
        FlowReceiveParameters? receiveParameters = null,
        CancellationToken cancellationToken = default) =>
        PostAsync(() => Wrap(_fabric.OpenReliableIpPackets(priority, flowId, receiveParameters)), cancellationToken);

    public Task<Ts1Flow> OpenUnreliableMessagesAsync(
        byte? priority = null,
        uint? flowId = null,
        FlowReceiveParameters? receiveParameters = null,
        CancellationToken cancellationToken = default) =>
        PostAsync(() => Wrap(_fabric.OpenUnreliableMessages(priority, flowId, receiveParameters)), cancellationToken);

    public Task<Ts1Flow> AcceptFlowAsync(
        uint flowId,
        FlowReceiveParameters? receiveParameters = null,
        byte? priorityGranted = null,
        CancellationToken cancellationToken = default) =>
        PostAsync(() => Wrap(_fabric.AcceptFlow(flowId, receiveParameters, priorityGranted)), cancellationToken);

    public Task RefuseFlowAsync(
        uint flowId,
        Ts1ErrorCode reason = Ts1ErrorCode.Refused,
        CancellationToken cancellationToken = default) =>
        PostAsync(() => { _fabric.RefuseFlow(flowId, reason); return 0; }, cancellationToken);

    /// <summary>
    /// Atomically accepts a pending inbound flow only when it is still pending and has the expected TS1 kind.
    /// Returns <see langword="null"/> when another actor already accepted it, it closed, or its kind differs.
    /// This lets independent services share one session without one service consuming another service's flow.
    /// </summary>
    public Task<Ts1Flow?> TryAcceptFlowAsync(
        uint flowId,
        FlowKind expectedKind,
        FlowReceiveParameters? receiveParameters = null,
        byte? priorityGranted = null,
        CancellationToken cancellationToken = default) =>
        PostAsync(() =>
        {
            if (!Enum.IsDefined(expectedKind))
                throw new ArgumentOutOfRangeException(nameof(expectedKind));
            if (!_fabric.TryGetFlow(flowId, out Flow? candidate) || candidate is null ||
                candidate.State != FlowPhase.AcceptPending || candidate.Kind != expectedKind)
            {
                return null;
            }

            return Wrap(_fabric.AcceptFlow(flowId, receiveParameters, priorityGranted));
        }, cancellationToken);

    /// <summary>Runs timers, drains outbound work and pumps the bound carrier.</summary>
    public Task PulseAsync(CancellationToken cancellationToken = default) =>
        PostAsync(() => 0, cancellationToken, forceTick: true);

    /// <summary>Starts the graceful TS1 close (NO_ERROR) and pumps its terminal record.</summary>
    public Task CloseAsync(CancellationToken cancellationToken = default) => CloseAsync(Ts1ErrorCode.NoError, cancellationToken);

    public Task CloseAsync(Ts1ErrorCode reason, CancellationToken cancellationToken = default) =>
        PostAsync(() =>
        {
            if (!_fabric.IsClosed)
            {
                _closedLocally = true;
                _fabric.Close(reason);
            }

            return 0;
        }, cancellationToken);

    internal Task TerminateByPolicyAsync() =>
        PostAsync(() =>
        {
            if (!_fabric.IsClosed)
            {
                _closedByCarrier = true;
                _fabric.OnCarrierClosed(Ts1ErrorCode.CarrierLost);
            }

            return 0;
        }, CancellationToken.None);

    internal Task<int> WriteBytesAsync(Ts1Flow flow, ReadOnlyMemory<byte> data, CancellationToken cancellationToken) =>
        PostAsync(() =>
        {
            if (flow.State == FlowPhase.Closed)
            {
                throw flow.CreateClosedException();
            }

            return flow.RequireReliableBytes().Write(data.Span);
        }, cancellationToken, flow.CreateClosedException);

    internal Task<int> ReadBytesAsync(Ts1Flow flow, Memory<byte> buffer, CancellationToken cancellationToken) =>
        PostAsync(() => flow.RequireReliableBytes().Read(buffer.Span), cancellationToken, flow.CreateClosedException);

    internal Task<bool> TrySendPacketAsync(Ts1Flow flow, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken) =>
        PostAsync(() =>
        {
            if (flow.State == FlowPhase.Closed)
            {
                throw flow.CreateClosedException();
            }

            return flow.RequireReliableIpPackets().TrySendPacket(packet.Span);
        }, cancellationToken, flow.CreateClosedException);

    internal Task<byte[]?> ReceivePacketAsync(Ts1Flow flow, CancellationToken cancellationToken) =>
        PostAsync(() => flow.RequireReliableIpPackets().TryReceivePacket(out byte[]? packet) ? packet : null,
            cancellationToken, flow.CreateClosedException);

    internal Task<bool> TrySendMessageAsync(Ts1Flow flow, ReadOnlyMemory<byte> message, CancellationToken cancellationToken) =>
        PostAsync(() =>
        {
            if (flow.State == FlowPhase.Closed)
            {
                throw flow.CreateClosedException();
            }

            return flow.RequireUnreliableMessages().TrySendMessage(message.Span);
        }, cancellationToken, flow.CreateClosedException);

    internal Task<byte[]?> ReceiveMessageAsync(Ts1Flow flow, CancellationToken cancellationToken) =>
        PostAsync(() => flow.RequireUnreliableMessages().TryReceiveMessage(out byte[]? message) ? message : null,
            cancellationToken, flow.CreateClosedException);

    internal Task FinishFlowAsync(Ts1Flow flow, CancellationToken cancellationToken) =>
        PostAsync(() => { flow.Core.Finish(); return 0; }, cancellationToken, flow.CreateClosedException);

    internal Task ResetFlowAsync(Ts1Flow flow, Ts1ErrorCode reason, CancellationToken cancellationToken) =>
        PostAsync(() => { flow.Core.Reset(reason); return 0; }, cancellationToken, flow.CreateClosedException);

    /// <summary>
    /// Hard local teardown. Use CloseAsync first for a graceful TS1 close. Dispose aborts the carrier
    /// without sending a terminal record and publishes a closed local snapshot after its work stops.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _lifetime.Cancel();
        _inbox.Writer.TryComplete();
        try
        {
            _connection.Abort();
        }
        catch
        {
        }

        try
        {
            await _connection.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
        }

        if (_loopTask is not null)
        {
            try
            {
                await _loopTask.ConfigureAwait(false);
            }
            catch
            {
            }
        }

        if (_timerTask is not null)
        {
            try
            {
                await _timerTask.ConfigureAwait(false);
            }
            catch
            {
            }
        }

        Task? allowanceWaiter = Volatile.Read(ref _allowanceWaiterTask);
        if (allowanceWaiter is not null)
        {
            try
            {
                await allowanceWaiter.ConfigureAwait(false);
            }
            catch
            {
            }
        }

        FinalizeDisposedState();

        _lifetime.Dispose();
    }

    /// <summary>
    /// A hard dispose is still a terminal local close. Publish that fact after the actor has stopped,
    /// close any live flows and wake their waiters without putting a terminal record on the wire.
    /// </summary>
    private void FinalizeDisposedState()
    {
        if (!_fabric.IsClosed)
        {
            _closedLocally = true;
            _fabric.Close(Ts1ErrorCode.NoError);
        }

        RefreshFromFabric();
        _status = _status with
        {
            IsClosed = true,
            PendingSendBytes = 0,
            PendingSendUnits = 0,
            HasOutboundBacklog = false,
            PendingAcceptCount = 0,
            TxAllowanceBytes = 0,
        };
    }

    private Ts1Flow Wrap(Flow flow)
    {
        var wrapped = new Ts1Flow(this, flow);
        _flows[flow.FlowId] = wrapped;
        wrapped.Refresh();
        return wrapped;
    }

    private Task<T> PostAsync<T>(
        Func<T> operation,
        CancellationToken cancellationToken,
        Func<Ts1SessionException>? closedFailure = null,
        bool forceTick = false)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromCanceled<T>(cancellationToken);
        }

        var completion = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        var startGate = new object();
        bool canceledBeforeStart = false;
        bool operationStarted = false;
        CancellationTokenRegistration registration = default;
        if (cancellationToken.CanBeCanceled)
        {
            registration = cancellationToken.Register(() =>
            {
                lock (startGate)
                {
                    if (operationStarted)
                    {
                        return;
                    }

                    canceledBeforeStart = true;
                }

                completion.TrySetCanceled(cancellationToken);
            });
        }

        bool written = _inbox.Writer.TryWrite(ActorWork.FromAction(async () =>
        {
            lock (startGate)
            {
                if (!canceledBeforeStart && !cancellationToken.IsCancellationRequested)
                {
                    operationStarted = true;
                }
            }

            if (!operationStarted)
            {
                registration.Dispose();
                completion.TrySetCanceled(cancellationToken);
                return;
            }

            // The operation is now committed. Never wait on the caller token after this point:
            // a successful accept/refuse result must reach its owner even if the service later cancels.
            registration.Dispose();
            T value = default!;
            Exception? error = null;
            try
            {
                value = operation();
            }
            catch (Exception ex)
            {
                error = ex;
            }

            try
            {
                await DriveCoreAsync(forceTick).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                error ??= ex;
            }

            if (error is null)
            {
                completion.TrySetResult(value);
            }
            else if (error is OperationCanceledException canceled)
            {
                completion.TrySetCanceled(canceled.CancellationToken);
            }
            else
            {
                completion.TrySetException(TranslateException(error));
            }
        }));

        if (!written)
        {
            registration.Dispose();
            // Once the actor has stopped, a flow handle must keep its flow-level classification.
            completion.TrySetException(closedFailure?.Invoke() ?? CreateClosedException());
        }

        // Cancellation may win only before the actor starts the operation; after that its result is observed.
        return completion.Task;
    }

    private async Task DriveCoreAsync(bool forceTick = false)
    {
        try
        {
            // Tick walks and sorts the outstanding send window. An explicit pulse is allowed to do that
            // immediately; otherwise a positive timer interval bounds how often timer checks are due.
            // With no background timer (0), callers drive every tick deterministically as before.
            bool tickDue = forceTick || _tickIntervalMs == 0 || !_hasTicked;
            if (!tickDue)
            {
                long now = _clock.NowMs;
                tickDue = now < _lastTickAtMs || now - _lastTickAtMs >= _tickIntervalMs;
            }

            if (tickDue)
            {
                _hasTicked = true;
                _lastTickAtMs = _clock.NowMs;
                _fabric.Tick();
                Interlocked.Increment(ref _tickCount);
            }
            // While an allowance wait is armed, Pump would only repeat the same blocked check:
            // the previous Pump already built the pending packet and waits for the carrier wake.
            // Leave it queued; the wake drives the next Pump. This avoids no-op pumps after
            // inbound batches while the carrier has no allowance.
            // An explicit pulse is a caller's request to make progress now. The carrier may have
            // restored credit while the asynchronous wake continuation is still waiting to run:
            // Allowance was already signalled, but WatchAllowanceAsync has not cleared the arm.
            // Do not discard that explicit drive when live credit is sufficient for a full packet.
            // A background tick still skips the pump, and the pending wake rechecks credit later.
            if (Volatile.Read(ref _allowanceWaiterArmed) != 0 &&
                (!forceTick || _adapter.GetTxAllowanceBytes() < _fabric.Mps))
            {
                return;
            }
            await _fabric.PumpAsync(_lifetime.Token).ConfigureAwait(false);
        }
        finally
        {
            RefreshFromFabric();
        }
    }

    private void RefreshFromFabric()
    {
        IReadOnlyList<uint> pending = _fabric.PendingAcceptFlowIdsView;
        if (pending.Count == 0)
        {
            if (_pendingAcceptIds.Length != 0) _pendingAcceptIds = Array.Empty<uint>();
            if (_pendingAcceptFlows.Length != 0) _pendingAcceptFlows = Array.Empty<Ts1PendingFlow>();
        }
        else
        {
            bool changed = pending.Count != _pendingAcceptIds.Length;
            if (!changed)
            {
                for (int i = 0; i < pending.Count; i++)
                {
                    if (pending[i] != _pendingAcceptIds[i]) { changed = true; break; }
                }
            }

            if (changed)
            {
                _pendingAcceptIds = new uint[pending.Count];
                var pendingFlows = new Ts1PendingFlow[pending.Count];
                for (int i = 0; i < pending.Count; i++)
                {
                    uint pendingId = pending[i];
                    _pendingAcceptIds[i] = pendingId;
                    if (_fabric.TryGetFlow(pendingId, out Flow? found) && found is not null)
                        pendingFlows[i] = new Ts1PendingFlow(pendingId, found.Kind);
                }
                _pendingAcceptFlows = pendingFlows;
            }
        }

        foreach (Ts1Flow flow in _flows.Values)
        {
            flow.Refresh();
        }

        while (_fabric.TryDequeueClosedFlow(out Ts1FlowClosedInfo closed))
        {
            if (_flows.Remove(closed.FlowId, out Ts1Flow? flow))
            {
                flow.Refresh();
            }
        }

        _progressSequence = _fabric.GetCounterSum(ProgressCounterNames);
        int allowance = 0;
        try
        {
            allowance = Math.Max(0, _connection.GetTxAllowanceBytes());
        }
        catch
        {
        }

        _status = new Ts1SessionStatus
        {
            SessionId = _sessionId,
            CarrierKind = _connection.Kind,
            Mps = _fabric.Mps,
            IsClosed = _fabric.IsClosed,
            ClosedByPeer = _fabric.ClosedByPeer,
            ClosedByCarrier = _closedByCarrier,
            ClosedLocally = _closedLocally,
            CloseCode = _fabric.CloseReason,
            CarrierClosure = _carrierClosure,
            PendingSendBytes = _fabric.PendingSendBytes,
            PendingSendUnits = _fabric.PendingSendUnits,
            HasOutboundBacklog = _fabric.HasOutboundBacklog,
            PendingAcceptCount = _pendingAcceptIds.Length,
            TxAllowanceBytes = allowance,
            ProgressSequence = _progressSequence,
        };
    }

    private Ts1SessionException TranslateException(Exception exception)
    {
        if (exception is Ts1SessionException typed)
        {
            return typed;
        }

        if (exception is Ts1ProtocolException protocol)
        {
            if (protocol.FlowId is uint flowId)
            {
                return Ts1SessionException.ForFlowClose(flowId, (ushort)protocol.Code, byPeer: true);
            }

            return new Ts1SessionException(
                Ts1SessionException.ClassifyCode((ushort)protocol.Code),
                protocol.Message,
                ts1Code: (ushort)protocol.Code,
                innerException: protocol);
        }

        if (exception is InvalidOperationException invalid &&
            invalid.Message.Contains("session is closed", StringComparison.OrdinalIgnoreCase))
        {
            return CreateClosedException();
        }

        if (exception is InvalidOperationException or KeyNotFoundException)
        {
            return new Ts1SessionException(
                Ts1SessionErrorKind.InvalidState, exception.Message, innerException: exception);
        }

        if (exception is ArgumentException)
        {
            return new Ts1SessionException(
                Ts1SessionErrorKind.InvalidArgument, exception.Message, innerException: exception);
        }

        return new Ts1SessionException(
            Ts1SessionErrorKind.GeneralError, exception.Message, innerException: exception);
    }

    private Ts1SessionException CreateClosedException()
    {
        Ts1SessionStatus status = Status;
        if (status.CloseCode is ushort code)
        {
            return Ts1SessionException.ForSessionClose(code, status.ClosedByPeer);
        }

        return new Ts1SessionException(Ts1SessionErrorKind.Closed, "The TS1 session is closed.");
    }

    private void OnPacketObserved(ReadOnlyMemory<byte> packet)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        int length = packet.Length;
        byte[] copy = ArrayPool<byte>.Shared.Rent(length);
        packet.Span.CopyTo(copy.AsSpan(0, length));
        if (!_inbox.Writer.TryWrite(ActorWork.FromPacket(copy, length)))
        {
            ArrayPool<byte>.Shared.Return(copy);
        }
    }

    private void OnClosedObserved(Ts1CarrierClosure closure)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _inbox.Writer.TryWrite(ActorWork.FromAction(async () =>
        {
            if (Volatile.Read(ref _disposed) != 0 || _carrierClosure is not null)
            {
                return;
            }

            _carrierClosure = closure;
            if (!_fabric.IsClosed)
            {
                _closedByCarrier = true;
                _fabric.OnCarrierClosed(Ts1ErrorCode.CarrierLost);
            }
            else if (!_closedLocally && !_fabric.ClosedByPeer && !IsProtocolClose(_fabric.CloseReason))
            {
                // PumpAsync may observe SendPacketAsync returning Closed and close the fabric before this callback.
                _closedByCarrier = true;
            }

            try
            {
                await DriveCoreAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }));
    }

    private static bool IsProtocolClose(ushort? code) => code is
        (ushort)Ts1ErrorCode.UnsupportedVersion or (ushort)Ts1ErrorCode.ProtocolError or
        (ushort)Ts1ErrorCode.TooManyRecords;


    private async Task LoopAsync()
    {
        while (await _inbox.Reader.WaitToReadAsync().ConfigureAwait(false))
        {
            ActorWork carried = default;
            bool hasCarried = false;
            while (true)
            {
                ActorWork work;
                if (hasCarried)
                {
                    work = carried;
                    hasCarried = false;
                }
                else if (!_inbox.Reader.TryRead(out work))
                {
                    break;
                }

                if (work.IsPacket)
                {
                    int processed = 0;
                    ProcessInboundPacket(work.Packet!, work.Length);
                    processed++;
                    // Read ahead instead of peeking: TryPeek validates the item and then
                    // TryRead has to dequeue it again. Hold a non-packet item locally so it
                    // still runs only after this packet batch has been driven.
                    while (processed < PacketBatchLimit && _inbox.Reader.TryRead(out ActorWork next))
                    {
                        if (!next.IsPacket)
                        {
                            carried = next;
                            hasCarried = true;
                            break;
                        }

                        ProcessInboundPacket(next.Packet!, next.Length);
                        processed++;
                    }

                    _inboundBatchCount++;
                    if (processed > _maxInboundBatchSize) _maxInboundBatchSize = processed;

                    if (Volatile.Read(ref _disposed) == 0)
                    {
                        try
                        {
                            await DriveCoreAsync().ConfigureAwait(false);
                        }
                        catch
                        {
                        }
                    }
                    continue;
                }

                try
                {
                    await work.Action!().ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
                {
                }
                catch
                {
                    // Work items translate their own failures; keep the single-reader actor alive after an unexpected one.
                }
            }
        }
    }

    private void ProcessInboundPacket(byte[] packet, int length)
    {
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            try
            {
                _fabric.OnPacketReceived(packet.AsSpan(0, length));
            }
            catch
            {
                // OnPacketReceived owns protocol-error handling; an unexpected failure still must not kill the actor.
                _closedByCarrier = true;
                if (!_fabric.IsClosed)
                {
                    _fabric.OnCarrierClosed(Ts1ErrorCode.ProtocolError);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(packet);
        }
    }

    private enum ActorWorkKind : byte
    {
        Action,
        Packet,
    }

    private readonly struct ActorWork
    {
        private ActorWork(ActorWorkKind kind, Func<Task>? action, byte[]? packet, int length = 0)
        {
            Kind = kind;
            Action = action;
            Packet = packet;
            Length = length;
        }

        public ActorWorkKind Kind { get; }
        public Func<Task>? Action { get; }
        public byte[]? Packet { get; }
        public int Length { get; }
        public bool IsPacket => Kind == ActorWorkKind.Packet;

        public static ActorWork FromAction(Func<Task> action) => new(ActorWorkKind.Action, action, null);
        public static ActorWork FromPacket(byte[] packet, int length) => new(ActorWorkKind.Packet, null, packet, length);
    }

    private async Task TimerLoopAsync(TimeSpan interval)
    {
        using var timer = new PeriodicTimer(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(_lifetime.Token).ConfigureAwait(false))
            {
                try
                {
                    await PulseAsync(_lifetime.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
                {
                }
                catch
                {
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>
    /// Arms at most one background wait for the carrier to signal an allowance change. The actor never
    /// awaits that signal inline: a queued pulse rechecks the allowance on the actor after the wake.
    /// </summary>
    private void RequestAllowanceWaiter()
    {
        if (_lifetime.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }
        if (Interlocked.CompareExchange(ref _allowanceWaiterArmed, 1, 0) != 0)
        {
            return;
        }
        if (_lifetime.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
        {
            Volatile.Write(ref _allowanceWaiterArmed, 0);
            return;
        }
        _allowanceWaiterTask = WatchAllowanceAsync();
    }

    private async Task WatchAllowanceAsync()
    {
        bool wake = false;
        try
        {
            await _connection.WaitForTxAllowanceAsync(_lifetime.Token).ConfigureAwait(false);
            wake = !_lifetime.IsCancellationRequested;
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            OnClosedObserved(new Ts1CarrierClosure(
                Ts1CarrierCloseReason.TransportFailure, $"Carrier allowance wait failed: {ex.Message}"));
        }
        finally
        {
            // Release the arm before publishing the wake so the pulse can arm the next wait.
            Volatile.Write(ref _allowanceWaiterArmed, 0);
        }

        if (wake)
        {
            _inbox.Writer.TryWrite(ActorWork.FromAction(() => DriveCoreAsync()));
        }
    }

    private sealed class CarrierAdapter : ITs1Carrier, ITs1CarrierObserver
    {
        private readonly Ts1Session _owner;
        private readonly ITs1CarrierConnection _connection;
        private int _closureReported;

        public CarrierAdapter(Ts1Session owner, ITs1CarrierConnection connection)
        {
            _owner = owner;
            _connection = connection;
        }

        public int Mps => _connection.Mps;

        public int GetTxAllowanceBytes()
        {
            try
            {
                return Math.Max(0, _connection.GetTxAllowanceBytes());
            }
            catch (Exception ex)
            {
                ReportClosure(new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, ex.Message));
                return 0;
            }
        }

        public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
            ReadOnlyMemory<byte> packet,
            CancellationToken cancellationToken = default)
        {
            try
            {
                Ts1CarrierSendResult result = await _connection.SendPacketAsync(packet, cancellationToken).ConfigureAwait(false);
                if (result == Ts1CarrierSendResult.Closed)
                {
                    ReportClosure(new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "Carrier refused the send."));
                }

                return result;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                ReportClosure(new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, ex.Message));
                return Ts1CarrierSendResult.Closed;
            }
        }

        /// <summary>The actor must never block inside PumpAsync; allowance is checked before each send.</summary>
        public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled(cancellationToken);
            }

            _owner.RequestAllowanceWaiter();
            return ValueTask.CompletedTask;
        }

        public void OnPacket(ReadOnlyMemory<byte> packet) => _owner.OnPacketObserved(packet);

        public void OnClosed(Ts1CarrierClosure closure) => ReportClosure(closure);

        private void ReportClosure(Ts1CarrierClosure closure)
        {
            if (Interlocked.Exchange(ref _closureReported, 1) == 0)
            {
                _owner.OnClosedObserved(closure);
            }
        }
    }
}
