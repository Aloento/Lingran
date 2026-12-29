using System.Buffers.Binary;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Bond;

/// <summary>
/// Experimental composite carrier that stripes complete TS1 packets round-robin over a fixed number of
/// independent child carriers. Each child keeps its own connection and congestion allowance; one TS1
/// session remains above the bond. Inbound packets are re-ordered by the TS1 packet sequence before
/// delivery because <see cref="ITs1CarrierConnection"/> requires the single observer to see no reordering.
/// </summary>
public sealed class BondCarrierConnection : ITs1CarrierConnection
{
    private readonly ITs1CarrierConnection[] _children;
    private readonly LaneState[] _lanes;
    private readonly BondCarrierOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly object _gate = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = new();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Dictionary<uint, byte[]> _inboundPending = new();
    private readonly Queue<byte[]> _inboundReady = new();
    private readonly int _mps;
    private readonly Ts1CarrierSecurityEvidence _security;
    private ITs1CarrierObserver? _observer;
    private bool _attached;
    private bool _terminal;
    private bool _closureDelivered;
    private bool _draining;
    private Ts1CarrierClosure _closure;
    private uint _inboundNextSequence;
    private int _nextLane;
    private Task? _disposeTask;
    private ITimer? _gapTimer;
    private long _gapTimerGeneration;
    private bool _gapTimerArmed;
    private long _reorderedInboundPackets;
    private long _inboundPendingBytes;
    private long _inboundReadyBytes;
    private long _maxInboundBufferedBytes;
    private long _expiredGaps;
    private long _skippedGapPackets;
    private long _lateDuplicatePackets;
    private int _retiredLaneCount;
    private int _maxInboundBufferedPackets;

    /// <summary>
    /// Wraps exactly <see cref="BondCarrierOptions.LaneCount"/> already-connected T1 child carriers.
    /// Child observers are attached immediately and inbound packets are buffered until <see cref="Attach"/>.
    /// </summary>
    public BondCarrierConnection(IReadOnlyList<ITs1CarrierConnection> children, BondCarrierOptions options)
        : this(children, options, TimeProvider.System)
    {
    }

    internal BondCarrierConnection(
        IReadOnlyList<ITs1CarrierConnection> children, BondCarrierOptions options, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(children);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(timeProvider);
        options.Validate();
        if (children.Count != options.LaneCount)
        {
            throw new ArgumentException(
                $"The child list must contain exactly {options.LaneCount} connected carriers.", nameof(children));
        }

        ITs1CarrierConnection[] copy = new ITs1CarrierConnection[children.Count];
        int mps = int.MaxValue;
        bool tls13 = true;
        bool authenticated = true;
        bool zeroRtt = false;
        for (int i = 0; i < children.Count; i++)
        {
            ITs1CarrierConnection child = children[i] ??
                throw new ArgumentException("A child carrier cannot be null.", nameof(children));
            if (child.Kind != Ts1CarrierKind.T1TlsHttp2)
            {
                throw new ArgumentException("Every bonded child carrier must be a T1 TLS HTTP/2 carrier.", nameof(children));
            }

            copy[i] = child;
            mps = Math.Min(mps, child.Mps);
            Ts1CarrierSecurityEvidence evidence = child.Security;
            tls13 &= evidence.Transport == Ts1TransportSecurity.VerifiedTls13;
            authenticated &= evidence.Authenticated;
            zeroRtt |= evidence.UsedZeroRtt;
        }

        if (mps < Ts1Limits.MinMps)
        {
            throw new ArgumentException(
                $"Every child carrier must offer an MPS of at least {Ts1Limits.MinMps}.", nameof(children));
        }

        _children = copy;
        _options = options;
        _timeProvider = timeProvider;
        _mps = mps;
        _security = new Ts1CarrierSecurityEvidence(
            tls13 ? Ts1TransportSecurity.VerifiedTls13 : Ts1TransportSecurity.Unknown, authenticated, zeroRtt);
        _lanes = new LaneState[copy.Length];
        for (int i = 0; i < _lanes.Length; i++)
        {
            _lanes[i] = new LaneState(copy[i], new CancellationTokenSource());
        }

        _closure = new Ts1CarrierClosure(Ts1CarrierCloseReason.LocalClose, "The bonded carrier is open.");
        try
        {
            for (int i = 0; i < _lanes.Length; i++)
            {
                var laneObserver = new LaneObserver(this, i);
                _lanes[i].Observer = laneObserver;
                _lanes[i].Connection.Attach(laneObserver);
            }
        }
        catch (Exception exception)
        {
            // Use the same single teardown path as every other failure so a late child callback cannot race it.
            _ = EnsureDisposeStarted();
            throw new InvalidOperationException("A child carrier refused attachment to the bonded connection.", exception);
        }
    }

    /// <inheritdoc />
    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;

    /// <summary>Aggregate evidence: production-ready only when every child proves TLS 1.3, authentication, and no 0-RTT.</summary>
    public Ts1CarrierSecurityEvidence Security => _security;

    /// <inheritdoc />
    public int Mps => _mps;

    /// <summary>Binds the single TS1 observer and starts delivering buffered in-sequence inbound packets.</summary>
    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        bool start;
        lock (_gate)
        {
            if (_attached) throw new InvalidOperationException("A bonded carrier accepts exactly one observer.");
            _attached = true;
            _observer = observer;
            start = StartInboundDrainLocked();
        }

        if (start) _ = DrainInboundAsync();
    }

    /// <summary>
    /// Returns the largest whole-packet allowance currently offered by any idle lane, capped at the bond MPS.
    /// Reading allowance never reserves a lane; <see cref="SendPacketAsync"/> reserves one complete lane slot.
    /// </summary>
    public int GetTxAllowanceBytes()
    {
        int failureLane = -1;
        int maximum = 0;
        lock (_gate)
        {
            if (_terminal) return 0;
            for (int i = 0; i < _lanes.Length; i++)
            {
                if (_lanes[i].InFlight || _lanes[i].Retired) continue;
                int allowance;
                try
                {
                    allowance = _lanes[i].Connection.GetTxAllowanceBytes();
                }
                catch
                {
                    failureLane = i;
                    break;
                }

                if (allowance <= 0) continue;
                if (allowance > _mps) allowance = _mps;
                if (allowance > maximum) maximum = allowance;
            }
        }

        if (failureLane >= 0)
        {
            // If the failed lane is retired the bond stays usable; this call conservatively reports no allowance,
            // and the next call (or WaitForTxAllowanceAsync) observes the remaining healthy lanes.
            _ = HandleLaneFailure(failureLane, "allowance read failed");
            return 0;
        }

        return maximum;
    }

    /// <summary>
    /// Places one complete, unsplit TS1 packet on the next idle lane in round-robin order. The lane remains
    /// reserved until its child reports allowance again. With retirement disabled, closed or throwing children fail
    /// the whole bond closed. With retirement enabled a transport-failed lane is retired and the unsent packet is
    /// reported as Accepted so TS1 can retransmit its units in a new packet; this method never resends that encoded packet.
    /// </summary>
    public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (packet.Length == 0 || packet.Length > _mps)
        {
            throw new ArgumentOutOfRangeException(nameof(packet), $"A complete TS1 packet must be 1..{_mps} bytes.");
        }

        int selected = -1;
        int failureLane = -1;
        lock (_gate)
        {
            if (_terminal) return Ts1CarrierSendResult.Closed;
            for (int offset = 0; offset < _lanes.Length; offset++)
            {
                int index = (_nextLane + offset) % _lanes.Length;
                if (_lanes[index].InFlight || _lanes[index].Retired) continue;
                int allowance;
                try
                {
                    allowance = _lanes[index].Connection.GetTxAllowanceBytes();
                }
                catch
                {
                    failureLane = index;
                    break;
                }

                if (allowance >= packet.Length)
                {
                    selected = index;
                    break;
                }
            }

            if (selected >= 0)
            {
                _lanes[selected].InFlight = true;
                _nextLane = (selected + 1) % _lanes.Length;
            }
        }

        if (failureLane >= 0)
        {
            return HandleLaneFailure(failureLane, "allowance read failed")
                ? Ts1CarrierSendResult.Accepted
                : Ts1CarrierSendResult.Closed;
        }

        if (selected < 0)
        {
            throw new InvalidOperationException(
                "The bonded carrier has no lane allowance for this complete packet. Check GetTxAllowanceBytes first.");
        }

        Ts1CarrierSendResult result;
        try
        {
            result = await _lanes[selected].Connection.SendPacketAsync(packet, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            FailLane(selected, "send was canceled");
            throw;
        }
        catch
        {
            return HandleLaneFailure(selected, "send threw")
                ? Ts1CarrierSendResult.Accepted
                : Ts1CarrierSendResult.Closed;
        }

        if (result != Ts1CarrierSendResult.Accepted)
        {
            return HandleLaneFailure(selected, "send reported a closed lane")
                ? Ts1CarrierSendResult.Accepted
                : Ts1CarrierSendResult.Closed;
        }

        StartLaneReleaseObservation(selected);
        return Ts1CarrierSendResult.Accepted;
    }

    /// <summary>
    /// Completes immediately when the bond is closed or any lane allowance exists; otherwise waits for lane
    /// release or closure and honors caller cancellation. Waiting is event-driven and never polls the bond lock.
    /// </summary>
    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            TaskCompletionSource<bool>? waiter = null;
            int failureLane = -1;
            lock (_gate)
            {
                if (_terminal) return;
                for (int i = 0; i < _lanes.Length; i++)
                {
                    if (_lanes[i].InFlight || _lanes[i].Retired) continue;
                    int allowance;
                    try
                    {
                        allowance = _lanes[i].Connection.GetTxAllowanceBytes();
                    }
                    catch
                    {
                        failureLane = i;
                        break;
                    }

                    if (allowance > 0) return;
                }

                if (failureLane < 0)
                {
                    waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _allowanceWaiters.Add(waiter);
                }
            }

            if (failureLane >= 0)
            {
                if (HandleLaneFailure(failureLane, "allowance read failed")) continue;
                return;
            }

            if (waiter is null) return;
            using CancellationTokenRegistration registration = cancellationToken.Register(
                static state =>
                {
                    var pair = (Tuple<TaskCompletionSource<bool>, CancellationToken>)state!;
                    pair.Item1.TrySetCanceled(pair.Item2);
                },
                Tuple.Create(waiter, cancellationToken));
            try
            {
                await waiter.Task.ConfigureAwait(false);
            }
            finally
            {
                lock (_gate)
                {
                    _allowanceWaiters.Remove(waiter);
                }
            }
        }
    }

    /// <summary>Hard local teardown: marks the bond terminal, aborts all children, and disposes them asynchronously.</summary>
    public void Abort()
    {
        _ = EnsureDisposeStarted();
    }

    /// <summary>Idempotent asynchronous teardown of the bond and every child carrier.</summary>
    public ValueTask DisposeAsync() => new(EnsureDisposeStarted());

    /// <summary>The validated immutable policy applied by this connection.</summary>
    public BondCarrierOptions Options => _options;

    /// <summary>Returns a value-free snapshot of reorder, gap-expiry and lane-retirement counters. No payload or credential is included.</summary>
    public BondCarrierStatus GetStatus()
    {
        lock (_gate)
        {
            return new BondCarrierStatus(
                _lanes.Length,
                _terminal ? 0 : _lanes.Length - _retiredLaneCount,
                _inboundPending.Count + _inboundReady.Count,
                _maxInboundBufferedPackets,
                _inboundPendingBytes + _inboundReadyBytes,
                _maxInboundBufferedBytes,
                _reorderedInboundPackets,
                _expiredGaps,
                _skippedGapPackets,
                _lateDuplicatePackets,
                _retiredLaneCount);
        }
    }

    internal int InboundBufferedPackets
    {
        get
        {
            lock (_gate) return _inboundPending.Count + _inboundReady.Count;
        }
    }

    internal long ReorderedInboundPackets
    {
        get
        {
            lock (_gate) return _reorderedInboundPackets;
        }
    }

    internal int MaxInboundBufferedPackets
    {
        get
        {
            lock (_gate) return _maxInboundBufferedPackets;
        }
    }

    internal long InboundBufferedBytes
    {
        get
        {
            lock (_gate) return _inboundPendingBytes + _inboundReadyBytes;
        }
    }

    internal long MaxInboundBufferedBytes
    {
        get
        {
            lock (_gate) return _maxInboundBufferedBytes;
        }
    }

    internal long ExpiredGaps
    {
        get
        {
            lock (_gate) return _expiredGaps;
        }
    }

    internal long SkippedGapPackets
    {
        get
        {
            lock (_gate) return _skippedGapPackets;
        }
    }

    internal long LateDuplicatePackets
    {
        get
        {
            lock (_gate) return _lateDuplicatePackets;
        }
    }

    internal int RetiredLaneCount
    {
        get
        {
            lock (_gate) return _retiredLaneCount;
        }
    }

    private void StartLaneReleaseObservation(int index)
    {
        long generation;
        lock (_gate)
        {
            if (_terminal || _lanes[index].Retired || _lanes[index].AllowanceObservationRunning) return;
            _lanes[index].AllowanceObservationRunning = true;
            generation = ++_lanes[index].ObservationGeneration;
        }

        _ = ObserveLaneAllowanceAsync(index, generation);
    }

    private async Task ObserveLaneAllowanceAsync(int index, long generation)
    {
        ITs1CarrierConnection child = _children[index];
        CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(
            _lifetime.Token, _lanes[index].Lifetime.Token);
        CancellationToken token = linked.Token;
        try
        {
            while (true)
            {
                if (token.IsCancellationRequested) return;
                int allowance;
                try
                {
                    allowance = child.GetTxAllowanceBytes();
                }
                catch
                {
                    _ = HandleLaneFailure(index, "allowance read failed");
                    return;
                }

                if (allowance > 0)
                {
                    ReleaseLane(index);
                    return;
                }

                try
                {
                    await child.WaitForTxAllowanceAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return;
                }
                catch
                {
                    _ = HandleLaneFailure(index, "allowance wait failed");
                    return;
                }

                if (token.IsCancellationRequested) return;
                try
                {
                    // The wait contract allows a wake without a positive allowance. Avoid a tight loop in that case.
                    if (child.GetTxAllowanceBytes() <= 0) await Task.Delay(1, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return;
                }
                catch
                {
                    _ = HandleLaneFailure(index, "allowance read failed");
                    return;
                }
            }
        }
        finally
        {
            linked.Dispose();
            lock (_gate)
            {
                // ReleaseLane invalidates this generation before another send can start a fresh observation.
                if (_lanes[index].ObservationGeneration == generation)
                    _lanes[index].AllowanceObservationRunning = false;
            }
        }
    }

    private void ReleaseLane(int index)
    {
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        lock (_gate)
        {
            if (_lanes[index].Retired) return;
            _lanes[index].InFlight = false;
            if (_lanes[index].AllowanceObservationRunning)
            {
                _lanes[index].AllowanceObservationRunning = false;
                _lanes[index].ObservationGeneration++;
            }

            if (!_terminal) waiters = TakeWaitersLocked();
        }

        SignalWaiters(waiters);
    }

    private TaskCompletionSource<bool>[] TakeWaitersLocked()
    {
        if (_allowanceWaiters.Count == 0) return Array.Empty<TaskCompletionSource<bool>>();
        TaskCompletionSource<bool>[] waiters = _allowanceWaiters.ToArray();
        _allowanceWaiters.Clear();
        return waiters;
    }

    private static void SignalWaiters(TaskCompletionSource<bool>[] waiters)
    {
        foreach (TaskCompletionSource<bool> waiter in waiters) waiter.TrySetResult(true);
    }

    private bool StartInboundDrainLocked()
    {
        if (!_attached || _draining) return false;
        if (_inboundReady.Count == 0 && !(_terminal && !_closureDelivered)) return false;
        _draining = true;
        return true;
    }

    private async Task DrainInboundAsync()
    {
        while (true)
        {
            ITs1CarrierObserver observer;
            byte[]? packet = null;
            Ts1CarrierClosure? closure = null;
            lock (_gate)
            {
                if (!_attached || _observer is null)
                {
                    _draining = false;
                    return;
                }

                observer = _observer;
                if (_inboundReady.Count > 0)
                {
                    packet = _inboundReady.Dequeue();
                    _inboundReadyBytes -= packet.Length;
                }
                else if (_terminal && !_closureDelivered)
                {
                    _closureDelivered = true;
                    closure = _closure;
                }
                else
                {
                    _draining = false;
                    return;
                }
            }

            if (packet is not null)
            {
                try
                {
                    observer.OnPacket(packet);
                }
                catch
                {
                    FailFromDrain();
                }

                continue;
            }

            try
            {
                observer.OnClosed(closure!.Value);
            }
            catch
            {
            }

            lock (_gate)
            {
                _draining = false;
            }

            return;
        }
    }

    private void FailFromDrain()
    {
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        ITimer? timerToDispose;
        bool start;
        lock (_gate)
        {
            if (!_terminal)
            {
                _terminal = true;
                _closure = new Ts1CarrierClosure(
                    Ts1CarrierCloseReason.ProtocolError, "The bonded carrier observer threw while processing a packet.");
            }

            _inboundPending.Clear();
            _inboundReady.Clear();
            _inboundPendingBytes = 0;
            _inboundReadyBytes = 0;
            waiters = TakeWaitersLocked();
            timerToDispose = DisarmGapTimerLocked();
            start = StartInboundDrainLocked();
        }

        timerToDispose?.Dispose();
        _lifetime.Cancel();
        SignalWaiters(waiters);
        if (start) _ = DrainInboundAsync();
        _ = EnsureDisposeStarted();
    }

    private void OfferInbound(int lane, ReadOnlyMemory<byte> packet)
    {
        lock (_gate)
        {
            if (_terminal || _lanes[lane].Retired) return;
        }

        if (packet.Length < Ts1Limits.PacketHeaderSize || packet.Length > _mps || packet.Span[0] != Ts1Limits.ProtocolVersion)
        {
            FailFromChild(lane, new Ts1CarrierClosure(
                Ts1CarrierCloseReason.ProtocolError,
                $"Bond lane {lane} delivered a packet that is not a TS1 v1 packet within the bond MPS."),
                ignoreRetiredLane: true);
            return;
        }

        uint sequence = BinaryPrimitives.ReadUInt32BigEndian(packet.Span.Slice(4, 4));
        byte[] copy = packet.ToArray();
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        ITimer? timerToDispose = null;
        bool fault = false;
        bool start = false;
        lock (_gate)
        {
            if (_terminal) return;
            if (_lanes[lane].Retired) return;
            int delta = unchecked((int)(sequence - _inboundNextSequence));
            bool accepted = false;
            bool retained = false;
            string detail = string.Empty;
            int buffered = _inboundPending.Count + _inboundReady.Count;
            long bufferedBytes = _inboundPendingBytes + _inboundReadyBytes;

            if (delta < 0 && _options.GapExpiryMs > 0 && delta >= -_options.InboundWindowPackets)
            {
                // A late copy of a sequence already delivered or skipped after a gap expiry is harmless. Its bounded
                // recent-range window is the same configured packet window; anything older remains a terminal fault.
                _lateDuplicatePackets++;
                accepted = true;
            }
            else if (buffered >= _options.InboundWindowPackets ||
                     bufferedBytes + copy.Length > _options.InboundWindowBytes)
            {
                detail = $"the inbound buffer limit ({_options.InboundWindowPackets} packets / {_options.InboundWindowBytes} bytes) was exceeded";
            }
            else if (delta == 0)
            {
                _inboundReady.Enqueue(copy);
                _inboundReadyBytes += copy.Length;
                _inboundNextSequence = unchecked(_inboundNextSequence + 1);
                DrainContiguousPendingLocked();
                accepted = true;
                retained = true;
                if (_inboundPending.Count == 0) timerToDispose = DisarmGapTimerLocked();
            }
            else if (delta > 0 && delta <= _options.InboundWindowPackets)
            {
                if (_inboundPending.ContainsKey(sequence))
                {
                    detail = $"duplicate sequence {sequence} arrived ahead of the expected packet";
                }
                else
                {
                    _inboundPending.Add(sequence, copy);
                    _inboundPendingBytes += copy.Length;
                    _reorderedInboundPackets++;
                    accepted = true;
                    retained = true;
                    if (_options.GapExpiryMs > 0 && !_gapTimerArmed) ArmGapTimerLocked();
                }
            }
            else
            {
                detail = delta < 0
                    ? $"duplicate or stale sequence {sequence} (expected {_inboundNextSequence})"
                    : $"sequence {sequence} is outside the {_options.InboundWindowPackets}-packet reorder window";
            }

            if (!accepted)
            {
                fault = true;
                _terminal = true;
                _closure = new Ts1CarrierClosure(
                    Ts1CarrierCloseReason.ProtocolError, $"Bond inbound ordering error: {detail}.");
                _inboundPending.Clear();
                _inboundReady.Clear();
                _inboundPendingBytes = 0;
                _inboundReadyBytes = 0;
                waiters = TakeWaitersLocked();
                timerToDispose = DisarmGapTimerLocked();
                start = StartInboundDrainLocked();
            }
            else if (retained)
            {
                int nowBuffered = _inboundPending.Count + _inboundReady.Count;
                if (nowBuffered > _maxInboundBufferedPackets) _maxInboundBufferedPackets = nowBuffered;
                long nowBytes = _inboundPendingBytes + _inboundReadyBytes;
                if (nowBytes > _maxInboundBufferedBytes) _maxInboundBufferedBytes = nowBytes;
                start = StartInboundDrainLocked();
            }
        }

        timerToDispose?.Dispose();
        if (fault)
        {
            _lifetime.Cancel();
            SignalWaiters(waiters);
            _ = EnsureDisposeStarted();
        }

        if (start) _ = DrainInboundAsync();
    }

    private void DrainContiguousPendingLocked()
    {
        while (_inboundPending.Remove(_inboundNextSequence, out byte[]? contiguous))
        {
            _inboundPendingBytes -= contiguous.Length;
            _inboundReady.Enqueue(contiguous);
            _inboundReadyBytes += contiguous.Length;
            _inboundNextSequence = unchecked(_inboundNextSequence + 1);
        }
    }

    private void ArmGapTimerLocked()
    {
        long generation = ++_gapTimerGeneration;
        _gapTimerArmed = true;
        _gapTimer = _timeProvider.CreateTimer(
            _ => OnGapTimer(generation), null,
            TimeSpan.FromMilliseconds(_options.GapExpiryMs), Timeout.InfiniteTimeSpan);
    }

    private ITimer? DisarmGapTimerLocked()
    {
        ITimer? timer = _gapTimer;
        _gapTimer = null;
        _gapTimerArmed = false;
        _gapTimerGeneration++;
        return timer;
    }

    private void OnGapTimer(long generation)
    {
        ITimer? timerToDispose = null;
        bool start;
        lock (_gate)
        {
            if (_terminal || !_gapTimerArmed || generation != _gapTimerGeneration) return;
            _gapTimerArmed = false;
            timerToDispose = _gapTimer;
            _gapTimer = null;
            _gapTimerGeneration++;
            if (_inboundPending.Count > 0)
            {
                int skipped = 0;
                // Advance ONLY over sequence numbers with no buffered packet. Stop at the oldest real pending packet
                // and drain its contiguous run. This loop scans at most the configured packet window once per gap.
                while (_inboundPending.Count > 0 && !_inboundPending.ContainsKey(_inboundNextSequence))
                {
                    _inboundNextSequence = unchecked(_inboundNextSequence + 1);
                    skipped++;
                }

                _skippedGapPackets += skipped;
                _expiredGaps++;
                DrainContiguousPendingLocked();
                if (_inboundPending.Count > 0) ArmGapTimerLocked();
            }

            start = StartInboundDrainLocked();
        }

        timerToDispose?.Dispose();
        if (start) _ = DrainInboundAsync();
    }

    private void FailFromChild(int lane, Ts1CarrierClosure closure, bool ignoreRetiredLane = false)
    {
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        ITimer? timerToDispose;
        bool start;
        lock (_gate)
        {
            // Inbound bytes from a lane retired after a concurrent callback began must not fail the surviving bond.
            // Local send cancellations call FailLane without this exemption and remain terminal.
            if (_terminal || (ignoreRetiredLane && _lanes[lane].Retired)) return;
            _terminal = true;
            _closure = closure;
            _inboundPending.Clear();
            _inboundPendingBytes = 0;
            waiters = TakeWaitersLocked();
            timerToDispose = DisarmGapTimerLocked();
            start = StartInboundDrainLocked();
        }

        timerToDispose?.Dispose();
        _lifetime.Cancel();
        SignalWaiters(waiters);
        if (start) _ = DrainInboundAsync();
        _ = EnsureDisposeStarted();
    }

    private void FailLane(int lane, string detail)
    {
        FailFromChild(lane, new Ts1CarrierClosure(
            Ts1CarrierCloseReason.TransportFailure, $"Bond lane {lane} failed: {detail}."));
    }

    private bool HandleLaneFailure(int lane, string detail)
    {
        return TryRetireOrFail(lane, Ts1CarrierCloseReason.TransportFailure,
            $"Bond lane {lane} failed: {detail}.", retirable: true);
    }

    private bool TryRetireOrFail(int lane, Ts1CarrierCloseReason reason, string detail, bool retirable)
    {
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        ITimer? timerToDispose = null;
        CancellationTokenSource? laneLifetime = null;
        bool retired = false;
        bool start = false;
        lock (_gate)
        {
            if (_terminal) return false;
            LaneState state = _lanes[lane];
            if (state.Retired) return true;
            if (retirable && _options.RetireFailedLanes && _lanes.Length - _retiredLaneCount > 1)
            {
                state.Retired = true;
                state.InFlight = false;
                state.AllowanceObservationRunning = false;
                state.ObservationGeneration++;
                _retiredLaneCount++;
                laneLifetime = state.Lifetime;
                waiters = TakeWaitersLocked();
                retired = true;
                // Reserve ownership under the same lock that flips Retired. A concurrent DisposeCoreAsync can then
                // always observe and await this task instead of returning while the child teardown is still running.
                state.RetirementDisposeTask ??= Task.Run(() => DisposeRetiredLaneAsync(lane));
            }
            else
            {
                _terminal = true;
                _closure = new Ts1CarrierClosure(reason, detail);
                _inboundPending.Clear();
                _inboundPendingBytes = 0;
                waiters = TakeWaitersLocked();
                timerToDispose = DisarmGapTimerLocked();
                start = StartInboundDrainLocked();
            }
        }

        if (retired)
        {
            try
            {
                laneLifetime!.Cancel();
            }
            catch
            {
            }

            SignalWaiters(waiters);
            return true;
        }

        timerToDispose?.Dispose();
        _lifetime.Cancel();
        SignalWaiters(waiters);
        if (start) _ = DrainInboundAsync();
        _ = EnsureDisposeStarted();
        return false;
    }

    private void OnChildClosed(int lane, Ts1CarrierClosure closure)
    {
        bool retirable = closure.Reason is Ts1CarrierCloseReason.TransportFailure or Ts1CarrierCloseReason.TimedOut;
        _ = TryRetireOrFail(lane, closure.Reason, $"Bond lane {lane} closed.", retirable);
    }

    private async Task DisposeRetiredLaneAsync(int index)
    {
        try
        {
            _children[index].Abort();
        }
        catch
        {
        }

        try
        {
            await _children[index].DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private Task EnsureDisposeStarted()
    {
        lock (_gate)
        {
            return _disposeTask ??= Task.Run(DisposeCoreAsync);
        }
    }

    private async Task DisposeCoreAsync()
    {
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        ITimer? timerToDispose;
        bool start;
        lock (_gate)
        {
            if (!_terminal)
            {
                _terminal = true;
                _closure = new Ts1CarrierClosure(
                    Ts1CarrierCloseReason.LocalClose, "The bonded carrier was disposed.");
                _inboundPending.Clear();
                _inboundReady.Clear();
                _inboundPendingBytes = 0;
                _inboundReadyBytes = 0;
                waiters = TakeWaitersLocked();
            }

            timerToDispose = DisarmGapTimerLocked();
            start = StartInboundDrainLocked();
        }

        timerToDispose?.Dispose();
        _lifetime.Cancel();
        foreach (LaneState lane in _lanes)
        {
            try
            {
                lane.Lifetime.Cancel();
            }
            catch
            {
            }
        }

        SignalWaiters(waiters);
        if (start) _ = DrainInboundAsync();
        foreach (LaneState lane in _lanes)
        {
            if (lane.Retired) continue;
            try
            {
                lane.Connection.Abort();
            }
            catch
            {
            }
        }

        foreach (LaneState lane in _lanes)
        {
            if (lane.Retired && lane.RetirementDisposeTask is { } retirement)
            {
                try
                {
                    await retirement.ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }

        foreach (LaneState lane in _lanes)
        {
            if (lane.Retired) continue;
            try
            {
                await lane.Connection.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private sealed class LaneState
    {
        public LaneState(ITs1CarrierConnection connection, CancellationTokenSource lifetime)
        {
            Connection = connection;
            Lifetime = lifetime;
        }

        public ITs1CarrierConnection Connection { get; }
        public CancellationTokenSource Lifetime { get; }
        public ITs1CarrierObserver? Observer { get; set; }
        public bool InFlight;
        public bool AllowanceObservationRunning;
        public long ObservationGeneration;
        public bool Retired;
        public Task? RetirementDisposeTask;
    }

    private sealed class LaneObserver(BondCarrierConnection owner, int lane) : ITs1CarrierObserver
    {
        public void OnPacket(ReadOnlyMemory<byte> packet) => owner.OfferInbound(lane, packet);

        public void OnClosed(Ts1CarrierClosure closure) => owner.OnChildClosed(lane, closure);
    }
}
