using System.Buffers.Binary;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.V1.HttpLane.Bond;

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
    private long _reorderedInboundPackets;
    private int _maxInboundBufferedPackets;

    /// <summary>
    /// Wraps exactly <see cref="BondCarrierOptions.LaneCount"/> already-connected T1 child carriers.
    /// Child observers are attached immediately and inbound packets are buffered until <see cref="Attach"/>.
    /// </summary>
    public BondCarrierConnection(IReadOnlyList<ITs1CarrierConnection> children, BondCarrierOptions options)
    {
        ArgumentNullException.ThrowIfNull(children);
        ArgumentNullException.ThrowIfNull(options);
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
        _mps = mps;
        _security = new Ts1CarrierSecurityEvidence(
            tls13 ? Ts1TransportSecurity.VerifiedTls13 : Ts1TransportSecurity.Unknown, authenticated, zeroRtt);
        _lanes = new LaneState[copy.Length];
        for (int i = 0; i < _lanes.Length; i++)
        {
            _lanes[i] = new LaneState(copy[i]);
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
                if (_lanes[i].InFlight) continue;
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
            FailLane(failureLane, "allowance read failed");
            return 0;
        }

        return maximum;
    }

    /// <summary>
    /// Places one complete, unsplit TS1 packet on the next idle lane in round-robin order. The lane remains
    /// reserved until its child reports allowance again. Closed or throwing children fail the whole bond closed.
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
                if (_lanes[index].InFlight) continue;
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
            FailLane(failureLane, "allowance read failed");
            return Ts1CarrierSendResult.Closed;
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
            FailLane(selected, "send threw");
            return Ts1CarrierSendResult.Closed;
        }

        if (result != Ts1CarrierSendResult.Accepted)
        {
            FailLane(selected, "send reported a closed lane");
            return Ts1CarrierSendResult.Closed;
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
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource<bool>? waiter = null;
        int failureLane = -1;
        lock (_gate)
        {
            if (_terminal) return;
            for (int i = 0; i < _lanes.Length; i++)
            {
                if (_lanes[i].InFlight) continue;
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
            FailLane(failureLane, "allowance read failed");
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

    /// <summary>Hard local teardown: marks the bond terminal, aborts all children, and disposes them asynchronously.</summary>
    public void Abort()
    {
        _ = EnsureDisposeStarted();
    }

    /// <summary>Idempotent asynchronous teardown of the bond and every child carrier.</summary>
    public ValueTask DisposeAsync() => new(EnsureDisposeStarted());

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

    private void StartLaneReleaseObservation(int index)
    {
        long generation;
        lock (_gate)
        {
            if (_terminal || _lanes[index].AllowanceObservationRunning) return;
            _lanes[index].AllowanceObservationRunning = true;
            generation = ++_lanes[index].ObservationGeneration;
        }

        _ = ObserveLaneAllowanceAsync(index, generation);
    }

    private async Task ObserveLaneAllowanceAsync(int index, long generation)
    {
        ITs1CarrierConnection child = _children[index];
        CancellationToken token = _lifetime.Token;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                int allowance;
                try
                {
                    allowance = child.GetTxAllowanceBytes();
                }
                catch
                {
                    FailLane(index, "allowance read failed");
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
                    FailLane(index, "allowance wait failed");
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
                    FailLane(index, "allowance read failed");
                    return;
                }
            }
        }
        finally
        {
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
            waiters = TakeWaitersLocked();
            start = StartInboundDrainLocked();
        }

        _lifetime.Cancel();
        SignalWaiters(waiters);
        if (start) _ = DrainInboundAsync();
        _ = EnsureDisposeStarted();
    }

    private void OfferInbound(int lane, ReadOnlyMemory<byte> packet)
    {
        if (packet.Length < Ts1Limits.PacketHeaderSize || packet.Length > _mps || packet.Span[0] != Ts1Limits.ProtocolVersion)
        {
            FailFromChild(lane, new Ts1CarrierClosure(
                Ts1CarrierCloseReason.ProtocolError,
                $"Bond lane {lane} delivered a packet that is not a TS1 v1 packet within the bond MPS."));
            return;
        }

        uint sequence = BinaryPrimitives.ReadUInt32BigEndian(packet.Span.Slice(4, 4));
        byte[] copy = packet.ToArray();
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        bool fault = false;
        bool start = false;
        lock (_gate)
        {
            if (_terminal) return;
            int delta = unchecked((int)(sequence - _inboundNextSequence));
            bool accepted = false;
            string detail;
            if (_inboundPending.Count + _inboundReady.Count >= _options.InboundWindowPackets)
            {
                detail = $"the inbound buffer limit ({_options.InboundWindowPackets}) was exceeded";
            }
            else if (delta == 0)
            {
                _inboundReady.Enqueue(copy);
                _inboundNextSequence = unchecked(_inboundNextSequence + 1);
                while (_inboundPending.Remove(_inboundNextSequence, out byte[]? contiguous))
                {
                    _inboundReady.Enqueue(contiguous);
                    _inboundNextSequence = unchecked(_inboundNextSequence + 1);
                }

                accepted = true;
                detail = string.Empty;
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
                    _reorderedInboundPackets++;
                    accepted = true;
                    detail = string.Empty;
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
                waiters = TakeWaitersLocked();
                start = StartInboundDrainLocked();
            }
            else
            {
                int buffered = _inboundPending.Count + _inboundReady.Count;
                if (buffered > _maxInboundBufferedPackets) _maxInboundBufferedPackets = buffered;
                start = StartInboundDrainLocked();
            }
        }

        if (fault)
        {
            _lifetime.Cancel();
            SignalWaiters(waiters);
            _ = EnsureDisposeStarted();
        }

        if (start) _ = DrainInboundAsync();
    }

    private void FailFromChild(int lane, Ts1CarrierClosure closure)
    {
        TaskCompletionSource<bool>[] waiters = Array.Empty<TaskCompletionSource<bool>>();
        bool start;
        lock (_gate)
        {
            if (_terminal) return;
            _terminal = true;
            _closure = closure;
            _inboundPending.Clear();
            waiters = TakeWaitersLocked();
            start = StartInboundDrainLocked();
        }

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

    private void OnChildClosed(int lane, Ts1CarrierClosure closure)
    {
        FailFromChild(lane, new Ts1CarrierClosure(closure.Reason, $"Bond lane {lane} closed."));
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
                waiters = TakeWaitersLocked();
            }

            start = StartInboundDrainLocked();
        }

        _lifetime.Cancel();
        SignalWaiters(waiters);
        if (start) _ = DrainInboundAsync();
        foreach (ITs1CarrierConnection child in _children)
        {
            try
            {
                child.Abort();
            }
            catch
            {
            }
        }

        await DisposeChildrenBestEffortAsync().ConfigureAwait(false);
    }

    private async Task DisposeChildrenBestEffortAsync()
    {
        foreach (ITs1CarrierConnection child in _children)
        {
            try
            {
                await child.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private sealed class LaneState
    {
        public LaneState(ITs1CarrierConnection connection) => Connection = connection;

        public ITs1CarrierConnection Connection { get; }
        public ITs1CarrierObserver? Observer { get; set; }
        public bool InFlight;
        public bool AllowanceObservationRunning;
        public long ObservationGeneration;
    }

    private sealed class LaneObserver(BondCarrierConnection owner, int lane) : ITs1CarrierObserver
    {
        public void OnPacket(ReadOnlyMemory<byte> packet) => owner.OfferInbound(lane, packet);

        public void OnClosed(Ts1CarrierClosure closure) => owner.OnChildClosed(lane, closure);
    }
}
