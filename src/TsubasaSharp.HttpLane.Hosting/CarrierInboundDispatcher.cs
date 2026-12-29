using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// Holds complete inbound frames until the single TS1 observer attaches, bounds that pre-attach buffer, and
/// serializes OnPacket/OnClosed calls. Terminal delivery happens only after all accepted packets, never before.
/// </summary>
internal sealed class CarrierInboundDispatcher
{
    private readonly object _gate = new();
    private readonly Queue<PooledPacket> _pending = new();
    private readonly int _capacity;
    private readonly Action<Ts1CarrierClosure> _onFault;
    private ITs1CarrierObserver? _observer;
    private bool _attached;
    private bool _terminal;
    private bool _closureDelivered;
    private bool _draining;
    private Ts1CarrierClosure _closure;

    public CarrierInboundDispatcher(int capacity, Action<Ts1CarrierClosure> onFault)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        ArgumentNullException.ThrowIfNull(onFault);
        _capacity = capacity;
        _onFault = onFault;
    }

    public void Attach(ITs1CarrierObserver observer)
    {
        ArgumentNullException.ThrowIfNull(observer);
        bool start = false;
        lock (_gate)
        {
            if (_attached) throw new InvalidOperationException("A carrier connection accepts exactly one observer.");
            _attached = true;
            _observer = observer;
            if (_pending.Count > 0 || (_terminal && !_closureDelivered))
            {
                start = !_draining;
                _draining = true;
            }
        }
        if (start) Drain();
    }

    public void OfferPacket(ReadOnlyMemory<byte> packet)
    {
        // Lane callbacks lend a frame buffer that is reused after the callback. The observer contract requires
        // copying before returning, so the adapter takes one pooled copy for its bounded pre-attach queue.
        PooledPacket copy = PooledPacket.Copy(packet);
        Ts1CarrierClosure fault = default;
        bool overflow = false;
        bool start = false;
        lock (_gate)
        {
            if (_terminal)
            {
                copy.Return();
                return;
            }
            if (_pending.Count >= _capacity)
            {
                copy.Return();
                fault = new Ts1CarrierClosure(
                    Ts1CarrierCloseReason.ProtocolError,
                    $"More than {_capacity} inbound packets arrived before the carrier was consumed.");
                _terminal = true;
                _closure = fault;
                ReturnPendingLocked();
                overflow = true;
            }
            else
            {
                _pending.Enqueue(copy);
            }

            if (_attached && !_draining && (_pending.Count > 0 || (_terminal && !_closureDelivered)))
            {
                start = true;
                _draining = true;
            }
        }
        if (overflow) OnFault(fault);
        if (start) Drain();
    }

    public void Close(Ts1CarrierClosure closure, bool dropPending)
    {
        bool start = false;
        lock (_gate)
        {
            if (_terminal) return;
            _terminal = true;
            _closure = closure;
            if (dropPending) ReturnPendingLocked();
            if (_attached && !_closureDelivered && !_draining)
            {
                start = true;
                _draining = true;
            }
        }
        if (start) Drain();
    }

    private void OnFault(Ts1CarrierClosure closure)
    {
        try
        {
            _onFault(closure);
        }
        catch
        {
            // The carrier is already being failed closed; there is no useful recovery path for a throwing owner.
        }
    }

    private void ReturnPendingLocked()
    {
        while (_pending.Count > 0)
        {
            _pending.Dequeue().Return();
        }
    }

    private void Drain()
    {
        while (true)
        {
            ITs1CarrierObserver? observer = null;
            PooledPacket? packet = null;
            Ts1CarrierClosure? closed = null;
            lock (_gate)
            {
                observer = _observer;
                if (observer is null)
                {
                    _draining = false;
                    return;
                }

                if (_pending.Count > 0)
                {
                    packet = _pending.Dequeue();
                }
                else if (_terminal && !_closureDelivered)
                {
                    _closureDelivered = true;
                    closed = _closure;
                }
                else
                {
                    _draining = false;
                    return;
                }
            }

            if (packet is PooledPacket current)
            {
                Ts1CarrierClosure? fault = null;
                try
                {
                    observer.OnPacket(current.Memory);
                }
                catch
                {
                    fault = new(
                        Ts1CarrierCloseReason.ProtocolError,
                        "The carrier observer threw while processing a packet.");
                    lock (_gate)
                    {
                        if (!_terminal)
                        {
                            _terminal = true;
                            _closure = fault.Value;
                        }
                        ReturnPendingLocked();
                    }
                }
                finally
                {
                    current.Return();
                }
                if (fault is Ts1CarrierClosure failed) OnFault(failed);
                continue;
            }

            try
            {
                observer.OnClosed(closed!.Value);
            }
            catch
            {
                // Terminal delivery is best effort; a throwing observer cannot make the closure non-final.
            }
            lock (_gate)
            {
                // No packet is accepted once terminal, so nothing can have arrived behind this closure.
                _draining = false;
                return;
            }
        }
    }
}
