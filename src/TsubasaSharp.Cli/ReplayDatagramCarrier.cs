using System.Net;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>Replays a freshly accepted carrier from its first received datagram so a front can classify it before Transport owns it, then hands later datagrams straight to the subscriber on the carrier's thread.</summary>
internal sealed class ReplayDatagramCarrier : ITransportDatagramCarrier, ITransportCarrierInfo, ITransportCarrierSegmentSize, ITransportCarrierOrderedReassembly, ISynchronousDatagramCarrier
{
    private readonly ITransportDatagramCarrier _inner;
    private readonly TaskCompletionSource<ReadOnlyMemory<byte>> _first = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Queue<byte[]> _pending = new();
    private readonly object _gate = new();
    private readonly object _deliver = new();
    private Action<ReadOnlyMemory<byte>>? _datagramReceived;
    private Action<Exception?>? _closedHandlers;
    private bool _closedDelivered;
    private bool _closedPending;
    private Exception? _closeError;
    private bool _drainScheduled;
    private bool _directDelivery;
    private int _disposed;

    public ReplayDatagramCarrier(ITransportDatagramCarrier inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
        _inner.DatagramReceived += OnInnerDatagram;
        _inner.Closed += OnInnerClosed;
    }

    public string Name => "multiplexed-" + _inner.Name;
    public bool IsOpen => Volatile.Read(ref _disposed) == 0 && _inner.IsOpen;
    public IPEndPoint LocalEndPoint => _inner is ITransportCarrierInfo info ? info.LocalEndPoint : new IPEndPoint(IPAddress.Any, 0);
    public IPEndPoint? RemoteEndPoint => _inner is ITransportCarrierInfo info ? info.RemoteEndPoint : null;
    public TransportCarrierKind Kind => _inner is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other;
    public int RemoteMaximumSegmentSize => _inner is ITransportCarrierSegmentSize sized ? sized.RemoteMaximumSegmentSize : TlsLookClientOptions.DefaultMaximumSegmentSize;
    public bool ReassembleIncoming
    {
        get => _inner is ITransportCarrierOrderedReassembly ordered && ordered.ReassembleIncoming;
        set
        {
            if (_inner is ITransportCarrierOrderedReassembly ordered) ordered.ReassembleIncoming = value;
        }
    }

    public event Action<ReadOnlyMemory<byte>>? DatagramReceived
    {
        add
        {
            if (value is null) return;
            lock (_gate)
            {
                _datagramReceived += value;
                StartDrainLocked();
            }
        }
        remove
        {
            if (value is null) return;
            lock (_gate) _datagramReceived -= value;
        }
    }

    public event Action<Exception?>? Closed
    {
        add
        {
            if (value is null) return;
            bool deliver = false;
            Exception? error = null;
            lock (_gate)
            {
                if (_closedDelivered) { deliver = true; error = _closeError; }
                else _closedHandlers += value;
            }
            if (deliver) value(error);
        }
        remove
        {
            if (value is null) return;
            lock (_gate) _closedHandlers -= value;
        }
    }

    /// <summary>Returns the first datagram without consuming it from the replay.</summary>
    public async ValueTask<ReadOnlyMemory<byte>> PeekAsync(CancellationToken cancellationToken)
        => await _first.Task.WaitAsync(cancellationToken).ConfigureAwait(false);

    /// <inheritdoc />
    public bool TrySend(ReadOnlyMemory<byte> wire)
        => Volatile.Read(ref _disposed) == 0 && _inner is ISynchronousDatagramCarrier synchronous && synchronous.TrySend(wire);

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(Name);
        return _inner.SendAsync(wire, cancellationToken);
    }

    private void StartDrainLocked()
    {
        if (_drainScheduled || _directDelivery || _datagramReceived is null) return;
        _drainScheduled = true;
        _ = Task.Run(DrainPendingAsync);
    }

    private void OnInnerDatagram(ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        lock (_deliver)
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            Action<ReadOnlyMemory<byte>>? handlers;
            lock (_gate)
            {
                if (_closedPending || _closedDelivered) return;
                if (!_directDelivery)
                {
                    byte[] owned = datagram.ToArray();
                    _first.TrySetResult(owned);
                    _pending.Enqueue(owned);
                    StartDrainLocked();
                    return;
                }
                handlers = _datagramReceived;
                if (handlers is null) return;
            }
            InvokeDatagrams(handlers, datagram);
        }
    }

    private void DrainPendingAsync()
    {
        try
        {
            lock (_deliver)
            {
                while (true)
                {
                    byte[]? next = null;
                    Action<ReadOnlyMemory<byte>>? handlers = null;
                    Action<Exception?>? closed = null;
                    Exception? error = null;
                    lock (_gate)
                    {
                        if (Volatile.Read(ref _disposed) != 0) return;
                        if (_pending.Count > 0)
                        {
                            next = _pending.Dequeue();
                            handlers = _datagramReceived;
                        }
                        else if (_closedPending)
                        {
                            _closedPending = false;
                            _closedDelivered = true;
                            _directDelivery = false;
                            closed = _closedHandlers;
                            _closedHandlers = null;
                            error = _closeError;
                        }
                        else
                        {
                            _directDelivery = _datagramReceived is not null;
                            return;
                        }
                    }
                    if (next is not null)
                    {
                        if (handlers is not null) InvokeDatagrams(handlers, next.AsMemory());
                        continue;
                    }
                    if (closed is not null)
                    {
                        foreach (Action<Exception?> handler in closed.GetInvocationList())
                        {
                            try { handler(error); } catch (Exception) { }
                        }
                    }
                    return;
                }
            }
        }
        catch (Exception)
        {
        }
    }

    private static void InvokeDatagrams(Action<ReadOnlyMemory<byte>> handlers, ReadOnlyMemory<byte> datagram)
    {
        try { handlers(datagram); } catch (Exception) { }
    }

    private void OnInnerClosed(Exception? error)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        lock (_deliver)
        {
            Action<Exception?>? closed = null;
            lock (_gate)
            {
                if (_closedPending || _closedDelivered) return;
                _closeError = error;
                _closedPending = true;
                if (_directDelivery && _pending.Count == 0)
                {
                    _directDelivery = false;
                    _closedPending = false;
                    _closedDelivered = true;
                    closed = _closedHandlers;
                    _closedHandlers = null;
                }
            }
            if (closed is null) return;
            foreach (Action<Exception?> handler in closed.GetInvocationList())
            {
                try { handler(error); } catch (Exception) { }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _inner.DatagramReceived -= OnInnerDatagram;
        _inner.Closed -= OnInnerClosed;
        _first.TrySetCanceled();
        await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
