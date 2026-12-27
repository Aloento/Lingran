using System.Net;
using System.Threading.Channels;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>Replays a freshly accepted carrier from its first received datagram so a front can classify it before Transport owns it.</summary>
internal sealed class ReplayDatagramCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly ITransportDatagramCarrier _inner;
    private readonly Channel<byte[]> _queue = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
    private readonly TaskCompletionSource<ReadOnlyMemory<byte>> _first = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _gate = new();
    private Action<ReadOnlyMemory<byte>>? _datagramReceived;
    private Action<Exception?>? _closedHandlers;
    private bool _closedDelivered;
    private Exception? _closeError;
    private bool _pumpStarted;
    private Task? _pump;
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

    public event Action<ReadOnlyMemory<byte>>? DatagramReceived
    {
        add
        {
            if (value is null) return;
            lock (_gate)
            {
                _datagramReceived += value;
                if (!_pumpStarted)
                {
                    _pumpStarted = true;
                    _pump = Task.Run(PumpAsync);
                }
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

    /// <summary>Returns a copy of the first datagram without consuming it from the replay.</summary>
    public async ValueTask<ReadOnlyMemory<byte>> PeekAsync(CancellationToken cancellationToken)
        => await _first.Task.WaitAsync(cancellationToken).ConfigureAwait(false);

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(Name);
        return _inner.SendAsync(wire, cancellationToken);
    }

    private void OnInnerDatagram(ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        byte[] owned = datagram.ToArray();
        _first.TrySetResult(owned);
        _queue.Writer.TryWrite(owned);
    }

    private void OnInnerClosed(Exception? error)
    {
        _first.TrySetException(error ?? new IOException("the carrier closed before its first datagram arrived"));
        _queue.Writer.TryComplete(error);
    }

    private async Task PumpAsync()
    {
        try
        {
            while (await _queue.Reader.WaitToReadAsync().ConfigureAwait(false))
            {
                while (_queue.Reader.TryRead(out byte[]? packet))
                {
                    Action<ReadOnlyMemory<byte>>? handlers;
                    lock (_gate) handlers = _datagramReceived;
                    if (handlers is null) continue;
                    try { handlers(packet.AsMemory()); } catch (Exception) { }
                }
            }
        }
        catch (Exception)
        {
        }
        Exception? error = null;
        try { await _queue.Reader.Completion.ConfigureAwait(false); } catch (Exception ex) { error = ex; }
        Action<Exception?>? closed;
        lock (_gate)
        {
            _closedDelivered = true;
            _closeError = error;
            closed = _closedHandlers;
            _closedHandlers = null;
        }
        if (closed is null) return;
        foreach (Action<Exception?> handler in closed.GetInvocationList())
        {
            try { handler(error); } catch (Exception) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _inner.DatagramReceived -= OnInnerDatagram;
        _inner.Closed -= OnInnerClosed;
        _first.TrySetCanceled();
        await _inner.DisposeAsync().ConfigureAwait(false);
        _queue.Writer.TryComplete();
        Task? pump = _pump;
        if (pump is not null)
        {
            try { await pump.ConfigureAwait(false); } catch (Exception) { }
        }
    }
}
