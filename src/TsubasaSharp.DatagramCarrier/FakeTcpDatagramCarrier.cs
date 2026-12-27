using System.Net;
using System.Net.Sockets;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;

namespace TsubasaSharp.DatagramCarrier;

/// <summary>Options for dialing a fake-TCP datagram carrier.</summary>
public sealed record FakeTcpDatagramCarrierOptions
{
    /// <summary>How long the SYN handshake may take before dialing fails.</summary>
    public TimeSpan DialTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Options passed to <see cref="DatagramTcpConnection.Dial(IPAddress, TimeSpan, uint, DatagramTcpConnectionOptions?)"/> for the selected family.</summary>
    public DatagramTcpConnectionOptions Connection { get; init; } = new();

    /// <summary>Initial Cap312 negotiation state. It is normally set again by the session after negotiation.</summary>
    public bool UsesCap312 { get; init; }
}

/// <summary>
/// Client-side fake-TCP wire carrier. It owns one established unreliable fake-TCP flow,
/// turns each <see cref="SendAsync"/> call into one native fake-TCP segment, and delivers
/// each received payload as one serialized datagram event. It does not perform session
/// cryptography, path selection, retransmission, ordering or reliable stream delivery.
/// </summary>
public sealed class FakeTcpDatagramCarrier : ITransportDatagramCarrier, ITransportCarrierInfo, ITransportCarrierSegmentSize, ITransportCarrierOrderedReassembly, ISynchronousDatagramCarrier
{
    private readonly IFakeTcpCarrierWire _wire;
    private readonly object _gate = new();
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private readonly Thread? _pumpThread;
    private readonly bool _inline;
    private readonly IInlineFakeTcpCarrierWire? _inlineWire;
    private readonly object _inlineGate = new();
    private readonly TaskCompletionSource _pumpDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly string _name;
    private Action<ReadOnlyMemory<byte>>? _datagramReceived;
    private Action<Exception?>? _closed;
    private TaskCompletionSource<bool> _subscriberReady = NewSignal();
    private bool _open = true;
    private bool _closedDelivered;
    private Exception? _closingError;
    private Exception? _terminalError;
    private bool _usesCap312;
    private int _pumpThreadId;
    private int _deliveringThreadId;
    private int _inlineFinished;

    internal FakeTcpDatagramCarrier(IFakeTcpCarrierWire wire, bool usesCap312 = false)
        : this(wire, usesCap312, inlineDelivery: false)
    {
    }

    internal FakeTcpDatagramCarrier(IFakeTcpCarrierWire wire, bool usesCap312, bool inlineDelivery)
    {
        ArgumentNullException.ThrowIfNull(wire);
        _wire = wire;
        _name = wire.AddressFamily == AddressFamily.InterNetworkV6 ? "faketcp-ipv6" : "faketcp-ipv4";
        _usesCap312 = usesCap312;
        if (usesCap312)
            wire.SetUsesCap312(true);
        if (inlineDelivery)
        {
            _inlineWire = wire as IInlineFakeTcpCarrierWire
                ?? throw new ArgumentException("inline delivery requires a push-driven carrier wire", nameof(wire));
            _inline = true;
            _inlineWire.AttachInlineCarrier(this);
            return;
        }
        _pumpThread = new Thread(PumpLoop)
        {
            IsBackground = true,
            Name = "tsubasa-faketcp-carrier",
        };
        _pumpThread.Start();
    }

    /// <summary>Stable carrier name for the selected address family ("faketcp-ipv4" or "faketcp-ipv6").</summary>
    public string Name => _name;

    /// <summary>False once local disposal, peer closure, a wire failure or a listener shutdown has requested closure.</summary>
    public bool IsOpen
    {
        get
        {
            lock (_gate) return _open;
        }
    }

    public AddressFamily AddressFamily => _wire.AddressFamily;
    public IPEndPoint LocalEndPoint => _wire.LocalEndPoint;
    public IPEndPoint RemoteEndPoint => _wire.RemoteEndPoint;
    /// <summary>The remote TCP peer's advertised MSS, used to size Look handshake cuts.</summary>
    public int RemoteMaximumSegmentSize => _wire.RemoteMaximumSegmentSize;
    /// <inheritdoc />
    public bool ReassembleIncoming
    {
        get => _wire.ReassembleIncoming;
        set => _wire.ReassembleIncoming = value;
    }
    TransportCarrierKind ITransportCarrierInfo.Kind => TransportCarrierKind.FakeTcp;

    /// <summary>Whether Cap312 push-run suppression is enabled for this carrier.</summary>
    public bool UsesCap312
    {
        get
        {
            lock (_gate) return _usesCap312;
        }
        set
        {
            lock (_gate)
            {
                if (!_open) return;
                _usesCap312 = value;
                _wire.SetUsesCap312(value);
            }
        }
    }

    /// <summary>
    /// Receives owned wire datagrams. Callbacks are serialized by the single receive pump
    /// and each payload is a fresh array that remains valid after the callback returns.
    /// Early datagrams wait until the first subscriber attaches. No datagram is delivered
    /// after the terminal <see cref="Closed"/> notification.
    /// </summary>
    public event Action<ReadOnlyMemory<byte>>? DatagramReceived
    {
        add
        {
            if (value is null) return;
            lock (_gate)
            {
                _datagramReceived += value;
                Monitor.PulseAll(_gate);
            }
            _subscriberReady.TrySetResult(true);
            if (_inline) PumpInline();
        }
        remove
        {
            lock (_gate)
            {
                _datagramReceived -= value;
                Monitor.PulseAll(_gate);
                if (_datagramReceived is null)
                    _subscriberReady = NewSignal();
            }
        }
    }

    /// <summary>
    /// Fires once after closure has been committed. Null means local disposal or a graceful
    /// wire end; an exception describes an unexpected terminal wire or callback failure.
    /// Subscribing after closure invokes the handler immediately once.
    /// </summary>
    public event Action<Exception?>? Closed
    {
        add
        {
            if (value is null) return;
            bool deliver;
            Exception? error = null;
            lock (_gate)
            {
                deliver = _closedDelivered;
                if (deliver)
                    error = _terminalError;
                else
                    _closed += value;
            }
            if (deliver) value(error);
        }
        remove
        {
            lock (_gate)
                _closed -= value;
        }
    }

    /// <summary>For tests that need to observe the pump exiting after local disposal.</summary>
    internal Task PumpCompletion => _pumpDone.Task;

    /// <summary>
    /// Dials a fake-TCP carrier to <paramref name="server"/> using a SYN token derived from
    /// <paramref name="preSharedKey"/>. IPv4 and IPv6 endpoints use their native FakeTcp
    /// dial path. Cancellation abandons the wait and disposes a connection that finishes
    /// dialing later in the background.
    /// </summary>
    public static async ValueTask<FakeTcpDatagramCarrier> ConnectAsync(
        IPEndPoint server,
        ReadOnlyMemory<byte> preSharedKey,
        FakeTcpDatagramCarrierOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (preSharedKey.IsEmpty) throw new ArgumentException("a pre-shared key is required to create a SYN token", nameof(preSharedKey));
        options ??= new FakeTcpDatagramCarrierOptions();
        if (options.DialTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(options), "DialTimeout must be positive");
        ArgumentNullException.ThrowIfNull(options.Connection);
        if (options.Connection.TimeProvider is null) throw new ArgumentNullException(nameof(options), "Connection.TimeProvider must not be null");
        if (server.Port == 0) throw new ArgumentOutOfRangeException(nameof(server), "the server TCP port must be non-zero");
        if (server.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("the server endpoint must be IPv4 or IPv6", nameof(server));
        cancellationToken.ThrowIfCancellationRequested();

        Task<DatagramTcpConnection> dialTask = Task.Run(() => Dial(server, preSharedKey.Span, options));
        DatagramTcpConnection connection;
        try
        {
            connection = await dialTask.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _ = dialTask.ContinueWith(
                static task =>
                {
                    if (task.Status == TaskStatus.RanToCompletion)
                        task.Result.Dispose();
                    else
                        _ = task.Exception;
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
            throw;
        }

        try
        {
            return new FakeTcpDatagramCarrier(new DatagramTcpConnectionWire(connection), options.UsesCap312, inlineDelivery: true);
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static DatagramTcpConnection Dial(IPEndPoint server, ReadOnlySpan<byte> preSharedKey, FakeTcpDatagramCarrierOptions options)
    {
        uint initialSequenceNumber = FakeTcpSynToken.CreateInitialSequenceNumber(
            preSharedKey, options.Connection.TimeProvider.GetUtcNow());
        if (server.AddressFamily == AddressFamily.InterNetwork)
        {
            Ipv4EndPoint ipv4 = new(Ipv4Address.FromIPAddress(server.Address), (ushort)server.Port);
            return DatagramTcpConnection.Dial(ipv4, options.DialTimeout, initialSequenceNumber, options.Connection);
        }
        Ipv6EndPoint ipv6 = new(Ipv6Address.FromIPAddress(server.Address), (ushort)server.Port);
        return DatagramTcpConnection.Dial(ipv6, options.DialTimeout, initialSequenceNumber, options.Connection);
    }

    /// <summary>
    /// Sends exactly one wire datagram as one final fake-TCP segment. The returned task
    /// completes after the local wire accepted the datagram, not after peer delivery.
    /// Concurrent calls are serialized. After closure this throws ObjectDisposedException.
    /// </summary>
    public async ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        if (wire.IsEmpty) throw new ArgumentException("a carrier datagram must contain at least one byte", nameof(wire));
        int maxPayload = AddressFamily == AddressFamily.InterNetworkV6 ? Ipv6Tcp.MaxPayload : Ipv4Tcp.MaxPayload;
        if (wire.Length > maxPayload) throw new ArgumentOutOfRangeException(nameof(wire), $"a fake-TCP datagram cannot exceed {maxPayload} bytes");
        cancellationToken.ThrowIfCancellationRequested();
        await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                if (!_open) throw ClosedException();
            }
            cancellationToken.ThrowIfCancellationRequested();
            await _wire.SendAsync(wire, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _sendGate.Release();
        }
    }

    /// <inheritdoc />
    public bool TrySend(ReadOnlyMemory<byte> wire)
    {
        if (wire.IsEmpty) return false;
        int maxPayload = AddressFamily == AddressFamily.InterNetworkV6 ? Ipv6Tcp.MaxPayload : Ipv4Tcp.MaxPayload;
        if (wire.Length > maxPayload) return false;
        if (!_sendGate.Wait(0)) return false;
        try
        {
            lock (_gate)
            {
                if (!_open) return false;
            }
            // Wires that complete inline (the production connections and accepted flows) send on
            // the caller's thread; anything that would wait or faults falls back to SendAsync
            // through the carrier's queued send loop, which keeps the existing close semantics.
            try
            {
                return _wire.TrySend(wire);
            }
            catch (Exception)
            {
                return false;
            }
        }
        finally
        {
            _sendGate.Release();
        }
    }

    /// <summary>Locally closes the carrier, releases its wire and completes once the pump has exited and Closed has been dispatched.</summary>
    public async ValueTask DisposeAsync()
    {
        RequestClose(null);
        if (Environment.CurrentManagedThreadId != Volatile.Read(ref _pumpThreadId))
            await _pumpDone.Task.ConfigureAwait(false);
    }

    private void PumpLoop()
    {
        Volatile.Write(ref _pumpThreadId, Environment.CurrentManagedThreadId);
        Queue<byte[]> pending = new();
        try
        {
            while (true)
            {
                while (true)
                {
                    Action<ReadOnlyMemory<byte>>? handlers;
                    byte[]? buffered = null;
                    lock (_gate)
                    {
                        if (!_open) return;
                        handlers = _datagramReceived;
                        if (handlers is not null && pending.Count > 0) buffered = pending.Dequeue();
                    }
                    if (buffered is null) break;
                    try
                    {
                        handlers!(buffered.AsMemory());
                    }
                    catch (Exception ex)
                    {
                        if (IsOpen) RequestClose(ex);
                        return;
                    }
                }

                // With datagrams buffered and no subscriber yet, wait for a subscriber here instead of
                // blocking inside the wire receive; a late subscriber then sees the buffered datagrams
                // immediately and only afterwards does the pump read the wire again.
                bool waitingForSubscriber;
                lock (_gate)
                {
                    if (!_open) return;
                    waitingForSubscriber = pending.Count > 0 && _datagramReceived is null;
                }
                if (waitingForSubscriber)
                {
                    if (!_wire.IsOpen)
                    {
                        // The wire closed before a subscriber attached. Drain any payload the wire
                        // still holds, then surface its terminal state (thrown error, or null for a
                        // graceful end after the buffered datagrams have been delivered).
                        bool ended;
                        try
                        {
                            byte[]? probed = _wire.ReceiveBlocking(_cts.Token);
                            if (probed is not null) pending.Enqueue(probed);
                            ended = probed is null;
                        }
                        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                        {
                            break;
                        }
                        catch (Exception ex)
                        {
                            RequestClose(ex);
                            return;
                        }
                        if (ended)
                        {
                            if (pending.Count > 0)
                            {
                                lock (_gate)
                                {
                                    while (_open && _datagramReceived is null) Monitor.Wait(_gate, 50);
                                }
                                continue;
                            }
                            RequestClose(null);
                            return;
                        }
                        continue;
                    }
                    lock (_gate)
                    {
                        if (_open && pending.Count > 0 && _datagramReceived is null) Monitor.Wait(_gate, 50);
                    }
                    continue;
                }

                byte[]? payload;
                try
                {
                    payload = _wire.ReceiveBlocking(_cts.Token);
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    if (IsOpen) RequestClose(ex);
                    break;
                }
                if (payload is null)
                {
                    if (pending.Count > 0)
                    {
                        // The wire can reach EOF before any subscriber attaches. Early datagrams
                        // must still be delivered in order before Closed; wait for a subscriber
                        // (or local disposal) instead of discarding the buffered packets.
                        lock (_gate)
                        {
                            while (_open && _datagramReceived is null) Monitor.Wait(_gate, 50);
                        }
                        continue;
                    }
                    RequestClose(null);
                    break;
                }
                pending.Enqueue(payload);
            }
        }
        finally
        {
            Finish();
            _pumpDone.TrySetResult();
        }
    }

    private void RequestClose(Exception? error)
    {
        lock (_gate)
        {
            if (!_open) return;
            _open = false;
            _closingError = error;
            _subscriberReady.TrySetResult(true);
            Monitor.PulseAll(_gate);
        }
        try
        {
            _cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        try
        {
            _wire.Close();
        }
        catch (Exception)
        {
        }
        if (_inline && Volatile.Read(ref _deliveringThreadId) != Environment.CurrentManagedThreadId)
            lock (_inlineGate) FinishInline();
    }

    /// <summary>Called by a push-driven wire after it queued or closed; never blocks the caller on a subscriber.</summary>
    internal void OnInlineWireChanged()
    {
        if (!_inline) return;
        lock (_gate)
        {
            if (!_open) return;
        }
        PumpInline();
    }

    private void PumpInline()
    {
        int current = Environment.CurrentManagedThreadId;
        lock (_inlineGate)
        {
            if (Volatile.Read(ref _deliveringThreadId) == current || Volatile.Read(ref _inlineFinished) != 0) return;
            Volatile.Write(ref _deliveringThreadId, current);
            Volatile.Write(ref _pumpThreadId, current);
            try
            {
                DrainInline();
                if (!IsOpen) FinishInline();
            }
            finally
            {
                Volatile.Write(ref _deliveringThreadId, 0);
                Volatile.Write(ref _pumpThreadId, 0);
            }
        }
    }

    private void DrainInline()
    {
        while (true)
        {
            Action<ReadOnlyMemory<byte>>? handlers;
            lock (_gate)
            {
                if (!_open) return;
                handlers = _datagramReceived;
            }
            if (handlers is null)
            {
                // Early datagrams stay queued in the flow until a subscriber arrives. A failed flow
                // completes immediately (like the blocking pump's closed-wire probe); a graceful close
                // waits for a subscriber to consume queued payloads, or completes when the queue is empty.
                if (_inlineWire!.InlineClosed)
                {
                    Exception? closeError = _inlineWire.InlineCloseError;
                    if (closeError is not null)
                    {
                        RequestClose(closeError);
                        return;
                    }
                    if (_inlineWire.InlineEnded)
                    {
                        RequestClose(null);
                        return;
                    }
                }
                return;
            }
            while (true)
            {
                lock (_gate)
                {
                    if (!_open) return;
                    handlers = _datagramReceived;
                }
                if (handlers is null) return;
                bool got = _inlineWire!.TryTakeInline(out byte[]? payload, out bool ended, out Exception? error);
                if (got && payload is not null)
                {
                    try
                    {
                        handlers(payload.AsMemory());
                    }
                    catch (Exception ex)
                    {
                        if (IsOpen) RequestClose(ex);
                    }
                    continue;
                }
                if (ended)
                {
                    RequestClose(error);
                    return;
                }
                return;
            }
        }
    }

    private void FinishInline()
    {
        if (Interlocked.Exchange(ref _inlineFinished, 1) != 0) return;
        int previous = Volatile.Read(ref _pumpThreadId);
        if (previous == 0) Volatile.Write(ref _pumpThreadId, Environment.CurrentManagedThreadId);
        try
        {
            Finish();
            _pumpDone.TrySetResult();
        }
        finally
        {
            if (previous == 0) Volatile.Write(ref _pumpThreadId, 0);
        }
    }

    private void Finish()
    {
        Action<Exception?>? handlers;
        Exception? error;
        lock (_gate)
        {
            _open = false;
            _terminalError = _closingError;
            error = _terminalError;
            _closedDelivered = true;
            handlers = _closed;
            _closed = null;
            _subscriberReady.TrySetResult(true);
            Monitor.PulseAll(_gate);
        }
        if (handlers is null) return;
        foreach (Action<Exception?> handler in handlers.GetInvocationList())
        {
            try
            {
                handler(error);
            }
            catch (Exception)
            {
            }
        }
    }

    private static TaskCompletionSource<bool> NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private static ObjectDisposedException ClosedException() =>
        new(nameof(FakeTcpDatagramCarrier), "the fake-TCP datagram carrier is closed");
}
