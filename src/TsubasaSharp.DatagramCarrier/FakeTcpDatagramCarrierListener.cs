using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.FakeTcp;

namespace TsubasaSharp.DatagramCarrier;

/// <summary>Options for the accepted-flow fake-TCP carrier listener.</summary>
public sealed record FakeTcpDatagramCarrierListenerOptions
{
    /// <summary>Options for the underlying DatagramTcpListener. Its SynGate is replaced by the explicitly supplied admission gate.</summary>
    public DatagramTcpListenerOptions Listener { get; init; } = new();

    /// <summary>Bound on queued wire datagrams for one remote flow before its carrier is accepted.</summary>
    public int FlowQueueCapacity { get; init; } = 256;

    /// <summary>Initial Cap312 negotiation state for newly accepted carriers.</summary>
    public bool UsesCap312 { get; init; }
}

/// <summary>
/// Server-side adapter over DatagramTcpListener. Incoming payloads are demultiplexed by
/// remote IP and port into one accepted fake-TCP carrier per flow. Admission remains the
/// listener SYN-gate check; no new flow is published to AcceptAsync before an admitted
/// client sends payload. Each flow keeps its first datagrams buffered until accepted and
/// until its carrier gets a DatagramReceived subscriber.
/// </summary>
public sealed class FakeTcpDatagramCarrierListener : IAsyncDisposable
{
    private readonly IFakeTcpListenerWire _wire;
    private readonly object _gate = new();
    private readonly Dictionary<TcpFlowEndPoint, Flow> _flows = new();
    private readonly Channel<Flow> _accepted = Channel.CreateUnbounded<Flow>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
    private readonly CancellationTokenSource _cts = new();
    private readonly int _flowQueueCapacity;
    private readonly bool _initialUsesCap312;
    private readonly Thread? _pumpThread;
    private bool _directSink;
    private readonly TaskCompletionSource _pumpDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _open = true;
    private Exception? _closingError;
    private Exception? _terminalError;
    private int _pumpThreadId;
    private long _droppedDatagrams;

    private FakeTcpDatagramCarrierListener(IFakeTcpListenerWire wire, int flowQueueCapacity, bool usesCap312)
    {
        _wire = wire;
        _flowQueueCapacity = flowQueueCapacity;
        _initialUsesCap312 = usesCap312;
        _directSink = wire.TryInstallDatagramSink(OnSinkDatagram, OnSinkClosed);
        if (!_directSink)
        {
            _pumpThread = new Thread(PumpLoop)
            {
                IsBackground = true,
                Name = "tsubasa-faketcp-listener",
            };
            _pumpThread.Start();
        }
    }

    /// <summary>
    /// Binds the raw fake-TCP listener and starts accepting admitted flows. <paramref name="synGate"/>
    /// is mandatory and replaces any gate on the supplied listener options. IPv4 and IPv6 follow
    /// DatagramTcpListener.Bind, including the capability probe and privilege requirements.
    /// </summary>
    public static FakeTcpDatagramCarrierListener Bind(
        ushort port,
        uint baseInitialSequenceNumber,
        FakeTcpSynGate synGate,
        FakeTcpDatagramCarrierListenerOptions? options = null,
        IPAddress? localAddress = null)
    {
        ArgumentNullException.ThrowIfNull(synGate);
        options ??= new FakeTcpDatagramCarrierListenerOptions();
        if (options.FlowQueueCapacity <= 0) throw new ArgumentOutOfRangeException(nameof(options), "FlowQueueCapacity must be positive");
        ArgumentNullException.ThrowIfNull(options.Listener);
        if (options.Listener.SynGate is not null && !ReferenceEquals(options.Listener.SynGate, synGate))
            throw new ArgumentException("the listener options contain a different SynGate; pass the gate only as the synGate argument", nameof(options));
        Action<IPEndPoint>? callerPeerClosed = options.Listener.PeerClosed;
        object callbackGate = new();
        FakeTcpDatagramCarrierListener? created = null;
        List<IPEndPoint> pendingClosures = new();
        Action<IPEndPoint> peerClosed = remote =>
        {
            if (callerPeerClosed is not null)
            {
                try
                {
                    callerPeerClosed(remote);
                }
                catch (Exception)
                {
                }
            }
            FakeTcpDatagramCarrierListener? target;
            lock (callbackGate)
            {
                target = created;
                if (target is null)
                {
                    pendingClosures.Add(remote);
                    return;
                }
            }
            target.NotifyPeerClosed(remote);
        };
        DatagramTcpListenerOptions listenerOptions = options.Listener with { SynGate = synGate, PeerClosed = peerClosed };
        DatagramTcpListener listener = DatagramTcpListener.Bind(port, baseInitialSequenceNumber, listenerOptions, localAddress);
        try
        {
            AddressFamily family = localAddress?.AddressFamily == AddressFamily.InterNetworkV6
                ? AddressFamily.InterNetworkV6
                : AddressFamily.InterNetwork;
            IPAddress boundAddress = localAddress ?? (family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any);
            DatagramTcpListenerWire wire = new(listener, new IPEndPoint(boundAddress, listener.Port));
            FakeTcpDatagramCarrierListener adapter = new(wire, options.FlowQueueCapacity, options.UsesCap312);
            IPEndPoint[] toDeliver;
            lock (callbackGate)
            {
                created = adapter;
                toDeliver = pendingClosures.ToArray();
                pendingClosures.Clear();
            }
            foreach (IPEndPoint remote in toDeliver)
                adapter.NotifyPeerClosed(remote);
            return adapter;
        }
        catch
        {
            listener.Dispose();
            throw;
        }
    }

    internal static FakeTcpDatagramCarrierListener CreateForTest(IFakeTcpListenerWire wire, int flowQueueCapacity = 256, bool usesCap312 = false)
    {
        ArgumentNullException.ThrowIfNull(wire);
        if (flowQueueCapacity <= 0) throw new ArgumentOutOfRangeException(nameof(flowQueueCapacity));
        return new FakeTcpDatagramCarrierListener(wire, flowQueueCapacity, usesCap312);
    }

    public int Port => _wire.Port;
    public AddressFamily AddressFamily => _wire.AddressFamily;
    public IPEndPoint LocalEndPoint => _wire.LocalEndPoint;
    public int FlowQueueCapacity => _flowQueueCapacity;
    public int DroppedDatagrams => (int)Math.Min(int.MaxValue, Interlocked.Read(ref _droppedDatagrams));

    public bool IsOpen
    {
        get
        {
            lock (_gate) return _open;
        }
    }

    public int ActiveFlows
    {
        get
        {
            lock (_gate) return _flows.Count;
        }
    }

    public int PeerCount => _wire.PeerCount;

    /// <summary>For tests that need to observe the listener pump exiting after disposal.</summary>
    internal Task PumpCompletion => _pumpDone.Task;

    /// <summary>
    /// Waits for the next admitted remote flow and returns its carrier. The returned carrier
    /// is started but buffers datagrams until DatagramReceived has a subscriber, so the
    /// first session packet that created the flow is not lost. Flows that closed before
    /// acceptance are skipped. Cancellation only cancels this wait, not the listener.
    /// </summary>
    public async ValueTask<FakeTcpDatagramCarrier> AcceptAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Flow flow;
            try
            {
                flow = await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                throw TerminalException();
            }
            if (flow.TryCreateCarrier(out FakeTcpDatagramCarrier? carrier))
                return carrier!;
        }
    }

    /// <summary>Stops the listener, aborts every active flow carrier with a graceful Closed(null), and completes the pump.</summary>
    public async ValueTask DisposeAsync()
    {
        RequestClose(null);
        if (Environment.CurrentManagedThreadId != Volatile.Read(ref _pumpThreadId))
            await _pumpDone.Task.ConfigureAwait(false);
    }

    private void PumpLoop()
    {
        Volatile.Write(ref _pumpThreadId, Environment.CurrentManagedThreadId);
        try
        {
            while (true)
            {
                if (!IsOpen) break;
                DatagramTcpDatagram? datagram;
                try
                {
                    datagram = _wire.ReceiveBlocking(_cts.Token);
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
                if (datagram is null)
                {
                    RequestClose(null);
                    break;
                }
                try
                {
                    Dispatch(datagram);
                }
                catch (Exception ex)
                {
                    if (IsOpen) RequestClose(ex);
                    break;
                }
            }
        }
        finally
        {
            Finish();
            _pumpDone.TrySetResult();
        }
    }

    private void OnSinkDatagram(DatagramTcpDatagram datagram)
    {
        try
        {
            Dispatch(datagram);
        }
        catch (Exception ex)
        {
            if (IsOpen) RequestClose(ex);
        }
    }

    private void OnSinkClosed(Exception? error)
    {
        if (IsOpen)
            RequestClose(error ?? new IOException("fake-TCP listener transport closed"));
    }

    private void Dispatch(DatagramTcpDatagram datagram)
    {
        TcpFlowEndPoint remote = datagram.RemoteFlowEndPoint;
        Flow? flow = null;
        bool createdFlow = false;
        lock (_gate)
        {
            if (!_open) return;
            _flows.TryGetValue(remote, out flow);
        }
        if (flow is null)
        {
            if (!_wire.IsPeerEstablished(remote.Address, remote.Port))
            {
                Interlocked.Increment(ref _droppedDatagrams);
                return;
            }
            lock (_gate)
            {
                if (!_open) return;
                if (!_flows.TryGetValue(remote, out flow))
                {
                    flow = new Flow(this, remote.Address, remote.Port, _flowQueueCapacity);
                    _flows.Add(remote, flow);
                    createdFlow = true;
                }
            }
        }
        if (!flow.TryEnqueue(datagram.Payload))
            Interlocked.Increment(ref _droppedDatagrams);
        if (createdFlow)
            flow.TryPublish(_accepted.Writer);
    }

    private void RequestClose(Exception? error)
    {
        bool stopInline;
        lock (_gate)
        {
            if (!_open) return;
            _open = false;
            _closingError = error;
            stopInline = _directSink || _pumpThread is null;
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
        if (stopInline)
        {
            Finish();
            _pumpDone.TrySetResult();
        }
    }

    private void Finish()
    {
        Flow[] flows;
        Exception? error;
        lock (_gate)
        {
            _open = false;
            _terminalError = _closingError;
            error = _terminalError;
            flows = new Flow[_flows.Count];
            _flows.Values.CopyTo(flows, 0);
            _flows.Clear();
        }
        foreach (Flow flow in flows)
            flow.Abort(error);
        _accepted.Writer.TryComplete();
    }

    private bool FlowClosed(Flow flow)
    {
        bool removed;
        TcpFlowEndPoint key = new(flow.RemoteAddress, flow.RemotePort);
        lock (_gate)
        {
            removed = _flows.TryGetValue(key, out Flow? current) &&
                ReferenceEquals(current, flow) &&
                _flows.Remove(key);
        }
        if (removed && IsOpen)
        {
            try
            {
                _wire.ClosePeer(flow.RemoteAddress, flow.RemotePort);
            }
            catch (Exception)
            {
            }
        }
        return removed;
    }

    internal void NotifyPeerClosed(IPEndPoint remote)
    {
        ArgumentNullException.ThrowIfNull(remote);
        TcpAddress address = remote.AddressFamily == AddressFamily.InterNetwork
            ? TcpAddress.From(Ipv4Address.FromIPAddress(remote.Address))
            : TcpAddress.From(Ipv6Address.FromIPAddress(remote.Address));
        Flow? flow;
        lock (_gate)
            _flows.Remove(new TcpFlowEndPoint(address, (ushort)remote.Port), out flow);
        flow?.Abort(new IOException("the fake-TCP server peer is no longer established"));
    }

    private bool Send(TcpAddress remote, ushort port, ReadOnlyMemory<byte> datagram)
    {
        return _wire.Send(remote, port, datagram);
    }

    private bool SetUsesCap312(TcpAddress remote, ushort port, bool value)
    {
        return _wire.SetUsesCap312(remote, port, value);
    }

    private bool FlowUsesCap312 => _initialUsesCap312;

    private Exception TerminalException()
    {
        Exception? error;
        lock (_gate)
            error = _terminalError;
        if (error is not null)
            return new IOException("the fake-TCP carrier listener stopped accepting flows", error);
        return new ObjectDisposedException(nameof(FakeTcpDatagramCarrierListener), "the fake-TCP carrier listener is closed");
    }

    private sealed class Flow : IInlineFakeTcpCarrierWire
    {
        private readonly FakeTcpDatagramCarrierListener _owner;
        private readonly TcpAddress _remoteAddress;
        private readonly ushort _remotePort;
        private readonly Queue<byte[]> _queue = new();
        private FakeTcpDatagramCarrier? _inlineCarrier;
        private readonly SemaphoreSlim _available = new(0);
        private readonly int _capacity;
        private readonly object _gate = new();
        private bool _closed;
        private bool _carrierCreated;
        private Exception? _abortError;

        public Flow(FakeTcpDatagramCarrierListener owner, TcpAddress remoteAddress, ushort remotePort, int capacity)
        {
            _owner = owner;
            _remoteAddress = remoteAddress;
            _remotePort = remotePort;
            RemoteEndPoint = new IPEndPoint(remoteAddress.ToIPAddress(), remotePort);
            _capacity = capacity;
        }

        public AddressFamily AddressFamily => RemoteEndPoint.AddressFamily;
        public IPEndPoint LocalEndPoint => _owner.LocalEndPoint;
        public IPEndPoint RemoteEndPoint { get; }
        public int RemoteMaximumSegmentSize => _owner._wire.RemoteMaximumSegmentSize(_remoteAddress, _remotePort);
        internal TcpAddress RemoteAddress => _remoteAddress;
        internal ushort RemotePort => _remotePort;

        public bool IsOpen
        {
            get
            {
                lock (_gate)
                    return !_closed && _owner.IsOpen;
            }
        }

        public bool TryEnqueue(byte[] payload)
        {
            FakeTcpDatagramCarrier? inline;
            lock (_gate)
            {
                if (_closed) return false;
                if (_queue.Count >= _capacity) return false;
                _queue.Enqueue(payload);
                inline = _inlineCarrier;
                Monitor.PulseAll(_gate);
            }
            _available.Release();
            inline?.OnInlineWireChanged();
            return true;
        }

        public void AttachInlineCarrier(FakeTcpDatagramCarrier carrier)
        {
            lock (_gate) _inlineCarrier = carrier;
        }

        public bool InlineEnded
        {
            get
            {
                lock (_gate) return _closed && _queue.Count == 0;
            }
        }

        public bool InlineClosed
        {
            get
            {
                lock (_gate) return _closed;
            }
        }

        public Exception? InlineCloseError
        {
            get
            {
                lock (_gate)
                    return _abortError is null ? null : new IOException("the fake-TCP listener flow ended", _abortError);
            }
        }

        public bool TryTakeInline(out byte[]? payload, out bool ended, out Exception? error)
        {
            lock (_gate)
            {
                if (_queue.Count > 0)
                {
                    payload = _queue.Dequeue();
                    ended = false;
                    error = null;
                    return true;
                }
                if (_closed)
                {
                    payload = null;
                    ended = true;
                    error = _abortError is null ? null : new IOException("the fake-TCP listener flow ended", _abortError);
                    return false;
                }
                payload = null;
                ended = false;
                error = null;
                return false;
            }
        }

        public bool TryPublish(ChannelWriter<Flow> writer)
        {
            lock (_gate)
            {
                if (_closed) return false;
                return writer.TryWrite(this);
            }
        }

        public bool TryCreateCarrier(out FakeTcpDatagramCarrier? carrier)
        {
            lock (_gate)
            {
                if (_closed || _carrierCreated)
                {
                    carrier = null;
                    return false;
                }
                _carrierCreated = true;
            }
            try
            {
                carrier = new FakeTcpDatagramCarrier(this, _owner.FlowUsesCap312, inlineDelivery: true);
                carrier.OnInlineWireChanged();
                return true;
            }
            catch (Exception ex)
            {
                Abort(ex);
                throw;
            }
        }

        public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
        {
            while (true)
            {
                lock (_gate)
                {
                    if (_queue.Count > 0) return _queue.Dequeue();
                    if (_closed)
                    {
                        Exception? error = _abortError;
                        if (error is not null)
                            throw new IOException("the fake-TCP listener flow ended", error);
                        return null;
                    }
                }
                await _available.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public byte[]? ReceiveBlocking(CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                while (true)
                {
                    if (_queue.Count > 0) return _queue.Dequeue();
                    if (_closed)
                    {
                        Exception? error = _abortError;
                        if (error is not null)
                            throw new IOException("the fake-TCP listener flow ended", error);
                        return null;
                    }
                    cancellationToken.ThrowIfCancellationRequested();
                    Monitor.Wait(_gate, 50);
                }
            }
        }

        public bool TrySend(ReadOnlyMemory<byte> datagram)
        {
            if (!IsOpen) return false;
            try
            {
                return _owner.Send(_remoteAddress, _remotePort, datagram);
            }
            catch (Exception ex)
            {
                Abort(ex);
                return false;
            }
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsOpen) throw new IOException("the fake-TCP carrier flow is closed");
            bool sent;
            try
            {
                sent = _owner.Send(_remoteAddress, _remotePort, datagram);
            }
            catch (Exception ex)
            {
                Abort(ex);
                throw;
            }
            if (!sent)
            {
                IOException error = new("the fake-TCP server peer is no longer established");
                Abort(error);
                throw error;
            }
            return ValueTask.CompletedTask;
        }

        public void SetUsesCap312(bool value) => _owner.SetUsesCap312(_remoteAddress, _remotePort, value);

        public void Close()
        {
            bool notify = false;
            FakeTcpDatagramCarrier? inline;
            lock (_gate)
            {
                if (!_closed)
                {
                    _closed = true;
                    notify = true;
                    Monitor.PulseAll(_gate);
                }
                inline = _inlineCarrier;
            }
            if (notify)
            {
                _available.Release();
                _owner.FlowClosed(this);
                inline?.OnInlineWireChanged();
            }
        }

        public void Abort(Exception? error)
        {
            FakeTcpDatagramCarrier? inline;
            lock (_gate)
            {
                if (_closed) return;
                _closed = true;
                _abortError = error;
                inline = _inlineCarrier;
                Monitor.PulseAll(_gate);
            }
            _available.Release();
            inline?.OnInlineWireChanged();
        }
    }
}
