using System.Net;
using System.Threading.Channels;
using Lingran.Client.Net;
using Lingran.Entry;

namespace Lingran.Tun.Host;

/// <summary>
/// Proxy UDP transport for the TUN pipeline. Each NAT local port is bound to one IEntryUdpFlow opened by
/// the injected opener on first send. Outbound datagrams are sent through that flow and replies are
/// copied into a bounded queue for the NAT. Release cancels and disposes the bound flow asynchronously;
/// transport failures drop the binding and fail the send so the pipeline fails closed.
/// </summary>
public sealed class ProxyUdpTransport : IDatagramTransport
{
    private readonly Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>> _openFlow;
    private readonly int _maxFlows;
    private readonly TimeSpan _openTimeout;
    private readonly Channel<UpstreamDatagram> _replies;
    private readonly object _gate = new();
    private readonly Dictionary<int, FlowBinding> _bindings = new();
    private readonly HashSet<Task> _pendingDisposals = [];
    private Task? _disposeTask;
    private int _disposed;
    private int _peakFlows;
    private long _flowsOpened;
    private long _flowsClosed;
    private long _flowOpenFailures;
    private long _sendFailures;
    private long _receiveFailures;
    private long _disposeFailures;
    private long _flowsDisposed;
    private long _outboundDatagrams;
    private long _outboundBytes;
    private long _inboundDatagrams;
    private long _inboundBytes;
    private long _released;
    private long _droppedTableFull;
    private long _droppedQueueFull;
    private long _droppedUnknownPort;

    public ProxyUdpTransport(
        Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>> openFlow,
        int maxFlows = 1024,
        int receiveQueueCapacity = 1024,
        TimeSpan? openTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(openFlow);
        if (maxFlows < 1) throw new ArgumentOutOfRangeException(nameof(maxFlows));
        if (receiveQueueCapacity < 1) throw new ArgumentOutOfRangeException(nameof(receiveQueueCapacity));
        TimeSpan timeout = openTimeout ?? TimeSpan.FromSeconds(10);
        if (timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(openTimeout));
        _openFlow = openFlow;
        _maxFlows = maxFlows;
        _openTimeout = timeout;
        _replies = Channel.CreateBounded<UpstreamDatagram>(new BoundedChannelOptions(receiveQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
    }

    /// <summary>
    /// Sends one datagram for the exact NAT flow. The first send for a local port opens the upstream flow
    /// with the flow's source and destination endpoints; later sends reuse it. A zero-length datagram is valid.
    /// </summary>
    public async ValueTask SendAsync(int localPort, FlowKey flow, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        if ((uint)localPort > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(localPort));
        if (flow.Protocol != IpProtocol.Udp) throw new ArgumentException("The proxy UDP transport only accepts UDP flows.", nameof(flow));
        Task<IEntryUdpFlow> flowTask;
        FlowBinding binding;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed != 0, this);
            if (!_bindings.TryGetValue(localPort, out binding!))
            {
                if (_bindings.Count >= _maxFlows)
                {
                    Interlocked.Increment(ref _droppedTableFull);
                    throw new IOException("The UDP proxy flow table is full.");
                }
                binding = new FlowBinding(localPort, flow);
                _bindings.Add(localPort, binding);
                Interlocked.Increment(ref _flowsOpened);
                int active = _bindings.Count;
                if (active > _peakFlows) _peakFlows = active;
            }
            else if (binding.Flow != flow)
            {
                Interlocked.Increment(ref _droppedUnknownPort);
                throw new IOException("The UDP proxy flow binding does not match the requested flow.");
            }
            flowTask = binding.FlowTask ??= OpenFlowAsync(binding, cancellationToken);
        }

        IEntryUdpFlow upstream;
        try
        {
            upstream = await flowTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            throw new IOException("The UDP proxy flow could not be opened.", exception);
        }

        try
        {
            await upstream.SendAsync(payload, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            Interlocked.Increment(ref _sendFailures);
            if (DetachBinding(binding))
            {
                CloseBinding(binding);
                StartDispose(binding);
            }
            throw new IOException("The UDP proxy flow failed to send the datagram.", exception);
        }
        Interlocked.Increment(ref _outboundDatagrams);
        Interlocked.Add(ref _outboundBytes, payload.Length);
    }

    /// <summary>This transport requires the flow-preserving send overload; endpoint-only sends are rejected fail-closed.</summary>
    public ValueTask SendAsync(int localPort, DatagramEndpoint remote, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        => ValueTask.FromException(new NotSupportedException("The proxy UDP transport requires SendAsync with the original FlowKey."));

    /// <summary>Returns the next upstream reply, or null once the transport has been disposed.</summary>
    public async ValueTask<UpstreamDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            try
            {
                if (!await _replies.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    return null;
                if (_replies.Reader.TryRead(out UpstreamDatagram datagram))
                    return datagram;
            }
            catch (ChannelClosedException)
            {
                return null;
            }
        }
    }

    /// <summary>Releases the binding for one NAT local port, cancelling and disposing its upstream flow. Idempotent.</summary>
    public void Release(int localPort)
    {
        FlowBinding? binding;
        lock (_gate)
        {
            if (!_bindings.Remove(localPort, out binding))
                return;
        }
        Interlocked.Increment(ref _released);
        CloseBinding(binding);
        StartDispose(binding);
    }

    /// <summary>Cancels every binding, completes the reply queue, and waits for bound flows to be disposed.</summary>
    public ValueTask DisposeAsync()
    {
        Task disposal;
        lock (_gate)
        {
            _disposeTask ??= DisposeCoreAsync();
            disposal = _disposeTask;
        }
        return new ValueTask(disposal);
    }

    /// <summary>Returns the current adapter counters.</summary>
    public ProxyUdpTransportSnapshot GetSnapshot()
    {
        int active;
        lock (_gate) active = _bindings.Count;
        return new ProxyUdpTransportSnapshot
        {
            ActiveFlows = active,
            PeakFlows = _peakFlows,
            FlowsOpened = Interlocked.Read(ref _flowsOpened),
            FlowsClosed = Interlocked.Read(ref _flowsClosed),
            FlowOpenFailures = Interlocked.Read(ref _flowOpenFailures),
            SendFailures = Interlocked.Read(ref _sendFailures),
            ReceiveFailures = Interlocked.Read(ref _receiveFailures),
            DisposeFailures = Interlocked.Read(ref _disposeFailures),
            OutboundDatagrams = Interlocked.Read(ref _outboundDatagrams),
            OutboundBytes = Interlocked.Read(ref _outboundBytes),
            InboundDatagrams = Interlocked.Read(ref _inboundDatagrams),
            InboundBytes = Interlocked.Read(ref _inboundBytes),
            Released = Interlocked.Read(ref _released),
            DroppedTableFull = Interlocked.Read(ref _droppedTableFull),
            DroppedQueueFull = Interlocked.Read(ref _droppedQueueFull),
            DroppedUnknownPort = Interlocked.Read(ref _droppedUnknownPort),
        };
    }

    private async Task<IEntryUdpFlow> OpenFlowAsync(FlowBinding binding, CancellationToken callerToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(binding.Cts.Token, callerToken);
        linked.CancelAfter(_openTimeout);
        IEntryUdpFlow? flow = null;
        bool accepted = false;
        try
        {
            flow = await _openFlow(
                new IPEndPoint(binding.Flow.SourceAddress.ToIPAddress(), binding.Flow.SourcePort),
                new IPEndPoint(binding.Flow.DestinationAddress.ToIPAddress(), binding.Flow.DestinationPort),
                linked.Token).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The UDP flow opener returned null.");
            lock (_gate)
            {
                if (!binding.IsClosed && _bindings.TryGetValue(binding.LocalPort, out FlowBinding? current) && ReferenceEquals(current, binding))
                {
                    binding.Upstream = flow;
                    accepted = true;
                }
            }
            if (!accepted)
            {
                await DisposeFlowAsync(flow).ConfigureAwait(false);
                flow = null;
                throw new OperationCanceledException("The UDP proxy binding was released while its flow was opening.");
            }
            binding.ReceiveTask = ReceiveLoopAsync(binding, flow);
            return flow;
        }
        catch (Exception exception)
        {
            if (!binding.IsClosed)
            {
                Interlocked.Increment(ref _flowOpenFailures);
                if (flow is not null)
                {
                    await DisposeFlowAsync(flow).ConfigureAwait(false);
                    flow = null;
                }
                if (DetachBinding(binding))
                {
                    CloseBinding(binding);
                    StartDispose(binding);
                }
            }
            else if (flow is not null)
            {
                await DisposeFlowAsync(flow).ConfigureAwait(false);
            }
            if (exception is OperationCanceledException && !callerToken.IsCancellationRequested && !binding.IsClosed)
                throw new TimeoutException("The UDP proxy flow could not be opened in time.", exception);
            throw;
        }
    }

    private async Task ReceiveLoopAsync(FlowBinding binding, IEntryUdpFlow flow)
    {
        try
        {
            while (!binding.IsClosed)
            {
                EntryDatagram? datagram;
                try
                {
                    datagram = await flow.ReceiveAsync(binding.Cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (binding.IsClosed)
                {
                    break;
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref _receiveFailures);
                    break;
                }
                if (datagram is null) break;
                ReadOnlyMemory<byte> payload = datagram.Value.Payload;
                byte[] copy = payload.ToArray();
                var upstream = new UpstreamDatagram(
                    binding.LocalPort,
                    new DatagramEndpoint(binding.Flow.DestinationAddress, binding.Flow.DestinationPort),
                    copy);
                if (_replies.Writer.TryWrite(upstream))
                {
                    Interlocked.Increment(ref _inboundDatagrams);
                    Interlocked.Add(ref _inboundBytes, copy.Length);
                }
                else
                {
                    Interlocked.Increment(ref _droppedQueueFull);
                }
            }
        }
        finally
        {
            if (DetachBinding(binding))
            {
                CloseBinding(binding);
                StartDispose(binding);
            }
        }
    }

    private async Task DisposeCoreAsync()
    {
        FlowBinding[] bindings;
        lock (_gate)
        {
            _disposed = 1;
            bindings = [.. _bindings.Values];
            _bindings.Clear();
        }
        foreach (FlowBinding binding in bindings)
        {
            CloseBinding(binding);
            StartDispose(binding);
        }
        _replies.Writer.TryComplete();
        while (true)
        {
            Task[] pending;
            lock (_gate) pending = _pendingDisposals.Where(static task => !task.IsCompleted).ToArray();
            if (pending.Length == 0) break;
            try { await Task.WhenAll(pending).ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private bool DetachBinding(FlowBinding binding)
    {
        lock (_gate)
        {
            if (_bindings.TryGetValue(binding.LocalPort, out FlowBinding? current) && ReferenceEquals(current, binding))
            {
                _bindings.Remove(binding.LocalPort);
                return true;
            }
            return false;
        }
    }

    private void CloseBinding(FlowBinding binding)
    {
        if (Interlocked.Exchange(ref binding.Closed, 1) == 0)
        {
            Interlocked.Increment(ref _flowsClosed);
            try { binding.Cts.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    private void StartDispose(FlowBinding binding)
    {
        if (Interlocked.Exchange(ref binding.DisposeStarted, 1) != 0)
            return;
        Task disposal = DisposeBindingAsync(binding);
        lock (_gate) _pendingDisposals.Add(disposal);
        _ = disposal.ContinueWith(
            completed => { lock (_gate) _pendingDisposals.Remove(completed); },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private async Task DisposeBindingAsync(FlowBinding binding)
    {
        IEntryUdpFlow? flow = binding.Upstream;
        if (flow is null && binding.FlowTask is { } opening)
        {
            try { flow = await opening.WaitAsync(_openTimeout + TimeSpan.FromSeconds(1)).ConfigureAwait(false); }
            catch (Exception) { }
        }
        if (flow is not null)
            await DisposeFlowAsync(flow).ConfigureAwait(false);
    }

    private async ValueTask DisposeFlowAsync(IEntryUdpFlow flow)
    {
        try
        {
            await flow.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _disposeFailures);
        }
        finally
        {
            Interlocked.Increment(ref _flowsDisposed);
        }
    }

    private sealed class FlowBinding
    {
        public FlowBinding(int localPort, FlowKey flow)
        {
            LocalPort = localPort;
            Flow = flow;
        }

        public int LocalPort { get; }
        public FlowKey Flow { get; }
        public CancellationTokenSource Cts { get; } = new();
        public Task<IEntryUdpFlow>? FlowTask;
        public IEntryUdpFlow? Upstream;
        public Task? ReceiveTask;
        public int Closed;
        public int DisposeStarted;
        public bool IsClosed => Volatile.Read(ref Closed) != 0;
    }
}
