using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// Client-side TS1 carrier over one established HTTP lane. The lane encoder takes ownership of a complete encoded
/// frame before awaiting bounded queue space; the adapter reserves one advertised slot until that handoff completes,
/// without copying the packet into an adapter handoff queue or running a separate pump.
/// </summary>
internal sealed class HttpLaneCarrierConnection : ITs1CarrierConnection
{
    private const int PreAttachPacketCapacity = 64;
    private readonly HttpLaneClientOptions _options;
    private readonly object _gate = new();
    private readonly CarrierInboundDispatcher _inbound;
    private readonly CancellationTokenSource _sendLifetimeCts = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = new();
    private Task _sendTask = Task.CompletedTask;
    private HttpLaneClient? _lane;
    private Ts1CarrierSecurityEvidence _security = new(Ts1TransportSecurity.Unknown, Authenticated: false, UsedZeroRtt: false);
    private bool _bound;
    private bool _terminal;
    private bool _hasReservation;
    private Task? _disposeTask;

    public HttpLaneCarrierConnection(HttpLaneClientOptions options)
    {
        _options = options;
        _inbound = new CarrierInboundDispatcher(PreAttachPacketCapacity, OnInboundFault);
    }

    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;

    public int Mps => _options.MaxPacketSize;

    public Ts1CarrierSecurityEvidence Security
    {
        get
        {
            lock (_gate) return _security;
        }
    }

    public void Attach(ITs1CarrierObserver observer) => _inbound.Attach(observer);

    public void Abort()
    {
        Terminate(
            new Ts1CarrierClosure(Ts1CarrierCloseReason.LocalClose, "The local owner aborted the HTTP lane carrier."),
            dropInbound: true,
            abortLane: true);
    }

    public void Bind(HttpLaneClient lane, Ts1CarrierSecurityEvidence security)
    {
        ArgumentNullException.ThrowIfNull(lane);
        bool terminal;
        lock (_gate)
        {
            if (_bound) throw new InvalidOperationException("The HTTP lane is already bound to this carrier.");
            _lane = lane;
            _security = security;
            _bound = true;
            terminal = _terminal;
        }
        if (terminal)
        {
            try
            {
                lane.Abort();
            }
            catch
            {
            }
        }
    }

    internal void AcceptPacket(ReadOnlyMemory<byte> packet)
    {
        lock (_gate)
        {
            if (_terminal) return;
        }
        _inbound.OfferPacket(packet);
    }

    internal void AcceptClosure(HttpLaneClosure closure)
    {
        Terminate(CarrierClosureMap.FromLane(closure), dropInbound: false, abortLane: false);
    }

    internal async ValueTask HandshakeFailedAsync()
    {
        Terminate(
            new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The HTTP lane handshake did not produce a carrier."),
            dropInbound: true,
            abortLane: false);
        await DisposeAsync().ConfigureAwait(false);
    }

    public int GetTxAllowanceBytes()
    {
        lock (_gate)
        {
            if (_terminal || !_bound || _hasReservation) return 0;
            return Mps;
        }
    }

    public ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (packet.Length < Ts1FrameCodec.MinimumPacketSize || packet.Length > Mps)
        {
            throw new ArgumentOutOfRangeException(nameof(packet), packet.Length, "The packet size is outside this carrier's TS1 packet limits.");
        }

        HttpLaneClient? lane;
        lock (_gate)
        {
            if (_terminal || !_bound) return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
            if (_hasReservation)
            {
                throw new InvalidOperationException("A send was attempted without the advertised carrier allowance.");
            }
            lane = _lane;
            if (lane is null) return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
            _hasReservation = true;
        }

        ValueTask laneSend;
        try
        {
            // EncodePacketPooled copies synchronously before the lane awaits queue space. From that point the lane
            // owns the complete frame, so this adapter can return Accepted without retaining the caller's buffer.
            laneSend = lane.SendPacketAsync(packet, _sendLifetimeCts.Token);
        }
        catch (Exception exception)
        {
            return ValueTask.FromResult(FailSend(lane, exception));
        }

        if (laneSend.IsCompletedSuccessfully)
        {
            try
            {
                laneSend.GetAwaiter().GetResult();
            }
            catch (Exception exception)
            {
                return ValueTask.FromResult(FailSend(lane, exception));
            }
            return ValueTask.FromResult(CompleteSendSuccess());
        }

        Task observed = ObserveSendAsync(lane, laneSend);
        // Track the handoff even if termination raced with it; disposal best-effort awaits the latest visible task.
        // The token source is intentionally not disposed: a send that passed the terminal check before teardown may
        // still be completing its cancellation registration. The source owns no timers or unmanaged resources.
        lock (_gate) _sendTask = observed;
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
    }

    private async Task ObserveSendAsync(HttpLaneClient lane, ValueTask laneSend)
    {
        try
        {
            await laneSend.ConfigureAwait(false);
            CompleteSendSuccess();
        }
        catch (Exception exception)
        {
            FailSend(lane, exception);
        }
    }

    private Ts1CarrierSendResult CompleteSendSuccess()
    {
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            if (_terminal) return Ts1CarrierSendResult.Accepted;
            _hasReservation = false;
            waiters = TakeAllowanceWaitersLocked();
        }
        Signal(waiters);
        return Ts1CarrierSendResult.Accepted;
    }

    private Ts1CarrierSendResult FailSend(HttpLaneClient lane, Exception exception)
    {
        if (exception is OperationCanceledException && _sendLifetimeCts.IsCancellationRequested)
        {
            return Ts1CarrierSendResult.Closed;
        }
        if (exception is HttpLaneClosedException { Reason: HttpLaneCloseReason.TokenInvalidated })
        {
            Terminate(
                new Ts1CarrierClosure(Ts1CarrierCloseReason.AuthenticationFailed, "The HTTP lane credential is no longer active."),
                dropInbound: true,
                abortLane: true);
            return Ts1CarrierSendResult.Closed;
        }

        HttpLaneClosure? laneClosure = lane.Closure;
        Ts1CarrierClosure closure = laneClosure is not null
            ? CarrierClosureMap.FromLane(laneClosure)
            : new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The HTTP lane could not accept an outbound frame.");
        Terminate(closure, dropInbound: true, abortLane: true);
        return Ts1CarrierSendResult.Closed;
    }

    private TaskCompletionSource<bool>[] TakeAllowanceWaitersLocked()
    {
        if (_allowanceWaiters.Count == 0) return [];
        TaskCompletionSource<bool>[] waiters = _allowanceWaiters.ToArray();
        _allowanceWaiters.Clear();
        return waiters;
    }

    private static void Signal(TaskCompletionSource<bool>[] waiters)
    {
        foreach (TaskCompletionSource<bool> waiter in waiters) waiter.TrySetResult(true);
    }

    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource<bool> waiter;
        lock (_gate)
        {
            if (_terminal || !_bound || !_hasReservation) return;
            waiter = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _allowanceWaiters.Add(waiter);
        }

        try
        {
            using (cancellationToken.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetCanceled(), waiter))
            {
                await waiter.Task.ConfigureAwait(false);
            }
        }
        finally
        {
            lock (_gate) _allowanceWaiters.Remove(waiter);
        }
    }

    public ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            _disposeTask ??= DisposeCoreAsync();
            return new ValueTask(_disposeTask);
        }
    }

    private async Task DisposeCoreAsync()
    {
        Abort();
        HttpLaneClient? lane;
        Task pending;
        lock (_gate)
        {
            lane = _lane;
            pending = _sendTask;
        }
        if (lane is not null)
        {
            try
            {
                await lane.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }
        try
        {
            await pending.ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private void OnInboundFault(Ts1CarrierClosure closure)
    {
        Terminate(closure, dropInbound: false, abortLane: true);
    }

    private void Terminate(Ts1CarrierClosure closure, bool dropInbound, bool abortLane)
    {
        HttpLaneClient? lane;
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            if (_terminal) return;
            _terminal = true;
            _hasReservation = false;
            lane = _lane;
            waiters = TakeAllowanceWaitersLocked();
        }

        try
        {
            _sendLifetimeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        Signal(waiters);
        _inbound.Close(closure, dropInbound);
        if (abortLane && lane is not null)
        {
            try
            {
                lane.Abort();
            }
            catch
            {
            }
        }
    }
}
