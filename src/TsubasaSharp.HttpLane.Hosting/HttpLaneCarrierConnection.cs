using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// Client-side TS1 carrier over one established HTTP lane. Sending reserves the single advertised packet slot
/// before returning Accepted; one pump hands the owned packet to the lane and releases the slot when the lane has
/// accepted the whole frame. Thus at most one adapter packet is reserved in addition to the lane's own bounded queue.
/// </summary>
internal sealed class HttpLaneCarrierConnection : ITs1CarrierConnection
{
    private const int PreAttachPacketCapacity = 64;
    private readonly HttpLaneClientOptions _options;
    private readonly object _gate = new();
    private readonly CarrierInboundDispatcher _inbound;
    private readonly Channel<PooledPacket> _handoff;
    private readonly CancellationTokenSource _pumpCts = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = new();
    private readonly Task _pumpTask;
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
        _handoff = Channel.CreateBounded<PooledPacket>(new BoundedChannelOptions(1)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
        _pumpTask = PumpAsync();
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

        PooledPacket copy;
        lock (_gate)
        {
            if (_terminal || !_bound) return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
            if (_hasReservation)
            {
                throw new InvalidOperationException("A send was attempted without the advertised carrier allowance.");
            }
            _hasReservation = true;
            copy = PooledPacket.Copy(packet);
        }

        if (!_handoff.Writer.TryWrite(copy))
        {
            copy.Return();
            // A terminal transition completed the handoff channel after the reservation check. This send lost the race.
            lock (_gate)
            {
                if (!_terminal) _hasReservation = false;
            }
            return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
        }
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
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
        lock (_gate) lane = _lane;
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
            await _pumpTask.ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async Task PumpAsync()
    {
        try
        {
            while (await _handoff.Reader.WaitToReadAsync(_pumpCts.Token).ConfigureAwait(false))
            {
                while (_handoff.Reader.TryRead(out PooledPacket packet))
                {
                    try
                    {
                        HttpLaneClient? lane;
                        lock (_gate)
                        {
                            if (_terminal) return;
                            lane = _lane;
                        }
                        if (lane is null)
                        {
                            Terminate(
                                new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The HTTP lane was not bound before sending."),
                                dropInbound: true,
                                abortLane: false);
                            return;
                        }

                        try
                        {
                            await lane.SendPacketAsync(packet.Memory, _pumpCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
                        {
                            return;
                        }
                        catch
                        {
                            HttpLaneClosure? laneClosure = lane.Closure;
                            Ts1CarrierClosure closure = laneClosure is not null
                                ? CarrierClosureMap.FromLane(laneClosure)
                                : new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The HTTP lane could not accept an outbound frame.");
                            Terminate(closure, dropInbound: true, abortLane: true);
                            return;
                        }

                        TaskCompletionSource<bool>[] waiters;
                        lock (_gate)
                        {
                            _hasReservation = false;
                            if (_terminal) return;
                            if (_allowanceWaiters.Count == 0) waiters = [];
                            else
                            {
                                waiters = _allowanceWaiters.ToArray();
                                _allowanceWaiters.Clear();
                            }
                        }
                        foreach (TaskCompletionSource<bool> waiter in waiters) waiter.TrySetResult(true);
                    }
                    finally
                    {
                        packet.Return();
                    }
                }
            }
        }
        catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
        {
        }
        catch
        {
            Terminate(
                new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The outbound HTTP lane pump failed."),
                dropInbound: true,
                abortLane: true);
        }
        finally
        {
            while (_handoff.Reader.TryRead(out PooledPacket leftover)) leftover.Return();
            bool unexpected;
            lock (_gate) unexpected = !_terminal;
            if (unexpected)
            {
                Terminate(
                    new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The outbound HTTP lane pump stopped unexpectedly."),
                    dropInbound: true,
                    abortLane: true);
            }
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
            waiters = _allowanceWaiters.ToArray();
            _allowanceWaiters.Clear();
            _handoff.Writer.TryComplete();
        }

        try
        {
            _pumpCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
        foreach (TaskCompletionSource<bool> waiter in waiters) waiter.TrySetResult(true);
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
