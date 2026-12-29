using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// Server-side TS1 carrier over an already authenticated <see cref="HttpLaneServerLane"/>. Inbound lane packets
/// are copied into a bounded dispatcher until the single observer attaches; outbound packets use a one-packet
/// reservation pump so this adapter never claims allowance for a packet that the lane has not accepted.
/// </summary>
public sealed class HttpLaneServerCarrierConnection : ITs1CarrierConnection
{
    private const int PreAttachPacketCapacity = 64;
    private readonly HttpLaneServerLane _lane;
    private readonly Ts1CarrierSecurityEvidence _security;
    private readonly object _gate = new();
    private readonly CarrierInboundDispatcher _inbound;
    private readonly Channel<PooledPacket> _handoff;
    private readonly CancellationTokenSource _pumpCts = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = new();
    private readonly Task _pumpTask;
    private bool _terminal;
    private bool _hasReservation;
    private Task? _disposeTask;

    internal HttpLaneServerCarrierConnection(HttpLaneServerLane lane, Ts1CarrierSecurityEvidence security)
    {
        _lane = lane;
        _security = security;
        _inbound = new CarrierInboundDispatcher(PreAttachPacketCapacity, OnInboundFault);
        _handoff = Channel.CreateBounded<PooledPacket>(new BoundedChannelOptions(1)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
        _lane.PacketReceived += OnLanePacket;
        _lane.Closed += OnLaneClosed;
        _pumpTask = PumpAsync();
        // A caller may hand over a lane that already completed before these subscriptions existed.
        if (!_lane.IsOpen && _lane.Closure is { } closure)
        {
            Terminate(CarrierClosureMap.FromLane(closure), dropInbound: false, abortLane: false);
        }
    }

    /// <summary>
    /// Wraps an authenticated server lane with conservative Unknown evidence. Public TS1 session factories reject
    /// this evidence; it is intended for a consumer with a separate carrier-admission policy and for internal
    /// functional-test composition. The built-in <see cref="HttpLaneSessionServer"/> uses the stronger admitted
    /// evidence only after the configured HTTPS/TLS 1.3 guard has passed. This factory never claims TLS 1.3.
    /// </summary>
    public static ITs1CarrierConnection FromAuthenticatedLane(HttpLaneServerLane lane)
    {
        ArgumentNullException.ThrowIfNull(lane);
        return new HttpLaneServerCarrierConnection(
            lane,
            new Ts1CarrierSecurityEvidence(Ts1TransportSecurity.Unknown, Authenticated: true, UsedZeroRtt: false));
    }

    internal static HttpLaneServerCarrierConnection FromServerAdmittedVerifiedLane(HttpLaneServerLane lane)
    {
        ArgumentNullException.ThrowIfNull(lane);
        return new HttpLaneServerCarrierConnection(lane, Ts1CarrierSecurityEvidence.Tls13Authenticated);
    }

    /// <inheritdoc />
    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;

    /// <inheritdoc />
    public int Mps => _lane.MaxPacketSize;

    /// <inheritdoc />
    public Ts1CarrierSecurityEvidence Security => _security;

    /// <inheritdoc />
    public void Attach(ITs1CarrierObserver observer) => _inbound.Attach(observer);

    /// <inheritdoc />
    public void Abort()
    {
        Terminate(
            new Ts1CarrierClosure(Ts1CarrierCloseReason.LocalClose, "The local owner aborted the HTTP lane carrier."),
            dropInbound: true,
            abortLane: true);
    }

    /// <inheritdoc />
    public int GetTxAllowanceBytes()
    {
        lock (_gate)
        {
            if (_terminal || _hasReservation) return 0;
            return Mps;
        }
    }

    /// <inheritdoc />
    public ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (packet.Length < Ts1FrameCodec.MinimumPacketSize || packet.Length > Mps)
        {
            throw new ArgumentOutOfRangeException(nameof(packet), packet.Length, "The packet size is outside this carrier's TS1 packet limits.");
        }

        lock (_gate)
        {
            if (_terminal) return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
            if (_hasReservation)
            {
                throw new InvalidOperationException("A send was attempted without the advertised carrier allowance.");
            }
            _hasReservation = true;
            PooledPacket copy = PooledPacket.Copy(packet);
            if (!_handoff.Writer.TryWrite(copy))
            {
                copy.Return();
                _hasReservation = false;
                return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
            }
        }
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
    }

    /// <inheritdoc />
    public async ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource<bool> waiter;
        lock (_gate)
        {
            if (_terminal || !_hasReservation) return;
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

    /// <inheritdoc />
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
                        lock (_gate)
                        {
                            if (_terminal) return;
                        }
                        try
                        {
                            await _lane.SendPacketAsync(packet.Memory, _pumpCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (HttpLaneClosedException exception) when (exception.Reason == HttpLaneCloseReason.TokenInvalidated)
                        {
                            Terminate(
                                new Ts1CarrierClosure(Ts1CarrierCloseReason.AuthenticationFailed, "The HTTP lane credential is no longer active."),
                                dropInbound: true,
                                abortLane: true);
                            return;
                        }
                        catch
                        {
                            HttpLaneClosure? laneClosure = _lane.Closure;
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

    private void OnLanePacket(HttpLaneServerLane lane, ReadOnlyMemory<byte> packet)
    {
        lock (_gate)
        {
            if (_terminal) return;
        }
        _inbound.OfferPacket(packet);
    }

    private void OnLaneClosed(HttpLaneServerLane lane, HttpLaneClosure closure)
    {
        Terminate(
            CarrierClosureMap.FromLane(closure),
            dropInbound: closure.Reason == HttpLaneCloseReason.TokenInvalidated,
            abortLane: false);
    }

    private void OnInboundFault(Ts1CarrierClosure closure)
    {
        Terminate(closure, dropInbound: false, abortLane: true);
    }

    private void Terminate(Ts1CarrierClosure closure, bool dropInbound, bool abortLane)
    {
        TaskCompletionSource<bool>[] waiters;
        lock (_gate)
        {
            if (_terminal) return;
            _terminal = true;
            _hasReservation = false;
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
        if (abortLane)
        {
            try
            {
                _lane.Abort();
            }
            catch
            {
            }
        }
    }
}
