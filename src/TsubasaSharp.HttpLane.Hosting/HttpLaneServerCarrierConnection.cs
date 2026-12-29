using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>
/// Server-side TS1 carrier over an already authenticated <see cref="HttpLaneServerLane"/>. Inbound lane packets
/// are delivered directly to the attached observer without an intermediate copy; only pre-attach and concurrently
/// queued offers rent a bounded pooled copy. Outbound packets are handed to the lane's encoder immediately, with one
/// advertised reservation until that handoff completes and no adapter-owned packet copy or handoff channel.
/// </summary>
public sealed class HttpLaneServerCarrierConnection : ITs1CarrierConnection
{
    private const int PreAttachPacketCapacity = 64;
    private readonly HttpLaneServerLane _lane;
    private readonly Ts1CarrierSecurityEvidence _security;
    private readonly object _gate = new();
    private readonly CarrierInboundDispatcher _inbound;
    private readonly CancellationTokenSource _sendLifetimeCts = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = new();
    private Task _sendTask = Task.CompletedTask;
    private bool _terminal;
    private bool _hasReservation;
    private Task? _disposeTask;

    internal HttpLaneServerCarrierConnection(HttpLaneServerLane lane, Ts1CarrierSecurityEvidence security)
    {
        _lane = lane;
        _security = security;
        _inbound = new CarrierInboundDispatcher(PreAttachPacketCapacity, OnInboundFault);
        _lane.PacketReceived += OnLanePacket;
        _lane.Closed += OnLaneClosed;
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
        }

        ValueTask laneSend;
        try
        {
            // EncodePacketPooled copies synchronously before the lane awaits queue space. From that point the lane
            // owns the complete frame, so this adapter can return Accepted without retaining the caller's buffer.
            laneSend = _lane.SendPacketAsync(packet, _sendLifetimeCts.Token);
        }
        catch (Exception exception)
        {
            return ValueTask.FromResult(FailSend(exception));
        }

        if (laneSend.IsCompletedSuccessfully)
        {
            try
            {
                laneSend.GetAwaiter().GetResult();
            }
            catch (Exception exception)
            {
                return ValueTask.FromResult(FailSend(exception));
            }
            return ValueTask.FromResult(CompleteSendSuccess());
        }

        Task observed = ObserveSendAsync(laneSend);
        // Track the handoff even if termination raced with it; disposal best-effort awaits the latest visible task.
        // The token source is intentionally not disposed: a send that passed the terminal check before teardown may
        // still be completing its cancellation registration. The source owns no timers or unmanaged resources.
        lock (_gate) _sendTask = observed;
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
    }

    private async Task ObserveSendAsync(ValueTask laneSend)
    {
        try
        {
            await laneSend.ConfigureAwait(false);
            CompleteSendSuccess();
        }
        catch (Exception exception)
        {
            FailSend(exception);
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

    private Ts1CarrierSendResult FailSend(Exception exception)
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

        HttpLaneClosure? laneClosure = _lane.Closure;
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
        Task pending;
        lock (_gate) pending = _sendTask;
        try
        {
            await pending.ConfigureAwait(false);
        }
        catch
        {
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
