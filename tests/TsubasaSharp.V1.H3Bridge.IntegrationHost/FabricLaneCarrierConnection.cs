using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Bridge.IntegrationHost;

/// <summary>Test-only TS1 carrier adapter over an already authenticated H3Bridge loopback lane.</summary>
internal sealed class FabricLaneCarrierConnection : ITs1CarrierConnection
{
    private const int PreAttachPacketCapacity = 64;
    private const int Ts1MinimumPacketSize = 8;

    private readonly OpenedLane _lane;
    private readonly object _gate = new();
    private readonly HostCarrierInboundDispatcher _inbound;
    private readonly Channel<byte[]> _handoff;
    private readonly CancellationTokenSource _pumpCts = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = new();
    private readonly Task _pumpTask;
    private readonly Task _readTask;
    private Task? _laneCloseTask;
    private Task? _disposeTask;
    private bool _terminal;
    private bool _hasReservation;

    public FabricLaneCarrierConnection(OpenedLane lane)
    {
        _lane = lane;
        _inbound = new HostCarrierInboundDispatcher(PreAttachPacketCapacity, OnInboundFault);
        _handoff = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(1)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
        _pumpTask = PumpAsync();
        _readTask = ReadLaneAsync();
    }

    public Ts1CarrierKind Kind => Ts1CarrierKind.QuicHttp3;

    public int Mps => _lane.MaxDatagramPayload;

    public Ts1CarrierSecurityEvidence Security => Ts1CarrierSecurityEvidence.Tls13Authenticated;

    public void Attach(ITs1CarrierObserver observer) => _inbound.Attach(observer);

    public void Abort()
    {
        Terminate(
            new Ts1CarrierClosure(Ts1CarrierCloseReason.LocalClose, "The local TS1 owner aborted the lane carrier."),
            dropInbound: true,
            closeLane: true);
    }

    public int GetTxAllowanceBytes()
    {
        lock (_gate)
        {
            if (_terminal || _hasReservation) return 0;
            return Mps;
        }
    }

    public ValueTask<Ts1CarrierSendResult> SendPacketAsync(
        ReadOnlyMemory<byte> packet,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (packet.Length < Ts1MinimumPacketSize || packet.Length > Mps)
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
            if (!_handoff.Writer.TryWrite(packet.ToArray()))
            {
                _hasReservation = false;
                return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
            }
        }
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
    }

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
        Task? closeTask;
        lock (_gate) closeTask = _laneCloseTask;
        try
        {
            await Task.WhenAll(new[] { _readTask, _pumpTask, closeTask ?? Task.CompletedTask })
                .WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async Task ReadLaneAsync()
    {
        try
        {
            while (true)
            {
                ReadOnlyMemory<byte>? incoming;
                try
                {
                    incoming = await _lane.ReceiveAsync(_pumpCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
                {
                    return;
                }
                catch (FabricProtocolException)
                {
                    Terminate(
                        new Ts1CarrierClosure(Ts1CarrierCloseReason.ProtocolError, "The peer violated the fabric lane framing."),
                        dropInbound: false,
                        closeLane: true);
                    return;
                }
                catch (FabricLaneClosedException)
                {
                    Terminate(
                        new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The fabric lane transport closed."),
                        dropInbound: false,
                        closeLane: false);
                    return;
                }
                catch (Exception)
                {
                    Terminate(
                        new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "Receiving from the fabric lane failed."),
                        dropInbound: false,
                        closeLane: true);
                    return;
                }

                if (incoming is null)
                {
                    Terminate(
                        new Ts1CarrierClosure(Ts1CarrierCloseReason.PeerClose, "The peer closed the fabric lane."),
                        dropInbound: false,
                        closeLane: false);
                    return;
                }

                _inbound.OfferPacket(incoming.Value);
                lock (_gate)
                {
                    if (_terminal) return;
                }
            }
        }
        catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
        {
        }
        catch
        {
            Terminate(
                new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The fabric lane receive pump failed."),
                dropInbound: false,
                closeLane: true);
        }
    }

    private async Task PumpAsync()
    {
        try
        {
            while (await _handoff.Reader.WaitToReadAsync(_pumpCts.Token).ConfigureAwait(false))
            {
                while (_handoff.Reader.TryRead(out byte[]? packet))
                {
                    lock (_gate)
                    {
                        if (_terminal) return;
                    }

                    try
                    {
                        await _lane.SendAsync(packet, _pumpCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (FabricProtocolException)
                    {
                        Terminate(
                            new Ts1CarrierClosure(Ts1CarrierCloseReason.ProtocolError, "The fabric lane rejected an outbound frame."),
                            dropInbound: false,
                            closeLane: true);
                        return;
                    }
                    catch
                    {
                        Terminate(
                            new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The fabric lane could not accept an outbound frame."),
                            dropInbound: false,
                            closeLane: true);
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
            }
        }
        catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
        {
        }
        catch
        {
            Terminate(
                new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The outbound fabric lane pump failed."),
                dropInbound: false,
                closeLane: true);
            return;
        }
        finally
        {
            bool unexpected;
            lock (_gate) unexpected = !_terminal;
            if (unexpected)
            {
                Terminate(
                    new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The outbound fabric lane pump stopped unexpectedly."),
                    dropInbound: false,
                    closeLane: true);
            }
        }
    }

    private void OnInboundFault(Ts1CarrierClosure closure)
    {
        Terminate(closure, dropInbound: true, closeLane: true);
    }

    private void Terminate(Ts1CarrierClosure closure, bool dropInbound, bool closeLane)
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
        if (closeLane) RequestLaneClose();
    }

    private void RequestLaneClose()
    {
        Task closing = Task.Run(async () =>
        {
            try
            {
                await _lane.CloseAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
            }
        });
        lock (_gate) _laneCloseTask = closing;
    }
}
