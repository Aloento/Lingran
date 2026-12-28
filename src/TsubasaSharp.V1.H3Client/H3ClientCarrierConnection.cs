using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Client;

/// <summary>
/// Client-side TS1 carrier over one established standard HTTP/3 extended-CONNECT lane. Datagrams are opaque and
/// unreliable: the adapter preserves each complete datagram it accepts, does not retransmit, and relies on TS1
/// for reliability. One reservation and a bounded handoff channel keep outbound memory bounded.
/// </summary>
internal sealed class H3ClientCarrierConnection : ITs1CarrierConnection
{
    private const int PreAttachPacketCapacity = 64;
    private const int MinimumPacketSize = 8;
    private readonly H3ClientSettings _settings;
    private readonly H3HelperSession _session;
    private readonly object _gate = new();
    private readonly CarrierInboundDispatcher _inbound;
    private readonly Channel<byte[]> _handoff;
    private readonly CancellationTokenSource _pumpCts = new();
    private readonly List<TaskCompletionSource<bool>> _allowanceWaiters = [];
    private readonly Task _pumpTask;
    private readonly Task _readTask;
    private bool _terminal;
    private bool _hasReservation;
    private Task? _disposeTask;

    public H3ClientCarrierConnection(H3ClientSettings settings, H3HelperSession session)
    {
        _settings = settings;
        _session = session;
        _inbound = new CarrierInboundDispatcher(PreAttachPacketCapacity, OnInboundFault);
        _handoff = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(1)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
        _pumpTask = PumpAsync();
        _readTask = ReadAsync();
    }

    public Ts1CarrierKind Kind => Ts1CarrierKind.QuicHttp3;

    public int Mps => _settings.MaxPacketSize;

    internal int HelperProcessId => _session.ProcessId;

    public Ts1CarrierSecurityEvidence Security => Ts1CarrierSecurityEvidence.Tls13Authenticated;

    public void Attach(ITs1CarrierObserver observer) => _inbound.Attach(observer);

    public void Abort()
    {
        Terminate(
            new Ts1CarrierClosure(Ts1CarrierCloseReason.LocalClose, "The local owner aborted the HTTP/3 carrier."),
            dropInbound: true);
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
        if (packet.Length < MinimumPacketSize || packet.Length > Mps)
        {
            throw new ArgumentOutOfRangeException(nameof(packet), packet.Length, "The packet size is outside this carrier's TS1 packet limits.");
        }

        byte[] copy;
        lock (_gate)
        {
            if (_terminal) return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
            if (_hasReservation)
            {
                throw new InvalidOperationException("A send was attempted without the advertised carrier allowance.");
            }
            _hasReservation = true;
            copy = packet.ToArray();
        }

        if (!_handoff.Writer.TryWrite(copy))
        {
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
        // Abort is idempotent and also closes the helper's stdin, which is its cooperative stop signal.
        Abort();
        TimeSpan shutdown = TimeSpan.FromMilliseconds(_settings.ShutdownTimeoutMs);
        if (!await AwaitWithTimeoutAsync(_readTask, shutdown).ConfigureAwait(false))
        {
            _session.Kill();
            await AwaitWithTimeoutAsync(_readTask, TimeSpan.FromSeconds(1)).ConfigureAwait(false);
        }
        if (!_session.HasExited)
        {
            await _session.WaitForExitAsync(shutdown).ConfigureAwait(false);
        }
        if (!_session.HasExited)
        {
            _session.Kill();
            await _session.WaitForExitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
        }
        await AwaitWithTimeoutAsync(_pumpTask, TimeSpan.FromSeconds(1)).ConfigureAwait(false);
        _session.Dispose();
    }

    private static async Task<bool> AwaitWithTimeoutAsync(Task task, TimeSpan timeout)
    {
        try
        {
            await task.WaitAsync(timeout).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch
        {
            return true;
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
                        await _session.WriteFrameAsync(H3ClientWire.FrameData, packet, _pumpCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
                    {
                        return;
                    }
                    catch
                    {
                        Terminate(
                            new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The HTTP/3 helper could not accept an outbound datagram frame."),
                            dropInbound: true);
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
                new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The outbound HTTP/3 helper pump failed."),
                dropInbound: true);
        }
        finally
        {
            bool unexpected;
            lock (_gate) unexpected = !_terminal;
            if (unexpected)
            {
                Terminate(
                    new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The outbound HTTP/3 helper pump stopped unexpectedly."),
                    dropInbound: true);
            }
        }
    }

    private async Task ReadAsync()
    {
        try
        {
            while (true)
            {
                H3ClientWire.Frame frame = await _session
                    .ReadFrameAsync(H3ClientWire.MaxFramePayload, _pumpCts.Token)
                    .ConfigureAwait(false);
                switch (frame.Type)
                {
                    case H3ClientWire.FrameData:
                        if (frame.Payload.Length == 0 || frame.Payload.Length > Mps)
                        {
                            Terminate(
                                new Ts1CarrierClosure(
                                    Ts1CarrierCloseReason.ProtocolError,
                                    $"The HTTP/3 helper delivered a {frame.Payload.Length}-byte datagram outside the configured TS1 payload bound {Mps}."),
                                dropInbound: true);
                            return;
                        }
                        lock (_gate)
                        {
                            if (_terminal) return;
                        }
                        _inbound.OfferPacket(frame.Payload);
                        break;
                    case H3ClientWire.FrameClosed:
                        H3ClosedDto? closed = null;
                        try
                        {
                            closed = System.Text.Json.JsonSerializer.Deserialize<H3ClosedDto>(frame.Payload, H3ClientWire.JsonOptions);
                        }
                        catch (System.Text.Json.JsonException)
                        {
                        }
                        Terminate(MapClosed(closed), dropInbound: false);
                        return;
                    case H3ClientWire.FrameError:
                        H3ErrorDto? error = null;
                        try
                        {
                            error = System.Text.Json.JsonSerializer.Deserialize<H3ErrorDto>(frame.Payload, H3ClientWire.JsonOptions);
                        }
                        catch (System.Text.Json.JsonException)
                        {
                        }
                        Terminate(MapError(error), dropInbound: true);
                        return;
                    default:
                        Terminate(
                            new Ts1CarrierClosure(Ts1CarrierCloseReason.ProtocolError, "The HTTP/3 helper sent an unexpected IPC frame type after readiness."),
                            dropInbound: true);
                        return;
                }
            }
        }
        catch (OperationCanceledException) when (_pumpCts.IsCancellationRequested)
        {
        }
        catch (Exception exception) when (exception is IOException or EndOfStreamException or ObjectDisposedException)
        {
            Terminate(
                new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The HTTP/3 helper standard output closed before the carrier was terminated."),
                dropInbound: true);
        }
        catch (Exception exception) when (exception is InvalidDataException or System.Text.Json.JsonException)
        {
            Terminate(
                new Ts1CarrierClosure(Ts1CarrierCloseReason.ProtocolError, "The HTTP/3 helper sent a malformed IPC frame."),
                dropInbound: true);
        }
        catch
        {
            Terminate(
                new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The inbound HTTP/3 helper loop failed."),
                dropInbound: true);
        }
        finally
        {
            bool unexpected;
            lock (_gate) unexpected = !_terminal;
            if (unexpected)
            {
                Terminate(
                    new Ts1CarrierClosure(Ts1CarrierCloseReason.TransportFailure, "The inbound HTTP/3 helper loop stopped unexpectedly."),
                    dropInbound: true);
            }
        }
    }

    private static Ts1CarrierClosure MapClosed(H3ClosedDto? closed)
    {
        Ts1CarrierCloseReason reason = closed?.Reason switch
        {
            "peer_close" => Ts1CarrierCloseReason.PeerClose,
            "local_close" => Ts1CarrierCloseReason.LocalClose,
            "protocol_error" => Ts1CarrierCloseReason.ProtocolError,
            "authentication_failed" => Ts1CarrierCloseReason.AuthenticationFailed,
            "security_policy" or "configuration_error" => Ts1CarrierCloseReason.ProtocolError,
            _ => Ts1CarrierCloseReason.TransportFailure,
        };
        string detail = string.IsNullOrWhiteSpace(closed?.Detail)
            ? "The HTTP/3 helper closed the carrier."
            : closed!.Detail.Length > 512 ? closed.Detail[..512] : closed.Detail;
        return new Ts1CarrierClosure(reason, detail);
    }

    private static Ts1CarrierClosure MapError(H3ErrorDto? error)
    {
        Ts1CarrierCloseReason reason = error?.Kind switch
        {
            "authentication_failed" => Ts1CarrierCloseReason.AuthenticationFailed,
            "security_policy" or "protocol_error" or "configuration_error" => Ts1CarrierCloseReason.ProtocolError,
            _ => Ts1CarrierCloseReason.TransportFailure,
        };
        string detail = string.IsNullOrWhiteSpace(error?.Message) ? "The HTTP/3 helper reported an error." : error!.Message;
        if (detail.Length > 512) detail = detail[..512];
        return new Ts1CarrierClosure(reason, detail);
    }

    private void OnInboundFault(Ts1CarrierClosure closure) => Terminate(closure, dropInbound: false);

    private void Terminate(Ts1CarrierClosure closure, bool dropInbound)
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
        // EOF on stdin is the helper's cooperative stop signal; it cancels its request and exits without a
        // partial-frame write race. The helper never treats this local channel as remote authentication.
        _session.CloseInput();
    }
}
