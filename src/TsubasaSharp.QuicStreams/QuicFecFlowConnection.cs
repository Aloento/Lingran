using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>
/// One QUIC-FEC/1 TCP flow direction pair over real MsQuic I/O: a reliable bidirectional
/// control stream (after the TcpExit open/status exchange) carries length-prefixed FEC control
/// frames, and RFC 9221 DATAGRAM frames carry CDRL symbols. The kernel is synchronous; this
/// adapter supplies bounded async send/receive queues, a 5 ms caller clock and fail-closed
/// teardown. DATAGRAM sends block on a bounded permit pool (backpressure) rather than dropping.
/// </summary>
internal sealed class QuicFecFlowConnection
{
    private const int MaxDatagramQueue = 512;
    private const int MaxControlQueue = 2048;
    private const int MaxReceivedChunks = 4096;
    private const int TickIntervalMs = 5;

    private readonly MsQuicConnection _connection;
    private readonly MsQuicStream _controlStream;
    private readonly uint _flowId;
    private readonly QuicFecOptions _options;
    private readonly FecCapabilities _negotiated;
    private readonly int _symbolBytes;
    private readonly int _srtMs;
    private readonly CancellationTokenSource _cts;
    private readonly CodedDatagramSender _sender;
    private readonly CodedDatagramReceiver _receiver;
    private readonly Channel<byte[]> _datagrams;
    private readonly SemaphoreSlim _datagramSlots = new(MaxDatagramQueue, MaxDatagramQueue);
    private readonly Channel<byte[]> _received = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxReceivedChunks)
    {
        SingleReader = true,
        SingleWriter = false,
        FullMode = BoundedChannelFullMode.Wait,
    });
    private readonly object _sendGate = new();
    private readonly object _receiveGate = new();
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly SemaphoreSlim _readGate = new(1, 1);
    private readonly object _controlGate = new();
    private readonly Queue<byte[]> _controlQueue = new();
    private readonly SemaphoreSlim _controlSignal = new(0, int.MaxValue);
    private readonly SemaphoreSlim _controlSlots = new(MaxControlQueue, MaxControlQueue);
    private TaskCompletionSource _controlDrained = NewCompletion();
    private readonly Task[] _pumps;
    private byte[]? _readLeftover;
    private int _readLeftoverOffset;
    private int _datagramOutstanding;
    private int _sendCompleted;
    private int _finished;
    private int _failureCode;
    private Exception? _failure;

    internal QuicFecFlowConnection(
        MsQuicConnection connection,
        MsQuicStream controlStream,
        uint flowId,
        QuicFecOptions options,
        FecCapabilities negotiated,
        int symbolBytes,
        int srtMs,
        CancellationToken connectionToken)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(controlStream);
        ArgumentNullException.ThrowIfNull(options);
        if (!options.Enabled) throw new InvalidOperationException("QUIC-FEC/1 is not enabled.");
        options.Validate();
        if (negotiated.Validate() != FecProtocolError.None || !negotiated.SupportsTcp) throw new ArgumentException("TCP FEC capability was not negotiated.", nameof(negotiated));
        if (symbolBytes < 1 || symbolBytes > Math.Min(options.MaxSymbolBytes, negotiated.MaxSymbolBytes)) throw new ArgumentOutOfRangeException(nameof(symbolBytes));
        _connection = connection;
        _controlStream = controlStream;
        _flowId = flowId;
        _options = options;
        _negotiated = negotiated;
        _symbolBytes = symbolBytes;
        _srtMs = Math.Max(0, srtMs);
        _cts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken);
        _datagrams = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(MaxDatagramQueue)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _sender = new CodedDatagramSender(flowId, options, negotiated, symbolBytes, _srtMs, SendDatagramCallback, SendControlCallback);
        _receiver = new CodedDatagramReceiver(flowId, options, negotiated, _srtMs, ReceiveDataCallback, ReceiveEndCallback, SendControlCallback);
        _pumps =
        [
            Task.Run(DatagramSendPumpAsync),
            Task.Run(ControlOutPumpAsync),
            Task.Run(ControlInPumpAsync),
            Task.Run(TickLoopAsync),
        ];
    }

    internal uint FlowId => _flowId;
    internal int SymbolBytes => _symbolBytes;
    internal int SrtMs => _srtMs;
    internal bool IsSendingCompleted => _sender.IsCompleted;
    internal bool IsReceiveCompleted => _receiver.EndOfStreamDelivered;
    internal bool IsFinished => Volatile.Read(ref _finished) != 0;
    internal long DataSymbolsSent => _sender.DataSymbolsSent;
    internal long RepairSymbolsSent => _sender.RepairSymbolsSent;
    internal long DirectRetransmits => _sender.DirectRetransmits;
    internal long BlocksCompleted => _receiver.BlocksCompleted;
    internal long BlocksDecoded => _receiver.BlocksDecoded;
    internal long DataSymbolsReceived => _receiver.DataSymbolsReceived;
    internal long ParitySymbolsReceived => _receiver.ParitySymbolsReceived;
    internal double LossEstimate => _sender.LossEstimate;
    internal int UnackedBlocks => _sender.UnackedBlockCount;

    private static TaskCompletionSource NewCompletion() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private void SendDatagramCallback(ReadOnlySpan<byte> datagram)
    {
        _datagramSlots.Wait(_cts.Token);
        byte[] copy = new byte[datagram.Length];
        datagram.CopyTo(copy);
        if (!_datagrams.Writer.TryWrite(copy))
        {
            _datagramSlots.Release();
            throw new InvalidOperationException("The QUIC-FEC datagram send queue was closed.");
        }
        Interlocked.Increment(ref _datagramOutstanding);
    }

    private void SendControlCallback(FecControlFrame frame)
    {
        byte[] encoded = FecControlFrameCodec.Encode(frame);
        _controlSlots.Wait(_cts.Token);
        lock (_controlGate)
        {
            if (_controlQueue.Count == 0) _controlDrained = NewCompletion();
            _controlQueue.Enqueue(encoded);
        }
        _controlSignal.Release();
    }

    private void ReceiveDataCallback(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return;
        byte[] copy = new byte[data.Length];
        data.CopyTo(copy);
        if (!_received.Writer.TryWrite(copy))
        {
            Interlocked.Exchange(ref _failureCode, (int)QuicStreamProtocol.ExitIoErrorCode);
            Interlocked.CompareExchange(ref _failure, new IOException("The QUIC-FEC receive buffer is full; the flow was aborted."), null);
            _ = FailCoreAsync();
        }
    }

    private void ReceiveEndCallback() => _received.Writer.TryComplete();

    private async Task DatagramSendPumpAsync()
    {
        try
        {
            while (await _datagrams.Reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
            {
                while (_datagrams.Reader.TryRead(out byte[]? datagram))
                {
                    await _connection.SendDatagramAsync(datagram, _cts.Token).ConfigureAwait(false);
                    Interlocked.Decrement(ref _datagramOutstanding);
                    _datagramSlots.Release();
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private async Task ControlOutPumpAsync()
    {
        try
        {
            while (true)
            {
                await _controlSignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                byte[] frame;
                lock (_controlGate)
                {
                    frame = _controlQueue.Dequeue();
                }
                await _controlStream.WriteAsync(frame, completeWrites: false, _cts.Token).ConfigureAwait(false);
                _controlSlots.Release();
                TaskCompletionSource? drained = null;
                lock (_controlGate)
                {
                    if (_controlQueue.Count == 0) drained = _controlDrained;
                }
                drained?.TrySetResult();
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private async Task ControlInPumpAsync()
    {
        byte[] buffer = new byte[QuicFecProtocol.MaxControlFramePayload + 8];
        int count = 0;
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                int read = await _controlStream.ReadAsync(buffer.AsMemory(count, buffer.Length - count), _cts.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    if (_receiver.EndOfStreamDelivered) return;
                    await FailAsync(QuicStreamProtocol.ExitIoErrorCode, new EndOfStreamException("The peer ended the FEC control stream before FIN.")).ConfigureAwait(false);
                    return;
                }
                count += read;
                int consumedTotal = 0;
                while (true)
                {
                    if (!FecControlFrameCodec.TryRead(buffer.AsSpan(consumedTotal, count - consumedTotal), out FecControlFrame? frame, out int consumed, out FecProtocolError error))
                    {
                        if (error == FecProtocolError.NeedMoreData) break;
                        await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("Malformed QUIC-FEC control frame: " + error + ".")).ConfigureAwait(false);
                        return;
                    }
                    consumedTotal += consumed;
                    if (!await DispatchControlAsync(frame!, Environment.TickCount64).ConfigureAwait(false)) return;
                }
                if (consumedTotal > 0)
                {
                    Buffer.BlockCopy(buffer, consumedTotal, buffer, 0, count - consumedTotal);
                    count -= consumedTotal;
                }
                if (count == buffer.Length)
                {
                    await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("Oversized QUIC-FEC control frame prefix.")).ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private async ValueTask<bool> DispatchControlAsync(FecControlFrame frame, long nowMs)
    {
        switch (frame)
        {
            case FecReportFrame report:
                lock (_sendGate) { _sender.OnControlFrame(report, nowMs); }
                if (_sender.IsAborted)
                {
                    await FailAsync(QuicStreamProtocol.ExitIoErrorCode, new IOException("The QUIC-FEC sender aborted after exhausting direct retransmissions.")).ConfigureAwait(false);
                    return false;
                }
                return true;
            case FecBlockFrame or FecFinFrame:
                bool violation;
                lock (_receiveGate)
                {
                    _receiver.OnControlFrame(frame, nowMs);
                    violation = _receiver.ProtocolViolation || _receiver.PeerAborted;
                }
                if (violation)
                {
                    await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("The QUIC-FEC receiver rejected peer control metadata.")).ConfigureAwait(false);
                    return false;
                }
                return true;
            case FecAbortFrame abort:
                await FailAsync((int)abort.ErrorCode, new IOException("The peer aborted the QUIC-FEC flow.")).ConfigureAwait(false);
                return false;
            default:
                await FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("Unexpected QUIC-FEC control frame type for the TCP profile.")).ConfigureAwait(false);
                return false;
        }
    }

    private async Task TickLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                await Task.Delay(TickIntervalMs, _cts.Token).ConfigureAwait(false);
                long now = Environment.TickCount64;
                lock (_sendGate) { _sender.Tick(now); }
                if (_sender.IsAborted)
                {
                    await FailAsync(QuicStreamProtocol.ExitIoErrorCode, new IOException("The QUIC-FEC sender aborted after exhausting direct retransmissions.")).ConfigureAwait(false);
                    return;
                }
                lock (_receiveGate) { _receiver.Tick(now); }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    internal void OnDatagram(byte[] datagram, long nowMs)
    {
        if (Volatile.Read(ref _finished) != 0) return;
        bool violation;
        lock (_receiveGate)
        {
            _receiver.OnDatagram(datagram, nowMs);
            violation = _receiver.ProtocolViolation || _receiver.PeerAborted;
        }
        if (violation)
        {
            _ = FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("The QUIC-FEC receiver detected a protocol violation or peer abort."));
        }
    }

    internal void OnPeerAborted(uint errorCode)
    {
        _ = FailAsync(errorCode, new IOException("The peer aborted the QUIC-FEC flow."));
    }

    internal async ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        if (data.IsEmpty) return;
        ThrowIfFailed();
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfFailed();
            int chunkBytes = Math.Max(_symbolBytes, _symbolBytes * 8);
            int offset = 0;
            while (offset < data.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ThrowIfFailed();
                int take = Math.Min(chunkBytes, data.Length - offset);
                try
                {
                    long now = Environment.TickCount64;
                    lock (_sendGate) { _sender.Write(data.Span.Slice(offset, take), now); }
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    throw FailedException();
                }
                catch (Exception exception) when (exception is not IOException)
                {
                    await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
                    throw FailedException();
                }
                offset += take;
            }
            ThrowIfFailed();
        }
        finally
        {
            _writeGate.Release();
        }
    }

    internal async ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _finished) != 0) throw FailedException();
        if (Interlocked.Exchange(ref _sendCompleted, 1) != 0) return;
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        bool ok = false;
        try
        {
            ThrowIfFailed();
            try
            {
                long now = Environment.TickCount64;
                lock (_sendGate) { _sender.CompleteWrite(now); }
                ok = true;
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                throw FailedException();
            }
            catch (Exception exception)
            {
                await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
                throw FailedException();
            }
        }
        finally
        {
            _writeGate.Release();
        }
        if (ok)
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
            try
            {
                await WaitControlDrainedAsync(linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                throw FailedException();
            }
        }
        ThrowIfFailed();
    }

    internal async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        if (destination.IsEmpty) return 0;
        ThrowIfFailed();
        await _readGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (true)
            {
                if (_readLeftover is not null)
                {
                    int available = _readLeftover.Length - _readLeftoverOffset;
                    int take = Math.Min(available, destination.Length);
                    _readLeftover.AsSpan(_readLeftoverOffset, take).CopyTo(destination.Span);
                    _readLeftoverOffset += take;
                    if (_readLeftoverOffset >= _readLeftover.Length)
                    {
                        _readLeftover = null;
                        _readLeftoverOffset = 0;
                    }
                    return take;
                }
                bool hasData = await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false);
                if (!hasData) return 0;
                if (!_received.Reader.TryRead(out byte[]? chunk)) continue;
                int copy = Math.Min(chunk.Length, destination.Length);
                chunk.AsSpan(0, copy).CopyTo(destination.Span);
                if (copy < chunk.Length)
                {
                    _readLeftover = chunk;
                    _readLeftoverOffset = copy;
                }
                return copy;
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            throw FailedException();
        }
        finally
        {
            _readGate.Release();
        }
    }

    private async ValueTask WaitControlDrainedAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Task wait;
            lock (_controlGate)
            {
                if (_controlQueue.Count == 0) return;
                wait = _controlDrained.Task;
            }
            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Waits boundedly for the peer's final REPORT to release all unacked blocks, the datagram
    /// outbox to drain and the control queue to empty, then half-closes the control stream.
    /// Returns false when the flow did not complete in time or has already failed.
    /// </summary>
    internal async ValueTask<bool> TryCompleteGracefullyAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _finished) != 0) return false;
        if (!_sender.IsCompleted) return false;
        long timeoutMs = Math.Clamp(_srtMs * 8L, 500L, 3000L);
        long deadline = Environment.TickCount64 + timeoutMs;
        try
        {
            while (true)
            {
                bool controlDrained;
                lock (_controlGate) controlDrained = _controlQueue.Count == 0;
                if (_sender.UnackedBlockCount == 0
                    && Volatile.Read(ref _datagramOutstanding) == 0
                    && controlDrained
                    && _receiver.EndOfStreamDelivered
                    && !_receiver.FinalReportPending)
                {
                    break;
                }
                if (_sender.IsAborted || _receiver.ProtocolViolation || _receiver.PeerAborted) return false;
                if (Environment.TickCount64 >= deadline) return false;
                await Task.Delay(5, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        if (Interlocked.Exchange(ref _finished, 1) != 0) return false;
        try { _controlStream.CompleteWrites(); } catch (Exception) { }
        CancelCore();
        return true;
    }

    internal async ValueTask AbortAsync(uint errorCode, Exception? exception = null)
    {
        if (Interlocked.Exchange(ref _finished, 1) != 0) return;
        _failureCode = (int)errorCode;
        _failure = exception ?? new IOException("The QUIC-FEC flow was aborted (0x" + errorCode.ToString("X") + ").");
        try { _controlStream.Abort(MsQuicAbortDirection.Both, errorCode == 0 ? QuicStreamProtocol.ExitIoErrorCode : errorCode); } catch (Exception) { }
        CancelCore();
        _received.Writer.TryComplete(_failure);
    }

    internal ValueTask AbortAsync(long errorCode, Exception? exception = null) => AbortAsync((uint)errorCode, exception);

    private ValueTask FailAsync(int code, Exception? exception = null)
    {
        _failureCode = code == 0 ? (int)QuicStreamProtocol.ExitIoErrorCode : code;
        _failure = exception ?? new IOException("The QUIC-FEC flow failed.");
        return FailCoreAsync();
    }

    private ValueTask FailAsync(long code, Exception? exception = null) => FailAsync((int)code, exception);

    private async ValueTask FailCoreAsync()
    {
        if (Interlocked.Exchange(ref _finished, 1) != 0) return;
        int code = Interlocked.Exchange(ref _failureCode, 0);
        Exception failure = Interlocked.Exchange(ref _failure, null) ?? new IOException("The QUIC-FEC flow failed.");
        try { _controlStream.Abort(MsQuicAbortDirection.Both, code == 0 ? QuicStreamProtocol.ExitIoErrorCode : code); } catch (Exception) { }
        CancelCore();
        _received.Writer.TryComplete(failure);
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private void CancelCore()
    {
        try { _cts.Cancel(); } catch (Exception) { }
        _datagrams.Writer.TryComplete();
        _received.Writer.TryComplete();
        lock (_controlGate) _controlDrained.TrySetResult();
    }

    private void ThrowIfFailed()
    {
        if (Volatile.Read(ref _finished) != 0)
            throw FailedException();
    }

    private IOException FailedException()
    {
        Exception? failure = _failure;
        if (failure is IOException io) return io;
        int code = Volatile.Read(ref _failureCode);
        return failure is null
            ? new IOException("The QUIC-FEC flow is closed" + (code == 0 ? "." : " (0x" + code.ToString("X") + ")."), failure)
            : new IOException("The QUIC-FEC flow failed: " + failure.Message, failure);
    }

    public async ValueTask DisposeAsync()
    {
        if (Volatile.Read(ref _finished) == 0)
        {
            await AbortAsync(QuicStreamProtocol.ExitIoErrorCode).ConfigureAwait(false);
        }
        try { await Task.WhenAll(_pumps).WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); }
        catch (Exception)
        {
        }
        try { _writeGate.Dispose(); } catch (Exception) { }
        try { _readGate.Dispose(); } catch (Exception) { }
        try { _cts.Dispose(); } catch (Exception) { }
    }
}
