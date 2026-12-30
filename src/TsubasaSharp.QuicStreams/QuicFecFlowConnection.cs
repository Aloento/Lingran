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
    private const int ReceivedChunkOverheadBytes = 32;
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
    private readonly QuicFecSendCredit _connectionCredit;
    private readonly FecReceiveCredit _receiveCredit;
    private readonly Queue<ValueTask> _startedDatagrams = new();
    private readonly object _datagramQueueGate = new();
    private readonly SemaphoreSlim _datagramSignal = new(0, int.MaxValue);
    private readonly SemaphoreSlim _datagramSlots = new(MaxDatagramQueue, MaxDatagramQueue);
    private readonly Channel<byte[]> _received = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
    {
        SingleReader = true,
        SingleWriter = false,
        AllowSynchronousContinuations = false,
    });
    private readonly long _receivedBufferLimit;
    private readonly object _sendGate = new();
    private readonly object _receiveGate = new();
    private readonly object _receiveBufferGate = new();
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
    private int _datagramProducers;
    private int _controlProducers;
    private long _accountedInFlight;
    private long _bufferedReceiveBytes;
    private bool _receiveBufferClosed;
    private long _consumedBytes;
    private long _creditedBytes;
    private long _lastCreditReportMs;
    private int _finished;
    private int _controlEof;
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
        CancellationToken connectionToken,
        QuicFecSendCredit? connectionCredit = null,
        FecReceiveCredit? receiveCredit = null)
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
        _connectionCredit = connectionCredit ?? new QuicFecSendCredit(options.ConnectionWindowBytes);
        _receiveCredit = receiveCredit ?? new FecReceiveCredit(options.ConnectionWindowBytes);
        _receivedBufferLimit = (long)options.FlowWindowBytes + _symbolBytes + 64 * 1024;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken);
        _sender = new CodedDatagramSender(flowId, options, negotiated, symbolBytes, _srtMs, SendDatagramCallback, SendControlCallback);
        _receiver = new CodedDatagramReceiver(flowId, options, negotiated, _srtMs, ReceiveDataCallback, ReceiveEndCallback, SendControlCallback, _receiveCredit);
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
    internal long RetainedReceiveBytes => _receiver.RetainedBlockBytes;
    internal long ReceiveCreditUsed => _receiveCredit.UsedBytes;
    internal long QueuedReceiveReservedBytes => Interlocked.Read(ref _bufferedReceiveBytes);
    internal double LossEstimate => _sender.LossEstimate;
    internal int UnackedBlocks => _sender.UnackedBlockCount;

    private static TaskCompletionSource NewCompletion() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private void SendDatagramCallback(ReadOnlySpan<byte> datagram)
    {
        Interlocked.Increment(ref _datagramProducers);
        try
        {
            _datagramSlots.Wait(_cts.Token);
            ValueTask pending;
            try
            {
                pending = _connection.SendDatagramPooledSpanAsync(datagram);
            }
            catch
            {
                _datagramSlots.Release();
                throw;
            }
            lock (_datagramQueueGate)
            {
                Interlocked.Increment(ref _datagramOutstanding);
                _startedDatagrams.Enqueue(pending);
            }
            _datagramSignal.Release();
        }
        finally
        {
            Interlocked.Decrement(ref _datagramProducers);
        }
    }

    private void SendControlCallback(FecControlFrame frame)
    {
        if (frame is FecReportFrame report)
        {
            // Application credit is released only as bytes are consumed by ReadAsync, not when
            // they merely enter the receive queue. Keep the peer's flow window tied to consumption.
            long consumed = Interlocked.Read(ref _consumedBytes);
            ulong credit = consumed > 0 ? (ulong)consumed : 0UL;
            if (credit < report.DeliveredBytes)
                report = report with { DeliveredBytes = credit };
            frame = report;
            UpdateMax(ref _creditedBytes, (long)Math.Min(report.DeliveredBytes, (ulong)long.MaxValue));
        }
        byte[] encoded = FecControlFrameCodec.Encode(frame);
        Interlocked.Increment(ref _controlProducers);
        try
        {
            _controlSlots.Wait(_cts.Token);
            lock (_controlGate)
            {
                if (_controlQueue.Count == 0) _controlDrained = NewCompletion();
                _controlQueue.Enqueue(encoded);
            }
            _controlSignal.Release();
        }
        finally
        {
            Interlocked.Decrement(ref _controlProducers);
        }
    }

    private bool ReceiveDataCallback(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return true;
        int add = data.Length + ReceivedChunkOverheadBytes;
        bool reserved = false;
        lock (_receiveBufferGate)
        {
            if (Volatile.Read(ref _finished) == 0 && !_receiveBufferClosed
                && _bufferedReceiveBytes + add <= _receivedBufferLimit)
            {
                int granted = _receiveCredit.TryAcquire(add);
                if (granted == add)
                {
                    _bufferedReceiveBytes += add;
                    reserved = true;
                }
                else if (granted > 0)
                {
                    _receiveCredit.Release(granted);
                }
            }
        }
        // The block stays retained (and charged to the same ledger) when the shared queued-chunk
        // budget cannot currently accept another chunk. Tick retries once ReadAsync frees credit.
        if (!reserved) return false;
        bool written;
        try
        {
            byte[] copy = new byte[data.Length];
            data.CopyTo(copy);
            written = _received.Writer.TryWrite(copy);
        }
        catch
        {
            ReleaseReceivedBuffer(data.Length, chunkCompleted: true);
            throw;
        }
        if (!written) ReleaseReceivedBuffer(data.Length, chunkCompleted: true);
        return written;
    }

    private void ReceiveEndCallback() => _received.Writer.TryComplete();

    private void ReleaseReceivedBuffer(int payloadBytes, bool chunkCompleted)
    {
        long release = payloadBytes + (chunkCompleted ? ReceivedChunkOverheadBytes : 0);
        if (release <= 0) return;
        lock (_receiveBufferGate)
        {
            if (_receiveBufferClosed) return;
            if (release > _bufferedReceiveBytes) release = _bufferedReceiveBytes;
            _bufferedReceiveBytes -= release;
            _receiveCredit.Release((int)release);
        }
    }

    private void CloseReceiveBuffer()
    {
        lock (_receiveBufferGate)
        {
            if (_receiveBufferClosed) return;
            _receiveBufferClosed = true;
            long release = _bufferedReceiveBytes;
            _bufferedReceiveBytes = 0;
            if (release > 0) _receiveCredit.Release((int)release);
        }
    }

    private static void UpdateMax(ref long target, long value)
    {
        long current = Interlocked.Read(ref target);
        while (value > current)
        {
            long observed = Interlocked.CompareExchange(ref target, value, current);
            if (observed == current) return;
            current = observed;
        }
    }

    private async Task DatagramSendPumpAsync()
    {
        try
        {
            while (true)
            {
                await _datagramSignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                if (!TryDequeueDatagram(out ValueTask pending)) continue;
                try
                {
                    await pending.ConfigureAwait(false);
                }
                finally
                {
                    Interlocked.Decrement(ref _datagramOutstanding);
                    _datagramSlots.Release();
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            await DrainStartedDatagramsAsync().ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            await DrainStartedDatagramsAsync().ConfigureAwait(false);
            await FailAsync(QuicStreamProtocol.ExitIoErrorCode, exception).ConfigureAwait(false);
        }
    }

    private bool TryDequeueDatagram(out ValueTask pending)
    {
        lock (_datagramQueueGate)
        {
            if (_startedDatagrams.Count == 0)
            {
                pending = default;
                return false;
            }
            pending = _startedDatagrams.Dequeue();
            return true;
        }
    }

    private async Task DrainStartedDatagramsAsync()
    {
        while (true)
        {
            if (TryDequeueDatagram(out ValueTask pending))
            {
                try { await pending.ConfigureAwait(false); }
                catch (Exception) { }
                finally
                {
                    Interlocked.Decrement(ref _datagramOutstanding);
                    _datagramSlots.Release();
                }
                continue;
            }
            if (Volatile.Read(ref _datagramProducers) == 0) return;
            await Task.Yield();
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
                    if (_receiver.EndOfStreamDelivered)
                    {
                        Volatile.Write(ref _controlEof, 1);
                        return;
                    }
                    if (_receiver.FinReceived)
                    {
                        // The peer half-closed the control stream after queuing its FIN frame, but
                        // datagrams can be reordered relative to the reliable stream. Mark EOF now and
                        // let the receiver/timer deliver the remaining symbols; graceful completion
                        // still waits for EndOfStreamDelivered before closing.
                        Volatile.Write(ref _controlEof, 1);
                        return;
                    }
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
                lock (_sendGate)
                {
                    _sender.OnControlFrame(report, nowMs);
                    SyncConnectionCreditLocked();
                }
                if (_sender.IsAborted)
                {
                    await FailAfterAbortNoticeAsync().ConfigureAwait(false);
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
                lock (_sendGate)
                {
                    _sender.OnControlFrame(abort, nowMs);
                    SyncConnectionCreditLocked();
                }
                lock (_receiveGate) { _receiver.OnControlFrame(abort, nowMs); }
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
                lock (_sendGate)
                {
                    _sender.Tick(now);
                    SyncConnectionCreditLocked();
                }
                if (_sender.IsAborted)
                {
                    await FailAfterAbortNoticeAsync().ConfigureAwait(false);
                    return;
                }
                uint cumulativeBlockId;
                bool peerStopped;
                lock (_receiveGate)
                {
                    _receiver.Tick(now);
                    cumulativeBlockId = _receiver.NextDeliverBlockId;
                    peerStopped = _receiver.PeerAborted || _receiver.ProtocolViolation || _receiver.EndOfStreamDelivered;
                }
                long consumed = Interlocked.Read(ref _consumedBytes);
                long credited = Interlocked.Read(ref _creditedBytes);
                if (!peerStopped && consumed > credited && now - _lastCreditReportMs >= _options.ReportIntervalMs)
                {
                    // Once every block has been handed to the local application queue there may be
                    // no pending block left for the kernel to report. Emit a cumulative credit-only
                    // REPORT when consumption catches up so the sender's window can reopen.
                    _lastCreditReportMs = now;
                    SendControlCallback(new FecReportFrame(
                        (ulong)consumed,
                        cumulativeBlockId,
                        (ushort)Math.Clamp(_srtMs, 0, 65535),
                        Array.Empty<FecReportEntry>()));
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

    internal void OnDatagram(byte[] datagram, long nowMs)
    {
        bool violation;
        Exception? receiverException = null;
        lock (_receiveGate)
        {
            if (Volatile.Read(ref _finished) != 0) return;
            try
            {
                _receiver.OnDatagram(datagram, nowMs);
            }
            catch (Exception exception)
            {
                receiverException = exception;
            }
            violation = _receiver.ProtocolViolation || _receiver.PeerAborted;
        }
        if (receiverException is not null)
        {
            _ = FailAsync(QuicStreamProtocol.FlowOpenMalformedCode, new IOException("The QUIC-FEC receiver rejected a malformed datagram.", receiverException));
        }
        else if (violation)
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
                int writtenNow = 0;
                try
                {
                    lock (_sendGate)
                    {
                        ThrowIfFailed();
                        long flowCredit = _sender.AvailableSendCredit;
                        if (flowCredit >= take)
                        {
                            int granted = _connectionCredit.TryAcquire(take);
                            if (granted == take)
                            {
                                try
                                {
                                    int written = _sender.WriteUpTo(data.Span.Slice(offset, take), Environment.TickCount64);
                                    if (written < take) _connectionCredit.Release(take - written);
                                    if (written > 0)
                                    {
                                        _accountedInFlight += written;
                                        writtenNow = written;
                                    }
                                    SyncConnectionCreditLocked();
                                }
                                catch
                                {
                                    _connectionCredit.Release(granted);
                                    throw;
                                }
                            }
                            else if (granted > 0)
                            {
                                // Do not hand a tiny credit fragment to the kernel: doing so would
                                // create a small-W block and multiply receiver delivery chunks.
                                _connectionCredit.Release(granted);
                            }
                        }
                    }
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
                if (writtenNow == 0)
                {
                    await Task.Delay(5, cancellationToken).ConfigureAwait(false);
                    continue;
                }
                offset += writtenNow;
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
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _finished) != 0) throw FailedException();
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfFailed();
            try
            {
                long now = Environment.TickCount64;
                lock (_sendGate)
                {
                    if (!_sender.IsCompleted) _sender.CompleteWrite(now);
                }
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
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
        try
        {
            await WaitControlDrainedAsync(linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            throw FailedException();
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
                ThrowIfFailed();
                if (_readLeftover is not null)
                {
                    int available = _readLeftover.Length - _readLeftoverOffset;
                    int take = Math.Min(available, destination.Length);
                    _readLeftover.AsSpan(_readLeftoverOffset, take).CopyTo(destination.Span);
                    _readLeftoverOffset += take;
                    bool completed = _readLeftoverOffset >= _readLeftover.Length;
                    if (completed)
                    {
                        _readLeftover = null;
                        _readLeftoverOffset = 0;
                    }
                    Interlocked.Add(ref _consumedBytes, take);
                    ReleaseReceivedBuffer(take, completed);
                    return take;
                }
                bool hasData = await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false);
                ThrowIfFailed();
                if (!hasData) return 0;
                if (!_received.Reader.TryRead(out byte[]? chunk)) continue;
                ThrowIfFailed();
                int copy = Math.Min(chunk.Length, destination.Length);
                chunk.AsSpan(0, copy).CopyTo(destination.Span);
                if (copy < chunk.Length)
                {
                    _readLeftover = chunk;
                    _readLeftoverOffset = copy;
                }
                Interlocked.Add(ref _consumedBytes, copy);
                ReleaseReceivedBuffer(copy, copy == chunk.Length);
                return copy;
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            throw FailedException();
        }
        catch (Exception exception) when (exception is not IOException && Volatile.Read(ref _finished) != 0)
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
            Task? wait = null;
            lock (_controlGate)
            {
                if (_controlQueue.Count == 0)
                {
                    if (Volatile.Read(ref _controlProducers) == 0) return;
                }
                else
                {
                    wait = _controlDrained.Task;
                }
            }
            if (wait is null)
                await Task.Delay(1, cancellationToken).ConfigureAwait(false);
            else
                await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Waits boundedly for the peer's final REPORT to release all unacked blocks, the datagram
    /// outbox to drain and the control queue to empty, then half-closes this side of the control
    /// stream and waits for the peer's half-close so no late REPORT is written into a disposed stream.
    /// Returns false when the flow did not complete in time or has already failed.
    /// </summary>
    internal async ValueTask<bool> TryCompleteGracefullyAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _finished) != 0) return false;
        if (!_sender.IsCompleted) return false;
        long timeoutMs = Math.Clamp(_srtMs * 8L, 500L, 3000L);
        long deadline = Environment.TickCount64 + timeoutMs;
        bool sentControlFin = false;
        try
        {
            while (true)
            {
                bool controlDrained;
                lock (_controlGate) controlDrained = _controlQueue.Count == 0 && Volatile.Read(ref _controlProducers) == 0;
                bool ownReady = _sender.UnackedBlockCount == 0
                    && Volatile.Read(ref _datagramOutstanding) == 0
                    && controlDrained
                    && _receiver.EndOfStreamDelivered
                    && !_receiver.FinalReportPending;
                if (ownReady && !sentControlFin)
                {
                    try { _controlStream.CompleteWrites(); } catch (Exception) { return false; }
                    sentControlFin = true;
                }
                if (ownReady && Volatile.Read(ref _controlEof) != 0)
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
        lock (_sendGate) { ReleaseAllConnectionCreditLocked(); }
        CloseReceiveBuffer();
        CancelCore();
        return true;
    }

    internal ValueTask AbortAsync(uint errorCode, Exception? exception = null)
    {
        int code = (int)(errorCode == 0 ? QuicStreamProtocol.ExitIoErrorCode : errorCode);
        return FailCoreAsync(code, exception ?? new IOException("The QUIC-FEC flow was aborted (0x" + code.ToString("X") + ")."));
    }

    internal ValueTask AbortAsync(long errorCode, Exception? exception = null) => AbortAsync((uint)errorCode, exception);

    /// <summary>Give the peer a brief chance to receive the kernel's ABORT frame before RESET_STREAM tears the flow down.</summary>
    private async ValueTask FailAfterAbortNoticeAsync()
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            timeout.CancelAfter(50);
            await WaitControlDrainedAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
        await FailAsync(QuicStreamProtocol.ExitIoErrorCode, new IOException("The QUIC-FEC sender aborted after exhausting direct retransmissions.")).ConfigureAwait(false);
    }

    private ValueTask FailAsync(int code, Exception? exception = null)
        => FailCoreAsync(code == 0 ? (int)QuicStreamProtocol.ExitIoErrorCode : code, exception ?? new IOException("The QUIC-FEC flow failed."));

    private ValueTask FailAsync(long code, Exception? exception = null) => FailAsync((int)code, exception);

    private async ValueTask FailCoreAsync(int code, Exception failure)
    {
        if (Interlocked.Exchange(ref _finished, 1) != 0) return;
        _failureCode = code;
        _failure = failure;
        lock (_sendGate) { ReleaseAllConnectionCreditLocked(); }
        try { _controlStream.Abort(MsQuicAbortDirection.Both, code == 0 ? QuicStreamProtocol.ExitIoErrorCode : code); } catch (Exception) { }
        // Release every queued-chunk reservation before completing the channel so a failure or
        // abort cannot strand shared receive credit while unread chunks remain queued.
        CloseReceiveBuffer();
        // Complete the receive channel with the failure before cancelling pumps so a pending or
        // subsequent ReadAsync observes IOException rather than a clean EOF.
        _received.Writer.TryComplete(failure);
        CancelCore();
        await Task.CompletedTask.ConfigureAwait(false);
    }

    private void CancelCore()
    {
        try { _cts.Cancel(); } catch (Exception) { }
        lock (_controlGate) _controlDrained.TrySetResult();
    }

    private void SyncConnectionCreditLocked()
    {
        long inFlight = _sender.InFlightBytes;
        if (_accountedInFlight > inFlight)
        {
            _connectionCredit.Release((int)(_accountedInFlight - inFlight));
            _accountedInFlight = inFlight;
        }
    }

    private void ReleaseAllConnectionCreditLocked()
    {
        if (_accountedInFlight <= 0) return;
        _connectionCredit.Release((int)_accountedInFlight);
        _accountedInFlight = 0;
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
        // OnDatagram and receiver disposal must be mutually exclusive even after the pump wait
        // times out or a pump has already resolved this flow reference.
        lock (_receiveGate)
        {
            CloseReceiveBuffer();
            _receiver.Dispose();
        }
        try { _writeGate.Dispose(); } catch (Exception) { }
        try { _readGate.Dispose(); } catch (Exception) { }
        try { _cts.Dispose(); } catch (Exception) { }
    }
}
