using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using Lingran.Exit;
using Lingran.StreamCore;

namespace Lingran.TunnelCore;

/// <summary>
/// tunnel flow-multiplexing engine over an already authenticated TLS 1.3 stream. One background reader validates
/// every frame before reading its declared payload; any unknown type, non-zero flag, bad length, future or
/// out-of-order flow id, data before OpenResult, exceeded credit or duplicate FIN is a fatal protocol violation
/// that fails the whole TLS connection closed. Frames for already closed flow ids are ignored (bounded by the
/// highest known id), so a reset/close race never takes down unrelated flows. There are no per-frame ACKs, SACKs
/// or retransmissions; the carrier transport owns reliability and congestion control.
/// </summary>
public sealed class TunnelFlowMuxConnection : IAsyncDisposable
{
    private readonly Stream _stream;
    private readonly bool _isClient;
    private readonly TunnelFlowMuxOptions _options;
    private readonly TunnelServerOpenHandler? _openHandler;
    private readonly TunnelServerEnvelopeOpenHandler? _envelopeOpenHandler;
    private readonly Action<Exception?>? _closed;
    private readonly Action _abortTransport;
    private readonly TunnelEffectiveWindowSettings _effectiveWindowSettings;
    private readonly ITunnelCarrierHealth? _carrierHealth;
    // Plaintext bytes that fit in one TLS 1.3 record on the platform SslStream backend (16384 - 5 - 16 - 9),
    // matching the frame geometry the protocol constants were sized for. DATA writes are split at these
    // boundaries so a queued control frame can be written between record-sized quanta instead of waiting for
    // a whole 64 KiB frame or a multi-frame batch stuck behind socket backpressure.
    internal const int TlsRecordPlaintextBytes = 16354;
    private readonly Func<StreamCoreSessionStats?>? _statsProvider;
    // Serializes client flow-id allocation with the OPEN frame write so concurrent opens reach the peer in
    // strictly sequential flow-id order (the server treats out-of-order Open frames as a protocol violation).
    private readonly SemaphoreSlim _openLock = new(1, 1);
    private readonly byte[] _writeBuffer = new byte[TunnelProtocol.HeaderSize + TunnelProtocol.MaxDataPayload];
    private const string DataBatchRecordsVariable = "LINGRAN_TLS_TCP_MUX_BATCH_RECORDS";
    private const int MaxDataBatchRecords = 4;
    // Single-writer pump state. Control frames (WindowUpdate/OpenResult/Open/Fin/Reset) are queued separately
    // from bulk DATA and are always written before the next DATA frame. Every frame is written atomically in
    // a single stream write (outbound DATA is sized to one TLS record, see TunnelProtocol.OutboundDataPayload),
    // so a control frame never waits behind a queued data frame or a split frame. Every operation completes
    // only after its bytes were accepted by the carrier stream: flow backpressure and bounded buffering are
    // unchanged.
    private readonly Queue<ControlWrite> _controlWrites = new();
    private readonly Queue<DataWrite> _dataWrites = new();
    private readonly Dictionary<uint, uint> _pendingWindowCredits = new();
    private readonly object _writeGate = new();
    private TaskCompletionSource? _writePulse;
    private DataWrite? _carry;
    private Task? _writerTask;
    private readonly byte[] _readBuffer = new byte[128 * 1024];
    private int _readOffset;
    private int _readCount;
    private long _windowStallCount;
    private long _windowStallTicks;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly int _dataBatchRecords;
    private readonly CancellationToken _lifetimeToken;
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _gate = new();
    private readonly Dictionary<uint, TunnelFlow> _flows = new();
    private uint _highestFlowId;
    private uint _nextFlowId;
    private Task? _readerTask;
    private Task? _idleTask;
    private long _lastActivityTimestamp = Stopwatch.GetTimestamp();
    private Exception? _failure;
    private int _closedNotified;
    private int _started;
    private int _disposed;
    private int _shutdownRequested;
    private int _transportClosed;

    /// <summary>Creates a mux engine; <see cref="Start"/> must be called once to start reading frames.</summary>
    public TunnelFlowMuxConnection(
        Stream stream,
        bool isClient,
        TunnelFlowMuxOptions options,
        TunnelServerOpenHandler? openHandler = null,
        Action<Exception?>? onClosed = null,
        Action? abortTransport = null,
        Func<StreamCoreSessionStats?>? statsProvider = null,
        TunnelServerEnvelopeOpenHandler? envelopeOpenHandler = null)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!isClient && openHandler is null)
            throw new ArgumentNullException(nameof(openHandler), "A server-role tunnel session requires an open handler.");
        _stream = stream;
        _isClient = isClient;
        _options = options;
        _openHandler = openHandler;
        _envelopeOpenHandler = envelopeOpenHandler;
        _closed = onClosed;
        _abortTransport = abortTransport ?? (() => stream.Dispose());
        _effectiveWindowSettings = options.EffectiveSendWindow ?? TunnelEffectiveWindowTuning.Current;
        _carrierHealth = stream as ITunnelCarrierHealth;
        _statsProvider = statsProvider;
        _dataBatchRecords = ParseDataBatchRecords(Environment.GetEnvironmentVariable(DataBatchRecordsVariable));
        _lifetimeToken = _lifetimeCts.Token;
    }

    internal static int ParseDataBatchRecords(string? text)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text)) return 1;
        if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int records)
            && records >= 1 && records <= MaxDataBatchRecords)
        {
            if (records > 1) Console.Error.WriteLine("tls-tcp-mux-tuning: data_batch_records=" + records.ToString(CultureInfo.InvariantCulture));
            return records;
        }
        Console.Error.WriteLine("tls-tcp-mux-tuning: invalid " + DataBatchRecordsVariable + " value; using 1.");
        return 1;
    }

    internal TunnelEffectiveWindowSettings EffectiveWindowSettings => _effectiveWindowSettings;

    internal long ReorderStallCount => _carrierHealth?.ReorderStallCount ?? 0;

    /// <summary>Completes when the connection has closed for any reason (EOF, protocol violation, failure or dispose).</summary>
    public Task Completion => _completion.Task;

    /// <summary>Starts the single background frame reader. Can be called only once.</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The tunnel mux reader can only be started once.");
        Volatile.Write(ref _lastActivityTimestamp, Stopwatch.GetTimestamp());
        if (_options.IdleTimeout > TimeSpan.Zero)
            _idleTask = IdleWatchdogAsync();
        _writerTask = Task.Run(WriteLoopAsync);
        _readerTask = Task.Run(ReadLoopAsync);
    }

    // Activity is a monotonic timestamp instead of a per-frame CancellationTokenSource.CancelAfter
    // re-arm. At a few hundred frames per second the old code created and cancelled a timer for every
    // frame in both directions; one watchdog now wakes at most once a second (or timeout/4 for short
    // timeouts) and cancels the lifetime token once the session has been inactive for the full timeout.
    private void MarkActivity()
    {
        if (_options.IdleTimeout > TimeSpan.Zero)
            Volatile.Write(ref _lastActivityTimestamp, Stopwatch.GetTimestamp());
    }

    private async Task IdleWatchdogAsync()
    {
        long timeoutTicks = (long)(_options.IdleTimeout.TotalSeconds * Stopwatch.Frequency);
        long checkTicks = Math.Clamp(timeoutTicks / 4, Stopwatch.Frequency / 100, Stopwatch.Frequency);
        try
        {
            while (!_lifetimeToken.IsCancellationRequested)
            {
                long idleTicks = Stopwatch.GetTimestamp() - Volatile.Read(ref _lastActivityTimestamp);
                long remainingTicks = timeoutTicks - idleTicks;
                if (remainingTicks <= 0)
                {
                    try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
                    return;
                }
                await Task.Delay(TimeSpan.FromSeconds((double)Math.Min(remainingTicks, checkTicks) / Stopwatch.Frequency), _lifetimeToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    }

    private static TunnelProtocolException Violation(string code, string message) => new(code, message);

    private static void RequirePayloadLength(TunnelFrameHeader frame, int expected)
    {
        if (frame.PayloadLength != expected)
            throw Violation("frame.length_invalid", "The tunnel " + frame.Type + " frame has an invalid payload length.");
    }

    private async Task ReadLoopAsync()
    {
        Exception? close = null;
        byte[] header = new byte[TunnelProtocol.HeaderSize];
        byte[] small = new byte[32];
        byte[] discard = new byte[4096];
        try
        {
            while (true)
            {
                if (!await ReadExactlyAsync(header, allowCleanEof: true).ConfigureAwait(false))
                {
                    close = new IOException("The tunnel peer closed the connection.");
                    break;
                }
                TunnelFrameHeader frame;
                try { frame = TunnelProtocol.ReadHeader(header); }
                catch (TunnelProtocolException exception) { close = exception; break; }
                await DispatchFrameAsync(frame, small, discard).ConfigureAwait(false);
                MarkActivity();
            }
        }
        catch (TunnelProtocolException exception) { close = exception; }
        catch (OperationCanceledException) when (Volatile.Read(ref _shutdownRequested) != 0)
        {
            close = new IOException("The tunnel session was closed.");
        }
        catch (OperationCanceledException) { close = new IOException("The tunnel session idle timeout elapsed."); }
        catch (Exception exception)
        {
            close = exception as IOException ?? new IOException("The tunnel read failed.", exception);
        }
        finally
        {
            FailTransport(close);
        }
    }

    private async ValueTask DispatchFrameAsync(TunnelFrameHeader frame, byte[] small, byte[] discard)
    {
        switch (frame.Type)
        {
            case TunnelFrameType.Open:
                await HandleOpenAsync(frame, small, discard).ConfigureAwait(false);
                return;
            case TunnelFrameType.OpenResult:
                {
                    if (!_isClient) throw Violation("frame.open_result_unexpected", "A server-role tunnel endpoint never accepts OpenResult.");
                    RequirePayloadLength(frame, TunnelProtocol.OpenResultPayloadLength);
                    await ReadExactlyAsync(small.AsMemory(0, TunnelProtocol.OpenResultPayloadLength)).ConfigureAwait(false);
                    if (!TcpExitProtocol.TryDecodeResponse(small.AsSpan(0, TunnelProtocol.OpenResultPayloadLength), out TcpExitStatus status, out _))
                        throw Violation("frame.open_result_invalid", "The tunnel OpenResult payload is malformed.");
                    TunnelFlow? flow = ResolveFlow(frame.FlowId);
                    flow?.MarkOpenFromServerResult(status);
                    return;
                }
            case TunnelFrameType.Data:
                {
                    RequireFlowId(frame.FlowId);
                    if (frame.PayloadLength is <= 0 or > TunnelProtocol.MaxDataPayload)
                        throw Violation("frame.data_length_invalid", "A tunnel DATA payload must be 1..65536 bytes.");
                    TunnelFlow? flow = ResolveFlow(frame.FlowId);
                    if (flow is null || flow.CheckIncomingData(frame.PayloadLength) == TunnelFlow.DataDisposition.Ignore)
                    {
                        await SkipExactAsync(frame.PayloadLength, discard).ConfigureAwait(false);
                        return;
                    }
                    byte[] buffer = ArrayPool<byte>.Shared.Rent(frame.PayloadLength);
                    bool kept = false;
                    try
                    {
                        await ReadExactlyAsync(buffer.AsMemory(0, frame.PayloadLength)).ConfigureAwait(false);
                        kept = flow.CommitIncomingData(buffer, frame.PayloadLength);
                    }
                    finally
                    {
                        if (!kept) ArrayPool<byte>.Shared.Return(buffer);
                    }
                    return;
                }
            case TunnelFrameType.WindowUpdate:
                {
                    RequireFlowId(frame.FlowId);
                    RequirePayloadLength(frame, TunnelProtocol.WindowUpdatePayloadLength);
                    await ReadExactlyAsync(small.AsMemory(0, TunnelProtocol.WindowUpdatePayloadLength)).ConfigureAwait(false);
                    uint credit = TunnelProtocol.DecodeWindowUpdate(small.AsSpan(0, TunnelProtocol.WindowUpdatePayloadLength));
                    ResolveFlow(frame.FlowId)?.OnWindowUpdate(credit);
                    return;
                }
            case TunnelFrameType.Fin:
            case TunnelFrameType.Reset:
                {
                    RequireFlowId(frame.FlowId);
                    RequirePayloadLength(frame, 0);
                    TunnelFlow? flow = ResolveFlow(frame.FlowId);
                    if (flow is null) return;
                    if (frame.Type == TunnelFrameType.Fin) flow.OnPeerFin();
                    else flow.OnPeerReset();
                    return;
                }
            default:
                throw Violation("frame.unknown_type", "The tunnel frame type is unknown.");
        }
    }

    private static void RequireFlowId(uint flowId)
    {
        if (flowId == 0) throw Violation("flow.id_zero", "Flow id zero is reserved and never valid.");
    }

    private TunnelFlow? ResolveFlow(uint flowId)
    {
        lock (_gate)
        {
            if (flowId == 0 || flowId > _highestFlowId)
                throw Violation("flow.unknown_future", "The tunnel peer referenced a flow id that was never allocated.");
            _flows.TryGetValue(flowId, out TunnelFlow? flow);
            return flow;
        }
    }

    private async ValueTask HandleOpenAsync(TunnelFrameHeader frame, byte[] scratch, byte[] discard)
    {
        if (_isClient) throw Violation("frame.open_unexpected", "The tunnel direction carrying client opens never accepts an Open frame from the server.");
        RequireFlowId(frame.FlowId);
        if (frame.PayloadLength <= 0 || frame.PayloadLength > 1024 * 1024)
            throw Violation("frame.open_payload_invalid", "A tunnel Open payload length is invalid.");
        lock (_gate)
        {
            if (_highestFlowId == uint.MaxValue || frame.FlowId != _highestFlowId + 1)
                throw Violation("flow.open_order_invalid", "tunnel client flow ids must be strictly sequential and never reused.");
        }
        TunnelFlowOpenRequest request = default;
        bool valid = false;
        if (frame.PayloadLength <= TunnelFlowOpenPayload.MaxPayloadBytes)
        {
            await ReadExactlyAsync(scratch.AsMemory(0, frame.PayloadLength)).ConfigureAwait(false);
            valid = TunnelFlowOpenPayload.TryDecode(scratch.AsSpan(0, frame.PayloadLength), out request);
        }
        else
        {
            await SkipExactAsync(frame.PayloadLength, discard).ConfigureAwait(false);
        }
        TunnelFlow? flow = null;
        bool rejected = false;
        TcpExitStatus rejectStatus = TcpExitStatus.InvalidRequest;
        lock (_gate)
        {
            if (Volatile.Read(ref _transportClosed) != 0) return;
            if (_highestFlowId == uint.MaxValue || frame.FlowId != _highestFlowId + 1)
                throw Violation("flow.open_order_invalid", "tunnel client flow ids must be strictly sequential and never reused.");
            _highestFlowId = frame.FlowId;
            if (!valid)
            {
                rejected = true;
                rejectStatus = frame.PayloadLength > TunnelFlowOpenPayload.MaxPayloadBytes ? TcpExitStatus.LimitExceeded : TcpExitStatus.InvalidRequest;
            }
            else if (_flows.Count >= _options.MaxConcurrentFlows)
            {
                rejected = true;
                rejectStatus = TcpExitStatus.LimitExceeded;
            }
            else if (request.Kind != TunnelFlowKind.Tcp && _envelopeOpenHandler is null)
            {
                rejected = true;
                rejectStatus = TcpExitStatus.Denied;
            }
            else
            {
                flow = new TunnelFlow(this, frame.FlowId, _options, clientOpened: false, _statsProvider);
                _flows.Add(frame.FlowId, flow);
            }
        }
        if (rejected)
        {
            _ = SendOpenResultOnlyAsync(frame.FlowId, rejectStatus);
            return;
        }
        if (request.Kind == TunnelFlowKind.Tcp)
            _ = ProcessServerOpenAsync(flow!, request.Tcp!);
        else
            _ = ProcessServerDatagramOpenAsync(flow!, request);
    }

    private async Task SendOpenResultOnlyAsync(uint flowId, TcpExitStatus status)
    {
        try
        {
            await WriteFrameAsync(TunnelFrameType.OpenResult, flowId, TcpExitProtocol.EncodeResponse(status), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    private async Task ProcessServerOpenAsync(TunnelFlow flow, TcpExitRequest request)
        => await ProcessServerOpenCoreAsync(flow, () => _openHandler!(flow, flow.FlowId, request)).ConfigureAwait(false);

    private async Task ProcessServerDatagramOpenAsync(TunnelFlow flow, TunnelFlowOpenRequest request)
        => await ProcessServerOpenCoreAsync(flow, () => _envelopeOpenHandler!(flow, flow.FlowId, request)).ConfigureAwait(false);

    private async Task ProcessServerOpenCoreAsync(TunnelFlow flow, Func<ValueTask<TunnelServerOpenOutcome>> invokeOpen)
    {
        uint flowId = flow.FlowId;
        TunnelServerOpenOutcome? outcome = null;
        try
        {
            try
            {
                outcome = await invokeOpen().ConfigureAwait(false);
            }
            catch (OperationCanceledException) { outcome = TunnelServerOpenOutcome.Rejected(TcpExitStatus.Unavailable); }
            catch (Exception) { outcome = TunnelServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed); }
            if (outcome is null) outcome = TunnelServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed);
            if (flow.IsRemoved)
            {
                await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
                return;
            }
            TcpExitStatus status = outcome.Status;
            if (status == TcpExitStatus.Success && outcome.RelayAsync is null)
                status = TcpExitStatus.Unavailable;
            if (status == TcpExitStatus.Success) flow.MarkOpenWindowBeforeResult();
            try
            {
                await WriteFrameAsync(TunnelFrameType.OpenResult, flowId, TcpExitProtocol.EncodeResponse(status), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
                return;
            }
            if (status != TcpExitStatus.Success)
            {
                flow.RemoveSilently();
                await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
                return;
            }
            flow.EnableIncomingData();
            try
            {
                await WriteFrameAsync(TunnelFrameType.WindowUpdate, flowId,
                    TunnelProtocol.EncodeWindowUpdate((uint)_options.FlowReceiveWindowBytes), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
                return;
            }
            try
            {
                await outcome.RelayAsync!(flow, _lifetimeToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { flow.Fail(new IOException("The tunnel relay was cancelled.")); }
            catch (Exception exception) { flow.Fail(new IOException("The tunnel server relay failed.", exception)); }
            try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
        }
        catch (Exception)
        {
            await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
            if (!flow.IsRemoved) flow.Fail(new IOException("The tunnel server open failed."));
        }
    }

    private static async ValueTask ReleaseOutcomeAsync(TunnelServerOpenOutcome? outcome)
    {
        if (outcome?.ReleaseAsync is null) return;
        try { await outcome.ReleaseAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    /// <summary>
    /// Client-side flow open: allocates a fresh sequential flow id, sends OPEN with a legacy TcpExit
    /// request or an enveloped TCP/UDP/ICMP open payload, waits for OpenResult under the configured
    /// timeout, and on Success advertises the client receive window before returning the flow. Transport
    /// failure, timeout or cancellation fails closed; it never retries the open on another carrier.
    /// </summary>
    public async ValueTask<TunnelFlow> OpenClientFlowAsync(ReadOnlyMemory<byte> openPayload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!_isClient) throw new InvalidOperationException("Only the client end of a tunnel session can open flows.");
        if (!TunnelFlowOpenPayload.TryDecode(openPayload.Span, out _))
            throw new ArgumentException("The open payload must be a valid TCP, UDP or ICMP flow open request.", nameof(openPayload));
        cancellationToken.ThrowIfCancellationRequested();
        TunnelFlow flow;
        await _openLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                if (Volatile.Read(ref _transportClosed) != 0) throw new IOException("The tunnel session is not connected.");
                if (_flows.Count >= _options.MaxConcurrentFlows) throw new TunnelOpenRejectedException(TcpExitStatus.LimitExceeded);
                if (_nextFlowId == uint.MaxValue) throw new IOException("The tunnel flow id space is exhausted.");
                uint id = ++_nextFlowId;
                _highestFlowId = id;
                flow = new TunnelFlow(this, id, _options, clientOpened: true, _statsProvider);
                _flows.Add(id, flow);
            }
            try
            {
                await WriteFrameAsync(TunnelFrameType.Open, flow.FlowId, openPayload, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                flow.Fail(new IOException("The tunnel flow open was cancelled before it was sent."));
                throw;
            }
            catch (IOException)
            {
                flow.Fail(new IOException("The tunnel flow could not be opened."));
                throw;
            }
        }
        finally
        {
            _openLock.Release();
        }
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(_options.FlowOpenTimeout);
            try
            {
                await flow.WaitOpenResultAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                await AbandonOpeningAsync(flow).ConfigureAwait(false);
                throw;
            }
            catch (OperationCanceledException)
            {
                await AbandonOpeningAsync(flow).ConfigureAwait(false);
                throw new TimeoutException("The tunnel flow open timed out waiting for OpenResult.");
            }
            catch (IOException)
            {
                flow.Fail(new IOException("The tunnel flow open failed before OpenResult arrived."));
                throw;
            }
            TcpExitStatus status = flow.OpenStatus;
            if (status != TcpExitStatus.Success)
            {
                flow.RemoveSilently();
                throw new TunnelOpenRejectedException(status);
            }
            try
            {
                await WriteFrameAsync(TunnelFrameType.WindowUpdate, flow.FlowId,
                    TunnelProtocol.EncodeWindowUpdate((uint)_options.FlowReceiveWindowBytes), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                throw new IOException("The tunnel flow opened but its receive window could not be advertised.", exception);
            }
            return flow;
        }
        catch (TunnelOpenRejectedException) { throw; }
        catch (OperationCanceledException) { throw; }
        catch (TimeoutException) { throw; }
        catch (IOException) { throw; }
    }

    private async ValueTask AbandonOpeningAsync(TunnelFlow flow)
    {
        flow.Fail(new IOException("The tunnel flow open was abandoned."));
        try
        {
            await WriteFrameAsync(TunnelFrameType.Reset, flow.FlowId, ReadOnlyMemory<byte>.Empty, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    private class PendingWrite
    {
        public readonly TaskCompletionSource Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class ControlWrite : PendingWrite
    {
        public readonly TunnelFrameType Type;
        public readonly uint FlowId;
        public readonly byte[] Payload;
        public readonly CancellationToken CancellationToken;

        public ControlWrite(TunnelFrameType type, uint flowId, byte[] payload, CancellationToken cancellationToken)
        {
            Type = type;
            FlowId = flowId;
            Payload = payload;
            CancellationToken = cancellationToken;
        }
    }

    private sealed class DataWrite : PendingWrite
    {
        public readonly uint FlowId;
        public readonly ReadOnlyMemory<byte> Payload;
        public int PayloadOffset;

        public DataWrite(uint flowId, ReadOnlyMemory<byte> payload)
        {
            FlowId = flowId;
            Payload = payload;
        }
    }

    private void SignalWriterLocked()
    {
        TaskCompletionSource? pulse = _writePulse;
        _writePulse = null;
        pulse?.TrySetResult();
    }

    private Task EnsureWritePulseLocked()
        => (_writePulse ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

    private Task? EnqueueWindowUpdateLocked(uint flowId, uint credit)
    {
        if (credit == 0) return null;
        if (_pendingWindowCredits.TryGetValue(flowId, out uint pending))
        {
            // Coalesce credit returned while a WindowUpdate for this flow is already queued.
            _pendingWindowCredits[flowId] = checked(pending + credit);
            return null;
        }
        var operation = new ControlWrite(TunnelFrameType.WindowUpdate, flowId, [], CancellationToken.None);
        _pendingWindowCredits[flowId] = credit;
        _controlWrites.Enqueue(operation);
        SignalWriterLocked();
        return operation.Completion.Task;
    }

    /// <summary>
    /// Queues a flow-credit return without waiting for the carrier write. Flow consumption must never block on
    /// the shared stream writer (whose DATA writes can be held by socket backpressure); the single writer emits
    /// the accumulated WindowUpdate ahead of the next DATA quantum. Delivery is lossless because it travels on
    /// the same ordered carrier stream, and credit stays bounded by the receive window.
    /// </summary>
    internal void EnqueueWindowUpdate(uint flowId, uint credit)
    {
        if (credit == 0) return;
        lock (_writeGate)
        {
            if (Volatile.Read(ref _transportClosed) != 0) return;
            _ = EnqueueWindowUpdateLocked(flowId, credit);
        }
    }

    /// <summary>
    /// Queues a DATA payload (at most <see cref="TunnelProtocol.MaxDataPayload"/>) for the single writer. The writer
    /// splits it into record-sized DATA frames, checking the control queue between frames, and completes the
    /// operation after every byte was written.
    /// </summary>
    internal ValueTask WriteDataAsync(uint flowId, ReadOnlyMemory<byte> payload)
    {
        if (payload.IsEmpty) return ValueTask.CompletedTask;
        if (payload.Length > TunnelProtocol.MaxDataPayload)
            return ValueTask.FromException(new ArgumentOutOfRangeException(nameof(payload), "A tunnel DATA payload must be 1..65536 bytes."));
        var operation = new DataWrite(flowId, payload);
        lock (_writeGate)
        {
            if (Volatile.Read(ref _transportClosed) != 0)
                return ValueTask.FromException(new IOException("The tunnel session is closed."));
            _dataWrites.Enqueue(operation);
            SignalWriterLocked();
        }
        return AwaitDataWriteAsync(operation);
    }

    private static async ValueTask AwaitDataWriteAsync(DataWrite operation)
        => await operation.Completion.Task.ConfigureAwait(false);

    /// <summary>
    /// Queues a control frame (Open/OpenResult/WindowUpdate/Fin/Reset) ahead of queued DATA. Cancellation only
    /// abandons the frame while it is still queued: once the writer starts it, the write uses the session
    /// lifetime token exactly like the previous locked implementation.
    /// </summary>
    internal ValueTask WriteFrameAsync(TunnelFrameType type, uint flowId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        if (type == TunnelFrameType.Data) return WriteDataAsync(flowId, payload);
        cancellationToken.ThrowIfCancellationRequested();
        if (type == TunnelFrameType.WindowUpdate)
        {
            uint credit = TunnelProtocol.DecodeWindowUpdate(payload.Span);
            Task? completion;
            lock (_writeGate)
            {
                if (Volatile.Read(ref _transportClosed) != 0)
                    return ValueTask.FromException(new IOException("The tunnel session is closed."));
                completion = EnqueueWindowUpdateLocked(flowId, credit);
            }
            return completion is null ? ValueTask.CompletedTask : new ValueTask(completion.WaitAsync(cancellationToken));
        }
        if (payload.Length > TlsRecordPlaintextBytes - TunnelProtocol.HeaderSize)
            return ValueTask.FromException(new ArgumentOutOfRangeException(nameof(payload), "A tunnel control frame does not fit in one TLS record."));
        var operation = new ControlWrite(type, flowId, payload.ToArray(), cancellationToken);
        lock (_writeGate)
        {
            if (Volatile.Read(ref _transportClosed) != 0)
                return ValueTask.FromException(new IOException("The tunnel session is closed."));
            _controlWrites.Enqueue(operation);
            SignalWriterLocked();
        }
        return AwaitControlWriteAsync(operation);
    }

    private static async ValueTask AwaitControlWriteAsync(ControlWrite operation)
        => await operation.Completion.Task.ConfigureAwait(false);

    private async Task WriteLoopAsync()
    {
        PendingWrite? currentOperation = null;
        try
        {
            while (true)
            {
                PendingWrite? operation = null;
                Task? pulse = null;
                lock (_writeGate)
                {
                    if (Volatile.Read(ref _transportClosed) != 0) break;
                    while (_controlWrites.Count > 0)
                    {
                        ControlWrite candidate = _controlWrites.Dequeue();
                        if (candidate.CancellationToken.IsCancellationRequested)
                        {
                            candidate.Completion.TrySetCanceled(candidate.CancellationToken);
                            continue;
                        }
                        operation = candidate;
                        break;
                    }
                    if (operation is null && _carry is null && _dataWrites.Count > 0)
                        _carry = _dataWrites.Dequeue();
                    if (operation is null && _carry is null)
                        pulse = EnsureWritePulseLocked();
                }
                if (operation is null && _carry is null)
                {
                    await pulse!.ConfigureAwait(false);
                    continue;
                }
                PendingWrite selected = operation ?? _carry!;
                currentOperation = selected;
                if (selected is ControlWrite control)
                {
                    await WriteControlCoreAsync(control).ConfigureAwait(false);
                    currentOperation = null;
                    control.Completion.TrySetResult();
                }
                else
                {
                    var data = (DataWrite)selected;
                    bool done = await WriteDataFrameAsync(data).ConfigureAwait(false);
                    if (done)
                    {
                        _carry = null;
                        currentOperation = null;
                        data.Completion.TrySetResult();
                    }
                }
            }
        }
        catch (Exception exception)
        {
            IOException failure = exception as IOException ?? new IOException("The tunnel write failed.", exception);
            currentOperation?.Completion.TrySetException(failure);
            if (_carry is not null && !ReferenceEquals(_carry, currentOperation))
                _carry.Completion.TrySetException(failure);
            currentOperation = null;
            _carry = null;
            FailTransport(failure);
        }
        finally
        {
            var closed = new IOException("The tunnel session was closed.");
            currentOperation?.Completion.TrySetException(closed);
            if (_carry is not null && !ReferenceEquals(_carry, currentOperation))
                _carry.Completion.TrySetException(closed);
            _carry = null;
        }
    }

    private async ValueTask WriteControlCoreAsync(ControlWrite control)
    {
        int length;
        if (control.Type == TunnelFrameType.WindowUpdate)
        {
            uint credit;
            lock (_writeGate)
            {
                if (!_pendingWindowCredits.Remove(control.FlowId, out credit) || credit == 0) return;
            }
            TunnelProtocol.WriteHeader(_writeBuffer, TunnelFrameType.WindowUpdate, control.FlowId, TunnelProtocol.WindowUpdatePayloadLength);
            BinaryPrimitives.WriteUInt32BigEndian(_writeBuffer.AsSpan(TunnelProtocol.HeaderSize, TunnelProtocol.WindowUpdatePayloadLength), credit);
            length = TunnelProtocol.HeaderSize + TunnelProtocol.WindowUpdatePayloadLength;
        }
        else
        {
            int payloadLength = control.Payload.Length;
            TunnelProtocol.WriteHeader(_writeBuffer, control.Type, control.FlowId, payloadLength);
            control.Payload.AsSpan().CopyTo(_writeBuffer.AsSpan(TunnelProtocol.HeaderSize, payloadLength));
            length = TunnelProtocol.HeaderSize + payloadLength;
        }
        await _stream.WriteAsync(_writeBuffer.AsMemory(0, length), _lifetimeToken).ConfigureAwait(false);
        MarkActivity();
    }

    /// <summary>
    /// Writes one record-sized DATA frame (or an opt-in batch of up to four frames from the same operation, default one)
    /// and returns true when every byte of the operation was written. Control frames are still checked between each
    /// batched write; batching only trades a bounded amount of control latency for fewer caller-side stream calls.
    /// </summary>
    private async ValueTask<bool> WriteDataFrameAsync(DataWrite operation)
    {
        int batchLength = 0;
        int frames = 0;
        while (operation.PayloadOffset < operation.Payload.Length && frames < _dataBatchRecords)
        {
            int remaining = operation.Payload.Length - operation.PayloadOffset;
            int take = Math.Min(TunnelProtocol.OutboundDataPayload, remaining);
            int frameOffset = batchLength;
            TunnelProtocol.WriteHeader(_writeBuffer.AsSpan(frameOffset), TunnelFrameType.Data, operation.FlowId, take);
            operation.Payload.Span.Slice(operation.PayloadOffset, take).CopyTo(_writeBuffer.AsSpan(frameOffset + TunnelProtocol.HeaderSize, take));
            operation.PayloadOffset += take;
            batchLength += TunnelProtocol.HeaderSize + take;
            frames++;
        }
        await _stream.WriteAsync(_writeBuffer.AsMemory(0, batchLength), _lifetimeToken).ConfigureAwait(false);
        MarkActivity();
        return operation.PayloadOffset >= operation.Payload.Length;
    }

    internal void DetachFlow(uint flowId, TunnelFlow flow)
    {
        bool removed = false;
        lock (_gate)
        {
            if (_flows.TryGetValue(flowId, out TunnelFlow? existing) && ReferenceEquals(existing, flow))
            {
                _flows.Remove(flowId);
                removed = true;
            }
        }
        if (removed)
        {
            lock (_writeGate) { _pendingWindowCredits.Remove(flowId); }
        }
    }

    private async ValueTask<bool> ReadExactlyAsync(Memory<byte> buffer, bool allowCleanEof = false)
    {
        // Prefetch up to 64 KiB per underlying stream read. SslStream/PortableTls13 buffer decrypted
        // records internally, but reading whole frames through one local window removes the per-header
        // async round trip and lets several coalesced frames be served from one read.
        int offset = 0;
        while (offset < buffer.Length)
        {
            if (_readOffset == _readCount)
            {
                int read = await _stream.ReadAsync(_readBuffer, _lifetimeToken).ConfigureAwait(false);
                if (read == 0)
                {
                    if (offset == 0 && allowCleanEof) return false;
                    throw Violation("frame.truncated", "The tunnel stream ended in the middle of a frame.");
                }
                if (read < 0) throw Violation("frame.read_invalid", "The tunnel stream returned an invalid read count.");
                if (read > _readBuffer.Length) throw Violation("frame.read_invalid", "The tunnel stream returned a read count above the supplied buffer.");
                _readOffset = 0;
                _readCount = read;
            }
            int take = Math.Min(buffer.Length - offset, _readCount - _readOffset);
            _readBuffer.AsSpan(_readOffset, take).CopyTo(buffer.Span.Slice(offset, take));
            _readOffset += take;
            offset += take;
        }
        return true;
    }

    internal void RecordWindowStallStarted() => Interlocked.Increment(ref _windowStallCount);

    internal void RecordWindowStallEnded(long startedAt)
        => Interlocked.Add(ref _windowStallTicks, System.Diagnostics.Stopwatch.GetTimestamp() - startedAt);

    /// <summary>Number of flows currently open in the mux table (excluding closed/reset flows).</summary>
    public int ActiveFlows
    {
        get
        {
            lock (_gate)
            {
                return _flows.Count;
            }
        }
    }

    /// <summary>Number of times a sender waited for peer flow credit (diagnostic counter for benchmarks).</summary>
    public long FlowWindowStalls => Interlocked.Read(ref _windowStallCount);

    /// <summary>Total sender wait time for peer flow credit, across all flows on this session.</summary>
    public double FlowWindowStallMilliseconds => Interlocked.Read(ref _windowStallTicks) * 1000.0 / System.Diagnostics.Stopwatch.Frequency;

    private async ValueTask SkipExactAsync(int length, byte[] scratch)
    {
        int remaining = length;
        while (remaining > 0)
        {
            int chunk = Math.Min(remaining, scratch.Length);
            await ReadExactlyAsync(scratch.AsMemory(0, chunk)).ConfigureAwait(false);
            remaining -= chunk;
        }
    }

    private void FailTransport(Exception? closeReason)
    {
        ArgumentNullException.ThrowIfNull(closeReason);
        List<PendingWrite> pending = new();
        lock (_writeGate)
        {
            if (Volatile.Read(ref _transportClosed) != 0) return;
            Volatile.Write(ref _transportClosed, 1);
            while (_controlWrites.Count > 0) pending.Add(_controlWrites.Dequeue());
            while (_dataWrites.Count > 0) pending.Add(_dataWrites.Dequeue());
            _pendingWindowCredits.Clear();
            SignalWriterLocked();
        }
        TunnelFlow[] flows;
        lock (_gate)
        {
            _failure = closeReason;
            flows = _flows.Values.ToArray();
        }
        foreach (PendingWrite operation in pending) operation.Completion.TrySetException(closeReason);
        foreach (TunnelFlow flow in flows)
        {
            try { flow.Fail(closeReason); } catch (Exception) { }
        }
        try { _abortTransport(); } catch (Exception) { }
        try
        {
            if (Interlocked.Exchange(ref _closedNotified, 1) == 0)
            {
                try { _closed?.Invoke(closeReason); } catch (Exception) { }
            }
        }
        finally
        {
            _completion.TrySetResult();
        }
    }

    /// <summary>Fails every open flow, closes the transport and stops the reader. Idempotent.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        Volatile.Write(ref _shutdownRequested, 1);
        try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
        FailTransport(new IOException("The tunnel session was closed."));
        Task? reader = _readerTask;
        if (reader is not null)
        {
            try { await reader.ConfigureAwait(false); } catch (Exception) { }
        }
        Task? writer = _writerTask;
        if (writer is not null)
        {
            try { await writer.ConfigureAwait(false); } catch (Exception) { }
        }
        Task? idle = _idleTask;
        if (idle is not null)
        {
            try { await idle.ConfigureAwait(false); } catch (Exception) { }
        }
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }
}
