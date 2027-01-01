using System.Buffers;
using System.Collections.Generic;
using Lingran.Exit;

namespace Lingran.TlsTcp;

/// <summary>
/// T1 flow-multiplexing engine over an already authenticated TLS 1.3 stream. One background reader validates
/// every frame before reading its declared payload; any unknown type, non-zero flag, bad length, future or
/// out-of-order flow id, data before OpenResult, exceeded credit or duplicate FIN is a fatal protocol violation
/// that fails the whole TLS connection closed. Frames for already closed flow ids are ignored (bounded by the
/// highest known id), so a reset/close race never takes down unrelated flows. There are no per-frame ACKs, SACKs
/// or retransmissions; kernel TCP owns reliability and congestion control.
/// </summary>
public sealed class TlsTcpMuxConnection : IAsyncDisposable
{
    private readonly Stream _stream;
    private readonly bool _isClient;
    private readonly TlsTcpMuxOptions _options;
    private readonly TlsTcpServerOpenHandler? _openHandler;
    private readonly Action<Exception?>? _closed;
    private readonly Action _abortTransport;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    // Serializes client flow-id allocation with the OPEN frame write so concurrent opens reach the peer in
    // strictly sequential flow-id order (the server treats out-of-order Open frames as a protocol violation).
    private readonly SemaphoreSlim _openLock = new(1, 1);
    private readonly byte[] _headerBuffer = new byte[TlsTcpProtocol.HeaderSize];
    private readonly byte[] _readBuffer = new byte[128 * 1024];
    private int _readOffset;
    private int _readCount;
    private long _windowStallCount;
    private long _windowStallTicks;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _gate = new();
    private readonly Dictionary<uint, TlsTcpMuxFlow> _flows = new();
    private uint _highestFlowId;
    private uint _nextFlowId;
    private Task? _readerTask;
    private Exception? _failure;
    private int _closedNotified;
    private int _started;
    private int _disposed;
    private int _shutdownRequested;
    private int _transportClosed;

    /// <summary>Creates a mux engine; <see cref="Start"/> must be called once to start reading frames.</summary>
    public TlsTcpMuxConnection(
        Stream stream,
        bool isClient,
        TlsTcpMuxOptions options,
        TlsTcpServerOpenHandler? openHandler = null,
        Action<Exception?>? onClosed = null,
        Action? abortTransport = null)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!isClient && openHandler is null)
            throw new ArgumentNullException(nameof(openHandler), "A server-role T1 session requires an open handler.");
        _stream = stream;
        _isClient = isClient;
        _options = options;
        _openHandler = openHandler;
        _closed = onClosed;
        _abortTransport = abortTransport ?? (() => stream.Dispose());
        _lifetimeToken = _lifetimeCts.Token;
    }

    /// <summary>Completes when the connection has closed for any reason (EOF, protocol violation, failure or dispose).</summary>
    public Task Completion => _completion.Task;

    /// <summary>Starts the single background frame reader. Can be called only once.</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The T1 mux reader can only be started once.");
        ResetIdleTimer();
        _readerTask = Task.Run(ReadLoopAsync);
    }

    private void ResetIdleTimer()
    {
        if (_options.IdleTimeout <= TimeSpan.Zero) return;
        try { _lifetimeCts.CancelAfter(_options.IdleTimeout); } catch (ObjectDisposedException) { }
    }

    private static TlsTcpProtocolException Violation(string code, string message) => new(code, message);

    private static void RequirePayloadLength(TlsTcpFrameHeader frame, int expected)
    {
        if (frame.PayloadLength != expected)
            throw Violation("frame.length_invalid", "The T1 " + frame.Type + " frame has an invalid payload length.");
    }

    private async Task ReadLoopAsync()
    {
        Exception? close = null;
        byte[] header = new byte[TlsTcpProtocol.HeaderSize];
        byte[] small = new byte[32];
        byte[] discard = new byte[4096];
        try
        {
            while (true)
            {
                if (!await ReadExactlyAsync(header, allowCleanEof: true).ConfigureAwait(false))
                {
                    close = new IOException("The T1 peer closed the connection.");
                    break;
                }
                ResetIdleTimer();
                TlsTcpFrameHeader frame;
                try { frame = TlsTcpProtocol.ReadHeader(header); }
                catch (TlsTcpProtocolException exception) { close = exception; break; }
                await DispatchFrameAsync(frame, small, discard).ConfigureAwait(false);
                ResetIdleTimer();
            }
        }
        catch (TlsTcpProtocolException exception) { close = exception; }
        catch (OperationCanceledException) when (Volatile.Read(ref _shutdownRequested) != 0)
        {
            close = new IOException("The T1 session was closed.");
        }
        catch (OperationCanceledException) { close = new IOException("The T1 session idle timeout elapsed."); }
        catch (Exception exception)
        {
            close = exception as IOException ?? new IOException("The T1 read failed.", exception);
        }
        finally
        {
            FailTransport(close);
        }
    }

    private async ValueTask DispatchFrameAsync(TlsTcpFrameHeader frame, byte[] small, byte[] discard)
    {
        switch (frame.Type)
        {
            case TlsTcpFrameType.Open:
                await HandleOpenAsync(frame, small).ConfigureAwait(false);
                return;
            case TlsTcpFrameType.OpenResult:
                {
                    if (!_isClient) throw Violation("frame.open_result_unexpected", "A server-role T1 endpoint never accepts OpenResult.");
                    RequirePayloadLength(frame, TlsTcpProtocol.OpenResultPayloadLength);
                    await ReadExactlyAsync(small.AsMemory(0, TlsTcpProtocol.OpenResultPayloadLength)).ConfigureAwait(false);
                    if (!TcpExitProtocol.TryDecodeResponse(small.AsSpan(0, TlsTcpProtocol.OpenResultPayloadLength), out TcpExitStatus status, out _))
                        throw Violation("frame.open_result_invalid", "The T1 OpenResult payload is malformed.");
                    TlsTcpMuxFlow? flow = ResolveFlow(frame.FlowId);
                    flow?.MarkOpenFromServerResult(status);
                    return;
                }
            case TlsTcpFrameType.Data:
                {
                    RequireFlowId(frame.FlowId);
                    if (frame.PayloadLength is <= 0 or > TlsTcpProtocol.MaxDataPayload)
                        throw Violation("frame.data_length_invalid", "A T1 DATA payload must be 1..65536 bytes.");
                    TlsTcpMuxFlow? flow = ResolveFlow(frame.FlowId);
                    if (flow is null || flow.CheckIncomingData(frame.PayloadLength) == TlsTcpMuxFlow.DataDisposition.Ignore)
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
            case TlsTcpFrameType.WindowUpdate:
                {
                    RequireFlowId(frame.FlowId);
                    RequirePayloadLength(frame, TlsTcpProtocol.WindowUpdatePayloadLength);
                    await ReadExactlyAsync(small.AsMemory(0, TlsTcpProtocol.WindowUpdatePayloadLength)).ConfigureAwait(false);
                    uint credit = TlsTcpProtocol.DecodeWindowUpdate(small.AsSpan(0, TlsTcpProtocol.WindowUpdatePayloadLength));
                    ResolveFlow(frame.FlowId)?.OnWindowUpdate(credit);
                    return;
                }
            case TlsTcpFrameType.Fin:
            case TlsTcpFrameType.Reset:
                {
                    RequireFlowId(frame.FlowId);
                    RequirePayloadLength(frame, 0);
                    TlsTcpMuxFlow? flow = ResolveFlow(frame.FlowId);
                    if (flow is null) return;
                    if (frame.Type == TlsTcpFrameType.Fin) flow.OnPeerFin();
                    else flow.OnPeerReset();
                    return;
                }
            default:
                throw Violation("frame.unknown_type", "The T1 frame type is unknown.");
        }
    }

    private static void RequireFlowId(uint flowId)
    {
        if (flowId == 0) throw Violation("flow.id_zero", "Flow id zero is reserved and never valid.");
    }

    private TlsTcpMuxFlow? ResolveFlow(uint flowId)
    {
        lock (_gate)
        {
            if (flowId == 0 || flowId > _highestFlowId)
                throw Violation("flow.unknown_future", "The T1 peer referenced a flow id that was never allocated.");
            _flows.TryGetValue(flowId, out TlsTcpMuxFlow? flow);
            return flow;
        }
    }

    private async ValueTask HandleOpenAsync(TlsTcpFrameHeader frame, byte[] scratch)
    {
        if (_isClient) throw Violation("frame.open_unexpected", "The T1 direction carrying client opens never accepts an Open frame from the server.");
        RequireFlowId(frame.FlowId);
        if (frame.PayloadLength is not (TcpExitProtocol.MinRequestLength or TcpExitProtocol.MaxRequestLength))
            throw Violation("frame.open_payload_invalid", "A T1 Open payload must be exactly one TcpExit request (9 or 21 bytes).");
        lock (_gate)
        {
            if (_highestFlowId == uint.MaxValue || frame.FlowId != _highestFlowId + 1)
                throw Violation("flow.open_order_invalid", "T1 client flow ids must be strictly sequential and never reused.");
        }
        await ReadExactlyAsync(scratch.AsMemory(0, frame.PayloadLength)).ConfigureAwait(false);
        if (!TcpExitProtocol.TryDecodeRequest(scratch.AsSpan(0, frame.PayloadLength), out TcpExitRequest? request, out _) || request is null)
            throw Violation("frame.open_payload_invalid", "The T1 Open payload is not a valid TcpExit request.");
        TlsTcpMuxFlow? flow = null;
        bool overLimit = false;
        lock (_gate)
        {
            if (Volatile.Read(ref _transportClosed) != 0) return;
            if (_highestFlowId == uint.MaxValue || frame.FlowId != _highestFlowId + 1)
                throw Violation("flow.open_order_invalid", "T1 client flow ids must be strictly sequential and never reused.");
            _highestFlowId = frame.FlowId;
            if (_flows.Count >= _options.MaxConcurrentFlows)
            {
                overLimit = true;
            }
            else
            {
                flow = new TlsTcpMuxFlow(this, frame.FlowId, _options.FlowReceiveWindowBytes, clientOpened: false);
                _flows.Add(frame.FlowId, flow);
            }
        }
        if (overLimit)
        {
            _ = SendOpenResultOnlyAsync(frame.FlowId, TcpExitStatus.LimitExceeded);
            return;
        }
        _ = ProcessServerOpenAsync(flow!, request);
    }

    private async Task SendOpenResultOnlyAsync(uint flowId, TcpExitStatus status)
    {
        try
        {
            await WriteFrameAsync(TlsTcpFrameType.OpenResult, flowId, TcpExitProtocol.EncodeResponse(status), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    private async Task ProcessServerOpenAsync(TlsTcpMuxFlow flow, TcpExitRequest request)
    {
        uint flowId = flow.FlowId;
        TlsTcpServerOpenOutcome? outcome = null;
        try
        {
            try
            {
                outcome = await _openHandler!(flow, flowId, request).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { outcome = TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.Unavailable); }
            catch (Exception) { outcome = TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed); }
            if (outcome is null) outcome = TlsTcpServerOpenOutcome.Rejected(TcpExitStatus.ConnectFailed);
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
                await WriteFrameAsync(TlsTcpFrameType.OpenResult, flowId, TcpExitProtocol.EncodeResponse(status), CancellationToken.None).ConfigureAwait(false);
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
                await WriteFrameAsync(TlsTcpFrameType.WindowUpdate, flowId,
                    TlsTcpProtocol.EncodeWindowUpdate((uint)_options.FlowReceiveWindowBytes), CancellationToken.None).ConfigureAwait(false);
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
            catch (OperationCanceledException) { flow.Fail(new IOException("The T1 relay was cancelled.")); }
            catch (Exception exception) { flow.Fail(new IOException("The T1 server relay failed.", exception)); }
            try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
        }
        catch (Exception)
        {
            await ReleaseOutcomeAsync(outcome).ConfigureAwait(false);
            if (!flow.IsRemoved) flow.Fail(new IOException("The T1 server open failed."));
        }
    }

    private static async ValueTask ReleaseOutcomeAsync(TlsTcpServerOpenOutcome? outcome)
    {
        if (outcome?.ReleaseAsync is null) return;
        try { await outcome.ReleaseAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    /// <summary>
    /// Client-side flow open: allocates a fresh sequential flow id, sends OPEN with the existing TcpExit
    /// request payload, waits for OpenResult under the configured timeout, and on Success advertises the
    /// client receive window before returning the flow. Transport failure, timeout or cancellation fails
    /// closed; it never retries the open on another carrier (no duplicate side effects).
    /// </summary>
    public async ValueTask<TlsTcpMuxFlow> OpenClientFlowAsync(ReadOnlyMemory<byte> openPayload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!_isClient) throw new InvalidOperationException("Only the client end of a T1 session can open flows.");
        if (openPayload.Length is not (TcpExitProtocol.MinRequestLength or TcpExitProtocol.MaxRequestLength)
            || !TcpExitProtocol.TryDecodeRequest(openPayload.Span, out _, out _))
            throw new ArgumentException("The open payload must be a valid TcpExit request.", nameof(openPayload));
        cancellationToken.ThrowIfCancellationRequested();
        TlsTcpMuxFlow flow;
        await _openLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                if (Volatile.Read(ref _transportClosed) != 0) throw new IOException("The T1 session is not connected.");
                if (_flows.Count >= _options.MaxConcurrentFlows) throw new TlsTcpOpenRejectedException(TcpExitStatus.LimitExceeded);
                if (_nextFlowId == uint.MaxValue) throw new IOException("The T1 flow id space is exhausted.");
                uint id = ++_nextFlowId;
                _highestFlowId = id;
                flow = new TlsTcpMuxFlow(this, id, _options.FlowReceiveWindowBytes, clientOpened: true);
                _flows.Add(id, flow);
            }
            try
            {
                await WriteFrameAsync(TlsTcpFrameType.Open, flow.FlowId, openPayload, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                flow.Fail(new IOException("The T1 flow open was cancelled before it was sent."));
                throw;
            }
            catch (IOException)
            {
                flow.Fail(new IOException("The T1 flow could not be opened."));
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
                throw new TimeoutException("The T1 flow open timed out waiting for OpenResult.");
            }
            catch (IOException)
            {
                flow.Fail(new IOException("The T1 flow open failed before OpenResult arrived."));
                throw;
            }
            TcpExitStatus status = flow.OpenStatus;
            if (status != TcpExitStatus.Success)
            {
                flow.RemoveSilently();
                throw new TlsTcpOpenRejectedException(status);
            }
            try
            {
                await WriteFrameAsync(TlsTcpFrameType.WindowUpdate, flow.FlowId,
                    TlsTcpProtocol.EncodeWindowUpdate((uint)_options.FlowReceiveWindowBytes), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                throw new IOException("The T1 flow opened but its receive window could not be advertised.", exception);
            }
            return flow;
        }
        catch (TlsTcpOpenRejectedException) { throw; }
        catch (OperationCanceledException) { throw; }
        catch (TimeoutException) { throw; }
        catch (IOException) { throw; }
    }

    private async ValueTask AbandonOpeningAsync(TlsTcpMuxFlow flow)
    {
        flow.Fail(new IOException("The T1 flow open was abandoned."));
        try
        {
            await WriteFrameAsync(TlsTcpFrameType.Reset, flow.FlowId, ReadOnlyMemory<byte>.Empty, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    internal async ValueTask WriteFrameAsync(TlsTcpFrameType type, uint flowId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        Exception? failure = null;
        byte[]? pooled = null;
        try
        {
            if (Volatile.Read(ref _transportClosed) != 0) throw new IOException("The T1 session is closed.");
            if (payload.IsEmpty)
            {
                TlsTcpProtocol.WriteHeader(_headerBuffer, type, flowId, 0);
                await _stream.WriteAsync(_headerBuffer.AsMemory(0, TlsTcpProtocol.HeaderSize), _lifetimeToken).ConfigureAwait(false);
            }
            else
            {
                // Coalesce the header and payload into one stream write so each DATA frame becomes one
                // caller-side TLS write instead of a tiny header record plus a payload write.
                int frameLength = TlsTcpProtocol.HeaderSize + payload.Length;
                pooled = ArrayPool<byte>.Shared.Rent(frameLength);
                TlsTcpProtocol.WriteHeader(pooled, type, flowId, payload.Length);
                payload.Span.CopyTo(pooled.AsSpan(TlsTcpProtocol.HeaderSize, payload.Length));
                await _stream.WriteAsync(pooled.AsMemory(0, frameLength), _lifetimeToken).ConfigureAwait(false);
            }
            await _stream.FlushAsync(_lifetimeToken).ConfigureAwait(false);
            ResetIdleTimer();
        }
        catch (Exception exception)
        {
            failure = new IOException("The T1 write failed.", exception);
        }
        finally
        {
            if (pooled is not null) ArrayPool<byte>.Shared.Return(pooled);
            _writeLock.Release();
        }
        if (failure is not null)
        {
            FailTransport(failure);
            throw failure;
        }
    }

    internal void DetachFlow(uint flowId, TlsTcpMuxFlow flow)
    {
        lock (_gate)
        {
            if (_flows.TryGetValue(flowId, out TlsTcpMuxFlow? existing) && ReferenceEquals(existing, flow))
                _flows.Remove(flowId);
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
                    throw Violation("frame.truncated", "The T1 stream ended in the middle of a frame.");
                }
                if (read < 0) throw Violation("frame.read_invalid", "The T1 stream returned an invalid read count.");
                if (read > _readBuffer.Length) throw Violation("frame.read_invalid", "The T1 stream returned a read count above the supplied buffer.");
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
        TlsTcpMuxFlow[] flows;
        lock (_gate)
        {
            if (Volatile.Read(ref _transportClosed) != 0) return;
            Volatile.Write(ref _transportClosed, 1);
            _failure = closeReason;
            flows = _flows.Values.ToArray();
        }
        foreach (TlsTcpMuxFlow flow in flows)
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
        FailTransport(new IOException("The T1 session was closed."));
        Task? reader = _readerTask;
        if (reader is not null)
        {
            try { await reader.ConfigureAwait(false); } catch (Exception) { }
        }
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }
}
