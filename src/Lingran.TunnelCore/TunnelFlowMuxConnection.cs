using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics;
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
    private readonly Action<Exception?>? _closed;
    private readonly Action _abortTransport;
    private readonly Func<StreamCoreSessionStats?>? _statsProvider;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    // Serializes client flow-id allocation with the OPEN frame write so concurrent opens reach the peer in
    // strictly sequential flow-id order (the server treats out-of-order Open frames as a protocol violation).
    private readonly SemaphoreSlim _openLock = new(1, 1);
    private readonly byte[] _headerBuffer = new byte[TunnelProtocol.HeaderSize];
    private readonly byte[] _writeBuffer = new byte[TunnelProtocol.HeaderSize + TunnelProtocol.MaxDataPayload];
    private readonly byte[] _readBuffer = new byte[128 * 1024];
    private int _readOffset;
    private int _readCount;
    private long _windowStallCount;
    private long _windowStallTicks;
    private readonly CancellationTokenSource _lifetimeCts = new();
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
        Func<StreamCoreSessionStats?>? statsProvider = null)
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
        _closed = onClosed;
        _abortTransport = abortTransport ?? (() => stream.Dispose());
        _statsProvider = statsProvider;
        _lifetimeToken = _lifetimeCts.Token;
    }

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
                await HandleOpenAsync(frame, small).ConfigureAwait(false);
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

    private async ValueTask HandleOpenAsync(TunnelFrameHeader frame, byte[] scratch)
    {
        if (_isClient) throw Violation("frame.open_unexpected", "The tunnel direction carrying client opens never accepts an Open frame from the server.");
        RequireFlowId(frame.FlowId);
        if (frame.PayloadLength is not (TcpExitProtocol.MinRequestLength or TcpExitProtocol.MaxRequestLength))
            throw Violation("frame.open_payload_invalid", "A tunnel Open payload must be exactly one TcpExit request (9 or 21 bytes).");
        lock (_gate)
        {
            if (_highestFlowId == uint.MaxValue || frame.FlowId != _highestFlowId + 1)
                throw Violation("flow.open_order_invalid", "tunnel client flow ids must be strictly sequential and never reused.");
        }
        await ReadExactlyAsync(scratch.AsMemory(0, frame.PayloadLength)).ConfigureAwait(false);
        if (!TcpExitProtocol.TryDecodeRequest(scratch.AsSpan(0, frame.PayloadLength), out TcpExitRequest? request, out _) || request is null)
            throw Violation("frame.open_payload_invalid", "The tunnel Open payload is not a valid TcpExit request.");
        TunnelFlow? flow = null;
        bool overLimit = false;
        lock (_gate)
        {
            if (Volatile.Read(ref _transportClosed) != 0) return;
            if (_highestFlowId == uint.MaxValue || frame.FlowId != _highestFlowId + 1)
                throw Violation("flow.open_order_invalid", "tunnel client flow ids must be strictly sequential and never reused.");
            _highestFlowId = frame.FlowId;
            if (_flows.Count >= _options.MaxConcurrentFlows)
            {
                overLimit = true;
            }
            else
            {
                flow = new TunnelFlow(this, frame.FlowId, _options, clientOpened: false, _statsProvider);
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
            await WriteFrameAsync(TunnelFrameType.OpenResult, flowId, TcpExitProtocol.EncodeResponse(status), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception) { }
    }

    private async Task ProcessServerOpenAsync(TunnelFlow flow, TcpExitRequest request)
    {
        uint flowId = flow.FlowId;
        TunnelServerOpenOutcome? outcome = null;
        try
        {
            try
            {
                outcome = await _openHandler!(flow, flowId, request).ConfigureAwait(false);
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
    /// Client-side flow open: allocates a fresh sequential flow id, sends OPEN with the existing TcpExit
    /// request payload, waits for OpenResult under the configured timeout, and on Success advertises the
    /// client receive window before returning the flow. Transport failure, timeout or cancellation fails
    /// closed; it never retries the open on another carrier (no duplicate side effects).
    /// </summary>
    public async ValueTask<TunnelFlow> OpenClientFlowAsync(ReadOnlyMemory<byte> openPayload, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!_isClient) throw new InvalidOperationException("Only the client end of a tunnel session can open flows.");
        if (openPayload.Length is not (TcpExitProtocol.MinRequestLength or TcpExitProtocol.MaxRequestLength)
            || !TcpExitProtocol.TryDecodeRequest(openPayload.Span, out _, out _))
            throw new ArgumentException("The open payload must be a valid TcpExit request.", nameof(openPayload));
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

    internal async ValueTask WriteFrameAsync(TunnelFrameType type, uint flowId, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        Exception? failure = null;
        try
        {
            if (Volatile.Read(ref _transportClosed) != 0) throw new IOException("The tunnel session is closed.");
            if (payload.IsEmpty)
            {
                TunnelProtocol.WriteHeader(_headerBuffer, type, flowId, 0);
                await _stream.WriteAsync(_headerBuffer.AsMemory(0, TunnelProtocol.HeaderSize), _lifetimeToken).ConfigureAwait(false);
            }
            else
            {
                // Coalesce the header and payload into one stream write so each DATA frame becomes one
                // caller-side TLS write instead of a tiny header record plus a payload write. The buffer
                // is owned by this connection and protected by _writeLock, so no per-frame rent/return is
                // needed; WriteAsync keeps it alive until it completes.
                int frameLength = TunnelProtocol.HeaderSize + payload.Length;
                TunnelProtocol.WriteHeader(_writeBuffer, type, flowId, payload.Length);
                payload.Span.CopyTo(_writeBuffer.AsSpan(TunnelProtocol.HeaderSize, payload.Length));
                await _stream.WriteAsync(_writeBuffer.AsMemory(0, frameLength), _lifetimeToken).ConfigureAwait(false);
            }
            // SslStream and the portable TLS record stream flush every record they write; the old
            // extra FlushAsync per frame was an asynchronous no-op on the hot path.
            MarkActivity();
        }
        catch (Exception exception)
        {
            failure = new IOException("The tunnel write failed.", exception);
        }
        finally
        {
            _writeLock.Release();
        }
        if (failure is not null)
        {
            FailTransport(failure);
            throw failure;
        }
    }

    internal void DetachFlow(uint flowId, TunnelFlow flow)
    {
        lock (_gate)
        {
            if (_flows.TryGetValue(flowId, out TunnelFlow? existing) && ReferenceEquals(existing, flow))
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
        TunnelFlow[] flows;
        lock (_gate)
        {
            if (Volatile.Read(ref _transportClosed) != 0) return;
            Volatile.Write(ref _transportClosed, 1);
            _failure = closeReason;
            flows = _flows.Values.ToArray();
        }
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
        Task? idle = _idleTask;
        if (idle is not null)
        {
            try { await idle.ConfigureAwait(false); } catch (Exception) { }
        }
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }
}
