using System.Buffers;
using System.Diagnostics;
using System.Net.Security;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore;

namespace Lingran.TunnelCore;

/// <summary>
/// One multiplexed tunnel flow. It adapts the frame protocol to the existing <see cref="IEntryTcpFlow"/> relay
/// contract: exact ordered bytes, graceful EOF only after the peer FIN, half-close via <see cref="CompleteWritesAsync"/>,
/// reset/cancellation via <see cref="DisposeAsync"/>, and credit-window backpressure. There is no per-frame ACK,
/// SACK or retransmission: reliability and congestion control are owned by the carrier transport.
/// </summary>
public sealed class TunnelFlow : IEntryTcpFlow
{
    private readonly record struct Segment(byte[] Buffer, int Offset, int Length);
    private readonly TunnelFlowMuxConnection _owner;
    private readonly uint _id;
    private readonly int _windowBytes;
    private readonly int _creditThreshold;
    private readonly bool _adaptiveWindowEnabled;
    private readonly int _adaptiveMinBytes;
    private readonly double _adaptiveBdpFactor;
    private readonly double _adaptiveUpgradeBps;
    private readonly Func<StreamCoreSessionStats?>? _statsProvider;
    private static readonly bool AdaptiveDiag = Environment.GetEnvironmentVariable("LINGRAN_TUNNEL_DIAG_ADAPTIVE") == "1";
    private readonly object _gate = new();
    private readonly Queue<Segment> _recvQueue = new();
    private int _headOffset;
    private readonly TaskCompletionSource<bool> _openResult = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private readonly CancellationTokenSource _closedCts = new();
    private TaskCompletionSource? _pulse;
    private long _bufferedBytes;
    private long _sendWindow;
    private long _uncreditedBytes;
    private int _adaptiveTargetBytes;
    private long _adaptiveTargetStamp;
    private long _creditSampleStartStamp;
    private long _creditSampleBytes;
    private bool _adaptiveFullWindow;
    private int _creditHighSamples;
    private int _recvWindowRemaining;
    private int _pendingWindowUpdate;
    private bool _open;
    private bool _acceptingData;
    private bool _openResultPending;
    private bool _openResultReceived;
    private bool _localFin;
    private bool _peerFin;
    private bool _failed;
    private bool _removed;
    private int _closeSignaled;
    private TcpExitStatus _openStatus;
    private Exception? _failure;
    private Action? _onClosed;
    private int _disposed;

    internal TunnelFlow(TunnelFlowMuxConnection owner, uint id, TunnelFlowMuxOptions options, bool clientOpened,
        Func<StreamCoreSessionStats?>? statsProvider = null)
    {
        _owner = owner;
        _id = id;
        int windowBytes = options.FlowReceiveWindowBytes;
        _windowBytes = windowBytes;
        _adaptiveWindowEnabled = options.AdaptiveFlowWindow && statsProvider is not null;
        _creditThreshold = _adaptiveWindowEnabled
            ? Math.Max(1, Math.Min(windowBytes, options.AdaptiveFlowWindowMinBytes) / 4)
            : Math.Max(1, windowBytes / 4);
        _recvWindowRemaining = windowBytes;
        _statsProvider = statsProvider;
        _adaptiveMinBytes = Math.Min(windowBytes, options.AdaptiveFlowWindowMinBytes);
        _adaptiveBdpFactor = options.AdaptiveFlowWindowBdpFactor;
        _adaptiveUpgradeBps = options.AdaptiveFlowWindowUpgradeMbps * 1_000_000.0;
        _adaptiveTargetBytes = _adaptiveWindowEnabled ? _adaptiveMinBytes : windowBytes;
        _openResultPending = clientOpened;
    }

    // Called under _gate. The delivered-rate max and minimum smoothed RTT describe the path capacity without the
    // transient queue-inflated SRTT of a startup burst. Cached briefly because every application write polls credit.
    private int AdaptiveTargetBytesLocked()
    {
        long now = Stopwatch.GetTimestamp();
        if (_adaptiveTargetStamp != 0 && now - _adaptiveTargetStamp < Stopwatch.Frequency / 50) return _adaptiveTargetBytes;
        _adaptiveTargetStamp = now;
        if (_adaptiveFullWindow) return _adaptiveTargetBytes = _windowBytes;
        StreamCoreSessionStats? stats = null;
        try { stats = _statsProvider?.Invoke(); } catch (Exception) { }
        double target = _adaptiveMinBytes;
        if (stats is not null && stats.ControlDeliveredMaxMbps > 0)
        {
            double rttMs = stats.ControlMinSrttMs > 0 ? stats.ControlMinSrttMs : stats.ControlSrttMs;
            if (rttMs > 0)
            {
                double bdpBytes = stats.ControlDeliveredMaxMbps * 1_000_000.0 * (rttMs / 1000.0) / 8.0;
                target = Math.Max(target, bdpBytes * _adaptiveBdpFactor);
            }
        }
        int nextTarget = (int)Math.Clamp(target, 4096.0, _windowBytes);
        if (AdaptiveDiag && nextTarget != _adaptiveTargetBytes)
        {
            Console.Error.WriteLine($"TUNNELADAPT target={nextTarget} prev={_adaptiveTargetBytes} deliveredMbps={stats?.ControlDeliveredMaxMbps:F2} minSrttMs={stats?.ControlMinSrttMs:F1} srttMs={stats?.ControlSrttMs:F1} uncredited={_uncreditedBytes} window={_windowBytes} full={_adaptiveFullWindow}");
        }
        _adaptiveTargetBytes = nextTarget;
        return _adaptiveTargetBytes;
    }

    /// <summary>The peer-visible flow identifier (never reused on this TLS session).</summary>
    public uint FlowId => _id;

    /// <summary>Per-flow receive window in bytes.</summary>
    public int FlowReceiveWindowBytes => _windowBytes;

    /// <summary>Cancelled when this flow is reset, failed or removed; server relays link it to their cancellation.</summary>
    internal CancellationToken ClosedToken => _closedCts.Token;

    internal bool IsRemoved { get { lock (_gate) return _removed; } }

    internal TcpExitStatus OpenStatus { get { lock (_gate) return _openStatus; } }

    internal static TunnelProtocolException Violation(string code, string message) => new(code, message);

    private static TaskCompletionSource EnsurePulseLocked(ref TaskCompletionSource? pulse)
        => pulse ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

    private void PulseLocked()
    {
        TaskCompletionSource? pulse = _pulse;
        _pulse = null;
        pulse?.TrySetResult();
    }

    private void CompleteClose()
    {
        if (Interlocked.Exchange(ref _closeSignaled, 1) != 0) return;
        Action? callback;
        lock (_gate)
        {
            while (_recvQueue.Count > 0)
            {
                ArrayPool<byte>.Shared.Return(_recvQueue.Dequeue().Buffer);
            }
            _headOffset = 0;
            _bufferedBytes = 0;
            callback = _onClosed;
            _onClosed = null;
        }
        try { _closedCts.Cancel(); } catch (ObjectDisposedException) { }
        if (callback is not null)
        {
            try { callback(); } catch (Exception) { }
        }
    }

    private bool MarkRemoved(bool failed, Exception? failure, bool failOpenResult)
    {
        bool changed;
        lock (_gate)
        {
            if (_removed) return false;
            _removed = true;
            if (failed)
            {
                _failed = true;
                _failure ??= failure ?? new IOException("The tunnel flow failed.");
            }
            PulseLocked();
            if (failOpenResult) _openResult.TrySetException(_failure ?? new IOException("The tunnel flow closed before open completed."));
            changed = true;
        }
        if (changed)
        {
            _owner.DetachFlow(_id, this);
            CompleteClose();
        }
        return changed;
    }

    internal void Fail(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        MarkRemoved(true, exception, failOpenResult: true);
    }

    internal void RemoveSilently() => MarkRemoved(false, null, failOpenResult: false);

    internal void RegisterClosed(Action callback)
    {
        ArgumentNullException.ThrowIfNull(callback);
        bool invoke;
        lock (_gate)
        {
            if (_removed) invoke = true;
            else
            {
                _onClosed += callback;
                invoke = false;
            }
        }
        if (invoke)
        {
            try { callback(); } catch (Exception) { }
        }
    }

    internal void MarkOpenFromServerResult(TcpExitStatus status)
    {
        lock (_gate)
        {
            if (_removed) return;
            if (!_openResultPending || _openResultReceived)
                throw Violation("flow.open_result_duplicate", "The tunnel peer sent more than one OpenResult for a flow.");
            _openResultReceived = true;
            _openResultPending = false;
            _openStatus = status;
            if (status == TcpExitStatus.Success)
            {
                _open = true;
                _acceptingData = true;
            }
            PulseLocked();
        }
        _openResult.TrySetResult(true);
    }

    internal void MarkOpenWindowBeforeResult()
    {
        // A client may advertise its receive window as soon as it observes OpenResult, while this side
        // is still returning from the OpenResult write. Window credit is safe to accept in that window;
        // DATA/FIN stay rejected until EnableIncomingData is called after the result write completed.
        lock (_gate)
        {
            if (_removed) return;
            _open = true;
            PulseLocked();
        }
    }

    internal void EnableIncomingData()
    {
        lock (_gate)
        {
            if (_removed) return;
            _acceptingData = true;
            PulseLocked();
        }
    }

    internal ValueTask<bool> WaitOpenResultAsync(CancellationToken cancellationToken)
        => new(_openResult.Task.WaitAsync(cancellationToken));

    internal enum DataDisposition { Ignore, Accept }

    internal DataDisposition CheckIncomingData(int length)
    {
        lock (_gate)
        {
            if (_removed || _failed) return DataDisposition.Ignore;
            if (!_acceptingData || _openResultPending || _peerFin)
                throw Violation("flow.data_invalid_state", "The tunnel peer sent DATA for a flow that is not open for reading.");
            if (length > _recvWindowRemaining)
                throw Violation("flow.window_exceeded", "The tunnel peer exceeded the advertised flow receive window.");
            return DataDisposition.Accept;
        }
    }

    internal bool CommitIncomingData(byte[] buffer, int length)
    {
        lock (_gate)
        {
            if (_removed || _failed || !_acceptingData || _peerFin || length > _recvWindowRemaining)
                return false;
            _recvWindowRemaining -= length;
            _bufferedBytes += length;
            _recvQueue.Enqueue(new Segment(buffer, 0, length));
            PulseLocked();
            return true;
        }
    }

    internal void OnWindowUpdate(uint credit)
    {
        lock (_gate)
        {
            if (_removed || _failed) return;
            if (!_open || _openResultPending)
                throw Violation("flow.window_before_open", "The tunnel peer sent a WindowUpdate before the flow was open.");
            if (credit > TunnelProtocol.MaxFlowWindowBytes || _sendWindow + credit > TunnelProtocol.MaxFlowWindowBytes)
                throw Violation("flow.window_overflow", "The tunnel peer granted send credit above the protocol maximum.");
            _sendWindow += credit;
            if (_adaptiveWindowEnabled)
            {
                long returned = Math.Min(credit, _uncreditedBytes);
                _uncreditedBytes -= returned;
                if (returned > 0 && !_adaptiveFullWindow)
                {
                    long now = Stopwatch.GetTimestamp();
                    if (_creditSampleStartStamp == 0)
                    {
                        _creditSampleStartStamp = now;
                        _creditSampleBytes = returned;
                    }
                    else
                    {
                        _creditSampleBytes += returned;
                        long elapsed = now - _creditSampleStartStamp;
                        if (elapsed >= Stopwatch.Frequency / 2)
                        {
                            double bps = _creditSampleBytes * 8.0 * Stopwatch.Frequency / elapsed;
                            // Require two consecutive 500 ms windows above the upgrade rate: the first window after
                            // flow open can include credits for the pre-buffered startup burst, making a 30 Mbps path
                            // briefly look faster than its link and prematurely opening the full window.
                            _creditHighSamples = bps >= _adaptiveUpgradeBps ? _creditHighSamples + 1 : 0;
                            if (_creditHighSamples >= 2)
                            {
                                if (AdaptiveDiag) Console.Error.WriteLine($"TUNNELADAPT_UPGRADE rateMbps={bps / 1e6:F1} bytes={_creditSampleBytes} elapsedMs={elapsed * 1000.0 / Stopwatch.Frequency:F1} window={_windowBytes}");
                                _adaptiveFullWindow = true;
                                _adaptiveTargetBytes = _windowBytes;
                                _adaptiveTargetStamp = 0;
                            }
                            _creditSampleStartStamp = now;
                            _creditSampleBytes = 0;
                        }
                    }
                }
            }
            PulseLocked();
        }
    }

    internal void OnPeerFin()
    {
        lock (_gate)
        {
            if (_removed || _failed) return;
            if (!_acceptingData || _openResultPending)
                throw Violation("flow.fin_before_open", "The tunnel peer sent FIN before the flow was open.");
            if (_peerFin) throw Violation("flow.fin_duplicate", "The tunnel peer sent FIN twice for the same flow.");
            _peerFin = true;
            PulseLocked();
        }
    }

    internal void OnPeerReset() => Fail(new IOException("The tunnel flow was reset by the peer."));

    /// <inheritdoc />
    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (destination.Length == 0) return 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int consumed = 0;
            uint creditToSend = 0;
            int read = 0;
            TaskCompletionSource? wait = null;
            lock (_gate)
            {
                if (_failed)
                {
                    Exception failure = _failure ?? new IOException("The tunnel flow failed.");
                    throw new IOException(failure.Message, failure);
                }
                if (_recvQueue.Count > 0)
                {
                    int offset = 0;
                    while (offset < destination.Length && _recvQueue.Count > 0)
                    {
                        Segment segment = _recvQueue.Peek();
                        int available = segment.Length - _headOffset;
                        int take = Math.Min(available, destination.Length - offset);
                        segment.Buffer.AsSpan(segment.Offset + _headOffset, take).CopyTo(destination.Span[offset..]);
                        offset += take;
                        consumed += take;
                        _headOffset += take;
                        if (_headOffset == segment.Length)
                        {
                            _recvQueue.Dequeue();
                            _headOffset = 0;
                            ArrayPool<byte>.Shared.Return(segment.Buffer);
                        }
                    }
                    _bufferedBytes -= consumed;
                    _recvWindowRemaining += consumed;
                    _pendingWindowUpdate += consumed;
                    if (_pendingWindowUpdate >= _creditThreshold)
                    {
                        creditToSend = (uint)_pendingWindowUpdate;
                        _pendingWindowUpdate = 0;
                    }
                    read = offset;
                }
                else if (_peerFin)
                {
                    return 0;
                }
                else if (_removed)
                {
                    return 0;
                }
                else
                {
                    wait = EnsurePulseLocked(ref _pulse);
                }
            }
            if (read > 0)
            {
                if (creditToSend > 0)
                {
                    try
                    {
                        await _owner.WriteFrameAsync(TunnelFrameType.WindowUpdate, _id,
                            TunnelProtocol.EncodeWindowUpdate(creditToSend), CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (exception is IOException or ObjectDisposedException)
                    {
                        throw new IOException("The tunnel window update could not be sent.", exception);
                    }
                }
                return read;
            }
            await wait!.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc />
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (source.Length == 0) return;
        await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            int offset = 0;
            while (offset < source.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int take = 0;
                TaskCompletionSource? wait = null;
                lock (_gate)
                {
                    if (_failed)
                        throw new IOException((_failure ?? new IOException("The tunnel flow failed.")).Message, _failure);
                    if (_removed) throw new IOException("The tunnel flow is closed.");
                    if (!_open || _openResultPending) throw new InvalidOperationException("The tunnel flow is not open.");
                    if (_localFin) throw new InvalidOperationException("Writes were already completed on this tunnel flow.");
                    int localAvailable = _adaptiveWindowEnabled
                        ? (int)Math.Min(int.MaxValue, (long)AdaptiveTargetBytesLocked() - _uncreditedBytes)
                        : int.MaxValue;
                    if (_sendWindow <= 0 || localAvailable <= 0)
                    {
                        wait = EnsurePulseLocked(ref _pulse);
                    }
                    else
                    {
                        take = (int)Math.Min(Math.Min(source.Length - offset, _sendWindow), TunnelProtocol.OutboundDataPayload);
                        if (_adaptiveWindowEnabled) take = Math.Min(take, localAvailable);
                        _sendWindow -= take;
                        if (_adaptiveWindowEnabled) _uncreditedBytes += take;
                    }
                }
                if (wait is not null)
                {
                    long stallStarted = Stopwatch.GetTimestamp();
                    _owner.RecordWindowStallStarted();
                    try
                    {
                        await wait.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        _owner.RecordWindowStallEnded(stallStarted);
                    }
                    continue;
                }
                await _owner.WriteFrameAsync(TunnelFrameType.Data, _id, source.Slice(offset, take), CancellationToken.None).ConfigureAwait(false);
                offset += take;
            }
        }
        finally
        {
            _sendGate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate)
            {
                if (_failed) throw new IOException((_failure ?? new IOException("The tunnel flow failed.")).Message, _failure);
                if (_removed) throw new IOException("The tunnel flow is closed.");
                if (!_open || _openResultPending) throw new InvalidOperationException("The tunnel flow is not open.");
                if (_localFin) return;
                _localFin = true;
            }
            await _owner.WriteFrameAsync(TunnelFrameType.Fin, _id, ReadOnlyMemory<byte>.Empty, CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _sendGate.Release();
        }
    }

    /// <summary>Best-effort reset sent when an implementation cancels a flow without completing both halves.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        bool reset = false;
        bool alreadyRemoved;
        lock (_gate)
        {
            alreadyRemoved = _removed;
            if (!alreadyRemoved) reset = !(_open && _localFin && _peerFin);
        }
        if (alreadyRemoved) return;
        if (reset)
        {
            try { await _owner.WriteFrameAsync(TunnelFrameType.Reset, _id, ReadOnlyMemory<byte>.Empty, CancellationToken.None).ConfigureAwait(false); }
            catch (Exception) { }
        }
        RemoveSilently();
        try { _closedCts.Dispose(); } catch (Exception) { }
        try { _sendGate.Dispose(); } catch (Exception) { }
    }
}
