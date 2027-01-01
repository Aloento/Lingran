using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier;

/// <summary>
/// Shared-socket StreamCore UDP listener. Owns exactly one unconnected bound socket, one receive/demux loop and one
/// pending-expiry sweep loop for all sessions. Session callbacks (TLS/admission/exit owned by the host layer) are
/// handed per-session bounded <see cref="IStreamCoreDatagramTransport"/> adapters that send through this socket; no
/// per-session socket or file descriptor is ever created. <see cref="DisposeAsync"/> and the token passed to
/// <see cref="RunAsync"/> perform the same bounded, idempotent shutdown.
/// </summary>
public sealed class StreamCoreUdpServer : IAsyncDisposable
{
    private const int ReceiveBufferBytes = ushort.MaxValue;

    private readonly StreamCoreUdpServerOptions _options;
    private readonly Socket _socket;
    private readonly IPEndPoint _localEndPoint;
    private readonly StreamCoreUdpCounters _counters = new();
    private readonly IStreamCoreHandshakeProcessor _handshake;
    private readonly StreamCoreUdpDemux _demux;
    private readonly StreamCoreLinuxSharedUdp? _fastPath;
    private readonly object _lifecycleLock = new();
    private readonly CancellationTokenSource _stopCts = new();
    private readonly CancellationTokenSource _shutdownCts = new();
    private CancellationTokenSource? _loopCts;
    private Task<Exception?>? _loopTask;
    private Task? _sweepTask;
    private Task? _runTask;
    private Task? _shutdownTask;
    private int _disposeRequested;
    private int _socketClosed;
    private int _handshakeDisposed;

    public StreamCoreUdpServer(StreamCoreUdpServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;

        if (options.HandshakeProcessor is not null)
        {
            _handshake = options.HandshakeProcessor;
        }
        else
        {
            StreamCoreHandshakeServerOptions handshakeOptions = options.HandshakeOptions ?? new StreamCoreHandshakeServerOptions
            {
                MaxPendingHandshakes = options.MaxPendingSessions,
                PendingHandshakeTimeoutMs = options.PendingHandshakeTimeoutMs,
            };
            _handshake = new StreamCoreHandshakeServerAdapter(new StreamCoreHandshakeServer(handshakeOptions));
        }

        _socket = new Socket(options.BindAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            // Address family is explicit: an IPv6 bind is IPv6-only unless the caller provides its own socket later.
            if (options.BindAddress.AddressFamily == AddressFamily.InterNetworkV6) _socket.DualMode = false;
            if (options.SocketReceiveBufferBytes > 0) _socket.ReceiveBufferSize = options.SocketReceiveBufferBytes;
            if (options.SocketSendBufferBytes > 0) _socket.SendBufferSize = options.SocketSendBufferBytes;
            _socket.Bind(new IPEndPoint(options.BindAddress, options.Port));
            _localEndPoint = (IPEndPoint)_socket.LocalEndPoint!;
        }
        catch
        {
            _socket.Dispose();
            try { _handshake.Dispose(); } catch { }
            throw;
        }

        _fastPath = StreamCoreLinuxSharedUdp.TryCreate(_socket, options, _counters);
        _demux = new StreamCoreUdpDemux(options, _handshake, _counters, SendDatagramAsync, _shutdownCts.Token,
            _fastPath is null ? null : _fastPath.SendBatch);
    }

    /// <summary>The actual bound endpoint (useful when <see cref="StreamCoreUdpServerOptions.Port"/> is 0).</summary>
    public IPEndPoint LocalEndPoint => new(_localEndPoint.Address, _localEndPoint.Port);

    /// <summary>Returns a consistent-enough immutable snapshot for diagnostics, monitoring and tests.</summary>
    public StreamCoreUdpServerStats GetStats() => _demux.GetStats() with
    {
        UdpIoMode = _fastPath is null ? "managed" : StreamCoreLinuxSharedUdp.ModeName,
        UdpGsoEnabled = _fastPath?.GsoEnabled ?? false,
        UdpGroEnabled = _fastPath?.GroEnabled ?? false,
    };

    /// <summary>
    /// Runs the single receive/demux loop until <paramref name="cancellationToken"/> is cancelled or the server is
    /// disposed, then performs bounded graceful shutdown. Cancellation completes this task normally; an unexpected
    /// receive/handshake failure shuts down and faults this task. Repeated calls while running return the same task.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken = default)
    {
        lock (_lifecycleLock)
        {
            if (_shutdownTask is not null || Volatile.Read(ref _disposeRequested) != 0)
                throw new ObjectDisposedException(nameof(StreamCoreUdpServer));
            if (_runTask is null)
            {
                _loopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopCts.Token);
                _loopTask = Task.Run(() => ReceiveLoopAsync(_loopCts.Token));
                _sweepTask = Task.Run(() => SweepLoopAsync(_loopCts.Token));
                _runTask = RunCoreAsync(cancellationToken);
            }
            return _runTask;
        }
    }

    /// <summary>Bounded, idempotent shutdown. Repeated calls return once the single shutdown completes.</summary>
    public ValueTask DisposeAsync()
    {
        Volatile.Write(ref _disposeRequested, 1);
        try { _stopCts.Cancel(); } catch (ObjectDisposedException) { }
        return new ValueTask(EnsureShutdownAsync());
    }

    private async Task RunCoreAsync(CancellationToken externalToken)
    {
        Exception? fatal = null;
        try { fatal = await _loopTask!.ConfigureAwait(false); }
        catch (Exception ex) { fatal = ex; }
        bool stopRequested = externalToken.IsCancellationRequested || Volatile.Read(ref _disposeRequested) != 0;
        await EnsureShutdownAsync().ConfigureAwait(false);
        if (fatal is not null && !stopRequested) throw fatal;
    }

    private Task EnsureShutdownAsync()
    {
        lock (_lifecycleLock)
        {
            _shutdownTask ??= ShutdownCoreAsync();
            return _shutdownTask;
        }
    }

    private async Task ShutdownCoreAsync()
    {
        long start = Stopwatch.GetTimestamp();
        TimeSpan Remaining()
        {
            double elapsedMs = (Stopwatch.GetTimestamp() - start) * 1000.0 / Stopwatch.Frequency;
            double remainingMs = _options.ShutdownTimeoutMs - elapsedMs;
            return remainingMs <= 0 ? TimeSpan.Zero : TimeSpan.FromMilliseconds(remainingMs);
        }

        _demux.BeginShutdown();
        try { _shutdownCts.Cancel(); } catch (ObjectDisposedException) { }
        try { _stopCts.Cancel(); } catch (ObjectDisposedException) { }
        CloseSocket();

        Task<Exception?>? loopTask;
        Task? sweepTask;
        lock (_lifecycleLock)
        {
            loopTask = _loopTask;
            sweepTask = _sweepTask;
        }
        bool loopCompleted = loopTask is null || loopTask.IsCompleted;
        if (loopTask is not null)
        {
            await IgnoreErrorsAsync(loopTask.WaitAsync(Remaining())).ConfigureAwait(false);
            loopCompleted = loopTask.IsCompleted;
        }
        bool sweepCompleted = sweepTask is null || sweepTask.IsCompleted;
        if (sweepTask is not null)
        {
            await IgnoreErrorsAsync(sweepTask.WaitAsync(Remaining())).ConfigureAwait(false);
            sweepCompleted = sweepTask.IsCompleted;
        }

        await _demux.WaitForDrainAsync(Remaining()).ConfigureAwait(false);
        int forced = _demux.AbortAllSessions();
        // Never free native receive buffers while the receive loop may still be executing in a
        // native call (a callback can exceed the shutdown budget). In that rare case ownership of
        // the fast-path buffers moves to a continuation that disposes them once the loop exits.
        if (loopCompleted)
        {
            try { _fastPath?.Dispose(); } catch { }
        }
        else if (loopTask is not null && _fastPath is not null)
        {
            StreamCoreLinuxSharedUdp abandonedFastPath = _fastPath;
            _ = loopTask.ContinueWith(
                static (_, state) => { try { ((StreamCoreLinuxSharedUdp)state!).Dispose(); } catch { } },
                abandonedFastPath, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        if (Interlocked.Exchange(ref _handshakeDisposed, 1) == 0)
        {
            try { _handshake.Dispose(); } catch { }
        }
        CloseSocket();

        if (loopCompleted && sweepCompleted)
        {
            try { _loopCts?.Dispose(); } catch { }
            try { _stopCts.Dispose(); } catch { }
        }
        // If callbacks were abandoned after the deadline they may still touch the shutdown token; leave its source
        // undisposed in that rare path rather than risking ObjectDisposedException inside user code.
        if (forced == 0)
        {
            try { _shutdownCts.Dispose(); } catch { }
        }
    }

    private static async Task IgnoreErrorsAsync(Task task)
    {
        try { await task.ConfigureAwait(false); }
        catch { }
    }

    private void CloseSocket()
    {
        if (Interlocked.Exchange(ref _socketClosed, 1) == 0)
        {
            try { _socket.Dispose(); } catch { }
        }
    }

    private async ValueTask SendDatagramAsync(IPEndPoint remoteEndPoint, ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _socketClosed) != 0, this);
        try
        {
            int sent = await _socket.SendToAsync(datagram, SocketFlags.None, remoteEndPoint, cancellationToken).ConfigureAwait(false);
            if (sent != datagram.Length) throw new SocketException((int)SocketError.MessageSize);
            Interlocked.Increment(ref _counters.TxDatagrams);
            Interlocked.Add(ref _counters.TxBytes, datagram.Length);
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException or OperationCanceledException)
        {
            // Caller-initiated cancellation (transport close or shutdown) and a closed listener are accounted by the
            // caller as discarded/handshake-failed datagrams; TxFailures only counts real send errors while open.
            if (Volatile.Read(ref _socketClosed) == 0 && !cancellationToken.IsCancellationRequested)
                Interlocked.Increment(ref _counters.TxFailures);
            throw;
        }
    }

    private async Task<Exception?> ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        if (_fastPath is not null)
            return await ReceiveLoopFastAsync(_fastPath, cancellationToken).ConfigureAwait(false);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ReceiveBufferBytes);
        EndPoint remoteTemplate = _localEndPoint.AddressFamily == AddressFamily.InterNetwork
            ? new IPEndPoint(IPAddress.Any, 0)
            : new IPEndPoint(IPAddress.IPv6Any, 0);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                SocketReceiveFromResult result;
                try
                {
                    result = await _socket.ReceiveFromAsync(buffer.AsMemory(0, ReceiveBufferBytes), SocketFlags.None, remoteTemplate, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested || Volatile.Read(ref _socketClosed) != 0)
                {
                    break;
                }
                catch (SocketException ex)
                {
                    if (cancellationToken.IsCancellationRequested || Volatile.Read(ref _socketClosed) != 0) break;
                    Interlocked.Increment(ref _counters.ReceiveSocketErrors);
                    if (ex.SocketErrorCode is SocketError.Interrupted or SocketError.WouldBlock or SocketError.TimedOut
                        or SocketError.ConnectionReset or SocketError.ConnectionRefused or SocketError.MessageSize or SocketError.NetworkReset)
                    {
                        try { await Task.Delay(1, cancellationToken).ConfigureAwait(false); }
                        catch (OperationCanceledException) { break; }
                        continue;
                    }
                    return ex;
                }

                if (result.RemoteEndPoint is not IPEndPoint remoteEndPoint)
                {
                    Interlocked.Increment(ref _counters.DroppedMalformed);
                    continue;
                }
                try
                {
                    await _demux.ProcessDatagramAsync(
                        buffer.AsMemory(0, result.ReceivedBytes), remoteEndPoint, Environment.TickCount64, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested || Volatile.Read(ref _socketClosed) != 0)
                {
                    break;
                }
                catch (Exception ex)
                {
                    // Surface fatal engine failures (for example NotImplementedException from the pinned handshake
                    // stub) through RunAsync instead of silently dropping every handshake packet forever.
                    return ex;
                }
            }
            return null;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private ValueTask ProcessFastPathSegmentAsync(
        StreamCoreLinuxSharedUdp fastPath,
        int messageIndex,
        int segmentIndex,
        IPEndPoint remoteEndPoint,
        long nowMs,
        CancellationToken cancellationToken)
    {
        ReadOnlySpan<byte> datagram = fastPath.ReceivedSegmentSpan(messageIndex, segmentIndex, out int length);
        if (length <= 0) return ValueTask.CompletedTask;
        return _demux.ProcessDatagramSpanAsync(datagram, remoteEndPoint, nowMs, cancellationToken);
    }

    private async Task<Exception?> ReceiveLoopFastAsync(StreamCoreLinuxSharedUdp fastPath, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested && Volatile.Read(ref _socketClosed) == 0)
        {
            int received;
            try
            {
                // One poll when idle, then drain a batch with MSG_DONTWAIT recvmmsg. The 50 ms wait keeps
                // shutdown bounded and is interrupted immediately when the socket is closed.
                if (!_socket.Poll(50_000, SelectMode.SelectRead)) continue;
                received = fastPath.ReceiveBatch();
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return null;
            }
            catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested || Volatile.Read(ref _socketClosed) != 0)
            {
                return null;
            }
            catch (SocketException ex)
            {
                if (cancellationToken.IsCancellationRequested || Volatile.Read(ref _socketClosed) != 0) return null;
                Interlocked.Increment(ref _counters.ReceiveSocketErrors);
                if (ex.SocketErrorCode is SocketError.Interrupted or SocketError.WouldBlock or SocketError.TimedOut
                    or SocketError.ConnectionReset or SocketError.ConnectionRefused or SocketError.MessageSize or SocketError.NetworkReset)
                {
                    try { await Task.Delay(1, cancellationToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) { return null; }
                    continue;
                }
                return ex;
            }
            catch (IOException ex)
            {
                if (cancellationToken.IsCancellationRequested || Volatile.Read(ref _socketClosed) != 0) return null;
                Interlocked.Increment(ref _counters.ReceiveSocketErrors);
                return ex;
            }

            if (received <= 0) continue;
            long nowMs = Environment.TickCount64;
            for (int i = 0; i < received; i++)
            {
                if (fastPath.ReceivedTruncated(i))
                {
                    Interlocked.Increment(ref _counters.UdpTruncatedDatagrams);
                    Interlocked.Increment(ref _counters.DroppedMalformed);
                    continue;
                }
                if (!fastPath.TryGetRemoteEndPoint(i, out IPEndPoint? remoteEndPoint) || remoteEndPoint is null)
                {
                    Interlocked.Increment(ref _counters.DroppedMalformed);
                    continue;
                }
                int segments = fastPath.ReceivedSegmentCount(i);
                for (int segment = 0; segment < segments; segment++)
                {
                    try
                    {
                        await ProcessFastPathSegmentAsync(fastPath, i, segment, remoteEndPoint, nowMs, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        return null;
                    }
                    catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested || Volatile.Read(ref _socketClosed) != 0)
                    {
                        return null;
                    }
                    catch (Exception ex)
                    {
                        return ex;
                    }
                }
            }
        }
        return null;
    }

    private async Task SweepLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(_options.PendingSweepIntervalMs));
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                _demux.SweepExpired(Environment.TickCount64);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }
}
