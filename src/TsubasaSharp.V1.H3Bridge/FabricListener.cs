using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.V1.H3Bridge;

/// <summary>Accepts loopback fabric lanes and hands validated lanes to a <see cref="IFabricLaneHandler"/>.</summary>
/// <remarks>
/// The listener binds IPv4 loopback only, enforces an accepted-connection limit, and requires every
/// connection to complete the H3LocalTrust HELLO/CHALLENGE handshake and present a single-use
/// capability bound to the OPEN subject and token record within the configured timeout. The channel
/// is authenticated but not encrypted; OPEN never carries bearer material. Rejected connections are
/// closed without invoking a handler.
/// </remarks>
public sealed class FabricListener : IAsyncDisposable
{
    private readonly IFabricLaneHandler _handler;
    private readonly H3LocalTrust _trust;
    private readonly FabricListenerOptions _options;
    private readonly object _gate = new();
    private readonly HashSet<ConnectionRecord> _connections = new();
    private TcpListener? _listener;
    private CancellationTokenSource? _shutdown;
    private Task _acceptLoop = Task.CompletedTask;
    private TaskCompletionSource? _stopCompletion;
    private ListenerState _state;
    private bool _disposed;
    private int _boundPort;

    /// <summary>Creates a listener that has not yet bound its loopback port.</summary>
    /// <param name="handler">The per-lane handler. It must not be null.</param>
    /// <param name="trust">The per-launch local trust state shared with the edge and introspection endpoint.</param>
    /// <param name="options">Optional limits and timeouts; defaults are used when omitted.</param>
    public FabricListener(IFabricLaneHandler handler, H3LocalTrust trust, FabricListenerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(trust);
        _handler = handler;
        _trust = trust;
        _options = options ?? new FabricListenerOptions();
        ValidateOptions(_options);
    }

    /// <summary>The bound IPv4 loopback port after a successful start; remains readable after stop.</summary>
    /// <exception cref="InvalidOperationException">The listener has never been started.</exception>
    public int BoundPort
    {
        get
        {
            lock (_gate)
            {
                if (_boundPort == 0)
                {
                    throw new InvalidOperationException("The fabric listener has not been started.");
                }

                return _boundPort;
            }
        }
    }

    /// <summary>Binds IPv4 loopback and starts accepting connections. May be called only once.</summary>
    /// <param name="cancellationToken">Checked before binding; does not cancel the accepting listener.</param>
    /// <returns>A completed task once the loopback listener is accepting connections.</returns>
    /// <exception cref="InvalidOperationException">The listener was already started or stopped.</exception>
    /// <exception cref="ObjectDisposedException">The listener has been disposed.</exception>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_state != ListenerState.Created)
            {
                throw new InvalidOperationException("The fabric listener can only be started once.");
            }

            var listener = new TcpListener(IPAddress.Loopback, _options.Port);
            try
            {
                listener.Start(_options.Backlog);
            }
            catch
            {
                try
                {
                    listener.Stop();
                }
                catch (Exception)
                {
                }

                throw;
            }

            var shutdown = new CancellationTokenSource();
            _listener = listener;
            _boundPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            _shutdown = shutdown;
            _state = ListenerState.Started;
            _acceptLoop = AcceptLoopAsync(listener, shutdown.Token);
        }

        return Task.CompletedTask;
    }

    /// <summary>Stops accepting connections, cancels active handlers, closes all lanes, and waits for cleanup.</summary>
    /// <param name="cancellationToken">Cancels only waiting for cleanup; shutdown itself continues.</param>
    /// <returns>A task that completes after the accept loop and all lane handlers have finished.</returns>
    public Task StopAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return RequestStop(markDisposed: false).WaitAsync(cancellationToken);
    }

    /// <summary>Stops the listener (if needed) and permanently releases its listening and lane resources.</summary>
    /// <returns>A task that completes after shutdown cleanup.</returns>
    public async ValueTask DisposeAsync()
    {
        await RequestStop(markDisposed: true).ConfigureAwait(false);
    }

    private Task RequestStop(bool markDisposed)
    {
        TaskCompletionSource completion;
        bool initiate;
        lock (_gate)
        {
            if (markDisposed)
            {
                _disposed = true;
            }

            if (_stopCompletion is null)
            {
                _stopCompletion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _state = ListenerState.Stopped;
                initiate = true;
            }
            else
            {
                initiate = false;
            }

            completion = _stopCompletion;
        }

        if (initiate)
        {
            _ = Task.Run(() => CompleteStopAsync(completion));
        }

        return completion.Task;
    }

    private async Task CompleteStopAsync(TaskCompletionSource completion)
    {
        try
        {
            await StopCoreAsync().ConfigureAwait(false);
            completion.TrySetResult();
        }
        catch (Exception exception)
        {
            completion.TrySetException(exception);
        }
    }

    private async Task StopCoreAsync()
    {
        TcpListener? listener;
        CancellationTokenSource? shutdown;
        Task acceptLoop;
        ConnectionRecord[] connections;
        lock (_gate)
        {
            listener = _listener;
            shutdown = _shutdown;
            acceptLoop = _acceptLoop;
            connections = _connections.ToArray();
        }

        if (listener is not null)
        {
            try
            {
                listener.Stop();
            }
            catch (Exception)
            {
            }
        }

        if (shutdown is not null)
        {
            try
            {
                shutdown.Cancel();
            }
            catch (AggregateException)
            {
            }
        }

        foreach (ConnectionRecord connection in connections)
        {
            connection.Shutdown();
        }

        try
        {
            await acceptLoop.ConfigureAwait(false);
        }
        catch (Exception)
        {
            // All accept-loop failures are handled inside the loop; cleanup still ends here.
        }

        // Once the accept loop has stopped no new records can arrive. A connection accepted in the
        // small window between the snapshot above and cancellation is still present here, so drain
        // the live set after awaiting the loop instead of relying only on the initial snapshot.
        while (true)
        {
            ConnectionRecord[] remaining;
            lock (_gate)
            {
                remaining = _connections.ToArray();
            }

            if (remaining.Length == 0)
            {
                break;
            }

            foreach (ConnectionRecord connection in remaining)
            {
                connection.Shutdown();
            }

            try
            {
                await Task.WhenAll(remaining.Select(connection => connection.Completion.Task)).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Completion never faults; continue draining until every accepted record is gone.
            }
        }

        shutdown?.Dispose();
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken stopping)
    {
        while (!stopping.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = await listener.AcceptSocketAsync(stopping).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stopping.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (stopping.IsCancellationRequested)
            {
                break;
            }
            catch (Exception) when (!stopping.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(25), stopping).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                continue;
            }
            catch (Exception)
            {
                break;
            }

            if (stopping.IsCancellationRequested)
            {
                socket.Dispose();
                break;
            }

            if (socket.RemoteEndPoint is not IPEndPoint remote || !IPAddress.IsLoopback(remote.Address))
            {
                socket.Dispose();
                continue;
            }

            try
            {
                socket.NoDelay = true;
            }
            catch (Exception)
            {
                socket.Dispose();
                continue;
            }

            ConnectionRecord? record = null;
            lock (_gate)
            {
                if (_state == ListenerState.Started && _connections.Count < _options.MaxConcurrentLanes)
                {
                    record = new ConnectionRecord(socket);
                    _connections.Add(record);
                }
            }

            if (record is null)
            {
                socket.Dispose();
                continue;
            }

            _ = RunConnectionAsync(record, stopping);
        }
    }

    private async Task RunConnectionAsync(ConnectionRecord record, CancellationToken stopping)
    {
        Socket socket = record.Socket;
        Stream? stream = null;
        OpenedLane? lane = null;
        try
        {
            stream = new NetworkStream(socket, ownsSocket: false);
            FabricOpen? open;
            using (var openCts = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                openCts.CancelAfter(_options.OpenTimeout);
                try
                {
                    FabricFrame helloFrame = await FabricFrameCodec.ReadHelloAsync(stream, openCts.Token).ConfigureAwait(false);
                    if (!_trust.VerifyFabricHello(helloFrame.Payload.Span, out byte[] clientNonce))
                    {
                        return;
                    }

                    byte[] challengePayload = _trust.CreateFabricChallenge(clientNonce, out _);
                    byte[] challengeFrame = FabricFrameCodec.Encode(FabricFrameType.Challenge, challengePayload);
                    await stream.WriteAsync(challengeFrame, openCts.Token).ConfigureAwait(false);

                    FabricFrame openFrame = await FabricFrameCodec.ReadAuthenticatedOpenAsync(stream, openCts.Token).ConfigureAwait(false);
                    ReadOnlySpan<byte> payload = openFrame.Payload.Span;
                    ReadOnlySpan<byte> capability = payload[..H3LocalTrust.CapabilitySize];
                    if (!FabricOpen.TryParse(openFrame.Payload.Slice(H3LocalTrust.CapabilitySize), out open, out _)
                        || open is null
                        || !_trust.TryRedeemCapability(capability, open.Subject, open.TokenId))
                    {
                        open = null;
                    }
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (FabricLaneException)
                {
                    return;
                }
                catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException)
                {
                    return;
                }
            }

            if (open is null)
            {
                return;
            }

            lane = new OpenedLane(socket, stream, open);
            if (!record.TryAttachLane(lane))
            {
                lane.StopFromServer();
                return;
            }

            lane.Begin();
            using (var handlerCts = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                try
                {
                    if (!handlerCts.IsCancellationRequested)
                    {
                        await _handler.HandleLaneAsync(lane, handlerCts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (handlerCts.IsCancellationRequested)
                {
                    // Shutdown asked the handler to stop.
                }
                catch (Exception)
                {
                    // A handler failure closes only its lane; no remote diagnostics are emitted.
                }
            }
        }
        catch (Exception)
        {
            // Setup and validation failures close the connection without invoking a handler.
        }
        finally
        {
            if (lane is not null)
            {
                try
                {
                    await lane.CloseAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }

            try
            {
                socket.Dispose();
            }
            catch (Exception)
            {
            }

            lock (_gate)
            {
                _connections.Remove(record);
            }

            record.Completion.TrySetResult();
        }
    }

    private static void ValidateOptions(FabricListenerOptions options)
    {
        if (options.Port is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Port must be between 0 and 65535.");
        }

        if (options.MaxConcurrentLanes is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxConcurrentLanes must be between 1 and 4096.");
        }

        if (options.Backlog is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Backlog must be between 1 and 65535.");
        }

        if (options.OpenTimeout < TimeSpan.FromMilliseconds(1) || options.OpenTimeout > TimeSpan.FromHours(24))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "OpenTimeout must be between 1 millisecond and 24 hours.");
        }
    }

    private enum ListenerState
    {
        Created,
        Started,
        Stopped,
    }

    private sealed class ConnectionRecord
    {
        private readonly object _gate = new();
        private OpenedLane? _lane;
        private bool _shutdown;

        public ConnectionRecord(Socket socket)
        {
            Socket = socket;
        }

        public Socket Socket { get; }

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool TryAttachLane(OpenedLane lane)
        {
            lock (_gate)
            {
                if (_shutdown)
                {
                    return false;
                }

                _lane = lane;
                return true;
            }
        }

        public void Shutdown()
        {
            OpenedLane? lane;
            lock (_gate)
            {
                _shutdown = true;
                lane = _lane;
            }

            if (lane is not null)
            {
                lane.StopFromServer();
            }

            try
            {
                Socket.Dispose();
            }
            catch (Exception)
            {
            }
        }
    }
}
