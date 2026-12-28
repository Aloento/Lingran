using System.Buffers;
using System.Net.Sockets;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit;

/// <summary>
/// Serves numeric TCP exit requests on one already admitted, authenticated TS1 session.
/// Each accepted reliable-bytes flow is parsed by <see cref="TcpExitProtocol"/>, authorized by the injected
/// <see cref="ITcpExitAuthorizer"/>, connected through the injected <see cref="ITcpExitConnector"/>, and only then
/// relayed with bounded buffers. There is no implicit open-relay policy or default connector.
/// </summary>
public sealed class TcpExitService : IAsyncDisposable
{
    private readonly Ts1Session _session;
    private readonly ITcpExitAuthorizer _authorizer;
    private readonly ITcpExitConnector _connector;
    private readonly TcpExitServiceOptions _options;
    private readonly CancellationTokenSource _lifetime = new();
    private Task? _runTask;
    private Exception? _lastError;
    private int _runStarted;
    private int _disposed;
    private long _acceptedFlows;
    private long _refusedFlows;
    private long _completedFlows;
    private int _activeFlows;

    /// <summary>Creates an exit service for one admitted session with explicit authorization and connector hooks.</summary>
    /// <param name="session">The session whose pending reliable-bytes flows this service serves.</param>
    /// <param name="authorizer">Required per-destination authorizer; denial is fail-closed.</param>
    /// <param name="connector">Required upstream connector, for example <see cref="SocketTcpExitConnector"/>.</param>
    /// <param name="options">Optional bounded concurrency, deadline and buffer settings.</param>
    public TcpExitService(
        Ts1Session session,
        ITcpExitAuthorizer authorizer,
        ITcpExitConnector connector,
        TcpExitServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(connector);
        options ??= new TcpExitServiceOptions();
        options.Validate();
        _session = session;
        _authorizer = authorizer;
        _connector = connector;
        _options = options;
        ExitFlowKindRegistry.Register(session, FlowKind.ReliableBytes);
    }

    /// <summary>The configured service bounds.</summary>
    public TcpExitServiceOptions Options => _options;

    /// <summary>Counters for admission, refusal and completed cleanup.</summary>
    public TcpExitServiceStatistics Statistics => new(
        Interlocked.Read(ref _acceptedFlows),
        Interlocked.Read(ref _refusedFlows),
        Interlocked.Read(ref _completedFlows),
        Volatile.Read(ref _activeFlows));

    /// <summary>The most recent unexpected flow-handler exception, if any; expected denials/failures are statuses.</summary>
    public Exception? LastError => Volatile.Read(ref _lastError);

    /// <summary>
    /// Runs the single accept loop until <paramref name="cancellationToken"/> fires, the session closes,
    /// or this service is disposed. Accepted flows are cancelled, reset and their connections disposed on teardown.
    /// </summary>
    /// <param name="cancellationToken">Lifetime cancellation for this service run.</param>
    /// <returns>A task that completes after active flow handlers have been cancelled and observed.</returns>
    public Task RunAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _runStarted, 1) != 0)
            throw new InvalidOperationException("A TcpExitService can serve only one RunAsync lifetime.");
        Task task = RunCoreAsync(cancellationToken);
        Volatile.Write(ref _runTask, task);
        return task;
    }

    /// <summary>Cancels the accept loop and active exit flows and waits boundedly for their cleanup.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        ExitFlowKindRegistry.Unregister(_session, FlowKind.ReliableBytes);
        _lifetime.Cancel();
        Task? task = Volatile.Read(ref _runTask);
        if (task is not null)
        {
            try
            {
                await task.WaitAsync(TotalCleanupWait).ConfigureAwait(false);
            }
            catch
            {
            }
        }
        _lifetime.Dispose();
    }

    private TimeSpan TotalCleanupWait
    {
        get
        {
            long ticks = _options.CleanupTimeout.Ticks;
            return TimeSpan.FromTicks(ticks > TimeSpan.MaxValue.Ticks / 2 ? TimeSpan.MaxValue.Ticks : ticks * 2);
        }
    }

    private async Task RunCoreAsync(CancellationToken cancellationToken)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetime.Token);
        var active = new List<Task>();
        try
        {
            while (!lifetime.IsCancellationRequested && !_session.IsClosed)
            {
                active.RemoveAll(static task => task.IsCompleted);
                foreach (Ts1PendingFlow pending in _session.PendingAcceptFlows)
                {
                    uint flowId = pending.FlowId;
                    if (lifetime.IsCancellationRequested || _session.IsClosed)
                        break;
                    if (pending.Kind != FlowKind.ReliableBytes)
                    {
                        // Never hijack an unreliable-messages flow that a UDP exit service serves on this session.
                        if (ExitFlowKindRegistry.IsClaimed(_session, pending.Kind))
                            continue;
                        try
                        {
                            await _session.RefuseFlowAsync(flowId, Ts1ErrorCode.NotSupported, lifetime.Token)
                                .ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                        catch (InvalidOperationException)
                        {
                        }
                        catch (Ts1SessionException)
                        {
                            if (_session.IsClosed)
                                break;
                        }
                        continue;
                    }
                    if (active.Count >= _options.MaxConcurrentFlows)
                    {
                        Interlocked.Increment(ref _refusedFlows);
                        try
                        {
                            await _session.RefuseFlowAsync(flowId, Ts1ErrorCode.Busy, lifetime.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                        catch (InvalidOperationException)
                        {
                        }
                        catch (Ts1SessionException)
                        {
                            break;
                        }
                        continue;
                    }

                    Ts1Flow? accepted;
                    try
                    {
                        accepted = await _session.TryAcceptFlowAsync(
                            flowId, FlowKind.ReliableBytes, cancellationToken: lifetime.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Ts1SessionException)
                    {
                        if (_session.IsClosed)
                            break;
                        continue;
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                    catch (InvalidOperationException)
                    {
                        continue;
                    }

                    if (accepted is null)
                        continue;
                    Ts1Flow flow = accepted;
                    Interlocked.Increment(ref _acceptedFlows);
                    Interlocked.Increment(ref _activeFlows);
                    active.Add(HandleFlowGuardedAsync(flow, lifetime.Token));
                }
                await Task.Delay(_options.PollInterval, lifetime.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
        }
        finally
        {
            lifetime.Cancel();
            if (active.Count > 0)
            {
                try
                {
                    await Task.WhenAll(active.ToArray()).WaitAsync(TotalCleanupWait).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    private async Task HandleFlowGuardedAsync(Ts1Flow flow, CancellationToken lifetime)
    {
        try
        {
            await HandleFlowAsync(flow, lifetime).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _lastError, ex);
        }
        finally
        {
            Interlocked.Decrement(ref _activeFlows);
            Interlocked.Increment(ref _completedFlows);
        }
    }

    private async Task HandleFlowAsync(Ts1Flow flow, CancellationToken lifetime)
    {
        ITcpExitConnection? connection = null;
        CancellationTokenSource? relayLifetime = null;
        Task? toUpstream = null;
        Task? toClient = null;
        bool normal = false;
        bool resetFlow = false;
        try
        {
            RequestReadResult read = await ReadRequestWithDeadlineAsync(flow, lifetime).ConfigureAwait(false);
            if (read.Request is null)
            {
                if (read.FailureStatus is { } readFailure)
                    await FinishWithStatusAsync(flow, readFailure, lifetime).ConfigureAwait(false);
                return;
            }

            bool allowed;
            try
            {
                allowed = await _authorizer.AuthorizeAsync(
                    new TcpExitAuthorizationContext(flow.FlowId, read.Request, _session), lifetime).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                allowed = false;
            }
            if (!allowed)
            {
                await FinishWithStatusAsync(flow, TcpExitStatus.Denied, lifetime).ConfigureAwait(false);
                return;
            }

            try
            {
                using var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
                connectDeadline.CancelAfter(_options.ConnectTimeout);
                connection = await _connector.ConnectAsync(read.Request, connectDeadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                await FinishWithStatusAsync(flow, TcpExitStatus.Timeout, lifetime).ConfigureAwait(false);
                return;
            }
            catch (SocketException ex)
            {
                await FinishWithStatusAsync(flow, MapSocketFailure(ex.SocketErrorCode), lifetime).ConfigureAwait(false);
                return;
            }
            catch
            {
                await FinishWithStatusAsync(flow, TcpExitStatus.ConnectFailed, lifetime).ConfigureAwait(false);
                return;
            }
            if (connection is null)
            {
                await FinishWithStatusAsync(flow, TcpExitStatus.ConnectFailed, lifetime).ConfigureAwait(false);
                return;
            }

            await WriteFlowAllAsync(flow, TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), lifetime).ConfigureAwait(false);
            relayLifetime = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
            toUpstream = PumpFlowToConnectionAsync(flow, connection, read.Consumed, relayLifetime.Token);
            toClient = PumpConnectionToFlowAsync(connection, flow, relayLifetime.Token);
            Task first = await Task.WhenAny(toUpstream, toClient).ConfigureAwait(false);
            await first.ConfigureAwait(false);
            Task other = ReferenceEquals(first, toUpstream) ? toClient : toUpstream;
            Task closed = flow.WaitUntilClosedAsync(CancellationToken.None);
            Task completed = await Task.WhenAny(other, closed).ConfigureAwait(false);
            if (ReferenceEquals(completed, closed) && !other.IsCompleted)
                throw new IOException("The TS1 flow closed before both relay directions completed.");
            await other.ConfigureAwait(false);
            normal = true;
        }
        catch (OperationCanceledException)
        {
            resetFlow = true;
        }
        catch (Ts1SessionException)
        {
            resetFlow = true;
        }
        catch (IOException)
        {
            resetFlow = true;
        }
        catch (SocketException)
        {
            resetFlow = true;
        }
        catch (ObjectDisposedException)
        {
            resetFlow = true;
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _lastError, ex);
            resetFlow = true;
        }
        finally
        {
            relayLifetime?.Cancel();
            if (connection is not null)
            {
                try
                {
                    await connection.DisposeAsync().ConfigureAwait(false);
                }
                catch
                {
                }
            }
            if (toUpstream is not null)
                await ObserveAsync(toUpstream).ConfigureAwait(false);
            if (toClient is not null)
                await ObserveAsync(toClient).ConfigureAwait(false);
            relayLifetime?.Dispose();
            if (resetFlow)
                await QuietResetAsync(flow, Ts1ErrorCode.Cancelled).ConfigureAwait(false);
            if (normal)
            {
                try
                {
                    await flow.WaitUntilClosedAsync(CancellationToken.None)
                        .WaitAsync(_options.CleanupTimeout).ConfigureAwait(false);
                }
                catch
                {
                    await QuietResetAsync(flow, Ts1ErrorCode.Cancelled).ConfigureAwait(false);
                }
            }
        }
    }

    private async Task<RequestReadResult> ReadRequestWithDeadlineAsync(Ts1Flow flow, CancellationToken lifetime)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        deadline.CancelAfter(_options.HeaderReadTimeout);
        try
        {
            return await ReadRequestAsync(flow, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!lifetime.IsCancellationRequested)
        {
            return new RequestReadResult(null, 0, TcpExitStatus.Timeout);
        }
    }

    private async Task<RequestReadResult> ReadRequestAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        byte[] encoded = new byte[TcpExitProtocol.MaxRequestLength];
        long consumed = 0;
        int got = 0;
        while (got < TcpExitProtocol.RequestPrefixLength)
        {
            int read = await flow.ReadAsync(
                encoded.AsMemory(got, TcpExitProtocol.RequestPrefixLength - got), cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                got += read;
                consumed += read;
                continue;
            }
            if (flow.IsClosed)
                return new RequestReadResult(null, consumed, null);
            if (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)
                return new RequestReadResult(null, consumed, TcpExitStatus.InvalidRequest);
            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }

        TcpExitProtocolError prefixError = TcpExitProtocol.InspectRequestPrefix(
            encoded.AsSpan(0, TcpExitProtocol.RequestPrefixLength), out int requestLength);
        if (prefixError != TcpExitProtocolError.None)
            return new RequestReadResult(null, consumed, TcpExitStatus.InvalidRequest);
        while (got < requestLength)
        {
            int read = await flow.ReadAsync(encoded.AsMemory(got, requestLength - got), cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                got += read;
                consumed += read;
                continue;
            }
            if (flow.IsClosed)
                return new RequestReadResult(null, consumed, null);
            if (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)
                return new RequestReadResult(null, consumed, TcpExitStatus.InvalidRequest);
            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }
        if (!TcpExitProtocol.TryDecodeRequest(encoded.AsSpan(0, requestLength), out TcpExitRequest? request, out _))
            return new RequestReadResult(null, consumed, TcpExitStatus.InvalidRequest);
        return new RequestReadResult(request, consumed, null);
    }

    private async Task PumpFlowToConnectionAsync(
        Ts1Flow flow, ITcpExitConnection connection, long consumed, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (true)
            {
                int read = await flow.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), cancellationToken).ConfigureAwait(false);
                if (read > 0)
                {
                    consumed += read;
                    int offset = 0;
                    while (offset < read)
                    {
                        int written = await connection.WriteAsync(buffer.AsMemory(offset, read - offset), cancellationToken).ConfigureAwait(false);
                        if (written <= 0)
                            throw new IOException("The upstream connection accepted no bytes while data was pending.");
                        offset += written;
                    }
                    continue;
                }
                if (flow.PeerFinReceived && (ulong)consumed >= flow.PeerFinalBytes)
                {
                    await connection.CompleteWritesAsync(cancellationToken).ConfigureAwait(false);
                    return;
                }
                if (flow.IsClosed)
                    throw new IOException("The TS1 flow closed before its peer end-of-stream was received.");
                await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task PumpConnectionToFlowAsync(
        ITcpExitConnection connection, Ts1Flow flow, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (true)
            {
                int read = await connection.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    await flow.FinishAsync(cancellationToken).ConfigureAwait(false);
                    return;
                }
                if (read < 0)
                    throw new IOException("The upstream connection returned a negative read count.");
                int offset = 0;
                while (offset < read)
                {
                    int written = await flow.WriteAsync(buffer.AsMemory(offset, read - offset), cancellationToken).ConfigureAwait(false);
                    if (written > 0)
                    {
                        offset += written;
                        continue;
                    }
                    if (flow.IsClosed)
                        throw new IOException("The TS1 flow closed before upstream data was written.");
                    await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task WriteFlowAllAsync(Ts1Flow flow, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int written = await flow.WriteAsync(data[offset..], cancellationToken).ConfigureAwait(false);
            if (written > 0)
            {
                offset += written;
                continue;
            }
            if (flow.IsClosed)
                throw new IOException("The TS1 flow closed before the exit header was written.");
            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task FinishWithStatusAsync(Ts1Flow flow, TcpExitStatus status, CancellationToken lifetime)
    {
        if (flow.IsClosed)
            return;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        deadline.CancelAfter(_options.CleanupTimeout);
        try
        {
            await WriteFlowAllAsync(flow, TcpExitProtocol.EncodeResponse(status), deadline.Token).ConfigureAwait(false);
            await flow.FinishAsync(deadline.Token).ConfigureAwait(false);
            await flow.WaitUntilClosedAsync(CancellationToken.None).WaitAsync(deadline.Token).ConfigureAwait(false);
        }
        catch
        {
            await QuietResetAsync(flow, Ts1ErrorCode.Cancelled).ConfigureAwait(false);
        }
    }

    private async Task QuietResetAsync(Ts1Flow flow, Ts1ErrorCode reason)
    {
        if (flow.IsClosed)
            return;
        try
        {
            await flow.ResetAsync(reason, CancellationToken.None).WaitAsync(_options.CleanupTimeout).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static async Task ObserveAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static TcpExitStatus MapSocketFailure(SocketError error) => error switch
    {
        SocketError.ConnectionRefused => TcpExitStatus.ConnectionRefused,
        SocketError.TimedOut => TcpExitStatus.Timeout,
        _ => TcpExitStatus.ConnectFailed,
    };

    private readonly record struct RequestReadResult(
        TcpExitRequest? Request, long Consumed, TcpExitStatus? FailureStatus);
}
