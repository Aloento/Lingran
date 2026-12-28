using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Exit;

/// <summary>
/// Serves numeric UDP exit associations on one already admitted, authenticated TS1 session.
/// Only flows whose TS1 kind is <see cref="FlowKind.UnreliableMessages"/> are accepted. Each valid OPEN is authorized by
/// the injected <see cref="IUdpExitAuthorizer"/> and only then connected through the injected <see cref="IUdpExitConnector"/>.
/// Every datagram remains one TS1 unreliable message and one upstream UDP datagram; there is no reliable byte fallback.
/// Data-plane loss, queue overflow and ICMP errors end or drop only the affected association/datagram as documented.
/// </summary>
public sealed class UdpExitService : IAsyncDisposable
{
    private readonly Ts1Session _session;
    private readonly IUdpExitAuthorizer _authorizer;
    private readonly IUdpExitConnector _connector;
    private readonly UdpExitServiceOptions _options;
    private readonly CancellationTokenSource _lifetime = new();
    private Task? _runTask;
    private Exception? _lastError;
    private int _runStarted;
    private int _disposed;
    private long _acceptedFlows;
    private long _refusedFlows;
    private long _rejectedFlows;
    private long _completedFlows;
    private long _datagramsToDestination;
    private long _datagramsFromDestination;
    private long _droppedDatagrams;
    private int _activeFlows;

    /// <summary>Creates a UDP exit service for one admitted session with explicit authorization and connector hooks.</summary>
    /// <param name="session">The admitted session whose pending unreliable-messages flows this service handles.</param>
    /// <param name="authorizer">Required per-destination authorizer; every decision other than an explicit true is denial.</param>
    /// <param name="connector">Required upstream UDP connector, for example <see cref="SocketUdpExitConnector"/>.</param>
    /// <param name="options">Optional bounded concurrency, datagram, queue and deadline settings.</param>
    public UdpExitService(
        Ts1Session session,
        IUdpExitAuthorizer authorizer,
        IUdpExitConnector connector,
        UdpExitServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(connector);
        options ??= new UdpExitServiceOptions();
        options.Validate();
        _session = session;
        _authorizer = authorizer;
        _connector = connector;
        _options = options;
        ExitFlowKindRegistry.Register(session, FlowKind.UnreliableMessages);
    }

    /// <summary>The configured service bounds.</summary>
    public UdpExitServiceOptions Options => _options;

    /// <summary>Snapshot of admission, datagram and cleanup counters.</summary>
    public UdpExitServiceStatistics Statistics => new(
        Interlocked.Read(ref _acceptedFlows),
        Interlocked.Read(ref _refusedFlows),
        Interlocked.Read(ref _rejectedFlows),
        Interlocked.Read(ref _completedFlows),
        Volatile.Read(ref _activeFlows),
        Interlocked.Read(ref _datagramsToDestination),
        Interlocked.Read(ref _datagramsFromDestination),
        Interlocked.Read(ref _droppedDatagrams));

    /// <summary>The most recent unexpected flow-handler exception, if any. Expected denials and remote failures are statuses.</summary>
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
            throw new InvalidOperationException("A UdpExitService can serve only one RunAsync lifetime.");
        Task task = RunCoreAsync(cancellationToken);
        Volatile.Write(ref _runTask, task);
        return task;
    }

    /// <summary>Cancels the accept loop and active exit flows and waits boundedly for their cleanup.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        ExitFlowKindRegistry.Unregister(_session, FlowKind.UnreliableMessages);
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
                    bool isOwnKind = pending.Kind == FlowKind.UnreliableMessages;
                    // A service that announces another kind owns those flows. Leave them pending for it; do not
                    // accept-and-reset a TCP flow merely because this UDP service's poll happened first.
                    if (!isOwnKind && ExitFlowKindRegistry.IsClaimed(_session, pending.Kind))
                        continue;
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

                    Ts1Flow flow;
                    try
                    {
                        if (isOwnKind)
                        {
                            Ts1Flow? accepted = await _session.TryAcceptFlowAsync(
                                flowId, FlowKind.UnreliableMessages, cancellationToken: lifetime.Token).ConfigureAwait(false);
                            if (accepted is null)
                                continue;
                            flow = accepted;
                        }
                        else
                        {
                            // Compatibility: when no service has claimed this foreign kind, the legacy UDP service
                            // still accepts it solely to reset it as NotSupported (never authorizes or opens a socket).
                            flow = await _session.AcceptFlowAsync(flowId, cancellationToken: lifetime.Token).ConfigureAwait(false);
                        }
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

                    if (flow.Kind != FlowKind.UnreliableMessages)
                    {
                        Interlocked.Increment(ref _rejectedFlows);
                        active.Add(RejectFlowGuardedAsync(flow, Ts1ErrorCode.NotSupported));
                        continue;
                    }
                    if (!TryGetPayloadLimits(flow, out int inboundMaxPayload, out int outboundMaxPayload))
                    {
                        Interlocked.Increment(ref _rejectedFlows);
                        active.Add(RejectFlowGuardedAsync(flow, Ts1ErrorCode.ParameterError));
                        continue;
                    }
                    Interlocked.Increment(ref _acceptedFlows);
                    Interlocked.Increment(ref _activeFlows);
                    active.Add(HandleFlowGuardedAsync(flow, inboundMaxPayload, outboundMaxPayload, lifetime.Token));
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
                Task all = Task.WhenAll(active.ToArray());
                ObserveFaults(all);
                try
                {
                    await all.WaitAsync(TotalCleanupWait).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    private bool TryGetPayloadLimits(Ts1Flow flow, out int inboundMaxPayload, out int outboundMaxPayload)
    {
        inboundMaxPayload = 0;
        outboundMaxPayload = 0;
        FlowReceiveParameters? peer = flow.PeerReceiveParameters;
        if (peer is null)
            return false;
        long localMax = flow.LocalReceiveParameters.MaxMessageSize;
        long peerMax = peer.Value.MaxMessageSize;
        if (localMax < UdpExitProtocol.MinOpenMessageLength || peerMax < UdpExitProtocol.StatusMessageLength)
            return false;
        inboundMaxPayload = (int)Math.Min(_options.MaxDatagramPayloadBytes, localMax - UdpExitProtocol.MessageHeaderLength);
        outboundMaxPayload = (int)Math.Min(_options.MaxDatagramPayloadBytes, peerMax - UdpExitProtocol.MessageHeaderLength);
        return inboundMaxPayload >= 0 && outboundMaxPayload >= 0;
    }

    private async Task RejectFlowGuardedAsync(Ts1Flow flow, Ts1ErrorCode reason)
    {
        try
        {
            await QuietResetAsync(flow, reason).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _lastError, ex);
        }
    }

    private async Task HandleFlowGuardedAsync(
        Ts1Flow flow, int inboundMaxPayload, int outboundMaxPayload, CancellationToken lifetime)
    {
        try
        {
            await HandleFlowAsync(flow, inboundMaxPayload, outboundMaxPayload, lifetime).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Volatile.Write(ref _lastError, ex);
            await QuietResetAsync(flow, Ts1ErrorCode.Cancelled).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _activeFlows);
            Interlocked.Increment(ref _completedFlows);
        }
    }

    private async Task HandleFlowAsync(
        Ts1Flow flow, int inboundMaxPayload, int outboundMaxPayload, CancellationToken lifetime)
    {
        bool resetFlow = false;
        try
        {
            FlowOutcome outcome = await OpenAndRunAsync(flow, inboundMaxPayload, outboundMaxPayload, lifetime).ConfigureAwait(false);
            switch (outcome)
            {
                case FlowOutcome.FlowClosed:
                    return;
                case FlowOutcome.ClientClosed:
                    await CompleteAsync(flow, status: null, lifetime).ConfigureAwait(false);
                    return;
                default:
                    await CompleteAsync(flow, ToStatus(outcome), lifetime).ConfigureAwait(false);
                    return;
            }
        }
        catch (OperationCanceledException)
        {
            resetFlow = true;
        }
        catch (Ts1SessionException)
        {
            resetFlow = true;
        }
        catch (ObjectDisposedException)
        {
            resetFlow = true;
        }
        catch (SocketException)
        {
            resetFlow = true;
        }
        catch (IOException)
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
            if (resetFlow)
                await QuietResetAsync(flow, Ts1ErrorCode.Cancelled).ConfigureAwait(false);
        }
    }

    private async Task<FlowOutcome> OpenAndRunAsync(
        Ts1Flow flow, int inboundMaxPayload, int outboundMaxPayload, CancellationToken lifetime)
    {
        byte[]? firstData;
        using (var openDeadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
        {
            openDeadline.CancelAfter(_options.OpenTimeout);
            try
            {
                firstData = await ReceiveClientMessageAsync(flow, openDeadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!lifetime.IsCancellationRequested)
            {
                // The deadline can expire before the actor has delivered an already-queued client
                // message to this receive (for example, while the actor is busy or starved).
                // Make one final receive check from the deadline handler; if it already finds a
                // queued message, process it rather than reporting Timeout. ReceiveMessageAsync is
                // a queued Ts1Session operation, not an immediate peek, so bound this final check.
                // Canceling its token before the actor starts the operation drops the queued receive;
                // it cannot wake later and consume a message. Once started, the operation preserves
                // its committed result and is awaited without a caller-side timeout.
                using var drainDeadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
                drainDeadline.CancelAfter(_options.CleanupTimeout);
                try
                {
                    firstData = await TryReceiveClientMessageOnceAsync(flow, drainDeadline.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!lifetime.IsCancellationRequested)
                {
                    return FlowOutcome.Timeout;
                }
                if (firstData is null)
                    return FlowOutcome.Timeout;
            }
        }
        if (firstData is null)
            return FlowOutcome.ClientClosed;
        if (!UdpExitProtocol.TryDecodeClientMessage(firstData, out UdpExitClientMessage? firstMessage, out _)
            || firstMessage is not UdpExitClientMessage.Open open)
            return FlowOutcome.InvalidRequest;

        if (!await IsAuthorizedAsync(flow, open.Request, lifetime).ConfigureAwait(false))
            return FlowOutcome.Denied;

        IUdpExitConnection? connection;
        Task<IUdpExitConnection>? connectTask = null;
        bool ownsConnection = false;
        using (var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
        {
            connectDeadline.CancelAfter(_options.ConnectTimeout);
            try
            {
                connectTask = _connector.ConnectAsync(open.Request, connectDeadline.Token).AsTask();
                connection = await connectTask.WaitAsync(connectDeadline.Token).ConfigureAwait(false);
                ownsConnection = connection is not null;
            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                return FlowOutcome.Timeout;
            }
            catch (SocketException ex)
            {
                return ex.SocketErrorCode == SocketError.TimedOut ? FlowOutcome.Timeout : FlowOutcome.ConnectFailed;
            }
            catch
            {
                return FlowOutcome.ConnectFailed;
            }
            finally
            {
                if (connectTask is not null && !ownsConnection)
                    _ = DisposeLateConnectionAsync(connectTask);
                else if (connectTask is not null)
                    ObserveFaults(connectTask);
            }
        }
        if (connection is null)
            return FlowOutcome.ConnectFailed;

        bool relayOwnsConnection = false;
        try
        {
            bool announced;
            try
            {
                announced = await flow.TrySendMessageAsync(
                    UdpExitProtocol.EncodeStatus(UdpExitStatus.Success), lifetime).ConfigureAwait(false);
            }
            catch (Ts1SessionException)
            {
                return FlowOutcome.FlowClosed;
            }
            catch (ObjectDisposedException)
            {
                return FlowOutcome.FlowClosed;
            }
            if (!announced)
                return FlowOutcome.ClientClosed;
            relayOwnsConnection = true;
            return await RelayAsync(flow, connection, inboundMaxPayload, outboundMaxPayload, lifetime).ConfigureAwait(false);
        }
        finally
        {
            if (!relayOwnsConnection)
                await DisposeConnectionQuietlyAsync(connection).ConfigureAwait(false);
        }
    }

    private async Task<bool> IsAuthorizedAsync(Ts1Flow flow, UdpExitRequest request, CancellationToken lifetime)
    {
        Task<bool>? decisionTask = null;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        deadline.CancelAfter(_options.AuthorizationTimeout);
        try
        {
            decisionTask = _authorizer.AuthorizeAsync(
                new UdpExitAuthorizationContext(flow.FlowId, request, _session), deadline.Token).AsTask();
            return await decisionTask.WaitAsync(deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (decisionTask is not null)
                ObserveFaults(decisionTask);
        }
    }

    private static async Task<byte[]?> TryReceiveClientMessageOnceAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        try
        {
            return await flow.ReceiveMessageAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Ts1SessionException)
        {
            return null;
        }
        catch (ObjectDisposedException)
        {
            return null;
        }
    }

    private async Task<byte[]?> ReceiveClientMessageAsync(Ts1Flow flow, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            byte[]? message = await TryReceiveClientMessageOnceAsync(flow, cancellationToken).ConfigureAwait(false);
            if (message is not null)
                return message;
            if (flow.IsClosed || flow.PeerFinReceived)
                return null;
            await Task.Delay(_options.PollInterval, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<FlowOutcome> RelayAsync(
        Ts1Flow flow, IUdpExitConnection connection, int inboundMaxPayload, int outboundMaxPayload, CancellationToken lifetime)
    {
        using var relayLifetime = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        CancellationToken token = relayLifetime.Token;
        Channel<byte[]>? outgoing = null;
        Task<FlowOutcome>[]? pumps = null;
        try
        {
            outgoing = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(_options.MaxPendingDatagramsPerFlow)
            {
                SingleReader = true,
                SingleWriter = true,
                FullMode = BoundedChannelFullMode.Wait,
                AllowSynchronousContinuations = false,
            });
            var activity = new RelayActivity(Environment.TickCount64);
            byte[] receiveBuffer = new byte[outboundMaxPayload + 1];
            pumps = new Task<FlowOutcome>[]
            {
                PumpDestinationToQueueAsync(connection, outgoing.Writer, receiveBuffer, outboundMaxPayload, activity, token),
                PumpQueueToClientAsync(flow, outgoing.Reader, activity, token),
                PumpClientToDestinationAsync(flow, connection, inboundMaxPayload, activity, token),
                WaitForFlowClosedAsync(flow, token),
                WatchTimeoutsAsync(activity, token),
            };
            Task<FlowOutcome> winner = await Task.WhenAny(pumps).ConfigureAwait(false);
            return await winner.ConfigureAwait(false);
        }
        catch (SocketException ex)
        {
            return MapRelaySocketFailure(ex.SocketErrorCode);
        }
        catch (IOException)
        {
            return FlowOutcome.SocketFailed;
        }
        finally
        {
            relayLifetime.Cancel();
            await DisposeConnectionQuietlyAsync(connection).ConfigureAwait(false);
            outgoing?.Writer.TryComplete();
            if (pumps is not null)
            {
                Task all = Task.WhenAll(pumps);
                ObserveFaults(all);
                try
                {
                    await all.WaitAsync(_options.CleanupTimeout).ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
    }

    private async Task<FlowOutcome> PumpDestinationToQueueAsync(
        IUdpExitConnection connection, ChannelWriter<byte[]> writer, byte[] buffer, int outboundMaxPayload,
        RelayActivity activity, CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            UdpExitReceiveResult received = await connection.ReceiveAsync(buffer, token).ConfigureAwait(false);
            if (received.Oversized)
                return FlowOutcome.LimitExceeded;
            if (received.Length < 0 || received.Length > buffer.Length)
                return FlowOutcome.SocketFailed;
            if (received.Length > outboundMaxPayload)
                return FlowOutcome.LimitExceeded;
            activity.Touch();
            byte[] payload = buffer.AsSpan(0, received.Length).ToArray();
            if (!writer.TryWrite(payload) && !token.IsCancellationRequested)
            {
                Interlocked.Increment(ref _droppedDatagrams);
                await Task.Yield();
            }
        }
    }

    private async Task<FlowOutcome> PumpQueueToClientAsync(
        Ts1Flow flow, ChannelReader<byte[]> reader, RelayActivity activity, CancellationToken token)
    {
        await foreach (byte[] payload in reader.ReadAllAsync(token).ConfigureAwait(false))
        {
            activity.Touch();
            bool queued;
            try
            {
                queued = await flow.TrySendMessageAsync(UdpExitProtocol.EncodeData(payload), token).ConfigureAwait(false);
            }
            catch (Ts1SessionException)
            {
                return FlowOutcome.FlowClosed;
            }
            catch (ObjectDisposedException)
            {
                return FlowOutcome.FlowClosed;
            }
            if (queued)
                Interlocked.Increment(ref _datagramsFromDestination);
            else
                Interlocked.Increment(ref _droppedDatagrams);
            activity.Touch();
        }
        return FlowOutcome.FlowClosed;
    }

    private async Task<FlowOutcome> PumpClientToDestinationAsync(
        Ts1Flow flow, IUdpExitConnection connection, int inboundMaxPayload, RelayActivity activity, CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            byte[]? raw = await ReceiveClientMessageAsync(flow, token).ConfigureAwait(false);
            if (raw is null)
                return FlowOutcome.ClientClosed;
            if (!UdpExitProtocol.TryDecodeClientMessage(raw, out UdpExitClientMessage? decoded, out _)
                || decoded is null)
                return FlowOutcome.InvalidRequest;
            switch (decoded)
            {
                case UdpExitClientMessage.Open:
                    return FlowOutcome.InvalidRequest;
                case UdpExitClientMessage.Close:
                    return FlowOutcome.ClientClosed;
                case UdpExitClientMessage.Data data:
                    activity.Touch();
                    if (data.Payload.Length > inboundMaxPayload)
                        return FlowOutcome.LimitExceeded;
                    await connection.SendAsync(data.Payload, token).ConfigureAwait(false);
                    Interlocked.Increment(ref _datagramsToDestination);
                    activity.Touch();
                    break;
                default:
                    return FlowOutcome.InvalidRequest;
            }
        }
    }

    private async Task<FlowOutcome> WaitForFlowClosedAsync(Ts1Flow flow, CancellationToken token)
    {
        await flow.WaitUntilClosedAsync(token).ConfigureAwait(false);
        return FlowOutcome.FlowClosed;
    }

    private async Task<FlowOutcome> WatchTimeoutsAsync(RelayActivity activity, CancellationToken token)
    {
        long idleMs = ToPositiveMilliseconds(_options.IdleTimeout);
        long lifetimeMs = ToPositiveMilliseconds(_options.MaxFlowLifetime);
        while (true)
        {
            token.ThrowIfCancellationRequested();
            long now = Environment.TickCount64;
            long idleDeadline = SaturatingAdd(activity.LastActivityMs, idleMs);
            long lifetimeDeadline = SaturatingAdd(activity.StartedMs, lifetimeMs);
            long remaining = Math.Min(idleDeadline, lifetimeDeadline) - now;
            if (remaining <= 0)
                return FlowOutcome.Timeout;
            await Task.Delay((int)Math.Min(remaining, 250L), token).ConfigureAwait(false);
        }
    }

    private async Task CompleteAsync(Ts1Flow flow, UdpExitStatus? status, CancellationToken lifetime)
    {
        if (flow.IsClosed)
            return;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        deadline.CancelAfter(_options.CleanupTimeout);
        if (status is UdpExitStatus terminalStatus)
        {
            try
            {
                // One best-effort datagram; false means queue backpressure and is never retried or reported as sent.
                await flow.TrySendMessageAsync(
                    UdpExitProtocol.EncodeStatus(terminalStatus), deadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Ts1SessionException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        // TS1 UnreliableMessages retains completed message ids for the peer's message TTL. Sending a local
        // FIN here would therefore either strand the peer on our status message or close our side normally
        // without telling it. Give the peer the same bounded interval to send its FIN, then reset the flow.
        try
        {
            while (!flow.IsClosed && !flow.PeerFinReceived)
                await Task.Delay(_options.PollInterval, deadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        await QuietResetAsync(flow, Ts1ErrorCode.Cancelled).ConfigureAwait(false);
    }

    private async Task QuietResetAsync(Ts1Flow flow, Ts1ErrorCode reason)
    {
        if (flow.IsClosed)
            return;
        Task? resetTask = null;
        try
        {
            resetTask = flow.ResetAsync(reason, CancellationToken.None);
            await resetTask.WaitAsync(_options.CleanupTimeout).ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            if (resetTask is not null)
                ObserveFaults(resetTask);
        }
    }

    private async Task DisposeConnectionQuietlyAsync(IUdpExitConnection connection)
    {
        Task? disposeTask = null;
        try
        {
            disposeTask = connection.DisposeAsync().AsTask();
            await disposeTask.WaitAsync(_options.CleanupTimeout).ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            if (disposeTask is not null)
                ObserveFaults(disposeTask);
        }
    }

    private static async Task DisposeLateConnectionAsync(Task<IUdpExitConnection> connectTask)
    {
        try
        {
            IUdpExitConnection? late = await connectTask.ConfigureAwait(false);
            if (late is not null)
            {
                try
                {
                    await late.DisposeAsync().ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }
        catch
        {
        }
    }

    private static void ObserveFaults(Task task)
    {
        _ = task.ContinueWith(
            static completed => _ = completed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static UdpExitStatus ToStatus(FlowOutcome outcome) => outcome switch
    {
        FlowOutcome.Denied => UdpExitStatus.Denied,
        FlowOutcome.ConnectFailed => UdpExitStatus.ConnectFailed,
        FlowOutcome.Timeout => UdpExitStatus.Timeout,
        FlowOutcome.LimitExceeded => UdpExitStatus.LimitExceeded,
        FlowOutcome.InvalidRequest => UdpExitStatus.InvalidRequest,
        FlowOutcome.Unreachable => UdpExitStatus.Unreachable,
        FlowOutcome.SocketFailed => UdpExitStatus.SocketFailed,
        _ => throw new InvalidOperationException("The flow outcome has no terminal UDP exit status."),
    };

    private static FlowOutcome MapRelaySocketFailure(SocketError error) => error switch
    {
        SocketError.ConnectionReset or SocketError.ConnectionRefused => FlowOutcome.Unreachable,
        SocketError.TimedOut => FlowOutcome.Timeout,
        _ => FlowOutcome.SocketFailed,
    };

    private static long ToPositiveMilliseconds(TimeSpan value)
    {
        double milliseconds = Math.Ceiling(value.TotalMilliseconds);
        if (milliseconds >= long.MaxValue / 4.0)
            return long.MaxValue / 4;
        return Math.Max(1, (long)milliseconds);
    }

    private static long SaturatingAdd(long left, long right) =>
        left > long.MaxValue - right ? long.MaxValue : left + right;

    private enum FlowOutcome
    {
        ClientClosed,
        FlowClosed,
        Denied,
        ConnectFailed,
        Timeout,
        LimitExceeded,
        InvalidRequest,
        Unreachable,
        SocketFailed,
    }

    private sealed class RelayActivity
    {
        private long _lastActivityMs;

        internal RelayActivity(long startedMs)
        {
            StartedMs = startedMs;
            _lastActivityMs = startedMs;
        }

        internal long StartedMs { get; }

        internal long LastActivityMs => Volatile.Read(ref _lastActivityMs);

        internal void Touch() => Volatile.Write(ref _lastActivityMs, Environment.TickCount64);
    }
}
