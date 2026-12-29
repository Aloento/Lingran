using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.Session;

namespace TsubasaSharp.MsQuic.Hosting;

/// <summary>
/// Direct, opt-in MsQuic TS1 server: a TLS 1.3 QUIC stream is admitted by a bounded bearer preamble
/// authenticated with the existing <see cref="BearerTokenService"/> before a TS1 session exists.
/// No HTTP/3 cover, alternate carrier or unauthenticated carrier path is offered.
/// </summary>
public sealed class MsQuicSessionServer : IAsyncDisposable
{
    private sealed class ConnectionRun(MsQuicConnection connection, bool activeSlotHeld)
    {
        internal MsQuicConnection Connection { get; } = connection;
        internal long ConnectionId { get; set; }
        internal bool ActiveSlotHeld { get; set; } = activeSlotHeld;
        internal bool CapacityDenied { get; set; }
        internal MsQuicStream? Stream { get; set; }
        internal MsQuicHostConnection? Carrier { get; set; }
        internal Ts1Session? Session { get; set; }
        internal bool AcceptedSent { get; set; }
        internal bool RejectAdmission { get; set; }
    }

    private readonly MsQuicServerOptions _options;
    private readonly MsQuicListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly SemaphoreSlim _capacitySignal = new(0, 1);
    private readonly SemaphoreSlim _drainSlots;
    private readonly int _pendingDrainLimit;
    private readonly ConcurrentDictionary<ConnectionRun, byte> _runs = new();
    private readonly ConcurrentDictionary<Task, byte> _tasks = new();
    private int _activeAdmissionSlots;
    private int _waitingForDrain;
    private int _silentEscalations;
    private int _silentEscalationFallbacks;
    private int _acceptedSessions;
    private int _deniedConnections;
    private int _activeSessions;
    private long _preAdmissionDatagramsDiscarded;
    private long _nextConnectionId;
    private readonly object _disposeGate = new();
    private Task? _disposalTask;
    private Exception? _acceptLoopFailure;

    private MsQuicSessionServer(MsQuicServerOptions options, MsQuicListener listener)
    {
        _options = options;
        _listener = listener;
        // At most N sessions may be in admission/handler at once and at most N teardowns may
        // own a drain slot. The accept loop stops launching accepts once 2N teardowns are
        // waiting. Up to N active handlers can finish during an already-started accept, so
        // the hard waiter bound is 3N. These linear budgets keep retained state bounded while
        // teardown never holds an admission slot. The listener backlog is bounded to N.
        _drainSlots = new SemaphoreSlim(options.MaxConcurrentSessions, options.MaxConcurrentSessions);
        _pendingDrainLimit = checked(options.MaxConcurrentSessions * 2);
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    /// <summary>Starts a direct MsQuic listener and its authenticated TS1 session accept loop.</summary>
    /// <exception cref="MsQuicHostRuntimeException">The loaded native MsQuic runtime is missing, unsupported or uses Schannel.</exception>
    /// <exception cref="ArgumentException">The supplied options are invalid.</exception>
    public static async Task<MsQuicSessionServer> StartAsync(MsQuicServerOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        MsQuicHostRuntime.EnsureSupported();
        var listenerOptions = new MsQuicListenerOptions
        {
            ListenEndPoint = options.ListenEndPoint,
            ListenBacklog = options.MaxConcurrentSessions,
            ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(CreateConnectionOptions(options)),
        };
        listenerOptions.ApplicationProtocols.Add(MsQuicHostProtocol.Alpn);
        if (options.EnableUnreliableDatagrams) listenerOptions.ApplicationProtocols.Add(MsQuicHostProtocol.DatagramAlpn);
        MsQuicListener listener = await MsQuicListener.ListenAsync(listenerOptions, cancellationToken).ConfigureAwait(false);
        return new MsQuicSessionServer(options, listener);
    }

    /// <summary>The actual listener endpoint, including the assigned port when port 0 was requested.</summary>
    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    /// <summary>Number of connections that completed bearer admission and entered a TS1 session.</summary>
    public int AcceptedSessions => Volatile.Read(ref _acceptedSessions);

    /// <summary>Number of connections denied before TS1 admission (bad credential, protocol violation, capacity or timeout).</summary>
    public int DeniedConnections => Volatile.Read(ref _deniedConnections);

    /// <summary>Number of admitted sessions whose handler is currently running.</summary>
    public int ActiveSessions => Volatile.Read(ref _activeSessions);

    /// <summary>
    /// Captures one diagnostic snapshot of the native QUIC connection statistics
    /// (<see cref="MsQuicConnection.GetStatistics"/>) per currently tracked server connection,
    /// including connections that have not finished admission. Connections whose native statistics
    /// cannot be read, for example because they closed concurrently, are omitted. Each snapshot
    /// carries the server-assigned <see cref="MsQuicConnectionStatisticsSnapshot.ConnectionId"/>.
    /// This method never throws and returns an empty list after the server is disposed.
    /// </summary>
    public IReadOnlyList<MsQuicConnectionStatisticsSnapshot> GetConnectionStatisticsSnapshots()
    {
        if (_runs.IsEmpty) return [];
        List<MsQuicConnectionStatisticsSnapshot> snapshots = [];
        foreach (ConnectionRun run in _runs.Keys)
        {
            try
            {
                snapshots.Add(MsQuicConnectionStatisticsSnapshot.Capture(run.Connection.GetStatistics(), run.ConnectionId));
            }
            catch (Exception)
            {
                // A connection can close between enumerating the runs and the native statistics call.
            }
        }
        return snapshots;
    }

    internal Exception? AcceptLoopFailure => Volatile.Read(ref _acceptLoopFailure);
    internal int ActiveAdmissionSlots => Volatile.Read(ref _activeAdmissionSlots);
    internal int WaitingForDrain => Volatile.Read(ref _waitingForDrain);
    internal int AvailableDrainSlots => _drainSlots.CurrentCount;
    internal int SilentEscalations => Volatile.Read(ref _silentEscalations);
    internal int SilentEscalationFallbacks => Volatile.Read(ref _silentEscalationFallbacks);
    internal int TrackedTaskCount => _tasks.Count;
    internal long PreAdmissionDatagramsDiscarded => Volatile.Read(ref _preAdmissionDatagramsDiscarded);
    internal int ConnectionRunCount => _runs.Count;

    // Internal gates for deterministic in-process tests. They are not part of the public API.
    internal Func<CancellationToken, ValueTask>? BeforeAcceptedResponse { get; set; }
    internal Func<MsQuicConnection, long, Func<ValueTask>, ValueTask>? CloseConnectionInterceptor { get; set; }

    /// <summary>
    /// Stops the listener, cancels active authenticated sessions and stops owning connections.
    /// Waiting is bounded by <see cref="MsQuicServerOptions.ShutdownTimeout"/>; if owned cleanup
    /// is still outstanding at the deadline, this method throws <see cref="TimeoutException"/>
    /// instead of claiming that the server has released everything. Every call returns the same
    /// disposal task, so concurrent and later callers all await one disposal and observe the same
    /// result, including a TimeoutException recorded by the first call even if background cleanup
    /// has since completed.
    /// </summary>
    public ValueTask DisposeAsync()
    {
        Task disposal;
        TaskCompletionSource? owner = null;
        lock (_disposeGate)
        {
            if (_disposalTask is null)
            {
                // Publish the shared completion before starting disposal so a reentrant
                // caller cannot begin a second disposal while this one is in its startup.
                owner = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _disposalTask = owner.Task;
            }
            disposal = _disposalTask;
        }
        if (owner is not null) _ = CompleteDisposalAsync(owner);
        return new ValueTask(disposal);
    }

    private async Task CompleteDisposalAsync(TaskCompletionSource completion)
    {
        try
        {
            await DisposeCoreAsync().ConfigureAwait(false);
            completion.TrySetResult();
        }
        catch (Exception exception)
        {
            completion.TrySetException(exception);
        }
    }

    private async Task DisposeCoreAsync()
    {
        _cts.Cancel();
        SignalCapacity();
        long deadline = Environment.TickCount64 + (long)_options.ShutdownTimeout.TotalMilliseconds;
        bool completedOnTime = true;
        Exception? failure = null;

        Task listenerDisposal = _listener.DisposeAsync().AsTask();
        try
        {
            if (!await WaitWithinAsync(listenerDisposal, deadline).ConfigureAwait(false)) completedOnTime = false;
        }
        catch (Exception exception)
        {
            failure ??= exception;
        }
        try
        {
            if (!await WaitWithinAsync(_acceptLoop, deadline).ConfigureAwait(false)) completedOnTime = false;
        }
        catch (Exception exception)
        {
            failure ??= exception;
        }

        foreach (ConnectionRun run in _runs.Keys)
        {
            try { run.Carrier?.Abort(); } catch (Exception) { }
        }

        Task[] tasks = _tasks.Keys.ToArray();
        foreach (Task task in tasks)
        {
            try
            {
                if (!await WaitWithinAsync(task, deadline).ConfigureAwait(false)) completedOnTime = false;
            }
            catch (Exception exception)
            {
                failure ??= exception;
            }
        }

        if (completedOnTime && failure is null)
        {
            try
            {
                _cts.Dispose();
                _capacitySignal.Dispose();
                _drainSlots.Dispose();
            }
            catch (Exception) { }
            return;
        }
        if (failure is not null) ExceptionDispatchInfo.Capture(failure).Throw();
        throw new TimeoutException(
            "The direct MsQuic server did not finish disposing within ShutdownTimeout. Outstanding state: " +
            $"{ActiveAdmissionSlots} admission slot(s), {WaitingForDrain} waiting teardown(s), {_tasks.Count} tracked task(s), " +
            $"{AvailableDrainSlots}/{_options.MaxConcurrentSessions} free teardown slot(s).");
    }

    private static async Task<bool> WaitWithinAsync(Task task, long deadline)
    {
        if (task.IsCompleted)
        {
            await task.ConfigureAwait(false);
            return true;
        }
        long remaining = deadline - Environment.TickCount64;
        if (remaining <= 0) return false;
        try
        {
            await task.WaitAsync(TimeSpan.FromMilliseconds(remaining)).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    internal static MsQuicServerConnectionOptions CreateConnectionOptions(MsQuicServerOptions options)
    {
        return new MsQuicServerConnectionOptions
        {
            EnableDatagrams = options.EnableUnreliableDatagrams,
            ReceivedDatagramQueueCapacity = options.EnableUnreliableDatagrams ? options.DatagramOptions.ReceiveQueueCapacity : 1024,
            IdleTimeout = options.IdleTimeout,
            StreamReceiveWindowBytes = options.StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = options.StreamReceiveBufferBytes,
            ConnectionFlowControlWindowBytes = options.ConnectionFlowControlWindowBytes,
            CongestionControlAlgorithm = options.CongestionControlAlgorithm,
            // Wrapper 1.0.4 defaults the stream dispose wait to 10 s. If that default is left in
            // place, it can consume the entire server ShutdownTimeout after a handler completes,
            // before CloseConnectionCoreAsync can reach its connection-level shutdown escalation.
            // Give a stalled stream one quarter of the server budget so connection close still
            // has time to complete within the same DisposeAsync call.
            StreamDisposeTimeout = TimeSpan.FromTicks(options.ShutdownTimeout.Ticks / 4),
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = options.ServerCertificate!,
                ServerCertificateContext = options.ServerCertificateContext,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = options.EnableUnreliableDatagrams
                    ? [MsQuicHostProtocol.Alpn, MsQuicHostProtocol.DatagramAlpn]
                    : [MsQuicHostProtocol.Alpn],
            },
        };
    }

    private void SignalCapacity()
    {
        try { _capacitySignal.Release(); }
        catch (SemaphoreFullException) { }
        catch (ObjectDisposedException) { }
    }

    private bool CanAccept()
    {
        if (Volatile.Read(ref _waitingForDrain) >= _pendingDrainLimit) return false;
        if (Volatile.Read(ref _activeAdmissionSlots) < _options.MaxConcurrentSessions) return true;
        return _drainSlots.CurrentCount > 0;
    }

    private bool TryEnterActiveSlot()
    {
        while (true)
        {
            int current = Volatile.Read(ref _activeAdmissionSlots);
            if (current >= _options.MaxConcurrentSessions) return false;
            if (Interlocked.CompareExchange(ref _activeAdmissionSlots, current + 1, current) == current) return true;
        }
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                if (!CanAccept())
                {
                    try
                    {
                        await _capacitySignal.WaitAsync(_cts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    continue;
                }

                MsQuicConnection connection;
                try
                {
                    connection = await _listener.AcceptConnectionAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (_cts.IsCancellationRequested || ex is ObjectDisposedException || ex is OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Volatile.Write(ref _acceptLoopFailure, ex);
                    break;
                }

                if (_cts.IsCancellationRequested)
                {
                    StartRun(new ConnectionRun(connection, activeSlotHeld: false) { CapacityDenied = true });
                    break;
                }

                ConnectionRun run;
                if (TryEnterActiveSlot())
                {
                    run = new ConnectionRun(connection, activeSlotHeld: true);
                }
                else
                {
                    // Capacity was available before accepting, but a waiting teardown may have
                    // consumed the free slot while AcceptConnectionAsync completed. The run
                    // below keeps its connection accounted as a pending teardown instead; its
                    // denial is counted once by RunConnectionAsync.
                    run = new ConnectionRun(connection, activeSlotHeld: false) { CapacityDenied = true };
                }
                StartRun(run);
            }
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _acceptLoopFailure, exception);
        }
    }

    private void StartRun(ConnectionRun run)
    {
        run.ConnectionId = Interlocked.Increment(ref _nextConnectionId);
        _runs.TryAdd(run, 0);
        Task task = RunConnectionAsync(run);
        _tasks.TryAdd(task, 0);
        _ = task.ContinueWith(
            static (completed, state) => ((ConcurrentDictionary<Task, byte>)state!).TryRemove(completed, out _),
            _tasks,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private async Task RunConnectionAsync(ConnectionRun run)
    {
        long closeCode = MsQuicHostProtocol.ProtocolViolationCloseCode;
        try
        {
            if (run.CapacityDenied)
            {
                Interlocked.Increment(ref _deniedConnections);
                closeCode = MsQuicHostProtocol.CapacityExceededCloseCode;
            }
            else
            {
                try
                {
                    closeCode = await HandleConnectionAsync(run).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    closeCode = _cts.IsCancellationRequested
                        ? MsQuicHostProtocol.ServerShutdownCloseCode
                        : run.Carrier is null ? MsQuicHostProtocol.ProtocolViolationCloseCode : MsQuicHostProtocol.HandlerFailureCloseCode;
                }
                finally
                {
                    if (run.ActiveSlotHeld)
                    {
                        run.ActiveSlotHeld = false;
                        Interlocked.Decrement(ref _activeAdmissionSlots);
                        SignalCapacity();
                    }
                }
            }

            // The admission slot is released before any peer-dependent teardown is scheduled.
            await DrainAndTeardownAsync(run, closeCode).ConfigureAwait(false);
        }
        finally
        {
            _runs.TryRemove(run, out _);
        }
    }

    private async Task DrainAndTeardownAsync(ConnectionRun run, long closeCode)
    {
        if (!_drainSlots.Wait(0))
        {
            Interlocked.Increment(ref _waitingForDrain);
            SignalCapacity();
            try
            {
                await _drainSlots.WaitAsync().ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _waitingForDrain);
                SignalCapacity();
            }
        }

        try
        {
            await TeardownConnectionAsync(run, closeCode).ConfigureAwait(false);
        }
        finally
        {
            _drainSlots.Release();
            SignalCapacity();
        }
    }

    private void DenyAdmission(ConnectionRun run)
    {
        Interlocked.Increment(ref _deniedConnections);
        run.RejectAdmission = true;
    }

    private async Task<long> HandleConnectionAsync(ConnectionRun run)
    {
        MsQuicConnection connection = run.Connection;
        string negotiatedAlpn = connection.NegotiatedApplicationProtocol.ToString();
        bool datagramMode = _options.EnableUnreliableDatagrams &&
            string.Equals(negotiatedAlpn, MsQuicHostProtocol.DatagramAlpnText, StringComparison.Ordinal);
        if (!datagramMode && !string.Equals(negotiatedAlpn, MsQuicHostProtocol.AlpnText, StringComparison.Ordinal))
        {
            Interlocked.Increment(ref _deniedConnections);
            return MsQuicHostProtocol.ProtocolViolationCloseCode;
        }

        using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
        int negotiatedDatagramMps = 0;
        byte[]? datagramAdmissionTag = null;
        using (var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(connectionCts.Token))
        {
            admissionCts.CancelAfter(_options.AuthenticationTimeout);
            bool acceptedResponseStarted = false;
            try
            {
                run.Stream = await connection.AcceptInboundStreamAsync(admissionCts.Token).ConfigureAwait(false);
                string token = await MsQuicHostProtocol.ReadAdmissionRequestAsync(run.Stream, admissionCts.Token).ConfigureAwait(false);
                BearerTokenAuthenticationResult authentication = await _options.Authenticator!.AuthenticateAsync(token, admissionCts.Token).ConfigureAwait(false);
                if (!authentication.Succeeded)
                {
                    DenyAdmission(run);
                    return MsQuicHostProtocol.AuthenticationRejectedCloseCode;
                }

                if (datagramMode)
                {
                    int offered = await MsQuicHostProtocol.ReadDatagramRequestOfferAsync(run.Stream, admissionCts.Token).ConfigureAwait(false);
                    if (!connection.IsDatagramSendEnabled ||
                        connection.MaxDatagramSendSize < 64 + MsQuicHostProtocol.DatagramAdmissionTagLength)
                    {
                        DenyAdmission(run);
                        return MsQuicHostProtocol.ProtocolViolationCloseCode;
                    }
                    negotiatedDatagramMps = Math.Min(offered, Math.Min(_options.MaxPacketSize,
                        connection.MaxDatagramSendSize - MsQuicHostProtocol.DatagramAdmissionTagLength));
                    if (negotiatedDatagramMps < 64)
                    {
                        DenyAdmission(run);
                        return MsQuicHostProtocol.ProtocolViolationCloseCode;
                    }
                }

                // Authentication is complete. Await the full Accepted response before creating
                // the carrier/Ts1ServerSession (and therefore before its receive loop/timer starts).
                if (BeforeAcceptedResponse is { } beforeAcceptedResponse)
                    await beforeAcceptedResponse(admissionCts.Token).ConfigureAwait(false);

                if (datagramMode)
                {
                    // No datagram is admitted before this point. Discard the bounded wrapper queue
                    // now, immediately before telling the peer that bearer authentication succeeded.
                    // This also discards datagrams sent while authentication or the test gate waited.
                    int drained = MsQuicPreAdmissionDatagramDrain.DiscardBuffered(
                        connection, _options.DatagramOptions.ReceiveQueueCapacity);
                    bool flooded = drained == _options.DatagramOptions.ReceiveQueueCapacity;
                    Interlocked.Add(ref _preAdmissionDatagramsDiscarded, drained);
                    if (flooded)
                    {
                        DenyAdmission(run);
                        return MsQuicHostProtocol.ProtocolViolationCloseCode;
                    }
                    // A random per-admission tag was unknown to the peer until this accepted
                    // response is written. Every hybrid datagram must carry it; a late raw
                    // datagram sent before admission is rejected rather than surfaced to TS1.
                    datagramAdmissionTag = RandomNumberGenerator.GetBytes(MsQuicHostProtocol.DatagramAdmissionTagLength);
                }

                acceptedResponseStarted = true;
                if (datagramMode)
                    await MsQuicHostProtocol.WriteDatagramAdmissionResponseAsync(
                        run.Stream, MsQuicHostProtocol.Accepted, negotiatedDatagramMps, datagramAdmissionTag!, admissionCts.Token).ConfigureAwait(false);
                else
                    await MsQuicHostProtocol.WriteAdmissionResponseAsync(run.Stream, MsQuicHostProtocol.Accepted, admissionCts.Token).ConfigureAwait(false);
                run.AcceptedSent = true;
            }
            catch (OperationCanceledException) when (connectionCts.IsCancellationRequested)
            {
                return MsQuicHostProtocol.ServerShutdownCloseCode;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _deniedConnections);
                if (!acceptedResponseStarted) run.RejectAdmission = true;
                return MsQuicHostProtocol.ProtocolViolationCloseCode;
            }
        }

        try
        {
            MsQuicTs1Carrier rawCarrier = datagramMode
                ? MsQuicTs1Carrier.CreateUnreliableDatagram(
                    connection, run.Stream!, negotiatedDatagramMps, Ts1CarrierSecurityEvidence.Tls13Authenticated, datagramAdmissionTag!, _options.DatagramOptions)
                : MsQuicTs1Carrier.CreateReliableStream(
                    connection, run.Stream!, _options.MaxPacketSize, Ts1CarrierSecurityEvidence.Tls13Authenticated);
            var carrier = new MsQuicHostConnection(rawCarrier);
            run.Carrier = carrier;
            Ts1Session session = Ts1ServerSession.Create(carrier, _options.SessionOptions, tickIntervalMs: _options.TickIntervalMs);
            run.Session = session;
            Interlocked.Increment(ref _acceptedSessions);
            Interlocked.Increment(ref _activeSessions);
            try
            {
                await _options.Handler!(session, connectionCts.Token).ConfigureAwait(false);
                return _cts.IsCancellationRequested ? MsQuicHostProtocol.ServerShutdownCloseCode : 0;
            }
            catch (OperationCanceledException) when (connectionCts.IsCancellationRequested)
            {
                return _cts.IsCancellationRequested ? MsQuicHostProtocol.ServerShutdownCloseCode : MsQuicHostProtocol.HandlerFailureCloseCode;
            }
            catch (Exception)
            {
                return _cts.IsCancellationRequested ? MsQuicHostProtocol.ServerShutdownCloseCode : MsQuicHostProtocol.HandlerFailureCloseCode;
            }
            finally
            {
                Interlocked.Decrement(ref _activeSessions);
            }
        }
        catch (Exception)
        {
            return _cts.IsCancellationRequested ? MsQuicHostProtocol.ServerShutdownCloseCode : MsQuicHostProtocol.HandlerFailureCloseCode;
        }
    }

    private async ValueTask TeardownConnectionAsync(ConnectionRun run, long closeCode)
    {
        try
        {
            if (run.AcceptedSent && run.Stream is not null)
            {
                try { run.Stream.CompleteWrites(); } catch (Exception) { }
            }

            if (run.RejectAdmission && run.Stream is not null)
            {
                await TryRejectAdmissionAsync(run.Stream).ConfigureAwait(false);
            }

            if (run.Session is not null)
            {
                try { await run.Session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            else if (run.Carrier is not null)
            {
                try { await run.Carrier.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }

            if (run.Stream is not null)
            {
                try { await run.Stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }
        catch (Exception) { }

        try { await CloseConnectionAsync(run.Connection, closeCode).ConfigureAwait(false); } catch (Exception) { }
    }

    private async ValueTask CloseConnectionAsync(MsQuicConnection connection, long closeCode)
    {
        if (CloseConnectionInterceptor is { } interceptor)
        {
            await interceptor(connection, closeCode, () => CloseConnectionCoreAsync(connection, closeCode)).ConfigureAwait(false);
            return;
        }
        await CloseConnectionCoreAsync(connection, closeCode).ConfigureAwait(false);
    }

    private async ValueTask CloseConnectionCoreAsync(MsQuicConnection connection, long closeCode)
    {
        Task closeTask = Task.CompletedTask;
        using (var timeoutCts = new CancellationTokenSource(_options.ShutdownTimeout))
        {
            try
            {
                closeTask = connection.CloseAsync(closeCode, timeoutCts.Token).AsTask();
            }
            catch (Exception) { }

            if (!closeTask.IsCompleted)
            {
                // The wrapper has no public abort/handle API and its Shutdown always uses the
                // NONE flag. Escalate once to the native MsQuic SILENT flag through the pinned
                // 1.0.4 handle field. A peer that withholds ACKs cannot hold this slot for the
                // native PTO fallback timer (up to ~49s with the maximum peer max_ack_delay).
                if (MsQuicSilentShutdown.TryEscalate(connection, closeCode))
                {
                    Interlocked.Increment(ref _silentEscalations);
                }
                else
                {
                    Interlocked.Increment(ref _silentEscalationFallbacks);
                }
            }

            try { await closeTask.ConfigureAwait(false); } catch (Exception) { }
        }

        // DisposeAsync awaits the same SHUTDOWN_COMPLETE completion as CloseAsync and is not
        // cancellable in wrapper 1.0.4. The native shutdown timer still completes it without
        // peer ACKs. The caller's service DisposeAsync reports a bounded-timeout if this does
        // not complete within ShutdownTimeout; the drain slot stays owned until this finishes.
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private static async ValueTask TryRejectAdmissionAsync(MsQuicStream? stream)
    {
        if (stream is null) return;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            await MsQuicHostProtocol.WriteAdmissionResponseAsync(stream, MsQuicHostProtocol.Rejected, timeout.Token).ConfigureAwait(false);
            try { stream.CompleteWrites(); } catch (Exception) { }
        }
        catch (Exception) { }
    }
}
