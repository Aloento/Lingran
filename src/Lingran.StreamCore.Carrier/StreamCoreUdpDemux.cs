using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier;

internal enum PendingAdmissionResult
{
    Admitted,
    AlreadyPending,
    RejectedDuplicateActive,
    RejectedPendingLimit,
    RejectedStopped,
}

internal enum ActiveAdmissionResult
{
    Admitted,
    PendingMissing,
    PendingExpired,
    RejectedDuplicateActive,
    RejectedActiveLimit,
    RejectedStopped,
}

internal enum SessionOutcome
{
    Completed,
    Faulted,
    Cancelled,
}

/// <summary>
/// Pure (socket-free) shared-listener demultiplexer: strict wire parsing, handshake seam, pre-accept pending
/// reservations with TTL/per-IP/global caps, active session table keyed by remote IP:port + session id, bounded
/// per-session inbound queues and callback-driven cleanup. Only one loop calls ProcessDatagramAsync in production;
/// cleanup, sweeps and shutdown may run concurrently, so table state is guarded by a short-held lock and no callback
/// or socket operation is ever invoked while holding it.
/// </summary>
internal sealed class StreamCoreUdpDemux
{
    private const int HandshakeResponseBufferBytes = 1024;

    private sealed class PendingRecord
    {
        public PendingRecord(long expiresAtMs) => ExpiresAtMs = expiresAtMs;
        public long ExpiresAtMs { get; }
    }

    /// <summary>Wire-v3 routing key: v3 packets carry only the derived 8-byte session tag (no full session id and no
    /// direction byte), so they are resolved by remote IP:port + tag. Tag is deterministic from the 16-byte SessionId.</summary>
    private readonly struct SessionTagKey : IEquatable<SessionTagKey>
    {
        public SessionTagKey(in IpKey ip, int port, ulong tag) { Ip = ip; Port = port; Tag = tag; }
        public IpKey Ip { get; }
        public int Port { get; }
        public ulong Tag { get; }
        public bool Equals(SessionTagKey other) => Tag == other.Tag && Port == other.Port && Ip.Equals(other.Ip);
        public override bool Equals(object? obj) => obj is SessionTagKey other && Equals(other);
        public override int GetHashCode() => HashCode.Combine(Ip, Port, Tag);
    }

    private sealed class ActiveSession
    {
        public ActiveSession(SessionKey key, StreamCoreSessionContext context, StreamCoreSessionDatagramTransport transport, IPEndPoint remoteEndPoint, CancellationTokenSource cts, long acceptedAtMs)
        {
            Key = key;
            Tag = StreamCoreWire.DeriveSessionTag(context.SessionId);
            Context = context;
            Transport = transport;
            RemoteEndPoint = remoteEndPoint;
            Cts = cts;
            AcceptedAtMs = acceptedAtMs;
        }

        public SessionKey Key { get; }
        public ulong Tag { get; }
        public StreamCoreSessionContext Context { get; }
        public StreamCoreSessionDatagramTransport Transport { get; }
        public IPEndPoint RemoteEndPoint { get; }
        public CancellationTokenSource Cts { get; }
        public long AcceptedAtMs { get; }
        public Task? HandlerTask;
        public int CleanedUp;
    }

    private sealed class IpCounters
    {
        public int Active;
        public int Pending;
    }

    private readonly StreamCoreUdpServerOptions _options;
    private readonly IStreamCoreHandshakeProcessor _handshake;
    private readonly StreamCoreUdpCounters _counters;
    private readonly Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask> _sendDatagramAsync;
    private readonly SessionSendBatchDelegate? _sendBatchDatagrams;
    private readonly StreamCoreSessionHandler _handler;
    private readonly StreamCoreNativeDatagramMatcher? _nativeMatcher;
    private readonly StreamCoreNativeDatagramHandler? _nativeHandler;
    private readonly CancellationToken _shutdownToken;
    private readonly object _gate = new();
    private readonly Dictionary<SessionKey, PendingRecord> _pending = new();
    private readonly Dictionary<SessionKey, ActiveSession> _active = new();
    private readonly Dictionary<SessionTagKey, ActiveSession> _activeTags = new();
    private readonly Dictionary<IpKey, IpCounters> _ipCounters = new();
    private int _pendingCount;
    private int _activeCount;
    private int _peakPending;
    private int _peakActive;
    private int _stopping;
    private TaskCompletionSource? _drainTcs;

    internal StreamCoreUdpDemux(
        StreamCoreUdpServerOptions options,
        IStreamCoreHandshakeProcessor handshake,
        StreamCoreUdpCounters counters,
        Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask> sendDatagramAsync,
        CancellationToken shutdownToken,
        SessionSendBatchDelegate? sendBatchDatagrams = null)
    {
        _options = options;
        _handshake = handshake;
        _counters = counters;
        _sendDatagramAsync = sendDatagramAsync;
        _sendBatchDatagrams = sendBatchDatagrams;
        _handler = options.SessionHandler;
        _nativeMatcher = options.NativeDatagramMatcher;
        _nativeHandler = options.NativeDatagramHandler;
        _shutdownToken = shutdownToken;
    }

    internal int ActiveSessionCount { get { lock (_gate) return _activeCount; } }
    internal int PendingSessionCount { get { lock (_gate) return _pendingCount; } }

    private static bool TryParsePacket(ReadOnlySpan<byte> datagram, out StreamCorePacketInfo info, out bool isV3)
    {
        isV3 = datagram.Length >= 3 && datagram[0] == (byte)'T' && datagram[1] == (byte)'S' && datagram[2] == StreamCoreWire.Version3;
        return isV3 ? StreamCoreWire.TryParsePacketInfoV3(datagram, out info) : StreamCoreWire.TryParsePacketInfo(datagram, out info);
    }

    /// <summary>Routes a wire-v3 packet by remote endpoint + derived 8-byte session tag. v3 frames are never handshake
    /// frames and carry no direction byte; the session binding (validated cookie handshake + remote endpoint + tag)
    /// supplies the direction, and the session engine still authenticates TLS/admission/reports with the full SessionId.</summary>
    private void ProcessEstablishedV3(in StreamCorePacketInfo info, ReadOnlySpan<byte> datagram, in SessionTagKey key)
    {
        StreamCoreSessionDatagramTransport? transport = null;
        lock (_gate)
        {
            if (_activeTags.TryGetValue(key, out ActiveSession? session)) transport = session.Transport;
        }
        if (transport is null)
        {
            Interlocked.Increment(ref _counters.DroppedForeignSession);
            return;
        }
        switch (transport.TryEnqueue(datagram))
        {
            case InboundEnqueueResult.Enqueued:
                break;
            case InboundEnqueueResult.Closed:
                Interlocked.Increment(ref _counters.DroppedClosed);
                break;
            case InboundEnqueueResult.FullPackets:
                Interlocked.Increment(ref _counters.DroppedQueueFullPackets);
                break;
            case InboundEnqueueResult.FullBytes:
                Interlocked.Increment(ref _counters.DroppedQueueFullBytes);
                break;
        }
    }

    internal async ValueTask ProcessDatagramAsync(ReadOnlyMemory<byte> datagram, IPEndPoint remoteEndPoint, long nowMs, CancellationToken cancellationToken = default)
    {
        int length = datagram.Length;
        Interlocked.Increment(ref _counters.RxDatagrams);
        Interlocked.Add(ref _counters.RxBytes, length);

        if (Volatile.Read(ref _stopping) != 0)
        {
            Interlocked.Increment(ref _counters.DroppedClosed);
            return;
        }
        if (remoteEndPoint is null
            || remoteEndPoint.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || !StreamCoreEndpointKey.TryCreateIpKey(remoteEndPoint.Address, out _))
        {
            Interlocked.Increment(ref _counters.DroppedMalformed);
            return;
        }
        if (_nativeMatcher is not null && _nativeMatcher(datagram.Span))
        {
            await ProcessNativeDatagramAsync(datagram, remoteEndPoint, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (!TryParsePacket(datagram.Span, out StreamCorePacketInfo info, out bool isV3))
        {
            CountMalformed(datagram.Span);
            return;
        }
        if (isV3)
        {
            if (!StreamCoreEndpointKey.TryCreateIpKey(remoteEndPoint.Address, out IpKey v3Ip) || remoteEndPoint.Port is < 0 or > 65535 || info.SessionTag == 0)
            {
                Interlocked.Increment(ref _counters.DroppedMalformed);
                return;
            }
            ProcessEstablishedV3(info, datagram.Span, new SessionTagKey(v3Ip, remoteEndPoint.Port, info.SessionTag));
            return;
        }
        if (!StreamCoreEndpointKey.TryCreateSessionKey(remoteEndPoint, info.SessionId, out SessionKey key))
        {
            Interlocked.Increment(ref _counters.DroppedMalformed);
            return;
        }

        if (IsHandshakeKind(info.Kind))
        {
            await ProcessHandshakeAsync(info, datagram, remoteEndPoint, key, nowMs, cancellationToken).ConfigureAwait(false);
            return;
        }
        ProcessEstablished(info, datagram.Span, key);
    }

    /// <summary>
    /// Span-based entry used by the Linux shared-socket receive fast path so a native receive buffer can be
    /// demultiplexed without copying every datagram into managed memory. Handshake datagrams are copied because
    /// handshake processing awaits a response send; established datagrams are enqueued synchronously. Protocol
    /// parsing, authentication and per-datagram counters are identical to <see cref="ProcessDatagramAsync"/>.
    /// </summary>
    internal ValueTask ProcessDatagramSpanAsync(ReadOnlySpan<byte> datagram, IPEndPoint remoteEndPoint, long nowMs, CancellationToken cancellationToken = default)
    {
        int length = datagram.Length;
        Interlocked.Increment(ref _counters.RxDatagrams);
        Interlocked.Add(ref _counters.RxBytes, length);

        if (Volatile.Read(ref _stopping) != 0)
        {
            Interlocked.Increment(ref _counters.DroppedClosed);
            return ValueTask.CompletedTask;
        }
        if (remoteEndPoint is null
            || remoteEndPoint.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || !StreamCoreEndpointKey.TryCreateIpKey(remoteEndPoint.Address, out _))
        {
            Interlocked.Increment(ref _counters.DroppedMalformed);
            return ValueTask.CompletedTask;
        }
        if (_nativeMatcher is not null && _nativeMatcher(datagram))
        {
            byte[] rented = ArrayPool<byte>.Shared.Rent(Math.Max(1, length));
            datagram.CopyTo(rented);
            return ProcessNativeDatagramRentedAsync(rented, length, remoteEndPoint, cancellationToken);
        }
        if (!TryParsePacket(datagram, out StreamCorePacketInfo info, out bool isV3))
        {
            CountMalformed(datagram);
            return ValueTask.CompletedTask;
        }
        if (isV3)
        {
            if (!StreamCoreEndpointKey.TryCreateIpKey(remoteEndPoint.Address, out IpKey v3Ip) || remoteEndPoint.Port is < 0 or > 65535 || info.SessionTag == 0)
            {
                Interlocked.Increment(ref _counters.DroppedMalformed);
                return ValueTask.CompletedTask;
            }
            ProcessEstablishedV3(info, datagram, new SessionTagKey(v3Ip, remoteEndPoint.Port, info.SessionTag));
            return ValueTask.CompletedTask;
        }
        if (!StreamCoreEndpointKey.TryCreateSessionKey(remoteEndPoint, info.SessionId, out SessionKey key))
        {
            Interlocked.Increment(ref _counters.DroppedMalformed);
            return ValueTask.CompletedTask;
        }

        if (IsHandshakeKind(info.Kind))
        {
            byte[] rented = ArrayPool<byte>.Shared.Rent(Math.Max(1, length));
            datagram.CopyTo(rented);
            return ProcessHandshakeRentedAsync(info, rented, length, remoteEndPoint, key, nowMs, cancellationToken);
        }
        ProcessEstablished(info, datagram, key);
        return ValueTask.CompletedTask;
    }

    private async ValueTask ProcessNativeDatagramAsync(ReadOnlyMemory<byte> datagram, IPEndPoint remoteEndPoint, CancellationToken cancellationToken)
    {
        try
        {
            await _nativeHandler!(datagram, remoteEndPoint, _sendDatagramAsync, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _counters.DroppedMalformed);
        }
    }

    private async ValueTask ProcessNativeDatagramRentedAsync(byte[] rented, int length, IPEndPoint remoteEndPoint, CancellationToken cancellationToken)
    {
        try
        {
            await ProcessNativeDatagramAsync(rented.AsMemory(0, length), remoteEndPoint, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private async ValueTask ProcessHandshakeRentedAsync(
        StreamCorePacketInfo info,
        byte[] rented,
        int length,
        IPEndPoint remoteEndPoint,
        SessionKey key,
        long nowMs,
        CancellationToken cancellationToken)
    {
        try
        {
            await ProcessHandshakeAsync(info, rented.AsMemory(0, length), remoteEndPoint, key, nowMs, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private void ProcessEstablished(in StreamCorePacketInfo info, ReadOnlySpan<byte> datagram, in SessionKey key)
    {
        StreamCoreSessionDatagramTransport? transport = null;
        bool wrongDirection = false;
        lock (_gate)
        {
            if (_active.TryGetValue(key, out ActiveSession? session))
            {
                if (info.Direction != session.Context.PeerRole) wrongDirection = true;
                else transport = session.Transport;
            }
        }
        if (wrongDirection)
        {
            Interlocked.Increment(ref _counters.DroppedWrongDirection);
            return;
        }
        if (transport is null)
        {
            Interlocked.Increment(ref _counters.DroppedForeignSession);
            return;
        }
        switch (transport.TryEnqueue(datagram))
        {
            case InboundEnqueueResult.Enqueued:
                break;
            case InboundEnqueueResult.Closed:
                Interlocked.Increment(ref _counters.DroppedClosed);
                break;
            case InboundEnqueueResult.FullPackets:
                Interlocked.Increment(ref _counters.DroppedQueueFullPackets);
                break;
            case InboundEnqueueResult.FullBytes:
                Interlocked.Increment(ref _counters.DroppedQueueFullBytes);
                break;
        }
    }

    private async ValueTask ProcessHandshakeAsync(
        StreamCorePacketInfo info,
        ReadOnlyMemory<byte> datagram,
        IPEndPoint remoteEndPoint,
        SessionKey key,
        long nowMs,
        CancellationToken cancellationToken)
    {
        ulong tag = StreamCoreWire.DeriveSessionTag(key.SessionId);

        byte[] responseBuffer = ArrayPool<byte>.Shared.Rent(HandshakeResponseBufferBytes);
        try
        {
            StreamCoreHandshakeDecision decision;
            try
            {
                decision = _handshake.ProcessDatagram(datagram.Span, remoteEndPoint, nowMs, responseBuffer.AsSpan(0, HandshakeResponseBufferBytes));
            }
            catch (Exception ex) when (ex is not NotImplementedException)
            {
                Interlocked.Increment(ref _counters.HandshakeProcessorErrors);
                return;
            }

            if (decision.Action == StreamCoreHandshakeAction.Drop)
            {
                Interlocked.Increment(ref _counters.DroppedHandshake);
                return;
            }
            if (decision.Action is not (StreamCoreHandshakeAction.SendRetry or StreamCoreHandshakeAction.SendAccept))
            {
                Interlocked.Increment(ref _counters.HandshakeProtocolViolations);
                return;
            }
            int responseLength = decision.ResponseLength;
            // Defensive anti-amplification check: never emit a handshake response larger than 3x the request.
            if (responseLength <= 0 || responseLength > HandshakeResponseBufferBytes || responseLength > datagram.Length * 3)
            {
                Interlocked.Increment(ref _counters.HandshakeProtocolViolations);
                return;
            }

            if (decision.Action == StreamCoreHandshakeAction.SendRetry)
            {
                PendingAdmissionResult admission = TryAdmitPending(key, nowMs, out _);
                switch (admission)
                {
                    case PendingAdmissionResult.Admitted:
                    case PendingAdmissionResult.AlreadyPending:
                        break;
                    case PendingAdmissionResult.RejectedDuplicateActive:
                        Interlocked.Increment(ref _counters.DroppedDuplicateSession);
                        return;
                    case PendingAdmissionResult.RejectedPendingLimit:
                        Interlocked.Increment(ref _counters.DroppedPendingLimit);
                        return;
                    case PendingAdmissionResult.RejectedStopped:
                        Interlocked.Increment(ref _counters.DroppedClosed);
                        return;
                }
                if (await TrySendHandshakeResponseAsync(remoteEndPoint, responseBuffer.AsMemory(0, responseLength), cancellationToken).ConfigureAwait(false))
                    Interlocked.Increment(ref _counters.HandshakeRetryResponses);
                return;
            }

            // SendAccept with no accepted context is a response-only replay of an Accept whose original Hello+cookie
            // already created the active session. The handshake processor revalidated the cookie; resend the identical
            // Accept only for an active session at this exact endpoint, without taking another pending context or
            // launching a second handler. This recovers a lost Accept that the client keeps retransmitting.
            if (decision.AcceptedContext is null)
            {
                bool activeExists;
                lock (_gate)
                {
                    activeExists = _active.ContainsKey(key) || (tag != 0 && _activeTags.ContainsKey(new SessionTagKey(key.Ip, key.Port, tag)));
                }
                if (!activeExists)
                {
                    Interlocked.Increment(ref _counters.DroppedHandshakeRejected);
                    return;
                }
                if (await TrySendHandshakeResponseAsync(remoteEndPoint, responseBuffer.AsMemory(0, responseLength), cancellationToken).ConfigureAwait(false))
                    Interlocked.Increment(ref _counters.HandshakeAcceptRetransmits);
                return;
            }

            // SendAccept: the cookie was already validated by the handshake processor. Take the accepted context
            // exactly once, then require a live, non-expired reservation for this exact remote endpoint + session id.
            StreamCoreSessionContext context;
            try
            {
                if (!_handshake.TryTakePending(info.SessionId, out context))
                {
                    Interlocked.Increment(ref _counters.DroppedHandshakeRejected);
                    return;
                }
            }
            catch (Exception ex) when (ex is not NotImplementedException)
            {
                Interlocked.Increment(ref _counters.HandshakeProcessorErrors);
                return;
            }
            if (!IsValidAcceptedContext(info, context, decision))
            {
                Interlocked.Increment(ref _counters.DroppedHandshakeRejected);
                return;
            }

            ActiveSession? session = CreateActiveSession(key, context, remoteEndPoint, nowMs, out ActiveAdmissionResult activeResult);
            if (session is null)
            {
                switch (activeResult)
                {
                    case ActiveAdmissionResult.PendingExpired:
                        Interlocked.Increment(ref _counters.DroppedPendingExpired);
                        break;
                    case ActiveAdmissionResult.RejectedDuplicateActive:
                        Interlocked.Increment(ref _counters.DroppedDuplicateSession);
                        break;
                    case ActiveAdmissionResult.RejectedActiveLimit:
                        Interlocked.Increment(ref _counters.DroppedActiveLimit);
                        break;
                    case ActiveAdmissionResult.RejectedStopped:
                        Interlocked.Increment(ref _counters.DroppedClosed);
                        break;
                    default:
                        Interlocked.Increment(ref _counters.DroppedHandshakeRejected);
                        break;
                }
                return;
            }

            // Send Accept only after the active slot and bounded transport exist; if the send fails, roll the
            // session back without ever launching the upper-layer callback.
            bool sent = await TrySendHandshakeResponseAsync(remoteEndPoint, responseBuffer.AsMemory(0, responseLength), cancellationToken).ConfigureAwait(false);
            if (!sent)
            {
                CleanupUnstartedSession(session);
                return;
            }
            Interlocked.Increment(ref _counters.HandshakeAcceptResponses);
            Interlocked.Increment(ref _counters.SessionsAccepted);
            StartHandler(session);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(responseBuffer);
        }
    }

    private PendingAdmissionResult TryAdmitPending(in SessionKey key, long nowMs, out bool isNew)
    {
        isNew = false;
        lock (_gate)
        {
            if (_stopping != 0) return PendingAdmissionResult.RejectedStopped;
            ulong tag = StreamCoreWire.DeriveSessionTag(key.SessionId);
            if (_active.ContainsKey(key) || (tag != 0 && _activeTags.ContainsKey(new SessionTagKey(key.Ip, key.Port, tag)))) return PendingAdmissionResult.RejectedDuplicateActive;
            if (_pending.TryGetValue(key, out PendingRecord? existing))
            {
                if (existing.ExpiresAtMs > nowMs) return PendingAdmissionResult.AlreadyPending;
                RemovePendingLocked(key, existing);
                Interlocked.Increment(ref _counters.PendingExpirations);
            }
            if (_pendingCount >= _options.MaxPendingSessions || IsIpPendingAtLimitLocked(key.Ip))
            {
                PruneExpiredLocked(nowMs);
                if (_pendingCount >= _options.MaxPendingSessions || IsIpPendingAtLimitLocked(key.Ip))
                    return PendingAdmissionResult.RejectedPendingLimit;
            }
            IpCounters ip = GetOrAddIpCountersLocked(key.Ip);
            _pending.Add(key, new PendingRecord(nowMs + _options.PendingHandshakeTimeoutMs));
            _pendingCount++;
            ip.Pending++;
            if (_pendingCount > _peakPending) _peakPending = _pendingCount;
            isNew = true;
            return PendingAdmissionResult.Admitted;
        }
    }

    private ActiveSession? CreateActiveSession(
        in SessionKey key,
        in StreamCoreSessionContext context,
        IPEndPoint remoteEndPoint,
        long nowMs,
        out ActiveAdmissionResult result)
    {
        lock (_gate)
        {
            if (_stopping != 0)
            {
                result = ActiveAdmissionResult.RejectedStopped;
                return null;
            }
            if (!_pending.TryGetValue(key, out PendingRecord? pending))
            {
                result = ActiveAdmissionResult.PendingMissing;
                return null;
            }
            if (pending.ExpiresAtMs <= nowMs)
            {
                RemovePendingLocked(key, pending);
                Interlocked.Increment(ref _counters.PendingExpirations);
                result = ActiveAdmissionResult.PendingExpired;
                return null;
            }
            // The reservation is consumed even when an active-table limit rejects the accept.
            RemovePendingLocked(key, pending);
            ulong tag = StreamCoreWire.DeriveSessionTag(context.SessionId);
            if (_active.ContainsKey(key) || (tag != 0 && _activeTags.ContainsKey(new SessionTagKey(key.Ip, key.Port, tag))))
            {
                result = ActiveAdmissionResult.RejectedDuplicateActive;
                return null;
            }
            IpCounters? ip = null;
            _ipCounters.TryGetValue(key.Ip, out ip);
            if (_activeCount >= _options.MaxSessions || (ip is not null && ip.Active >= _options.MaxSessionsPerIp))
            {
                result = ActiveAdmissionResult.RejectedActiveLimit;
                return null;
            }
            ip ??= GetOrAddIpCountersLocked(key.Ip);
            var sessionRemote = new IPEndPoint(remoteEndPoint.Address, remoteEndPoint.Port);
            var transport = new StreamCoreSessionDatagramTransport(
                sessionRemote,
                _options.InboundQueueMaxDatagrams,
                _options.InboundQueueMaxBytes,
                (datagram, ct) => _sendDatagramAsync(sessionRemote, datagram, ct),
                _options.OutboundQueueMaxDatagrams,
                _options.OutboundQueueMaxBytes,
                _counters,
                _sendBatchDatagrams);
            var cts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownToken);
            var session = new ActiveSession(key, context, transport, sessionRemote, cts, nowMs);
            _active.Add(key, session);
            if (session.Tag != 0) _activeTags.Add(new SessionTagKey(key.Ip, key.Port, session.Tag), session);
            _activeCount++;
            ip.Active++;
            if (_activeCount > _peakActive) _peakActive = _activeCount;
            result = ActiveAdmissionResult.Admitted;
            return session;
        }
    }

    private async ValueTask<bool> TrySendHandshakeResponseAsync(IPEndPoint remoteEndPoint, ReadOnlyMemory<byte> response, CancellationToken cancellationToken)
    {
        try
        {
            await _sendDatagramAsync(remoteEndPoint, response, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _counters.HandshakeResponseFailures);
            return false;
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException or IOException)
        {
            Interlocked.Increment(ref _counters.HandshakeResponseFailures);
            return false;
        }
    }

    private static bool IsValidAcceptedContext(in StreamCorePacketInfo info, in StreamCoreSessionContext context, in StreamCoreHandshakeDecision decision)
    {
        if (context.SessionId.IsZero || context.SessionId != info.SessionId) return false;
        if (context.LocalRole is not (StreamCoreRole.Initiator or StreamCoreRole.Responder)) return false;
        if (decision.AcceptedContext is { } announced && announced != context) return false;
        return true;
    }

    private void StartHandler(ActiveSession session)
    {
        if (Volatile.Read(ref session.CleanedUp) != 0) return;
        Task task;
        try
        {
            task = Task.Run(() => RunSessionHandlerAsync(session));
        }
        catch (Exception)
        {
            CompleteSession(session, SessionOutcome.Cancelled);
            return;
        }
        lock (_gate) { session.HandlerTask = task; }
    }

    private async Task RunSessionHandlerAsync(ActiveSession session)
    {
        SessionOutcome outcome = SessionOutcome.Completed;
        try
        {
            Task? handlerTask = _handler(session.Transport, session.Context, session.RemoteEndPoint, session.Cts.Token);
            if (handlerTask is null) throw new InvalidOperationException("Session handler returned a null task.");
            await handlerTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (session.Cts.IsCancellationRequested)
        {
            outcome = SessionOutcome.Cancelled;
        }
        catch (Exception)
        {
            outcome = SessionOutcome.Faulted;
        }
        CompleteSession(session, outcome);
    }

    private void CompleteSession(ActiveSession session, SessionOutcome outcome)
    {
        if (Interlocked.Exchange(ref session.CleanedUp, 1) != 0) return;
        lock (_gate)
        {
            if (_active.TryGetValue(session.Key, out ActiveSession? current) && ReferenceEquals(current, session))
            {
                _active.Remove(session.Key);
                if (session.Tag != 0) _activeTags.Remove(new SessionTagKey(session.Key.Ip, session.Key.Port, session.Tag));
                _activeCount--;
                ReleaseIpActiveLocked(session.Key.Ip);
            }
        }
        switch (outcome)
        {
            case SessionOutcome.Completed:
                Interlocked.Increment(ref _counters.SessionsCompleted);
                break;
            case SessionOutcome.Faulted:
                Interlocked.Increment(ref _counters.SessionsFaulted);
                break;
            case SessionOutcome.Cancelled:
                Interlocked.Increment(ref _counters.SessionsCancelled);
                break;
        }
        session.Transport.Close();
        try { session.Cts.Cancel(); } catch (ObjectDisposedException) { }
        session.Cts.Dispose();
        lock (_gate) { SignalDrainIfIdleLocked(); }
    }

    private void CleanupUnstartedSession(ActiveSession session)
    {
        if (Interlocked.Exchange(ref session.CleanedUp, 1) != 0) return;
        lock (_gate)
        {
            if (_active.TryGetValue(session.Key, out ActiveSession? current) && ReferenceEquals(current, session))
            {
                _active.Remove(session.Key);
                if (session.Tag != 0) _activeTags.Remove(new SessionTagKey(session.Key.Ip, session.Key.Port, session.Tag));
                _activeCount--;
                ReleaseIpActiveLocked(session.Key.Ip);
            }
        }
        session.Transport.Close();
        try { session.Cts.Cancel(); } catch (ObjectDisposedException) { }
        session.Cts.Dispose();
        lock (_gate) { SignalDrainIfIdleLocked(); }
    }

    internal void SweepExpired(long nowMs)
    {
        lock (_gate) { PruneExpiredLocked(nowMs); }
    }

    /// <summary>Stops admitting datagrams/sessions and clears pending reservations. Active sessions are drained separately.</summary>
    internal void BeginShutdown()
    {
        lock (_gate)
        {
            if (Interlocked.Exchange(ref _stopping, 1) != 0) return;
            _pending.Clear();
            _pendingCount = 0;
            if (_ipCounters.Count > 0)
            {
                List<IpKey>? remove = null;
                foreach (KeyValuePair<IpKey, IpCounters> pair in _ipCounters)
                {
                    pair.Value.Pending = 0;
                    if (pair.Value.Active == 0) (remove ??= new()).Add(pair.Key);
                }
                if (remove is not null) foreach (IpKey ip in remove) _ipCounters.Remove(ip);
            }
        }
    }

    internal async Task WaitForDrainAsync(TimeSpan timeout)
    {
        TaskCompletionSource completion;
        lock (_gate)
        {
            if (_activeCount == 0) return;
            completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _drainTcs = completion;
        }
        try
        {
            await completion.Task.WaitAsync(timeout).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_drainTcs, completion)) _drainTcs = null;
            }
        }
    }

    /// <summary>Force-removes every remaining active session and closes its transport; returns how many were forced.</summary>
    internal int AbortAllSessions()
    {
        List<ActiveSession> sessions = new();
        lock (_gate)
        {
            Interlocked.Exchange(ref _stopping, 1);
            foreach (ActiveSession session in _active.Values) sessions.Add(session);
            _active.Clear();
            _activeTags.Clear();
            _ipCounters.Clear();
            _activeCount = 0;
            _pending.Clear();
            _pendingCount = 0;
            _drainTcs?.TrySetResult();
            _drainTcs = null;
        }
        int forced = 0;
        foreach (ActiveSession session in sessions)
        {
            if (Interlocked.Exchange(ref session.CleanedUp, 1) != 0) continue;
            forced++;
            Interlocked.Increment(ref _counters.SessionsForcedClosed);
            session.Transport.Close();
            try { session.Cts.Cancel(); } catch (ObjectDisposedException) { }
            // Do not dispose the linked CTS here: the abandoned callback may still read its token.
        }
        return forced;
    }

    private void SignalDrainIfIdleLocked()
    {
        if (_activeCount == 0 && _drainTcs is not null)
        {
            _drainTcs.TrySetResult();
            _drainTcs = null;
        }
    }

    private int PruneExpiredLocked(long nowMs)
    {
        if (_pending.Count == 0) return 0;
        List<SessionKey>? expired = null;
        foreach (KeyValuePair<SessionKey, PendingRecord> pair in _pending)
        {
            if (pair.Value.ExpiresAtMs <= nowMs) (expired ??= new()).Add(pair.Key);
        }
        if (expired is null) return 0;
        int removed = 0;
        foreach (SessionKey key in expired)
        {
            if (_pending.TryGetValue(key, out PendingRecord? record))
            {
                RemovePendingLocked(key, record);
                removed++;
            }
        }
        if (removed > 0) Interlocked.Add(ref _counters.PendingExpirations, removed);
        return removed;
    }

    private void RemovePendingLocked(in SessionKey key, PendingRecord expected)
    {
        if (!_pending.TryGetValue(key, out PendingRecord? current) || !ReferenceEquals(current, expected)) return;
        _pending.Remove(key);
        _pendingCount--;
        if (_ipCounters.TryGetValue(key.Ip, out IpCounters? ip))
        {
            if (ip.Pending > 0) ip.Pending--;
            if (ip.Active == 0 && ip.Pending == 0) _ipCounters.Remove(key.Ip);
        }
    }

    private void ReleaseIpActiveLocked(in IpKey ipKey)
    {
        if (_ipCounters.TryGetValue(ipKey, out IpCounters? ip))
        {
            if (ip.Active > 0) ip.Active--;
            if (ip.Active == 0 && ip.Pending == 0) _ipCounters.Remove(ipKey);
        }
    }

    private bool IsIpPendingAtLimitLocked(in IpKey ipKey)
        => _ipCounters.TryGetValue(ipKey, out IpCounters? ip) && ip.Pending >= _options.MaxPendingPerIp;

    private IpCounters GetOrAddIpCountersLocked(in IpKey ipKey)
    {
        if (!_ipCounters.TryGetValue(ipKey, out IpCounters? ip))
        {
            ip = new IpCounters();
            _ipCounters.Add(ipKey, ip);
        }
        return ip;
    }

    private static bool IsHandshakeKind(StreamCorePacketKind kind)
        => kind is StreamCorePacketKind.Hello or StreamCorePacketKind.Retry or StreamCorePacketKind.Accept;

    private void CountMalformed(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < StreamCoreWire.HeaderBytes)
        {
            Interlocked.Increment(ref _counters.DroppedTooShort);
            return;
        }
        if (datagram[0] != (byte)'T' || datagram[1] != (byte)'S')
        {
            Interlocked.Increment(ref _counters.DroppedBadMagic);
            return;
        }
        if (datagram[2] != StreamCoreWire.Version)
        {
            Interlocked.Increment(ref _counters.DroppedBadVersion);
            return;
        }
        byte kind = datagram[3];
        if (kind is not ((byte)StreamCorePacketKind.Data or (byte)StreamCorePacketKind.Parity or (byte)StreamCorePacketKind.Report
            or (byte)StreamCorePacketKind.RepairData or (byte)StreamCorePacketKind.End or (byte)StreamCorePacketKind.KeepAlive
            or (byte)StreamCorePacketKind.Hello or (byte)StreamCorePacketKind.Retry or (byte)StreamCorePacketKind.Accept))
        {
            Interlocked.Increment(ref _counters.DroppedBadKind);
            return;
        }
        if (datagram[20] > 1)
        {
            Interlocked.Increment(ref _counters.DroppedBadDirection);
            return;
        }
        ushort payloadLength = BinaryPrimitives.ReadUInt16LittleEndian(datagram.Slice(22, 2));
        if (payloadLength != datagram.Length - StreamCoreWire.HeaderBytes)
        {
            Interlocked.Increment(ref _counters.DroppedBadLength);
            return;
        }
        Interlocked.Increment(ref _counters.DroppedMalformed);
    }

    internal StreamCoreUdpServerStats GetStats()
    {
        int active;
        int pending;
        int peakActive;
        int peakPending;
        List<StreamCoreSessionDatagramTransport> transports = new();
        lock (_gate)
        {
            active = _activeCount;
            pending = _pendingCount;
            peakActive = _peakActive;
            peakPending = _peakPending;
            foreach (ActiveSession session in _active.Values) transports.Add(session.Transport);
        }
        int queuedDatagrams = 0;
        long queuedBytes = 0;
        int outboundQueuedDatagrams = 0;
        long outboundQueuedBytes = 0;
        foreach (StreamCoreSessionDatagramTransport transport in transports)
        {
            queuedDatagrams += transport.QueuedDatagrams;
            queuedBytes += transport.QueuedBytes;
            outboundQueuedDatagrams += transport.OutboundQueuedDatagrams;
            outboundQueuedBytes += transport.OutboundQueuedBytes;
        }
        StreamCoreUdpCounters c = _counters;
        return new StreamCoreUdpServerStats
        {
            RxDatagrams = Interlocked.Read(ref c.RxDatagrams),
            RxBytes = Interlocked.Read(ref c.RxBytes),
            TxDatagrams = Interlocked.Read(ref c.TxDatagrams),
            TxBytes = Interlocked.Read(ref c.TxBytes),
            TxFailures = Interlocked.Read(ref c.TxFailures),
            ReceiveSocketErrors = Interlocked.Read(ref c.ReceiveSocketErrors),
            ActiveSessions = active,
            PendingSessions = pending,
            PeakActiveSessions = peakActive,
            PeakPendingSessions = peakPending,
            QueuedDatagrams = queuedDatagrams,
            QueuedBytes = queuedBytes,
            OutboundQueuedDatagrams = outboundQueuedDatagrams,
            OutboundQueuedBytes = outboundQueuedBytes,
            OutboundBackpressureEvents = Interlocked.Read(ref c.OutboundBackpressureEvents),
            OutboundDiscardedClosedDatagrams = Interlocked.Read(ref c.OutboundDiscardedClosedDatagrams),
            OutboundDiscardedClosedBytes = Interlocked.Read(ref c.OutboundDiscardedClosedBytes),
            OutboundRejectedCanceledDatagrams = Interlocked.Read(ref c.OutboundRejectedCanceledDatagrams),
            SessionsAccepted = Interlocked.Read(ref c.SessionsAccepted),
            SessionsCompleted = Interlocked.Read(ref c.SessionsCompleted),
            SessionsFaulted = Interlocked.Read(ref c.SessionsFaulted),
            SessionsCancelled = Interlocked.Read(ref c.SessionsCancelled),
            SessionsForcedClosed = Interlocked.Read(ref c.SessionsForcedClosed),
            PendingExpirations = Interlocked.Read(ref c.PendingExpirations),
            HandshakeRetryResponses = Interlocked.Read(ref c.HandshakeRetryResponses),
            HandshakeAcceptResponses = Interlocked.Read(ref c.HandshakeAcceptResponses),
            HandshakeAcceptRetransmits = Interlocked.Read(ref c.HandshakeAcceptRetransmits),
            HandshakeResponseFailures = Interlocked.Read(ref c.HandshakeResponseFailures),
            HandshakeProtocolViolations = Interlocked.Read(ref c.HandshakeProtocolViolations),
            HandshakeProcessorErrors = Interlocked.Read(ref c.HandshakeProcessorErrors),
            DroppedTooShort = Interlocked.Read(ref c.DroppedTooShort),
            DroppedBadMagic = Interlocked.Read(ref c.DroppedBadMagic),
            DroppedBadVersion = Interlocked.Read(ref c.DroppedBadVersion),
            DroppedBadKind = Interlocked.Read(ref c.DroppedBadKind),
            DroppedBadDirection = Interlocked.Read(ref c.DroppedBadDirection),
            DroppedBadLength = Interlocked.Read(ref c.DroppedBadLength),
            DroppedMalformed = Interlocked.Read(ref c.DroppedMalformed),
            DroppedForeignSession = Interlocked.Read(ref c.DroppedForeignSession),
            DroppedWrongDirection = Interlocked.Read(ref c.DroppedWrongDirection),
            DroppedDuplicateSession = Interlocked.Read(ref c.DroppedDuplicateSession),
            DroppedActiveLimit = Interlocked.Read(ref c.DroppedActiveLimit),
            DroppedPendingLimit = Interlocked.Read(ref c.DroppedPendingLimit),
            DroppedPendingExpired = Interlocked.Read(ref c.DroppedPendingExpired),
            DroppedHandshake = Interlocked.Read(ref c.DroppedHandshake),
            DroppedHandshakeRejected = Interlocked.Read(ref c.DroppedHandshakeRejected),
            DroppedQueueFullPackets = Interlocked.Read(ref c.DroppedQueueFullPackets),
            DroppedQueueFullBytes = Interlocked.Read(ref c.DroppedQueueFullBytes),
            DroppedClosed = Interlocked.Read(ref c.DroppedClosed),
            UdpRecvmmsgCalls = Interlocked.Read(ref c.UdpRecvmmsgCalls),
            UdpSendmmsgCalls = Interlocked.Read(ref c.UdpSendmmsgCalls),
            UdpGsoSendmsgCalls = Interlocked.Read(ref c.UdpGsoSendmsgCalls),
            UdpGroDatagrams = Interlocked.Read(ref c.UdpGroDatagrams),
            UdpTruncatedDatagrams = Interlocked.Read(ref c.UdpTruncatedDatagrams),
            UdpOffloadFallbacks = Interlocked.Read(ref c.UdpOffloadFallbacks),
        };
    }
}
