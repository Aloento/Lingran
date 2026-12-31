using System.Collections.Concurrent;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Auth;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Server-side QUIC-UDP-FEC/1 admission, loss sampling and datagram dispatch.</summary>
public sealed partial class QuicStreamSessionServer
{
    internal readonly record struct UdpFecFlowDiagnostics(
        long PlainSent, long TailEncoded, long DataSymbolsSent, long RepairSymbolsSent,
        long PlainDelivered, long DirectDelivered, long RecoveredDelivered, long DuplicateDrops, long MalformedDrops,
        long BlockEncoded = 0, long BlocksClosed = 0, long BlockParitySymbolsSent = 0, long MaxParitySentInBlock = 0,
        long BlocksCompleted = 0, long BlocksDecoded = 0, long BlocksExpired = 0, long BlocksFailed = 0,
        long CapacityDrops = 0, long MemoryDrops = 0, long RetainedBytes = 0, long DataSymbolsReceived = 0,
        long ParitySymbolsReceived = 0, long DecodeFailures = 0, long BlockConflicts = 0,
        long ForeignFlowTagDrops = 0, long UnsupportedBlockDrops = 0, long TombstonesExpired = 0,
        long OutOfWindowDrops = 0, int ActiveBlocks = 0);

    /// <summary>Test-only hook to seed the connection loss estimate of a live UDP-FEC flow sender.</summary>
    internal bool ObserveUdpFecLossForTesting(uint flowTag, int lost, int total)
    {
        foreach (ConnectionState state in _connections.Keys)
        {
            if (state.UdpFlows.TryGetValue(flowTag, out UdpAssociation? association) && association.FecSender is not null)
            {
                association.FecSender.ObserveLossBlock(lost, total);
                return true;
            }
        }
        return false;
    }

    /// <summary>Test-only snapshot of one live UDP-FEC association's tail counters.</summary>
    internal UdpFecFlowDiagnostics? GetUdpFecDiagnosticsForTesting(uint flowTag)
    {
        foreach (ConnectionState state in _connections.Keys)
        {
            if (!state.UdpFlows.TryGetValue(flowTag, out UdpAssociation? association) || association.FecSender is null || association.FecReceiver is null)
                continue;
            UdpFecSender sender = association.FecSender;
            UdpFecReceiver receiver = association.FecReceiver;
            return new UdpFecFlowDiagnostics(
                sender.PlainSent, sender.TailEncoded, sender.DataSymbolsSent, sender.RepairSymbolsSent,
                receiver.PlainDelivered, receiver.DirectDelivered, receiver.RecoveredDelivered,
                receiver.DuplicateDrops, receiver.MalformedDrops,
                sender.BlockEncoded, sender.BlocksClosed, sender.BlockParitySymbolsSent, sender.MaxParitySentInBlock,
                receiver.BlocksCompleted, receiver.BlocksDecoded, receiver.BlocksExpired, receiver.BlocksFailed,
                receiver.CapacityDrops, receiver.MemoryDrops, receiver.RetainedBytes, receiver.DataSymbolsReceived,
                receiver.ParitySymbolsReceived, receiver.DecodeFailures, receiver.BlockConflicts,
                receiver.ForeignFlowTagDrops, receiver.UnsupportedBlockDrops, receiver.TombstonesExpired,
                receiver.OutOfWindowDrops, receiver.ActiveBlockCount);
        }
        return null;
    }

    internal int GetUdpFecQuarantineCountForTesting()
    {
        int count = 0;
        foreach (ConnectionState state in _connections.Keys)
        {
            lock (state.UdpFecTagGate) count += state.UdpFecQuarantine.Count;
        }
        return count;
    }

    internal void SetUdpFecQuarantineForTesting(uint flowTag, long expiry)
    {
        foreach (ConnectionState state in _connections.Keys)
        {
            lock (state.UdpFecTagGate) state.UdpFecQuarantine[flowTag] = expiry;
        }
    }

    internal void SweepUdpFecQuarantineForTesting(long nowMs)
    {
        foreach (ConnectionState state in _connections.Keys)
        {
            lock (state.UdpFecTagGate) QuicUdpFecSupport.PruneUdpFecQuarantine(state.UdpFecQuarantine, nowMs);
        }
    }

    internal void SetUdpFecQuarantineClockForTesting(long? nowMs)
    {
        long value = nowMs ?? long.MinValue;
        foreach (ConnectionState state in _connections.Keys)
            Volatile.Write(ref state.UdpFecQuarantineClockOverrideMs, value);
    }

    private static long GetUdpFecQuarantineNowMs(ConnectionState state)
    {
        long value = Volatile.Read(ref state.UdpFecQuarantineClockOverrideMs);
        return value == long.MinValue ? Environment.TickCount64 : value;
    }

    /// <summary>Test-only override of the monotonic clock used by UDP-FEC receivers on every tracked connection.</summary>
    internal void SetUdpFecReceiverClockForTesting(long? nowMs)
    {
        long value = nowMs ?? long.MinValue;
        foreach (ConnectionState state in _connections.Keys)
            Volatile.Write(ref state.UdpFecReceiverClockOverrideMs, value);
    }

    private static long GetUdpFecReceiverNowMs(ConnectionState state)
    {
        long value = Volatile.Read(ref state.UdpFecReceiverClockOverrideMs);
        return value == long.MinValue ? Environment.TickCount64 : value;
    }

    internal bool TryReserveUdpFecTagForTesting(uint flowTag)
    {
        foreach (ConnectionState state in _connections.Keys)
            return TryReserveUdpFecTag(state, flowTag);
        return false;
    }

    internal void CancelUdpFecTagReservationForTesting(uint flowTag)
    {
        foreach (ConnectionState state in _connections.Keys)
        {
            lock (state.UdpFecTagGate) state.UdpFecPendingTags.Remove(flowTag);
        }
    }

    private bool TryReserveUdpFecTag(ConnectionState state, uint flowTag)
    {
        long now = GetUdpFecQuarantineNowMs(state);
        lock (state.UdpFecTagGate)
        {
            QuicUdpFecSupport.PruneUdpFecQuarantine(state.UdpFecQuarantine, now);
            if (state.UdpFecPendingTags.Contains(flowTag) || state.UdpFlows.ContainsKey(flowTag)) return false;
            if (state.UdpFecQuarantine.ContainsKey(flowTag)) return false;
            if (state.UdpFecQuarantine.Count >= QuicUdpFecSupport.MaxUdpFecQuarantineEntries) return false;
            state.UdpFecPendingTags.Add(flowTag);
            return true;
        }
    }

    private void ReleaseUdpFecTagReservation(ConnectionState state, uint flowTag, bool quarantine)
    {
        lock (state.UdpFecTagGate)
        {
            state.UdpFecPendingTags.Remove(flowTag);
            if (quarantine)
            {
                long now = GetUdpFecQuarantineNowMs(state);
                QuicUdpFecSupport.PruneUdpFecQuarantine(state.UdpFecQuarantine, now);
                state.UdpFecQuarantine[flowTag] = now + UdpFecProtocol.GetFlowTagQuarantineMs(QuicUdpFecSupport.GetSrtMs(state.Connection));
            }
        }
    }

    private static void CompleteUdpFecTagReservation(ConnectionState state, uint flowTag)
    {
        lock (state.UdpFecTagGate) state.UdpFecPendingTags.Remove(flowTag);
    }

    private static void RecordUdpFecTagClosed(ConnectionState state, uint flowTag)
    {
        lock (state.UdpFecTagGate)
        {
            long now = GetUdpFecQuarantineNowMs(state);
            QuicUdpFecSupport.PruneUdpFecQuarantine(state.UdpFecQuarantine, now);
            state.UdpFecQuarantine[flowTag] = now + UdpFecProtocol.GetFlowTagQuarantineMs(QuicUdpFecSupport.GetSrtMs(state.Connection));
        }
    }

    private static void CloseUdpAssociation(ConnectionState state, uint flowId, UdpAssociation association, bool udpFec)
    {
        Volatile.Write(ref association.Closed, 1);
        if (udpFec)
        {
            long now = GetUdpFecQuarantineNowMs(state);
            lock (state.UdpFecTagGate)
            {
                if (state.UdpFlows.TryGetValue(flowId, out UdpAssociation? current) && ReferenceEquals(current, association))
                {
                    state.UdpFlows.TryRemove(flowId, out _);
                    state.UdpFecQuarantine[flowId] = now + UdpFecProtocol.GetFlowTagQuarantineMs(QuicUdpFecSupport.GetSrtMs(state.Connection));
                }
                QuicUdpFecSupport.PruneUdpFecQuarantine(state.UdpFecQuarantine, now);
            }
        }
        else
        {
            state.UdpFlows.TryRemove(flowId, out _);
        }
        association.Pending.CompleteAndDrain();
        association.FecReceiver?.Dispose();
    }

    private async Task<long> ServeUdpFecConnectionAsync(ConnectionState state)
    {
        MsQuicConnection connection = state.Connection;
        if (!connection.IsDatagramSendEnabled
            || connection.MaxDatagramSendSize - UdpFecProtocol.CodedHeaderLength < QuicFecProtocol.MinHelloSymbolBytes)
        {
            Interlocked.Increment(ref _deniedConnections);
            state.SetCloseCode(QuicStreamProtocol.ProtocolViolationCloseCode);
            return QuicStreamProtocol.ProtocolViolationCloseCode;
        }
        connection.SetDatagramReceiveHandler(datagram => HandleUdpFecDatagram(state, datagram));
        Task statsPump = PumpUdpFecStatsAsync(state);
        state.FlowTasks.TryAdd(statsPump, 0);
        _ = statsPump.ContinueWith(
            static (completed, tasks) => ((ConcurrentDictionary<Task, byte>)tasks!).TryRemove(completed, out _),
            state.FlowTasks,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

        using (var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token))
        {
            admissionCts.CancelAfter(_options.AuthenticationTimeout);
            try
            {
                MsQuicStream admission = await connection.AcceptInboundStreamAsync(admissionCts.Token).ConfigureAwait(false);
                state.AdmissionStream = admission;
                if (admission.Id != QuicStreamProtocol.AdmissionStreamId || admission.Type != MsQuicStreamType.Bidirectional)
                {
                    Interlocked.Increment(ref _deniedConnections);
                    return QuicStreamProtocol.ProtocolViolationCloseCode;
                }
                string token = await MsQuicHostProtocol.ReadAdmissionRequestAsync(admission, admissionCts.Token).ConfigureAwait(false);

                bool authenticated;
                try
                {
                    BearerTokenAuthenticationResult authentication = await _options.Authenticator!.AuthenticateAsync(token, admissionCts.Token).ConfigureAwait(false);
                    authenticated = authentication.Succeeded;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception)
                {
                    authenticated = false;
                }
                if (!authenticated)
                {
                    Interlocked.Increment(ref _deniedConnections);
                    Interlocked.Increment(ref _authenticationRejections);
                    await TryWriteAdmissionAsync(admission, MsQuicHostProtocol.Rejected, admissionCts.Token).ConfigureAwait(false);
                    return QuicStreamProtocol.AuthenticationRejectedCloseCode;
                }

                byte[] helloBytes = new byte[QuicFecProtocol.HelloLength];
                await ReadExactlyFecAsync(admission, helloBytes, admissionCts.Token).ConfigureAwait(false);
                byte[] eofProbe = new byte[1];
                if (await admission.ReadAsync(eofProbe, admissionCts.Token).ConfigureAwait(false) != 0)
                {
                    Interlocked.Increment(ref _deniedConnections);
                    return QuicStreamProtocol.ProtocolViolationCloseCode;
                }

                if (!FecCapabilities.TryDecode(helloBytes, out FecCapabilities clientHello, out _))
                {
                    // Malformed capability records are protocol failures and never receive a capability reply.
                    Interlocked.Increment(ref _deniedConnections);
                    return QuicStreamProtocol.ProtocolViolationCloseCode;
                }
                bool helloValid = clientHello.Flags == FecCapabilityFlags.UdpFec;
                FecCapabilities serverCapabilities = _options.UdpFec.ToCapabilities();
                FecCapabilities negotiated = default;
                bool negotiatedOk = helloValid
                    && FecCapabilities.TryNegotiate(clientHello, serverCapabilities, out negotiated, out _)
                    && negotiated.SupportsUdp && !negotiated.SupportsTcp;
                if (!negotiatedOk)
                {
                    byte[] mismatch = [QuicFecProtocol.AdmissionCapabilityMismatch];
                    await WriteFecAdmissionReplyAsync(admission, mismatch, admissionCts.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref _deniedConnections);
                    state.SetCloseCode(QuicStreamProtocol.ProtocolViolationCloseCode);
                    return QuicStreamProtocol.ProtocolViolationCloseCode;
                }

                byte[] reply = new byte[1 + QuicFecProtocol.HelloLength];
                reply[0] = MsQuicHostProtocol.Accepted;
                if (!negotiated.TryEncode(reply.AsSpan(1), out _))
                {
                    Interlocked.Increment(ref _deniedConnections);
                    return QuicStreamProtocol.ProtocolViolationCloseCode;
                }
                await admission.WriteAsync(reply, completeWrites: true, admissionCts.Token).ConfigureAwait(false);
                state.UdpFecNegotiated = negotiated;
                state.UdpFecReceiveCredit = new FecReceiveCredit(_options.UdpFec.ConnectionWindowBytes);
                Volatile.Write(ref state.UdpFecProfile, 1);
                Interlocked.Increment(ref _acceptedConnections);
                Volatile.Write(ref state.Admitted, 1);
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                Interlocked.Increment(ref _deniedConnections);
                return QuicStreamProtocol.ServerShutdownCloseCode;
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                Interlocked.Increment(ref _deniedConnections);
                return state.CloseCode != 0 ? state.CloseCode : QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _deniedConnections);
                Interlocked.Increment(ref _authenticationTimeouts);
                return QuicStreamProtocol.AuthenticationRejectedCloseCode;
            }
            catch (MsQuicHostProtocolException)
            {
                Interlocked.Increment(ref _deniedConnections);
                return QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            catch (MsQuicException)
            {
                Interlocked.Increment(ref _deniedConnections);
                return _cts.IsCancellationRequested ? QuicStreamProtocol.ServerShutdownCloseCode : QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _deniedConnections);
                return _cts.IsCancellationRequested ? QuicStreamProtocol.ServerShutdownCloseCode : QuicStreamProtocol.ProtocolViolationCloseCode;
            }
        }

        while (!state.Cts.IsCancellationRequested)
        {
            MsQuicStream stream;
            try
            {
                stream = await connection.AcceptInboundStreamAsync(state.Cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (MsQuicException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            if (stream.Type != MsQuicStreamType.Bidirectional)
            {
                TryAbortStream(stream, QuicStreamProtocol.ProtocolViolationCloseCode);
                _ = DisposeStreamQuietlyAsync(stream);
                continue;
            }
            Task flowTask = HandleFlowGuardedAsync(state, stream);
            state.FlowTasks.TryAdd(flowTask, 0);
            _ = flowTask.ContinueWith(
                static (completed, tasks) => ((ConcurrentDictionary<Task, byte>)tasks!).TryRemove(completed, out _),
                state.FlowTasks,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        Task[] flows = state.FlowTasks.Keys.ToArray();
        if (flows.Length > 0)
        {
            try { await Task.WhenAll(flows).WaitAsync(_options.CleanupTimeout).ConfigureAwait(false); }
            catch (Exception) { }
        }
        if (state.AdmissionStream is not null)
        {
            try { await state.AdmissionStream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (_cts.IsCancellationRequested) return QuicStreamProtocol.ServerShutdownCloseCode;
        return state.CloseCode != 0 ? state.CloseCode : 0;
    }

    private void HandleUdpFecDatagram(ConnectionState state, ReadOnlySpan<byte> datagram)
    {
        if (Volatile.Read(ref state.Admitted) == 0)
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            return;
        }
        if (!UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out _, out _))
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            return;
        }
        if (!state.UdpFlows.TryGetValue(header.FlowTag, out UdpAssociation? association))
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            return;
        }
        if (association.FecReceiver is null || Volatile.Read(ref association.Closed) != 0)
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            return;
        }
        association.FecReceiver.OnDatagram(datagram, GetUdpFecReceiverNowMs(state));
    }

    private async Task PumpUdpFecStatsAsync(ConnectionState state)
    {
        MsQuicConnection connection = state.Connection;
        long lastSent;
        long lastLost;
        try
        {
            MsQuicConnectionStatistics initial = connection.GetStatistics();
            lastSent = initial.PacketsSent;
            lastLost = initial.PacketsLost;
        }
        catch (Exception)
        {
            return;
        }
        long lastSampleMs = Environment.TickCount64;
        try
        {
            while (!state.Cts.IsCancellationRequested)
            {
                await Task.Delay(5, state.Cts.Token).ConfigureAwait(false);
                long nowMs = Environment.TickCount64;
                long receiverNowMs = GetUdpFecReceiverNowMs(state);
                long quarantineNowMs = GetUdpFecQuarantineNowMs(state);
                lock (state.UdpFecTagGate) QuicUdpFecSupport.PruneUdpFecQuarantine(state.UdpFecQuarantine, quarantineNowMs);
                foreach (UdpAssociation association in state.UdpFlows.Values)
                {
                    if (Volatile.Read(ref association.Closed) != 0) continue;
                    try { association.FecReceiver?.Tick(receiverNowMs); } catch (Exception) { }
                    try
                    {
                        association.FecSender?.Tick(nowMs, (first, second) =>
                        {
                            if (!connection.TrySendDatagram(first, second))
                                Interlocked.Increment(ref _datagramPoolFullDropped);
                        });
                    }
                    catch (Exception) { }
                }
                if (nowMs - lastSampleMs < 250) continue;
                lastSampleMs = nowMs;
                long sent;
                long lost;
                int srt;
                try
                {
                    MsQuicConnectionStatistics statistics = connection.GetStatistics();
                    sent = statistics.PacketsSent;
                    lost = statistics.PacketsLost;
                    srt = (int)Math.Clamp(Math.Round(statistics.SmoothedRoundTripTime.TotalMilliseconds), 0, 65535);
                }
                catch (Exception)
                {
                    return;
                }
                long deltaSent = sent - lastSent;
                long deltaLost = lost - lastLost;
                lastSent = sent;
                lastLost = lost;
                if (deltaSent <= 0) continue;
                int total = deltaSent > int.MaxValue ? int.MaxValue : (int)deltaSent;
                int lostSample = deltaLost <= 0 ? 0 : deltaLost >= deltaSent ? total : (int)deltaLost;
                foreach (UdpAssociation association in state.UdpFlows.Values)
                    association.ObserveUdpFecStats(lostSample, total, srt);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }
}
