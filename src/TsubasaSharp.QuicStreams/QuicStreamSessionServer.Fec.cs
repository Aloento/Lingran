using System.Buffers;
using System.Collections.Concurrent;
using System.Net.Sockets;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Server-side QUIC-FEC/1 admission, DATAGRAM pump and TCP CDRL flow relay.</summary>
public sealed partial class QuicStreamSessionServer
{
    private TaskCompletionSource? _fecFlowOpenResponseHoldForTesting;

    internal void PauseFecFlowOpenResponseForTesting()
    {
        Interlocked.Exchange(ref _fecFlowOpenResponseHoldForTesting, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
    }

    internal void ResumeFecFlowOpenResponseForTesting()
    {
        TaskCompletionSource? hold = Interlocked.Exchange(ref _fecFlowOpenResponseHoldForTesting, null);
        hold?.TrySetResult();
    }

    internal readonly record struct FecReceiveDiagnostics(
        long CreditUsed, long BlockRetainedBytes, long QueuedReservedBytes, int FlowCount, int FlowsWithQueuedBytes);

    /// <summary>Captures runtime FEC/1 sender and receiver counters for all currently live TCP FEC flows.</summary>
    public IReadOnlyList<QuicFecFlowStatistics> GetFecFlowStatisticsSnapshots()
    {
        List<QuicFecFlowStatistics> snapshots = [];
        foreach (ConnectionState state in _connections.Keys)
        {
            foreach (QuicFecFlowConnection flow in state.FecFlows.Values)
            {
                try
                {
                    snapshots.Add(flow.GetStatistics());
                }
                catch (Exception)
                {
                    // A flow racing with teardown is omitted from this point-in-time snapshot.
                }
            }
        }
        return snapshots;
    }

    internal IReadOnlyList<string> GetFecFlowDiagnosticSnapshots()
    {
        List<string> snapshots = [];
        foreach (ConnectionState state in _connections.Keys)
        {
            foreach (QuicFecFlowConnection flow in state.FecFlows.Values)
            {
                try { snapshots.Add(flow.GetDiagnosticState()); }
                catch (Exception) { }
            }
        }
        return snapshots;
    }

    /// <summary>Test-only snapshot of receive memory accounted across live FEC connections.</summary>
    internal FecReceiveDiagnostics GetFecReceiveDiagnostics()
    {
        long creditUsed = 0;
        long blockRetained = 0;
        long queued = 0;
        int flows = 0;
        int flowsWithQueued = 0;
        foreach (ConnectionState state in _connections.Keys)
        {
            FecReceiveCredit? ledger = state.FecReceiveCredit;
            if (ledger is not null) creditUsed += ledger.UsedBytes;
            foreach (QuicFecFlowConnection flow in state.FecFlows.Values)
            {
                flows++;
                blockRetained += flow.RetainedReceiveBytes;
                long flowQueued = flow.QueuedReceiveReservedBytes;
                queued += flowQueued;
                if (flowQueued > 0) flowsWithQueued++;
            }
        }
        return new FecReceiveDiagnostics(creditUsed, blockRetained, queued, flows, flowsWithQueued);
    }

    private async Task<long> ServeFecConnectionAsync(ConnectionState state)
    {
        MsQuicConnection connection = state.Connection;
        if (!connection.IsDatagramSendEnabled
            || connection.MaxDatagramSendSize - QuicFecProtocol.DatagramHeaderLength < QuicFecProtocol.MinHelloSymbolBytes)
        {
            // Fail closed before reading any admission bearer or hello when the peer omitted
            // RFC 9221 DATAGRAM transport parameters or cannot fit a minimum FEC symbol.
            Interlocked.Increment(ref _deniedConnections);
            state.SetCloseCode(QuicStreamProtocol.ProtocolViolationCloseCode);
            return QuicStreamProtocol.ProtocolViolationCloseCode;
        }
        Task datagramPump = PumpFecDatagramsAsync(state);
        state.FlowTasks.TryAdd(datagramPump, 0);
        _ = datagramPump.ContinueWith(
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

                // Authenticate the bearer before reading or interpreting any FEC extension bytes.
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

                bool helloValid = FecCapabilities.TryDecode(helloBytes, out FecCapabilities clientHello, out _);
                FecCapabilities serverCapabilities = _options.Fec.ToCapabilities();
                FecCapabilities negotiated = default;
                bool negotiatedOk = helloValid
                    && FecCapabilities.TryNegotiate(clientHello, serverCapabilities, out negotiated, out _)
                    && negotiated.SupportsTcp;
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
                state.FecNegotiated = negotiated;
                state.FecSendCredit = new QuicFecSendCredit(_options.Fec.ConnectionWindowBytes);
                state.FecReceiveCredit = new FecReceiveCredit(_options.Fec.ConnectionWindowBytes);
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
            Task flowTask = HandleFecFlowGuardedAsync(state, stream);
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

    private static async ValueTask ReadExactlyFecAsync(MsQuicStream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new MsQuicHostProtocolException("The QUIC stream ended before the QUIC-FEC/1 admission exchange was complete.");
            offset += read;
        }
    }

    private async ValueTask WriteFecAdmissionReplyAsync(MsQuicStream stream, ReadOnlyMemory<byte> reply, CancellationToken cancellationToken)
    {
        try
        {
            await stream.WriteAsync(reply, completeWrites: true, cancellationToken).ConfigureAwait(false);
            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    private async Task PumpFecDatagramsAsync(ConnectionState state)
    {
        MsQuicConnection connection = state.Connection;
        try
        {
            while (!state.Cts.IsCancellationRequested)
            {
                byte[] datagram = await connection.ReceiveDatagramAsync(state.Cts.Token).ConfigureAwait(false);
                if (Volatile.Read(ref state.Admitted) == 0) continue;
                if (!FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _)) continue;
                if (header.Mode != FecDatagramMode.Tcp) continue;
                if (state.FecFlows.TryGetValue(header.FlowId, out QuicFecFlowConnection? flow))
                    flow.OnDatagram(datagram, Environment.TickCount64);
            }
        }
        catch (Exception)
        {
        }
    }

    private async Task HandleFecFlowGuardedAsync(ConnectionState state, MsQuicStream stream)
    {
        try
        {
            await HandleFecFlowAsync(state, stream).ConfigureAwait(false);
        }
        catch (Exception)
        {
            TryAbortStream(stream, QuicStreamProtocol.ExitIoErrorCode);
        }
        finally
        {
            try
            {
                await stream.DisposeAsync().AsTask()
                    .WaitAsync(TimeSpan.FromMilliseconds(Math.Max(100, _options.CleanupTimeout.TotalMilliseconds)))
                    .ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
    }

    private async Task HandleFecFlowAsync(ConnectionState state, MsQuicStream stream)
    {
        using var flowCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token);
        ITcpExitConnection? exitConnection = null;
        QuicFecFlowConnection? fecFlow = null;
        uint flowId = 0;
        bool flowSlot = false;
        long failureCode = 0;
        try
        {
            FlowOpen? open = await ReadFlowOpenAsync(state, stream, flowCts.Token).ConfigureAwait(false);
            if (open is null) return;
            if (open.Value.Udp is not null)
            {
                Interlocked.Increment(ref _refusedFlows);
                await SendStatusAsync(stream, TcpExitStatus.InvalidRequest, flowCts.Token).ConfigureAwait(false);
                return;
            }
            TcpExitRequest request = open.Value.Tcp!;
            if (stream.Id < 0 || stream.Id > uint.MaxValue)
            {
                await SendStatusAsync(stream, TcpExitStatus.InvalidRequest, flowCts.Token).ConfigureAwait(false);
                return;
            }
            flowId = (uint)stream.Id;
            if (!TryEnterFlowSlot(state))
            {
                Interlocked.Increment(ref _refusedFlows);
                await SendStatusAsync(stream, TcpExitStatus.LimitExceeded, flowCts.Token).ConfigureAwait(false);
                return;
            }
            flowSlot = true;

            bool allowed;
            try
            {
                allowed = await _options.Authorizer.AuthorizeAsync(
                    new TcpExitAuthorizationContext(flowId, request), flowCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                allowed = false;
            }
            if (!allowed)
            {
                await SendStatusAsync(stream, TcpExitStatus.Denied, flowCts.Token).ConfigureAwait(false);
                return;
            }

            TcpExitStatus status = TcpExitStatus.ConnectFailed;
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(flowCts.Token);
                connectCts.CancelAfter(_options.ConnectTimeout);
                exitConnection = await _options.Connector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
                status = exitConnection is null ? TcpExitStatus.ConnectFailed : TcpExitStatus.Success;
            }
            catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                status = TcpExitStatus.Timeout;
            }
            catch (SocketException exception)
            {
                status = MapSocketFailure(exception.SocketErrorCode);
            }
            catch (Exception)
            {
                status = TcpExitStatus.ConnectFailed;
            }
            if (status != TcpExitStatus.Success || exitConnection is null)
            {
                if (exitConnection is not null)
                {
                    try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    exitConnection = null;
                }
                await SendStatusAsync(stream, status, flowCts.Token).ConfigureAwait(false);
                return;
            }
            FecCapabilities negotiated = state.FecNegotiated;
            int maxSymbol = Math.Min(_options.Fec.MaxSymbolBytes, negotiated.MaxSymbolBytes);
            int symbolBytes = Math.Min(maxSymbol, state.Connection.MaxDatagramSendSize - QuicFecProtocol.DatagramHeaderLength);
            if (!state.Connection.IsDatagramSendEnabled || symbolBytes < QuicFecProtocol.MinHelloSymbolBytes)
            {
                failureCode = QuicStreamProtocol.ExitIoErrorCode;
                Interlocked.Increment(ref _exitIoErrors);
                return;
            }
            Interlocked.Increment(ref _acceptedFlows);
            int srtMs = (int)Math.Clamp(Math.Round(state.Connection.GetStatistics().SmoothedRoundTripTime.TotalMilliseconds), 0d, 65535d);
            // Register the flow before the exit-status acknowledgement can let the client send
            // DATA datagrams for it. Pumps stay deferred until that status has been written so
            // the stream still begins with the TcpExit response bytes. On any failure below the
            // finally block removes and disposes the registered flow.
            fecFlow = new QuicFecFlowConnection(
                state.Connection, stream, flowId, _options.Fec, negotiated, symbolBytes, srtMs, flowCts.Token, state.FecSendCredit, state.FecReceiveCredit, startPumps: false);
            if (!state.FecFlows.TryAdd(flowId, fecFlow))
            {
                failureCode = QuicStreamProtocol.ExitIoErrorCode;
                Interlocked.Increment(ref _exitIoErrors);
                return;
            }
            try
            {
                await stream.WriteAsync(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), completeWrites: false, flowCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
            {
                return;
            }
            catch (MsQuicException)
            {
                failureCode = QuicStreamProtocol.ExitIoErrorCode;
                Interlocked.Increment(ref _exitIoErrors);
                return;
            }
            catch (Exception)
            {
                failureCode = QuicStreamProtocol.ExitIoErrorCode;
                Interlocked.Increment(ref _exitIoErrors);
                return;
            }

            TaskCompletionSource? openResponseHold = Volatile.Read(ref _fecFlowOpenResponseHoldForTesting);
            if (openResponseHold is not null)
            {
                try
                {
                    await openResponseHold.Task.WaitAsync(flowCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
                {
                    return;
                }
            }
            fecFlow.StartPumps();
            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(flowCts.Token);
            var failure = new FlowFailure();
            Task toExit = PumpFecToExitAsync(fecFlow, exitConnection, relayCts, failure);
            Task toClient = PumpExitToFecAsync(exitConnection, fecFlow, relayCts, failure);
            await Task.WhenAll(toExit, toClient).ConfigureAwait(false);
            if (failure.Code != 0)
            {
                failureCode = failure.Code;
                Interlocked.Increment(ref _exitIoErrors);
            }
            else if (!flowCts.IsCancellationRequested)
            {
                if (!await fecFlow.TryCompleteGracefullyAsync(flowCts.Token).ConfigureAwait(false))
                {
                    failureCode = QuicStreamProtocol.ExitIoErrorCode;
                    Interlocked.Increment(ref _exitIoErrors);
                }
            }
        }
        catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
        {
        }
        catch (MsQuicException)
        {
            failureCode = QuicStreamProtocol.ExitIoErrorCode;
            Interlocked.Increment(ref _exitIoErrors);
        }
        catch (Exception)
        {
            failureCode = QuicStreamProtocol.ExitIoErrorCode;
            Interlocked.Increment(ref _exitIoErrors);
        }
        finally
        {
            if (fecFlow is not null)
            {
                state.FecFlows.TryRemove(flowId, out _);
                if (failureCode != 0) await fecFlow.AbortAsync((uint)failureCode).ConfigureAwait(false);
                try { await fecFlow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (failureCode != 0) TryAbortStream(stream, failureCode);
            if (exitConnection is not null)
            {
                try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (flowSlot)
            {
                Interlocked.Decrement(ref _activeFlows);
                Interlocked.Increment(ref _completedFlows);
                Interlocked.Decrement(ref state.LiveFlows);
            }
        }
    }

    private async Task PumpFecToExitAsync(QuicFecFlowConnection flow, ITcpExitConnection connection, CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await flow.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                if (read == 0)
                {
                    try
                    {
                        await connection.CompleteWritesAsync(relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (Exception)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    }
                    return;
                }
                int offset = 0;
                while (offset < read)
                {
                    int written;
                    try
                    {
                        written = await connection.WriteAsync(buffer.AsMemory(offset, read - offset), relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                    if (written <= 0)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                    offset += written;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task PumpExitToFecAsync(ITcpExitConnection connection, QuicFecFlowConnection flow, CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await connection.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                if (read == 0)
                {
                    try
                    {
                        await flow.CompleteSendingAsync(relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (Exception)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    }
                    return;
                }
                if (read < 0)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                try
                {
                    await flow.SendAsync(buffer.AsMemory(0, read), relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
