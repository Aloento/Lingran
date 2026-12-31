using System.Collections.Concurrent;
using System.Net;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.QuicFec;

namespace TsubasaSharp.QuicStreams;

/// <summary>Client-side QUIC-FEC/1 admission, DATAGRAM pump and TCP flow opening.</summary>
public sealed partial class QuicStreamExitSession
{
    private readonly ConcurrentDictionary<uint, QuicFecTcpFlow> _fecFlows = new();
    private FecCapabilities? _fecNegotiated;
    private QuicFecSendCredit? _fecSendCredit;
    private FecReceiveCredit? _fecReceiveCredit;
    private bool _fecProfile;
    private TaskCompletionSource? _fecFlowOpenAfterResponseHoldForTesting;

    internal void PauseFecFlowOpenAfterResponseForTesting()
    {
        Interlocked.Exchange(ref _fecFlowOpenAfterResponseHoldForTesting, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
    }

    internal void ResumeFecFlowOpenAfterResponseForTesting()
    {
        TaskCompletionSource? hold = Interlocked.Exchange(ref _fecFlowOpenAfterResponseHoldForTesting, null);
        hold?.TrySetResult();
    }

    internal long FecReceiveCreditUsed => _fecReceiveCredit?.UsedBytes ?? 0;

    /// <summary>Captures runtime FEC/1 sender and receiver counters for all currently live TCP FEC flows.</summary>
    public IReadOnlyList<QuicFecFlowStatistics> GetFecFlowStatisticsSnapshots()
    {
        List<QuicFecFlowStatistics> snapshots = [];
        foreach (QuicFecTcpFlow flow in _fecFlows.Values)
        {
            try
            {
                snapshots.Add(flow.Flow.GetStatistics());
            }
            catch (Exception)
            {
                // A flow racing with teardown is omitted from this point-in-time snapshot.
            }
        }
        return snapshots;
    }

    internal IReadOnlyList<string> GetFecFlowDiagnosticSnapshots()
    {
        List<string> snapshots = [];
        foreach (QuicFecTcpFlow flow in _fecFlows.Values)
        {
            try { snapshots.Add(flow.Flow.GetDiagnosticState()); }
            catch (Exception) { }
        }
        return snapshots;
    }

    private async ValueTask<FecCapabilities> AdmitFecAsync(MsQuicStream admission, string token, CancellationToken cancellationToken)
    {
        FecCapabilities client = _options.Fec.ToCapabilities();
        byte[] hello = new byte[QuicFecProtocol.HelloLength];
        if (!client.TryEncode(hello, out FecProtocolError encodeError))
            throw new SessionConnectException(ConnectFailureKind.Security, "The local FEC capabilities are invalid: " + encodeError + ".");
        await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, token, cancellationToken).ConfigureAwait(false);
        await admission.WriteAsync(hello, completeWrites: true, cancellationToken).ConfigureAwait(false);
        byte[] response = new byte[1];
        await ReadExactlyFecAsync(admission, response, cancellationToken).ConfigureAwait(false);
        if (response[0] == MsQuicHostProtocol.Rejected)
            throw new SessionConnectException(ConnectFailureKind.AuthenticationRejected, "The peer rejected the bearer credential; no session was admitted.");
        if (response[0] == QuicFecProtocol.AdmissionCapabilityMismatch)
            throw new SessionConnectException(ConnectFailureKind.Unavailable, "The peer admitted the bearer but has no common QUIC-FEC/1 capability.");
        if (response[0] != MsQuicHostProtocol.Accepted)
            throw new SessionConnectException(ConnectFailureKind.Security, "The peer returned an invalid QUIC-FEC/1 admission response.");
        byte[] serverHello = new byte[QuicFecProtocol.HelloLength];
        await ReadExactlyFecAsync(admission, serverHello, cancellationToken).ConfigureAwait(false);
        if (!FecCapabilities.TryDecode(serverHello, out FecCapabilities server, out FecProtocolError decodeError))
            throw new SessionConnectException(ConnectFailureKind.Security, "The peer returned an invalid QUIC-FEC/1 capability record: " + decodeError + ".");
        if (!FecCapabilities.TryNegotiate(client, server, out FecCapabilities negotiated, out FecProtocolError negotiateError) || negotiated != server || !negotiated.SupportsTcp)
            throw new SessionConnectException(ConnectFailureKind.Security, "The peer returned a QUIC-FEC/1 capability that is not the negotiated TCP profile: " + negotiateError + ".");
        return negotiated;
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

    private async Task PumpFecDatagramsAsync(MsQuicConnection connection, CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                byte[] datagram = await connection.ReceiveDatagramAsync(cancellationToken).ConfigureAwait(false);
                if (!FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _)) continue;
                if (header.Mode != FecDatagramMode.Tcp) continue;
                if (_fecFlows.TryGetValue(header.FlowId, out QuicFecTcpFlow? flow))
                    flow.OnDatagram(datagram, Environment.TickCount64);
            }
        }
        catch (Exception)
        {
        }
    }

    private async ValueTask<IEntryTcpFlow> OpenFecTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken)
    {
        MsQuicConnection connection = _connection!;
        byte[] open;
        try
        {
            open = TcpExitProtocol.EncodeRequest(request);
        }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.", exception);
        }
        MsQuicStream? stream = null;
        QuicFecTcpFlow? created = null;
        try
        {
            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, cancellationToken).ConfigureAwait(false);
            if (stream.Id < 0 || stream.Id > uint.MaxValue)
                throw new IOException("The QUIC-FEC/1 control stream id cannot be represented as a 32-bit flow id.");
            FecCapabilities negotiated = _fecNegotiated ?? throw new IOException("QUIC-FEC/1 was not negotiated on this session.");
            if (!connection.IsDatagramSendEnabled)
                throw new IOException("The peer did not negotiate RFC 9221 DATAGRAM support for QUIC-FEC/1.");
            int maxSymbol = Math.Min(_options.Fec.MaxSymbolBytes, negotiated.MaxSymbolBytes);
            int symbolBytes = Math.Min(maxSymbol, connection.MaxDatagramSendSize - QuicFecProtocol.DatagramHeaderLength);
            if (symbolBytes < QuicFecProtocol.MinHelloSymbolBytes)
                throw new IOException("The negotiated DATAGRAM send size is too small for QUIC-FEC/1 symbols.");
            int srtMs = (int)Math.Clamp(Math.Round(connection.GetStatistics().SmoothedRoundTripTime.TotalMilliseconds), 0d, 65535d);
            uint flowId = (uint)stream.Id;
            // Register the flow with deferred pumps before the peer can learn about it from
            // the open request. Server-first DATA datagrams are then retained by the receiver
            // instead of being dropped, while no pump can write the control stream before the
            // exit-status response has been read and validated.
            var connectionFlow = new QuicFecFlowConnection(
                connection, stream, flowId, _options.Fec, negotiated, symbolBytes, srtMs, _lifetimeCts.Token, _fecSendCredit, _fecReceiveCredit, startPumps: false);
            created = new QuicFecTcpFlow(connectionFlow, stream, flowId, id => _fecFlows.TryRemove(id, out _));
            if (!_fecFlows.TryAdd(flowId, created))
                throw new IOException("A QUIC-FEC/1 flow with the same stream id is already active.");
            await stream.WriteAsync(open, completeWrites: false, cancellationToken).ConfigureAwait(false);
            byte[] response = new byte[TcpExitProtocol.ResponseLength];
            int got = 0;
            while (got < response.Length)
            {
                int read = await stream.ReadAsync(response.AsMemory(got), cancellationToken).ConfigureAwait(false);
                if (read == 0) throw new IOException("The QUIC-FEC/1 exit ended the flow before confirming the TCP destination.");
                got += read;
            }
            TaskCompletionSource? afterResponseHold = Volatile.Read(ref _fecFlowOpenAfterResponseHoldForTesting);
            if (afterResponseHold is not null)
            {
                await afterResponseHold.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            if (!TcpExitProtocol.TryDecodeResponse(response, out TcpExitStatus status, out _))
                throw new IOException("The QUIC-FEC/1 exit returned a malformed TCP exit status header.");
            if (status != TcpExitStatus.Success)
            {
                if (created is not null)
                {
                    QuicFecTcpFlow failedFlow = created;
                    created = null;
                    stream = null;
                    try { await failedFlow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
                throw QuicStreamExitErrors.Map(status);
            }
            connectionFlow.StartPumps();
            stream = null;
            return created;
        }
        catch (EntryFlowDispatchException)
        {
            if (created is not null) await created.DisposeAsync().ConfigureAwait(false);
            else if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (created is not null) await created.DisposeAsync().ConfigureAwait(false);
            else if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw;
        }
        catch (MsQuicException exception) when (IsConnectionGone(exception))
        {
            if (created is not null) await created.DisposeAsync().ConfigureAwait(false);
            else if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ExitIoErrorCode).ConfigureAwait(false);
            if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-FEC/1 session closed before the TCP flow was established.", exception);
        }
        catch (MsQuicException exception)
        {
            if (created is not null) await created.DisposeAsync().ConfigureAwait(false);
            else if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw new IOException("The QUIC-FEC/1 flow was reset before the TCP exit confirmed the destination: " + exception.Message, exception);
        }
        catch (Exception)
        {
            if (created is not null) await created.DisposeAsync().ConfigureAwait(false);
            else if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw;
        }
    }
}
