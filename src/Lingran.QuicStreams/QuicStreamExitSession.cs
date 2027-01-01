using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.MsQuic;
using Lingran.MsQuic.Hosting;
using Lingran.Nodes;
using Lingran.QuicFec;

namespace Lingran.QuicStreams;

/// <summary>
/// One QUIC-STREAM/1 client session to a single exit node. It negotiates TLS 1.3 with the strict
/// caller-root validator, exchanges the existing TS1Q bearer admission on client bidirectional
/// stream 0 (exactly one attempt), then opens one reliable TCP exit flow per later
/// client-initiated bidirectional stream through <see cref="OpenTcpExitAsync"/>. When
/// <see cref="QuicStreamClientOptions.EnableDatagrams"/> is explicitly set and the peer negotiates
/// RFC 9221 DATAGRAM, it also opens optional UDP associations via <see cref="OpenUdpExitAsync"/>.
/// It advertises zero inbound streams, has no 0-RTT and has no polling path.
/// </summary>
public sealed partial class QuicStreamExitSession : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostDirectUdpExit
{
    private enum ConnectFailureKind
    {
        AlpnUnsupported,
        Unavailable,
        AuthenticationRejected,
        Security,
    }

    private sealed class SessionConnectException : Exception
    {
        internal SessionConnectException(ConnectFailureKind kind, string message, Exception? inner = null)
            : base(message, inner)
        {
            Kind = kind;
        }

        internal ConnectFailureKind Kind { get; }
    }

    private readonly string _nodeId;
    private readonly Uri _endpoint;
    private readonly string _serverName;
    private readonly Ts1Credential _credential;
    private readonly QuicStreamClientOptions _options;
    private readonly X509Certificate2[] _trustRoots;
    private int _state = (int)ClientRuntimeState.Idle;
    private int _started;
    private int _disposed;
    private int _closing;
    private MsQuicConnection? _connection;
    private BbrInflightGuard? _sendGuard;
    private long _udpTelemetryId;
    private MsQuicStream? _admissionStream;
    private Http3ExitClient? _http3;
    private LookHttp3ExitClient? _lookHttp3;
    private IPEndPoint? _connectedRemoteEndPoint;
    private readonly ConcurrentDictionary<uint, QuicStreamUdpFlow> _udpFlows = new();
    private readonly CancellationTokenSource _lifetimeCts = new();

    /// <summary>Creates a session for one node. No network I/O happens until <see cref="StartAsync"/>.</summary>
    public QuicStreamExitSession(string nodeId, Uri endpoint, string serverName, Ts1Credential credential, QuicStreamClientOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nodeId);
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentException.ThrowIfNullOrWhiteSpace(serverName);
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _nodeId = nodeId;
        _endpoint = endpoint;
        _serverName = serverName;
        _credential = credential;
        _options = options;
        _fecProfile = options.Fec.Enabled;
        _trustRoots = options.TrustRoots is null ? [] : options.TrustRoots.ToArray();
    }

    /// <inheritdoc />
    public string NodeId => _nodeId;

    /// <summary>The configured node endpoint; only its host and port are used.</summary>
    public Uri Endpoint => _endpoint;

    /// <summary>The TLS server name / SNI validated against the certificate.</summary>
    public string ServerName => _serverName;

    /// <inheritdoc />
    public IPEndPoint? ConnectedRemoteEndPoint => Volatile.Read(ref _connectedRemoteEndPoint);

    /// <inheritdoc />
    public ClientCarrierKind CarrierKind => ClientCarrierKind.QuicStream;

    /// <inheritdoc />
    public bool IsUdpEnabled => _options.Profile != QuicStreamProfile.Http3Exit && _options.EnableDatagrams && !_fecProfile;

    /// <inheritdoc />
    public ClientRuntimeState State => (ClientRuntimeState)Volatile.Read(ref _state);

    /// <summary>Captures this session's UDP DATAGRAM ingress and flow-queue counters.</summary>
    public QuicStreamClientStatistics Statistics => new()
    {
        DatagramsReceived = Interlocked.Read(ref _datagramReceived),
        DatagramIngressDropped = Interlocked.Read(ref _datagramIngressDropped),
        DatagramQueueDropped = Interlocked.Read(ref _datagramQueueDropped),
    };

    /// <summary>Captures one native statistics snapshot for the live connection, or an empty list.</summary>
    public IReadOnlyList<MsQuicConnectionStatisticsSnapshot> GetConnectionStatisticsSnapshots()
    {
        MsQuicConnection? connection = _connection;
        if (connection is null) return [];
        try
        {
            return [MsQuicConnectionStatisticsSnapshot.Capture(connection.GetStatistics(), 1)];
        }
        catch (Exception)
        {
            return [];
        }
    }

    /// <summary>Validates the options and establishes the connection, one admission attempt and no flows.</summary>
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The QUIC-STREAM/1 session can only be started once.");
        StateSet(ClientRuntimeState.Connecting);
        if (_options.Profile == QuicStreamProfile.Http3Exit)
        {
            if (_options.LookProfile == QuicStreamLookProfile.U2Look)
            {
                _lookHttp3 = new LookHttp3ExitClient(_endpoint, _serverName, _credential, _options, _trustRoots, StateSet);
                await _lookHttp3.StartAsync(cancellationToken).ConfigureAwait(false);
                if (State == ClientRuntimeState.Connected)
                    Volatile.Write(ref _connectedRemoteEndPoint, _lookHttp3.ConnectedRemoteEndPoint);
                return;
            }
            _http3 = new Http3ExitClient(_endpoint, _serverName, _credential, _options, _trustRoots, StateSet);
            await _http3.StartAsync(cancellationToken).ConfigureAwait(false);
            if (State == ClientRuntimeState.Connected)
                Volatile.Write(ref _connectedRemoteEndPoint, _http3.ConnectedRemoteEndPoint);
            return;
        }
        MsQuicHostRuntime.EnsureSupported();

        if (_trustRoots.Length == 0 || _trustRoots.Any(static root => root is null))
            throw new MsQuicHostBindingException(
                MsQuicHostBindingErrorCodes.TrustRootsInvalid,
                "At least one caller-supplied trust root certificate is required for the QUIC-STREAM/1 client.");
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            return;
        }

        string token;
        try
        {
            token = _credential.RevealToken();
        }
        catch (ObjectDisposedException)
        {
            StateSet(ClientRuntimeState.Faulted);
            return;
        }

        IPAddress[] addresses;
        try
        {
            addresses = await ResolveAddressesAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            StateSet(ClientRuntimeState.Closed);
            throw;
        }
        catch (Exception exception) when (exception is SocketException or ArgumentException)
        {
            StateSet(ClientRuntimeState.Unavailable);
            return;
        }
        if (addresses.Length == 0)
        {
            StateSet(ClientRuntimeState.Unavailable);
            return;
        }

        SessionConnectException? lastFailure = null;
        foreach (IPAddress address in addresses)
        {
            try
            {
                await ConnectAddressAsync(new IPEndPoint(address, _endpoint.Port), token, cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (SessionConnectException exception)
            {
                lastFailure = exception;
                if (exception.Kind == ConnectFailureKind.Security || exception.Kind == ConnectFailureKind.AuthenticationRejected)
                    break;
            }
        }

        if (lastFailure?.Kind is ConnectFailureKind.Security or ConnectFailureKind.AuthenticationRejected)
        {
            StateSet(ClientRuntimeState.Faulted);
        }
        else
        {
            StateSet(ClientRuntimeState.Unavailable);
        }
    }

    /// <summary>
    /// Opens one client-initiated bidirectional flow, writes the existing TcpExitProtocol open header,
    /// reads the 2-byte [1, TcpExitStatus] response and returns the raw relay flow only for Success.
    /// A non-Success status is mapped to the same dispatch failure as the TS1 TCP exit path.
    /// </summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_options.Profile == QuicStreamProfile.Http3Exit)
        {
            if (_options.LookProfile == QuicStreamLookProfile.U2Look)
            {
                LookHttp3ExitClient? look = _lookHttp3;
                if (look is null || State != ClientRuntimeState.Connected)
                {
                    if (State == ClientRuntimeState.Connected) StateSet(ClientRuntimeState.Unavailable);
                    throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit session is not connected.");
                }
                return await look.OpenTcpExitAsync(request, cancellationToken).ConfigureAwait(false);
            }
            Http3ExitClient? http3 = _http3;
            if (http3 is null || State != ClientRuntimeState.Connected)
            {
                if (State == ClientRuntimeState.Connected) StateSet(ClientRuntimeState.Unavailable);
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit session is not connected.");
            }
            return await http3.OpenTcpExitAsync(request, cancellationToken).ConfigureAwait(false);
        }
        MsQuicConnection? connection = _connection;
        if (connection is null || State != ClientRuntimeState.Connected)
        {
            if (State == ClientRuntimeState.Connected) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-STREAM/1 session is not connected.");
        }
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-STREAM/1 session credential is no longer valid.");
        }
        if (_fecProfile)
            return await OpenFecTcpExitAsync(request, cancellationToken).ConfigureAwait(false);
        if (_udpFecProfile)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-UDP-FEC/1 profile is UDP-only; TCP is unavailable.");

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
        try
        {
            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, cancellationToken).ConfigureAwait(false);
            await stream.WriteAsync(open, completeWrites: false, cancellationToken).ConfigureAwait(false);
            byte[] response = new byte[TcpExitProtocol.ResponseLength];
            int got = 0;
            while (got < response.Length)
            {
                int read = await stream.ReadAsync(response.AsMemory(got), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    throw new IOException("The QUIC-STREAM/1 exit ended the flow before confirming the TCP destination.");
                got += read;
            }
            if (!TcpExitProtocol.TryDecodeResponse(response, out TcpExitStatus status, out _))
                throw new IOException("The QUIC-STREAM/1 exit returned a malformed TCP exit status header.");
            if (status != TcpExitStatus.Success)
            {
                MsQuicStream failed = stream;
                stream = null;
                try { failed.CompleteWrites(); } catch (Exception) { }
                await DisposeFlowQuietlyAsync(failed).ConfigureAwait(false);
                throw QuicStreamExitErrors.Map(status);
            }
            var flow = new QuicStreamTcpFlow(stream, _sendGuard);
            stream = null;
            return flow;
        }
        catch (EntryFlowDispatchException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw;
        }
        catch (MsQuicException exception) when (IsConnectionGone(exception))
        {
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ExitIoErrorCode).ConfigureAwait(false);
            if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-STREAM/1 session closed before the TCP flow was established.", exception);
        }
        catch (MsQuicException exception)
        {
            // Peer RESET_STREAM (0x2003/0x2004/timeout or the peer's default code) surfaces as an IOException.
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw new IOException("The QUIC-STREAM/1 flow was reset before the TCP exit confirmed the destination: " + exception.Message, exception);
        }
        catch (Exception)
        {
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Opens one optional UDP association over a tagged reliable control stream
    /// (<c>0x02 | UdpExitProtocol.EncodeOpen</c>), reads the three-byte
    /// <see cref="UdpExitProtocol.EncodeStatus(UdpExitStatus)"/> response and returns the DATAGRAM
    /// flow only for Success. When DATAGRAM was not configured or not negotiated by the peer this
    /// fails closed as Unavailable before any control stream is created.
    /// </summary>
    public async ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_options.Profile == QuicStreamProfile.Http3Exit)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit profile does not support UDP exit associations.");
        MsQuicConnection? connection = _connection;
        if (connection is null || State != ClientRuntimeState.Connected)
        {
            if (State == ClientRuntimeState.Connected) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-STREAM/1 session is not connected.");
        }
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-STREAM/1 session credential is no longer valid.");
        }
        if (_fecProfile)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-FEC/1 profile does not support UDP associations.");
        if (!_options.EnableDatagrams)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "UDP datagrams are not enabled for this QUIC-STREAM/1 session.");
        if (_udpFecProfile)
        {
            if (!connection.IsDatagramSendEnabled
                || connection.MaxDatagramSendSize - UdpFecProtocol.CodedHeaderLength < QuicFecProtocol.MinHelloSymbolBytes)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-UDP-FEC/1 peer did not negotiate RFC 9221 DATAGRAM transport parameters with room for a minimum symbol.");
        }
        else if (!connection.IsDatagramSendEnabled || connection.MaxDatagramSendSize <= QuicStreamDatagramProtocol.DatagramHeaderLength)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-STREAM/1 peer did not negotiate RFC 9221 DATAGRAM support; UDP is unavailable.");
        }

        byte[] open;
        try
        {
            open = QuicStreamDatagramProtocol.EncodeControlOpen(request);
        }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination is not a supported numeric unicast endpoint.", exception);
        }

        MsQuicStream? stream = null;
        uint flowTag = 0;
        bool tagReserved = false;
        try
        {
            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, cancellationToken).ConfigureAwait(false);
            if (stream.Id < 0 || stream.Id > uint.MaxValue)
                throw new IOException("The QUIC-STREAM/1 control stream id cannot be represented as a 32-bit flow id.");
            uint streamId = (uint)stream.Id;
            uint flowId = streamId;
            if (_udpFecProfile)
            {
                flowId = streamId & UdpFecProtocol.MaxFlowTag;
                flowTag = flowId;
                if (!TryReserveUdpFecTag(flowTag))
                {
                    MsQuicStream collision = stream;
                    stream = null;
                    await AbortFlowAsync(collision, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
                    throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable,
                        "The QUIC-UDP-FEC/1 flow tag collides with an active or quarantined UDP association.");
                }
                tagReserved = true;
            }
            await stream.WriteAsync(open, completeWrites: false, cancellationToken).ConfigureAwait(false);
            byte[] response = new byte[UdpExitProtocol.StatusMessageLength];
            int got = 0;
            while (got < response.Length)
            {
                int read = await stream.ReadAsync(response.AsMemory(got), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    throw new IOException("The QUIC-STREAM/1 exit ended the flow before confirming the UDP destination.");
                got += read;
            }
            if (!UdpExitProtocol.TryDecodeServerMessage(response, out UdpExitServerMessage? message, out _)
                || message is not UdpExitServerMessage.StatusMessage statusMessage)
            {
                throw new IOException("The QUIC-STREAM/1 exit returned a malformed UDP exit status header.");
            }
            if (statusMessage.Status != UdpExitStatus.Success)
            {
                MsQuicStream failed = stream;
                stream = null;
                try { failed.CompleteWrites(); } catch (Exception) { }
                await DisposeFlowQuietlyAsync(failed).ConfigureAwait(false);
                throw QuicStreamExitErrors.MapUdp(statusMessage.Status);
            }
            int srtMs = _udpFecProfile ? QuicUdpFecSupport.GetSrtMs(connection) : 0;
            var flow = new QuicStreamUdpFlow(
                connection, stream, flowId, _options, _udpFlows, _lifetimeCts.Token,
                _udpFecProfile ? _options.UdpFec : null, srtMs,
                _udpFecProfile ? OnUdpFecPayloadQueued : null,
                _udpFecProfile ? _udpFecNegotiated!.Value : default,
                _udpFecProfile ? _udpFecReceiveCredit : null);
            stream = null;
            if (_udpFecProfile)
            {
                RegisterUdpFecFlow(flow);
                tagReserved = false;
            }
            else
            {
                _udpFlows[flow.FlowId] = flow;
            }
            _ = MonitorUdpControlAsync(flow);
            return flow;
        }
        catch (EntryFlowDispatchException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw;
        }
        catch (MsQuicException exception) when (IsConnectionGone(exception))
        {
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ExitIoErrorCode).ConfigureAwait(false);
            if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The QUIC-STREAM/1 session closed before the UDP association was established.", exception);
        }
        catch (MsQuicException exception)
        {
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw new IOException("The QUIC-STREAM/1 control stream was reset before the UDP exit confirmed the destination: " + exception.Message, exception);
        }
        catch (Exception)
        {
            if (stream is not null) await AbortFlowAsync(stream, QuicStreamProtocol.ClientAbortCode).ConfigureAwait(false);
            throw;
        }
        finally
        {
            if (tagReserved) ReleaseUdpFecTagReservation(flowTag, quarantine: true);
        }
    }

    private void OnUdpFecPayloadQueued(bool droppedOldest)
    {
        if (droppedOldest) Interlocked.Increment(ref _datagramQueueDropped);
        Interlocked.Increment(ref _datagramReceived);
    }

    private async Task MonitorUdpControlAsync(QuicStreamUdpFlow flow)
    {
        byte[] buffer = new byte[1];
        try
        {
            while (true)
            {
                int read = await flow.ControlStream.ReadAsync(buffer, flow.MonitorToken).ConfigureAwait(false);
                if (read == 0) break;
                // The control stream carries no application payload after the one status response.
                try { flow.ControlStream.Abort(MsQuicAbortDirection.Both, QuicStreamProtocol.FlowOpenMalformedCode); } catch (Exception) { }
                break;
            }
        }
        catch (Exception)
        {
        }
        finally
        {
            if (_udpFecProfile) CloseUdpFecFlow(flow);
            else flow.MarkClosed(removeFromRegistry: true);
        }
    }

    private void HandleDatagram(ReadOnlySpan<byte> datagram)
    {
        if (!QuicStreamDatagramProtocol.TryDecodeDatagram(datagram, out uint flowId, out int payloadOffset))
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ClientIngressDropped);
            return;
        }
        ReadOnlySpan<byte> payload = datagram[payloadOffset..];
        if (payload.Length > _options.UdpOptions.MaxDatagramPayloadBytes)
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ClientIngressDropped);
            return;
        }
        if (_udpFlows.TryGetValue(flowId, out QuicStreamUdpFlow? flow))
        {
            if (flow.OnDatagram(payload, out bool droppedOldest))
            {
                if (droppedOldest)
                {
                    Interlocked.Increment(ref _datagramQueueDropped);
                    Interlocked.Increment(ref UdpRuntimeCounters.ClientQueueDropped);
                }
                Interlocked.Increment(ref _datagramReceived);
                Interlocked.Increment(ref UdpRuntimeCounters.ClientIngressReceived);
            }
            else
            {
                Interlocked.Increment(ref _datagramIngressDropped);
                Interlocked.Increment(ref UdpRuntimeCounters.ClientIngressDropped);
            }
        }
        else
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ClientIngressDropped);
        }
    }

    private long _datagramReceived;
    private long _datagramIngressDropped;
    private long _datagramQueueDropped;

    internal long DatagramReceivedCount => Interlocked.Read(ref _datagramReceived);
    internal long DatagramIngressDroppedCount => Interlocked.Read(ref _datagramIngressDropped);
    internal long DatagramQueueDroppedCount => Interlocked.Read(ref _datagramQueueDropped);

    /// <summary>Closes the QUIC connection and releases admission state within ShutdownTimeout.</summary>
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0) return;
        try { _lifetimeCts.Cancel(); } catch (Exception) { }
        foreach (QuicFecTcpFlow fecFlow in _fecFlows.Values)
        {
            try { await fecFlow.AbortAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        _fecFlows.Clear();
        foreach (QuicStreamUdpFlow flow in _udpFlows.Values)
        {
            flow.MarkClosed();
            flow.CancelMonitor();
        }
        _udpFlows.Clear();
        MsQuicConnection? connection = Interlocked.Exchange(ref _connection, null);
        UdpRuntimeTelemetry.Unregister(Interlocked.Exchange(ref _udpTelemetryId, 0));
        MsQuicStream? admission = Interlocked.Exchange(ref _admissionStream, null);
        Http3ExitClient? http3 = _http3;
        _http3 = null;
        LookHttp3ExitClient? lookHttp3 = _lookHttp3;
        _lookHttp3 = null;
        Volatile.Write(ref _state, (int)ClientRuntimeState.Closed);
        Volatile.Write(ref _connectedRemoteEndPoint, null);
        if (http3 is not null)
        {
            try { await http3.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (lookHttp3 is not null)
        {
            try { await lookHttp3.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (admission is not null)
        {
            try { await admission.DisposeAsync().AsTask().WaitAsync(_options.ShutdownTimeout).ConfigureAwait(false); }
            catch (Exception) { }
        }
        if (connection is not null)
        {
            using var timeout = new CancellationTokenSource(_options.ShutdownTimeout);
            try { await connection.CloseAsync(0, timeout.Token).AsTask().WaitAsync(_options.ShutdownTimeout).ConfigureAwait(false); }
            catch (Exception) { }
            try { await connection.DisposeAsync().AsTask().WaitAsync(_options.ShutdownTimeout).ConfigureAwait(false); }
            catch (Exception) { }
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await CloseAsync().ConfigureAwait(false);
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    internal static MsQuicClientConnectionOptions CreateClientConnectionOptions(
        IPEndPoint remote,
        string serverName,
        QuicStreamClientOptions options,
        MsQuicStrictCertificateValidator validator)
        => CreateClientConnectionOptions(remote, serverName, options, validator, options.Fec.Enabled, options.UdpFec.Enabled);

    internal static MsQuicClientConnectionOptions CreateClientConnectionOptions(
        IPEndPoint remote,
        string serverName,
        QuicStreamClientOptions options,
        MsQuicStrictCertificateValidator validator,
        bool fecEnabled)
        => CreateClientConnectionOptions(remote, serverName, options, validator, fecEnabled, false);

    internal static MsQuicClientConnectionOptions CreateClientConnectionOptions(
        IPEndPoint remote,
        string serverName,
        QuicStreamClientOptions options,
        MsQuicStrictCertificateValidator validator,
        bool fecEnabled,
        bool udpFecEnabled)
    {
        return new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = remote,
            MaxInboundBidirectionalStreams = QuicStreamProtocol.ClientMaxInboundBidirectionalStreams,
            MaxInboundUnidirectionalStreams = QuicStreamProtocol.MaxInboundUnidirectionalStreams,
            EnableDatagrams = fecEnabled || udpFecEnabled || options.EnableDatagrams,
            ReceivedDatagramQueueCapacity = fecEnabled ? QuicFecProtocol.ReceiveQueueCapacity
                : udpFecEnabled ? UdpFecProtocol.ReceiveQueueCapacity : QuicStreamDatagramProtocol.ReceiveQueueCapacity,
            IdleTimeout = options.IdleTimeout,
            HandshakeTimeout = options.HandshakeTimeout,
            StreamReceiveWindowBytes = options.StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = options.StreamReceiveBufferBytes,
            ConnectionFlowControlWindowBytes = options.ConnectionFlowControlWindowBytes,
            CongestionControlAlgorithm = options.CongestionControlAlgorithm,
            DefaultStreamErrorCode = QuicStreamProtocol.ClientAbortCode,
            DefaultCloseErrorCode = 0,
            StreamDisposeTimeout = TimeSpan.FromMilliseconds(Math.Max(50, Math.Min(1000, options.ShutdownTimeout.TotalMilliseconds))),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = udpFecEnabled ? [UdpFecProtocol.Alpn]
                    : fecEnabled ? [QuicFecProtocol.Alpn] : [QuicStreamProtocol.Alpn],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };
    }

    private async ValueTask<IPAddress[]> ResolveAddressesAsync(CancellationToken cancellationToken)
    {
        string host = _endpoint.DnsSafeHost;
        if (IPAddress.TryParse(host, out IPAddress? literal)) return [literal];
        return await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask ConnectAddressAsync(IPEndPoint remote, string token, CancellationToken cancellationToken)
    {
        try
        {
            await ConnectAddressCoreAsync(remote, token, _options.Fec.Enabled, _options.UdpFec.Enabled, cancellationToken).ConfigureAwait(false);
        }
        catch (SessionConnectException exception) when (
            ((_options.Fec.Enabled && _options.Fec.AllowPlainFallback)
                || (_options.UdpFec.Enabled && _options.UdpFec.AllowPlainFallback))
            && exception.Kind == ConnectFailureKind.AlpnUnsupported)
        {
            // Explicit fallback only before any TLS/bearer exchange: the peer refused ts1-quic-fec/1
            // with no_application_protocol (0x178). Retry once with the unchanged QUIC-STREAM/1 profile.
            await ConnectAddressCoreAsync(remote, token, fecProfile: false, udpFecProfile: false, cancellationToken).ConfigureAwait(false);
        }
    }

    private async ValueTask ConnectAddressCoreAsync(IPEndPoint remote, string token, bool fecProfile, bool udpFecProfile, CancellationToken cancellationToken)
    {
        var validator = new MsQuicStrictCertificateValidator(_trustRoots, _serverName, _options.TimeProvider);
        MsQuicConnection? candidate = null;
        MsQuicStream? admission = null;
        try
        {
            MsQuicClientConnectionOptions clientOptions = CreateClientConnectionOptions(remote, _serverName, _options, validator, fecProfile, udpFecProfile);
            using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                handshake.CancelAfter(_options.HandshakeTimeout);
                try
                {
                    candidate = await MsQuicConnection.ConnectAsync(clientOptions, handshake.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException exception)
                {
                    throw new SessionConnectException(ConnectFailureKind.Unavailable, "The QUIC-STREAM/1 handshake timed out.", exception);
                }
                catch (MsQuicException exception) when (validator.Calls > 0 && validator.Accepted == 0)
                {
                    throw new SessionConnectException(ConnectFailureKind.Security, "The QUIC-STREAM/1 peer failed strict TLS 1.3 server certificate validation.", exception);
                }
                catch (MsQuicException exception) when (exception.Error == MsQuicError.HandshakeFailure
                    && validator.Calls == 0
                    && exception.TransportErrorCode == QuicStreamProtocol.NoApplicationProtocolTransportErrorCode)
                {
                    // The peer explicitly refused the only offered ALPN with TLS no_application_protocol
                    // (QUIC transport error 0x178) before any certificate or bearer was exchanged.
                    // Any other handshake failure (TLS alert, transport error, missing certificate) is
                    // not fallback-eligible.
                    throw new SessionConnectException(ConnectFailureKind.AlpnUnsupported, "The QUIC-STREAM/1 peer does not support the ts1-quic-stream/1 ALPN.", exception);
                }
                catch (MsQuicException exception)
                {
                    throw new SessionConnectException(ConnectFailureKind.Unavailable, "The QUIC-STREAM/1 connection failed: " + exception.Message, exception);
                }
            }
            string requiredAlpn = udpFecProfile ? UdpFecProtocol.AlpnText
                : fecProfile ? QuicFecProtocol.AlpnText : QuicStreamProtocol.AlpnText;
            if (!string.Equals(candidate.NegotiatedApplicationProtocol.ToString(), requiredAlpn, StringComparison.Ordinal))
                throw new SessionConnectException(ConnectFailureKind.Security, "The peer did not negotiate the required " + requiredAlpn + " ALPN.");
            if (candidate.RemoteCertificate is null || validator.Accepted == 0)
                throw new SessionConnectException(ConnectFailureKind.Security, "The QUIC-STREAM/1 peer did not satisfy strict TLS 1.3 server certificate authentication.");
            if (fecProfile
                && (!candidate.IsDatagramSendEnabled
                    || candidate.MaxDatagramSendSize - QuicFecProtocol.DatagramHeaderLength < QuicFecProtocol.MinHelloSymbolBytes))
            {
                // Fail closed before opening admission or sending the bearer/hello. QUIC-FEC/1
                // requires negotiated RFC 9221 DATAGRAM with room for at least one minimum symbol.
                throw new SessionConnectException(ConnectFailureKind.Unavailable,
                    "The QUIC-FEC/1 peer did not negotiate RFC 9221 DATAGRAM transport parameters with room for a minimum symbol.");
            }
            if (udpFecProfile
                && (!candidate.IsDatagramSendEnabled
                    || candidate.MaxDatagramSendSize - UdpFecProtocol.CodedHeaderLength < QuicFecProtocol.MinHelloSymbolBytes))
            {
                throw new SessionConnectException(ConnectFailureKind.Unavailable,
                    "The QUIC-UDP-FEC/1 peer did not negotiate RFC 9221 DATAGRAM transport parameters with room for a minimum symbol.");
            }

            FecCapabilities? fecNegotiated = null;
            FecCapabilities? udpFecNegotiated = null;
            using (var authTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                authTimeout.CancelAfter(_options.AuthenticationTimeout);
                CancellationToken authToken = authTimeout.Token;
                try
                {
                    admission = await candidate.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, authToken).ConfigureAwait(false);
                    if (admission.Id != QuicStreamProtocol.AdmissionStreamId || admission.Type != MsQuicStreamType.Bidirectional)
                        throw new SessionConnectException(ConnectFailureKind.Security, "The client admission stream was not bidirectional stream 0.");
                    if (fecProfile)
                    {
                        fecNegotiated = await AdmitFecAsync(admission, token, authToken).ConfigureAwait(false);
                    }
                    else if (udpFecProfile)
                    {
                        udpFecNegotiated = await AdmitUdpFecAsync(admission, token, authToken).ConfigureAwait(false);
                    }
                    else
                    {
                        await MsQuicHostProtocol.WriteAdmissionRequestAsync(admission, token, authToken).ConfigureAwait(false);
                        byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(admission, authToken).ConfigureAwait(false);
                        if (response == MsQuicHostProtocol.Rejected)
                            throw new SessionConnectException(ConnectFailureKind.AuthenticationRejected, "The QUIC-STREAM/1 peer rejected the bearer credential; no session was admitted.");
                        if (response != MsQuicHostProtocol.Accepted)
                            throw new SessionConnectException(ConnectFailureKind.Security, "The QUIC-STREAM/1 peer returned an invalid admission response.");
                        admission.CompleteWrites();
                    }
                }
                catch (SessionConnectException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException exception)
                {
                    throw new SessionConnectException(ConnectFailureKind.Unavailable, "The QUIC-STREAM/1 admission exchange timed out.", exception);
                }
                catch (MsQuicHostProtocolException exception)
                {
                    throw new SessionConnectException(ConnectFailureKind.Security, "The QUIC-STREAM/1 admission response was malformed.", exception);
                }
                catch (MsQuicException exception) when (IsConnectionGone(exception))
                {
                    throw new SessionConnectException(ClassifyCloseCode(exception), "The QUIC-STREAM/1 peer closed the connection during admission.", exception);
                }
                catch (MsQuicException exception)
                {
                    throw new SessionConnectException(ConnectFailureKind.Unavailable, "The QUIC-STREAM/1 admission exchange failed.", exception);
                }
            }

            _connection = candidate;
            if (!fecProfile && !udpFecProfile && _options.EffectiveBbrInflightGain is double gain)
            {
                _sendGuard = new BbrInflightGuard(candidate, gain,
                    QuicStreamProtocol.BbrInflightGuardMinimumBytes, QuicStreamProtocol.BbrInflightGuardMaximumBytes);
            }
            _udpTelemetryId = UdpRuntimeTelemetry.Register(candidate, "client");
            _admissionStream = admission;
            _fecProfile = fecProfile;
            _udpFecProfile = udpFecProfile;
            _fecNegotiated = fecNegotiated;
            _udpFecNegotiated = udpFecNegotiated;
            _fecSendCredit = fecProfile ? new QuicFecSendCredit(_options.Fec.ConnectionWindowBytes) : null;
            _fecReceiveCredit = fecProfile ? new FecReceiveCredit(_options.Fec.ConnectionWindowBytes) : null;
            _udpFecReceiveCredit = udpFecProfile ? new FecReceiveCredit(_options.UdpFec.ConnectionWindowBytes) : null;
            Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(remote.Address, remote.Port));
            candidate = null;
            admission = null;
            StateSet(ClientRuntimeState.Connected);
            MsQuicConnection connected = _connection;
            if (udpFecProfile)
            {
                connected.SetDatagramReceiveHandler(HandleUdpFecDatagram);
                _ = PumpUdpFecStatsAsync(connected, _lifetimeCts.Token);
            }
            else if (!fecProfile && _options.EnableDatagrams)
                connected.SetDatagramReceiveHandler(HandleDatagram);
            _ = ObserveConnectionClosedAsync(connected);
            if (fecProfile)
                _ = PumpFecDatagramsAsync(connected, _lifetimeCts.Token);
        }
        finally
        {
            if (admission is not null)
            {
                try { await admission.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
            }
            if (candidate is not null)
            {
                try { await candidate.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
            }
        }
    }

    private static ConnectFailureKind ClassifyCloseCode(MsQuicException exception) => exception.ApplicationErrorCode switch
    {
        QuicStreamProtocol.AuthenticationRejectedCloseCode => ConnectFailureKind.AuthenticationRejected,
        QuicStreamProtocol.ProtocolViolationCloseCode or QuicStreamProtocol.HandlerFailureCloseCode => ConnectFailureKind.Security,
        _ => ConnectFailureKind.Unavailable,
    };

    private async Task ObserveConnectionClosedAsync(MsQuicConnection connection)
    {
        try
        {
            MsQuicException reason = await connection.Closed.ConfigureAwait(false);
            if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0) return;
            ClientRuntimeState next = reason.Error switch
            {
                MsQuicError.ConnectionAborted when reason.ApplicationErrorCode is QuicStreamProtocol.CapacityExceededCloseCode or QuicStreamProtocol.ServerShutdownCloseCode => ClientRuntimeState.Unavailable,
                MsQuicError.ConnectionAborted => ClientRuntimeState.Faulted,
                MsQuicError.ConnectionIdle or MsQuicError.ConnectionTimeout or MsQuicError.HandshakeFailure => ClientRuntimeState.Unavailable,
                _ => ClientRuntimeState.Closed,
            };
            ClientRuntimeState current = State;
            if (current == ClientRuntimeState.Connected) StateSet(next);
        }
        catch (Exception)
        {
        }
    }

    private static bool IsConnectionGone(MsQuicException exception) =>
        exception.Error is MsQuicError.ConnectionAborted or MsQuicError.OperationAborted or MsQuicError.ConnectionIdle
            or MsQuicError.ConnectionTimeout or MsQuicError.HandshakeFailure or MsQuicError.InternalError
        && exception.Error != MsQuicError.StreamAborted;

    private static async ValueTask DisposeFlowQuietlyAsync(MsQuicStream stream)
    {
        try { await stream.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); }
        catch (Exception) { }
    }

    private static async ValueTask AbortFlowAsync(MsQuicStream stream, long errorCode)
    {
        try { stream.Abort(MsQuicAbortDirection.Both, errorCode); } catch (Exception) { }
        await DisposeFlowQuietlyAsync(stream).ConfigureAwait(false);
    }

    private void StateSet(ClientRuntimeState state)
    {
        if (Volatile.Read(ref _closing) != 0 && state != ClientRuntimeState.Closed) return;
        Volatile.Write(ref _state, (int)state);
    }
}
