using System.Net;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;

namespace Lingran.QuicStreams;

/// <summary>
/// Client session for the explicit opt-in HTTP/3 cover/anti-detection profile (platform HTTP/3 or
/// managed u2Look). It performs the existing cover handshake and maps authenticated HTTP/3 POSTs
/// to TcpExitProtocol flows. The QUIC-STREAM/1 MsQuic data plane and all FEC/UDP exit paths have
/// been removed; this class fails closed for UDP associations and never falls back to TCP.
/// </summary>
public sealed class QuicStreamExitSession : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IAsyncDisposable
{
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
    private Http3ExitClient? _http3;
    private LookHttp3ExitClient? _lookHttp3;
    private IPEndPoint? _connectedRemoteEndPoint;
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
        _trustRoots = options.TrustRoots.ToArray();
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
    public ClientRuntimeState State => (ClientRuntimeState)Volatile.Read(ref _state);

    /// <summary>Validates the options and establishes the HTTP/3 cover connection; no flows are opened here.</summary>
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The HTTP/3 exit session can only be started once.");
        StateSet(ClientRuntimeState.Connecting);
        try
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
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            StateSet(ClientRuntimeState.Closed);
            throw;
        }
    }

    /// <summary>Opens one authenticated HTTP/3 POST mapped to the existing TcpExitProtocol flow.</summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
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

    /// <summary>HTTP/3 exit is TCP only; UDP associations fail closed.</summary>
    public ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(QuicStreamExitSession));
        cancellationToken.ThrowIfCancellationRequested();
        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The HTTP/3 exit profile does not support UDP exit associations.");
    }

    /// <summary>Closes the HTTP/3 connection and releases admission state.</summary>
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0) return;
        try { _lifetimeCts.Cancel(); } catch (Exception) { }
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
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await CloseAsync().ConfigureAwait(false);
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    private void StateSet(ClientRuntimeState state)
    {
        if (Volatile.Read(ref _closing) != 0 && state != ClientRuntimeState.Closed) return;
        Volatile.Write(ref _state, (int)state);
    }
}
