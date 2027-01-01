using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.StreamCore.Security;

namespace Lingran.TlsTcp;

/// <summary>
/// One explicit T1 client exit binding for a configured node. It opens one real TCP connection, performs a
/// TLS 1.3 handshake (ALPN ts1-tls-tcp/1, strict certificate validation through the injected stream factory)
/// and TS1Q admission inside TLS, then multiplexes TCP exit flows over that single session with
/// <see cref="TlsTcpMuxConnection"/>. StartAsync establishes the session (and readiness) before the local entry
/// is started; a failed handshake/admission leaves the carrier Faulted and a failed connection Unavailable.
/// It never falls back to QUIC, plaintext, TLS 1.2 or DIRECT, and carries no UDP exit.
/// </summary>
public sealed class TlsTcpExitSession : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint
{
    private readonly string _nodeId;
    private readonly Uri _endpoint;
    private readonly string _serverName;
    private readonly Ts1Credential _credential;
    private readonly TlsTcpClientOptions _options;
    private readonly X509Certificate2[] _trustRoots;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private TlsTcpMuxConnection? _mux;
    private TcpClient? _client;
    private Stream? _stream;
    private IPEndPoint? _connectedRemoteEndPoint;
    private int _state = (int)ClientRuntimeState.Idle;
    private int _started;
    private int _disposed;
    private int _closing;

    public TlsTcpExitSession(string nodeId, Uri endpoint, string serverName, Ts1Credential credential, TlsTcpClientOptions options)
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
        // Own a private clone per session: this session disposes its roots, while options.TrustRoots is caller-owned
        // and shared by later failover/recovery attempts. Disposing the shared handles broke every later TLS handshake.
        _trustRoots = options.TrustRoots.Select(static root => X509CertificateLoader.LoadCertificate(root.RawData)).ToArray();
        _lifetimeToken = _lifetimeCts.Token;
    }

    public string NodeId => _nodeId;
    public Uri Endpoint => _endpoint;
    public string ServerName => _serverName;
    public IPEndPoint? ConnectedRemoteEndPoint => Volatile.Read(ref _connectedRemoteEndPoint);
    public ClientCarrierKind CarrierKind => ClientCarrierKind.TlsTcp;
    public ClientRuntimeState State => (ClientRuntimeState)Volatile.Read(ref _state);

    /// <summary>Establishes the TCP, TLS 1.3 and TS1Q-admitted session. A single session carries all flows.</summary>
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The T1 session can only be started once.");
        StateSet(ClientRuntimeState.Connecting);
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            return;
        }
        string token;
        try { token = _credential.RevealToken(); }
        catch (ObjectDisposedException) { StateSet(ClientRuntimeState.Faulted); return; }
        IPAddress[] addresses;
        try
        {
            string host = _endpoint.DnsSafeHost;
            addresses = IPAddress.TryParse(host, out IPAddress? literal)
                ? [literal]
                : await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            StateSet(ClientRuntimeState.Closed);
            throw;
        }
        catch (Exception)
        {
            StateSet(ClientRuntimeState.Unavailable);
            return;
        }
        if (addresses.Length == 0) { StateSet(ClientRuntimeState.Unavailable); return; }
        Exception? lastFailure = null;
        bool securityFailure = false;
        foreach (IPAddress address in addresses)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                StateSet(ClientRuntimeState.Closed);
                cancellationToken.ThrowIfCancellationRequested();
            }
            TcpClient? client = null;
            Stream? raw = null;
            Stream? stream = null;
            try
            {
                client = new TcpClient(address.AddressFamily) { NoDelay = true };
                using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, cancellationToken))
                {
                    connectCts.CancelAfter(_options.ConnectTimeout);
                    await client.ConnectAsync(new IPEndPoint(address, _endpoint.Port), connectCts.Token).ConfigureAwait(false);
                }
                raw = client.GetStream();
                using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, cancellationToken))
                {
                    handshakeCts.CancelAfter(_options.HandshakeTimeout);
                    stream = await _options.StreamFactory.AuthenticateAsClientAsync(raw,
                        new TlsTcpClientAuthenticationOptions
                        {
                            TargetHost = _serverName,
                            TrustRoots = _trustRoots,
                            TimeProvider = _options.TimeProvider,
                        }, handshakeCts.Token).ConfigureAwait(false);
                }
                using (var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, cancellationToken))
                {
                    admissionCts.CancelAfter(_options.AdmissionTimeout);
                    await StreamCoreTlsAdmission.ClientAdmitAsync(stream, token, admissionCts.Token).ConfigureAwait(false);
                }
                var muxOptions = new TlsTcpMuxOptions
                {
                    FlowReceiveWindowBytes = _options.FlowReceiveWindowBytes,
                    MaxConcurrentFlows = _options.MaxConcurrentFlows,
                    IdleTimeout = _options.IdleTimeout,
                    FlowOpenTimeout = _options.FlowOpenTimeout,
                };
                Stream ownedStream = stream;
                var mux = new TlsTcpMuxConnection(stream, true, muxOptions, null, OnMuxClosed, () => SafeDispose(ownedStream));
                _client = client;
                _stream = stream;
                _mux = mux;
                Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(address, _endpoint.Port));
                client = null;
                raw = null;
                stream = null;
                StateSet(ClientRuntimeState.Connected);
                mux.Start();
                return;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                StateSet(ClientRuntimeState.Closed);
                throw;
            }
            catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
            {
                StateSet(ClientRuntimeState.Closed);
                return;
            }
            catch (TlsTcpAuthenticationException exception)
            {
                lastFailure = exception;
                securityFailure = true;
                break;
            }
            catch (StreamCoreTlsException exception)
            {
                lastFailure = exception;
                securityFailure = true;
                break;
            }
            catch (Exception exception) when (exception is SocketException or IOException or TimeoutException or OperationCanceledException)
            {
                lastFailure = exception;
            }
            finally
            {
                if (stream is not null) SafeDispose(stream);
                else if (raw is not null) SafeDispose(raw);
                if (client is not null) { try { client.Dispose(); } catch (Exception) { } }
            }
        }
        if (securityFailure)
        {
            if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Faulted);
            return;
        }
        if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
        _ = lastFailure;
    }

    /// <summary>Opens one multiplexed TCP exit flow over the established T1 session.</summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 session is not connected.");
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 session credential is no longer valid.");
        }
        byte[] open;
        try { open = TcpExitProtocol.EncodeRequest(request); }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.", exception);
        }
        TlsTcpMuxConnection? mux = Volatile.Read(ref _mux);
        if (mux is null) throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 session has no established transport.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        try
        {
            TlsTcpMuxFlow flow = await mux.OpenClientFlowAsync(open, linked.Token).ConfigureAwait(false);
            return flow;
        }
        catch (TlsTcpOpenRejectedException exception)
        {
            throw MapExitStatus(exception.Status, exception);
        }
        catch (TimeoutException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The T1 exit timed out opening the TCP flow.", exception);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 session closed before the TCP flow was established.", exception);
        }
        catch (IOException exception)
        {
            if (mux.Completion.IsCompleted && Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 exit could not establish a TCP flow.", exception);
        }
    }

    private static EntryFlowDispatchException MapExitStatus(TcpExitStatus status, Exception? inner = null) => status switch
    {
        TcpExitStatus.Denied => new EntryFlowDispatchException(EntryFlowFailure.Denied, "The selected T1 exit denied this TCP destination.", inner),
        TcpExitStatus.ConnectionRefused => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 exit could not connect because the target refused the connection.", inner),
        TcpExitStatus.Timeout => new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The T1 exit timed out connecting to the TCP target.", inner),
        TcpExitStatus.ConnectFailed => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 exit could not connect to the TCP target.", inner),
        TcpExitStatus.LimitExceeded => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 exit cannot admit another TCP flow right now.", inner),
        TcpExitStatus.InvalidRequest => new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The T1 exit rejected this TCP destination as invalid.", inner),
        TcpExitStatus.Unavailable => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 exit is not available for this TCP flow.", inner),
        _ => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The T1 exit returned an unsupported status.", inner),
    };

    private void OnMuxClosed(Exception? exception)
    {
        if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0) return;
        if (State != ClientRuntimeState.Connected) return;
        StateSet(exception is TlsTcpProtocolException ? ClientRuntimeState.Faulted : ClientRuntimeState.Unavailable);
    }

    /// <summary>Closes the TLS/TCP session and fails all open flows; subsequent opens fail closed.</summary>
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0) return;
        Volatile.Write(ref _state, (int)ClientRuntimeState.Closed);
        Volatile.Write(ref _connectedRemoteEndPoint, null);
        try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
        TlsTcpMuxConnection? mux = Interlocked.Exchange(ref _mux, null);
        if (mux is not null) { try { await mux.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
        if (Interlocked.Exchange(ref _stream, null) is { } stream) SafeDispose(stream);
        if (Interlocked.Exchange(ref _client, null) is { } client) { try { client.Dispose(); } catch (Exception) { } }
    }

    /// <summary>Closes the session, cancels its lifetime and releases cloned trust-root handles. Idempotent.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await CloseAsync().ConfigureAwait(false);
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
        foreach (X509Certificate2 root in _trustRoots) { try { root.Dispose(); } catch (Exception) { } }
    }

    private static void SafeDispose(IDisposable disposable)
    {
        try { disposable.Dispose(); } catch (Exception) { }
    }

    private void StateSet(ClientRuntimeState state)
    {
        if (Volatile.Read(ref _closing) != 0 && state is not (ClientRuntimeState.Closed or ClientRuntimeState.Faulted)) return;
        Volatile.Write(ref _state, (int)state);
    }
}
