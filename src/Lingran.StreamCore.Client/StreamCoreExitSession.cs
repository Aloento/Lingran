using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Collections.Concurrent;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.StreamCore.Security;

namespace Lingran.StreamCore.Client;

/// <summary>
/// One StreamCore client exit binding for a single configured node. StartAsync validates the node
/// credential and resolves the endpoint (no transport session exists until the first TCP exit flow);
/// OpenTcpExitAsync opens one fresh connected UDP socket and one independent StreamCore+TLS 1.3 session
/// per proxied TCP flow, performs StreamCore admission inside TLS, writes the existing TcpExitProtocol open
/// header, reads the two-byte [1, TcpExitStatus] response and returns the relay flow only for Success.
/// UDP associations use an authenticated StreamCore TLS and admission control session for setup and native,
/// unreliable LRUD datagrams with per-direction keys for payload, never a reliable ordered flow.
/// It never falls back to plaintext, TLS 1.2 or a different carrier.
/// </summary>
public sealed class StreamCoreExitSession : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostDirectTcpExitProbe, IClientHostDirectUdpExit, IClientHostDirectIcmpExit, IClientHostQualityTelemetry
{
    private readonly string _nodeId;
    private readonly Uri _endpoint;
    private readonly string _serverName;
    private readonly LingranCredential _credential;
    private readonly StreamCoreClientOptions _options;
    private readonly X509Certificate2[] _trustRoots;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private IPAddress[]? _addresses;
    private IPEndPoint? _connectedRemoteEndPoint;
    private int _state = (int)ClientRuntimeState.Idle;
    private int _started;
    private int _disposed;
    private int _closing;
    private readonly ConcurrentDictionary<StreamCoreTcpFlow, byte> _activeFlows = new();
    private readonly StreamCoreDatagramTelemetry _datagramTelemetry = new();
    private readonly object _nativeGate = new();
    private readonly Dictionary<StreamCoreNativeDatagramTransport, byte> _nativeTransports = new();
    private readonly object _icmpPoolGate = new();
    private readonly Dictionary<IPAddress, IcmpPoolEntry> _icmpPool = new();
    private readonly Dictionary<IPAddress, Task<StreamCoreNativeIcmpFlow>> _icmpOpens = new();
    private Timer? _icmpScavenger;
    private readonly object _shutdownGate = new();
    private Task? _shutdownTask;

    /// <summary>Creates a session for one node. No network I/O happens until <see cref="StartAsync"/>.</summary>
    public StreamCoreExitSession(string nodeId, Uri endpoint, string serverName, LingranCredential credential, StreamCoreClientOptions options)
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
        _trustRoots = [.. options.TrustRoots];
        _lifetimeToken = _lifetimeCts.Token;
    }

    /// <inheritdoc />
    public string NodeId => _nodeId;

    /// <summary>The configured node endpoint; only its host and port are used.</summary>
    public Uri Endpoint => _endpoint;

    /// <summary>The explicit TLS server name / SNI validated against the certificate.</summary>
    public string ServerName => _serverName;

    /// <inheritdoc />
    public IPEndPoint? ConnectedRemoteEndPoint => Volatile.Read(ref _connectedRemoteEndPoint);

    /// <inheritdoc />
    public ClientCarrierKind CarrierKind => ClientCarrierKind.StreamCore;

    /// <inheritdoc />
    public ClientRuntimeState State => (ClientRuntimeState)Volatile.Read(ref _state);

    /// <summary>Native UDP associations are available only while this StreamCore session is connected.</summary>
    public bool IsUdpEnabled => State == ClientRuntimeState.Connected && Volatile.Read(ref _closing) == 0 && Volatile.Read(ref _disposed) == 0;

    /// <summary>Native ICMP and ICMPv6 echo associations are available under the same condition as UDP associations.</summary>
    public bool IsIcmpEnabled => IsUdpEnabled;

    /// <summary>
    /// Validates the resolved credential and resolves the node endpoint addresses. Each proxied TCP flow
    /// performs its own StreamCore/TLS/admission establishment, so no UDP socket or TLS session is created here.
    /// </summary>
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The StreamCore session can only be started once.");
        StateSet(ClientRuntimeState.Connecting);
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            return;
        }
        try
        {
            _ = _credential.RevealToken();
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
        Volatile.Write(ref _addresses, addresses);
        Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(addresses[0], _endpoint.Port));
        StateSet(ClientRuntimeState.Connected);
    }

    /// <summary>
    /// Performs a real readiness probe for the composite adapter: one fresh connected UDP socket plus
    /// the StreamCore cookie handshake, TLS 1.3 with explicit roots/SNI/ALPN and StreamCore admission. No
    /// TcpExit flow is opened and no bearer outside TLS is sent. The probe never touches established
    /// flows; a failed probe marks this session Unavailable (or Faulted for security/admission failures).
    /// </summary>
    public async ValueTask<bool> ProbeAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        if (timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout));
        if (Volatile.Read(ref _disposed) != 0 || State != ClientRuntimeState.Connected) return false;
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            return false;
        }
        string token;
        try
        {
            token = _credential.RevealToken();
        }
        catch (ObjectDisposedException)
        {
            StateSet(ClientRuntimeState.Faulted);
            return false;
        }
        IPAddress[] addresses = Volatile.Read(ref _addresses) ?? [];
        if (addresses.Length == 0) return false;
        using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        probeCts.CancelAfter(timeout);
        TimeSpan handshakeTimeout = timeout < _options.HandshakeTimeout ? timeout : _options.HandshakeTimeout;
        TimeSpan admissionTimeout = timeout < _options.AdmissionTimeout ? timeout : _options.AdmissionTimeout;
        bool securityFailure = false;
        try
        {
            foreach (IPAddress address in addresses)
            {
                probeCts.Token.ThrowIfCancellationRequested();
                Socket? socket = null;
                StreamCoreTlsSession? session = null;
                try
                {
                    socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    socket.Bind(new IPEndPoint(
                        address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                    socket.Connect(new IPEndPoint(address, _endpoint.Port));
                    var clientOptions = new StreamCoreTlsClientOptions
                    {
                        TargetHost = _serverName,
                        TrustRoots = new X509Certificate2Collection(_trustRoots),
                        BearerToken = token,
                        HandshakeTimeout = handshakeTimeout,
                        AdmissionTimeout = admissionTimeout,
                        TimeProvider = _options.TimeProvider,
                        ProtocolConfig = _options.ProtocolConfig,
                    };
                    session = await StreamCoreTlsSecurity.CreateClientAsync(socket, clientOptions, probeCts.Token).ConfigureAwait(false);
                    socket = null;
                    // Successful cookie handshake + TLS 1.3 + StreamCore admission is the readiness proof.
                    return true;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException)
                {
                    // Probe deadline / session close: try remaining addresses if the deadline has not expired.
                }
                catch (StreamCoreTlsException exception)
                {
                    if (IsSecurityFailure(exception.Kind))
                    {
                        securityFailure = true;
                        break;
                    }
                }
                catch (SocketException)
                {
                }
                catch (IOException)
                {
                }
                finally
                {
                    if (session is not null) await DisposeQuietlyAsync(session).ConfigureAwait(false);
                    if (socket is not null)
                    {
                        try { socket.Dispose(); } catch (Exception) { }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
        }
        if (Volatile.Read(ref _closing) == 0)
            StateSet(securityFailure ? ClientRuntimeState.Faulted : ClientRuntimeState.Unavailable);
        return false;
    }

    /// <summary>
    /// Opens one independent StreamCore+TLS 1.3 session over a fresh connected UDP socket for one proxied
    /// TCP flow, runs the cookie handshake, TLS 1.3 (explicit roots, SNI, ALPN h3) and StreamCore admission
    /// admission, writes the TcpExit open header and returns the relay flow only for TcpExitStatus.Success.
    /// </summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session is not connected.");
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session credential is no longer valid.");
        }
        string token;
        try
        {
            token = _credential.RevealToken();
        }
        catch (ObjectDisposedException)
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session credential is no longer valid.");
        }

        byte[] open;
        try
        {
            open = TcpExitProtocol.EncodeRequest(request);
        }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.", exception);
        }
        IPAddress[] addresses = Volatile.Read(ref _addresses)
            ?? throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session has no resolved endpoint.");

        if (_lifetimeToken.IsCancellationRequested)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session closed before the TCP flow was established.");
        using var openCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        Exception? lastFailure = null;
        bool securityFailure = false;
        StreamCoreTlsFailureKind? securityKind = null;
        try
        {
            foreach (IPAddress address in addresses)
            {
                openCts.Token.ThrowIfCancellationRequested();
                Socket? socket = null;
                StreamCoreTlsSession? session = null;
                try
                {
                    socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    if (_options.SocketReceiveBufferBytes > 0) socket.ReceiveBufferSize = _options.SocketReceiveBufferBytes;
                    if (_options.SocketSendBufferBytes > 0) socket.SendBufferSize = _options.SocketSendBufferBytes;
                    socket.Bind(new IPEndPoint(
                        address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                    socket.Connect(new IPEndPoint(address, _endpoint.Port));
                    var clientOptions = new StreamCoreTlsClientOptions
                    {
                        TargetHost = _serverName,
                        TrustRoots = new X509Certificate2Collection(_trustRoots),
                        BearerToken = token,
                        HandshakeTimeout = _options.HandshakeTimeout,
                        AdmissionTimeout = _options.AdmissionTimeout,
                        TimeProvider = _options.TimeProvider,
                        ProtocolConfig = _options.ProtocolConfig,
                        TlsBackend = _options.TlsBackend,
                    };
                    StreamCoreTlsSession created = await StreamCoreTlsSecurity.CreateClientAsync(
                        socket, clientOptions, openCts.Token).ConfigureAwait(false);
                    socket = null;
                    session = created;

                    await session.WriteAsync(open, openCts.Token).ConfigureAwait(false);
                    await session.FlushAsync(openCts.Token).ConfigureAwait(false);
                    byte[] response = new byte[TcpExitProtocol.ResponseLength];
                    int got = 0;
                    while (got < response.Length)
                    {
                        int read = await session.ReadAsync(response.AsMemory(got), openCts.Token).ConfigureAwait(false);
                        if (read == 0)
                            throw new IOException("The StreamCore exit ended the flow before confirming the TCP destination.");
                        got += read;
                    }
                    if (!TcpExitProtocol.TryDecodeResponse(response, out TcpExitStatus status, out _))
                        throw new IOException("The StreamCore exit returned a malformed TCP exit status header.");
                    if (status != TcpExitStatus.Success)
                    {
                        StreamCoreTlsSession failed = session;
                        session = null;
                        await DisposeQuietlyAsync(failed).ConfigureAwait(false);
                        throw StreamCoreExitErrors.Map(status);
                    }
                    var flow = new StreamCoreTcpFlow(session, this);
                    _activeFlows.TryAdd(flow, 0);
                    session = null;
                    Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(address, _endpoint.Port));
                    return flow;
                }
                catch (EntryFlowDispatchException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
                {
                    throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session closed before the TCP flow was established.");
                }
                catch (StreamCoreTlsException exception)
                {
                    lastFailure = exception;
                    if (IsSecurityFailure(exception.Kind))
                    {
                        securityFailure = true;
                        securityKind = exception.Kind;
                        break;
                    }
                }
                catch (SocketException exception)
                {
                    lastFailure = exception;
                }
                catch (IOException exception)
                {
                    lastFailure = exception;
                }
                finally
                {
                    if (session is not null) await DisposeQuietlyAsync(session).ConfigureAwait(false);
                    if (socket is not null)
                    {
                        try { socket.Dispose(); } catch (Exception) { }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session closed before the TCP flow was established.");
        }

        if (securityFailure)
        {
            if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Faulted);
            if (securityKind == StreamCoreTlsFailureKind.AdmissionRejected)
                throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The selected StreamCore exit rejected the bearer credential.", lastFailure);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore exit failed TLS/ALPN/admission authentication.", lastFailure);
        }
        if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore exit could not establish a TCP flow.", lastFailure);
    }

    /// <summary>
    /// Opens one native UDP association. A dedicated connected UDP socket runs the StreamCore cookie handshake,
    /// TLS 1.3 authentication, StreamCore admission and a UDP association control exchange; after Success, a
    /// separate connected UDP data socket carries unordered LRUD datagrams with per-direction AES-256-GCM keys.
    /// The reliable control stream only carries setup and lifetime signals, never user datagrams.
    /// </summary>
    public async ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] open;
        try
        {
            open = UdpAssociationProtocol.EncodeOpenRequest(request);
        }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination is not a supported numeric unicast endpoint.", exception);
        }
        return (StreamCoreNativeUdpFlow)await OpenNativeAssociationAsync(open, icmp: false, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Leases an ICMP or ICMPv6 echo flow from the bounded per-destination association cache. The first flow for a
    /// destination performs the portless kind=3 open exchange over a new authenticated StreamCore TLS and admission
    /// session; later flows reuse that association, including its echo tags, until it idles out, is evicted, fails or
    /// the session closes. Echo exchanges travel as encrypted LRUD datagrams on the association's data socket.
    /// </summary>
    public async ValueTask<IEntryIcmpFlow> OpenIcmpExitAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] open;
        try
        {
            open = UdpAssociationProtocol.EncodeIcmpOpenRequest(request);
        }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The ICMP destination is not a supported numeric unicast endpoint.", exception);
        }
        IPAddress destination = request.DestinationAddress;
        while (true)
        {
            if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session closed before the ICMP association was established.");
            if (TryLeaseIcmpAssociation(destination, out IEntryIcmpFlow? cached)) return cached!;
            Task<StreamCoreNativeIcmpFlow> openTask;
            lock (_icmpPoolGate)
            {
                if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0)
                    throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session closed before the ICMP association was established.");
                if (!_icmpOpens.TryGetValue(destination, out openTask!))
                {
                    openTask = OpenAndPoolIcmpAsync(destination, open);
                    _icmpOpens[destination] = openTask;
                    _ = openTask.ContinueWith(static task => _ = task.Exception, CancellationToken.None,
                        TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                }
            }
            // A caller timeout stops only this wait: the shared open keeps filling the cache for the next echo.
            await openTask.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<StreamCoreNativeIcmpFlow> OpenAndPoolIcmpAsync(IPAddress destination, byte[] open)
    {
        StreamCoreNativeIcmpFlow? flow = null;
        bool released = false;
        try
        {
            flow = (StreamCoreNativeIcmpFlow)await OpenNativeAssociationAsync(open, icmp: true, _lifetimeToken).ConfigureAwait(false);
            List<StreamCoreNativeIcmpFlow>? toDispose = null;
            bool accepted = false;
            lock (_icmpPoolGate)
            {
                _icmpOpens.Remove(destination);
                if (Volatile.Read(ref _closing) == 0 && Volatile.Read(ref _disposed) == 0)
                {
                    accepted = true;
                    var entry = new IcmpPoolEntry(destination, flow);
                    if (_icmpPool.TryGetValue(destination, out IcmpPoolEntry? previous))
                        RemoveFromPoolLocked(previous, ref toDispose);
                    _icmpPool[destination] = entry;
                    EnforceIcmpCacheLimitLocked(entry, ref toDispose);
                    if (_icmpScavenger is null)
                    {
                        int periodMs = Math.Clamp((int)(_options.IcmpAssociationIdleTimeout.TotalMilliseconds / 4), 50, 500);
                        _icmpScavenger = new Timer(static state => ((StreamCoreExitSession)state!).ScavengeIcmpPool(), this, periodMs, periodMs);
                    }
                }
            }
            if (!accepted)
            {
                await DisposeNativeFlowQuietlyAsync(flow).ConfigureAwait(false);
                released = true;
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session closed before the ICMP association was established.");
            }
            if (toDispose is not null)
            {
                foreach (StreamCoreNativeIcmpFlow removed in toDispose) _ = DisposeNativeFlowQuietlyAsync(removed);
            }
            return flow;
        }
        catch
        {
            if (flow is not null && !released) await DisposeNativeFlowQuietlyAsync(flow).ConfigureAwait(false);
            lock (_icmpPoolGate) _icmpOpens.Remove(destination);
            throw;
        }
    }

    private void EnforceIcmpCacheLimitLocked(IcmpPoolEntry entry, ref List<StreamCoreNativeIcmpFlow>? toDispose)
    {
        int active = 0;
        foreach (IcmpPoolEntry candidate in _icmpPool.Values)
        {
            if (!candidate.Retired && !candidate.Removed) active++;
        }
        while (active >= _options.MaxCachedIcmpAssociations)
        {
            IcmpPoolEntry? idleVictim = null;
            IcmpPoolEntry? leasedVictim = null;
            foreach (IcmpPoolEntry candidate in _icmpPool.Values)
            {
                if (candidate.Removed || candidate.Retired || ReferenceEquals(candidate, entry)) continue;
                if (candidate.Leases == 0)
                {
                    if (idleVictim is null || candidate.LastUsed < idleVictim.LastUsed) idleVictim = candidate;
                }
                else if (leasedVictim is null || candidate.LastUsed < leasedVictim.LastUsed)
                {
                    leasedVictim = candidate;
                }
            }
            if (idleVictim is not null)
            {
                RemoveFromPoolLocked(idleVictim, ref toDispose);
                active--;
                continue;
            }
            if (leasedVictim is null) break;
            leasedVictim.Retired = true;
            active--;
        }
    }

    private bool TryLeaseIcmpAssociation(IPAddress destination, out IEntryIcmpFlow? lease)
    {
        List<StreamCoreNativeIcmpFlow>? toDispose = null;
        lock (_icmpPoolGate)
        {
            lease = null;
            if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0) return false;
            if (!_icmpPool.TryGetValue(destination, out IcmpPoolEntry? entry)) return false;
            if (entry.Removed || entry.Retired || entry.Flow.IsCompleted || entry.Flow.IsDisposed)
            {
                RemoveFromPoolLocked(entry, ref toDispose);
            }
            else
            {
                entry.Leases++;
                entry.LastUsed = Stopwatch.GetTimestamp();
                lease = new PooledIcmpFlow(this, entry);
                return true;
            }
        }
        if (toDispose is not null)
        {
            foreach (StreamCoreNativeIcmpFlow flow in toDispose) _ = DisposeNativeFlowQuietlyAsync(flow);
        }
        return false;
    }

    private async ValueTask ReleaseIcmpLeaseAsync(IcmpPoolEntry entry)
    {
        StreamCoreNativeIcmpFlow? toDispose = null;
        lock (_icmpPoolGate)
        {
            if (entry.Leases > 0) entry.Leases--;
            if (entry.Leases > 0) return;
            if (entry.Removed)
            {
                toDispose = entry.Flow;
            }
            else if (entry.Retired || entry.Flow.IsCompleted || entry.Flow.IsDisposed)
            {
                List<StreamCoreNativeIcmpFlow>? removed = null;
                RemoveFromPoolLocked(entry, ref removed);
                if (removed is not null) toDispose = removed[0];
            }
            else
            {
                entry.LastUsed = Stopwatch.GetTimestamp();
            }
        }
        if (toDispose is not null) await DisposeNativeFlowQuietlyAsync(toDispose).ConfigureAwait(false);
    }

    private void ScavengeIcmpPool()
    {
        List<IcmpPoolEntry>? expired = null;
        List<StreamCoreNativeIcmpFlow>? toDispose = null;
        long now = Stopwatch.GetTimestamp();
        long idleTicks = (long)(_options.IcmpAssociationIdleTimeout.TotalSeconds * Stopwatch.Frequency);
        lock (_icmpPoolGate)
        {
            foreach (IcmpPoolEntry entry in _icmpPool.Values)
            {
                if (entry.Leases != 0 || entry.Removed) continue;
                if (entry.Retired || entry.Flow.IsCompleted || entry.Flow.IsDisposed || now - entry.LastUsed >= idleTicks)
                    (expired ??= []).Add(entry);
            }
            if (expired is not null)
            {
                foreach (IcmpPoolEntry entry in expired) RemoveFromPoolLocked(entry, ref toDispose);
            }
        }
        if (toDispose is not null)
        {
            foreach (StreamCoreNativeIcmpFlow flow in toDispose) _ = DisposeNativeFlowQuietlyAsync(flow);
        }
    }

    private void RemoveFromPoolLocked(IcmpPoolEntry entry, ref List<StreamCoreNativeIcmpFlow>? toDispose)
    {
        if (entry.Removed) return;
        if (_icmpPool.TryGetValue(entry.Destination, out IcmpPoolEntry? current) && ReferenceEquals(current, entry))
            _icmpPool.Remove(entry.Destination);
        entry.Removed = true;
        if (entry.Leases == 0) (toDispose ??= []).Add(entry.Flow);
    }

    private static async Task DisposeNativeFlowQuietlyAsync(StreamCoreNativeDatagramTransport flow)
    {
        try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private ProtocolConfig CreateNativeControlProtocolConfig()
    {
        if (_options.ProtocolConfig is not null) return _options.ProtocolConfig;
        return new ProtocolConfig
        {
            ReportIntervalMs = _options.NativeControlReportIntervalMs,
            LoopDrivenReports = false,
            KeepAliveIntervalMs = 0,
            WarmupDurationMs = 0,
        };
    }

    private bool RegisterNativeTransport(StreamCoreNativeDatagramTransport flow)
    {
        flow.DisposedCallback = () =>
        {
            lock (_nativeGate) _nativeTransports.Remove(flow);
        };
        lock (_nativeGate)
        {
            if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0 || flow.IsDisposed) return false;
            _nativeTransports[flow] = 0;
            return true;
        }
    }

    private async ValueTask<StreamCoreNativeDatagramTransport> OpenNativeAssociationAsync(byte[] open, bool icmp, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session is not connected.");
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session credential is no longer valid.");
        }
        string token;
        try
        {
            token = _credential.RevealToken();
        }
        catch (ObjectDisposedException)
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session credential is no longer valid.");
        }
        string what = icmp ? "ICMP" : "UDP";
        IPAddress[] addresses = Volatile.Read(ref _addresses)
            ?? throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore session has no resolved endpoint.");
        if (_lifetimeToken.IsCancellationRequested)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The StreamCore session closed before the {what} association was established.");
        using var openCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        Exception? lastFailure = null;
        bool securityFailure = false;
        StreamCoreTlsFailureKind? securityKind = null;
        try
        {
            foreach (IPAddress address in addresses)
            {
                openCts.Token.ThrowIfCancellationRequested();
                Socket? socket = null;
                StreamCoreTlsSession? session = null;
                Socket? dataSocket = null;
                try
                {
                    socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    if (_options.SocketReceiveBufferBytes > 0) socket.ReceiveBufferSize = _options.SocketReceiveBufferBytes;
                    if (_options.SocketSendBufferBytes > 0) socket.SendBufferSize = _options.SocketSendBufferBytes;
                    socket.Bind(new IPEndPoint(address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                    socket.Connect(new IPEndPoint(address, _endpoint.Port));
                    var clientOptions = new StreamCoreTlsClientOptions
                    {
                        TargetHost = _serverName,
                        TrustRoots = new X509Certificate2Collection(_trustRoots),
                        BearerToken = token,
                        HandshakeTimeout = _options.HandshakeTimeout,
                        AdmissionTimeout = _options.AdmissionTimeout,
                        TimeProvider = _options.TimeProvider,
                        ProtocolConfig = CreateNativeControlProtocolConfig(),
                        TlsBackend = _options.TlsBackend,
                    };
                    StreamCoreTlsSession created = await StreamCoreTlsSecurity.CreateClientAsync(
                        socket, clientOptions, openCts.Token).ConfigureAwait(false);
                    socket = null;
                    session = created;
                    await session.WriteAsync(open, openCts.Token).ConfigureAwait(false);
                    await session.FlushAsync(openCts.Token).ConfigureAwait(false);
                    byte[] response = new byte[UdpAssociationProtocol.ControlSuccessResponseLength];
                    int got = 0;
                    while (got < UdpAssociationProtocol.ControlResponsePrefixLength)
                    {
                        int read = await session.ReadAsync(response.AsMemory(got), openCts.Token).ConfigureAwait(false);
                        if (read == 0)
                            throw new IOException($"The StreamCore exit ended the association before confirming the {what} destination.");
                        got += read;
                    }
                    if (response[0] != UdpAssociationProtocol.WireVersion)
                        throw new IOException($"The StreamCore exit returned a malformed {what} association status header.");
                    UdpExitStatus status = (UdpExitStatus)response[1];
                    if (!Enum.IsDefined(status))
                        throw new IOException($"The StreamCore exit returned a malformed {what} association status header.");
                    if (status != UdpExitStatus.Success)
                    {
                        StreamCoreTlsSession failed = session;
                        session = null;
                        await DisposeQuietlyAsync(failed).ConfigureAwait(false);
                        throw MapAssociationStatus(status, icmp);
                    }
                    while (got < response.Length)
                    {
                        int read = await session.ReadAsync(response.AsMemory(got), openCts.Token).ConfigureAwait(false);
                        if (read == 0)
                            throw new IOException($"The StreamCore exit ended the association before sending the {what} association keys.");
                        got += read;
                    }
                    if (!UdpAssociationProtocol.TryDecodeResponse(
                            response, out UdpExitStatus finalStatus, out ulong associationId,
                            out byte[]? clientToServerKey, out byte[]? serverToClientKey, out _)
                        || finalStatus != UdpExitStatus.Success || clientToServerKey is null || serverToClientKey is null)
                        throw new IOException($"The StreamCore exit returned a malformed {what} association response.");
                    dataSocket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    if (_options.SocketReceiveBufferBytes > 0) dataSocket.ReceiveBufferSize = _options.SocketReceiveBufferBytes;
                    if (_options.SocketSendBufferBytes > 0) dataSocket.SendBufferSize = _options.SocketSendBufferBytes;
                    dataSocket.Bind(new IPEndPoint(address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                    dataSocket.Connect(new IPEndPoint(address, _endpoint.Port));
                    bool dropNewest = _options.DatagramSendOverflowPolicy == StreamCoreDatagramOverflowPolicy.DropNewest;
                    StreamCoreNativeDatagramTransport flow = icmp
                        ? new StreamCoreNativeIcmpFlow(session, dataSocket, associationId, clientToServerKey, serverToClientKey,
                            _datagramTelemetry, _options.IcmpEchoTimeout, _options.MaxPendingIcmpEchoes, _options.DatagramSendQueueCapacity, dropNewest)
                        : new StreamCoreNativeUdpFlow(session, dataSocket, associationId, clientToServerKey, serverToClientKey,
                            _datagramTelemetry, _options.DatagramReceiveQueueCapacity, _options.DatagramSendQueueCapacity, dropNewest);
                    session = null;
                    dataSocket = null;
                    if (!RegisterNativeTransport(flow))
                    {
                        await DisposeNativeFlowQuietlyAsync(flow).ConfigureAwait(false);
                        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The StreamCore session closed before the {what} association was established.");
                    }
                    Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(address, _endpoint.Port));
                    return flow;
                }
                catch (EntryFlowDispatchException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
                {
                    throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The StreamCore session closed before the {what} association was established.");
                }
                catch (StreamCoreTlsException exception)
                {
                    lastFailure = exception;
                    if (IsSecurityFailure(exception.Kind))
                    {
                        securityFailure = true;
                        securityKind = exception.Kind;
                        break;
                    }
                }
                catch (SocketException exception)
                {
                    lastFailure = exception;
                }
                catch (IOException exception)
                {
                    lastFailure = exception;
                }
                finally
                {
                    if (dataSocket is not null)
                    {
                        try { dataSocket.Dispose(); } catch (Exception) { }
                    }
                    if (session is not null) await DisposeQuietlyAsync(session).ConfigureAwait(false);
                    if (socket is not null)
                    {
                        try { socket.Dispose(); } catch (Exception) { }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (_lifetimeToken.IsCancellationRequested)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The StreamCore session closed before the {what} association was established.");
        }

        if (securityFailure)
        {
            if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Faulted);
            if (securityKind == StreamCoreTlsFailureKind.AdmissionRejected)
                throw new EntryFlowDispatchException(EntryFlowFailure.Denied, "The selected StreamCore exit rejected the bearer credential.", lastFailure);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The StreamCore exit failed TLS/ALPN/admission authentication.", lastFailure);
        }
        if (Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
        throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The StreamCore exit could not establish a {what} association.", lastFailure);
    }

    private static EntryFlowDispatchException MapAssociationStatus(UdpExitStatus status, bool icmp) => status switch
    {
        UdpExitStatus.Denied => new EntryFlowDispatchException(
            EntryFlowFailure.Denied, $"The selected StreamCore exit denied this {MapProtocolName(icmp)} destination."),
        UdpExitStatus.ConnectFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, $"The StreamCore exit could not open the {MapProtocolName(icmp)} destination socket."),
        UdpExitStatus.Timeout => new EntryFlowDispatchException(
            EntryFlowFailure.Timeout, $"The StreamCore exit timed out while opening the {MapProtocolName(icmp)} association."),
        UdpExitStatus.LimitExceeded => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, $"The StreamCore exit cannot admit another {MapProtocolName(icmp)} association right now."),
        UdpExitStatus.InvalidRequest => new EntryFlowDispatchException(
            EntryFlowFailure.InvalidTarget, $"The StreamCore exit rejected the {MapProtocolName(icmp)} destination as invalid."),
        UdpExitStatus.Unreachable => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, $"The StreamCore exit reported the {MapProtocolName(icmp)} destination as unreachable."),
        UdpExitStatus.SocketFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, icmp ? "The StreamCore exit ICMP socket failed." : "The StreamCore exit UDP socket failed."),
        _ => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, $"The StreamCore exit returned an unsupported {MapProtocolName(icmp)} association status."),
    };

    private static string MapProtocolName(bool icmp) => icmp ? "ICMP" : "UDP";
    /// <summary>Marks the session closed, fails pending opens and disposes every native UDP/ICMP association it opened.</summary>
    public ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) == 0)
        {
            Volatile.Write(ref _state, (int)ClientRuntimeState.Closed);
            try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        }
        return new ValueTask(EnsureShutdownAsync());
    }

    /// <summary>Closes the session, closes all native associations and releases its lifetime token source. Per-flow TCP sessions are disposed by their flows.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            await EnsureShutdownAsync().ConfigureAwait(false);
            return;
        }
        Interlocked.Exchange(ref _closing, 1);
        Volatile.Write(ref _state, (int)ClientRuntimeState.Closed);
        try { _lifetimeCts.Cancel(); } catch (ObjectDisposedException) { }
        await EnsureShutdownAsync().ConfigureAwait(false);
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
    }

    private Task EnsureShutdownAsync()
    {
        lock (_shutdownGate)
        {
            _shutdownTask ??= ShutdownCoreAsync();
            return _shutdownTask;
        }
    }

    private async Task ShutdownCoreAsync()
    {
        Timer? scavenger;
        Task[] opens;
        lock (_icmpPoolGate)
        {
            scavenger = _icmpScavenger;
            _icmpScavenger = null;
            opens = [.. _icmpOpens.Values];
            _icmpOpens.Clear();
            if (_icmpPool.Count > 0)
            {
                foreach (IcmpPoolEntry entry in new List<IcmpPoolEntry>(_icmpPool.Values)) entry.Removed = true;
                _icmpPool.Clear();
            }
        }
        scavenger?.Dispose();
        // Pending opens have no caller cancellation; lifetime cancellation ends them before transports are drained.
        foreach (Task open in opens)
        {
            try { await open.ConfigureAwait(false); } catch (Exception) { }
        }
        // Each opened transport is tracked until its disposal finishes; concurrent disposals await the same task.
        while (true)
        {
            StreamCoreNativeDatagramTransport[] transports;
            lock (_nativeGate) transports = [.. _nativeTransports.Keys];
            if (transports.Length == 0) return;
            foreach (StreamCoreNativeDatagramTransport transport in transports)
                await DisposeNativeFlowQuietlyAsync(transport).ConfigureAwait(false);
        }
    }

    private static async ValueTask<IPAddress[]> ResolveAddressesAsync(Uri endpoint, CancellationToken cancellationToken)
    {
        string host = endpoint.DnsSafeHost;
        if (IPAddress.TryParse(host, out IPAddress? literal)) return [literal];
        return await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }

    private ValueTask<IPAddress[]> ResolveAddressesAsync(CancellationToken cancellationToken)
        => ResolveAddressesAsync(_endpoint, cancellationToken);

    internal static bool IsSecurityFailure(StreamCoreTlsFailureKind kind) => kind is
        StreamCoreTlsFailureKind.AlpnMismatch
        or StreamCoreTlsFailureKind.CertificateUntrusted
        or StreamCoreTlsFailureKind.CertificateInvalid
        or StreamCoreTlsFailureKind.HostnameMismatch
        or StreamCoreTlsFailureKind.Tls13Unavailable
        or StreamCoreTlsFailureKind.TlsHandshakeFailed
        or StreamCoreTlsFailureKind.AdmissionMissingToken
        or StreamCoreTlsFailureKind.AdmissionOversized
        or StreamCoreTlsFailureKind.AdmissionTruncated
        or StreamCoreTlsFailureKind.AdmissionMalformed
        or StreamCoreTlsFailureKind.AdmissionRejected
        or StreamCoreTlsFailureKind.ControlAuthenticationFailed;

    private static async ValueTask DisposeQuietlyAsync(StreamCoreTlsSession session)
    {
        try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    /// <summary>Returns a point-in-time snapshot of this session's native datagram and ICMP echo counters.</summary>
    public StreamCoreDatagramStats GetDatagramStats() => _datagramTelemetry.Snapshot();

    /// <summary>
    /// Aggregates the real StreamCore runtime stats of the active flows for the opt-in quality monitor.
    /// No active flow means no fresh telemetry (returns false) so the composite safely skips quality decisions.
    /// </summary>
    public bool TryGetQualitySample(out ClientHostCarrierQualitySample sample)
    {
        var stats = new List<StreamCoreSessionStats>();
        foreach (StreamCoreTcpFlow flow in _activeFlows.Keys)
        {
            if (flow.TryGetStreamCoreStats(out StreamCoreSessionStats? current) && current is not null)
                stats.Add(current);
        }
        if (StreamCoreQualityTelemetry.TryAggregate(stats, out sample)) return true;
        sample = default;
        return false;
    }

    internal void UnregisterFlow(StreamCoreTcpFlow flow)
    {
        _activeFlows.TryRemove(flow, out _);
    }

    private sealed class IcmpPoolEntry
    {
        internal IcmpPoolEntry(IPAddress destination, StreamCoreNativeIcmpFlow flow)
        {
            Destination = destination;
            Flow = flow;
            LastUsed = Stopwatch.GetTimestamp();
        }

        internal IPAddress Destination { get; }
        internal StreamCoreNativeIcmpFlow Flow { get; }
        internal int Leases;
        internal long LastUsed;
        internal bool Retired;
        internal bool Removed;
    }

    /// <summary>One caller-owned lease on a cached ICMP association; disposing the lease returns it to the cache.</summary>
    private sealed class PooledIcmpFlow : IEntryIcmpFlow
    {
        private readonly StreamCoreExitSession _owner;
        private readonly IcmpPoolEntry _entry;
        private int _disposed;

        internal PooledIcmpFlow(StreamCoreExitSession owner, IcmpPoolEntry entry)
        {
            _owner = owner;
            _entry = entry;
        }

        public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _entry.Flow.EchoAsync(payload, cancellationToken);
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            await _owner.ReleaseIcmpLeaseAsync(_entry).ConfigureAwait(false);
        }
    }

    private void StateSet(ClientRuntimeState state)
    {
        if (Volatile.Read(ref _closing) != 0
            && state is not (ClientRuntimeState.Closed or ClientRuntimeState.Faulted))
            return;
        Volatile.Write(ref _state, (int)state);
    }
}

/// <summary>Adapts one established StreamCore+TLS session (after TcpExit Success) to the Entry TCP relay contract.</summary>
internal sealed class StreamCoreTcpFlow : IEntryTcpFlow
{
    private readonly StreamCoreTlsSession _session;
    private readonly StreamCoreExitSession? _owner;
    private int _disposed;
    private int _writeCompleted;

    internal StreamCoreTcpFlow(StreamCoreTlsSession session, StreamCoreExitSession? owner = null)
    {
        _session = session;
        _owner = owner;
    }

    /// <summary>Point-in-time real StreamCore stats for this flow; false once the session is disposed.</summary>
    internal bool TryGetStreamCoreStats(out StreamCoreSessionStats? stats)
    {
        try
        {
            stats = _session.GetStreamCoreStats();
            return stats is not null;
        }
        catch (ObjectDisposedException)
        {
            stats = null;
            return false;
        }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (destination.Length == 0) return 0;
        int read = await _session.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
        return read < 0 ? 0 : read;
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (source.Length == 0) return;
        await _session.WriteAsync(source, cancellationToken).ConfigureAwait(false);
        await _session.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        cancellationToken.ThrowIfCancellationRequested();
        if (Interlocked.Exchange(ref _writeCompleted, 1) == 0)
        {
            try { await _session.CompleteWritingAsync(cancellationToken).ConfigureAwait(false); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception) { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _owner?.UnregisterFlow(this);
        try { await _session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}

/// <summary>Maps TcpExitStatus values to Entry dispatch failures with StreamCore wording.</summary>
internal static class StreamCoreExitErrors
{
    internal static EntryFlowDispatchException Map(TcpExitStatus status) => status switch
    {
        TcpExitStatus.Denied => new EntryFlowDispatchException(
            EntryFlowFailure.Denied, "The selected StreamCore exit denied this TCP destination."),
        TcpExitStatus.ConnectionRefused => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The StreamCore exit could not connect to the TCP destination because the connection was refused."),
        TcpExitStatus.Timeout => new EntryFlowDispatchException(
            EntryFlowFailure.Timeout, "The StreamCore exit timed out while connecting to the TCP destination."),
        TcpExitStatus.ConnectFailed => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The StreamCore exit could not connect to the TCP destination."),
        TcpExitStatus.LimitExceeded => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The StreamCore exit cannot admit this TCP flow right now."),
        TcpExitStatus.InvalidRequest => new EntryFlowDispatchException(
            EntryFlowFailure.InvalidTarget, "The StreamCore exit rejected this TCP destination as invalid."),
        TcpExitStatus.Unavailable => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The StreamCore exit is not available for this TCP flow."),
        _ => new EntryFlowDispatchException(
            EntryFlowFailure.Unavailable, "The StreamCore exit returned an unsupported TCP exit status."),
    };
}