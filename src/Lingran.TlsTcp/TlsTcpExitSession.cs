using System.Net;
using System.Net.Sockets;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.TlsTcp;

/// <summary>
/// One explicit TLS-TCP client exit binding for a configured node. It opens one real TCP connection, then delegates the
/// TLS 1.3 handshake (standard HTTPS ALPN h2, strict certificate validation through the injected stream factory), StreamCore admission
/// admission inside TLS, flow multiplexing and TcpExit open to the shared <see cref="TunnelClientSession"/> over a
/// <see cref="StreamTunnelByteTransport"/>. This class owns only DNS/address iteration, TCP connection timeouts,
/// client state/binding and entry error mapping. It never falls back to QUIC, plaintext, TLS 1.2 or DIRECT.
/// TCP, UDP and ICMP/ICMPv6 echo flows all share the single TLS-TCP session; UDP and ICMP are carried as
/// bounded, length-prefixed message streams so they remain usable on carriers that cannot pass native datagrams.
/// </summary>
public sealed class TlsTcpExitSession : IClientHostDirectTcpExit, IClientHostDirectUdpExit, IClientHostDirectIcmpExit, IClientHostDirectExitEndpoint
{
    private readonly string _nodeId;
    private readonly Uri _endpoint;
    private readonly string _serverName;
    private readonly LingranCredential _credential;
    private readonly TlsTcpClientOptions _options;
    private readonly int _flowReceiveWindowBytes;
    private readonly int _maxConcurrentFlows;
    private readonly X509Certificate2[] _trustRoots;
    private readonly CancellationTokenSource _lifetimeCts = new();
    private readonly CancellationToken _lifetimeToken;
    private TunnelClientSession? _session;
    private IPEndPoint? _connectedRemoteEndPoint;
    private int _state = (int)ClientRuntimeState.Idle;
    private int _started;
    private int _disposed;
    private int _closing;

    public TlsTcpExitSession(string nodeId, Uri endpoint, string serverName, LingranCredential credential, TlsTcpClientOptions options)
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
        _flowReceiveWindowBytes = TlsTcpFlowTuning.FlowReceiveWindowBytes(options.FlowReceiveWindowBytes, Environment.GetEnvironmentVariable, log: true, out bool windowOverridden);
        _maxConcurrentFlows = TlsTcpFlowTuning.MaxConcurrentFlows(options.MaxConcurrentFlows, Environment.GetEnvironmentVariable, log: true, out bool maxFlowsOverridden);
        // Existing 4/16 MiB behavior is unchanged when no override env is present; any explicit client window/flow override must fit the 256 MiB budget.
        if (windowOverridden || maxFlowsOverridden) TlsTcpFlowTuning.ValidateReceiveWindowBudget(_flowReceiveWindowBytes, _maxConcurrentFlows);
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
    /// <summary>UDP is offered whenever the shared TLS-TCP session is connected; datagrams use in-session message streams.</summary>
    public bool IsUdpEnabled => State == ClientRuntimeState.Connected;
    /// <summary>ICMP/ICMPv6 echo is offered whenever the shared TLS-TCP session is connected.</summary>
    public bool IsIcmpEnabled => State == ClientRuntimeState.Connected;

    /// <summary>Test-only explicit carrier count; production paths read the bounded environment tuning.</summary>
    internal int? CarrierCountOverride { get; init; }

    /// <summary>Test-only access to the shared tunnel session for malformed-flow coverage.</summary>
    internal TunnelClientSession? SharedSessionForTests => Volatile.Read(ref _session);

    /// <summary>Establishes the TCP, TLS 1.3 and authenticated session. A single session carries all flows.</summary>
    public async ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The TLS-TCP session can only be started once.");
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
            TunnelClientSession? candidate = null;
            try
            {
                client = new TcpClient(address.AddressFamily) { NoDelay = true };
                // Apply opt-in buffer/congestion hooks before connect so Linux negotiates the TCP receive-window
                // scale from the configured receive buffer; defaults are untouched when no hook is set.
                TlsTcpSocketTuning.Apply(client);
                using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, cancellationToken))
                {
                    connectCts.CancelAfter(_options.ConnectTimeout);
                    await client.ConnectAsync(new IPEndPoint(address, _endpoint.Port), connectCts.Token).ConfigureAwait(false);
                }
                TcpClient ownedClient = client;
                Stream raw = ownedClient.GetStream();
                var transport = new StreamTunnelByteTransport(raw, disposeAsync: () => { ownedClient.Dispose(); return ValueTask.CompletedTask; });
                candidate = new TunnelClientSession(transport, new TunnelClientSessionOptions
                {
                    AuthenticateAsync = (activeTransport, handshakeToken) =>
                        AuthenticateCarriersAsync(activeTransport.Stream, address, handshakeToken),
                    MuxOptions = new TunnelFlowMuxOptions
                    {
                        FlowReceiveWindowBytes = _flowReceiveWindowBytes,
                        WindowUpdateThresholdBytes = TlsTcpFlowTuning.WindowUpdateThresholdBytes(_flowReceiveWindowBytes),
                        MaxConcurrentFlows = _maxConcurrentFlows,
                        IdleTimeout = _options.IdleTimeout,
                        FlowOpenTimeout = _options.FlowOpenTimeout,
                    },
                    HandshakeTimeout = _options.HandshakeTimeout,
                    AdmissionTimeout = _options.AdmissionTimeout,
                    OnClosed = OnMuxClosed,
                });
                using (var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, cancellationToken))
                {
                    await candidate.StartAsync(token, sessionCts.Token).ConfigureAwait(false);
                }
                _session = candidate;
                Volatile.Write(ref _connectedRemoteEndPoint, new IPEndPoint(address, _endpoint.Port));
                client = null;
                candidate = null;
                StateSet(ClientRuntimeState.Connected);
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
                if (candidate is not null)
                {
                    try { await candidate.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
                if (client is not null)
                {
                    try { client.Dispose(); } catch (Exception) { }
                }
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

    /// <summary>
    /// Completes one standard TLS 1.3 handshake per carrier (same endpoint, server name, trust roots and ALPN),
    /// writes the in-TLS bundle preamble on each carrier and returns one ordered striped stream over all of them.
    /// The StreamCore admission then runs once over the aggregated stream, so authentication still covers the session.
    /// </summary>
    private async ValueTask<Stream> AuthenticateCarriersAsync(Stream primaryRaw, IPAddress address, CancellationToken handshakeToken)
    {
        var options = new TlsTcpClientAuthenticationOptions
        {
            TargetHost = _serverName,
            TrustRoots = _trustRoots,
            TimeProvider = _options.TimeProvider,
        };
        int count = CarrierCountOverride ?? TlsTcpCarrierTuning.Carriers();
        if (count < TlsTcpCarrierTuning.MinCarriers || count > TlsTcpCarrierTuning.MaxCarriers)
            throw new ArgumentOutOfRangeException(nameof(CarrierCountOverride));
        Console.Error.WriteLine("tls-tcp-carrier-tuning: carriers=" + count.ToString(CultureInfo.InvariantCulture));
        byte[] bundleId = RandomNumberGenerator.GetBytes(16);
        var established = new List<(Stream Tls, Action? Release)>(count);
        try
        {
            Stream primaryTls = await _options.StreamFactory.AuthenticateAsClientAsync(primaryRaw, options, handshakeToken).ConfigureAwait(false);
            established.Add((primaryTls, null));
            if (count > 1)
            {
                Task<(Stream Tls, Action Release)>[] extras = new Task<(Stream, Action)>[count - 1];
                for (int i = 0; i < extras.Length; i++)
                    extras[i] = OpenExtraCarrierAsync(address, options, handshakeToken);
                try
                {
                    (Stream Tls, Action Release)[] results = await Task.WhenAll(extras).ConfigureAwait(false);
                    foreach ((Stream Tls, Action Release) result in results) established.Add(result);
                }
                catch
                {
                    foreach (Task<(Stream Tls, Action Release)> task in extras)
                    {
                        if (!task.IsCompletedSuccessfully) continue;
                        try { task.Result.Release(); } catch (Exception) { }
                        try { task.Result.Tls.Dispose(); } catch (Exception) { }
                    }
                    throw;
                }
            }
            byte version = established.Count == 1
                ? TlsTcpBundleProtocol.RawSingleCarrierVersion
                : TlsTcpBundleProtocol.LegacyStripedVersion;
            for (int i = 0; i < established.Count; i++)
            {
                byte[] preamble = TlsTcpBundleProtocol.EncodePreamble(i, established.Count, bundleId, version);
                await established[i].Tls.WriteAsync(preamble, handshakeToken).ConfigureAwait(false);
                await established[i].Tls.FlushAsync(handshakeToken).ConfigureAwait(false);
            }
            // Single-carrier fast path: the mux writes directly into TLS records. No striped chunk framing,
            // bounded carrier Channel, per-chunk allocation or TaskCompletionSource hop is needed for N=1.
            if (established.Count == 1) return established[0].Tls;
            return new TlsTcpStripedStream(established);
        }
        catch
        {
            foreach ((Stream Tls, Action? Release) carrier in established)
            {
                try { carrier.Release?.Invoke(); } catch (Exception) { }
                try { carrier.Tls.Dispose(); } catch (Exception) { }
            }
            throw;
        }
    }

    private async Task<(Stream Tls, Action Release)> OpenExtraCarrierAsync(
        IPAddress address, TlsTcpClientAuthenticationOptions options, CancellationToken handshakeToken)
    {
        var client = new TcpClient(address.AddressFamily) { NoDelay = true };
        bool handover = false;
        try
        {
            TlsTcpSocketTuning.Apply(client);
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetimeToken, handshakeToken))
            {
                connectCts.CancelAfter(_options.ConnectTimeout);
                await client.ConnectAsync(new IPEndPoint(address, _endpoint.Port), connectCts.Token).ConfigureAwait(false);
            }
            Stream raw = client.GetStream();
            Stream tls = await _options.StreamFactory.AuthenticateAsClientAsync(raw, options, handshakeToken).ConfigureAwait(false);
            TcpClient owned = client;
            handover = true;
            return (tls, () => { try { tls.Dispose(); } catch (Exception) { } try { owned.Dispose(); } catch (Exception) { } });
        }
        finally
        {
            if (!handover)
            {
                try { client.Dispose(); } catch (Exception) { }
            }
        }
    }

    /// <summary>Opens one multiplexed TCP exit flow over the established TLS-TCP session.</summary>
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP session is not connected.");
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP session credential is no longer valid.");
        }
        byte[] open;
        try { open = TcpExitProtocol.EncodeRequest(request); }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TCP destination is not a supported numeric unicast endpoint.", exception);
        }
        TunnelClientSession? session = Volatile.Read(ref _session);
        if (session is null) throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP session has no established transport.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        try
        {
            TunnelFlow flow = await session.OpenFlowAsync(open, linked.Token).ConfigureAwait(false);
            return flow;
        }
        catch (TunnelOpenRejectedException exception)
        {
            throw MapExitStatus(exception.Status, new TlsTcpOpenRejectedException(exception.Status));
        }
        catch (TimeoutException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The TLS-TCP exit timed out opening the TCP flow.", exception);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP session closed before the TCP flow was established.", exception);
        }
        catch (IOException exception)
        {
            TunnelFlowMuxConnection? mux = session.Mux;
            if (mux is not null && mux.Completion.IsCompleted && Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP exit could not establish a TCP flow.", exception);
        }
    }

    /// <summary>Opens one bounded UDP association multiplexed over the shared TLS-TCP session.</summary>
    public async ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        EnsureDatagramOpenAllowed(cancellationToken);
        byte[] open;
        try { open = TunnelFlowOpenEnvelope.Encode(TunnelFlowKind.Udp, UdpExitProtocol.EncodeOpen(request)); }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The UDP destination is not a supported numeric unicast endpoint.", exception);
        }
        TunnelFlow flow = await OpenEnvelopeFlowAsync(open, icmp: false, "UDP", cancellationToken).ConfigureAwait(false);
        return new TlsTcpUdpFlow(flow, _options.UdpSendQueueCapacity, _options.UdpReceiveQueueCapacity);
    }

    /// <summary>Opens one ICMP/ICMPv6 echo flow multiplexed over the shared TLS-TCP session.</summary>
    public async ValueTask<IEntryIcmpFlow> OpenIcmpExitAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        EnsureDatagramOpenAllowed(cancellationToken);
        byte[] open;
        try { open = TunnelFlowOpenEnvelope.Encode(TunnelFlowKind.Icmp, IcmpExitProtocol.EncodeOpen(request)); }
        catch (ArgumentException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The ICMP destination is not a supported numeric unicast endpoint.", exception);
        }
        TunnelFlow flow = await OpenEnvelopeFlowAsync(open, icmp: true, "ICMP", cancellationToken).ConfigureAwait(false);
        return new TlsTcpIcmpFlow(flow, _options.IcmpEchoTimeout);
    }

    private void EnsureDatagramOpenAllowed(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP session is not connected.");
        if (_credential.IsDisposed || _credential.IsExpired(_options.TimeProvider.GetUtcNow()))
        {
            StateSet(ClientRuntimeState.Faulted);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP session credential is no longer valid.");
        }
    }

    private async ValueTask<TunnelFlow> OpenEnvelopeFlowAsync(byte[] open, bool icmp, string service, CancellationToken cancellationToken)
    {
        TunnelClientSession? session = Volatile.Read(ref _session);
        if (session is null) throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP session has no established transport.");
        TunnelFlow? flow = null;
        using var openCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _lifetimeToken);
        openCts.CancelAfter(_options.FlowOpenTimeout);
        try
        {
            flow = await session.OpenFlowAsync(open, openCts.Token).ConfigureAwait(false);
            (TunnelMessageReadStatus readStatus, byte[]? message) = await TunnelMessageFraming.ReadMessageAsync(flow, openCts.Token).ConfigureAwait(false);
            UdpExitStatus? status = null;
            if (readStatus is TunnelMessageReadStatus.Message && message is not null)
            {
                if (icmp)
                {
                    if (IcmpExitProtocol.TryDecodeServerMessage(message, out IcmpExitServerMessage? decoded, out _)
                        && decoded is IcmpExitServerMessage.StatusMessage statusMessage)
                        status = statusMessage.Status;
                }
                else
                {
                    if (UdpExitProtocol.TryDecodeServerMessage(message, out UdpExitServerMessage? decoded, out _)
                        && decoded is UdpExitServerMessage.StatusMessage statusMessage)
                        status = statusMessage.Status;
                }
            }
            if (status is null)
                throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The TLS-TCP exit returned an invalid {service} flow status.");
            if (status.Value != UdpExitStatus.Success)
                throw MapDatagramStatus(status.Value, service);
            TunnelFlow opened = flow;
            flow = null;
            return opened;
        }
        catch (TunnelOpenRejectedException exception)
        {
            throw MapExitStatus(exception.Status, new TlsTcpOpenRejectedException(exception.Status));
        }
        catch (TimeoutException exception)
        {
            throw new EntryFlowDispatchException(EntryFlowFailure.Timeout, $"The TLS-TCP exit timed out opening the {service} flow.", exception);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            bool closed = _lifetimeToken.IsCancellationRequested;
            throw new EntryFlowDispatchException(closed ? EntryFlowFailure.Unavailable : EntryFlowFailure.Timeout,
                closed ? $"The TLS-TCP session closed before the {service} flow was established." : $"The TLS-TCP exit timed out opening the {service} flow.", exception);
        }
        catch (EntryFlowDispatchException)
        {
            throw;
        }
        catch (IOException exception)
        {
            TunnelFlowMuxConnection? mux = session.Mux;
            if (mux is not null && mux.Completion.IsCompleted && Volatile.Read(ref _closing) == 0) StateSet(ClientRuntimeState.Unavailable);
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The TLS-TCP exit could not establish a {service} flow.", exception);
        }
        finally
        {
            if (flow is not null) await AbandonFlowAsync(flow).ConfigureAwait(false);
        }
    }

    private static async ValueTask AbandonFlowAsync(TunnelFlow flow)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            await flow.CompleteWritesAsync(cts.Token).ConfigureAwait(false);
        }
        catch (Exception) { }
        try { await flow.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private static EntryFlowDispatchException MapDatagramStatus(UdpExitStatus status, string service, Exception? inner = null) => status switch
    {
        UdpExitStatus.Denied => new EntryFlowDispatchException(EntryFlowFailure.Denied, $"The selected TLS-TCP exit denied this {service} destination.", inner),
        UdpExitStatus.ConnectFailed => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The TLS-TCP exit could not connect to the {service} target.", inner),
        UdpExitStatus.Timeout => new EntryFlowDispatchException(EntryFlowFailure.Timeout, $"The TLS-TCP exit timed out opening the {service} flow.", inner),
        UdpExitStatus.LimitExceeded => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The TLS-TCP exit cannot admit another {service} flow right now.", inner),
        UdpExitStatus.InvalidRequest => new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, $"The TLS-TCP exit rejected this {service} destination as invalid.", inner),
        UdpExitStatus.Unreachable => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The {service} target is unreachable through the TLS-TCP exit.", inner),
        UdpExitStatus.SocketFailed => new EntryFlowDispatchException(EntryFlowFailure.Failed, $"The TLS-TCP exit could not open the {service} socket.", inner),
        _ => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, $"The TLS-TCP exit returned an unsupported {service} status.", inner),
    };

    private static EntryFlowDispatchException MapExitStatus(TcpExitStatus status, Exception? inner = null) => status switch
    {
        TcpExitStatus.Denied => new EntryFlowDispatchException(EntryFlowFailure.Denied, "The selected TLS-TCP exit denied this TCP destination.", inner),
        TcpExitStatus.ConnectionRefused => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP exit could not connect because the target refused the connection.", inner),
        TcpExitStatus.Timeout => new EntryFlowDispatchException(EntryFlowFailure.Timeout, "The TLS-TCP exit timed out connecting to the TCP target.", inner),
        TcpExitStatus.ConnectFailed => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP exit could not connect to the TCP target.", inner),
        TcpExitStatus.LimitExceeded => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP exit cannot admit another TCP flow right now.", inner),
        TcpExitStatus.InvalidRequest => new EntryFlowDispatchException(EntryFlowFailure.InvalidTarget, "The TLS-TCP exit rejected this TCP destination as invalid.", inner),
        TcpExitStatus.Unavailable => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP exit is not available for this TCP flow.", inner),
        _ => new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The TLS-TCP exit returned an unsupported status.", inner),
    };

    private void OnMuxClosed(Exception? exception)
    {
        if (Volatile.Read(ref _closing) != 0 || Volatile.Read(ref _disposed) != 0) return;
        if (State != ClientRuntimeState.Connected) return;
        StateSet(exception is TunnelProtocolException ? ClientRuntimeState.Faulted : ClientRuntimeState.Unavailable);
    }

    /// <summary>Closes the TLS/TCP session and fails all open flows; subsequent opens fail closed.</summary>
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closing, 1) != 0) return;
        Volatile.Write(ref _state, (int)ClientRuntimeState.Closed);
        Volatile.Write(ref _connectedRemoteEndPoint, null);
        try { await _lifetimeCts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
        TunnelClientSession? session = Interlocked.Exchange(ref _session, null);
        if (session is not null)
        {
            try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    /// <summary>Closes the session, cancels its lifetime and releases cloned trust-root handles. Idempotent.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await CloseAsync().ConfigureAwait(false);
        try { _lifetimeCts.Dispose(); } catch (Exception) { }
        foreach (X509Certificate2 root in _trustRoots) { try { root.Dispose(); } catch (Exception) { } }
    }

    private void StateSet(ClientRuntimeState state)
    {
        if (Volatile.Read(ref _closing) != 0 && state is not (ClientRuntimeState.Closed or ClientRuntimeState.Faulted)) return;
        Volatile.Write(ref _state, (int)state);
    }
}
