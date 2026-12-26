using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Transport;

/// <summary>
/// Real latest-only raw-IP session client. The primary carrier is ordinary UDP to the configured
/// server; AddCarrierAsync/AddUdpPathAsync add further path endpoints to the same latest session.
/// StartAsync completes the v2 handshake and ML-KEM exchange before returning. DatagramReceived
/// delivers validated, reordered inner IPv4/IPv6 datagrams; SendAsync sends DATA/FRAG frames.
/// </summary>
public sealed class UdpTransportClient : IAsyncDisposable
{
    private sealed class ClientCarrierPath
    {
        public readonly byte PathId;
        public readonly ITransportDatagramCarrier Carrier;
        private readonly Channel<byte[]> _outbound = Channel.CreateUnbounded<byte[]>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false, AllowSynchronousContinuations = false });
        public readonly Task SendTask;

        public ClientCarrierPath(byte pathId, ITransportDatagramCarrier carrier,
            Action<byte, ReadOnlyMemory<byte>> received, Action<byte, Exception?> closed, Func<ClientCarrierPath, Task> sendLoop)
        {
            PathId = pathId;
            Carrier = carrier;
            carrier.DatagramReceived += datagram => received(pathId, datagram);
            carrier.Closed += error => closed(pathId, error);
            SendTask = carrier is UdpSocketDatagramCarrier ? Task.CompletedTask : sendLoop(this);
        }

        public bool Enqueue(byte[] wire) => _outbound.Writer.TryWrite(wire);
        public void Send(byte[] wire)
        {
            if (Carrier is UdpSocketDatagramCarrier udp) { udp.TrySend(wire); return; }
            Enqueue(wire);
        }
        public void Complete() => _outbound.Writer.TryComplete();
        public ChannelReader<byte[]> Reader => _outbound.Reader;
    }

    private readonly IPEndPoint _server;
    private readonly TransportOptions _options;
    private readonly UdpSocketDatagramCarrier _primaryCarrier;
    private readonly IPEndPoint _localEndPoint;
    private readonly object _gate = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly TaskCompletionSource _established = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Dictionary<byte, ClientCarrierPath> _carrierPaths = new();
    private ClientCarrierPath? _primaryPath;
    private byte[]? _clientPrivate;
    private byte[]? _clientPublic;
    private LatestSession? _session;
    private Exception? _failure;
    private DateTime _lastHelloAt;
    private DateTime _handshakeSentAt;
    private TimeSpan _retry = TimeSpan.FromMilliseconds(250);
    private BlockingDatagramPump? _tickPump;
    private long _handshakeInitiations;
    private long _handshakeRetransmits;
    private long _handshakesCompleted;
    private int _started;
    private int _nextPath = 1;
    private bool _disposed;
    private const long SkewSeconds = 120;

    public UdpTransportClient(IPEndPoint serverEndpoint, TransportOptions options)
        : this(serverEndpoint, options, configureSocket: null)
    {
    }

    /// <summary>
    /// Creates a client and invokes <paramref name="configureSocket"/> with the primary UDP socket immediately
    /// after it is created, before it is bound and before any handshake or data traffic. A host can use this
    /// hook to protect or otherwise configure the socket (for example with an Android VpnService descriptor);
    /// if the callback throws, the socket is disposed and construction fails.
    /// </summary>
    public UdpTransportClient(IPEndPoint serverEndpoint, TransportOptions options, Action<Socket>? configureSocket)
    {
        ArgumentNullException.ThrowIfNull(serverEndpoint);
        ArgumentNullException.ThrowIfNull(options);
        if (serverEndpoint.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("server endpoint must be IPv4 or IPv6", nameof(serverEndpoint));
        options.Validate();
        _server = serverEndpoint;
        _options = options;
        _primaryCarrier = new UdpSocketDatagramCarrier("udp-ipv4", serverEndpoint.AddressFamily, serverEndpoint, configureSocket);
        _localEndPoint = _primaryCarrier.LocalEndPoint;
    }

    /// <summary>Raised on a carrier thread with each validated, in-order raw-IP app datagram.</summary>
    public event Action<RawIpDatagram>? DatagramReceived;
    /// <summary>Raised with each ordered non-IP DATA/FRAG payload when its application framing is not raw IPv4/IPv6.</summary>
    public event Action<TransportPayload>? PayloadReceived;
    /// <summary>Raised with each authenticated outer STREAM packet, never held for DATA reorder. The token names a stream-layer connection.</summary>
    public event Action<TransportStreamPacket>? StreamPacketReceived;
    /// <summary>Raised when a path carrier closes (null is a graceful local close); remaining paths keep the session.</summary>
    public event Action<byte, Exception?>? PathClosed;

    /// <summary>
    /// Completes when this transport session ends. It faults with the session failure, or completes
    /// successfully when the client is disposed without a failure. Callers can await it to observe faults
    /// that happen after <see cref="StartAsync"/> returns.
    /// </summary>
    public Task Completion => _completion.Task;

    public uint SessionId
    {
        get { lock (_gate) return _session?.SessionId ?? 0; }
    }

    public IPEndPoint LocalEndPoint => _localEndPoint;
    public IPEndPoint ServerEndPoint => _server;

    public bool IsEstablished
    {
        get { lock (_gate) return _session is { IsEstablished: true, IsClosed: false } && _failure == null; }
    }

    /// <summary>Latest capabilities agreed with the server for the live session (0 before the handshake response).</summary>
    public ulong NegotiatedCapabilities
    {
        get { lock (_gate) return _session?.NegotiatedCapabilities ?? 0; }
    }

    public bool SupportsStream
    {
        get { lock (_gate) return _session?.SupportsStream == true; }
    }

    public bool SupportsStreamDatagrams
    {
        get { lock (_gate) return _session?.SupportsStreamDatagrams == true; }
    }

    public bool SupportsCap310
    {
        get { lock (_gate) return _session?.SupportsCap310 == true; }
    }

    /// <summary>Path ids whose local carrier is enabled and which peer reports/probes have not marked dead.</summary>
    public IReadOnlyList<byte> GetActivePaths()
    {
        lock (_gate) return _session?.GetActivePaths() ?? Array.Empty<byte>();
    }

    /// <summary>Largest single stream-layer packet for this token at this instant (changes as fields and token familiarity change).</summary>
    public int GetMaxStreamPayload(uint token)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_session == null) throw new InvalidOperationException("client is not started");
            return _session.MaxStreamPayload(token);
        }
    }

    public string? LastError
    {
        get { lock (_gate) return _failure?.Message; }
    }

    /// <summary>Per-path measurements and delivery counters for this session.</summary>
    public IReadOnlyList<TransportPathStatistics> PathStatistics
    {
        get { lock (_gate) return _session?.PathStatistics ?? Array.Empty<TransportPathStatistics>(); }
    }

    public TransportCounters Statistics
    {
        get
        {
            lock (_gate)
            {
                TransportCounters snapshot = _session != null ? _session.Statistics() : new TransportCounters();
                return snapshot with
                {
                    HandshakeInitiations = Interlocked.Read(ref _handshakeInitiations),
                    HandshakeRetransmits = Interlocked.Read(ref _handshakeRetransmits),
                    HandshakesCompleted = Interlocked.Read(ref _handshakesCompleted),
                };
            }
        }
    }

    /// <summary>Runs the handshake and the PQ exchange; returns once the session is established or throws.</summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("client already started");
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _clientPrivate = new byte[32];
            _clientPublic = new byte[32];
            X25519Agreement.GenerateKeyPair(_clientPrivate, _clientPublic);
            _retry = TimeSpan.FromMilliseconds(250);
            if (!_primaryCarrier.IsOpen) throw new InvalidOperationException("primary UDP carrier is already closed");
            var primary = new ClientCarrierPath(0, _primaryCarrier, OnCarrierDatagram, OnCarrierClosed, RunCarrierSendLoopAsync);
            _primaryPath = primary;
            _carrierPaths.Add(0, primary);
            _primaryCarrier.Start();
            Interlocked.Increment(ref _handshakeInitiations);
            SendHelloLocked(DateTime.UtcNow);
            _tickPump = new BlockingDatagramPump("latest-client", null, null, 10, TickOnce, OnTickFault);
            _tickPump.Start();
        }
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.ConnectTimeout);
        try
        {
            await _established.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Exception timeout = new TimeoutException("transport session was not established within " + _options.ConnectTimeout);
            lock (_gate) FailLocked(timeout.Message, timeout);
            throw timeout;
        }
        catch (OperationCanceledException)
        {
            lock (_gate) FailLocked("client start was cancelled");
            throw;
        }
    }

    /// <summary>Sends one raw IPv4/IPv6 datagram (already carrying its IP header).</summary>
    public Task SendAsync(ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendRawIp(rawIp.ToArray(), DateTime.UtcNow);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Sends one opaque app payload on the forced active path as DATA/FRAG, with outer FEC/HARQ/reorder.
    /// A payload that parses as raw IPv4/IPv6 is delivered at the peer as DatagramReceived; other bytes arrive as PayloadReceived.
    /// </summary>
    public Task SendPayloadAsync(ReadOnlyMemory<byte> payload, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendPayload(payload.ToArray(), path, DateTime.UtcNow);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Sends one opaque upstream stream-layer packet in an outer latest STREAM frame on the forced active path.
    /// STREAM is single-datagram, bypasses outer FEC and application reorder, and requires negotiated CapStream.
    /// The token is a non-zero StreamConnection token: the first use is long, later ones become short once the peer has said it.
    /// </summary>
    public Task SendStreamPacketAsync(uint token, ReadOnlyMemory<byte> streamPacket, byte path = 0, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
            if (_session == null) throw new InvalidOperationException("client is not started");
            if (!_session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = _session.SendStreamPacket(token, streamPacket.ToArray(), path, DateTime.UtcNow);
            CheckSessionFaultLocked(_session);
            DispatchWiresLocked(wires);
        }
        return Task.CompletedTask;
    }

    /// <summary>
    /// Adds an independent UDP socket bound to an ephemeral local port as the next latest session path.
    /// The peer learns the path from the authenticated session packet header and replies to this endpoint.
    /// </summary>
    public async Task<byte> AddUdpPathAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
        }
        var carrier = new UdpSocketDatagramCarrier("udp-ipv4", _server.AddressFamily, _server);
        try
        {
            return await AddCarrierAsync(carrier, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await carrier.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Adds an open carrier as the next free path (path 1..15) of this established session.</summary>
    public Task<byte> AddCarrierAsync(ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            byte path = 0;
            bool found = false;
            for (int candidate = 1; candidate < PacketLayer.MaxPaths; candidate++)
            {
                if (_carrierPaths.ContainsKey((byte)candidate)) continue;
                path = (byte)candidate;
                found = true;
                break;
            }
            if (!found) throw new InvalidOperationException("latest v2 session already has the maximum of 16 paths");
            if (path >= _nextPath) _nextPath = path + 1;
            AttachCarrierLocked(path, carrier);
            return Task.FromResult(path);
        }
    }

    /// <summary>
    /// Attaches a carrier for an implicitly chosen path id (1..15) after its path has been negotiated
    /// out of band, for example a handshake-carried PathJoin. Fails if that path id is already in use.
    /// </summary>
    public Task AttachCarrierAsync(byte path, ITransportDatagramCarrier carrier, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureCanAddPathsLocked();
            if (path is 0 or >= PacketLayer.MaxPaths) throw new ArgumentOutOfRangeException(nameof(path), "new carrier paths must be 1..15; path 0 is the primary UDP carrier");
            if (_carrierPaths.ContainsKey(path)) throw new InvalidOperationException("session path " + path + " is already attached");
            AttachCarrierLocked(path, carrier);
            return Task.CompletedTask;
        }
    }

    private void EnsureCanAddPathsLocked()
    {
        if (_failure != null) throw new InvalidOperationException("client failed: " + _failure.Message, _failure);
        if (_session == null || !_session.IsEstablished || _session.IsClosed) throw new InvalidOperationException("client session is not established");
    }

    private void AttachCarrierLocked(byte path, ITransportDatagramCarrier carrier)
    {
        if (!carrier.IsOpen) throw new InvalidOperationException("carrier is not open");
        var entry = new ClientCarrierPath(path, carrier, OnCarrierDatagram, OnCarrierClosed, RunCarrierSendLoopAsync);
        _carrierPaths.Add(path, entry);
        try
        {
            if (carrier is UdpSocketDatagramCarrier udp) udp.Start();
        }
        catch
        {
            _carrierPaths.Remove(path);
            entry.Complete();
            throw;
        }
        _session!.EnablePath(path);
    }

    private void OnCarrierDatagram(byte expectedPath, ReadOnlyMemory<byte> wire)
    {
        byte[] datagram = wire.ToArray();
        List<RawIpDatagram>? ready = null;
        List<TransportPayload>? payloads = null;
        List<TransportStreamPacket>? streams = null;
        bool becameEstablished = false;
        lock (_gate)
        {
            if (_disposed || _failure != null) return;
            if (!_carrierPaths.TryGetValue(expectedPath, out ClientCarrierPath? source)) return;
            DateTime now = DateTime.UtcNow;
            if (_session == null)
            {
                if (expectedPath != 0) return;
                HandleHandshakeResponseLocked(datagram, now);
            }
            else
            {
                if (PacketLayer.PathOf(datagram) != expectedPath) return;
                LatestSession session = _session;
                DispatchWiresLocked(session.HandleDatagram(datagram, now));
                CheckSessionFaultLocked(session);
                ready = session.TakeReady();
                payloads = session.TakeReadyPayloads();
                streams = session.TakeReadyStreamPackets();
                if (session.IsEstablished && Interlocked.Read(ref _handshakesCompleted) == 0)
                {
                    Interlocked.Exchange(ref _handshakesCompleted, 1);
                    becameEstablished = true;
                }
            }
        }
        if (becameEstablished) _established.TrySetResult();
        RaiseReady(ready);
        RaisePayloads(payloads);
        RaiseStreams(streams);
    }

    private void OnCarrierClosed(byte path, Exception? error)
    {
        Action<byte, Exception?>? handler = PathClosed;
        lock (_gate)
        {
            if (_disposed) return;
            if (!_carrierPaths.Remove(path, out ClientCarrierPath? entry)) return;
            entry.Complete();
            _session?.DisablePath(path);
            if (_carrierPaths.Count == 0 && _session != null && _failure == null && !_session.IsClosed)
                FailLocked("all session carriers closed" + (error != null ? ": " + error.Message : string.Empty), error);
        }
        if (handler != null)
        {
            try { handler(path, error); } catch { }
        }
    }

    private async Task RunCarrierSendLoopAsync(ClientCarrierPath path)
    {
        try
        {
            while (await path.Reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
            {
                while (path.Reader.TryRead(out byte[]? wire))
                {
                    try
                    {
                        await path.Carrier.SendAsync(wire, _cts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_cts.IsCancellationRequested) { return; }
                    catch (Exception ex)
                    {
                        OnCarrierClosed(path.PathId, ex);
                        return;
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (ChannelClosedException) { }
        catch (Exception ex)
        {
            OnCarrierClosed(path.PathId, ex);
        }
    }

    private void DispatchWiresLocked(List<byte[]> wires)
    {
        foreach (byte[] wire in wires) DispatchWireLocked(wire);
    }

    private void DispatchWireLocked(byte[] wire)
    {
        byte path = wire.Length >= 5 ? (byte)(wire[4] & 0x7f) : (byte)0;
        if (_carrierPaths.TryGetValue(path, out ClientCarrierPath? entry)) entry.Send(wire);
    }

    private void SendHelloLocked(DateTime now)
    {
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        byte[] hello = HandshakeCodec.BuildInit(_options.Psk, _clientPublic!, timestamp, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.OfferedBy(_options));
        if (_primaryPath == null) throw new InvalidOperationException("primary carrier path is not attached");
        _primaryPath.Send(hello);
        _lastHelloAt = now;
        _handshakeSentAt = now;
    }

    private void FailLocked(string message, Exception? error = null)
    {
        if (_disposed) return;
        _failure ??= error ?? new InvalidOperationException(message);
        _established.TrySetException(_failure);
        _completion.TrySetException(_failure);
        _session?.Close();
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
    }

    private void CheckSessionFaultLocked(LatestSession session)
    {
        if (session.FaultReason != null && _failure == null) FailLocked("session failed: " + session.FaultReason);
    }

    private void HandleHandshakeResponseLocked(byte[] datagram, DateTime now)
    {
        HandshakeError error = HandshakeCodec.TryParseResponse(datagram, _options.Psk, _clientPublic!, out HandshakeResponseMessage? message);
        if (error != HandshakeError.None || message == null) return;
        long nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(nowSeconds - message.TimestampSeconds) > SkewSeconds)
        {
            FailLocked("handshake response timestamp is outside the allowed skew");
            return;
        }
        if (message.SessionId == 0)
        {
            FailLocked("server refused the handshake (versions " + string.Join(",", message.Versions) + ")");
            return;
        }
        if (message.Versions.Length != 1 || message.Versions[0] != LatestCapabilities.Version)
        {
            FailLocked("server did not select latest protocol version 2");
            return;
        }
        if ((message.Capabilities & LatestCapabilities.Required) != LatestCapabilities.Required)
        {
            FailLocked("server does not offer both CapPq and Cap312");
            return;
        }
        if (message.Ephemeral.Length != 32) return;
        byte[] shared = X25519Agreement.DeriveSharedSecret(_clientPrivate!, message.Ephemeral);
        TimeSpan rtt = now - _handshakeSentAt;
        if (rtt < TimeSpan.FromMilliseconds(1)) rtt = TimeSpan.FromMilliseconds(100);
        if (rtt > TimeSpan.FromSeconds(2)) rtt = TimeSpan.FromSeconds(2);
        var session = new LatestSession(_options.Psk, isClient: true, message.SessionId, _clientPublic!, message.Ephemeral, shared,
            LatestCapabilities.OfferedBy(_options), message.Capabilities, _options, now, rtt);
        _session = session;
        DispatchWiresLocked(session.Begin(now));
    }

    private void TickOnce()
    {
        List<RawIpDatagram>? ready = null;
        List<TransportPayload>? payloads = null;
        List<TransportStreamPacket>? streams = null;
        bool becameEstablished = false;
        lock (_gate)
        {
            if (_disposed || _failure != null) return;
            DateTime now = DateTime.UtcNow;
            if (_session == null)
            {
                if (_clientPublic != null && now - _lastHelloAt >= _retry)
                {
                    SendHelloLocked(now);
                    Interlocked.Increment(ref _handshakeRetransmits);
                    TimeSpan doubled = TimeSpan.FromTicks(_retry.Ticks * 2);
                    _retry = doubled > TimeSpan.FromSeconds(2) ? TimeSpan.FromSeconds(2) : doubled;
                }
                return;
            }
            LatestSession session = _session;
            DispatchWiresLocked(session.Tick(now));
            CheckSessionFaultLocked(session);
            ready = session.TakeReady();
            payloads = session.TakeReadyPayloads();
            streams = session.TakeReadyStreamPackets();
            if (session.IsEstablished && Interlocked.Read(ref _handshakesCompleted) == 0)
            {
                Interlocked.Exchange(ref _handshakesCompleted, 1);
                becameEstablished = true;
            }
        }
        if (becameEstablished) _established.TrySetResult();
        RaiseReady(ready);
        RaisePayloads(payloads);
        RaiseStreams(streams);
    }

    private void OnTickFault(Exception ex)
    {
        lock (_gate) { if (!_disposed) FailLocked("client tick loop failed: " + ex.Message, ex); }
    }

    private void RaiseReady(List<RawIpDatagram>? ready)
    {
        if (ready == null || ready.Count == 0) return;
        Action<RawIpDatagram>? handler = DatagramReceived;
        if (handler == null) return;
        foreach (RawIpDatagram datagram in ready)
        {
            try { handler(datagram); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaisePayloads(List<TransportPayload>? payloads)
    {
        if (payloads == null || payloads.Count == 0) return;
        Action<TransportPayload>? handler = PayloadReceived;
        if (handler == null) return;
        foreach (TransportPayload payload in payloads)
        {
            try { handler(payload); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    private void RaiseStreams(List<TransportStreamPacket>? streams)
    {
        if (streams == null || streams.Count == 0) return;
        Action<TransportStreamPacket>? handler = StreamPacketReceived;
        if (handler == null) return;
        foreach (TransportStreamPacket packet in streams)
        {
            try { handler(packet); }
            catch { /* a consumer callback must not kill the receive loop */ }
        }
    }

    public async ValueTask DisposeAsync()
    {
        List<ClientCarrierPath> paths;
        BlockingDatagramPump? tickPump;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            paths = new List<ClientCarrierPath>(_carrierPaths.Values);
            _carrierPaths.Clear();
            tickPump = _tickPump;
            _tickPump = null;
            try { _cts.Cancel(); } catch (ObjectDisposedException) { }
            if (Volatile.Read(ref _started) == 1)
                _established.TrySetException(new ObjectDisposedException(nameof(UdpTransportClient)));
            _session?.Dispose();
            _session = null;
        }
        if (tickPump != null)
        {
            tickPump.Stop();
            tickPump.Dispose();
        }
        var tasks = new List<Task>();
        foreach (ClientCarrierPath path in paths)
        {
            path.Complete();
            tasks.Add(path.SendTask);
        }
        foreach (ClientCarrierPath path in paths)
        {
            try { await path.Carrier.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        try { await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        _completion.TrySetResult();
    }
}
