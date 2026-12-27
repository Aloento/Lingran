using System.Globalization;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Crypto;
using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using TsubasaSharp.Socks5;
using TsubasaSharp.Transport;
using TsubasaSharp.UpstreamStreams;
using UpstreamStreamResetException = TsubasaSharp.UpstreamStreams.StreamResetException;

namespace TsubasaSharp.Cli;

/// <summary>
/// Latest-only relay stream host. One UdpTransportServer owns all latest sessions and paths; each
/// session multiplexes opaque outer STREAM tokens onto independent upstream StreamConnections. Each
/// accepted StreamChannel dials one TCP target or a udp: datagram-only target. No legacy Session,
/// TSMS/1 mux, private relay datagram or private Layer 3 path is used.
/// </summary>
internal sealed class RelayTransportHost : IAsyncDisposable
{
    public const ulong PublicCapabilities = ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312;
    private sealed class SessionState
    {
        public readonly uint Id;
        public readonly CancellationTokenSource Stop;
        public readonly Dictionary<uint, StreamState> Streams = new();
        public bool LoggedEstablished;
        public ulong Capabilities;
        public bool LookComesBack;
        public bool LookRestPending;
        public long LastRelayActivity;
        public SessionState(uint id, CancellationToken hostToken)
        {
            Id = id;
            Stop = CancellationTokenSource.CreateLinkedTokenSource(hostToken);
        }
    }

    private sealed class StreamState
    {
        public readonly SessionState Session;
        public readonly uint Token;
        public readonly StreamConnection Connection;
        public StreamState(SessionState session, uint token, RelayTransportHost host)
        {
            Session = session;
            Token = token;
            Connection = new StreamConnection(new StreamConnectionOptions
            {
                IsClient = false,
                Reads312 = true,
                Reads310 = true,
                PathProvider = () => host.GetPaths(session.Id, token),
            }, packet => host.SendStream(session.Id, token, packet, 0));
        }
    }

    private readonly UdpTransportServer _server;
    private readonly RelayUdpFront? _front;
    private readonly RelayFakeTcpLookFront? _fakeTcpLook;
    private readonly RelayFakeTcpCarrierFront? _fakeTcpPlain;
    private readonly ObfsCodec? _ownedObfs;
    private readonly CancellationTokenSource _stop = new();
    private readonly object _gate = new();
    private readonly Dictionary<uint, SessionState> _sessions = new();
    private readonly PeerTaskTracker _tasks;
    private readonly Action<uint>? _onSessionClosed;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _lookRestSilence;
    private readonly Task _tickTask;
    private int _disposed;

    public RelayTransportHost(IPEndPoint listen, ReadOnlyMemory<byte> psk, int maxPeers, PeerTaskTracker? tasks,
        Action<uint>? onSessionClosed, ObfsCodec? obfs = null, IPEndPoint? lookSite = null,
        LookFirstFlightShape? lookShape = null, TimeProvider? timeProvider = null, CarrierSelectionMode carrier = CarrierSelectionMode.Udp,
        TimeSpan? lookRestSilence = null)
    {
        if (listen.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("relay listen endpoint must be IPv4 or IPv6", nameof(listen));
        if (maxPeers < 1) throw new ArgumentOutOfRangeException(nameof(maxPeers));
        if (psk.Length != 32) throw new ArgumentException("PSK must be exactly 32 bytes", nameof(psk));
        _tasks = tasks ?? new PeerTaskTracker();
        _onSessionClosed = onSessionClosed;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _lookRestSilence = lookRestSilence ?? TimeSpan.FromMilliseconds(30812.5);
        if (_lookRestSilence <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(lookRestSilence));
        bool fakeTcpLook = carrier == CarrierSelectionMode.FakeTcp && lookSite is not null;
        var options = new TransportOptions
        {
            Psk = psk.ToArray(),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = false,
            ReorderEnabled = false,
            MaxSessions = maxPeers,
            RequireDeclaredSource = false,
            // A fake-TCP look carrier reports its close. The Transport only suspends on that loss;
            // UDP has no close signal, so this host retires idle look sessions explicitly below.
            RestOnCarrierLoss = fakeTcpLook,
        };
        _server = new UdpTransportServer(options);
        try
        {
            ObfsCodec ingressObfs = obfs ?? (_ownedObfs = new ObfsCodec(psk.Span));
            ulong lookOffered = lookSite is not null ? ProtocolV2.LookImplementedCapabilities : LatestCapabilities.OfferedBy(options);
            _front = new RelayUdpFront(listen, _server, ingressObfs, psk, lookSite, lookShape, timeProvider,
                lookOffered, OnLookSessionAdopted);
            if (carrier == CarrierSelectionMode.FakeTcp && lookSite is not null)
            {
                _fakeTcpLook = new RelayFakeTcpLookFront(
                    new IPEndPoint(_front.LocalEndPoint.Address, _front.LocalEndPoint.Port), _server, psk,
                    lookOffered, _timeProvider, OnLookSessionAdopted);
            }
            else if (carrier is CarrierSelectionMode.Auto or CarrierSelectionMode.FakeTcp)
            {
                FakeTcpCapability capability = FakeTcpCapabilities.Probe(_front.LocalEndPoint.AddressFamily);
                if (capability.Supported)
                {
                    _fakeTcpPlain = new RelayFakeTcpCarrierFront(
                        new IPEndPoint(_front.LocalEndPoint.Address, _front.LocalEndPoint.Port), _server, psk,
                        LatestCapabilities.OfferedBy(options), timeProvider);
                }
                else if (carrier == CarrierSelectionMode.FakeTcp)
                {
                    throw new PlatformNotSupportedException("fake-TCP relay ingress is unavailable: " + capability.Detail);
                }
                else
                {
                    CliLog.Info("relay", $"carrier auto: fake-TCP unavailable ({capability.Detail}); serving UDP only");
                }
            }
        }
        catch
        {
            _ownedObfs?.Dispose();
            _ = _server.DisposeAsync();
            throw;
        }
        _server.SessionOpened += OnSessionOpened;
        _server.SessionUpdated += OnSessionUpdated;
        _server.SessionClosed += OnSessionClosed;
        _server.StreamPacketReceived += OnStreamPacket;
        _tickTask = Task.Run(TickLoopAsync);
    }

    /// <summary>
    /// Attaches the relay stream engine to an already constructed UdpTransportServer owned by another
    /// runtime (for example the raw-IP gateway). No UDP socket, obfs or fake-TCP ingress is created or
    /// started here. The caller starts and disposes the server; this host only unsubscribes and disposes
    /// its own stream connections, sessions and tick loop.
    /// </summary>
    internal RelayTransportHost(UdpTransportServer server, PeerTaskTracker? tasks = null,
        Action<uint>? onSessionClosed = null, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(server);
        _server = server;
        _tasks = tasks ?? new PeerTaskTracker();
        _onSessionClosed = onSessionClosed;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _lookRestSilence = TimeSpan.FromSeconds(29);
        _server.SessionOpened += OnSessionOpened;
        _server.SessionUpdated += OnSessionUpdated;
        _server.SessionClosed += OnSessionClosed;
        _server.StreamPacketReceived += OnStreamPacket;
        _tickTask = Task.Run(TickLoopAsync);
    }

    public IPEndPoint LocalEndPoint => _front?.LocalEndPoint ?? _server.LocalEndPoint;
    internal string CarrierSummary => _fakeTcpLook is not null || _fakeTcpPlain is not null ? "udp,fake-tcp" : "udp";
    internal bool FakeTcpIngressEnabled => _fakeTcpLook is not null || _fakeTcpPlain is not null;
    public int ActiveSessions => _server.ActiveSessionCount;
    internal IReadOnlyList<byte> GetActivePaths(uint sessionId) => _server.GetActivePaths(sessionId);
    internal IReadOnlyList<TransportPathStatistics> GetPathStatistics(uint sessionId) => _server.GetPathStatistics(sessionId);
    internal bool IsSessionResting(uint sessionId) => _server.IsSessionResting(sessionId);
    internal ServerRestStatus? GetRestStatus(uint sessionId) => _server.GetRestStatus(sessionId);
    internal TimeSpan LookRestSilence => _lookRestSilence;

    public async Task StartAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (_front is null) return;
        await _server.StartAsync(ct).ConfigureAwait(false);
        _front.Start(ct);
        _fakeTcpLook?.Start(ct);
        _fakeTcpPlain?.Start(ct);
    }

    private SessionState GetOrCreateSessionLocked(uint sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out SessionState? session))
        {
            session = new SessionState(sessionId, _stop.Token);
            _sessions.Add(sessionId, session);
        }
        return session;
    }

    private void OnSessionOpened(ServerSessionInfo info)
    {
        if (info.IsEstablished)
        {
            MarkEstablished(info);
            return;
        }
        lock (_gate) _ = GetOrCreateSessionLocked(info.SessionId);
    }

    private void OnSessionUpdated(ServerSessionInfo info)
    {
        if (!info.IsEstablished) return;
        MarkEstablished(info);
    }

    private void MarkEstablished(ServerSessionInfo info)
    {
        bool log = false;
        lock (_gate)
        {
            SessionState session = GetOrCreateSessionLocked(info.SessionId);
            session.Capabilities = info.NegotiatedCapabilities;
            if (!session.LoggedEstablished) { session.LoggedEstablished = true; log = true; }
        }
        if (log)
        {
            CliLog.Info("relay", $"session {info.SessionId:x8}: post-quantum exchange complete; keys installed");
            CliLog.Info("relay", $"session {info.SessionId:x8} established peer={info.RemoteEndPoint} caps=0x{info.NegotiatedCapabilities:x} stream=upstream udp=stream");
        }
    }

    private void OnSessionClosed(SessionEnded ended)
    {
        SessionState? session;
        List<StreamState> streams = new();
        lock (_gate)
        {
            if (_sessions.Remove(ended.SessionId, out session)) streams.AddRange(session.Streams.Values);
            else session = null;
        }
        if (session is null) return;
        try { session.Stop.Cancel(); } catch (ObjectDisposedException) { }
        foreach (StreamState stream in streams)
        {
            try { stream.Connection.Close(); } catch { }
        }
        CliLog.Info("relay", $"session {ended.SessionId:x8} closed: {ended.Reason}");
        try { _onSessionClosed?.Invoke(ended.SessionId); }
        catch (Exception ex) { CliLog.Error("relay", $"session {ended.SessionId:x8} closed callback failed: {ex.Message}"); }
    }

    /// <summary>Marks a look session whose handshake negotiated the relay-owned CapBack rest lifecycle.</summary>
    private void OnLookSessionAdopted(uint sessionId, bool comesBack)
    {
        long now = _timeProvider.GetTimestamp();
        lock (_gate)
        {
            SessionState session = GetOrCreateSessionLocked(sessionId);
            session.LookComesBack = comesBack;
            session.LastRelayActivity = now;
        }
    }

    private void TouchRelayActivity(uint sessionId)
    {
        long now = _timeProvider.GetTimestamp();
        lock (_gate)
        {
            if (_sessions.TryGetValue(sessionId, out SessionState? session))
            {
                session.LastRelayActivity = now;
                session.LookRestPending = false;
            }
        }
    }

    private void OnStreamPacket(ServerStreamPacket packet)
    {
        StreamState? stream;
        TouchRelayActivity(packet.SessionId);
        lock (_gate)
        {
            if (_sessions.TryGetValue(packet.SessionId, out SessionState? session) == false)
            {
                // Session events and stream packets originate on the server loop; tolerate either order.
                session = GetOrCreateSessionLocked(packet.SessionId);
                session.Capabilities = _server.GetNegotiatedCapabilities(packet.SessionId);
            }
            if (!session.Streams.TryGetValue(packet.Token, out stream))
            {
                stream = new StreamState(session, packet.Token, this);
                session.Streams.Add(packet.Token, stream);
                Task accept = AcceptLoopAsync(session, stream);
                _tasks.Add(accept);
                _ = ObserveLoopAsync(accept, $"stream token {packet.Token:x8} accept loop");
            }
        }
        try { stream.Connection.ReceivePacket(packet.PathId, packet.Payload); }
        catch (Exception ex) { CliLog.Error("relay", $"stream token {packet.Token:x8} receive failed: {ex.Message}"); }
    }

    private async Task AcceptLoopAsync(SessionState session, StreamState stream)
    {
        CancellationToken ct = session.Stop.Token;
        while (!ct.IsCancellationRequested && !stream.Connection.IsClosed)
        {
            StreamChannel channel;
            try { channel = await stream.Connection.AcceptAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (StreamConnectionClosedException) { break; }
            catch (ObjectDisposedException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested) CliLog.Error("relay", $"stream token {stream.Token:x8} accept failed: {ex.Message}");
                break;
            }
            Task serve = ServeChannelAsync(session, stream, channel, ct);
            _tasks.Add(serve);
            _ = ObserveLoopAsync(serve, $"stream id {channel.Id}");
        }
    }

    private static async Task ObserveLoopAsync(Task task, string label)
    {
        try { await task.ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (Exception ex) { CliLog.Error("relay", $"{label} loop ended: {ex.Message}"); }
    }

    private IReadOnlyList<StreamPathEndpoint> GetPaths(uint sessionId, uint token)
    {
        IReadOnlyList<byte> ids = _server.GetActivePaths(sessionId);
        if (ids.Count == 0) return Array.Empty<StreamPathEndpoint>();
        var paths = new StreamPathEndpoint[ids.Count];
        for (int i = 0; i < ids.Count; i++)
        {
            byte path = ids[i];
            paths[i] = new StreamPathEndpoint(path, packet => SendStream(sessionId, token, packet, path));
        }
        return paths;
    }

    private void SendStream(uint sessionId, uint token, ReadOnlyMemory<byte> packet, byte path)
    {
        TouchRelayActivity(sessionId);
        try
        {
            Task send = _server.SendStreamPacketAsync(sessionId, token, packet, path);
            if (!send.IsCompletedSuccessfully) _ = ObserveSendAsync(send, sessionId, token, path);
        }
        catch (Exception ex) { OnStreamSendFailure(ex, sessionId, token, path); }
    }

    private async Task ObserveSendAsync(Task send, uint sessionId, uint token, byte path)
    {
        try { await send.ConfigureAwait(false); }
        catch (Exception ex) { OnStreamSendFailure(ex, sessionId, token, path); }
    }

    private void OnStreamSendFailure(Exception ex, uint sessionId, uint token, byte path)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (ex is InvalidOperationException or ArgumentException && !_server.GetActivePaths(sessionId).Contains(path)) return;
        CliLog.Error("relay", $"session {sessionId:x8} stream token {token:x8} send path={path} failed: {ex.Message}");
    }

    private async Task TickLoopAsync()
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(5));
        try
        {
            while (await timer.WaitForNextTickAsync(_stop.Token).ConfigureAwait(false))
            {
                List<StreamConnection> connections = new();
                lock (_gate)
                {
                    foreach (SessionState session in _sessions.Values)
                        foreach (StreamState stream in session.Streams.Values)
                            connections.Add(stream.Connection);
                }
                foreach (StreamConnection connection in connections)
                {
                    try { if (!connection.IsClosed) connection.Tick(); }
                    catch (Exception ex) { CliLog.Error("relay", $"stream tick failed: {ex.Message}"); }
                }
                List<uint> restCandidates = new();
                long now = _timeProvider.GetTimestamp();
                lock (_gate)
                {
                    foreach (SessionState session in _sessions.Values)
                    {
                        if (!session.LookComesBack || session.LookRestPending || !session.LoggedEstablished || session.LastRelayActivity == 0) continue;
                        if (_timeProvider.GetElapsedTime(session.LastRelayActivity, now) < _lookRestSilence) continue;
                        session.LookRestPending = true;
                        restCandidates.Add(session.Id);
                    }
                }
                foreach (uint sessionId in restCandidates)
                {
                    try
                    {
                        ServerRestStatus status = await _server.RetainSessionAsync(sessionId, cancellationToken: _stop.Token).ConfigureAwait(false);
                        CliLog.Info("relay", $"look session {sessionId:x8} resting until {status.UntilUtc:o}");
                    }
                    catch (OperationCanceledException) when (_stop.IsCancellationRequested) { break; }
                    catch (InvalidOperationException)
                    {
                        lock (_gate) if (_sessions.TryGetValue(sessionId, out SessionState? session)) session.LookRestPending = false;
                    }
                    catch (Exception ex)
                    {
                        lock (_gate) if (_sessions.TryGetValue(sessionId, out SessionState? session)) session.LookRestPending = false;
                        CliLog.Error("relay", $"look session {sessionId:x8} could not rest: {ex.Message}");
                    }
                }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
    }

    private async Task ServeChannelAsync(SessionState session, StreamState stream, StreamChannel channel, CancellationToken ct)
    {
        string address = channel.Address;
        if (!TryParseUpstreamAddress(address, out string host, out int port, out bool datagram))
        {
            try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
            CliLog.Info("relay", $"stream id={channel.Id} rejected malformed target address");
            return;
        }
        if (datagram)
        {
            if (!_server.SupportsStreamDatagrams(session.Id))
            {
                try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} rejected udp: target without CapDatagram");
                return;
            }
            CliLog.Info("relay", $"stream id={channel.Id} accepted target=udp:{host}:{port}");
            await UpstreamDatagramRelay.RunAsync(channel, host, port, stream.Connection.MaxDatagramSize, ct).ConfigureAwait(false);
            return;
        }
        if (string.Equals(host, "health.tsubasa.invalid", StringComparison.Ordinal) && port == 1)
        {
            try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
            return;
        }
        ISocks5Connection? exit = null;
        RelayStreamConnection? local = null;
        bool accepted = false;
        try
        {
            var target = new Socks5Target(AddressTypeFor(host), host, port);
            exit = await TcpSocks5Connection.ConnectAsync(target, ct).ConfigureAwait(false);
            accepted = true;
            local = new RelayStreamConnection(new StreamChannelStream(channel));
            CliLog.Info("relay", $"stream id={channel.Id} accepted target={host}:{port}");
            using var abort = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task up = PumpAsync(local, exit, abort, abort.Token);
            Task down = PumpAsync(exit, local, abort, abort.Token);
            await Task.WhenAll(up, down).ConfigureAwait(false);
            CliLog.Info("relay", $"stream id={channel.Id} closed target={host}:{port}");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (SocketException ex)
        {
            if (!accepted)
            {
                try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} target={host}:{port} rejected ({ex.SocketErrorCode})");
            }
            else
            {
                try { channel.Reset(StreamResetCodes.Stopped); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} reset after socket error {ex.SocketErrorCode}");
            }
        }
        catch (Exception ex)
        {
            if (!accepted)
            {
                try { channel.Reset(StreamResetCodes.DialFailed); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} open failed: {ex.Message}");
            }
            else
            {
                try { channel.Reset(StreamResetCodes.Stopped); } catch { }
                CliLog.Info("relay", $"stream id={channel.Id} failed: {ex.Message}");
            }
        }
        finally
        {
            if (exit is not null)
            {
                try { await exit.DisposeAsync().ConfigureAwait(false); }
                catch (Exception ex) { CliLog.Error("relay", $"stream id={channel.Id}: exit cleanup: {ex.Message}"); }
            }
            try
            {
                if (local is not null) await local.DisposeAsync().ConfigureAwait(false);
                else channel.Reset(StreamResetCodes.Stopped);
            }
            catch (Exception ex) { CliLog.Error("relay", $"stream id={channel.Id} stream cleanup: {ex.Message}"); }
        }
    }

    private static byte AddressTypeFor(string host)
    {
        if (!IPAddress.TryParse(host, out IPAddress? address)) return 3;
        return address.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
    }

    private static async Task PumpAsync(ISocks5Connection source, ISocks5Connection destination, CancellationTokenSource abort, CancellationToken ct)
    {
        byte[] buffer = new byte[16 * 1024];
        try
        {
            while (true)
            {
                int read = await source.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read == 0)
                {
                    await destination.CompleteWritesAsync(ct).ConfigureAwait(false);
                    return;
                }
                if (read < 0 || read > buffer.Length) throw new IOException("stream connection returned an invalid byte count");
                await destination.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            }
        }
        catch
        {
            try { abort.Cancel(); } catch (AggregateException) { }
            throw;
        }
    }

    internal static bool TryParseUpstreamAddress(string address, out string host, out int port, out bool datagram)
    {
        host = string.Empty;
        port = 0;
        datagram = false;
        if (string.IsNullOrEmpty(address)) return false;
        if (address.StartsWith("udp:", StringComparison.Ordinal))
        {
            datagram = true;
            address = address.Substring(4);
            if (address.Length == 0) return false;
        }
        string hostPart;
        string portPart;
        if (address[0] == '[')
        {
            int close = address.IndexOf(']');
            if (close < 2 || close + 1 >= address.Length || address[close + 1] != ':') return false;
            hostPart = address.Substring(1, close - 1);
            portPart = address.Substring(close + 2);
        }
        else
        {
            int colon = address.LastIndexOf(':');
            if (colon <= 0 || colon == address.Length - 1) return false;
            hostPart = address.Substring(0, colon);
            portPart = address.Substring(colon + 1);
            if (hostPart.Contains(':')) return false;
        }
        if (!int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort) || parsedPort is < 1 or > 65535) return false;
        host = hostPart;
        port = parsedPort;
        return true;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stop.Cancel();
        List<SessionState> sessions;
        lock (_gate)
        {
            sessions = new List<SessionState>(_sessions.Values);
            _sessions.Clear();
        }
        foreach (SessionState session in sessions)
        {
            try { session.Stop.Cancel(); } catch { }
            foreach (StreamState stream in session.Streams.Values)
            {
                try { stream.Connection.Close(); } catch { }
            }
        }
        _server.SessionOpened -= OnSessionOpened;
        _server.SessionUpdated -= OnSessionUpdated;
        _server.SessionClosed -= OnSessionClosed;
        _server.StreamPacketReceived -= OnStreamPacket;
        if (_front is not null)
        {
            try { await _server.DisposeAsync().ConfigureAwait(false); } catch { }
            try { await _front.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        if (_fakeTcpLook is not null) { try { await _fakeTcpLook.DisposeAsync().ConfigureAwait(false); } catch { } }
        if (_fakeTcpPlain is not null) { try { await _fakeTcpPlain.DisposeAsync().ConfigureAwait(false); } catch { } }
        try { await _tickTask.ConfigureAwait(false); } catch { }
        Task[] pending = _tasks.Snapshot();
        try { await Task.WhenAll(pending).ConfigureAwait(false); } catch { }
        _stop.Dispose();
        foreach (SessionState session in sessions)
        {
            foreach (StreamState stream in session.Streams.Values)
            {
                try { stream.Connection.Close(); } catch { }
            }
            try { session.Stop.Dispose(); } catch { }
        }
        _ownedObfs?.Dispose();
    }
}
