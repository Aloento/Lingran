using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;

namespace TsubasaSharp.Transport;

/// <summary>An authenticated raw-IP datagram delivered by a server session to the app gateway.</summary>
public sealed record ServerDatagram(uint SessionId, IPEndPoint RemoteEndPoint, RawIpDatagram Datagram, string PeerName = "");
/// <summary>Public view of one accepted server session; Name is empty for the shared credential.</summary>
public sealed record ServerSessionInfo(uint SessionId, IPEndPoint RemoteEndPoint, bool IsEstablished, IReadOnlyList<InnerPrefix> ClientPrefixes,
    string PeerName = "", DateTime OpenedAt = default, TransportCounters? Statistics = null);
/// <summary>Notifies that a server session ended; Reason is the local fault or "session closed".</summary>
public sealed record SessionEnded(uint SessionId, IPEndPoint RemoteEndPoint, string Reason, string PeerName = "");

/// <summary>
/// Real UDP server for latest-only raw-IP sessions: accepts any number of clients up to the
/// optional MaxSessions limit, runs the v2 handshake and PQ exchange per client, enforces
/// per-credential and declared-prefix policy and delivers validated, reordered datagrams to
/// DatagramReceived (or directly to another client when ClientToClient is on).
/// </summary>
public sealed class UdpTransportServer : IAsyncDisposable
{
    private sealed class SessionEntry
    {
        public required uint SessionId { get; init; }
        public required IPEndPoint RemoteEndPoint { get; init; }
        public required LatestSession Session { get; init; }
        public required TransportPeer Credential { get; init; }
        public required DateTime OpenedAt { get; init; }
        public bool LastEstablished { get; set; }
        public InnerPrefix[] LastReportedPrefixes { get; set; } = [];
    }

    private sealed class CachedHandshake
    {
        public required IPEndPoint RemoteEndPoint { get; init; }
        public required uint SessionId { get; init; }
        public required byte[] Response { get; init; }
        public required byte[] Fingerprint { get; init; }
        public required DateTime At { get; init; }
    }

    private readonly TransportOptions _options;
    private readonly Socket _socket;
    private readonly object _gate = new();
    private readonly Dictionary<uint, SessionEntry> _sessions = new();
    private readonly Dictionary<string, CachedHandshake> _handshakeCache = new();
    private readonly Counters _serverCounters = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Func<TransportPeer, TransportPeerAdmission>? _peerAdmission;
    private TransportPeerKeyring _keyring;
    private Task? _receiveLoop;
    private Task? _tickLoop;
    private int _started;
    private bool _disposed;
    private const long SkewSeconds = 120;

    /// <summary>Single-PSK server: the shared key of options.Psk serves all clients, with options.AllowedClientPrefixes as policy.</summary>
    public UdpTransportServer(IPEndPoint listenEndPoint, TransportOptions options)
        : this(listenEndPoint, options, CreateSingleKeyring(options), null) { }

    private static TransportPeerKeyring CreateSingleKeyring(TransportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        return TransportPeerKeyring.Create(null, options.Psk);
    }

    /// <summary>
    /// Keyring server: every client authenticates with one key from the supplied immutable ring;
    /// options.Psk is not used here (leave it empty). Refused and streams-only keys are answered in
    /// silence unless the optional admission hook allows them. The hook decides every authenticated
    /// key: return Allow to serve it or RefuseSilently to leave the handshake unanswered.
    /// </summary>
    public UdpTransportServer(IPEndPoint listenEndPoint, TransportOptions options, TransportPeerKeyring keyring,
        Func<TransportPeer, TransportPeerAdmission>? peerAdmission = null)
    {
        ArgumentNullException.ThrowIfNull(listenEndPoint);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(keyring);
        if (listenEndPoint.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("listen endpoint must be IPv4 or IPv6", nameof(listenEndPoint));
        options.Validate(requirePsk: false);
        _options = options;
        _keyring = keyring;
        _peerAdmission = peerAdmission;
        _socket = new Socket(listenEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        _socket.Bind(listenEndPoint);
    }

    /// <summary>Raised on a background thread for each validated, in-order raw-IP datagram that is not client-to-client routed.</summary>
    public event Action<ServerDatagram>? DatagramReceived;
    /// <summary>Raised on a background thread when a handshake creates an admitted session (initially before its PQ exchange finishes).</summary>
    public event Action<ServerSessionInfo>? SessionOpened;
    /// <summary>Raised when a session's established state or declared inner prefixes change.</summary>
    public event Action<ServerSessionInfo>? SessionUpdated;
    /// <summary>Raised on a background thread when a session is removed after a fault, idle timeout, keyring update or local close.</summary>
    public event Action<SessionEnded>? SessionClosed;

    public IPEndPoint LocalEndPoint => (IPEndPoint)_socket.LocalEndPoint!;
    /// <summary>Configured MaxSessions admission limit; 0 means unbounded.</summary>
    public int MaxSessions => _options.MaxSessions;
    /// <summary>Number of sessions currently admitted (including sessions still finishing the PQ exchange).</summary>
    public int ActiveSessionCount
    {
        get
        {
            lock (_gate) return _sessions.Count;
        }
    }

    public IReadOnlyList<ServerSessionInfo> Sessions
    {
        get
        {
            lock (_gate)
            {
                var result = new List<ServerSessionInfo>(_sessions.Count);
                foreach (SessionEntry entry in _sessions.Values) result.Add(CaptureInfo(entry));
                return result;
            }
        }
    }

    public TransportCounters Statistics
    {
        get
        {
            lock (_gate)
            {
                var total = new Counters();
                total.AddSnapshot(_serverCounters.Snapshot());
                foreach (SessionEntry entry in _sessions.Values) total.AddSnapshot(entry.Session.Statistics());
                return total.Snapshot();
            }
        }
    }

    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("server already started");
            _receiveLoop = Task.Run(ReceiveLoopAsync);
            _tickLoop = Task.Run(TickLoopAsync);
        }
        return Task.CompletedTask;
    }

    /// <summary>Sends one raw IPv4/IPv6 datagram to the client of the given session.</summary>
    public Task SendAsync(uint sessionId, ReadOnlyMemory<byte> rawIp, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(sessionId, out SessionEntry? entry)) throw new KeyNotFoundException("unknown session " + sessionId);
            if (!entry.Session.IsEstablished) throw new InvalidOperationException("session is not established");
            List<byte[]> wires = entry.Session.SendRawIp(rawIp.ToArray(), DateTime.UtcNow);
            SendToLocked(wires, entry.RemoteEndPoint);
        }
        return Task.CompletedTask;
    }

    /// <summary>Finds the session that declared the given inner host address, if any.</summary>
    public uint? FindSessionByInnerAddress(IPAddress innerAddress)
    {
        ArgumentNullException.ThrowIfNull(innerAddress);
        lock (_gate)
        {
            foreach (SessionEntry entry in _sessions.Values)
            {
                foreach (InnerPrefix prefix in entry.Session.ClientPrefixes)
                    if (prefix.Contains(innerAddress)) return entry.SessionId;
            }
            return null;
        }
    }

    /// <summary>
    /// Atomically replaces the credential set. Sessions whose key was removed or redefined, and
    /// unbound sessions already holding an address a new bound peer reserves, are closed and
    /// reported through SessionClosed; other sessions continue. Handshake reply cache is dropped.
    /// Returns the number of sessions closed.
    /// </summary>
    public int UpdatePeerKeyring(TransportPeerKeyring keyring)
    {
        ArgumentNullException.ThrowIfNull(keyring);
        List<SessionEnded>? ended = null;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _keyring = keyring;
            _handshakeCache.Clear();
            foreach (SessionEntry entry in new List<SessionEntry>(_sessions.Values))
            {
                if (!_sessions.ContainsKey(entry.SessionId)) continue;
                bool keep = keyring.ContainsDefinition(entry.Credential);
                if (keep && !entry.Credential.IsBound && !entry.Credential.StreamsOnly)
                {
                    foreach (InnerPrefix prefix in entry.Session.ClientPrefixes)
                    {
                        if (keyring.IsAddressReserved(prefix.Address)) { keep = false; break; }
                    }
                }
                if (!keep)
                {
                    entry.Session.Close("peer key removed or changed");
                    RemoveIfClosedLocked(entry, ref ended);
                }
            }
        }
        RaiseEvents(null, null, null, ended);
        return ended?.Count ?? 0;
    }

    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = new byte[65535];
        EndPoint any = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!_cts.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException)
            {
                if (_cts.IsCancellationRequested) break;
                continue;
            }
            if (result.ReceivedBytes <= 0) continue;
            byte[] datagram = buffer.AsSpan(0, result.ReceivedBytes).ToArray();
            HandleIncoming(datagram, (IPEndPoint)result.RemoteEndPoint);
        }
    }

    private async Task TickLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(10, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            List<ServerDatagram>? deliveries = null;
            List<ServerSessionInfo>? updated = null;
            List<SessionEnded>? ended = null;
            lock (_gate)
            {
                if (_disposed) return;
                DateTime now = DateTime.UtcNow;
                foreach (SessionEntry entry in new List<SessionEntry>(_sessions.Values))
                {
                    if (!_sessions.ContainsKey(entry.SessionId)) continue;
                    SendToLocked(entry.Session.Tick(now), entry.RemoteEndPoint);
                    DrainReadyLocked(entry, now, ref deliveries);
                    CaptureUpdateLocked(entry, ref updated);
                    RemoveIfClosedLocked(entry, ref ended);
                }
            }
            RaiseEvents(null, updated, deliveries, ended);
        }
    }

    private void HandleIncoming(byte[] datagram, IPEndPoint remote)
    {
        List<ServerDatagram>? deliveries = null;
        List<ServerSessionInfo>? opened = null;
        List<ServerSessionInfo>? updated = null;
        List<SessionEnded>? ended = null;
        lock (_gate)
        {
            if (_disposed) return;
            DateTime now = DateTime.UtcNow;
            if (datagram.Length < 4) return;
            uint prefix = BinaryPrimitives.ReadUInt32BigEndian(datagram);
            if (prefix == 0)
            {
                HandleInitLocked(datagram, remote, now, ref opened);
            }
            else
            {
                if (datagram.Length < 12) return;
                if (!_sessions.TryGetValue(prefix, out SessionEntry? entry)) return;
                SendToLocked(entry.Session.HandleDatagram(datagram, now), entry.RemoteEndPoint);
                DrainReadyLocked(entry, now, ref deliveries);
                CaptureUpdateLocked(entry, ref updated);
                RemoveIfClosedLocked(entry, ref ended);
            }
        }
        RaiseEvents(opened, updated, deliveries, ended);
    }

    private void HandleInitLocked(byte[] datagram, IPEndPoint remote, DateTime now, ref List<ServerSessionInfo>? opened)
    {
        if (datagram.Length < HandshakeCodec.MinDatagram) return;
        HandshakeInitMessage? hello = null;
        TransportPeer? credential = null;
        bool authFailed = false;
        foreach (TransportPeer candidate in _keyring.Keys)
        {
            HandshakeError error = HandshakeCodec.TryParseInit(datagram, candidate.PskSpan, out HandshakeInitMessage? parsed);
            if (error == HandshakeError.None && parsed != null)
            {
                if (hello == null) { hello = parsed; credential = candidate; }
            }
            else if (error == HandshakeError.AuthFailed)
            {
                authFailed = true;
            }
        }
        if (hello == null || credential == null)
        {
            if (authFailed) Counters.Inc(ref _serverCounters.AuthFailures);
            return;
        }
        if (credential.IsRefused)
        {
            Counters.Inc(ref _serverCounters.RefusedHandshakes);
            return;
        }
        TransportPeerAdmission admission;
        try
        {
            admission = _peerAdmission != null
                ? _peerAdmission(credential)
                : credential.StreamsOnly ? TransportPeerAdmission.RefuseSilently : TransportPeerAdmission.Allow;
        }
        catch
        {
            admission = TransportPeerAdmission.RefuseSilently;
        }
        if (admission != TransportPeerAdmission.Allow)
        {
            Counters.Inc(ref _serverCounters.RefusedHandshakes);
            return;
        }
        string key = Convert.ToHexString(hello.Ephemeral);
        byte[] fingerprint = credential.Fingerprint.ToArray();
        if (_handshakeCache.TryGetValue(key, out CachedHandshake? cached))
        {
            if (!cached.RemoteEndPoint.Equals(remote) || !CryptographicOperations.FixedTimeEquals(cached.Fingerprint, fingerprint))
            {
                Counters.Inc(ref _serverCounters.ReplayRejected);
                return;
            }
            if (now - cached.At > TimeSpan.FromSeconds(SkewSeconds)) _handshakeCache.Remove(key);
            else
            {
                SendToLocked(new List<byte[]> { cached.Response }, remote);
                Counters.Inc(ref _serverCounters.HandshakeRetransmits);
                return;
            }
        }
        long nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Math.Abs(nowSeconds - hello.TimestampSeconds) > SkewSeconds)
        {
            Counters.Inc(ref _serverCounters.SessionsRejected);
            return;
        }
        bool supportsLatest = hello.MinVersion <= LatestCapabilities.Version && hello.MaxVersion >= LatestCapabilities.Version;
        bool offersRequired = (hello.Capabilities & LatestCapabilities.Required) == LatestCapabilities.Required;
        if (!supportsLatest || !offersRequired)
        {
            byte[] refusal = HandshakeCodec.BuildRefusal(credential.PskSpan, hello.Ephemeral, nowSeconds, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.Offered);
            SendToLocked(new List<byte[]> { refusal }, remote);
            Counters.Inc(ref _serverCounters.SessionsRejected);
            return;
        }
        if (_options.MaxSessions > 0 && _sessions.Count >= _options.MaxSessions)
        {
            byte[] refusal = HandshakeCodec.BuildRefusal(credential.PskSpan, hello.Ephemeral, nowSeconds, LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.Offered);
            SendToLocked(new List<byte[]> { refusal }, remote);
            Counters.Inc(ref _serverCounters.CapacityRejected);
            Counters.Inc(ref _serverCounters.SessionsRejected);
            return;
        }
        byte[] serverPrivate = new byte[32];
        byte[] serverPublic = new byte[32];
        X25519Agreement.GenerateKeyPair(serverPrivate, serverPublic);
        byte[] shared = X25519Agreement.DeriveSharedSecret(serverPrivate, hello.Ephemeral);
        uint sessionId;
        do { sessionId = BinaryPrimitives.ReadUInt32BigEndian(RandomNumberGenerator.GetBytes(4)); }
        while (sessionId == 0 || _sessions.ContainsKey(sessionId));
        byte[] response = HandshakeCodec.BuildResponse(credential.PskSpan, hello.Ephemeral, serverPublic, nowSeconds, sessionId,
            LatestCapabilities.Version, LatestCapabilities.Offered);
        IReadOnlyList<InnerPrefix>? credentialAllowed = credential.StreamsOnly
            ? Array.Empty<InnerPrefix>()
            : credential.IsBound ? credential.AllowedClientPrefixes : null;
        Func<IPAddress, bool>? reservedCheck = !credential.StreamsOnly && !credential.IsBound
            ? address => _keyring.IsAddressReserved(address)
            : null;
        var session = new LatestSession(credential.Psk.ToArray(), isClient: false, sessionId, hello.Ephemeral, serverPublic, shared,
            LatestCapabilities.Offered, hello.Capabilities, _options, now, TimeSpan.FromMilliseconds(100),
            credentialAllowed, reservedCheck, rawIpDisabled: credential.StreamsOnly);
        var entry = new SessionEntry
        {
            SessionId = sessionId,
            RemoteEndPoint = remote,
            Session = session,
            Credential = credential,
            OpenedAt = now,
        };
        _sessions[sessionId] = entry;
        _handshakeCache[key] = new CachedHandshake { RemoteEndPoint = remote, SessionId = sessionId, Response = response, Fingerprint = fingerprint, At = now };
        PruneCacheLocked(now);
        Counters.Inc(ref _serverCounters.HandshakesCompleted);
        Counters.Inc(ref _serverCounters.SessionsAccepted);
        SendToLocked(new List<byte[]> { response }, remote);
        opened ??= new List<ServerSessionInfo>();
        opened.Add(CaptureInfo(entry));
    }

    private static ServerSessionInfo CaptureInfo(SessionEntry entry)
    {
        return new ServerSessionInfo(entry.SessionId, entry.RemoteEndPoint, entry.Session.IsEstablished,
            entry.Session.ClientPrefixes.ToArray(), entry.Credential.Name, entry.OpenedAt, entry.Session.Statistics());
    }

    private static void CaptureUpdateLocked(SessionEntry entry, ref List<ServerSessionInfo>? updated)
    {
        if (entry.Session.IsClosed) return;
        bool established = entry.Session.IsEstablished;
        InnerPrefix[] prefixes = entry.Session.ClientPrefixes.ToArray();
        if (established == entry.LastEstablished && prefixes.AsSpan().SequenceEqual(entry.LastReportedPrefixes)) return;
        entry.LastEstablished = established;
        entry.LastReportedPrefixes = prefixes;
        updated ??= new List<ServerSessionInfo>();
        updated.Add(CaptureInfo(entry));
    }

    private void PruneCacheLocked(DateTime now)
    {
        var expired = new List<string>();
        foreach (var pair in _handshakeCache)
            if (now - pair.Value.At > TimeSpan.FromSeconds(SkewSeconds)) expired.Add(pair.Key);
        foreach (string key in expired) _handshakeCache.Remove(key);
        while (_handshakeCache.Count > 256)
        {
            string? oldestKey = null;
            DateTime oldest = DateTime.MaxValue;
            foreach (var pair in _handshakeCache)
            {
                if (pair.Value.At < oldest) { oldest = pair.Value.At; oldestKey = pair.Key; }
            }
            if (oldestKey == null) break;
            _handshakeCache.Remove(oldestKey);
        }
    }

    private void DrainReadyLocked(SessionEntry entry, DateTime now, ref List<ServerDatagram>? deliveries)
    {
        List<RawIpDatagram> ready = entry.Session.TakeReady();
        foreach (RawIpDatagram datagram in ready)
        {
            if (_options.ClientToClient)
            {
                SessionEntry? target = null;
                foreach (SessionEntry other in _sessions.Values)
                {
                    if (ReferenceEquals(other, entry)) continue;
                    foreach (InnerPrefix prefix in other.Session.ClientPrefixes)
                    {
                        if (prefix.Contains(datagram.Destination)) { target = other; break; }
                    }
                    if (target != null) break;
                }
                if (target != null)
                {
                    try
                    {
                        if (target.Session.IsEstablished)
                            SendToLocked(target.Session.SendRawIp(datagram.Payload, now), target.RemoteEndPoint);
                    }
                    catch (InvalidOperationException)
                    {
                        // The target session closed between lookup and send; drop rather than misroute.
                    }
                    continue;
                }
            }
            deliveries ??= new List<ServerDatagram>();
            deliveries.Add(new ServerDatagram(entry.SessionId, entry.RemoteEndPoint, datagram, entry.Credential.Name));
        }
    }

    private void RemoveIfClosedLocked(SessionEntry entry, ref List<SessionEnded>? ended)
    {
        if (!entry.Session.IsClosed) return;
        _sessions.Remove(entry.SessionId);
        string reason = entry.Session.FaultReason ?? "session closed";
        entry.Session.Dispose();
        ended ??= new List<SessionEnded>();
        ended.Add(new SessionEnded(entry.SessionId, entry.RemoteEndPoint, reason, entry.Credential.Name));
    }

    private void SendToLocked(List<byte[]> wires, IPEndPoint remote)
    {
        foreach (byte[] wire in wires)
        {
            try { _socket.SendTo(wire, SocketFlags.None, remote); }
            catch (SocketException) { /* the peer is gone; its session will idle out or be closed by fault */ }
            catch (ObjectDisposedException) { }
        }
    }

    private static void Raise<T>(Action<T>? handler, List<T>? items)
    {
        if (handler == null || items == null) return;
        foreach (T item in items)
        {
            try { handler(item); }
            catch { /* a gateway callback must not kill the receive or timer loop */ }
        }
    }

    private void RaiseEvents(List<ServerSessionInfo>? opened, List<ServerSessionInfo>? updated,
        List<ServerDatagram>? deliveries, List<SessionEnded>? ended)
    {
        Raise(SessionOpened, opened);
        Raise(SessionUpdated, updated);
        Raise(DatagramReceived, deliveries);
        Raise(SessionClosed, ended);
    }

    public ValueTask DisposeAsync()
    {
        if (_disposed) return ValueTask.CompletedTask;
        lock (_gate)
        {
            if (_disposed) return ValueTask.CompletedTask;
            _disposed = true;
            foreach (SessionEntry entry in _sessions.Values) entry.Session.Dispose();
            _sessions.Clear();
            _handshakeCache.Clear();
        }
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        try { _socket.Dispose(); } catch (ObjectDisposedException) { }
        _cts.Dispose();
        return ValueTask.CompletedTask;
    }
}
