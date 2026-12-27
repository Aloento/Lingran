using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>One configured UDP ingress credential, in Transport keyring order.</summary>
internal sealed record RelayUdpFrontKey(byte[] Psk, bool IsShared);

/// <summary>
/// UDP ingress for a latest relay. One bound socket receives every client flow; each remote
/// endpoint gets a latest-transport carrier. Plain latest wires pass through unchanged while
/// PSK-obfuscated wires are detected by successfully unwrapping a valid latest packet; replies
/// use the same wrapper as that remote's most recent accepted datagram. This is the relay-side
/// per-client auto-detection, so a plain server answers both plain and --obfs clients.
/// </summary>
internal sealed class RelayUdpFront : IAsyncDisposable
{
    private sealed class InboundCarrier : ITransportDatagramCarrier, ITransportCarrierInfo, ISynchronousDatagramCarrier, IStreamDatagramCarrier
    {
        public const int ModePlain = 0;
        public const int ModeLong = 1;
        public const int ModeShort = 2;
        public const int ModeLookData = 3;

        private readonly RelayUdpFront _front;
        private readonly IPEndPoint _remote;
        private int _closed;
        private int _mode;
        private int _replyTls;
        private FrontKey? _key;
        private QuicLookDataShaper? _lookShaper;
        private byte[]? _firstHandshake;

        public InboundCarrier(RelayUdpFront front, IPEndPoint remote, int mode)
        {
            _front = front;
            _remote = remote;
            Volatile.Write(ref _mode, mode);
        }

        public string Name => "udp-inbound-" + _remote;
        public bool IsOpen => Volatile.Read(ref _closed) == 0 && Volatile.Read(ref _front._disposed) == 0;
        public IPEndPoint LocalEndPoint => _front.LocalEndPoint;
        public IPEndPoint? RemoteEndPoint => new(_remote.Address, _remote.Port);
        public TransportCarrierKind Kind => TransportCarrierKind.Udp;
        public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
        public event Action<Exception?>? Closed;

        public int Mode => Volatile.Read(ref _mode);
        public void SetMode(int mode) => Volatile.Write(ref _mode, mode);
        /// <summary>Whether replies should mirror the TLS-record prefix form of the last accepted datagram.</summary>
        public bool ReplyTls => Volatile.Read(ref _replyTls) != 0;
        public void SetReplyTls(bool tls) => Volatile.Write(ref _replyTls, tls ? 1 : 0);
        public FrontKey? Key => Volatile.Read(ref _key);
        public void SetKey(FrontKey? key) => Volatile.Write(ref _key, key);
        public bool IsLookData => Volatile.Read(ref _lookShaper) is not null;
        public void RememberHandshake(byte[] inner) => Volatile.Write(ref _firstHandshake, inner);
        public bool IsHandshakeRetransmit(byte[] inner)
            => RelayUdpFront.IsHandshakeRetransmit(Volatile.Read(ref _firstHandshake), inner);
        public void SetLookShaper(QuicLookDataShaper shaper) => Volatile.Write(ref _lookShaper, shaper);

        public bool TryUnwrapLook(byte[] datagram, out byte[] inner)
        {
            QuicLookDataShaper? shaper = Volatile.Read(ref _lookShaper);
            inner = [];
            return shaper is not null && shaper.TryUnwrap(datagram, out inner) && inner.Length != 0;
        }

        public void Deliver(ReadOnlyMemory<byte> inner)
        {
            if (Volatile.Read(ref _closed) != 0) return;
            DatagramReceived?.Invoke(inner);
        }

        public bool TrySend(ReadOnlyMemory<byte> wire)
        {
            if (!IsOpen) return false;
            QuicLookDataShaper? look = Volatile.Read(ref _lookShaper);
            if (look is not null)
            {
                byte[]? shaped = look.Wrap(wire.Span);
                return shaped is not null && _front.SendRaw(_remote, shaped);
            }
            return _front.Send(_remote, wire.Span, Mode, Volatile.Read(ref _key), ReplyTls);
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!TrySend(wire)) throw new ObjectDisposedException(Name);
            return ValueTask.CompletedTask;
        }

        public bool TryPrepareStream(byte[] wire, out byte[] datagram)
        {
            datagram = [];
            if (!IsOpen) return false;
            QuicLookDataShaper? look = Volatile.Read(ref _lookShaper);
            if (look is not null)
            {
                byte[]? shaped = look.Wrap(wire);
                if (shaped is null) return false;
                datagram = shaped;
                return true;
            }
            int mode = Mode;
            FrontKey? key = Key;
            datagram = mode switch
            {
                ModePlain => wire,
                ModeShort => (key ?? throw new InvalidOperationException("short obfuscation requires the authenticated ingress key")).Obfs.WrapShort(wire),
                ModeLong => (key ?? throw new InvalidOperationException("long obfuscation requires the authenticated ingress key")).Obfs.Wrap(wire),
                _ => wire,
            };
            return true;
        }

        public void SendPrepared(byte[] datagram)
        {
            if (IsOpen) _front.SendRaw(_remote, datagram);
        }

        public void Close(Exception? error)
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            _front.Remove(_remote, this);
            try { Closed?.Invoke(error); } catch { }
        }

        public ValueTask DisposeAsync()
        {
            Close(null);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FrontKey
    {
        public required byte[] Psk { get; init; }
        public required ObfsCodec Obfs { get; init; }
        public required bool OwnsObfs { get; init; }
        public required bool IsShared { get; init; }
    }

    /// <summary>
    /// A retransmitted init keeps the client's ephemeral public key but redraws its random
    /// padding length, so its identity is the sid=0 prefix and the ephemeral key rather than
    /// the whole datagram. A different ephemeral is a new client on a reused endpoint.
    /// </summary>
    internal static bool IsHandshakeRetransmit(byte[]? first, ReadOnlySpan<byte> inner)
        => first is not null && first.Length >= 36 && inner.Length >= 36
            && first.AsSpan(0, 36).SequenceEqual(inner.Slice(0, 36));

    private readonly Socket _socket;
    private readonly IPEndPoint _local;
    private readonly UdpTransportServer _server;
    private readonly FrontKey[] _keys;
    private readonly bool _ownsKeys;
    private readonly QuicLookServerFront? _look;
    private readonly QuicLookSiteRelay? _siteRelay;
    private readonly QuicLookDataShaper[] _lookShapers = [];
    private readonly Dictionary<uint, int> _lookSessionKeys = new();
    private readonly ulong _lookOfferedCapabilities;
    private readonly Action<uint, bool>? _onLookSessionAdopted;
    private readonly object _gate = new();
    private readonly Dictionary<IPEndPoint, InboundCarrier> _carriers = new();
    private readonly CancellationTokenSource _stop = new();
    private Thread? _receiveThread;
    private int _disposed;

    public RelayUdpFront(IPEndPoint listen, UdpTransportServer server, ObfsCodec obfs,
        ReadOnlyMemory<byte> psk = default, IPEndPoint? lookSite = null, LookFirstFlightShape? lookShape = null,
        TimeProvider? timeProvider = null, ulong lookOfferedCapabilities = 0, Action<uint, bool>? onLookSessionAdopted = null)
        : this(listen, server, CreateSingleKey(obfs, psk, lookSite, lookOfferedCapabilities), false, lookSite, lookShape,
            timeProvider, lookOfferedCapabilities, onLookSessionAdopted, lookSite is not null)
    {
    }

    /// <summary>Creates auto-detecting plain, obfuscated, and QUIC Look ingress for every configured keyring credential.</summary>
    internal RelayUdpFront(IPEndPoint listen, UdpTransportServer server, IReadOnlyList<RelayUdpFrontKey> credentials,
        IPEndPoint? lookSite = null, LookFirstFlightShape? lookShape = null, TimeProvider? timeProvider = null,
        ulong lookOfferedCapabilities = 0, Action<uint, bool>? onLookSessionAdopted = null)
        : this(listen, server, CreateKeys(credentials), true, lookSite, lookShape, timeProvider, lookOfferedCapabilities,
            onLookSessionAdopted, enableLook: true)
    {
    }

    private static FrontKey[] CreateSingleKey(ObfsCodec obfs, ReadOnlyMemory<byte> psk, IPEndPoint? lookSite, ulong lookOfferedCapabilities)
    {
        ArgumentNullException.ThrowIfNull(obfs);
        if (lookSite is not null)
        {
            if (psk.Length != 32) throw new ArgumentException("look ingress requires the 32-byte PSK", nameof(psk));
            if (lookOfferedCapabilities == 0) throw new ArgumentException("look ingress requires the transport's offered capabilities", nameof(lookOfferedCapabilities));
        }
        return [new FrontKey { Psk = psk.ToArray(), Obfs = obfs, OwnsObfs = false, IsShared = true }];
    }

    private static FrontKey[] CreateKeys(IReadOnlyList<RelayUdpFrontKey> credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        if (credentials.Count == 0 || credentials.Count > 64) throw new ArgumentException("one to 64 ingress credentials are required", nameof(credentials));
        var keys = new FrontKey[credentials.Count];
        int created = 0;
        try
        {
            for (int index = 0; index < keys.Length; index++)
            {
                byte[] psk = credentials[index].Psk ?? throw new ArgumentException("ingress credential PSK is required", nameof(credentials));
                if (psk.Length != 32) throw new ArgumentException("ingress credentials require 32-byte PSKs", nameof(credentials));
                var codec = new ObfsCodec(psk);
                keys[index] = new FrontKey { Psk = psk.ToArray(), Obfs = codec, OwnsObfs = true, IsShared = credentials[index].IsShared };
                created++;
            }
            return keys;
        }
        catch
        {
            for (int index = 0; index < created; index++)
            {
                CryptographicOperations.ZeroMemory(keys[index].Psk);
                if (keys[index].OwnsObfs) keys[index].Obfs.Dispose();
            }
            throw;
        }
    }

    private RelayUdpFront(IPEndPoint listen, UdpTransportServer server, FrontKey[] keys, bool ownsKeys,
        IPEndPoint? lookSite, LookFirstFlightShape? lookShape, TimeProvider? timeProvider,
        ulong lookOfferedCapabilities, Action<uint, bool>? onLookSessionAdopted, bool enableLook)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(server);
        if (listen.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("relay UDP listen endpoint must be IPv4 or IPv6", nameof(listen));
        _server = server;
        _onLookSessionAdopted = onLookSessionAdopted;
        _keys = keys;
        _ownsKeys = ownsKeys;
        _socket = new Socket(listen.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (listen.Address.Equals(IPAddress.IPv6Any)) _socket.DualMode = true;
            _socket.Bind(listen);
            _local = (IPEndPoint)_socket.LocalEndPoint!;
            if (enableLook && lookOfferedCapabilities != 0)
            {
                _lookOfferedCapabilities = lookOfferedCapabilities;
                _look = new QuicLookServerFront(keys.Select(key => key.Psk).ToArray(), lookOfferedCapabilities,
                    timeProvider: timeProvider, flightShape: lookShape, here: IsKnownSession);
                var shapers = new QuicLookDataShaper[keys.Length];
                for (int index = 0; index < shapers.Length; index++) shapers[index] = _look.CreateServerShaper(index, shortHeaders: true);
                _lookShapers = shapers;
                if (lookSite is not null)
                {
                    _siteRelay = new QuicLookSiteRelay(lookSite, SendSiteReplyAsync, new QuicLookSiteRelayOptions
                    {
                        TimeProvider = timeProvider ?? TimeProvider.System,
                    });
                }
            }
        }
        catch
        {
            _look?.Dispose();
            _siteRelay?.Dispose();
            _socket.Dispose();
            _stop.Dispose();
            if (ownsKeys)
            {
                foreach (FrontKey key in keys)
                {
                    CryptographicOperations.ZeroMemory(key.Psk);
                    if (key.OwnsObfs) key.Obfs.Dispose();
                }
            }
            throw;
        }
    }

    public IPEndPoint LocalEndPoint => new(_local.Address, _local.Port);

    public void Start(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_receiveThread is not null) throw new InvalidOperationException("relay UDP front was already started");
        _socket.ReceiveTimeout = 250;
        var thread = new Thread(ReceiveLoop) { IsBackground = true, Name = "tsubasa-relay-udp-rx" };
        _receiveThread = thread;
        thread.Start();
    }

    private void ReceiveLoop()
    {
        CancellationToken ct = _stop.Token;
        byte[] buffer = GC.AllocateUninitializedArray<byte>(65535);
        IPAddress anyAddress = _local.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
        while (!ct.IsCancellationRequested)
        {
            int received;
            EndPoint remote = new IPEndPoint(anyAddress, 0);
            try
            {
                received = _socket.ReceiveFrom(buffer, SocketFlags.None, ref remote);
            }
            catch (ObjectDisposedException) { break; }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock) { continue; }
            catch (SocketException ex) when (ct.IsCancellationRequested || ex.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) { break; }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused)
            {
                // A closed loopback client can cause an ICMP port-unreachable report, surfaced
                // on Windows as WSAECONNRESET on the shared socket. It concerns that destination
                // only; keep the ingress alive for every other wrapper and client.
                continue;
            }
            catch (SocketException ex)
            {
                CliLog.Error("relay", $"udp ingress receive failed: {ex.Message}");
                break;
            }
            if (received <= 0 || remote is not IPEndPoint ipRemote) continue;
            try
            {
                if (!TryDeliverPlainDatagram(ipRemote, buffer.AsMemory(0, received)))
                {
                    byte[] datagram = buffer.AsSpan(0, received).ToArray();
                    HandleDatagram(ipRemote, datagram, ct);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested) CliLog.Error("relay", $"udp ingress datagram from {ipRemote} failed: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Delivers an established plain-wire session datagram straight from the receive buffer.
    /// The carrier's synchronous handler copies what it keeps (plaintext, session payloads and
    /// FEC sources), so the steady plain path needs no wrapper array of its own. Handshakes,
    /// look traffic, obfuscated wires and unknown peers still take the classifying path below.
    /// </summary>
    private bool TryDeliverPlainDatagram(IPEndPoint remote, ReadOnlyMemory<byte> wire)
    {
        InboundCarrier? carrier;
        lock (_gate) _carriers.TryGetValue(remote, out carrier);
        if (carrier is null || carrier.IsLookData || carrier.Mode != InboundCarrier.ModePlain) return false;
        ReadOnlySpan<byte> span = wire.Span;
        if (span.Length < 4 || BinaryPrimitives.ReadUInt32BigEndian(span) == 0) return false;
        if (!IsLatestWire(span)) return false;
        carrier.Deliver(wire);
        return true;
    }

    private void HandleDatagram(IPEndPoint remote, byte[] datagram, CancellationToken ct)
    {
        InboundCarrier? existing;
        lock (_gate) _carriers.TryGetValue(remote, out existing);

        // Once a look session is adopted every data datagram from that client uses the look
        // short header. It must be unmasked before Transport sees it; handshake retransmits
        // (long-header look Initials) still go to the look front and get the cached reply.
        if (existing is not null && existing.IsLookData)
        {
            if (existing.TryUnwrapLook(datagram, out byte[] lookInner))
            {
                existing.Deliver(lookInner);
                return;
            }
            if (_look is not null && (datagram[0] & 0x80) != 0)
                HandleLookDatagram(remote, datagram, ct);
            return;
        }

        // A returned look path uses a fresh client UDP socket. Its first authenticated session
        // packet names an existing session and path, while its CID proves it belongs to this
        // look front. Accept that carrier before the generic classifier mistakes the short
        // look header for a plain or obfuscated transport packet.
        if (existing is null && _lookShapers.Length > 0 &&
            TryTakeLookPathData(datagram, out byte[] pathInner, out uint pathSession, out byte pathId, out int lookKeyIndex))
        {
            AcceptLookPathDatagramAsync(remote, pathInner, pathSession, pathId, lookKeyIndex, ct).GetAwaiter().GetResult();
            return;
        }

        bool replyTls = ObfsCodec.HasTlsRecordPrefix(datagram);
        byte[]? inner = Unwrap(datagram, existing?.Mode ?? InboundCarrier.ModePlain, existing?.Key, out int mode, out FrontKey? key);
        if (inner is not null)
        {
            DeliverTransport(remote, existing, inner, mode, key, replyTls, ct);
            return;
        }

        // A datagram that is not a valid latest transport wire (bare or obfs wrapped) may be a
        // look handshake. Only after the latest lanes decline it do we let the look front decide;
        // non-look traffic is handed to the configured site, never silently treated as transport.
        if (_look is not null) HandleLookDatagram(remote, datagram, ct);
    }

    private void HandleLookDatagram(IPEndPoint remote, byte[] datagram, CancellationToken ct)
        => HandleLookDatagramAsync(remote, datagram, ct).GetAwaiter().GetResult();

    private void DeliverTransport(IPEndPoint remote, InboundCarrier? existing, byte[] inner, int mode, FrontKey? key, bool replyTls, CancellationToken ct)
    {
        InboundCarrier? carrier = existing;
        bool created = false;
        // Windows commonly reuses the just-released ephemeral port for the next client.
        // A fresh sid=0 handshake (bare or unwrapped) from an endpoint that still owns an
        // established session is a new connection, not a retransmit of that old session's
        // handshake. Retire the stale carrier so the next wrapper (plain, long or short
        // obfs) is classified and adopted from a clean state.
        bool freshHandshake = inner.Length >= 4 && BinaryPrimitives.ReadUInt32BigEndian(inner) == 0;
        if (carrier is not null && !carrier.IsLookData && freshHandshake && !carrier.IsHandshakeRetransmit(inner))
        {
            // The old session may already have been removed from the server while its
            // ingress mapping is still waiting to unwind. Compare the handshake itself,
            // not just session presence: identical sid=0 bytes are this carrier's own
            // retry, while a different handshake is a new wrapper/client on a reused port.
            InboundCarrier? stale = null;
            lock (_gate)
            {
                if (_carriers.TryGetValue(remote, out InboundCarrier? current) && ReferenceEquals(current, carrier))
                {
                    _carriers.Remove(remote);
                    stale = carrier;
                }
            }
            if (stale is not null)
            {
                stale.Close(new IOException("superseded by a new handshake from the same endpoint"));
                carrier = null;
            }
        }
        if (carrier is null)
        {
            lock (_gate)
            {
                if (!_carriers.TryGetValue(remote, out carrier))
                {
                    carrier = new InboundCarrier(this, remote, mode);
                    if (freshHandshake) carrier.RememberHandshake(inner);
                    _carriers.Add(remote, carrier);
                    created = true;
                }
            }
        }
        carrier.SetMode(mode);
        carrier.SetKey(key);
        carrier.SetReplyTls(replyTls);
        if (created)
        {
            try
            {
                Task accept = _server.AcceptCarrierAsync(carrier, TransportCarrierKind.Udp);
                if (!accept.IsCompletedSuccessfully) accept.GetAwaiter().GetResult();
            }
            catch
            {
                carrier.Close(null);
                throw;
            }
        }
        carrier.Deliver(inner);
    }

    private async Task HandleLookDatagramAsync(IPEndPoint remote, byte[] datagram, CancellationToken ct)
    {
        if (_look is null) return;
        QuicLookServerAnswer answer;
        try { answer = _look.Offer(remote, datagram); }
        catch (ObjectDisposedException) { return; }
        try
        {
            switch (answer.Verdict)
            {
                case QuicLookServerVerdict.NotOurs:
                    if (_siteRelay is not null)
                        foreach (byte[] siteDatagram in answer.SiteDatagrams) _siteRelay.Forward(remote, siteDatagram);
                    return;
                case QuicLookServerVerdict.Incomplete:
                    return;
                case QuicLookServerVerdict.Refused:
                case QuicLookServerVerdict.Repeat:
                    SendLookDatagrams(remote, answer.Datagrams);
                    return;
                case QuicLookServerVerdict.Replied:
                    if (answer.KeyIndex < 0 || answer.KeyIndex >= _lookShapers.Length) return;
                    if (answer.Path is { } pathJoin)
                    {
                        if (!IsLookSessionKey(pathJoin.SessionId, answer.KeyIndex)) return;
                        SendLookDatagrams(remote, answer.Datagrams);
                        CliLog.Info("relay", $"look path join from {remote} session={pathJoin.SessionId:x8} path={pathJoin.Path} answered");
                        return;
                    }
                    if (answer.NegotiatedSession is null)
                    {
                        CliLog.Error("relay", $"look handshake from {remote} produced no negotiated session");
                        return;
                    }
                    await AdoptLookSessionAsync(remote, answer.NegotiatedSession, answer.KeyIndex, ct).ConfigureAwait(false);
                    SendLookDatagrams(remote, answer.Datagrams);
                    return;
            }
        }
        finally
        {
            // The look front exposes a legacy Session only so hosts can reuse its identity. This
            // relay adopts the independent TransportNegotiatedSession value, never the legacy wire.
            answer.Session?.Dispose();
        }
    }

    private void SendLookDatagrams(IPEndPoint remote, IReadOnlyList<byte[]> datagrams)
    {
        foreach (byte[] datagram in datagrams) SendRaw(remote, datagram);
    }

    private bool HasEstablishedSessionAt(IPEndPoint remote)
    {
        try
        {
            foreach (ServerSessionInfo session in _server.Sessions)
                if (session.IsEstablished && remote.Equals(session.RemoteEndPoint)) return true;
        }
        catch (ObjectDisposedException) { }
        return false;
    }

    private bool IsKnownSession(uint sessionId)
    {
        try { return _server.HasSession(sessionId); }
        catch (ObjectDisposedException) { return false; }
    }

    private bool TryTakeLookPathData(byte[] datagram, out byte[] inner, out uint sessionId, out byte path, out int keyIndex)
    {
        inner = [];
        sessionId = 0;
        path = 0;
        keyIndex = 0;
        for (int candidateKey = 0; candidateKey < _lookShapers.Length; candidateKey++)
        {
            if (!_lookShapers[candidateKey].TryUnwrap(datagram, out byte[] decoded) || decoded.Length < 8) continue;
            uint candidateSession = BinaryPrimitives.ReadUInt32BigEndian(decoded);
            if (!IsLookSessionKey(candidateSession, candidateKey) || !IsEstablishedSession(candidateSession)) continue;
            byte candidate = (byte)(decoded[4] & 0x7f);
            if (candidate >= 16) continue;
            // Additional paths are 1..15, but a Back flow may return the session's primary path 0.
            // A concurrent Back on path 1 can resume the session before path 0's keepalive arrives,
            // so accept path 0 whenever the session is resting or still has no active primary.
            if (candidate == 0 && !_server.IsSessionResting(candidateSession) && _server.GetActivePaths(candidateSession).Contains((byte)0)) continue;
            inner = decoded;
            sessionId = candidateSession;
            path = candidate;
            keyIndex = candidateKey;
            return true;
        }
        return false;
    }

    private bool IsEstablishedSession(uint sessionId)
    {
        try { return _server.IsSessionEstablished(sessionId); }
        catch (ObjectDisposedException) { return false; }
    }

    private async Task AcceptLookPathDatagramAsync(IPEndPoint remote, byte[] inner, uint sessionId, byte path, int keyIndex, CancellationToken ct)
    {
        InboundCarrier carrier;
        lock (_gate)
        {
            if (_carriers.TryGetValue(remote, out InboundCarrier? existing))
            {
                if (existing.IsLookData)
                {
                    existing.Deliver(inner);
                    return;
                }
                // The OS can assign a fresh client's UDP socket the same endpoint as a closed
                // non-look client. The look data was authenticated by the per-session shaper;
                // retire that stale path before attaching the new one.
                _carriers.Remove(remote);
                existing.Close(new IOException("superseded by an authenticated look path from the same endpoint"));
            }
            carrier = new InboundCarrier(this, remote, InboundCarrier.ModeLookData);
            carrier.SetLookShaper(_lookShapers[keyIndex]);
            _carriers.Add(remote, carrier);
        }
        bool accepted = false;
        try
        {
            bool resumed = _server.IsSessionResting(sessionId);
            if (resumed)
                await _server.ResumeCarrierAsync(sessionId, path, carrier, TransportCarrierKind.Udp, ct).ConfigureAwait(false);
            else
                await _server.AcceptCarrierAsync(carrier, TransportCarrierKind.Udp, ct).ConfigureAwait(false);
            accepted = true;
            carrier.Deliver(inner);
            if (!resumed)
            {
                // BeginRest operator-disables every old path. Authentication of a returned
                // non-primary path only records statistics; its new carrier must explicitly
                // re-enable the path after the first packet binds it to that carrier.
                try { _server.EnablePath(sessionId, path); }
                catch (Exception ex) when (ex is KeyNotFoundException or InvalidOperationException or ObjectDisposedException)
                {
                    CliLog.Error("relay", $"look path {path} from {remote} could not be enabled: {ex.Message}");
                }
            }
            CliLog.Info("relay", resumed
                ? $"look Back resumed session={sessionId:x8} path={path} from {remote}"
                : $"look path {path} accepted from {remote}");
        }
        finally
        {
            if (!accepted) carrier.Close(null);
        }
    }

    private bool IsLookSessionKey(uint sessionId, int keyIndex)
    {
        lock (_gate) return _lookSessionKeys.TryGetValue(sessionId, out int selected) && selected == keyIndex;
    }

    private async Task AdoptLookSessionAsync(IPEndPoint remote, QuicLookNegotiatedSession negotiated, int keyIndex, CancellationToken ct)
    {
        if (keyIndex < 0 || keyIndex >= _lookShapers.Length) throw new InvalidOperationException("the look answer did not select a configured ingress credential");
        InboundCarrier carrier;
        lock (_gate)
        {
            if (_carriers.TryGetValue(remote, out InboundCarrier? previous))
            {
                if (previous.IsLookData)
                    throw new InvalidOperationException("a carrier is already active for this look peer");
                // A PSK-authenticated look session can arrive from a freshly reused UDP
                // endpoint while the previous plain/obfuscated carrier has not aged out.
                // Replace that stale entry rather than rejecting the new authenticated session.
                _carriers.Remove(remote);
                previous.Close(new IOException("superseded by a new authenticated look session from the same endpoint"));
            }
            carrier = new InboundCarrier(this, remote, InboundCarrier.ModeLookData);
            _carriers.Add(remote, carrier);
            _lookSessionKeys[negotiated.SessionId] = keyIndex;
        }
        bool adopted = false;
        try
        {
            carrier.SetLookShaper(_lookShapers[keyIndex]);
            var session = new TransportNegotiatedSession(
                negotiated.SessionId, isClient: false, negotiated.NegotiatedCapabilities & (ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapHops | ProtocolV2.CapAlong | ProtocolV2.CapDatagramPacket),
                negotiated.ClientToServerKey, negotiated.ServerToClientKey);
            byte[] psk = _look!.CopyPreSharedKey(keyIndex);
            try { await _server.AdoptSessionAsync(session, psk, carrier, TransportCarrierKind.Udp, ct).ConfigureAwait(false); }
            finally { CryptographicOperations.ZeroMemory(psk); }
            adopted = true;
            try { _onLookSessionAdopted?.Invoke(negotiated.SessionId, (negotiated.NegotiatedCapabilities & ProtocolV2.CapBack) != 0); }
            catch (Exception ex) { CliLog.Error("relay", $"look session {negotiated.SessionId:x8} rest registration failed: {ex.Message}"); }
        }
        finally
        {
            if (!adopted)
            {
                lock (_gate) _lookSessionKeys.Remove(negotiated.SessionId);
                carrier.Close(null);
            }
        }
    }

    private byte[]? Unwrap(byte[] datagram, int previousMode, FrontKey? previousKey, out int mode, out FrontKey? key)
    {
        // A handshake init is long-Obfs wrapped. Once Cap312 is negotiated the very next
        // packet (the PQ upgrade) and all session data are short-Obfs wrapped, so an
        // obfuscated remote changes form during one session. Try the form that remote is
        // expected to use next first, then the other wrappers, and finally the bare wire.
        key = previousKey;
        if (previousMode != InboundCarrier.ModePlain && previousKey is not null && TryUnwrapShort(previousKey, datagram, out byte[]? shortInner))
        {
            mode = InboundCarrier.ModeShort;
            return shortInner;
        }
        if (previousMode == InboundCarrier.ModePlain && IsLatestWire(datagram))
        {
            mode = InboundCarrier.ModePlain;
            key = null;
            return datagram;
        }
        foreach (FrontKey candidate in _keys)
        {
            if (candidate.Obfs.TryUnwrap(datagram, out byte[]? longInner) && IsLatestWire(longInner))
            {
                mode = InboundCarrier.ModeLong;
                key = candidate;
                return longInner;
            }
        }
        foreach (FrontKey candidate in _keys)
        {
            if (TryUnwrapShort(candidate, datagram, out byte[]? fallbackShort))
            {
                mode = InboundCarrier.ModeShort;
                key = candidate;
                return fallbackShort;
            }
        }
        if (IsLatestWire(datagram))
        {
            mode = InboundCarrier.ModePlain;
            key = null;
            return datagram;
        }
        mode = previousMode;
        key = previousKey;
        return null;
    }

    private bool TryUnwrapShort(FrontKey key, byte[] datagram, out byte[]? inner)
    {
        inner = null;
        if (!key.Obfs.TryUnwrapShort(datagram, out byte[] decoded) || !IsLatestWire(decoded)) return false;
        inner = decoded;
        return true;
    }

    private bool IsLatestWire(ReadOnlySpan<byte> wire)
    {
        if (wire.Length < 24) return false;
        uint sid = BinaryPrimitives.ReadUInt32BigEndian(wire);
        if (sid == 0) return wire.Length >= 72 && wire.Length <= 65535;
        if (Volatile.Read(ref _disposed) != 0) return false;
        try { return _server.HasSession(sid); }
        catch (ObjectDisposedException) { return false; }
    }

    private bool Send(IPEndPoint remote, ReadOnlySpan<byte> wire, int mode, FrontKey? key, bool replyTls)
    {
        if (mode == InboundCarrier.ModePlain) return SendRaw(remote, wire);
        ObfsCodec codec = key?.Obfs ?? throw new InvalidOperationException("obfuscation requires the authenticated ingress key");
        // Explicit prefix options govern what this end sends itself. When left automatic,
        // answer the prefix form the client wore on this carrier (TLS header or no header).
        ObfsPrefixStyle style = codec.PrefixStyle == ObfsPrefixStyle.Auto
            ? (replyTls ? ObfsPrefixStyle.TlsRecord : ObfsPrefixStyle.Random)
            : codec.PrefixStyle;
        byte[] datagram = mode switch
        {
            InboundCarrier.ModeShort => codec.WrapShort(wire, style),
            InboundCarrier.ModeLong => codec.Wrap(wire, style),
            _ => wire.ToArray(),
        };
        return SendRaw(remote, datagram);
    }

    private bool SendRaw(IPEndPoint remote, ReadOnlySpan<byte> datagram)
    {
        try
        {
            _socket.SendTo(datagram, SocketFlags.None, remote);
            return true;
        }
        catch (ObjectDisposedException) { return false; }
        catch (SocketException)
        {
            // A UDP send failure belongs to this client's path; other clients remain healthy.
            return false;
        }
    }

    private ValueTask SendSiteReplyAsync(IPEndPoint remote, ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _disposed) == 0) SendRaw(remote, datagram.Span);
        return ValueTask.CompletedTask;
    }

    private void Remove(IPEndPoint remote, InboundCarrier carrier)
    {
        lock (_gate)
        {
            if (_carriers.TryGetValue(remote, out InboundCarrier? existing) && ReferenceEquals(existing, carrier))
                _carriers.Remove(remote);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _stop.Cancel(); } catch (ObjectDisposedException) { }
        try { _socket.Dispose(); } catch (ObjectDisposedException) { }
        Thread? receiveThread = _receiveThread;
        if (receiveThread is not null && receiveThread != Thread.CurrentThread)
        {
            try { receiveThread.Join(TimeSpan.FromSeconds(5)); } catch (Exception) { }
        }
        _look?.Dispose();
        _siteRelay?.Dispose();
        List<InboundCarrier> carriers;
        lock (_gate)
        {
            carriers = new List<InboundCarrier>(_carriers.Values);
            _carriers.Clear();
            _lookSessionKeys.Clear();
        }
        foreach (InboundCarrier carrier in carriers) carrier.Close(null);
        foreach (FrontKey key in _keys)
        {
            CryptographicOperations.ZeroMemory(key.Psk);
            if (_ownsKeys && key.OwnsObfs) key.Obfs.Dispose();
        }
        _stop.Dispose();
    }
}
