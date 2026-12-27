using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// UDP ingress for a latest relay. One bound socket receives every client flow; each remote
/// endpoint gets a latest-transport carrier. Plain latest wires pass through unchanged while
/// PSK-obfuscated wires are detected by successfully unwrapping a valid latest packet; replies
/// use the same wrapper as that remote's most recent accepted datagram. This is the relay-side
/// per-client auto-detection, so a plain server answers both plain and --obfs clients.
/// </summary>
internal sealed class RelayUdpFront : IAsyncDisposable
{
    private sealed class InboundCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
    {
        public const int ModePlain = 0;
        public const int ModeLong = 1;
        public const int ModeShort = 2;
        public const int ModeLookData = 3;

        private readonly RelayUdpFront _front;
        private readonly IPEndPoint _remote;
        private int _closed;
        private int _mode;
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
        public bool IsLookData => Volatile.Read(ref _lookShaper) is not null;
        public void RememberHandshake(byte[] inner) => Volatile.Write(ref _firstHandshake, inner);
        public bool IsHandshakeRetransmit(byte[] inner)
        {
            byte[]? first = Volatile.Read(ref _firstHandshake);
            return first is not null && first.AsSpan().SequenceEqual(inner);
        }
        public void SetLookShaper(QuicLookDataShaper shaper) => Volatile.Write(ref _lookShaper, shaper);

        public bool TryUnwrapLook(byte[] datagram, out byte[] inner)
        {
            QuicLookDataShaper? shaper = Volatile.Read(ref _lookShaper);
            inner = [];
            return shaper is not null && shaper.TryUnwrap(datagram, out inner) && inner.Length != 0;
        }

        public void Deliver(byte[] inner)
        {
            if (Volatile.Read(ref _closed) != 0) return;
            DatagramReceived?.Invoke(inner);
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsOpen) throw new ObjectDisposedException(Name);
            QuicLookDataShaper? look = Volatile.Read(ref _lookShaper);
            byte[]? shaped = look?.Wrap(wire.Span);
            bool sent = shaped is null ? _front.Send(_remote, wire.Span, Mode) : _front.SendRaw(_remote, shaped);
            if (!sent)
                throw new ObjectDisposedException(Name);
            return ValueTask.CompletedTask;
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

    private readonly Socket _socket;
    private readonly IPEndPoint _local;
    private readonly UdpTransportServer _server;
    private readonly ObfsCodec _obfs;
    private readonly QuicLookServerFront? _look;
    private readonly QuicLookSiteRelay? _siteRelay;
    private readonly byte[]? _lookPsk;
    private readonly QuicLookDataShaper? _lookServerShaper;
    private readonly ulong _lookOfferedCapabilities;
    private readonly Action<uint, bool>? _onLookSessionAdopted;
    private readonly object _gate = new();
    private readonly Dictionary<IPEndPoint, InboundCarrier> _carriers = new();
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;
    private int _disposed;

    public RelayUdpFront(IPEndPoint listen, UdpTransportServer server, ObfsCodec obfs,
        ReadOnlyMemory<byte> psk = default, IPEndPoint? lookSite = null, LookFirstFlightShape? lookShape = null,
        TimeProvider? timeProvider = null, ulong lookOfferedCapabilities = 0, Action<uint, bool>? onLookSessionAdopted = null)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(obfs);
        if (listen.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("relay UDP listen endpoint must be IPv4 or IPv6", nameof(listen));
        _server = server;
        _onLookSessionAdopted = onLookSessionAdopted;
        _obfs = obfs;
        _socket = new Socket(listen.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            _socket.Bind(listen);
            _local = (IPEndPoint)_socket.LocalEndPoint!;
            if (lookSite is not null)
            {
                if (psk.Length != 32) throw new ArgumentException("look ingress requires the 32-byte PSK", nameof(psk));
                if (lookOfferedCapabilities == 0) throw new ArgumentException("look ingress requires the transport's offered capabilities", nameof(lookOfferedCapabilities));
                _lookPsk = psk.ToArray();
                _lookOfferedCapabilities = lookOfferedCapabilities;
                _lookServerShaper = new QuicLookDataShaper(_lookPsk, client: false, shortHeaders: true);
                _look = new QuicLookServerFront(_lookPsk, lookOfferedCapabilities, timeProvider: timeProvider,
                    flightShape: lookShape, here: IsKnownSession);
                _siteRelay = new QuicLookSiteRelay(lookSite, SendSiteReplyAsync, new QuicLookSiteRelayOptions
                {
                    TimeProvider = timeProvider ?? TimeProvider.System,
                });
            }
        }
        catch
        {
            _look?.Dispose();
            _siteRelay?.Dispose();
            if (_lookPsk is not null) CryptographicOperations.ZeroMemory(_lookPsk);
            _socket.Dispose();
            _stop.Dispose();
            throw;
        }
    }

    public IPEndPoint LocalEndPoint => new(_local.Address, _local.Port);

    public void Start(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_loop is not null) throw new InvalidOperationException("relay UDP front was already started");
        _loop = Task.Run(() => ReceiveLoopAsync(_stop.Token));
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        byte[] buffer = GC.AllocateUninitializedArray<byte>(65535);
        EndPoint any = new IPEndPoint(_local.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!ct.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await _socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, any, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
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
            if (result.ReceivedBytes <= 0 || result.RemoteEndPoint is not IPEndPoint remote) continue;
            byte[] datagram = buffer.AsSpan(0, result.ReceivedBytes).ToArray();
            try
            {
                await HandleDatagramAsync(remote, datagram, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested) CliLog.Error("relay", $"udp ingress datagram from {remote} failed: {ex.Message}");
            }
        }
    }

    private async Task HandleDatagramAsync(IPEndPoint remote, byte[] datagram, CancellationToken ct)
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
                await HandleLookDatagramAsync(remote, datagram, ct).ConfigureAwait(false);
            return;
        }

        // A returned look path uses a fresh client UDP socket. Its first authenticated session
        // packet names an existing session and path, while its CID proves it belongs to this
        // look front. Accept that carrier before the generic classifier mistakes the short
        // look header for a plain or obfuscated transport packet.
        if (existing is null && _lookServerShaper is not null &&
            TryTakeLookPathData(datagram, out byte[] pathInner, out uint pathSession, out byte pathId))
        {
            await AcceptLookPathDatagramAsync(remote, pathInner, pathSession, pathId, ct).ConfigureAwait(false);
            return;
        }

        byte[]? inner = Unwrap(datagram, existing?.Mode ?? InboundCarrier.ModePlain, out int mode);
        if (inner is not null)
        {
            await DeliverTransportAsync(remote, existing, inner, mode, ct).ConfigureAwait(false);
            return;
        }

        // A datagram that is not a valid latest transport wire (bare or obfs wrapped) may be a
        // look handshake. Only after the latest lanes decline it do we let the look front decide;
        // non-look traffic is handed to the configured site, never silently treated as transport.
        if (_look is not null) await HandleLookDatagramAsync(remote, datagram, ct).ConfigureAwait(false);
    }

    private async Task DeliverTransportAsync(IPEndPoint remote, InboundCarrier? existing, byte[] inner, int mode, CancellationToken ct)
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
        if (created)
        {
            try
            {
                await _server.AcceptCarrierAsync(carrier, TransportCarrierKind.Udp).ConfigureAwait(false);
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
                    if (answer.Path is { } pathJoin)
                    {
                        SendLookDatagrams(remote, answer.Datagrams);
                        CliLog.Info("relay", $"look path join from {remote} session={pathJoin.SessionId:x8} path={pathJoin.Path} answered");
                        return;
                    }
                    if (answer.NegotiatedSession is null)
                    {
                        CliLog.Error("relay", $"look handshake from {remote} produced no negotiated session");
                        return;
                    }
                    await AdoptLookSessionAsync(remote, answer.NegotiatedSession, ct).ConfigureAwait(false);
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

    private bool TryTakeLookPathData(byte[] datagram, out byte[] inner, out uint sessionId, out byte path)
    {
        inner = [];
        sessionId = 0;
        path = 0;
        QuicLookDataShaper? shaper = _lookServerShaper;
        if (shaper is null || !shaper.TryUnwrap(datagram, out byte[] decoded) || decoded.Length < 8) return false;
        uint candidateSession = BinaryPrimitives.ReadUInt32BigEndian(decoded);
        byte candidate = (byte)(decoded[4] & 0x7f);
        if (candidate >= 16 || !IsEstablishedSession(candidateSession)) return false;
        // Additional paths are 1..15, but a Back flow may return the session's primary path 0.
        // A concurrent Back on path 1 can resume the session before path 0's keepalive arrives,
        // so accept path 0 whenever the session is resting or still has no active primary.
        if (candidate == 0 && !_server.IsSessionResting(candidateSession) && _server.GetActivePaths(candidateSession).Contains((byte)0)) return false;
        inner = decoded;
        sessionId = candidateSession;
        path = candidate;
        return true;
    }

    private bool IsEstablishedSession(uint sessionId)
    {
        try { return _server.IsSessionEstablished(sessionId); }
        catch (ObjectDisposedException) { return false; }
    }

    private async Task AcceptLookPathDatagramAsync(IPEndPoint remote, byte[] inner, uint sessionId, byte path, CancellationToken ct)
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
            carrier.SetLookShaper(_lookServerShaper!);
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

    private async Task AdoptLookSessionAsync(IPEndPoint remote, QuicLookNegotiatedSession negotiated, CancellationToken ct)
    {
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
        }
        bool adopted = false;
        try
        {
            carrier.SetLookShaper(new QuicLookDataShaper(_lookPsk!, client: false, shortHeaders: true));
            var session = new TransportNegotiatedSession(
                negotiated.SessionId, isClient: false, negotiated.NegotiatedCapabilities & (ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapHops),
                negotiated.ClientToServerKey, negotiated.ServerToClientKey);
            await _server.AdoptSessionAsync(session, _lookPsk!, carrier, TransportCarrierKind.Udp, ct).ConfigureAwait(false);
            adopted = true;
            try { _onLookSessionAdopted?.Invoke(negotiated.SessionId, (negotiated.NegotiatedCapabilities & ProtocolV2.CapBack) != 0); }
            catch (Exception ex) { CliLog.Error("relay", $"look session {negotiated.SessionId:x8} rest registration failed: {ex.Message}"); }
        }
        finally
        {
            if (!adopted) carrier.Close(null);
        }
    }

    private byte[]? Unwrap(byte[] datagram, int previousMode, out int mode)
    {
        // A handshake init is long-Obfs wrapped. Once Cap312 is negotiated the very next
        // packet (the PQ upgrade) and all session data are short-Obfs wrapped, so an
        // obfuscated remote changes form during one session. Try the form that remote is
        // expected to use next first, then the other wrappers, and finally the bare wire.
        if (previousMode != InboundCarrier.ModePlain && TryUnwrapShort(datagram, out byte[]? shortInner))
        {
            mode = InboundCarrier.ModeShort;
            return shortInner;
        }
        if (previousMode == InboundCarrier.ModePlain && IsLatestWire(datagram))
        {
            mode = InboundCarrier.ModePlain;
            return datagram;
        }
        if (_obfs.TryUnwrap(datagram, out byte[]? longInner) && IsLatestWire(longInner))
        {
            mode = InboundCarrier.ModeLong;
            return longInner;
        }
        if (TryUnwrapShort(datagram, out byte[]? fallbackShort))
        {
            mode = InboundCarrier.ModeShort;
            return fallbackShort;
        }
        if (IsLatestWire(datagram))
        {
            mode = InboundCarrier.ModePlain;
            return datagram;
        }
        mode = previousMode;
        return null;
    }

    private bool TryUnwrapShort(byte[] datagram, out byte[]? inner)
    {
        inner = null;
        if (!_obfs.TryUnwrapShort(datagram, out byte[] decoded) || !IsLatestWire(decoded)) return false;
        inner = decoded;
        return true;
    }

    private bool IsLatestWire(ReadOnlySpan<byte> wire)
    {
        if (wire.Length < 24) return false;
        uint sid = BinaryPrimitives.ReadUInt32BigEndian(wire);
        if (sid == 0) return wire.Length >= 72 && wire.Length <= 65535;
        if (Volatile.Read(ref _disposed) != 0) return false;
        try
        {
            foreach (ServerSessionInfo session in _server.Sessions)
                if (session.SessionId == sid) return true;
        }
        catch (ObjectDisposedException) { }
        return false;
    }

    private bool Send(IPEndPoint remote, ReadOnlySpan<byte> wire, int mode)
    {
        byte[] datagram = mode switch
        {
            InboundCarrier.ModeShort => _obfs.WrapShort(wire),
            InboundCarrier.ModeLong => _obfs.Wrap(wire),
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
        if (_loop is not null)
        {
            try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        }
        _look?.Dispose();
        _siteRelay?.Dispose();
        if (_lookPsk is not null) CryptographicOperations.ZeroMemory(_lookPsk);
        List<InboundCarrier> carriers;
        lock (_gate)
        {
            carriers = new List<InboundCarrier>(_carriers.Values);
            _carriers.Clear();
        }
        foreach (InboundCarrier carrier in carriers) carrier.Close(null);
        _stop.Dispose();
    }
}
