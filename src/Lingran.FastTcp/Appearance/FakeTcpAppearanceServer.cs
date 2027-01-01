using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Lingran.FastTcp;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

public sealed class FakeTcpAppearanceServerOptions
{
    public IPEndPoint ListenEndPoint { get; init; } = null!;
    public byte[]? AdmissionKey { get; init; }
    /// <summary>Optional legacy SYN-token admission path. Default false: the SYN/SYN-ACK stay standard OS templates
    /// with no custom TCP options and classification happens on the first appearance payload; unauthenticated flows
    /// enter cover and StreamCore/TLS authentication still runs inside accepted sessions.</summary>
    public bool RequireAdmission { get; init; }
    public bool EnableCover { get; init; } = true;
    public int TokenSlotSeconds { get; init; } = FastTcpSynToken.DefaultSlotSeconds;
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public byte[] CoverBody { get; init; } = Encoding.UTF8.GetBytes("<!doctype html><html><head><title>Welcome</title></head><body><h1>Welcome</h1><p>This site is under construction.</p></body></html>");
    /// <summary>Maximum pending authenticated sessions. Unclassified/cover flows have their own isolated budget.</summary>
    public int MaxPendingSessions { get; init; } = 64;
    /// <summary>Maximum pending unclassified/cover flows; oldest entries are evicted first and never consume session capacity.</summary>
    public int MaxCoverSessions { get; init; } = 64;
    /// <summary>Maximum simultaneously pending unclassified flows per client IP; excess SYNs are silently dropped.</summary>
    public int MaxPendingPerIp { get; init; } = 8;
    /// <summary>Idle lifetime of a pending unclassified flow before its state is pruned (1..600 s).</summary>
    public TimeSpan PendingFlowTimeout { get; init; } = TimeSpan.FromSeconds(15);
    /// <summary>Server header used by the simulated HTTP cover response; empty omits the header.</summary>
    public string CoverServerHeader { get; init; } = "nginx";
    /// <summary>Optional destination port allow-list; defaults to the single listen port. Packets to other ports are ignored.</summary>
    public IReadOnlySet<int>? AllowedDestinationPorts { get; init; }
    /// <summary>Wrap each StreamCore payload in the outer TLS application-data record look (default true). Requires AdmissionKey.
    /// The two endpoints negotiate this capability when the first payload arrives: a valid record-look datagram promotes
    /// the pending flow to an authenticated session, otherwise the flow stays cover. No custom TCP option is emitted.</summary>
    public bool EnableTlsRecordLook { get; init; } = true;
    /// <summary>Optional TCP timestamps on SYN/SYN-ACK and every later segment (default false to keep the 1435-byte IPv6 budget).</summary>
    public bool EnableTcpTimestamps { get; init; }
    public FakeTcpAppearanceOsTemplate OsTemplate { get; init; } = FakeTcpAppearanceOsTemplate.Linux;
    public int MtuBytes { get; init; } = FakeTcpTlsRecordLook.StandardMtuBytes;

    /// <summary>Builds a StreamCore protocol config sized for this endpoint's record-look geometry (symbol 1408, or 1396 with TCP timestamps, at MTU 1500).</summary>
    public ProtocolConfig CreateSessionProtocolConfig(Func<int, ProtocolConfig> build)
    {
        Validate();
        return FakeTcpStreamCoreGeometry.CreateSessionProtocolConfig(build,
            ListenEndPoint.AddressFamily == AddressFamily.InterNetworkV6, EnableTlsRecordLook, EnableTcpTimestamps, MtuBytes);
    }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(ListenEndPoint);
        if (ListenEndPoint.Port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(ListenEndPoint));
        if (RequireAdmission && (AdmissionKey is null || AdmissionKey.Length < 16))
            throw new ArgumentException("A 16+ byte AdmissionKey is required when RequireAdmission is enabled.", nameof(AdmissionKey));
        if (AdmissionKey is not null && AdmissionKey.Length < 16) throw new ArgumentException("AdmissionKey must be at least 16 bytes.", nameof(AdmissionKey));
        if (TokenSlotSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(TokenSlotSeconds));
        if (TimeProvider is null) throw new ArgumentException("TimeProvider must not be null.");
        if (CoverBody is null || CoverBody.Length is < 1 or > 64000) throw new ArgumentException("CoverBody must be 1..64000 bytes.");
        if (MaxPendingSessions < 1) throw new ArgumentOutOfRangeException(nameof(MaxPendingSessions));
        if (MaxCoverSessions < 1) throw new ArgumentOutOfRangeException(nameof(MaxCoverSessions));
        if (MaxPendingPerIp is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxPendingPerIp));
        if (PendingFlowTimeout < TimeSpan.FromSeconds(1) || PendingFlowTimeout > TimeSpan.FromSeconds(600)) throw new ArgumentOutOfRangeException(nameof(PendingFlowTimeout));
        if (CoverServerHeader is null || CoverServerHeader.Length > 64 || CoverServerHeader.IndexOfAny(['\r', '\n']) >= 0)
            throw new ArgumentException("CoverServerHeader must be a single-line header value of at most 64 characters.", nameof(CoverServerHeader));
        if (AllowedDestinationPorts is not null)
        {
            if (!AllowedDestinationPorts.Contains(ListenEndPoint.Port))
                throw new ArgumentException("AllowedDestinationPorts must include the listen port.", nameof(AllowedDestinationPorts));
            foreach (int port in AllowedDestinationPorts)
            {
                if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(AllowedDestinationPorts), "Ports must be in 1..65535.");
            }
        }
        if (EnableTlsRecordLook && (AdmissionKey is null || AdmissionKey.Length < 16))
            throw new ArgumentException("EnableTlsRecordLook requires a 16+ byte AdmissionKey for flow mask derivation.", nameof(AdmissionKey));
        if (MtuBytes is < 576 or > 65535) throw new ArgumentOutOfRangeException(nameof(MtuBytes));
    }
}

public sealed record FakeTcpAppearanceAcceptedClient(
    FakeTcpAppearanceSessionTransport Transport, IPEndPoint LocalEndPoint, IPEndPoint RemoteEndPoint);

/// <summary>
/// Server-side pseudo-TCP appearance demultiplexer. Standard OS-shaped SYN/SYN-ACK handshakes carry no custom TCP
/// options. In the default (tokenless) mode a SYN creates a bounded pending flow; the first payload decides whether
/// it is an outer TLS-record-wrapped StreamCore session (promoted to an authenticated session transport, where
/// StreamCore TLS 1.3/TS1Q still authenticates) or unauthenticated cover traffic. Cover and session capacity are
/// isolated: cover floods evict only older pending/cover entries and can never consume authenticated session slots.
/// The legacy SYN-token path (<c>RequireAdmission=true</c>) is optional compatibility behavior, with a replay guard.
/// Cover responses never identify the software as Lingran.
/// </summary>
public sealed class FakeTcpAppearanceServer : IAsyncDisposable
{
    private readonly record struct FlowKey(IPAddress ClientAddress, ushort ClientPort, ushort ServerPort);
    private sealed class SessionEntry
    {
        public required uint ServerIsn;
        public required byte[] SynAck;
        public required uint ClientIsn;
        public required bool RecordLook;
        public required bool Timestamps;
        public required uint ServerTimestamp;
        public required uint PeerTimestamp;
        public FakeTcpAppearanceSessionTransport? Transport;
    }
    private sealed class PendingEntry
    {
        public required uint ServerIsn;
        public required byte[] SynAck;
        public required uint ClientIsn;
        public required bool Timestamps;
        public required uint ServerTimestamp;
        public required uint PeerTimestamp;
        public required long LastActivityUtcTicks;
        public bool CoverClassified;
    }

    private static readonly byte[] BadRequestBody = "<!doctype html><html><head><title>400 Bad Request</title></head><body><h1>400 Bad Request</h1></body></html>"u8.ToArray();
    private static readonly byte[] MethodNotAllowedBody = "<!doctype html><html><head><title>405 Method Not Allowed</title></head><body><h1>405 Method Not Allowed</h1></body></html>"u8.ToArray();

    private readonly FakeTcpAppearanceServerOptions _options;
    private readonly FakeTcpAppearanceOsProfile _profile;
    private readonly Action<byte[]> _sendPacket;
    private readonly object _gate = new();
    private readonly Dictionary<FlowKey, SessionEntry> _sessions = new();
    private readonly Dictionary<FlowKey, PendingEntry> _pending = new();
    private readonly HashSet<int> _allowedPorts;
    private readonly FakeTcpSynReplayGuard _replayGuard;
    private readonly Channel<FakeTcpAppearanceAcceptedClient> _accepted = Channel.CreateUnbounded<FakeTcpAppearanceAcceptedClient>();
    private long _synReceived, _rejectedSyns, _acceptedSessions, _coverHandshakes, _coverResponses, _invalidPackets, _ignoredPackets, _dataPackets, _resets, _fins, _pendingLimitDrops;
    private long _replayedSyns, _coverEvictions, _coverBadRequests, _coverMethodNotAllowed, _coverProtocolResets, _unknownResets;
    private long _expiredPendingFlows, _perIpLimitDrops;
    private int _disposed;

    public FakeTcpAppearanceServer(FakeTcpAppearanceServerOptions options, Action<byte[]> sendPacket)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sendPacket);
        options.Validate();
        _options = options;
        _profile = FakeTcpAppearanceOsProfile.For(options.OsTemplate);
        _sendPacket = sendPacket;
        _allowedPorts = options.AllowedDestinationPorts is null
            ? [options.ListenEndPoint.Port]
            : [.. options.AllowedDestinationPorts];
        _replayGuard = new FakeTcpSynReplayGuard(options.TimeProvider, options.TokenSlotSeconds);
    }

    public IPEndPoint ListenEndPoint => _options.ListenEndPoint;
    private IPEndPoint LocalEndPointFor(FlowKey key) => new(_options.ListenEndPoint.Address, key.ServerPort);
    public long SynReceived => Interlocked.Read(ref _synReceived);
    public long RejectedSyns => Interlocked.Read(ref _rejectedSyns);
    public long AcceptedSessions => Interlocked.Read(ref _acceptedSessions);
    public long CoverHandshakes => Interlocked.Read(ref _coverHandshakes);
    public long CoverResponses => Interlocked.Read(ref _coverResponses);
    public long InvalidPackets => Interlocked.Read(ref _invalidPackets);
    public long IgnoredPackets => Interlocked.Read(ref _ignoredPackets);
    public long DataPackets => Interlocked.Read(ref _dataPackets);
    public long Resets => Interlocked.Read(ref _resets);
    public long FinPackets => Interlocked.Read(ref _fins);
    public long PendingLimitDrops => Interlocked.Read(ref _pendingLimitDrops);
    public long ReplayedSyns => Interlocked.Read(ref _replayedSyns);
    public long ExpiredPendingFlows => Interlocked.Read(ref _expiredPendingFlows);
    public long PerIpLimitDrops => Interlocked.Read(ref _perIpLimitDrops);
    public long CoverEvictions => Interlocked.Read(ref _coverEvictions);
    public long CoverBadRequests => Interlocked.Read(ref _coverBadRequests);
    public long CoverMethodNotAllowed => Interlocked.Read(ref _coverMethodNotAllowed);
    public long CoverProtocolResets => Interlocked.Read(ref _coverProtocolResets);
    public long UnknownResets => Interlocked.Read(ref _unknownResets);
    public int ActiveTransportCount { get { lock (_gate) return _sessions.Values.Count(item => item.Transport is not null); } }
    public int PendingSessionCount { get { lock (_gate) return _sessions.Count; } }
    public int PendingFlowCount { get { lock (_gate) return _pending.Count; } }
    public int CoverTableCount => PendingFlowCount;
    /// <summary>Optional StreamCore glue hook: invoked for every appearance data packet of an existing session before
    /// it enters the transport FIFO. Returning true consumes the packet (for example, to replay a lost handshake Accept).</summary>
    internal Func<FakeTcpAppearanceSessionTransport, ReadOnlyMemory<byte>, bool>? DataPacketInterceptor { get; set; }

    public async ValueTask<FakeTcpAppearanceAcceptedClient> AcceptAsync(CancellationToken cancellationToken = default)
        => await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

    public void ProcessIncomingPacket(ReadOnlyMemory<byte> raw, bool loopbackHint = false)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (!FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error))
        {
            Interlocked.Increment(ref _invalidPackets);
            return;
        }
        if (!packet.DestinationAddress.Equals(_options.ListenEndPoint.Address) || !_allowedPorts.Contains(packet.DestinationPort))
        {
            Interlocked.Increment(ref _ignoredPackets);
            return;
        }
        var remote = new IPEndPoint(packet.SourceAddress, packet.SourcePort);
        var key = new FlowKey(packet.SourceAddress, packet.SourcePort, packet.DestinationPort);
        if (packet.HasFlag(FastTcpFlags.Syn) && !packet.HasFlag(FastTcpFlags.Ack))
        {
            HandleSyn(packet, remote, key);
            return;
        }
        if (packet.HasFlag(FastTcpFlags.Rst))
        {
            Interlocked.Increment(ref _resets);
            FakeTcpAppearanceSessionTransport? aborted = null;
            lock (_gate)
            {
                if (_sessions.TryGetValue(key, out SessionEntry? existing))
                {
                    aborted = existing.Transport;
                    existing.Transport = null;
                    _sessions.Remove(key);
                }
                _pending.Remove(key);
            }
            aborted?.AbortFromPeer();
            return;
        }
        SessionEntry? session;
        PendingEntry? pending;
        lock (_gate)
        {
            PruneExpiredPendingLocked();
            _sessions.TryGetValue(key, out session);
            _pending.TryGetValue(key, out pending);
        }
        if (session is not null)
        {
            HandleSessionPacket(session, key, packet, remote);
            return;
        }
        if (pending is not null)
        {
            HandlePendingPacket(pending, key, packet, remote);
            return;
        }
        SendResetForUnknown(packet, key, remote);
    }

    private void HandleSessionPacket(SessionEntry session, FlowKey key, FastTcpPacket packet, IPEndPoint remote)
    {
        if (packet.HasFlag(FastTcpFlags.Fin)) Interlocked.Increment(ref _fins);
        if (!FakeTcpAppearanceCodec.IsAppearanceData(packet)) return;
        Interlocked.Increment(ref _dataPackets);
        FakeTcpAppearanceSessionTransport? transport = session.Transport;
        bool fresh = false;
        if (transport is null)
        {
            lock (_gate)
            {
                if (session.Transport is null)
                {
                    byte[]? lookKey = session.RecordLook && _options.AdmissionKey is not null
                        ? FakeTcpTlsRecordLook.DeriveFlowMaskKey(_options.AdmissionKey, session.ClientIsn, session.ServerIsn, remote, LocalEndPointFor(key))
                        : null;
                    var sessionOptions = new FakeTcpAppearanceSessionOptions
                    {
                        LocalEndPoint = LocalEndPointFor(key),
                        RemoteEndPoint = remote,
                        InitialSendSequence = unchecked(session.ServerIsn + 1),
                        InitialAcknowledgmentSequence = unchecked(session.ClientIsn + 1),
                        ReceiveWindow = _profile.ServerWindow,
                        TlsRecordLookMaskKey = lookKey,
                        EnableTimestamps = session.Timestamps,
                        InitialSendTimestamp = session.ServerTimestamp,
                        InitialPeerTimestamp = session.PeerTimestamp,
                        MtuBytes = _options.MtuBytes,
                    };
                    var candidate = new FakeTcpAppearanceSessionTransport(sessionOptions, _sendPacket);
                    if (lookKey is not null && !candidate.TryDecodeSegment(packet.Payload.Span, out _))
                    {
                        _ = candidate.DisposeAsync();
                        return;
                    }
                    transport = candidate;
                    session.Transport = transport;
                    fresh = true;
                }
                else transport = session.Transport;
            }
        }
        if (transport is null) return;
        if (DataPacketInterceptor is not null)
        {
            if (!transport.TryDecodeSegment(packet.Payload.Span, out byte[] decoded)) return;
            if (DataPacketInterceptor(transport, decoded) == true)
            {
                if (fresh) EnqueueAcceptedLocked(session, key, transport, remote);
                return;
            }
        }
        transport.DeliverTcpPayload(packet.Payload.Span, packet.SequenceNumber, packet.TimestampValue);
        if (fresh) EnqueueAcceptedLocked(session, key, transport, remote);
    }

    private void EnqueueAcceptedLocked(SessionEntry session, FlowKey key, FakeTcpAppearanceSessionTransport transport, IPEndPoint remote)
    {
        Interlocked.Increment(ref _acceptedSessions);
        var accepted = new FakeTcpAppearanceAcceptedClient(transport, LocalEndPointFor(key), remote);
        if (!_accepted.Writer.TryWrite(accepted)) transport.AbortFromPeer();
    }

    private void HandleSyn(FastTcpPacket packet, IPEndPoint remote, FlowKey key)
    {
        Interlocked.Increment(ref _synReceived);
        lock (_gate)
        {
            PruneExpiredPendingLocked();
            if (_sessions.TryGetValue(key, out SessionEntry? existing))
            {
                SafeSend(existing.SynAck);
                return;
            }
            if (_pending.TryGetValue(key, out PendingEntry? existingPending))
            {
                existingPending.LastActivityUtcTicks = _options.TimeProvider.GetUtcNow().UtcTicks;
                SafeSend(existingPending.SynAck);
                return;
            }
            byte[] tokenTag = new byte[FastTcpSynToken.TagBytes];
            bool tokenValid = !_options.RequireAdmission;
            if (_options.RequireAdmission)
            {
                tokenValid = _options.AdmissionKey is not null
                    && FastTcpSynToken.Verify(packet.Options.Span, _options.AdmissionKey, _options.TimeProvider.GetUtcNow(), LocalEndPointFor(key), remote, _options.TokenSlotSeconds)
                    && FastTcpSynToken.TryReadOption(packet.Options.Span, FastTcpSynToken.OptionKind, tokenTag, out int tagLength)
                    && tagLength == FastTcpSynToken.TagBytes;
                if (tokenValid)
                {
                    if (_sessions.Count >= _options.MaxPendingSessions)
                    {
                        Interlocked.Increment(ref _pendingLimitDrops);
                        return;
                    }
                    if (!_replayGuard.TryAccept(tokenTag))
                    {
                        Interlocked.Increment(ref _replayedSyns);
                        tokenValid = false;
                    }
                }
            }
            bool echoTimestamps = _options.EnableTcpTimestamps && packet.TimestampValue.HasValue;
            uint serverTs = echoTimestamps ? NextTimestamp() : 0;
            byte[] synOptions = FakeTcpAppearanceCodec.BuildSynOptions(
                _profile.ServerMss, _profile.ServerWindowScale, sackPermitted: true,
                echoTimestamps ? serverTs : null, echoTimestamps ? packet.TimestampValue : null);
            uint serverIsn = NextInitialSequence();
            byte[] synAck = FakeTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, serverIsn,
                unchecked(packet.SequenceNumber + 1), FastTcpFlags.Syn | FastTcpFlags.Ack, default, _profile.ServerWindow,
                synOptions);
            if (_options.RequireAdmission && tokenValid)
            {
                var entry = new SessionEntry
                {
                    ServerIsn = serverIsn,
                    SynAck = synAck,
                    ClientIsn = packet.SequenceNumber,
                    RecordLook = _options.EnableTlsRecordLook,
                    Timestamps = echoTimestamps,
                    ServerTimestamp = serverTs,
                    PeerTimestamp = packet.TimestampValue ?? 0,
                };
                _sessions[key] = entry;
                SafeSend(synAck);
                return;
            }
            if (_options.RequireAdmission) Interlocked.Increment(ref _rejectedSyns);
            if (_options.RequireAdmission && !_options.EnableCover) return;
            // Tokenless mode (default) never authenticates on the SYN: every new flow is pending and the first
            // payload classifies it as a record-look session or as cover. SYN/SYN-ACK stay identical either way.
            if (CountPendingForAddressLocked(remote.Address) >= _options.MaxPendingPerIp)
            {
                Interlocked.Increment(ref _perIpLimitDrops);
                return;
            }
            if (_pending.Count >= _options.MaxCoverSessions) EvictOldestPendingLocked();
            _pending[key] = new PendingEntry
            {
                ServerIsn = serverIsn,
                SynAck = synAck,
                ClientIsn = packet.SequenceNumber,
                Timestamps = echoTimestamps,
                ServerTimestamp = serverTs,
                PeerTimestamp = packet.TimestampValue ?? 0,
                LastActivityUtcTicks = _options.TimeProvider.GetUtcNow().UtcTicks,
            };
            if (_options.RequireAdmission) Interlocked.Increment(ref _coverHandshakes);
            SafeSend(synAck);
        }
    }

    private void PruneExpiredPendingLocked()
    {
        if (_pending.Count == 0) return;
        long now = _options.TimeProvider.GetUtcNow().UtcTicks;
        long timeout = _options.PendingFlowTimeout.Ticks;
        List<FlowKey>? expired = null;
        foreach (KeyValuePair<FlowKey, PendingEntry> item in _pending)
        {
            if (now - item.Value.LastActivityUtcTicks > timeout) (expired ??= []).Add(item.Key);
        }
        if (expired is null) return;
        foreach (FlowKey expiredKey in expired)
        {
            if (_pending.Remove(expiredKey)) Interlocked.Increment(ref _expiredPendingFlows);
        }
    }

    private int CountPendingForAddressLocked(IPAddress address)
    {
        int count = 0;
        foreach (FlowKey pendingKey in _pending.Keys)
        {
            if (pendingKey.ClientAddress.Equals(address)) count++;
        }
        return count;
    }

    private void EvictOldestPendingLocked()
    {
        FlowKey victimKey = default;
        long victimTicks = long.MaxValue;
        bool found = false;
        foreach (KeyValuePair<FlowKey, PendingEntry> item in _pending)
        {
            if (item.Value.LastActivityUtcTicks < victimTicks)
            {
                victimTicks = item.Value.LastActivityUtcTicks;
                victimKey = item.Key;
                found = true;
            }
        }
        if (found && _pending.Remove(victimKey)) Interlocked.Increment(ref _coverEvictions);
    }

    private void HandlePendingPacket(PendingEntry pending, FlowKey key, FastTcpPacket packet, IPEndPoint remote)
    {
        lock (_gate) if (_pending.TryGetValue(key, out PendingEntry? current)) current.LastActivityUtcTicks = _options.TimeProvider.GetUtcNow().UtcTicks;
        if (packet.TimestampValue.HasValue) pending.PeerTimestamp = packet.TimestampValue.Value;
        if (packet.HasFlag(FastTcpFlags.Fin) && !FakeTcpAppearanceCodec.IsAppearanceData(packet))
        {
            Interlocked.Increment(ref _fins);
            ClosePendingWithFin(pending, key, packet, remote);
            return;
        }
        if (!FakeTcpAppearanceCodec.IsAppearanceData(packet)) return;
        Interlocked.Increment(ref _dataPackets);
        if (!_options.RequireAdmission)
        {
            byte[]? lookKey = _options.EnableTlsRecordLook && _options.AdmissionKey is not null
                ? FakeTcpTlsRecordLook.DeriveFlowMaskKey(_options.AdmissionKey, pending.ClientIsn, pending.ServerIsn, remote, LocalEndPointFor(key))
                : null;
            bool looksLikeSession = false;
            if (lookKey is not null)
            {
                looksLikeSession = FakeTcpTlsRecordLook.TryDecode(packet.Payload.Span, lookKey, out byte[] decoded, out _)
                    && LooksLikeStreamCore(decoded);
            }
            else
            {
                looksLikeSession = LooksLikeStreamCore(packet.Payload.Span);
            }
            if (looksLikeSession)
            {
                PromotePendingToSession(pending, key, packet, remote);
                return;
            }
            if (_options.EnableCover)
            {
                if (!pending.CoverClassified)
                {
                    pending.CoverClassified = true;
                    Interlocked.Increment(ref _coverHandshakes);
                }
                HandleCoverData(pending, key, packet, remote);
            }
            else
            {
                SendCoverReset(pending, key, packet, remote);
            }
            return;
        }
        if (_options.EnableCover) HandleCoverData(pending, key, packet, remote);
    }

    private static bool LooksLikeStreamCore(ReadOnlySpan<byte> payload)
    {
        return payload.Length >= FastTcpStreamCoreProbeBytes && payload[0] == (byte)'T' && payload[1] == (byte)'S' && payload[2] is 2 or 3;
    }

    private const int FastTcpStreamCoreProbeBytes = 4;

    private void PromotePendingToSession(PendingEntry pending, FlowKey key, FastTcpPacket packet, IPEndPoint remote)
    {
        SessionEntry entry;
        lock (_gate)
        {
            if (_sessions.Count >= _options.MaxPendingSessions)
            {
                _pending.Remove(key);
                Interlocked.Increment(ref _pendingLimitDrops);
                SendCoverResetOutsideLock(packet, remote, key);
                return;
            }
            entry = new SessionEntry
            {
                ServerIsn = pending.ServerIsn,
                SynAck = pending.SynAck,
                ClientIsn = pending.ClientIsn,
                RecordLook = _options.EnableTlsRecordLook,
                Timestamps = pending.Timestamps,
                ServerTimestamp = pending.ServerTimestamp,
                PeerTimestamp = pending.PeerTimestamp,
            };
            _pending.Remove(key);
            _sessions[key] = entry;
        }
        HandleSessionPacket(entry, key, packet, remote);
    }

    private void SendCoverResetOutsideLock(FastTcpPacket packet, IPEndPoint remote, FlowKey key)
    {
        uint ack = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
        byte[] reset = FakeTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, 0, ack, FastTcpFlags.Rst | FastTcpFlags.Ack, default);
        SafeSend(reset);
    }

    private void ClosePendingWithFin(PendingEntry pending, FlowKey key, FastTcpPacket packet, IPEndPoint remote)
    {
        lock (_gate) _pending.Remove(key);
        uint ack = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length + 1);
        byte[] fin = FakeTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, unchecked(pending.ServerIsn + 1), ack,
            FastTcpFlags.Fin | FastTcpFlags.Ack, default, _profile.ServerWindow);
        SafeSend(fin);
    }

    private void HandleCoverData(PendingEntry cover, FlowKey key, FastTcpPacket packet, IPEndPoint remote)
    {
        ReadOnlySpan<byte> payload = packet.Payload.Span;
        string text;
        try { text = Encoding.ASCII.GetString(payload); } catch (Exception) { SendCoverReset(cover, key, packet, remote); return; }
        int lineEnd = text.IndexOf("\r\n", StringComparison.Ordinal);
        if (lineEnd <= 0 || !text.AsSpan(0, lineEnd).Contains("HTTP/1.", StringComparison.Ordinal))
        {
            SendCoverReset(cover, key, packet, remote);
            return;
        }
        if (!text.Contains("\r\n\r\n", StringComparison.Ordinal)) return;
        string requestLine = text[..lineEnd];
        string[] parts = requestLine.Split(' ');
        if (parts.Length != 3 || !parts[1].StartsWith('/') || parts[2] is not ("HTTP/1.0" or "HTTP/1.1"))
        {
            Interlocked.Increment(ref _coverBadRequests);
            RespondCover(cover, key, packet, remote, 400, "Bad Request", BadRequestBody, sendBody: true);
            return;
        }
        string method = parts[0];
        if (method == "GET" || method == "HEAD")
        {
            RespondCover(cover, key, packet, remote, 200, "OK", _options.CoverBody, sendBody: method == "GET");
            return;
        }
        Interlocked.Increment(ref _coverMethodNotAllowed);
        RespondCover(cover, key, packet, remote, 405, "Method Not Allowed", MethodNotAllowedBody, sendBody: true);
    }

    private void SendCoverReset(PendingEntry cover, FlowKey key, FastTcpPacket packet, IPEndPoint remote)
    {
        bool wasPending;
        lock (_gate) wasPending = _pending.Remove(key);
        Interlocked.Increment(ref _coverProtocolResets);
        uint ack = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
        byte[] reset = FakeTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, unchecked(cover.ServerIsn + 1), ack,
            FastTcpFlags.Rst | FastTcpFlags.Ack, default);
        SafeSend(reset);
        _ = wasPending;
    }

    private void RespondCover(PendingEntry cover, FlowKey key, FastTcpPacket packet, IPEndPoint remote,
        int statusCode, string reason, byte[] body, bool sendBody)
    {
        lock (_gate) _pending.Remove(key);
        string date = _options.TimeProvider.GetUtcNow().UtcDateTime.ToString("R", CultureInfo.InvariantCulture);
        var header = new StringBuilder();
        header.Append("HTTP/1.1 ").Append(statusCode.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(reason).Append("\r\n");
        if (_options.CoverServerHeader.Length > 0) header.Append("Server: ").Append(_options.CoverServerHeader).Append("\r\n");
        header.Append("Date: ").Append(date).Append("\r\n");
        header.Append("Content-Type: text/html; charset=utf-8\r\n");
        header.Append("Content-Length: ").Append(body.Length.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
        if (statusCode == 405) header.Append("Allow: GET, HEAD\r\n");
        header.Append("Connection: close\r\n\r\n");
        byte[] headerBytes = Encoding.ASCII.GetBytes(header.ToString());
        byte[] response = sendBody ? [.. headerBytes, .. body] : headerBytes;
        uint sequence = unchecked(cover.ServerIsn + 1);
        uint acknowledgment = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
        uint sendTimestamp = cover.ServerTimestamp;
        const int chunk = 1400;
        for (int offset = 0; offset < response.Length; offset += chunk)
        {
            ReadOnlySpan<byte> part = response.AsSpan(offset, Math.Min(chunk, response.Length - offset));
            byte[] options = cover.Timestamps ? FakeTcpAppearanceCodec.BuildTimestampOptions(unchecked(++sendTimestamp), cover.PeerTimestamp) : [];
            byte[] data = FakeTcpAppearanceCodec.BuildData(LocalEndPointFor(key), remote, sequence, acknowledgment, part, _profile.ServerWindow, options: options);
            SafeSend(data);
            sequence = unchecked(sequence + (uint)part.Length);
        }
        byte[] finOptions = cover.Timestamps ? FakeTcpAppearanceCodec.BuildTimestampOptions(unchecked(++sendTimestamp), cover.PeerTimestamp) : [];
        byte[] fin = FakeTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, sequence, acknowledgment,
            FastTcpFlags.Fin | FastTcpFlags.Ack, default, _profile.ServerWindow, finOptions);
        SafeSend(fin);
        Interlocked.Increment(ref _coverResponses);
    }

    private void SendResetForUnknown(FastTcpPacket packet, FlowKey key, IPEndPoint remote)
    {
        Interlocked.Increment(ref _unknownResets);
        byte[] reset;
        if (packet.HasFlag(FastTcpFlags.Ack))
        {
            reset = FakeTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, packet.AcknowledgmentNumber, 0, FastTcpFlags.Rst, default);
        }
        else
        {
            uint acknowledgment = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
            if (packet.HasFlag(FastTcpFlags.Syn)) acknowledgment = unchecked(acknowledgment + 1);
            if (packet.HasFlag(FastTcpFlags.Fin)) acknowledgment = unchecked(acknowledgment + 1);
            reset = FakeTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, 0, acknowledgment, FastTcpFlags.Rst | FastTcpFlags.Ack, default);
        }
        SafeSend(reset);
    }


    private static uint NextInitialSequence()
    {
        Span<byte> bytes = stackalloc byte[4];
        RandomNumberGenerator.Fill(bytes);
        return System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    private static uint NextTimestamp()
    {
        uint value = unchecked((uint)(Environment.TickCount64 & 0xFFFFFFFF));
        return value == 0 ? 1u : value;
    }

    private void SafeSend(byte[] packet)
    {
        try { _sendPacket(packet); } catch (Exception) { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _accepted.Writer.TryComplete();
        while (_accepted.Reader.TryRead(out FakeTcpAppearanceAcceptedClient? pending))
            try { await pending.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        List<FakeTcpAppearanceSessionTransport> transports = [];
        lock (_gate)
        {
            foreach (SessionEntry entry in _sessions.Values) if (entry.Transport is not null) transports.Add(entry.Transport);
            _sessions.Clear();
            _pending.Clear();
        }
        foreach (FakeTcpAppearanceSessionTransport transport in transports)
            try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}
