using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Lingran.FastTcp;
using Lingran.StreamCore;

namespace Lingran.FastTcp.Appearance;

public sealed class FastTcpAppearanceServerOptions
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
    public FastTcpAppearanceOsTemplate OsTemplate { get; init; } = FastTcpAppearanceOsTemplate.Linux;
    public int MtuBytes { get; init; } = FastTcpTlsRecordLook.StandardMtuBytes;
    /// <summary>Optional real cover backend. When set, unauthenticated/failed flows are relayed over a real TCP connection to this backend instead of the static HTTP cover responder. No TLS certificate is forged by this layer.</summary>
    public IFastTcpCoverBackend? CoverBackend { get; init; }
    /// <summary>When true, construction fails unless a real <see cref="CoverBackend"/> is configured, so unauthenticated flows can never fall back to the synthetic static HTTP responder. Public deployment profiles set this.</summary>
    public bool RequireRealCoverBackend { get; init; }
    /// <summary>Idle lifetime of an active cover-backend proxy flow before it is aborted (1..600 s).</summary>
    public TimeSpan CoverProxyIdleTimeout { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Optional short-lived bootstrap token authority. When set, the first record-look payload of a flow
    /// must be a <see cref="FastTcpBootstrapWire"/> frame carrying a token bound to the client IP and destination
    /// port. Only a redeemed flow may promote its next record into a StreamCore session; every other flow is
    /// handed byte-for-byte to the configured cover backend.</summary>
    public FastTcpBootstrapTokenAuthority? BootstrapTokens { get; init; }

    /// <summary>Builds a StreamCore protocol config sized for this endpoint's record-look geometry (symbol 1408, or 1396 with TCP timestamps, at MTU 1500).</summary>
    public ProtocolConfig CreateSessionProtocolConfig(Func<int, ProtocolConfig> build)
    {
        Validate();
        return FastTcpStreamCoreGeometry.CreateSessionProtocolConfig(build,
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
        if (CoverProxyIdleTimeout < TimeSpan.FromSeconds(1) || CoverProxyIdleTimeout > TimeSpan.FromSeconds(600)) throw new ArgumentOutOfRangeException(nameof(CoverProxyIdleTimeout));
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
        if (RequireRealCoverBackend && CoverBackend is null)
            throw new ArgumentException("RequireRealCoverBackend requires a real CoverBackend; the static HTTP cover fallback is not permitted in the public deployment profile.", nameof(CoverBackend));
        if (RequireRealCoverBackend && RequireAdmission)
            throw new ArgumentException("The public real-cover profile cannot enable the legacy SYN-token admission path.", nameof(RequireAdmission));
        if (BootstrapTokens is not null && RequireAdmission)
            throw new ArgumentException("BootstrapTokens cannot be combined with the legacy SYN-token admission path.", nameof(BootstrapTokens));
        if (MtuBytes is < 576 or > 65535) throw new ArgumentOutOfRangeException(nameof(MtuBytes));
    }
}

public sealed record FastTcpAppearanceAcceptedClient(
    FastTcpAppearanceSessionTransport Transport, IPEndPoint LocalEndPoint, IPEndPoint RemoteEndPoint)
{
    /// <summary>True when the first authenticated payload selected the native FastTCP datagram protocol.</summary>
    public bool IsNativeDatagram { get; init; }
}

/// <summary>
/// Server-side pseudo-TCP appearance demultiplexer. Standard OS-shaped SYN/SYN-ACK handshakes carry no custom TCP
/// options. In the default (tokenless) mode a SYN creates a bounded pending flow; the first payload decides whether
/// it is an outer TLS-record-wrapped StreamCore session (promoted to an authenticated session transport, where
/// StreamCore TLS 1.3/admission still authenticates) or unauthenticated cover traffic. Cover and session capacity are
/// isolated: cover floods evict only older pending/cover entries and can never consume authenticated session slots.
/// The legacy SYN-token path (<c>RequireAdmission=true</c>) is optional compatibility behavior, with a replay guard.
/// Cover responses never identify the software as Lingran.
/// </summary>
public sealed class FastTcpAppearanceServer : IAsyncDisposable
{
    private readonly record struct FlowKey(ulong AddressHi, ulong AddressLo, ushort ClientPort, ushort ServerPort);
    private ref struct ParsedPacket
    {
        public ReadOnlySpan<byte> SourceAddress;
        public ReadOnlySpan<byte> DestinationAddress;
        public ReadOnlyMemory<byte> Options;
        public ReadOnlyMemory<byte> Payload;
        public ushort SourcePort;
        public ushort DestinationPort;
        public uint SequenceNumber;
        public uint AcknowledgmentNumber;
        public FastTcpFlags Flags;
        public uint? TimestampValue;
        public readonly bool HasFlag(FastTcpFlags flag) => (Flags & flag) == flag;
    }
    private sealed class SessionEntry
    {
        public required uint ServerIsn;
        public required byte[] SynAck;
        public required uint ClientIsn;
        public required bool RecordLook;
        public required bool Timestamps;
        public required uint ServerTimestamp;
        public required uint PeerTimestamp;
        public bool IsNativeDatagram;
        public FastTcpAppearanceSessionTransport? Transport;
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
        /// <summary>Next expected TCP data sequence in the bootstrap-pending state.</summary>
        public uint NextClientSequence;
        public bool TokenAccepted;
        /// <summary>The accepted token's original wire record, retained so a non-StreamCore follow-up can be replayed to cover.</summary>
        public byte[]? AcceptedTokenWire;
    }

    private sealed class CoverProxySession
    {
        public required FlowKey Key;
        public required IPEndPoint LocalEndPoint;
        public required IPEndPoint RemoteEndPoint;
        public required bool Timestamps;
        public required Channel<byte[]> Outbound;
        public readonly CancellationTokenSource Lifetime = new();
        public readonly object Gate = new();
        public uint SendSequence;
        public uint AcknowledgmentSequence;
        public uint ServerTimestamp;
        public uint PeerTimestamp;
        public long LastActivityUtcTicks;
        public IFastTcpCoverConnection? Connection;
        public Task RunTask = Task.CompletedTask;
        public bool Closed;
        public bool FinSent;
        public bool Draining;
        public long FinishedUtcTicks;
        // Inbound byte-stream reassembly state, all offsets relative to ClientIsn + 1.
        public uint InitialReceiveSequence;
        public long ReceiveNextOffset;
        public long? FinOffset;
        public SortedDictionary<long, byte[]>? OutOfOrder;
        public long BufferedOutOfOrderBytes;
        public bool WriterCompleted;
        // Outbound retransmission state (bounded in-flight segments).
        public readonly List<CoverProxySegment> Unacked = [];
        public int DuplicateAckCount;
    }

    private sealed class CoverProxySegment
    {
        public required uint Sequence;
        public required byte[] Payload;
        public long LastSentTimestamp;
        public int Attempts;
    }

    private const int CoverProxyMaxBufferedBytes = 256 * 1024;
    private const int CoverProxyMaxOutOfOrderSegments = 256;
    private const int CoverProxyMaxUnackedSegments = 512;
    private const int CoverProxyMaxRetransmitAttempts = 8;
    private static readonly TimeSpan CoverProxyRetransmitTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan CoverProxyDrainRetention = TimeSpan.FromSeconds(2);

    private static readonly byte[] BadRequestBody = "<!doctype html><html><head><title>400 Bad Request</title></head><body><h1>400 Bad Request</h1></body></html>"u8.ToArray();
    private static readonly byte[] MethodNotAllowedBody = "<!doctype html><html><head><title>405 Method Not Allowed</title></head><body><h1>405 Method Not Allowed</h1></body></html>"u8.ToArray();

    private readonly FastTcpAppearanceServerOptions _options;
    private readonly FastTcpAppearanceOsProfile _profile;
    private readonly Action<byte[]>? _sendPacket;
    private readonly IFastTcpPacketSink? _packetSink;
    private readonly byte[] _listenAddressBytes;
    private readonly object _gate = new();
    private readonly Dictionary<FlowKey, SessionEntry> _sessions = new();
    private readonly Dictionary<FlowKey, PendingEntry> _pending = new();
    private readonly Dictionary<FlowKey, CoverProxySession> _proxies = new();
    private readonly HashSet<int> _allowedPorts;
    private readonly FastTcpSynReplayGuard _replayGuard;
    private readonly Channel<FastTcpAppearanceAcceptedClient> _accepted = Channel.CreateUnbounded<FastTcpAppearanceAcceptedClient>();
    private long _synReceived, _rejectedSyns, _acceptedSessions, _coverHandshakes, _coverResponses, _invalidPackets, _ignoredPackets, _dataPackets, _resets, _fins, _pendingLimitDrops;
    private long _replayedSyns, _coverEvictions, _coverBadRequests, _coverMethodNotAllowed, _coverProtocolResets, _unknownResets;
    private long _expiredPendingFlows, _perIpLimitDrops;
    private long _bootstrapTokensAccepted, _bootstrapTokenRejections;
    private long _coverBackendConnections, _coverBackendFailures, _coverBackendResponses, _expiredCoverProxies;
    private int _disposed;
    private FastTcpAppearanceDataInterceptor? _dataPacketInterceptor;

    public FastTcpAppearanceServer(FastTcpAppearanceServerOptions options, Action<byte[]> sendPacket)
        : this(options, sendPacket, null)
    {
    }

    /// <summary>Creates a server whose accepted transports use pooled packet buffers and the inline span sink.</summary>
    public FastTcpAppearanceServer(FastTcpAppearanceServerOptions options, IFastTcpPacketSink packetSink)
        : this(options, null, packetSink)
    {
    }

    private FastTcpAppearanceServer(FastTcpAppearanceServerOptions options, Action<byte[]>? sendPacket, IFastTcpPacketSink? packetSink)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (sendPacket is null && packetSink is null) throw new ArgumentNullException(nameof(packetSink));
        options.Validate();
        _options = options;
        _profile = FastTcpAppearanceOsProfile.For(options.OsTemplate);
        _sendPacket = sendPacket;
        _packetSink = packetSink;
        int addressLength = options.ListenEndPoint.Address.AddressFamily == AddressFamily.InterNetworkV6 ? 16 : 4;
        _listenAddressBytes = new byte[addressLength];
        if (!options.ListenEndPoint.Address.TryWriteBytes(_listenAddressBytes, out _))
            throw new ArgumentException("The appearance listen address could not be encoded.");
        _allowedPorts = options.AllowedDestinationPorts is null
            ? [options.ListenEndPoint.Port]
            : [.. options.AllowedDestinationPorts];
        _replayGuard = new FastTcpSynReplayGuard(options.TimeProvider, options.TokenSlotSeconds);
    }

    private static FlowKey CreateFlowKey(ReadOnlySpan<byte> sourceAddress, ushort clientPort, ushort serverPort)
    {
        ulong hi;
        ulong lo = 0;
        if (sourceAddress.Length == 16)
        {
            hi = BinaryPrimitives.ReadUInt64BigEndian(sourceAddress);
            lo = BinaryPrimitives.ReadUInt64BigEndian(sourceAddress[8..]);
        }
        else
        {
            hi = BinaryPrimitives.ReadUInt32BigEndian(sourceAddress);
        }
        return new FlowKey(hi, lo, clientPort, serverPort);
    }

    private static ParsedPacket CreatePacket(ReadOnlyMemory<byte> raw, FastTcpPacketCodec.FastTcpPacketView view)
    {
        bool hasTimestamp = FastTcpPacketCodec.TryGetTimestamp(view.Options, out uint timestamp, out _);
        return new ParsedPacket
        {
            SourceAddress = view.SourceAddress,
            DestinationAddress = view.DestinationAddress,
            Options = raw.Slice(view.IpHeaderLength + 20, view.TcpHeaderLength - 20),
            Payload = raw.Slice(view.PayloadOffset, view.PayloadLength),
            SourcePort = view.SourcePort,
            DestinationPort = view.DestinationPort,
            SequenceNumber = view.SequenceNumber,
            AcknowledgmentNumber = view.AcknowledgmentNumber,
            Flags = view.Flags,
            TimestampValue = hasTimestamp ? timestamp : null,
        };
    }

    private static IPEndPoint CreateRemote(in ParsedPacket packet)
        => new(new IPAddress(packet.SourceAddress), packet.SourcePort);

    private void SendControlPacket(byte[] packet)
    {
        if (_sendPacket is not null) _sendPacket(packet);
        else _packetSink!.Send(packet);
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
    public long BootstrapTokensAccepted => Interlocked.Read(ref _bootstrapTokensAccepted);
    public long BootstrapTokenRejections => Interlocked.Read(ref _bootstrapTokenRejections);
    public long CoverBackendConnections => Interlocked.Read(ref _coverBackendConnections);
    public long CoverBackendFailures => Interlocked.Read(ref _coverBackendFailures);
    public long CoverBackendResponses => Interlocked.Read(ref _coverBackendResponses);
    public long ExpiredCoverProxies => Interlocked.Read(ref _expiredCoverProxies);
    public int CoverProxyCount { get { lock (_gate) return _proxies.Count; } }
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
    internal FastTcpAppearanceDataInterceptor? DataPacketInterceptor
    {
        get => Volatile.Read(ref _dataPacketInterceptor);
        set => Volatile.Write(ref _dataPacketInterceptor, value);
    }

    public async ValueTask<FastTcpAppearanceAcceptedClient> AcceptAsync(CancellationToken cancellationToken = default)
        => await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

    public void ProcessIncomingPacket(ReadOnlyMemory<byte> raw, bool loopbackHint = false)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (!FastTcpPacketCodec.TryParseView(raw.Span, out FastTcpPacketCodec.FastTcpPacketView view, out _))
        {
            Interlocked.Increment(ref _invalidPackets);
            return;
        }
        if (!view.DestinationAddress.SequenceEqual(_listenAddressBytes) || !_allowedPorts.Contains(view.DestinationPort))
        {
            Interlocked.Increment(ref _ignoredPackets);
            return;
        }
        var key = CreateFlowKey(view.SourceAddress, view.SourcePort, view.DestinationPort);
        ParsedPacket packet = CreatePacket(raw, view);
        if (packet.HasFlag(FastTcpFlags.Syn) && !packet.HasFlag(FastTcpFlags.Ack))
        {
            HandleSyn(packet, new IPEndPoint(new IPAddress(view.SourceAddress), view.SourcePort), key);
            return;
        }
        if (packet.HasFlag(FastTcpFlags.Rst))
        {
            Interlocked.Increment(ref _resets);
            FastTcpAppearanceSessionTransport? aborted = null;
            CoverProxySession? abortedProxy = null;
            lock (_gate)
            {
                if (_sessions.TryGetValue(key, out SessionEntry? existing))
                {
                    aborted = existing.Transport;
                    existing.Transport = null;
                    _sessions.Remove(key);
                }
                _pending.Remove(key);
                if (_proxies.Remove(key, out CoverProxySession? existingProxy)) abortedProxy = existingProxy;
            }
            aborted?.AbortFromPeer();
            AbortCoverProxy(abortedProxy);
            return;
        }
        SessionEntry? session;
        PendingEntry? pending;
        CoverProxySession? proxy;
        List<CoverProxySession>? expiredProxies;
        lock (_gate)
        {
            PruneExpiredPendingLocked();
            expiredProxies = PruneExpiredCoverProxiesLocked();
            _sessions.TryGetValue(key, out session);
            _pending.TryGetValue(key, out pending);
            _proxies.TryGetValue(key, out proxy);
        }
        if (expiredProxies is not null)
        {
            foreach (CoverProxySession expiredProxy in expiredProxies) AbortCoverProxy(expiredProxy);
        }
        if (session is not null)
        {
            HandleSessionPacket(session, key, packet);
            return;
        }
        var remote = new IPEndPoint(new IPAddress(view.SourceAddress), view.SourcePort);
        if (pending is not null)
        {
            HandlePendingPacket(pending, key, packet, remote);
            return;
        }
        if (proxy is not null)
        {
            HandleCoverProxyPacket(proxy, key, packet, remote);
            return;
        }
        SendResetForUnknown(packet, key, remote);
    }

    private void HandleSessionPacket(SessionEntry session, FlowKey key, ParsedPacket packet)
    {
        if (packet.HasFlag(FastTcpFlags.Fin)) Interlocked.Increment(ref _fins);
        if (!FastTcpAppearanceCodec.IsAppearanceData(packet.Flags, packet.Payload.Length)) return;
        Interlocked.Increment(ref _dataPackets);
        FastTcpAppearanceSessionTransport? transport = session.Transport;
        IPEndPoint? remote = null;
        bool fresh = false;
        if (transport is null)
        {
            lock (_gate)
            {
                if (session.Transport is null)
                {
                    remote = CreateRemote(packet);
                    byte[]? lookKey = session.RecordLook && _options.AdmissionKey is not null
                        ? FastTcpTlsRecordLook.DeriveFlowMaskKey(_options.AdmissionKey, session.ClientIsn, session.ServerIsn, remote, LocalEndPointFor(key))
                        : null;
                    var sessionOptions = new FastTcpAppearanceSessionOptions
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
                    var candidate = _packetSink is not null
                        ? new FastTcpAppearanceSessionTransport(sessionOptions, _packetSink)
                        : new FastTcpAppearanceSessionTransport(sessionOptions, _sendPacket!);
                    if (lookKey is not null && !candidate.TryDecodeSegment(packet.Payload.Span, out _, packet.SequenceNumber))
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
        transport.DeliverTcpPayload(packet.Payload.Span, packet.SequenceNumber, packet.TimestampValue, DataPacketInterceptor);
        if (fresh) EnqueueAcceptedLocked(session, key, transport, remote!);
    }

    private void EnqueueAcceptedLocked(SessionEntry session, FlowKey key, FastTcpAppearanceSessionTransport transport, IPEndPoint remote)
    {
        Interlocked.Increment(ref _acceptedSessions);
        var accepted = new FastTcpAppearanceAcceptedClient(transport, LocalEndPointFor(key), remote) { IsNativeDatagram = session.IsNativeDatagram };
        if (!_accepted.Writer.TryWrite(accepted)) transport.AbortFromPeer();
    }

    private void HandleSyn(ParsedPacket packet, IPEndPoint remote, FlowKey key)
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
            byte[] synOptions = FastTcpAppearanceCodec.BuildSynOptions(
                _profile.ServerMss, _profile.ServerWindowScale, sackPermitted: true,
                echoTimestamps ? serverTs : null, echoTimestamps ? packet.TimestampValue : null);
            uint serverIsn = NextInitialSequence();
            byte[] synAck = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, serverIsn,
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
            if (CountPendingForAddressLocked(key) >= _options.MaxPendingPerIp)
            {
                Interlocked.Increment(ref _perIpLimitDrops);
                return;
            }
            if (_pending.Count + _proxies.Count >= _options.MaxCoverSessions) EvictOldestPendingLocked();
            if (_pending.Count + _proxies.Count >= _options.MaxCoverSessions)
            {
                Interlocked.Increment(ref _pendingLimitDrops);
                return;
            }
            _pending[key] = new PendingEntry
            {
                ServerIsn = serverIsn,
                SynAck = synAck,
                ClientIsn = packet.SequenceNumber,
                Timestamps = echoTimestamps,
                ServerTimestamp = serverTs,
                PeerTimestamp = packet.TimestampValue ?? 0,
                LastActivityUtcTicks = _options.TimeProvider.GetUtcNow().UtcTicks,
                NextClientSequence = unchecked(packet.SequenceNumber + 1),
            };
            if (_options.RequireAdmission) Interlocked.Increment(ref _coverHandshakes);
            SafeSend(synAck);
        }
    }

    private void SendBootstrapAck(PendingEntry pending, FlowKey key, ParsedPacket packet, IPEndPoint remote, uint acknowledgment)
    {
        byte[] options = [];
        if (pending.Timestamps)
        {
            pending.ServerTimestamp = unchecked(pending.ServerTimestamp + 1);
            options = FastTcpAppearanceCodec.BuildTimestampOptions(pending.ServerTimestamp, packet.TimestampValue ?? pending.PeerTimestamp);
        }
        byte[] ack = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, unchecked(pending.ServerIsn + 1), acknowledgment,
            FastTcpFlags.Ack, default, _profile.ServerWindow, options);
        SafeSend(ack);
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

    private int CountPendingForAddressLocked(FlowKey source)
    {
        int count = 0;
        foreach (FlowKey pendingKey in _pending.Keys)
        {
            if (pendingKey.AddressHi == source.AddressHi && pendingKey.AddressLo == source.AddressLo) count++;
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

    private void HandlePendingPacket(PendingEntry pending, FlowKey key, ParsedPacket packet, IPEndPoint remote)
    {
        lock (_gate) if (_pending.TryGetValue(key, out PendingEntry? current)) current.LastActivityUtcTicks = _options.TimeProvider.GetUtcNow().UtcTicks;
        if (packet.TimestampValue.HasValue) pending.PeerTimestamp = packet.TimestampValue.Value;
        if (packet.HasFlag(FastTcpFlags.Fin) && !FastTcpAppearanceCodec.IsAppearanceData(packet.Flags, packet.Payload.Length))
        {
            Interlocked.Increment(ref _fins);
            ClosePendingWithFin(pending, key, packet, remote);
            return;
        }
        if (!FastTcpAppearanceCodec.IsAppearanceData(packet.Flags, packet.Payload.Length)) return;
        Interlocked.Increment(ref _dataPackets);
        if (!_options.RequireAdmission)
        {
            byte[]? lookKey = _options.EnableTlsRecordLook && _options.AdmissionKey is not null
                ? FastTcpTlsRecordLook.DeriveFlowMaskKey(_options.AdmissionKey, pending.ClientIsn, pending.ServerIsn, remote, LocalEndPointFor(key))
                : null;
            byte[]? rented = null;
            ReadOnlySpan<byte> inner = packet.Payload.Span;
            if (lookKey is not null)
            {
                rented = ArrayPool<byte>.Shared.Rent(packet.Payload.Length);
                inner = FastTcpTlsRecordLook.TryDecodeInto(packet.Payload.Span, lookKey, rented, out int decodedLength, out _, packet.SequenceNumber)
                    ? rented.AsSpan(0, decodedLength)
                    : default;
            }
            try
            {
                int sessionKind = ClassifySession(inner);
                if (_options.BootstrapTokens is { } authority)
                {
                    if (pending.TokenAccepted)
                    {
                        int sequenceDelta = unchecked((int)(packet.SequenceNumber - pending.NextClientSequence));
                        if (sequenceDelta < 0)
                        {
                            // A retransmitted token or an older duplicate: repeat the cumulative acknowledgment.
                            SendBootstrapAck(pending, key, packet, remote, pending.NextClientSequence);
                            return;
                        }
                        if (sessionKind != 0)
                        {
                            // The genuine token was already redeemed for this flow. Any later StreamCore Hello
                            // segment promotes the flow even if the immediately following Hello was lost on the
                            // path; remaining gaps are harmless because the cookie/TLS layer reassembles and
                            // authenticates its own handshake and StreamCore ignores duplicate handshake frames.
                            pending.TokenAccepted = false;
                            pending.AcceptedTokenWire = null;
                            PromotePendingToSession(pending, key, packet, remote, sessionKind == 2);
                            return;
                        }
                        if (sequenceDelta != 0) return;
                        // The token was genuine but the authenticated follow-up is not StreamCore. Preserve the
                        // complete client byte stream (including the consumed token record) for the cover backend.
                        pending.TokenAccepted = false;
                        byte[]? prefix = pending.AcceptedTokenWire;
                        pending.AcceptedTokenWire = null;
                        if (_options.EnableCover)
                        {
                            if (!pending.CoverClassified)
                            {
                                pending.CoverClassified = true;
                                Interlocked.Increment(ref _coverHandshakes);
                            }
                            if (_options.CoverBackend is not null) StartCoverBackendProxy(pending, key, packet, remote, prefix);
                            else SendCoverReset(pending, key, packet, remote);
                        }
                        else
                        {
                            SendCoverReset(pending, key, packet, remote);
                        }
                        return;
                    }
                    if (unchecked((int)(packet.SequenceNumber - pending.NextClientSequence)) > 0)
                    {
                        // A bootstrap flow starts with its token record at NextClientSequence. A segment starting
                        // past that offset means the missing prefix may simply have been lost on the path: report
                        // the expected sequence and keep the flow pending. This never accepts or promotes anything;
                        // the one-time token, StreamCore cookie HMAC, TLS 1.3 and StreamCore admission checks still have to pass.
                        SendBootstrapAck(pending, key, packet, remote, pending.NextClientSequence);
                        return;
                    }
                    if (FastTcpBootstrapWire.TryParse(inner, out string bootstrapToken))
                    {
                        if (authority.Redeem(bootstrapToken, remote.Address, LocalEndPointFor(key).Port) == FastTcpBootstrapTokenRedeemStatus.Redeemed)
                        {
                            pending.TokenAccepted = true;
                            pending.NextClientSequence = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
                            pending.AcceptedTokenWire = packet.Payload.ToArray();
                            Interlocked.Increment(ref _bootstrapTokensAccepted);
                            SendBootstrapAck(pending, key, packet, remote, pending.NextClientSequence);
                            return;
                        }
                        Interlocked.Increment(ref _bootstrapTokenRejections);
                    }
                }
                else if (sessionKind != 0)
                {
                    PromotePendingToSession(pending, key, packet, remote, sessionKind == 2);
                    return;
                }
                if (_options.EnableCover)
                {
                    if (!pending.CoverClassified)
                    {
                        pending.CoverClassified = true;
                        Interlocked.Increment(ref _coverHandshakes);
                    }
                    if (_options.CoverBackend is not null) StartCoverBackendProxy(pending, key, packet, remote);
                    else HandleCoverData(pending, key, packet, remote);
                }
                else
                {
                    SendCoverReset(pending, key, packet, remote);
                }
                return;
            }
            finally
            {
                if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
            }
        }
        if (_options.EnableCover)
        {
            if (_options.CoverBackend is not null) StartCoverBackendProxy(pending, key, packet, remote);
            else HandleCoverData(pending, key, packet, remote);
        }
    }

    private List<CoverProxySession>? PruneExpiredCoverProxiesLocked()
    {
        if (_proxies.Count == 0) return null;
        long now = _options.TimeProvider.GetUtcNow().UtcTicks;
        long timeout = _options.CoverProxyIdleTimeout.Ticks;
        List<CoverProxySession>? expired = null;
        List<FlowKey>? expiredKeys = null;
        long finishedTicks = CoverProxyDrainRetention.Ticks;
        foreach (KeyValuePair<FlowKey, CoverProxySession> item in _proxies)
        {
            long finished = Volatile.Read(ref item.Value.FinishedUtcTicks);
            if (now - Volatile.Read(ref item.Value.LastActivityUtcTicks) > timeout
                || (finished != 0 && now - finished > finishedTicks))
            {
                (expired ??= []).Add(item.Value);
                (expiredKeys ??= []).Add(item.Key);
            }
        }
        if (expiredKeys is not null)
        {
            foreach (FlowKey expiredKey in expiredKeys)
                if (_proxies.Remove(expiredKey)) Interlocked.Increment(ref _expiredCoverProxies);
        }
        return expired;
    }

    private void StartCoverBackendProxy(PendingEntry pending, FlowKey key, ParsedPacket packet, IPEndPoint remote, byte[]? replayPrefix = null)
    {
        var proxy = new CoverProxySession
        {
            Key = key,
            LocalEndPoint = LocalEndPointFor(key),
            RemoteEndPoint = remote,
            Timestamps = pending.Timestamps,
            SendSequence = unchecked(pending.ServerIsn + 1),
            InitialReceiveSequence = unchecked(pending.ClientIsn + 1),
            AcknowledgmentSequence = unchecked(pending.ClientIsn + 1),
            ServerTimestamp = pending.ServerTimestamp,
            PeerTimestamp = packet.TimestampValue ?? pending.PeerTimestamp,
            LastActivityUtcTicks = _options.TimeProvider.GetUtcNow().UtcTicks,
            Outbound = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(256)
            {
                SingleReader = true, SingleWriter = false, FullMode = BoundedChannelFullMode.Wait,
            }),
        };
        lock (_gate)
        {
            if (!_pending.Remove(key)) return;
            _proxies[key] = proxy;
        }
        proxy.RunTask = Task.Run(() => RunCoverProxyAsync(proxy));
        // Feed the first segment through the same ordered byte-stream path as every later segment.
        ParsedPacket initialPacket = packet;
        if (replayPrefix is not null)
        {
            byte[] combined = new byte[replayPrefix.Length + packet.Payload.Length];
            replayPrefix.CopyTo(combined, 0);
            packet.Payload.Span.CopyTo(combined.AsSpan(replayPrefix.Length));
            initialPacket.Payload = combined;
            initialPacket.SequenceNumber = unchecked(packet.SequenceNumber - (uint)replayPrefix.Length);
        }
        HandleCoverProxyPacket(proxy, key, initialPacket, remote);
    }

    private async Task RunCoverProxyAsync(CoverProxySession proxy)
    {
        IFastTcpCoverConnection? connection = null;
        Task writeTask = Task.CompletedTask;
        Task retransmitTask = Task.CompletedTask;
        try
        {
            connection = await _options.CoverBackend!.ConnectAsync(
                new FastTcpCoverConnectRequest(proxy.LocalEndPoint, proxy.RemoteEndPoint), proxy.Lifetime.Token).ConfigureAwait(false);
            lock (proxy.Gate)
            {
                if (proxy.Closed) return;
                proxy.Connection = connection;
            }
            Interlocked.Increment(ref _coverBackendConnections);
            writeTask = WriteCoverProxyToBackendAsync(proxy, connection);
            retransmitTask = RetransmitCoverProxyAsync(proxy);
            byte[] buffer = new byte[CoverChunkPayloadBytes(proxy.Timestamps)];
            while (true)
            {
                int read = await connection.ReceiveAsync(buffer, proxy.Lifetime.Token).ConfigureAwait(false);
                if (read <= 0) break;
                if (!SendCoverProxyData(proxy, buffer.AsSpan(0, read))) return;
            }
            SendCoverProxyFin(proxy);
            Interlocked.Increment(ref _coverBackendResponses);
        }
        catch (OperationCanceledException) { }
        catch (Exception)
        {
            if (!proxy.Closed)
            {
                Interlocked.Increment(ref _coverBackendFailures);
                SendCoverProxyReset(proxy);
            }
        }
        finally
        {
            bool gracefulFin;
            lock (proxy.Gate)
            {
                gracefulFin = proxy.FinSent && !proxy.Closed;
                if (gracefulFin)
                {
                    // TCP keeps the flow state after FIN until the peer acknowledges it (and for a bounded
                    // drain period). Retransmissions and duplicate ACKs stay valid during FIN-WAIT/TIME-WAIT.
                    proxy.Draining = true;
                    proxy.FinishedUtcTicks = _options.TimeProvider.GetUtcNow().UtcTicks;
                    _ = DrainCoverProxyAsync(proxy);
                }
                else proxy.Closed = true;
            }
            if (!gracefulFin) RemoveCoverProxyFromTable(proxy);
            try { proxy.Lifetime.Cancel(); } catch (ObjectDisposedException) { }
            proxy.Outbound.Writer.TryComplete();
            try { await retransmitTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
            if (connection is not null)
            {
                try { await writeTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
                try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            proxy.Lifetime.Dispose();
        }
    }

    private async Task WriteCoverProxyToBackendAsync(CoverProxySession proxy, IFastTcpCoverConnection connection)
    {
        try
        {
            await foreach (byte[] chunk in proxy.Outbound.Reader.ReadAllAsync(proxy.Lifetime.Token).ConfigureAwait(false))
                await connection.SendAsync(chunk, proxy.Lifetime.Token).ConfigureAwait(false);
            await connection.CompleteSendingAsync(proxy.Lifetime.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (Exception)
        {
            if (!proxy.Closed)
            {
                Interlocked.Increment(ref _coverBackendFailures);
                SendCoverProxyReset(proxy);
                try { proxy.Lifetime.Cancel(); } catch (ObjectDisposedException) { }
            }
        }
    }

    private int CoverChunkPayloadBytes(bool timestamps)
    {
        int ipHeader = _options.ListenEndPoint.AddressFamily == AddressFamily.InterNetworkV6 ? 40 : 20;
        int overhead = ipHeader + 20 + (timestamps ? FastTcpTlsRecordLook.TcpTimestampOptionBytes : 0);
        return Math.Max(1, Math.Min(1400, _options.MtuBytes - overhead));
    }

    private void HandleCoverProxyPacket(CoverProxySession proxy, FlowKey key, ParsedPacket packet, IPEndPoint remote)
    {
        if (Volatile.Read(ref proxy.Closed)) return;
        bool fin = packet.HasFlag(FastTcpFlags.Fin);
        if (fin) Interlocked.Increment(ref _fins);
        ReadOnlySpan<byte> payload = packet.Payload.Span;
        if (payload.Length == 0 && !fin && !packet.HasFlag(FastTcpFlags.Ack)) return;
        List<byte[]>? ready = null;
        bool sendDuplicateAck = false;
        bool abort = false;
        bool drainComplete = false;
        lock (proxy.Gate)
        {
            if (proxy.Closed) return;
            if (packet.TimestampValue.HasValue) proxy.PeerTimestamp = packet.TimestampValue.Value;
            Volatile.Write(ref proxy.LastActivityUtcTicks, _options.TimeProvider.GetUtcNow().UtcTicks);
            if (packet.HasFlag(FastTcpFlags.Ack))
                ProcessCoverProxyAckLocked(proxy, packet.AcknowledgmentNumber);
            if (proxy.Closed) return;
            if (proxy.Draining)
            {
                // The backend already sent FIN. Keep absorbing ACKs and retransmitting unacknowledged
                // data; inbound duplicates get a duplicate ACK and are not appended to the backend.
                if (proxy.Unacked.Count == 0 && packet.HasFlag(FastTcpFlags.Ack)
                    && unchecked((int)(packet.AcknowledgmentNumber - unchecked(proxy.SendSequence + 1))) >= 0)
                {
                    proxy.Closed = true;
                    drainComplete = true;
                }
                else if (payload.Length > 0 || fin) sendDuplicateAck = true;
            }
            else if (payload.Length > 0 || fin)
            {
                long offset = unchecked((int)(packet.SequenceNumber - proxy.InitialReceiveSequence));
                if (!IngestCoverProxySegmentLocked(proxy, payload, offset, fin, out ready, out sendDuplicateAck))
                    abort = true;
                else
                    TryCompleteCoverProxyWriterLocked(proxy);
            }
        }
        if (drainComplete) { RemoveCoverProxyFromTable(proxy); return; }
        if (abort)
        {
            // Reassembly bounds are a protocol error on this flow, not an invitation to silently hold
            // a backend socket. Reset the peer and cancel the proxy task on the same path used for every
            // other cover failure so a flood cannot pin resources without an observable TCP error.
            SendCoverProxyReset(proxy);
            CancelCoverProxy(proxy);
            return;
        }
        if (ready is not null)
        {
            foreach (byte[] chunk in ready)
            {
                if (!proxy.Outbound.Writer.TryWrite(chunk)) { AbortCoverProxy(proxy); return; }
            }
        }
        if (sendDuplicateAck) SendCoverProxyAck(proxy);
    }

    private bool IngestCoverProxySegmentLocked(CoverProxySession proxy, ReadOnlySpan<byte> payload, long offset,
        bool fin, out List<byte[]>? ready, out bool sendDuplicateAck)
    {
        ready = null;
        sendDuplicateAck = false;
        if (offset > proxy.ReceiveNextOffset + CoverProxyMaxBufferedBytes || payload.Length > CoverProxyMaxBufferedBytes)
            return false;
        bool duplicate = false;
        if (payload.Length > 0)
        {
            long start = offset;
            int skip = 0;
            if (start < proxy.ReceiveNextOffset)
            {
                long already = proxy.ReceiveNextOffset - start;
                if (already >= payload.Length)
                {
                    duplicate = true;
                    start = proxy.ReceiveNextOffset;
                    skip = payload.Length;
                }
                else
                {
                    skip = (int)already;
                    start = proxy.ReceiveNextOffset;
                }
            }
            if (skip < payload.Length)
            {
                byte[] data = payload[skip..].ToArray();
                if (start == proxy.ReceiveNextOffset)
                {
                    (ready ??= []).Add(data);
                    proxy.ReceiveNextOffset += data.Length;
                }
                else if (!StoreCoverProxyOutOfOrderLocked(proxy, start, data))
                {
                    return false;
                }
            }
        }
        if (fin)
        {
            long finOffset = offset + payload.Length;
            if (finOffset < proxy.ReceiveNextOffset) duplicate = true;
            else if (proxy.FinOffset is null || finOffset < proxy.FinOffset) proxy.FinOffset = finOffset;
        }
        // Drain any buffered out-of-order segments that became contiguous.
        while (proxy.OutOfOrder is { Count: > 0 })
        {
            KeyValuePair<long, byte[]> first = proxy.OutOfOrder.First();
            if (first.Key > proxy.ReceiveNextOffset) break;
            proxy.OutOfOrder.Remove(first.Key);
            proxy.BufferedOutOfOrderBytes -= first.Value.Length;
            long skip = proxy.ReceiveNextOffset - first.Key;
            if (skip >= first.Value.Length) continue;
            byte[] data = skip == 0 ? first.Value : first.Value[(int)skip..];
            (ready ??= []).Add(data);
            proxy.ReceiveNextOffset += data.Length;
        }
        proxy.AcknowledgmentSequence = unchecked(proxy.InitialReceiveSequence + (uint)proxy.ReceiveNextOffset);
        sendDuplicateAck = duplicate || ready is null;
        return true;
    }

    private static bool StoreCoverProxyOutOfOrderLocked(CoverProxySession proxy, long start, byte[] data)
    {
        proxy.OutOfOrder ??= new SortedDictionary<long, byte[]>();
        if (proxy.OutOfOrder.TryGetValue(start, out byte[]? existing))
        {
            if (existing.Length >= data.Length) return true;
            proxy.BufferedOutOfOrderBytes -= existing.Length;
        }
        proxy.OutOfOrder[start] = data;
        proxy.BufferedOutOfOrderBytes += data.Length;
        return proxy.OutOfOrder.Count <= CoverProxyMaxOutOfOrderSegments && proxy.BufferedOutOfOrderBytes <= CoverProxyMaxBufferedBytes;
    }

    private static void TryCompleteCoverProxyWriterLocked(CoverProxySession proxy)
    {
        if (proxy.WriterCompleted || proxy.FinOffset is not long finOffset || finOffset != proxy.ReceiveNextOffset) return;
        if (proxy.OutOfOrder is { Count: > 0 }) return;
        proxy.WriterCompleted = true;
        proxy.Outbound.Writer.TryComplete();
    }

    private void ProcessCoverProxyAckLocked(CoverProxySession proxy, uint acknowledgment)
    {
        if (proxy.Unacked.Count == 0) return;
        int removable = 0;
        while (removable < proxy.Unacked.Count)
        {
            CoverProxySegment segment = proxy.Unacked[removable];
            uint end = unchecked(segment.Sequence + (uint)segment.Payload.Length);
            if (unchecked((int)(acknowledgment - end)) >= 0) removable++;
            else break;
        }
        if (removable > 0)
        {
            proxy.Unacked.RemoveRange(0, removable);
            proxy.DuplicateAckCount = 0;
            return;
        }
        proxy.DuplicateAckCount++;
        if (proxy.DuplicateAckCount >= 3)
        {
            proxy.DuplicateAckCount = 0;
            RetransmitOldestCoverProxyLocked(proxy);
        }
    }

    private void RetransmitOldestCoverProxyLocked(CoverProxySession proxy)
    {
        if (proxy.Unacked.Count == 0 || proxy.Closed) return;
        CoverProxySegment segment = proxy.Unacked[0];
        if (segment.Attempts >= CoverProxyMaxRetransmitAttempts)
        {
            SendCoverProxyReset(proxy);
            return;
        }
        if (!SendCoverProxySegmentLocked(proxy, segment.Payload, segment.Sequence, recordNewSegment: false)) return;
        segment.Attempts++;
        segment.LastSentTimestamp = _options.TimeProvider.GetTimestamp();
    }

    private async Task RetransmitCoverProxyAsync(CoverProxySession proxy)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(100));
            while (await timer.WaitForNextTickAsync(proxy.Lifetime.Token).ConfigureAwait(false))
            {
                lock (proxy.Gate)
                {
                    if (proxy.Closed || proxy.Unacked.Count == 0) continue;
                    CoverProxySegment segment = proxy.Unacked[0];
                    if (_options.TimeProvider.GetElapsedTime(segment.LastSentTimestamp) < CoverProxyRetransmitTimeout) continue;
                    RetransmitOldestCoverProxyLocked(proxy);
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    // Owns FIN-WAIT/TIME-WAIT after the backend reader has finished: retransmit the oldest unacknowledged
    // server segment on RTO and drop the flow after the bounded drain period even if no further packet arrives.
    private async Task DrainCoverProxyAsync(CoverProxySession proxy)
    {
        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(100));
            while (await timer.WaitForNextTickAsync().ConfigureAwait(false))
            {
                bool expired = false;
                lock (proxy.Gate)
                {
                    if (proxy.Closed || !proxy.Draining) return;
                    long finished = Volatile.Read(ref proxy.FinishedUtcTicks);
                    long now = _options.TimeProvider.GetUtcNow().UtcTicks;
                    if (finished != 0 && now - finished > CoverProxyDrainRetention.Ticks)
                    {
                        proxy.Closed = true;
                        expired = true;
                    }
                    else if (proxy.Unacked.Count > 0)
                    {
                        CoverProxySegment segment = proxy.Unacked[0];
                        if (_options.TimeProvider.GetElapsedTime(segment.LastSentTimestamp) >= CoverProxyRetransmitTimeout)
                            RetransmitOldestCoverProxyLocked(proxy);
                    }
                }
                if (expired)
                {
                    RemoveCoverProxyFromTable(proxy);
                    Interlocked.Increment(ref _expiredCoverProxies);
                    return;
                }
            }
        }
        catch (ObjectDisposedException) { }
    }

    private void SendCoverProxyAck(CoverProxySession proxy)
    {
        lock (proxy.Gate)
        {
            if (proxy.Closed) return;
            byte[] options = [];
            if (proxy.Timestamps)
            {
                proxy.ServerTimestamp = unchecked(proxy.ServerTimestamp + 1);
                options = FastTcpAppearanceCodec.BuildTimestampOptions(proxy.ServerTimestamp, proxy.PeerTimestamp);
            }
            byte[] ack = FastTcpAppearanceCodec.BuildPacket(proxy.LocalEndPoint, proxy.RemoteEndPoint,
                proxy.SendSequence, proxy.AcknowledgmentSequence, FastTcpFlags.Ack, default, _profile.ServerWindow, options);
            SafeSend(ack);
        }
    }

    private void RemoveCoverProxyFromTable(CoverProxySession proxy)
    {
        lock (_gate)
        {
            if (_proxies.TryGetValue(proxy.Key, out CoverProxySession? current) && ReferenceEquals(current, proxy)) _proxies.Remove(proxy.Key);
        }
    }

    private void AbortCoverProxy(CoverProxySession? proxy)
    {
        if (proxy is null) return;
        lock (proxy.Gate)
        {
            if (proxy.Closed) return;
            proxy.Closed = true;
        }
        CancelCoverProxy(proxy);
    }

    private static void CancelCoverProxy(CoverProxySession proxy)
    {
        proxy.Outbound.Writer.TryComplete();
        try { proxy.Lifetime.Cancel(); } catch (ObjectDisposedException) { }
    }

    private bool SendCoverProxyData(CoverProxySession proxy, ReadOnlySpan<byte> data)
    {
        lock (proxy.Gate)
        {
            if (proxy.Closed || proxy.FinSent || proxy.Draining) return false;
            return SendCoverProxySegmentLocked(proxy, data, proxy.SendSequence, recordNewSegment: true);
        }
    }

    private bool SendCoverProxySegmentLocked(CoverProxySession proxy, ReadOnlySpan<byte> data, uint sequence, bool recordNewSegment)
    {
        if (proxy.Closed || (proxy.FinSent && !proxy.Draining)) return false;
        if (recordNewSegment && proxy.Unacked.Count >= CoverProxyMaxUnackedSegments)
        {
            SendCoverProxyReset(proxy);
            return false;
        }
        byte[] options = [];
        if (proxy.Timestamps)
        {
            proxy.ServerTimestamp = unchecked(proxy.ServerTimestamp + 1);
            options = FastTcpAppearanceCodec.BuildTimestampOptions(proxy.ServerTimestamp, proxy.PeerTimestamp);
        }
        byte[] packet = FastTcpAppearanceCodec.BuildData(proxy.LocalEndPoint, proxy.RemoteEndPoint,
            sequence, proxy.AcknowledgmentSequence, data, _profile.ServerWindow, options);
        if (recordNewSegment)
        {
            proxy.Unacked.Add(new CoverProxySegment
            {
                Sequence = sequence,
                Payload = data.ToArray(),
                LastSentTimestamp = _options.TimeProvider.GetTimestamp(),
            });
            proxy.SendSequence = unchecked(sequence + (uint)data.Length);
        }
        Volatile.Write(ref proxy.LastActivityUtcTicks, _options.TimeProvider.GetUtcNow().UtcTicks);
        SafeSend(packet);
        return true;
    }

    private void SendCoverProxyFin(CoverProxySession proxy)
    {
        lock (proxy.Gate)
        {
            if (proxy.Closed || proxy.FinSent) return;
            byte[] options = [];
            if (proxy.Timestamps)
            {
                proxy.ServerTimestamp = unchecked(proxy.ServerTimestamp + 1);
                options = FastTcpAppearanceCodec.BuildTimestampOptions(proxy.ServerTimestamp, proxy.PeerTimestamp);
            }
            byte[] fin = FastTcpAppearanceCodec.BuildPacket(proxy.LocalEndPoint, proxy.RemoteEndPoint,
                proxy.SendSequence, proxy.AcknowledgmentSequence, FastTcpFlags.Fin | FastTcpFlags.Ack, default, _profile.ServerWindow, options);
            proxy.FinSent = true;
            Volatile.Write(ref proxy.LastActivityUtcTicks, _options.TimeProvider.GetUtcNow().UtcTicks);
            SafeSend(fin);
        }
    }

    private void SendCoverProxyReset(CoverProxySession proxy)
    {
        lock (proxy.Gate)
        {
            if (proxy.Closed) return;
            byte[] reset = FastTcpAppearanceCodec.BuildPacket(proxy.LocalEndPoint, proxy.RemoteEndPoint,
                proxy.SendSequence, proxy.AcknowledgmentSequence, FastTcpFlags.Rst | FastTcpFlags.Ack, default, _profile.ServerWindow);
            proxy.Closed = true;
            SafeSend(reset);
        }
    }
    private static bool LooksLikeStreamCore(ReadOnlySpan<byte> payload)
    {
        return payload.Length >= FastTcpStreamCoreProbeBytes && payload[0] == (byte)'T' && payload[1] == (byte)'S' && payload[2] is 2 or 3;
    }

    private static int ClassifySession(ReadOnlySpan<byte> payload)
    {
        if (LooksLikeStreamCore(payload)) return 1;
        if (Datagram.FastTcpDatagramProtocol.HasMagic(payload)) return 2;
        return 0;
    }

    private const int FastTcpStreamCoreProbeBytes = 4;

    private void PromotePendingToSession(PendingEntry pending, FlowKey key, ParsedPacket packet, IPEndPoint remote, bool nativeDatagram = false)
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
                IsNativeDatagram = nativeDatagram,
            };
            _pending.Remove(key);
            _sessions[key] = entry;
        }
        HandleSessionPacket(entry, key, packet);
    }

    private void SendCoverResetOutsideLock(ParsedPacket packet, IPEndPoint remote, FlowKey key)
    {
        uint ack = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
        byte[] reset = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, 0, ack, FastTcpFlags.Rst | FastTcpFlags.Ack, default);
        SafeSend(reset);
    }

    private void ClosePendingWithFin(PendingEntry pending, FlowKey key, ParsedPacket packet, IPEndPoint remote)
    {
        lock (_gate) _pending.Remove(key);
        uint ack = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length + 1);
        byte[] fin = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, unchecked(pending.ServerIsn + 1), ack,
            FastTcpFlags.Fin | FastTcpFlags.Ack, default, _profile.ServerWindow);
        SafeSend(fin);
    }

    private void HandleCoverData(PendingEntry cover, FlowKey key, ParsedPacket packet, IPEndPoint remote)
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

    private void SendCoverReset(PendingEntry cover, FlowKey key, ParsedPacket packet, IPEndPoint remote)
    {
        bool wasPending;
        lock (_gate) wasPending = _pending.Remove(key);
        Interlocked.Increment(ref _coverProtocolResets);
        uint ack = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
        byte[] reset = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, unchecked(cover.ServerIsn + 1), ack,
            FastTcpFlags.Rst | FastTcpFlags.Ack, default);
        SafeSend(reset);
        _ = wasPending;
    }

    private void RespondCover(PendingEntry cover, FlowKey key, ParsedPacket packet, IPEndPoint remote,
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
            byte[] options = cover.Timestamps ? FastTcpAppearanceCodec.BuildTimestampOptions(unchecked(++sendTimestamp), cover.PeerTimestamp) : [];
            byte[] data = FastTcpAppearanceCodec.BuildData(LocalEndPointFor(key), remote, sequence, acknowledgment, part, _profile.ServerWindow, options: options);
            SafeSend(data);
            sequence = unchecked(sequence + (uint)part.Length);
        }
        byte[] finOptions = cover.Timestamps ? FastTcpAppearanceCodec.BuildTimestampOptions(unchecked(++sendTimestamp), cover.PeerTimestamp) : [];
        byte[] fin = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, sequence, acknowledgment,
            FastTcpFlags.Fin | FastTcpFlags.Ack, default, _profile.ServerWindow, finOptions);
        SafeSend(fin);
        Interlocked.Increment(ref _coverResponses);
    }

    private void SendResetForUnknown(ParsedPacket packet, FlowKey key, IPEndPoint remote)
    {
        Interlocked.Increment(ref _unknownResets);
        byte[] reset;
        if (packet.HasFlag(FastTcpFlags.Ack))
        {
            reset = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, packet.AcknowledgmentNumber, 0, FastTcpFlags.Rst, default);
        }
        else
        {
            uint acknowledgment = unchecked(packet.SequenceNumber + (uint)packet.Payload.Length);
            if (packet.HasFlag(FastTcpFlags.Syn)) acknowledgment = unchecked(acknowledgment + 1);
            if (packet.HasFlag(FastTcpFlags.Fin)) acknowledgment = unchecked(acknowledgment + 1);
            reset = FastTcpAppearanceCodec.BuildPacket(LocalEndPointFor(key), remote, 0, acknowledgment, FastTcpFlags.Rst | FastTcpFlags.Ack, default);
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
        try { SendControlPacket(packet); } catch (Exception) { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _accepted.Writer.TryComplete();
        while (_accepted.Reader.TryRead(out FastTcpAppearanceAcceptedClient? pending))
            try { await pending.Transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        List<FastTcpAppearanceSessionTransport> transports = [];
        List<CoverProxySession> proxies;
        lock (_gate)
        {
            foreach (SessionEntry entry in _sessions.Values) if (entry.Transport is not null) transports.Add(entry.Transport);
            proxies = [.. _proxies.Values];
            _proxies.Clear();
            _sessions.Clear();
            _pending.Clear();
        }
        foreach (CoverProxySession proxy in proxies) AbortCoverProxy(proxy);
        if (proxies.Count > 0)
        {
            Task proxyShutdown = Task.WhenAll(proxies.Select(proxy => proxy.RunTask));
            await Task.WhenAny(proxyShutdown, Task.Delay(TimeSpan.FromSeconds(2))).ConfigureAwait(false);
        }
        foreach (FastTcpAppearanceSessionTransport transport in transports)
            try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}
