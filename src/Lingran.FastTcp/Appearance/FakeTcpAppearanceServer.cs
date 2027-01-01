using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;
using Lingran.FastTcp;

namespace Lingran.FastTcp.Appearance;

public sealed class FakeTcpAppearanceServerOptions
{
    public IPEndPoint ListenEndPoint { get; init; } = null!;
    public byte[]? AdmissionKey { get; init; }
    /// <summary>When true (default) a SYN must carry a valid <see cref="FastTcpSynToken"/> option; otherwise it is a cover probe.</summary>
    public bool RequireAdmission { get; init; } = true;
    public bool EnableCover { get; init; } = true;
    public int TokenSlotSeconds { get; init; } = FastTcpSynToken.DefaultSlotSeconds;
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    public byte[] CoverBody { get; init; } = Encoding.UTF8.GetBytes("<!doctype html><html><head><title>Welcome</title></head><body><h1>Welcome</h1><p>This port is served by a standard TCP endpoint.</p></body></html>");
    public int MaxPendingSessions { get; init; } = 64;
    /// <summary>Optional opaque outer framing bytes prepended to each accepted session datagram payload.</summary>
    public int OuterFramingBytes { get; init; }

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
        if (OuterFramingBytes is < 0 or > 64) throw new ArgumentOutOfRangeException(nameof(OuterFramingBytes));
    }
}

public sealed record FakeTcpAppearanceAcceptedClient(
    FakeTcpAppearanceSessionTransport Transport, IPEndPoint LocalEndPoint, IPEndPoint RemoteEndPoint);

/// <summary>
/// Server-side pseudo-TCP appearance demultiplexer. It performs SYN/SYN-ACK appearance handshakes, SYN-token
/// admission classification and a bounded static HTTP cover response. It owns no StreamCore/TLS logic and performs no
/// TCP stream retransmission or congestion control. Each authenticated transport receives whole StreamCore datagrams.
/// </summary>
public sealed class FakeTcpAppearanceServer : IAsyncDisposable
{
    private readonly record struct FlowKey(ulong AddressHi, ulong AddressLo, ushort ClientPort, ushort ServerPort);
    private sealed class SessionEntry
    {
        public required uint ServerIsn;
        public required byte[] SynAck;
        public FakeTcpAppearanceSessionTransport? Transport;
    }
    private sealed class CoverEntry
    {
        public required uint ServerIsn;
        public required byte[] SynAck;
        public bool Responded;
    }

    private readonly FakeTcpAppearanceServerOptions _options;
    private readonly Action<byte[]>? _sendPacket;
    private readonly IFakeTcpPacketSink? _packetSink;
    private readonly byte[] _listenAddressBytes;
    private readonly object _gate = new();
    private readonly Dictionary<FlowKey, SessionEntry> _sessions = new();
    private readonly Dictionary<FlowKey, CoverEntry> _covers = new();
    private readonly Channel<FakeTcpAppearanceAcceptedClient> _accepted = Channel.CreateUnbounded<FakeTcpAppearanceAcceptedClient>();
    private readonly byte[] _coverResponse;
    private long _synReceived, _rejectedSyns, _acceptedSessions, _coverHandshakes, _coverResponses, _invalidPackets, _ignoredPackets, _dataPackets, _resets, _fins, _pendingLimitDrops;
    private int _disposed;
    private Func<FakeTcpAppearanceSessionTransport, ReadOnlyMemory<byte>, bool>? _dataPacketInterceptor;

    public FakeTcpAppearanceServer(FakeTcpAppearanceServerOptions options, Action<byte[]> sendPacket)
        : this(options, sendPacket, null)
    {
    }

    /// <summary>Creates a server whose accepted transports use pooled packet buffers and the inline span sink.</summary>
    public FakeTcpAppearanceServer(FakeTcpAppearanceServerOptions options, IFakeTcpPacketSink packetSink)
        : this(options, null, packetSink)
    {
    }

    private FakeTcpAppearanceServer(FakeTcpAppearanceServerOptions options, Action<byte[]>? sendPacket, IFakeTcpPacketSink? packetSink)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (sendPacket is null && packetSink is null) throw new ArgumentNullException(nameof(packetSink));
        options.Validate();
        _options = options;
        _sendPacket = sendPacket;
        _packetSink = packetSink;
        int addressLength = options.ListenEndPoint.Address.AddressFamily == AddressFamily.InterNetworkV6 ? 16 : 4;
        _listenAddressBytes = new byte[addressLength];
        if (!options.ListenEndPoint.Address.TryWriteBytes(_listenAddressBytes, out _))
            throw new ArgumentException("The appearance listen address could not be encoded.");
        _coverResponse = BuildCoverResponse(options.CoverBody);
    }

    public IPEndPoint ListenEndPoint => _options.ListenEndPoint;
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
    public int ActiveTransportCount { get { lock (_gate) return _sessions.Values.Count(item => item.Transport is not null); } }
    /// <summary>Optional StreamCore glue hook: invoked for every appearance data packet of an existing session before
    /// it enters the transport FIFO. Returning true consumes the packet (for example, to replay a lost handshake Accept).</summary>
    internal Func<FakeTcpAppearanceSessionTransport, ReadOnlyMemory<byte>, bool>? DataPacketInterceptor
    {
        get => Volatile.Read(ref _dataPacketInterceptor);
        set => Volatile.Write(ref _dataPacketInterceptor, value);
    }

    public async ValueTask<FakeTcpAppearanceAcceptedClient> AcceptAsync(CancellationToken cancellationToken = default)
        => await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);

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

    private void SendControlPacket(byte[] packet)
    {
        if (_sendPacket is not null) _sendPacket(packet);
        else _packetSink!.Send(packet);
    }

    public void ProcessIncomingPacket(ReadOnlyMemory<byte> raw, bool loopbackHint = false)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        if (!FastTcpPacketCodec.TryParseView(raw.Span, out FastTcpPacketCodec.FastTcpPacketView view, out _))
        {
            Interlocked.Increment(ref _invalidPackets);
            return;
        }
        if (!view.DestinationAddress.SequenceEqual(_listenAddressBytes) || view.DestinationPort != _options.ListenEndPoint.Port)
        {
            Interlocked.Increment(ref _ignoredPackets);
            return;
        }
        FastTcpFlags flags = view.Flags;
        FlowKey key = CreateFlowKey(view.SourceAddress, view.SourcePort, view.DestinationPort);
        if ((flags & FastTcpFlags.Syn) != 0 && (flags & FastTcpFlags.Ack) == 0)
        {
            var remote = new IPEndPoint(new IPAddress(view.SourceAddress), view.SourcePort);
            HandleSyn(view, remote, key);
            return;
        }
        if ((flags & FastTcpFlags.Rst) != 0)
        {
            Interlocked.Increment(ref _resets);
            FakeTcpAppearanceSessionTransport? aborted = null;
            lock (_gate)
            {
                if (_sessions.TryGetValue(key, out SessionEntry? existing)) { aborted = existing.Transport; existing.Transport = null; _sessions.Remove(key); }
                _covers.Remove(key);
            }
            aborted?.AbortFromPeer();
            return;
        }
        if ((flags & FastTcpFlags.Fin) != 0) Interlocked.Increment(ref _fins);
        if (!FakeTcpAppearanceCodec.IsAppearanceData(flags, view.PayloadLength)) return;
        Interlocked.Increment(ref _dataPackets);
        SessionEntry? session;
        CoverEntry? cover;
        lock (_gate)
        {
            _sessions.TryGetValue(key, out session);
            _covers.TryGetValue(key, out cover);
        }
        if (session is not null)
        {
            FakeTcpAppearanceSessionTransport? transport = session.Transport;
            IPEndPoint? remote = null;
            bool fresh = false;
            if (transport is null)
            {
                lock (_gate)
                {
                    if (session.Transport is null)
                    {
                        remote = new IPEndPoint(new IPAddress(view.SourceAddress), view.SourcePort);
                        var sessionOptions = new FakeTcpAppearanceSessionOptions
                        {
                            LocalEndPoint = _options.ListenEndPoint,
                            RemoteEndPoint = remote,
                            InitialSendSequence = unchecked(session.ServerIsn + 1),
                            InitialAcknowledgmentSequence = unchecked(view.SequenceNumber + 1),
                            OuterFramingBytes = _options.OuterFramingBytes,
                        };
                        transport = _packetSink is not null
                            ? new FakeTcpAppearanceSessionTransport(sessionOptions, _packetSink)
                            : new FakeTcpAppearanceSessionTransport(sessionOptions, _sendPacket!);
                        session.Transport = transport;
                        fresh = true;
                    }
                    else transport = session.Transport;
                }
            }
            if (transport is null) return;
            Func<FakeTcpAppearanceSessionTransport, ReadOnlyMemory<byte>, bool>? interceptor = DataPacketInterceptor;
            if (interceptor is not null && interceptor(transport, raw.Slice(view.PayloadOffset, view.PayloadLength))) return;
            transport.DeliverPayload(view.Payload, view.SequenceNumber);
            if (fresh)
            {
                Interlocked.Increment(ref _acceptedSessions);
                var accepted = new FakeTcpAppearanceAcceptedClient(transport, _options.ListenEndPoint, remote!);
                if (!_accepted.Writer.TryWrite(accepted)) transport.AbortFromPeer();
            }
            return;
        }
        if (cover is not null)
        {
            var remote = new IPEndPoint(new IPAddress(view.SourceAddress), view.SourcePort);
            HandleCoverData(cover, key, view, remote);
        }
    }

    private void HandleSyn(FastTcpPacketCodec.FastTcpPacketView packet, IPEndPoint remote, FlowKey key)
    {
        Interlocked.Increment(ref _synReceived);
        lock (_gate)
        {
            if (_sessions.TryGetValue(key, out SessionEntry? existing))
            {
                SafeSend(existing.SynAck);
                return;
            }
            if (_covers.TryGetValue(key, out CoverEntry? existingCover))
            {
                SafeSend(existingCover.SynAck);
                return;
            }
            if (_sessions.Count + _covers.Count >= _options.MaxPendingSessions)
            {
                Interlocked.Increment(ref _pendingLimitDrops);
                return;
            }
            bool valid = !_options.RequireAdmission || FastTcpSynToken.Verify(packet.Options, _options.AdmissionKey!,
                _options.TimeProvider.GetUtcNow(), _options.ListenEndPoint, remote, _options.TokenSlotSeconds);
            uint serverIsn = NextInitialSequence();
            byte[] synAck = FakeTcpAppearanceCodec.BuildPacket(_options.ListenEndPoint, remote, serverIsn,
                unchecked(packet.SequenceNumber + 1), FastTcpFlags.Syn | FastTcpFlags.Ack, default, FakeTcpAppearanceCodec.DefaultWindow,
                FakeTcpAppearanceCodec.BuildSynOptions());
            if (valid)
            {
                var entry = new SessionEntry { ServerIsn = serverIsn, SynAck = synAck };
                _sessions[key] = entry;
                SafeSend(synAck);
                return;
            }
            Interlocked.Increment(ref _rejectedSyns);
            if (!_options.EnableCover) return;
            _covers[key] = new CoverEntry { ServerIsn = serverIsn, SynAck = synAck };
            Interlocked.Increment(ref _coverHandshakes);
            SafeSend(synAck);
        }
    }

    private void HandleCoverData(CoverEntry cover, FlowKey key, FastTcpPacketCodec.FastTcpPacketView packet, IPEndPoint remote)
    {
        ReadOnlySpan<byte> payload = packet.Payload;
        bool looksHttp = payload.StartsWith("GET "u8) || payload.StartsWith("HEAD "u8) || payload.StartsWith("POST "u8);
        if (!looksHttp) return;
        bool respond;
        lock (_gate)
        {
            respond = !cover.Responded;
            if (respond) { cover.Responded = true; _covers.Remove(key); }
        }
        if (!respond) return;
        uint sequence = unchecked(cover.ServerIsn + 1);
        uint acknowledgment = unchecked(packet.SequenceNumber + (uint)payload.Length);
        const int chunk = 1400;
        for (int offset = 0; offset < _coverResponse.Length; offset += chunk)
        {
            ReadOnlySpan<byte> part = _coverResponse.AsSpan(offset, Math.Min(chunk, _coverResponse.Length - offset));
            byte[] data = FakeTcpAppearanceCodec.BuildData(_options.ListenEndPoint, remote, sequence, acknowledgment, part);
            SafeSend(data);
            sequence = unchecked(sequence + (uint)part.Length);
        }
        byte[] fin = FakeTcpAppearanceCodec.BuildPacket(_options.ListenEndPoint, remote, sequence, acknowledgment,
            FastTcpFlags.Fin | FastTcpFlags.Ack, default);
        SafeSend(fin);
        Interlocked.Increment(ref _coverResponses);
    }

    private static byte[] BuildCoverResponse(byte[] body)
    {
        byte[] header = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nServer: lingran-cover\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\r\nConnection: close\r\n\r\n");
        byte[] response = new byte[header.Length + body.Length];
        header.CopyTo(response, 0);
        body.CopyTo(response, header.Length);
        return response;
    }

    private static uint NextInitialSequence()
    {
        Span<byte> bytes = stackalloc byte[4];
        RandomNumberGenerator.Fill(bytes);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    private void SafeSend(byte[] packet)
    {
        try { SendControlPacket(packet); } catch (Exception) { }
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
            _covers.Clear();
        }
        foreach (FakeTcpAppearanceSessionTransport transport in transports)
            try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}
