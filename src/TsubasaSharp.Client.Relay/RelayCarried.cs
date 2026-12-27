using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.Carrier;
using TsubasaSharp.Crypto;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Client.Relay;

/// <summary>One channel packet received on a CapCarry outer hop. Bare is true for a classed STREAM token, false for a prefixed DATA payload.</summary>
public sealed record CarriedChannelPacket(byte PathId, uint Channel, byte[] Payload, bool Bare);

/// <summary>
/// Latest-only outer session carrying other sessions as channels. This is the wire of a chain hop:
/// classed STREAM packets use the channel as an outer token, while prefixed DATA payloads begin with
/// the big-endian u16 channel. No legacy protocol or session is used. CapCarry is offered here only
/// for a middle's onward hop or an explicit carried client; ordinary relay exits use the public stream profile.
/// </summary>
internal sealed class RelayCarriedLink : IAsyncDisposable
{
    private readonly UdpTransportClient _transport;
    private readonly object _gate = new();
    private int _disposed;
    private int _roundRobin;

    private RelayCarriedLink(UdpTransportClient transport) => _transport = transport;

    public event Action<CarriedChannelPacket>? ChannelReceived;
    /// <summary>Raised once when the outer transport ends or its last active path closes.</summary>
    public event Action<Exception?>? Closed;
    /// <summary>True while the outer transport is established and has not completed.</summary>
    public bool IsAlive => Volatile.Read(ref _disposed) == 0 && _transport.IsEstablished && !_transport.Completion.IsCompleted;
    public uint SessionId => _transport.SessionId;
    public ulong NegotiatedCapabilities => _transport.NegotiatedCapabilities;
    public bool SupportsCapCarry => _transport.SupportsCapCarry;
    public IReadOnlyList<byte> ActivePaths => _transport.GetActivePaths();

    public static async Task<RelayCarriedLink> ConnectAsync(IPEndPoint server, ReadOnlyMemory<byte> psk, ObfsCodec? obfs,
        TimeProvider? timeProvider, TimeSpan handshakeTimeout, CarrierSelectionMode carrier, int paths, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(server);
        if (server.Port is < 1 or > 65535) throw new ArgumentException("relay endpoint port must be 1..65535", nameof(server));
        if (psk.Length != 32) throw new ArgumentException("PSK must be exactly 32 bytes", nameof(psk));
        if (paths is < 1 or > 16) throw new ArgumentOutOfRangeException(nameof(paths), "Paths must be between 1 and 16.");
        if (carrier == CarrierSelectionMode.FakeTcp)
            throw new NotSupportedException("Carried relay sessions currently use plain or obfuscated UDP outer hops; fake-TCP outer hops are not wired.");
        if (handshakeTimeout != Timeout.InfiniteTimeSpan && handshakeTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(handshakeTimeout));
        TimeSpan timeout = handshakeTimeout == Timeout.InfiniteTimeSpan ? TimeSpan.FromDays(45) : handshakeTimeout;
        var options = new TransportOptions
        {
            Psk = psk.ToArray(),
            StreamLaneEnabled = false,
            StreamDatagramEnabled = false,
            StreamCap310Enabled = false,
            CapCarryEnabled = true,
            CarryStreamClassifier = (_, _) => true,
            FecEnabled = false,
            ReorderEnabled = false,
            ConnectTimeout = timeout,
            KeepaliveInterval = TimeSpan.FromSeconds(15),
        };
        UdpTransportClient transport;
        if (obfs is not null)
        {
            var socket = new RelayUdpSocketCarrier("udp-obfs-carry", server.Address.AddressFamily, server);
            var wrapped = new ObfsDatagramCarrier(socket, obfs);
            try { transport = new UdpTransportClient(wrapped, server, options, TransportCarrierKind.Udp); }
            catch { await wrapped.DisposeAsync().ConfigureAwait(false); throw; }
        }
        else transport = new UdpTransportClient(server, options);
        try
        {
            await transport.StartAsync(ct).ConfigureAwait(false);
            ulong negotiated = transport.NegotiatedCapabilities;
            ulong required = ProtocolV2.CapPq | ProtocolV2.Cap312;
            if ((negotiated & required) != required)
                throw new InvalidOperationException($"carried outer session did not negotiate mandatory CapPq and Cap312 (negotiated=0x{negotiated:x})");
            for (byte path = 1; path < paths; path++)
            {
                ct.ThrowIfCancellationRequested();
                if (obfs is not null)
                {
                    var socket = new RelayUdpSocketCarrier("udp-obfs-carry", server.Address.AddressFamily, server);
                    var extra = new ObfsDatagramCarrier(socket, obfs);
                    try { await transport.AddCarrierAsync(extra, TransportCarrierKind.Udp, ct).ConfigureAwait(false); }
                    catch { await extra.DisposeAsync().ConfigureAwait(false); throw; }
                }
                else await transport.AddUdpPathAsync(ct).ConfigureAwait(false);
            }
            var link = new RelayCarriedLink(transport);
            transport.CarryStreamPacketReceived += packet =>
                link.ChannelReceived?.Invoke(new CarriedChannelPacket(packet.PathId, packet.Channel, packet.Payload, true));
            transport.PayloadReceived += packet => link.OnPayload(packet);
            transport.PathClosed += (_, error) =>
            {
                if (transport.GetActivePaths().Count == 0) link.Closed?.Invoke(error);
            };
            _ = ObserveCompletionAsync(link, transport);
            return link;
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task ObserveCompletionAsync(RelayCarriedLink link, UdpTransportClient transport)
    {
        Exception? error = null;
        try { await transport.Completion.ConfigureAwait(false); }
        catch (Exception ex) { error = ex; }
        link.Closed?.Invoke(error);
    }

    private void OnPayload(TransportPayload packet)
    {
        if (packet.Payload.Length < 2) return;
        uint channel = BinaryPrimitives.ReadUInt16BigEndian(packet.Payload.AsSpan(0, 2));
        if (channel == 0) return;
        byte[] payload = packet.Payload.AsSpan(2).ToArray();
        ChannelReceived?.Invoke(new CarriedChannelPacket(packet.PathId, channel, payload, false));
    }

    private byte ResolvePath(byte preferred)
    {
        IReadOnlyList<byte> active = _transport.GetActivePaths();
        if (active.Count == 0) throw new InvalidOperationException("carried outer session has no active paths");
        bool hasPrimary = false;
        foreach (byte path in active)
        {
            if (path == preferred) return preferred;
            if (path == 0) hasPrimary = true;
        }
        if (preferred == 0 || (preferred < 16 && hasPrimary)) return 0;
        return active[0];
    }

    private byte NextPath()
    {
        IReadOnlyList<byte> active = _transport.GetActivePaths();
        if (active.Count == 0) throw new InvalidOperationException("carried outer session has no active paths");
        int next = Interlocked.Increment(ref _roundRobin) & 0x7fffffff;
        return active[next % active.Count];
    }

    /// <summary>Sends a channel packet bare when CapCarry was negotiated, otherwise in a prefixed DATA payload.</summary>
    public Task SendAsync(uint channel, ReadOnlyMemory<byte> payload, byte path, bool bare, CancellationToken ct = default)
    {
        if (channel is 0 or > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(channel), "carried channels are 1..65535");
        if (bare && _transport.SupportsCapCarry)
            return _transport.SendCarryStreamPacketAsync(channel, payload, ResolvePath(path), ct);
        byte[] framed = new byte[2 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)channel);
        payload.Span.CopyTo(framed.AsSpan(2));
        return _transport.SendPayloadAsync(framed, ResolvePath(path), ct);
    }

    /// <summary>Sends one channel packet using the link's next active outer path. Used by an inner virtual carrier.</summary>
    public Task SendNextPathAsync(uint channel, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        if (channel is 0 or > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(channel));
        byte path = NextPath();
        if (_transport.SupportsCapCarry)
            return _transport.SendCarryStreamPacketAsync(channel, payload, path, ct);
        byte[] framed = new byte[2 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)channel);
        payload.Span.CopyTo(framed.AsSpan(2));
        return _transport.SendPayloadAsync(framed, path, ct);
    }

    /// <summary>Forwards one already prefixed or opaque DATA payload unchanged.</summary>
    public Task SendPayloadAsync(ReadOnlyMemory<byte> payload, byte path, CancellationToken ct = default)
        => _transport.SendPayloadAsync(payload, ResolvePath(path), ct);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        return _transport.DisposeAsync();
    }
}

/// <summary>A virtual latest-transport path for one carried channel. It delivers raw channel payloads to the inner session and seals every inner wire packet back into the same outer channel.</summary>
public sealed class CarriedChannelCarrier : ITransportDatagramCarrier
{
    private readonly object _gate = new();
    private readonly Queue<byte[]> _pending = new();
    private readonly Func<byte[], CancellationToken, Task> _send;
    private readonly Action<CarriedChannelCarrier>? _closed;
    private Action<ReadOnlyMemory<byte>>? _received;
    private Action<Exception?>? _closedEvent;
    private bool _open = true;
    private int _disposed;
    private byte _lastPath;

    public string Name { get; }
    public uint Channel { get; }
    public bool IsOpen { get { lock (_gate) return _open; } }
    public byte LastPath { get { lock (_gate) return _lastPath; } }

    public CarriedChannelCarrier(string name, uint channel, Func<byte[], CancellationToken, Task> send, Action<CarriedChannelCarrier>? closed = null)
    {
        Name = name;
        Channel = channel;
        _send = send;
        _closed = closed;
    }

    public event Action<ReadOnlyMemory<byte>>? DatagramReceived
    {
        add
        {
            if (value is null) return;
            byte[][] flush;
            lock (_gate)
            {
                _received += value;
                flush = _pending.ToArray();
                _pending.Clear();
            }
            foreach (byte[] datagram in flush) value(datagram);
        }
        remove { lock (_gate) _received -= value; }
    }

    public event Action<Exception?>? Closed
    {
        add { lock (_gate) _closedEvent += value; }
        remove { lock (_gate) _closedEvent -= value; }
    }

    public void Inject(byte[] payload, byte path)
    {
        Action<ReadOnlyMemory<byte>>? handler;
        lock (_gate)
        {
            if (!_open) return;
            _lastPath = path;
            handler = _received;
            if (handler is null)
            {
                if (_pending.Count >= 1024) return;
                _pending.Enqueue(payload);
                return;
            }
        }
        handler(payload);
    }

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        if (!IsOpen) throw new ObjectDisposedException(Name);
        cancellationToken.ThrowIfCancellationRequested();
        return new ValueTask(_send(wire.ToArray(), cancellationToken));
    }

    public void Close(Exception? error)
    {
        Action<Exception?>? closedHandler;
        lock (_gate)
        {
            if (!_open) return;
            _open = false;
            _pending.Clear();
            _received = null;
            closedHandler = _closedEvent;
            _closedEvent = null;
        }
        _closed?.Invoke(this);
        closedHandler?.Invoke(error);
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0) Close(null);
        return ValueTask.CompletedTask;
    }
}

/// <summary>Client side carried transport: an inner public session rides in channel 1 of an explicit CapCarry outer hop.</summary>
public sealed class RelayCarriedTransport : IAsyncDisposable
{
    public const int InnerMaxWireDatagram = 1378;
    private readonly RelayCarriedLink _link;
    private readonly CarriedChannelCarrier _carrier;
    private readonly UdpTransportClient _inner;
    private int _disposed;

    private RelayCarriedTransport(RelayCarriedLink link, CarriedChannelCarrier carrier, UdpTransportClient inner)
    {
        _link = link;
        _carrier = carrier;
        _inner = inner;
    }

    public UdpTransportClient Inner => _inner;
    public ulong OuterNegotiatedCapabilities => _link.NegotiatedCapabilities;
    /// <summary>Active outer channel paths; a raw-IP tunnel passes its --paths count here at connection time.</summary>
    public IReadOnlyList<byte> ActiveOuterPaths => _link.ActivePaths;

    public static async Task<RelayCarriedTransport> ConnectAsync(IPEndPoint via, ReadOnlyMemory<byte> viaPsk, ReadOnlyMemory<byte> innerPsk,
        ObfsCodec? outerObfs, RelayStreamClientOptions options, CancellationToken ct)
    {
        if (options.LookName is not null)
            throw new NotSupportedException("Look is not wired on the outer hop of a carried session; use plain or obfuscated UDP for --via.");
        if (options.Carrier == CarrierSelectionMode.FakeTcp)
            throw new NotSupportedException("Fake-TCP is not wired on the outer hop of a carried session; use UDP for --via.");
        if (options.EnableHopMetrics)
            throw new NotSupportedException("CapHops reports are not wired on the outer hop of a carried session.");
        if (via.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("via endpoint must be IPv4 or IPv6", nameof(via));
        (RelayCarriedLink link, CarriedChannelCarrier carrier) = await ConnectChannelAsync(via, viaPsk, outerObfs,
            options.TimeProvider, options.HandshakeTimeout, options.Carrier, options.Paths, ct).ConfigureAwait(false);
        UdpTransportClient? inner = null;
        try
        {
            TimeSpan timeout = options.HandshakeTimeout == Timeout.InfiniteTimeSpan ? TimeSpan.FromDays(45) : options.HandshakeTimeout;
            var innerOptions = new TransportOptions
            {
                Psk = innerPsk.ToArray(),
                StreamLaneEnabled = true,
                StreamDatagramEnabled = true,
                StreamCap310Enabled = true,
                FecEnabled = false,
                ReorderEnabled = false,
                ConnectTimeout = timeout,
                KeepaliveInterval = TimeSpan.FromSeconds(15),
                MaxWireDatagram = InnerMaxWireDatagram,
                InnerMtu = 1300,
                CongestionControlEnabled = options.CongestionControlEnabled,
            };
            inner = new UdpTransportClient(carrier, via, innerOptions, TransportCarrierKind.Other);
            // RelayStreamClient owns StartAsync for the inner sessions; UdpTransportClient rejects a second start.
            return new RelayCarriedTransport(link, carrier, inner);
        }
        catch
        {
            if (inner is not null) await inner.DisposeAsync().ConfigureAwait(false);
            await carrier.DisposeAsync().ConfigureAwait(false);
            await link.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Opens a channel-1 carrier for a raw-IP TransportOptions configuration. The caller owns StartAsync
    /// and must dispose the returned owner. Wire sizing is bounded to the carried channel's 1378-byte
    /// inner datagram ceiling; all other supplied transport policy (prefixes, FEC, reorder, queue) is kept.
    /// </summary>
    public static async Task<RelayCarriedTransport> ConnectRawIpAsync(IPEndPoint via, ReadOnlyMemory<byte> viaPsk, ObfsCodec? outerObfs,
        TransportOptions innerOptions, int paths, TimeSpan handshakeTimeout, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(via);
        ArgumentNullException.ThrowIfNull(innerOptions);
        if (viaPsk.Length != 32) throw new ArgumentException("via PSK must be exactly 32 bytes", nameof(viaPsk));
        if (innerOptions.Psk.Length != 32) throw new ArgumentException("inner PSK must be exactly 32 bytes", nameof(innerOptions));
        if (paths is < 1 or > 16) throw new ArgumentOutOfRangeException(nameof(paths), "Paths must be between 1 and 16.");
        if (handshakeTimeout != Timeout.InfiniteTimeSpan && handshakeTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(handshakeTimeout));
        if (innerOptions.PathMtuWindowHigh is { } high && high >= InnerMaxWireDatagram)
            throw new ArgumentException($"a raw-IP carried via session needs its PMTU window ceiling below {InnerMaxWireDatagram}; choose a lower wire window or clear it", nameof(innerOptions));
        TransportOptions bounded = innerOptions with
        {
            MaxWireDatagram = Math.Min(innerOptions.MaxWireDatagram, InnerMaxWireDatagram),
            InnerMtu = Math.Min(innerOptions.InnerMtu, 1300),
        };
        (RelayCarriedLink link, CarriedChannelCarrier carrier) = await ConnectChannelAsync(via, viaPsk, outerObfs,
            TimeProvider.System, handshakeTimeout, CarrierSelectionMode.Udp, paths, ct).ConfigureAwait(false);
        UdpTransportClient? inner = null;
        try
        {
            inner = new UdpTransportClient(carrier, via, bounded, TransportCarrierKind.Other);
            return new RelayCarriedTransport(link, carrier, inner);
        }
        catch
        {
            if (inner is not null) await inner.DisposeAsync().ConfigureAwait(false);
            await carrier.DisposeAsync().ConfigureAwait(false);
            await link.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<(RelayCarriedLink Link, CarriedChannelCarrier Carrier)> ConnectChannelAsync(IPEndPoint via,
        ReadOnlyMemory<byte> viaPsk, ObfsCodec? outerObfs, TimeProvider timeProvider, TimeSpan handshakeTimeout,
        CarrierSelectionMode carrierMode, int paths, CancellationToken ct)
    {
        RelayCarriedLink link = await RelayCarriedLink.ConnectAsync(via, viaPsk, outerObfs, timeProvider,
            handshakeTimeout, carrierMode, paths, ct).ConfigureAwait(false);
        CarriedChannelCarrier? carrier = null;
        try
        {
            if (!link.SupportsCapCarry)
                throw new InvalidOperationException("the first relay did not negotiate CapCarry on the outer session; a carried session cannot start");
            carrier = new CarriedChannelCarrier("carried-channel-1", 1,
                (wire, token) => link.SendNextPathAsync(1, wire, token));
            CarriedChannelCarrier owned = carrier;
            link.ChannelReceived += packet =>
            {
                if (packet.Channel == 1) owned.Inject(packet.Payload, packet.PathId);
            };
            link.Closed += error => owned.Close(error);
            return (link, owned);
        }
        catch
        {
            if (carrier is not null) await carrier.DisposeAsync().ConfigureAwait(false);
            await link.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _inner.DisposeAsync().ConfigureAwait(false); } catch { }
        await _carrier.DisposeAsync().ConfigureAwait(false);
        await _link.DisposeAsync().ConfigureAwait(false);
    }
}
