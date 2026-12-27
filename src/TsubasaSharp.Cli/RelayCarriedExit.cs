using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Obfs;
using TsubasaSharp.Streams;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// Final CapCarry relay listener. Outer sessions authenticate with the chain password and offer CapCarry;
/// their bare channel STREAM packets (or big-endian u16 channel + inner wire DATA packets) each feed a
/// virtual latest-transport path for a separate inner server authenticated with the ordinary user PSK.
/// The inner server is the same RelayTransportHost used by an ordinary exit, so its proxy targets, public
/// 0x2C8199 inner capabilities and public stream/datagram behavior are unchanged.
/// </summary>
internal sealed class RelayCarriedExit : IAsyncDisposable
{
    private sealed class OuterPort : IAsyncDisposable
    {
        public required IPEndPoint Listen { get; init; }
        public required UdpTransportServer Server { get; init; }
        public required RelayUdpFront Front { get; init; }
        public ValueTask DisposeAsync() => Server.DisposeAsync();
    }

    private readonly record struct ChannelKey(OuterPort Port, uint SessionId, uint Channel);
    private readonly UdpTransportServer _innerServer;
    private readonly RelayTransportHost _innerHost;
    private readonly List<OuterPort> _ports = new();
    private readonly Dictionary<ChannelKey, CarriedChannelCarrier> _channels = new();
    private readonly Dictionary<ChannelKey, Task> _accepting = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly ObfsCodec _ownedObfs;
    private readonly bool _ownsObfs;
    private readonly int _maxPeers;
    private readonly object _gate = new();
    private int _disposed;
    private int _started;
    private int _channelCount;
    private const int MaxChannels = 4096;

    public IReadOnlyList<IPEndPoint> LocalEndPoints => _ports.Select(p => p.Front.LocalEndPoint).ToArray();
    internal int ActiveChannelCount => Volatile.Read(ref _channelCount);
    internal UdpTransportServer InnerServer => _innerServer;
    internal RelayTransportHost InnerHost => _innerHost;

    public RelayCarriedExit(IReadOnlyList<IPEndPoint> listenAddresses, ReadOnlyMemory<byte> innerPsk, ReadOnlyMemory<byte> carryPsk,
        int maxPeers = 1, PeerTaskTracker? tasks = null, TimeProvider? timeProvider = null, ObfsCodec? obfs = null, TuningOptions? tuning = null)
    {
        ArgumentNullException.ThrowIfNull(listenAddresses);
        if (listenAddresses.Count == 0) throw new ArgumentException("at least one carry listener endpoint is required", nameof(listenAddresses));
        if (listenAddresses.Count > 1024) throw new ArgumentOutOfRangeException(nameof(listenAddresses), "too many carry listen endpoints");
        if (innerPsk.Length != 32) throw new ArgumentException("inner PSK must be exactly 32 bytes", nameof(innerPsk));
        if (carryPsk.Length != 32) throw new ArgumentException("carry PSK must be exactly 32 bytes", nameof(carryPsk));
        if (innerPsk.Span.SequenceEqual(carryPsk.Span))
            throw new ArgumentException("the carry password must differ from the server's ordinary session password", nameof(carryPsk));
        if (maxPeers < 1) throw new ArgumentOutOfRangeException(nameof(maxPeers));
        var seenPorts = new HashSet<(System.Net.Sockets.AddressFamily, IPAddress, int)>();
        foreach (IPEndPoint endpoint in listenAddresses)
        {
            ArgumentNullException.ThrowIfNull(endpoint);
            if (endpoint.Port is < 1 or > 65535) throw new ArgumentException("carry listen port must be 1..65535", nameof(listenAddresses));
            if (endpoint.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6))
                throw new ArgumentException("carry listen endpoint must be IPv4 or IPv6", nameof(listenAddresses));
            if (!seenPorts.Add((endpoint.AddressFamily, endpoint.Address, endpoint.Port)))
                throw new ArgumentException("duplicate carry listen endpoint", nameof(listenAddresses));
        }
        _maxPeers = maxPeers;
        _ownsObfs = obfs is null;
        _ownedObfs = obfs ?? new ObfsCodec(carryPsk.Span);
        TimeProvider clock = timeProvider ?? TimeProvider.System;
        innerPsk.CopyTo(_innerPsk); carryPsk.CopyTo(_carryPsk);
        var innerOptions = new TransportOptions
        {
            Psk = _innerPsk,
            UdpListenerEnabled = false,
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            FecEnabled = false,
            ReorderEnabled = false,
            MaxSessions = maxPeers,
            RequireDeclaredSource = false,
        };
        _innerServer = new UdpTransportServer(innerOptions);
        _innerHost = new RelayTransportHost(_innerServer, tasks, onSessionClosed: null, timeProvider: clock, tuning: tuning);
        try
        {
            foreach (IPEndPoint endpoint in listenAddresses)
            {
                var outerOptions = new TransportOptions
                {
                    Psk = _carryPsk,
                    UdpListenerEnabled = false,
                    StreamLaneEnabled = false,
                    StreamDatagramEnabled = false,
                    StreamCap310Enabled = false,
                    CapCarryEnabled = true,
                    CarryStreamClassifier = (_, _) => true,
                    FecEnabled = false,
                    ReorderEnabled = false,
                    KeepaliveInterval = TimeSpan.FromSeconds(15),
                    MaxSessions = maxPeers,
                    RequireDeclaredSource = false,
                };
                var server = new UdpTransportServer(outerOptions);
                RelayUdpFront front;
                try { front = new RelayUdpFront(endpoint, server, _ownedObfs, _carryPsk, null, null, clock, 0, null); }
                catch { _ = server.DisposeAsync(); throw; }
                var port = new OuterPort { Listen = endpoint, Server = server, Front = front };
                _ports.Add(port);
                server.SessionClosed += ended => OnOuterSessionClosed(port, ended);
                server.SessionOpened += info => Log($"carry outer session {info.SessionId:x8} opened peer={info.RemoteEndPoint} established={info.IsEstablished} caps=0x{info.NegotiatedCapabilities:x}");
                server.SessionUpdated += info => { if (info.IsEstablished) Log($"carry outer session {info.SessionId:x8} established peer={info.RemoteEndPoint} caps=0x{info.NegotiatedCapabilities:x}"); };
                server.SessionClosed += ended => Log($"carry outer session {ended.SessionId:x8} closed: {ended.Reason}");
                server.CarryStreamPacketReceived += packet => OnOuterCarryStream(port, packet);
                server.PayloadReceived += packet => OnOuterPayload(port, packet);
            }
        }
        catch
        {
            DisposeSync();
            throw;
        }
    }

    private readonly byte[] _innerPsk = new byte[32];
    private readonly byte[] _carryPsk = new byte[32];

    public async Task StartAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("carry listener already started");
        try
        {
            await _innerServer.StartAsync(ct).ConfigureAwait(false);
            await _innerHost.StartAsync(ct).ConfigureAwait(false);
            foreach (OuterPort port in _ports)
            {
                await port.Server.StartAsync(ct).ConfigureAwait(false);
                port.Front.Start(ct);
            }
        }
        catch
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private void OnOuterSessionClosed(OuterPort port, SessionEnded ended)
    {
        List<CarriedChannelCarrier> removed = new();
        lock (_gate)
        {
            foreach (ChannelKey key in _channels.Keys.Where(k => ReferenceEquals(k.Port, port) && k.SessionId == ended.SessionId).ToArray())
            {
                if (_channels.Remove(key, out CarriedChannelCarrier? carrier)) removed.Add(carrier);
                _accepting.Remove(key);
            }
        }
        foreach (CarriedChannelCarrier carrier in removed) carrier.Close(null);
    }

    private void OnOuterCarryStream(OuterPort port, ServerCarryStreamPacket packet)
        => RouteCarried(port, packet.SessionId, packet.PathId, packet.Channel, packet.Payload);

    private void OnOuterPayload(OuterPort port, ServerPayload packet)
    {
        if (packet.Payload.Length < 2) return;
        uint channel = BinaryPrimitives.ReadUInt16BigEndian(packet.Payload.AsSpan(0, 2));
        if (channel == 0) return;
        RouteCarried(port, packet.SessionId, packet.PathId, channel, packet.Payload.AsSpan(2).ToArray());
    }

    private void RouteCarried(OuterPort port, uint outerSessionId, byte pathId, uint channel, byte[] payload)
    {
        if (channel is 0 or > ushort.MaxValue || Volatile.Read(ref _disposed) != 0) return;
        var key = new ChannelKey(port, outerSessionId, channel);
        CarriedChannelCarrier? carrier;
        lock (_gate)
        {
            if (!_channels.TryGetValue(key, out carrier))
            {
                if (_channels.Count >= MaxChannels) return;
                if (!port.Server.IsSessionEstablished(outerSessionId)) return;
                var localKey = key;
                carrier = new CarriedChannelCarrier("carried-" + outerSessionId.ToString("x8") + "-" + channel,
                    channel, (wire, token) => SendInnerReplyAsync(port, outerSessionId, channel, wire, token),
                    _ => OnInnerChannelClosed(localKey));
                _channels.Add(key, carrier);
                Interlocked.Increment(ref _channelCount);
                _accepting[key] = Task.Run(() => AcceptInnerChannelAsync(localKey, carrier));
            }
        }
        carrier.Inject(payload, pathId);
    }

    private void OnInnerChannelClosed(ChannelKey key)
    {
        lock (_gate)
        {
            if (_channels.Remove(key)) Interlocked.Decrement(ref _channelCount);
            _accepting.Remove(key);
        }
    }

    private async Task AcceptInnerChannelAsync(ChannelKey key, CarriedChannelCarrier carrier)
    {
        try
        {
            await _innerServer.AcceptCarrierAsync(carrier, TransportCarrierKind.Other, _stop.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException or OperationCanceledException)
        {
            Log("carry channel accept failed: " + ex.Message);
            carrier.Close(ex);
            OnInnerChannelClosed(key);
        }
    }

    private async Task SendInnerReplyAsync(OuterPort port, uint outerSessionId, uint channel, byte[] wire, CancellationToken ct)
    {
        byte preferred = 0;
        IReadOnlyList<byte> active = port.Server.GetActivePaths(outerSessionId);
        if (active.Count == 0) throw new IOException("carry outer session has no active paths");
        bool found = false;
        foreach (byte path in active) if (path == 0) { found = true; break; }
        if (!found) preferred = active[0];
        if (port.Server.SupportsCapCarry(outerSessionId))
        {
            await port.Server.SendCarryStreamPacketAsync(outerSessionId, channel, wire, preferred, ct).ConfigureAwait(false);
            return;
        }
        byte[] framed = new byte[2 + wire.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)channel);
        wire.AsSpan().CopyTo(framed.AsSpan(2));
        await port.Server.SendPayloadAsync(outerSessionId, framed, preferred, ct).ConfigureAwait(false);
    }

    private static void Log(string message) => CliLog.Info("relay", message);

    private void DisposeSync()
    {
        try { DisposeAsync().AsTask().GetAwaiter().GetResult(); } catch { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _stop.Cancel();
        CarriedChannelCarrier[] carriers;
        Task[] accepting;
        lock (_gate)
        {
            carriers = _channels.Values.ToArray();
            _channels.Clear();
            _channelCount = 0;
            accepting = _accepting.Values.ToArray();
            _accepting.Clear();
        }
        foreach (CarriedChannelCarrier carrier in carriers) carrier.Close(null);
        try { await Task.WhenAll(accepting).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch { }
        foreach (OuterPort port in _ports)
        {
            try { await port.Server.DisposeAsync().ConfigureAwait(false); } catch { }
            try { await port.Front.DisposeAsync().ConfigureAwait(false); } catch { }
        }
        try { await _innerHost.DisposeAsync().ConfigureAwait(false); } catch { }
        try { await _innerServer.DisposeAsync().ConfigureAwait(false); } catch { }
        if (_ownsObfs) { /* codec has no disposal contract */ }
        Array.Clear(_innerPsk); Array.Clear(_carryPsk);
        _stop.Dispose();
    }
}
