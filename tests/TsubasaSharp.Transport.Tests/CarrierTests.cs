using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

/// <summary>In-memory bidirectional carrier used to exercise explicit-primary construction without opening a socket.</summary>
internal sealed class MemoryCarrier : ITransportDatagramCarrier, ITransportCarrierInfo, IStreamDatagramCarrier
{
    private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
    private readonly object _gate = new();
    private Action<ReadOnlyMemory<byte>>? _handler;
    private MemoryCarrier? _peer;
    private bool _open = true;
    private bool _closedDelivered;
    private bool _pumpStarted;

    public MemoryCarrier(string name, IPEndPoint local, IPEndPoint remote, TransportCarrierKind kind)
    {
        Name = name; LocalEndPoint = local; RemoteEndPoint = remote; Kind = kind;
    }

    public string Name { get; }
    public bool IsOpen { get { lock (_gate) return _open; } }
    public IPEndPoint LocalEndPoint { get; }
    public IPEndPoint? RemoteEndPoint { get; }
    public TransportCarrierKind Kind { get; }
    /// <summary>When set, datagrams are silently discarded while the carrier still looks open.</summary>
    internal volatile bool Blackhole = false;
    /// <summary>Number of following outbound sends to discard, to model a lost answer on a persistent carrier.</summary>
    internal int DropOutbound;
    internal bool DeliverBufferedOnSubscribe { get; set; }
    internal readonly ConcurrentQueue<int> PreparedStreamLengths = new();
    internal void Connect(MemoryCarrier peer) => _peer = peer;

    public event Action<ReadOnlyMemory<byte>>? DatagramReceived
    {
        add
        {
            lock (_gate) _handler += value;
            if (DeliverBufferedOnSubscribe)
            {
                while (_incoming.Reader.TryRead(out byte[]? data))
                {
                    Action<ReadOnlyMemory<byte>>? handler;
                    lock (_gate) { if (!_open) return; handler = _handler; }
                    if (handler == null) continue;
                    try { handler(data); }
                    catch (Exception ex) { Close(ex); return; }
                }
            }
            StartPump();
        }
        remove { lock (_gate) _handler -= value; }
    }

    public event Action<Exception?>? Closed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        MemoryCarrier peer = _peer ?? throw new InvalidOperationException("memory carrier is not connected");
        if (!IsOpen) throw new ObjectDisposedException(Name);
        if (!peer.IsOpen) throw new IOException("peer memory carrier is closed");
        if (Blackhole) return ValueTask.CompletedTask;
        if (Volatile.Read(ref DropOutbound) > 0 && Interlocked.Decrement(ref DropOutbound) >= 0) return ValueTask.CompletedTask;
        peer._incoming.Writer.TryWrite(wire.ToArray());
        return ValueTask.CompletedTask;
    }

    public bool TryPrepareStream(byte[] wire, out byte[] datagram)
    {
        datagram = wire;
        if (!IsOpen) return false;
        PreparedStreamLengths.Enqueue(wire.Length);
        return true;
    }

    public void SendPrepared(byte[] datagram)
    {
        MemoryCarrier? peer = _peer;
        if (peer is null || !IsOpen || !peer.IsOpen) return;
        if (Blackhole) return;
        if (Volatile.Read(ref DropOutbound) > 0 && Interlocked.Decrement(ref DropOutbound) >= 0) return;
        peer._incoming.Writer.TryWrite(datagram);
    }

    private void StartPump()
    {
        lock (_gate)
        {
            if (_pumpStarted) return;
            _pumpStarted = true;
        }
        _ = Task.Run(PumpAsync);
    }

    private async Task PumpAsync()
    {
        try
        {
            while (await _incoming.Reader.WaitToReadAsync().ConfigureAwait(false))
            {
                while (_incoming.Reader.TryRead(out byte[]? data))
                {
                    Action<ReadOnlyMemory<byte>>? handler;
                    lock (_gate) { if (!_open) return; handler = _handler; }
                    if (handler == null) continue;
                    try { handler(data); }
                    catch (Exception ex) { Close(ex); return; }
                }
            }
        }
        catch (Exception ex) { Close(ex); }
    }

    internal void Close(Exception? error = null)
    {
        bool fire;
        lock (_gate)
        {
            if (!_open) return;
            _open = false;
            fire = !_closedDelivered;
            _closedDelivered = true;
        }
        _incoming.Writer.TryComplete();
        if (fire) Closed?.Invoke(error);
    }

    public ValueTask DisposeAsync()
    {
        Close();
        return ValueTask.CompletedTask;
    }

    public static (MemoryCarrier Client, MemoryCarrier Server) CreatePair(TransportCarrierKind clientKind = TransportCarrierKind.Udp, TransportCarrierKind serverKind = TransportCarrierKind.Udp)
    {
        IPEndPoint clientEndPoint = new(IPAddress.Loopback, 41100);
        IPEndPoint serverEndPoint = new(IPAddress.Loopback, 41200);
        var client = new MemoryCarrier("memory-client", clientEndPoint, serverEndPoint, clientKind);
        var server = new MemoryCarrier("memory-server", serverEndPoint, clientEndPoint, serverKind);
        client.Connect(server); server.Connect(client);
        return (client, server);
    }
}

public sealed class CarrierTests
{
    [Fact]
    public async Task ExplicitPrimaryCarrier_ServerWithoutUdp_EchoesRawIpAndExposesCarrierEndpoint()
    {
        await using var server = new UdpTransportServer(new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10) });
        Assert.False(server.UdpListenerEnabled);
        Assert.Equal(0, server.LocalEndPoint.Port);
        var received = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { received.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair();
        await server.AcceptCarrierAsync(serverCarrier);
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(10),
        };
        await using var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Parse("203.0.113.1"), 4444), clientOptions);
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => echoed.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(client.IsEstablished);
        Assert.Equal(clientCarrier.LocalEndPoint, client.LocalEndPoint);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1, TimeSpan.FromSeconds(5), "memory carrier session");
        Assert.Equal(clientCarrier.LocalEndPoint, server.Sessions[0].RemoteEndPoint);
        Assert.Equal(TransportCarrierKind.Udp, server.GetCarrierKind(client.SessionId, 0));
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 80);
        await client.SendAsync(packet);
        RawIpDatagram got = await TestSupport.WithTimeout(echoed.Task);
        Assert.Equal(packet, got.Payload);
        Assert.Single(received);
        await server.DisposeAsync();
        Assert.False(serverCarrier.IsOpen);
    }

    [Fact]
    public async Task UdpListenerDisabledOption_SkipsUdpBindAndStillServesAcceptedCarrier()
    {
        var options = new TransportOptions { Psk = TestSupport.Psk, UdpListenerEnabled = false, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), options);
        Assert.False(server.UdpListenerEnabled);
        Assert.Equal(0, server.LocalEndPoint.Port);
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair();
        await server.AcceptCarrierAsync(serverCarrier);
        await using var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Loopback, 1), new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(10),
        });
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => echoed.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.8", 33);
        await client.SendAsync(packet);
        Assert.Equal(packet, (await TestSupport.WithTimeout(echoed.Task)).Payload);
    }

    [Fact]
    public async Task RealUdp_DisableIsSticky_EnableRestores_AndPreferredPathPinsSends()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        var received = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { received.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5),
        });
        var receivedEchoes = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => receivedEchoes.Enqueue(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal(0, client.PathStatistics[0].Path);
        byte path1 = await client.AddUdpPathAsync();
        Assert.Equal(1, path1);
        await TestSupport.WaitUntilAsync(() => client.PathStatistics.Any(p => p.Path == 1 && p.HasReport && p.HasLoss), TimeSpan.FromSeconds(8), "extra UDP path report");
        Assert.Equal(TransportCarrierKind.Udp, client.GetCarrierKind(1));
        Assert.Equal(TransportCarrierKind.Udp, server.GetCarrierKind(client.SessionId, 1));

        Assert.True(client.DisablePath(1));
        Assert.DoesNotContain((byte)1, client.GetActivePaths());
        long path1SentBefore = client.PathStatistics.Single(p => p.Path == 1).SentPackets;
        for (int i = 0; i < 6; i++) await client.SendAsync(TestSupport.V4("192.0.2.10", "198.51.100.7", 40 + i));
        await TestSupport.WaitUntilAsync(() => received.Count >= 6 && receivedEchoes.Count >= 6, TimeSpan.FromSeconds(8), "echoes while path 1 disabled");
        await Task.Delay(250);
        Assert.Equal(path1SentBefore, client.PathStatistics.Single(p => p.Path == 1).SentPackets);
        Assert.DoesNotContain((byte)1, client.GetActivePaths());

        Assert.True(client.EnablePath(1));
        await TestSupport.WaitUntilAsync(() => client.GetActivePaths().Contains((byte)1), TimeSpan.FromSeconds(5), "re-enabled path 1 active");
        client.SetPreferredPath(1);
        Assert.Equal((byte?)1, client.PreferredPath);
        long path0SentBefore = client.PathStatistics.Single(p => p.Path == 0).SentPackets;
        long path1SentBeforePinned = client.PathStatistics.Single(p => p.Path == 1).SentPackets;
        for (int i = 0; i < 6; i++) await client.SendAsync(TestSupport.V4("192.0.2.10", "198.51.100.8", 50 + i));
        await TestSupport.WaitUntilAsync(() => received.Count >= 12 && receivedEchoes.Count >= 12, TimeSpan.FromSeconds(8), "echoes with preferred path 1");
        Assert.True(client.PathStatistics.Single(p => p.Path == 1).SentPackets > path1SentBeforePinned);
        Assert.Equal(path0SentBefore, client.PathStatistics.Single(p => p.Path == 0).SentPackets);
        client.ClearPreferredPath();
        Assert.Null(client.PreferredPath);
    }

    [Fact]
    public void CarrierAutoWireController_FourTransferWindows_ProbeTrialConfirmAndReturn()
    {
        var auto = new CarrierAutoWireController(udpPath: 0, fakeTcpPath: 1, startsOnFakeTcp: false);
        ulong delivered = 0, streams = 0;
        AutoWireAction Step(ulong add, bool probeUp = false)
        {
            delivered = unchecked(delivered + add);
            streams = unchecked(streams + add);
            return auto.Step(new CarrierAutoWireObservation(delivered, streams, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2), false, false, false, probeUp));
        }
        Assert.Equal(AutoWireAction.None, Step(0));
        Assert.Equal(AutoWireAction.None, Step(50_000));
        Assert.Equal(AutoWireAction.None, Step(50_000));
        Assert.Equal(AutoWireAction.None, Step(50_000));
        Assert.Equal(AutoWireAction.StartProbe, Step(50_000));
        Assert.Equal((byte)0, auto.SelectedPath);
        Assert.Equal(AutoWireAction.UseFakeTcp, Step(50_000, probeUp: true));
        Assert.Equal((byte)1, auto.SelectedPath);
        Assert.Equal(AutoWirePhase.Trial, auto.Phase);

        Assert.Equal(AutoWireAction.None, Step(60_000)); // fresh after moving wire
        Assert.Equal(AutoWireAction.None, Step(60_000));
        Assert.Equal(AutoWireAction.None, Step(60_000));
        Assert.Equal(AutoWireAction.None, Step(60_000));
        Assert.Equal(AutoWireAction.UseUdp, Step(60_000)); // four better trial windows
        Assert.Equal((byte)0, auto.SelectedPath);
        Assert.Equal(AutoWirePhase.Confirm, auto.Phase);

        Assert.Equal(AutoWireAction.None, Step(30_000)); // fresh again
        Assert.Equal(AutoWireAction.None, Step(30_000)); // first worse kept-wire tick
        Assert.Equal(AutoWireAction.UseFakeTcp, Step(30_000)); // confirmed: return to the trial wire
        Assert.Equal((byte)1, auto.SelectedPath);
        Assert.Equal(AutoWirePhase.Steady, auto.Phase);
    }

    [Fact]
    public async Task CarrierOnlyServer_KeyringAuthenticatesMultipleExplicitCarriers_WithBoundPrefixes()
    {
        byte[] alicePsk = Enumerable.Range(0, 32).Select(i => (byte)(11 + i)).ToArray();
        byte[] bobPsk = Enumerable.Range(0, 32).Select(i => (byte)(23 + i)).ToArray();
        TransportPeerKeyring keyring = TransportPeerKeyring.Create(new[]
        {
            new TransportPeer("alice", alicePsk, new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) }),
            new TransportPeer("bob", bobPsk, new[] { new InnerPrefix(IPAddress.Parse("192.0.2.11"), 32) }),
        });
        await using var server = new UdpTransportServer(new TransportOptions { ReorderHold = TimeSpan.FromMilliseconds(5) }, keyring);
        Assert.False(server.UdpListenerEnabled);
        var received = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { received.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        var clients = new List<UdpTransportClient>();
        try
        {
            foreach ((string name, byte[] psk, string address) in new[] { ("alice", alicePsk, "192.0.2.10"), ("bob", bobPsk, "192.0.2.11") })
            {
                (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
                await server.AcceptCarrierAsync(serverCarrier);
                var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Loopback, 4500), new TransportOptions
                {
                    Psk = psk,
                    InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse(address), 32) },
                    ReorderHold = TimeSpan.FromMilliseconds(5),
                });
                clients.Add(client);
                var echo = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
                client.DatagramReceived += d => echo.TrySetResult(d);
                await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));
                byte[] packet = TestSupport.V4(address, "198.51.100.9", 70);
                await client.SendAsync(packet);
                Assert.Equal(packet, (await TestSupport.WithTimeout(echo.Task)).Payload);
                Assert.Equal(TransportCarrierKind.FakeTcp, client.GetCarrierKind(0));
            }
            await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 2, TimeSpan.FromSeconds(5), "two carrier-only keyring sessions");
            Assert.Equal(new[] { "alice", "bob" }, server.Sessions.Select(s => s.PeerName).OrderBy(n => n).ToArray());
            Assert.Contains(received, d => d.PeerName == "alice" && d.Datagram.Source.Equals(IPAddress.Parse("192.0.2.10")));
            Assert.Contains(received, d => d.PeerName == "bob" && d.Datagram.Source.Equals(IPAddress.Parse("192.0.2.11")));
            Assert.All(server.Sessions, s => Assert.Equal(TransportCarrierKind.FakeTcp, server.GetCarrierKind(s.SessionId, 0)));
        }
        finally
        {
            foreach (UdpTransportClient c in clients) await c.DisposeAsync();
        }
    }

    [Fact]
    public async Task AutoSelection_SilentPrimary_SwitchesToFakeTcpPath_AndServerCarriesOnApartPath()
    {
        await using var server = new UdpTransportServer(new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        Assert.False(server.UdpListenerEnabled);
        var serverEchoes = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { serverEchoes.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        (MemoryCarrier clientUdp, MemoryCarrier serverUdp) = MemoryCarrier.CreatePair(TransportCarrierKind.Udp);
        await server.AcceptCarrierAsync(serverUdp);
        await using var client = new UdpTransportClient(clientUdp, new IPEndPoint(IPAddress.Loopback, 4600), new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5),
        });
        var echoes = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => echoes.Enqueue(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(client.IsEstablished);

        (MemoryCarrier clientFake, MemoryCarrier serverFake) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await server.AcceptCarrierAsync(serverFake);
        byte fakePath = await client.AddCarrierAsync(clientFake);
        Assert.Equal((byte)1, fakePath);
        Assert.Equal(TransportCarrierKind.FakeTcp, client.GetCarrierKind(fakePath));
        await TestSupport.WaitUntilAsync(() =>
            client.PathStatistics.Any(p => p.Path == fakePath && p.HasReport && p.HasLoss) && server.GetCarrierKind(client.SessionId, fakePath) == TransportCarrierKind.FakeTcp,
            TimeSpan.FromSeconds(8), "fake-TCP path measured over in-memory carrier");
        client.EnableCarrierAutoSelection();
        Assert.True(client.CarrierAutoSelectionEnabled);
        Assert.Equal((byte)0, client.CarrierAutoSelectedPath);
        Assert.False(client.CarrierAutoProbeWanted);

        clientUdp.Close(); // UDP stops answering; the attached fake-TCP path stays open.
        await TestSupport.WaitUntilAsync(() => client.CarrierAutoSelectedPath == fakePath && client.CarrierAutoWireState?.UsesFakeTcp == true,
            TimeSpan.FromSeconds(10), "auto switch to fake-TCP after silent UDP");
        long fakeBefore = client.PathStatistics.Single(p => p.Path == fakePath).SentPackets;
        long serverFakeSentBefore = server.GetPathStatistics(client.SessionId, fakePath)?.SentPackets ?? 0;
        long echoCount = echoes.Count;
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.12", 90);
        await client.SendAsync(packet);
        await TestSupport.WaitUntilAsync(() => echoes.Count > echoCount && serverEchoes.Count > 0, TimeSpan.FromSeconds(8), "raw-IP echo on auto-selected fake-TCP path");
        Assert.Equal(packet, echoes.Last().Payload);
        Assert.True(client.PathStatistics.Single(p => p.Path == fakePath).SentPackets > fakeBefore);
        Assert.True((server.GetPathStatistics(client.SessionId, fakePath)?.SentPackets ?? 0) > serverFakeSentBefore);
        Assert.Equal(serverEchoes.Last().Datagram.Payload, echoes.Last().Payload);
        client.DisableCarrierAutoSelection();
        Assert.False(client.CarrierAutoSelectionEnabled);
        Assert.Null(client.CarrierAutoSelectedPath);
    }

    [Fact]
    public async Task AutoSelection_OpenSilentUdp_DetectsMissingReportsAndFailsOverToFakePath()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        Assert.True(server.UdpListenerEnabled);
        var serverEchoes = new ConcurrentQueue<ServerDatagram>();
        server.DatagramReceived += d => { serverEchoes.Enqueue(d); _ = server.SendAsync(d.SessionId, d.Datagram.Payload); };
        await server.StartAsync();
        await using var proxy = new LoopbackUdpBlackholeProxy(server.LocalEndPoint);
        await using var client = new UdpTransportClient(proxy.ListenEndPoint, new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5),
        });
        var echoes = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => echoes.Enqueue(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(client.IsEstablished);
        byte[] first = TestSupport.V4("192.0.2.10", "198.51.100.20", 30);
        await client.SendAsync(first);
        await TestSupport.WaitUntilAsync(() => echoes.Any(e => e.Payload.AsSpan().SequenceEqual(first)),
            TimeSpan.FromSeconds(8), "initial raw-IP echo through real UDP proxy");
        Assert.True(proxy.Forwarded > 0);

        (MemoryCarrier clientFake, MemoryCarrier serverFake) = MemoryCarrier.CreatePair(TransportCarrierKind.FakeTcp, TransportCarrierKind.FakeTcp);
        await server.AcceptCarrierAsync(serverFake, TransportCarrierKind.FakeTcp);
        byte fakePath = await client.AddCarrierAsync(clientFake, TransportCarrierKind.FakeTcp);
        Assert.Equal((byte)1, fakePath);
        await TestSupport.WaitUntilAsync(() =>
            client.PathStatistics.Any(p => p.Path == fakePath && p.HasReport && p.HasLoss) &&
            server.GetCarrierKind(client.SessionId, fakePath) == TransportCarrierKind.FakeTcp,
            TimeSpan.FromSeconds(8), "fake-TCP path measured before blackhole");
        client.EnableCarrierAutoSelection(0, fakePath);
        Assert.Equal((byte)0, client.CarrierAutoSelectedPath);

        proxy.Blocked = true; // Both UDP directions are now silently discarded; sockets and carriers stay open.
        DateTime deadline = DateTime.UtcNow.AddSeconds(18);
        int filler = 40;
        while (DateTime.UtcNow < deadline &&
               !(client.CarrierAutoSelectedPath == fakePath && client.CarrierAutoWireState?.UsesFakeTcp == true))
        {
            await client.SendAsync(TestSupport.V4("192.0.2.10", "198.51.100.20", 24, (byte)filler++));
            await Task.Delay(50);
        }
        Assert.True(client.CarrierAutoSelectedPath == fakePath && client.CarrierAutoWireState?.UsesFakeTcp == true,
            $"auto selection did not leave open but silent UDP: selected={client.CarrierAutoSelectedPath} state={client.CarrierAutoWireState} paths={string.Join(",", client.PathStatistics.Select(p => $"{p.Path}:enabled={p.Enabled},dead={p.Dead},report={p.HasReport},recv={p.ReceivedPackets}"))}");
        TransportPathStatistics silentUdp = client.PathStatistics.Single(p => p.Path == 0);
        Assert.True(silentUdp.Dead);
        Assert.Equal(TransportCarrierKind.Udp, client.GetCarrierKind(0));

        long clientFakeSentBefore = client.PathStatistics.Single(p => p.Path == fakePath).SentPackets;
        long serverFakeSentBefore = server.GetPathStatistics(client.SessionId, fakePath)?.SentPackets ?? 0;
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.20", 48, 0x5B);
        await client.SendAsync(packet);
        await TestSupport.WaitUntilAsync(() => echoes.Any(e => e.Payload.AsSpan().SequenceEqual(packet)),
            TimeSpan.FromSeconds(10), "raw-IP echo after measured failover to fake-TCP");
        Assert.True(client.PathStatistics.Single(p => p.Path == fakePath).SentPackets > clientFakeSentBefore);
        Assert.True((server.GetPathStatistics(client.SessionId, fakePath)?.SentPackets ?? 0) > serverFakeSentBefore);
        Assert.Contains(serverEchoes, e => e.Datagram.Payload.AsSpan().SequenceEqual(packet));
        client.DisableCarrierAutoSelection();
        Assert.False(client.CarrierAutoSelectionEnabled);
    }
}
