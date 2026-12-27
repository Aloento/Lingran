using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class MultipathSocketTests
{
    private static void StartEchoServer(UdpTransportServer server, ConcurrentQueue<ServerDatagram>? received = null)
    {
        server.DatagramReceived += d =>
        {
            received?.Enqueue(d);
            _ = Task.Run(async () =>
            {
                try { await server.SendAsync(d.SessionId, d.Datagram.Payload); }
                catch { /* session ended while echoing */ }
            });
        };
    }

    private static TransportOptions ClientOptions() => new()
    {
        Psk = TestSupport.Psk,
        InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
        ReorderHold = TimeSpan.FromMilliseconds(5),
        ConnectTimeout = TimeSpan.FromSeconds(8),
    };

    [Fact]
    public async Task ServerOnIPv6Any_ReceivesIpv4AndIpv6ClientsOnWildcardListener()
    {
        if (!Socket.OSSupportsIPv6) return;
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.IPv6Any, 0),
            new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        StartEchoServer(server);
        await server.StartAsync();
        Assert.Equal(AddressFamily.InterNetworkV6, server.LocalEndPoint.AddressFamily);
        Assert.Equal(IPAddress.IPv6Any, server.LocalEndPoint.Address);
        int port = server.LocalEndPoint.Port;
        Assert.NotEqual(0, port);
        foreach (IPAddress loopback in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
        {
            await using var client = new UdpTransportClient(new IPEndPoint(loopback, port), ClientOptions());
            var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.DatagramReceived += d => echoed.TrySetResult(d);
            await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));
            Assert.True(client.IsEstablished);
            byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 80, 0x51);
            await client.SendAsync(packet);
            RawIpDatagram delivered = await TestSupport.WithTimeout(echoed.Task);
            Assert.Equal(packet, delivered.Payload);
        }
        Assert.True(server.Statistics.SessionsAccepted >= 2);
    }

    [Fact]
    public async Task UdpClient_AddsTwoUdpCarriers_ServerBindsAuthenticatedEndpointsAndEchoSpreads()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        StartEchoServer(server);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, ClientOptions());
        var echoed = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => echoed.Enqueue(d);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await client.StartAsync(startCts.Token);
        int closedPaths = 0;
        client.PathClosed += (_, _) => Interlocked.Increment(ref closedPaths);

        Assert.Equal((byte)1, await client.AddUdpPathAsync(startCts.Token));
        Assert.Equal((byte)2, await client.AddUdpPathAsync(startCts.Token));
        Assert.Equal(3, client.PathStatistics.Count);

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 100);
        DateTime end = DateTime.UtcNow.AddSeconds(8);
        while (DateTime.UtcNow < end)
        {
            IReadOnlyList<TransportPathStatistics> stats = client.PathStatistics;
            if (stats.Count == 3 && stats.Where(p => p.Path > 0).All(p => p.HasReport && p.HasLoss)) break;
            await client.SendAsync(packet);
            await Task.Delay(25);
        }
        IReadOnlyList<TransportPathStatistics> measured = client.PathStatistics;
        Assert.True(measured.Where(p => p.Path > 0).All(p => p.HasReport && p.HasLoss && p.RttMilliseconds.HasValue),
            "both extra UDP paths should have returned FieldReport measurements");
        for (int i = 0; i < 10; i++) await client.SendAsync(packet);
        await TestSupport.WaitUntilAsync(() => echoed.Count >= 10, TimeSpan.FromSeconds(5), "warmup echoes");

        Dictionary<byte, long> clientBefore = client.PathStatistics.ToDictionary(p => p.Path, p => p.SentPackets);
        Dictionary<byte, long> serverBefore = server.GetPathStatistics(client.SessionId).ToDictionary(p => p.Path, p => p.ReceivedPackets);
        int echoesBefore = echoed.Count;
        for (int i = 0; i < 36; i++)
            await client.SendAsync(TestSupport.V4("192.0.2.10", "198.51.100.7", 120, (byte)(i + 1)));
        await TestSupport.WaitUntilAsync(() => echoed.Count >= echoesBefore + 36, TimeSpan.FromSeconds(5), "multipath echoes");

        IReadOnlyList<TransportPathStatistics> clientAfter = client.PathStatistics;
        IReadOnlyList<TransportPathStatistics> serverAfter = server.GetPathStatistics(client.SessionId);
        foreach (byte path in new byte[] { 1, 2 })
        {
            TransportPathStatistics c = clientAfter.Single(p => p.Path == path);
            TransportPathStatistics s = serverAfter.Single(p => p.Path == path);
            Assert.True(c.SentPackets > clientBefore[path], $"client data sends should use path {path}");
            Assert.True(s.ReceivedPackets > serverBefore[path], $"server should authenticate packets on path {path}");
            Assert.True(c.ReceivedPackets > 0, $"client should receive replies on path {path}");
            Assert.False(c.Dead);
        }
        Assert.Equal(0, closedPaths);
        Assert.True(server.Statistics.PathReportsReceived >= 2, "server should accept per-path reports from the client");
        Assert.True(server.Statistics.PathProbesSent >= 2, "server should probe the new authenticated paths");
    }

    [Fact]
    public async Task UdpClient_AttachCarriersAsync_ValidatesWholeBatchBeforeEnablingPaths()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        StartEchoServer(server);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, ClientOptions());
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await client.StartAsync(startCts.Token);

        ITransportDatagramCarrier first = client.CreateUdpPathCarrier();
        ITransportDatagramCarrier second = client.CreateUdpPathCarrier();
        ITransportDatagramCarrier duplicate = client.CreateUdpPathCarrier();
        ITransportDatagramCarrier third = client.CreateUdpPathCarrier();
        ITransportDatagramCarrier fourth = client.CreateUdpPathCarrier();
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => client.AttachCarriersAsync(new[]
            {
                ((byte)1, first, TransportCarrierKind.Udp),
                ((byte)1, duplicate, TransportCarrierKind.Udp),
            }, startCts.Token));
            Assert.Equal(new byte[] { 0 }, client.GetActivePaths().Order());
            Assert.Single(client.PathStatistics);
            Assert.True(first.IsOpen && duplicate.IsOpen, "a rejected batch must not consume its carriers");

            await client.AttachCarriersAsync(new[]
            {
                ((byte)1, first, TransportCarrierKind.Udp),
                ((byte)2, second, TransportCarrierKind.Udp),
            }, startCts.Token);
            Assert.Equal(new byte[] { 0, 1, 2 }, client.GetActivePaths().Order());

            await Assert.ThrowsAsync<InvalidOperationException>(() => client.AttachCarriersAsync(new[]
            {
                ((byte)4, third, TransportCarrierKind.Udp),
                ((byte)1, fourth, TransportCarrierKind.Udp),
            }, startCts.Token));
            Assert.Equal(new byte[] { 0, 1, 2 }, client.GetActivePaths().Order());
            Assert.DoesNotContain((byte)4, client.GetActivePaths());
            Assert.True(third.IsOpen && fourth.IsOpen, "a batch rejected against an existing path must not attach its other members");
        }
        finally
        {
            await duplicate.DisposeAsync();
            await third.DisposeAsync();
            await fourth.DisposeAsync();
        }
    }

    [Fact]
    public async Task Server_AcceptsExternalCarrier_BindsPathAndEchoesAndRetiresOnKeyringChange()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        StartEchoServer(server);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, ClientOptions());
        var echoed = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => echoed.Enqueue(d);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await client.StartAsync(startCts.Token);
        await TestSupport.WaitUntilAsync(() => server.ActiveSessionCount == 1, TimeSpan.FromSeconds(5), "primary session");

        var clientSide = new BridgeCarrier("test-client-carrier");
        var serverSide = new BridgeCarrier("test-server-carrier");
        clientSide.Peer = serverSide;
        serverSide.Peer = clientSide;
        await server.AcceptCarrierAsync(serverSide);
        Assert.Equal((byte)1, await client.AddCarrierAsync(clientSide, startCts.Token));

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 100);
        DateTime end = DateTime.UtcNow.AddSeconds(8);
        while (DateTime.UtcNow < end)
        {
            if (client.PathStatistics.Any(p => p.Path == 1 && p.HasReport && p.HasLoss)) break;
            await client.SendAsync(packet);
            await Task.Delay(25);
        }
        Assert.True(client.PathStatistics.Any(p => p.Path == 1 && p.HasReport && p.HasLoss), "accepted external carrier should return latest reports");
        for (int i = 0; i < 8; i++) await client.SendAsync(packet);
        await TestSupport.WaitUntilAsync(() => echoed.Count >= 8, TimeSpan.FromSeconds(5), "warmup echoes through carrier");
        uint sessionId = client.SessionId;
        long serverPath1Before = server.GetPathStatistics(sessionId).Single(p => p.Path == 1).ReceivedPackets;
        int echoesBefore = echoed.Count;
        for (int i = 0; i < 24; i++)
            await client.SendAsync(TestSupport.V4("192.0.2.10", "198.51.100.7", 120, (byte)(i + 3)));
        await TestSupport.WaitUntilAsync(() => echoed.Count >= echoesBefore + 24, TimeSpan.FromSeconds(5), "echo through external carrier");
        Assert.True(server.GetPathStatistics(sessionId).Single(p => p.Path == 1).ReceivedPackets > serverPath1Before, "server should authenticate raw-IP data sent on the accepted carrier");
        Assert.True(serverSide.Sent.Count > 0, "server replies should be serialized through the accepted carrier");
        Assert.True(serverSide.Sent.All(w => w.Length > 0));
        Assert.True(clientSide.Sent.Count > 0);
        Assert.Equal(0, serverSide.DisposeCalls);

        byte[] replacementKey = Enumerable.Repeat((byte)0x5A, 32).ToArray();
        int closed = server.UpdatePeerKeyring(TransportPeerKeyring.Create(null, replacementKey));
        Assert.Equal(1, closed);
        await TestSupport.WaitUntilAsync(() => serverSide.DisposeCalls == 1, TimeSpan.FromSeconds(5), "server retires carrier with its session");
        Assert.False(serverSide.IsOpen);
        Assert.Equal(0, server.ActiveSessionCount);
        Assert.True(clientSide.DisposeAsync().IsCompleted);
        await clientSide.DisposeAsync();
    }

    [Fact]
    public async Task ClientConfigureSocketHook_IsInvokedBeforeBind_AndCompletionObservesLifecycle()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(5) });
        StartEchoServer(server);
        await server.StartAsync();
        bool hookCalled = false, boundDuringHook = true;
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var client = new UdpTransportClient(server.LocalEndPoint, ClientOptions(), socket =>
        {
            hookCalled = true;
            boundDuringHook = socket.IsBound;
            socket.ReceiveBufferSize = 256 * 1024;
        });
        Assert.True(hookCalled);
        Assert.False(boundDuringHook);
        Assert.False(client.Completion.IsCompleted);
        client.DatagramReceived += d => echoed.TrySetResult(d);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await client.StartAsync(startCts.Token);
        Assert.True(client.IsEstablished);
        Assert.False(client.Completion.IsCompleted);
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 64);
        await client.SendAsync(packet);
        Assert.Equal(packet, (await TestSupport.WithTimeout(echoed.Task)).Payload);
        await client.DisposeAsync();
        await client.Completion.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.True(client.Completion.IsCompletedSuccessfully);

        var wrongPskOptions = new TransportOptions { Psk = Enumerable.Repeat((byte)0x77, 32).ToArray(), ConnectTimeout = TimeSpan.FromMilliseconds(300) };
        await using var refused = new UdpTransportClient(server.LocalEndPoint, wrongPskOptions);
        await Assert.ThrowsAsync<TimeoutException>(() => refused.StartAsync());
        Assert.True(refused.Completion.IsFaulted);
        await Assert.ThrowsAsync<TimeoutException>(() => refused.Completion);
    }

    private sealed class BridgeCarrier : ITransportDatagramCarrier
    {
        private readonly object _gate = new();
        private readonly Queue<byte[]> _early = new();
        private Action<ReadOnlyMemory<byte>>? _received;
        private Action<Exception?>? _closed;
        private bool _open = true;
        private int _disposeCalls;

        public BridgeCarrier(string name) => Name = name;
        public string Name { get; }
        public bool IsOpen { get { lock (_gate) return _open; } }
        public BridgeCarrier? Peer { get; set; }
        public List<byte[]> Sent { get; } = new();
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);

        public event Action<ReadOnlyMemory<byte>>? DatagramReceived
        {
            add
            {
                List<byte[]>? early = null;
                lock (_gate)
                {
                    if (_received == null && value != null) { early = _early.ToList(); _early.Clear(); }
                    _received += value;
                }
                if (early != null && value != null) foreach (byte[] d in early) value(d);
            }
            remove { lock (_gate) _received -= value; }
        }

        public event Action<Exception?>? Closed
        {
            add { lock (_gate) _closed += value; }
            remove { lock (_gate) _closed -= value; }
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            BridgeCarrier peer;
            lock (_gate)
            {
                if (!_open) throw new ObjectDisposedException(Name);
                Sent.Add(wire.ToArray());
                peer = Peer ?? throw new InvalidOperationException("bridge peer missing");
            }
            peer.Feed(wire.ToArray());
            return ValueTask.CompletedTask;
        }

        private void Feed(byte[] datagram)
        {
            Action<ReadOnlyMemory<byte>>? handler;
            lock (_gate)
            {
                if (!_open) return;
                if (_received == null) { _early.Enqueue(datagram); return; }
                handler = _received;
            }
            handler(datagram);
        }

        public ValueTask DisposeAsync()
        {
            Action<Exception?>? handler;
            lock (_gate)
            {
                if (!_open) return ValueTask.CompletedTask;
                _open = false;
                Interlocked.Increment(ref _disposeCalls);
                _received = null;
                _early.Clear();
                handler = _closed;
            }
            handler?.Invoke(null);
            return ValueTask.CompletedTask;
        }
    }
}
