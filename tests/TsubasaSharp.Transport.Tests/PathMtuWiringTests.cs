using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

/// <summary>Deterministic session-pair and real loopback coverage for adaptive drop-window and path-MTU wiring.</summary>
public sealed class PathMtuWiringTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static TransportOptions DirectOptions(bool calibration = true, bool discovery = true, PathMtuPolicy policy = PathMtuPolicy.Auto) => new()
    {
        Psk = TestSupport.Psk,
        UdpListenerEnabled = false,
        ReorderEnabled = false,
        RequireDeclaredSource = false,
        KeepaliveInterval = TimeSpan.FromDays(1),
        SessionIdleTimeout = TimeSpan.FromDays(1),
        PathMtuCalibrationEnabled = calibration,
        PathMtuDiscoveryEnabled = discovery,
        SizingPolicy = policy,
    };

    private sealed class DirectLink
    {
        private readonly Queue<(bool FromClient, byte[] Wire)> _queue = new();
        public readonly List<int> LastClientTickWireLengths = new();
        public readonly LatestSession Client;
        public readonly LatestSession Server;
        public DateTime Now = T0;
        public PathMtuWindow Window;
        public int Mtu = 1452;
        public bool DropBySize;
        public long ClientDropped;
        public long ServerDropped;
        public long Delivered;

        public DirectLink(TransportOptions options, PathMtuWindow window, int mtu, bool dropBySize, bool ipv6 = false)
        {
            byte[] c2s = Enumerable.Repeat((byte)0x61, 32).ToArray();
            byte[] s2c = Enumerable.Repeat((byte)0x62, 32).ToArray();
            Window = window;
            Mtu = mtu;
            DropBySize = dropBySize;
            Client = LatestSession.Adopt(new TransportNegotiatedSession(0x51A2B3C4u, true, LatestCapabilities.Offered, c2s, s2c),
                options, T0, TimeSpan.FromMilliseconds(10), ipv6Path: ipv6);
            Server = LatestSession.Adopt(new TransportNegotiatedSession(0x51A2B3C4u, false, LatestCapabilities.Offered, c2s, s2c),
                options, T0, TimeSpan.FromMilliseconds(10), ipv6Path: ipv6);
        }

        private bool Drop(bool fromClient, int length)
        {
            if (!DropBySize) return false;
            bool drop = length > Mtu || (Window.IsActive && length >= Window.Lo && length <= Window.Hi);
            if (drop)
            {
                if (fromClient) ClientDropped++; else ServerDropped++;
            }
            return drop;
        }

        private void Pump()
        {
            int guard = 0;
            while (_queue.Count > 0)
            {
                if (++guard > 50_000) throw new InvalidOperationException("direct transport pump did not settle");
                (bool fromClient, byte[] wire) = _queue.Dequeue();
                if (Drop(fromClient, wire.Length)) continue;
                Delivered++;
                LatestSession destination = fromClient ? Server : Client;
                foreach (byte[] reply in destination.HandleDatagram(wire, Now)) _queue.Enqueue((!fromClient, reply));
            }
        }

        public void Step(DateTime now)
        {
            Now = now;
            LastClientTickWireLengths.Clear();
            foreach (byte[] wire in Client.Tick(now))
            {
                LastClientTickWireLengths.Add(wire.Length);
                _queue.Enqueue((true, wire));
            }
            foreach (byte[] wire in Server.Tick(now)) _queue.Enqueue((false, wire));
            Pump();
        }

        public void Send(IEnumerable<byte[]> wires, bool fromClient)
        {
            foreach (byte[] wire in wires) _queue.Enqueue((fromClient, wire));
            Pump();
        }

        public void DriveUntilCompleted(long target, int maxSteps = 2_000)
        {
            if (Client.PathMtuStatistics.CompletedRuns < target) Step(Now);
            for (int i = 0; i < maxSteps && Client.PathMtuStatistics.CompletedRuns < target; i++)
                Step(Now.AddMilliseconds(650));
            if (Client.PathMtuStatistics.CompletedRuns < target)
                throw new TimeoutException("calibration did not complete; phase=" + Client.PathMtuStatistics.Phase);
            Step(Now.AddMilliseconds(40));
            Step(Now.AddMilliseconds(40));
        }
    }

    [Fact]
    public void DirectPair_DefaultCalibration_FindsWindowAndMtu_ThenShapesBothDirections()
    {
        var link = new DirectLink(DirectOptions(), PathMtuWire.CanonicalWindow, 900, dropBySize: true);
        Assert.True(link.Client.PathMtuStatistics.Enabled);
        Assert.False(link.Server.PathMtuStatistics.Enabled);
        link.DriveUntilCompleted(1);

        TransportPathMtuStatistics client = link.Client.PathMtuStatistics;
        Assert.True(client.Found);
        Assert.Equal(312, client.WindowLow);
        Assert.Equal(532, client.WindowHigh);
        Assert.Equal(900, client.MaxWire);
        Assert.Equal(900, client.EffectiveMaxWire);
        Assert.Equal(1, client.CompletedRuns);
        Assert.Equal(1, client.CalibrationApplied);
        Assert.Equal(0, client.CalibrationRejected);
        Assert.True(client.ProbeRequestsSent > 0);
        Assert.True(client.ProbesReceived > 0);
        Assert.True(client.ShapeDeclarationsSent >= 1);
        Assert.True(client.NextDueUtc > link.Now);
        Assert.True(link.Client.Statistics().MalformedFrames == 0);

        TransportPathMtuStatistics server = link.Server.PathMtuStatistics;
        Assert.Equal(312, server.WindowLow);
        Assert.Equal(532, server.WindowHigh);
        Assert.Equal(900, server.MaxWire);
        Assert.Equal(900, server.EffectiveMaxWire);
        Assert.Equal(1, server.ShapeApplied);
        Assert.Equal(0, server.ShapeRejected);
        Assert.True(server.ProbeRequestsReceived > 0);
        Assert.True(server.ProbesSent > 0);
        Assert.Equal(link.Client.PathMtuStatistics.ProbeRequestsSent, server.ProbeRequestsReceived);
        Assert.True(link.Client.PathMtuStatistics.ProbesReceived > 0);
        Assert.True(server.ProbesSent > link.Client.PathMtuStatistics.ProbesReceived, "dropped probes are not received");

        // Both ends can now exchange a datagram whose unpadded wire size lies in the
        // window, a maximum-MTU-size datagram, and a multi-fragment payload. The link
        // filter drops anything in the forbidden window or above the discovered MTU.
        foreach (int payloadLength in new[] { 400, 860, 3000, 9000 })
        {
            byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", payloadLength);
            List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddMilliseconds(10));
            Assert.NotEmpty(sent);
            Assert.All(sent, wire => Assert.True(wire.Length <= 900, $"client emitted {wire.Length}"));
            Assert.DoesNotContain(sent, wire => wire.Length >= 312 && wire.Length <= 532);
            link.Send(sent, fromClient: true);
            RawIpDatagram atServer = Assert.Single(link.Server.TakeReady());
            Assert.Equal(packet, atServer.Payload);

            List<byte[]> echoed = link.Server.SendRawIp(atServer.Payload, link.Now.AddMilliseconds(20));
            Assert.NotEmpty(echoed);
            Assert.All(echoed, wire => Assert.True(wire.Length <= 900, $"server emitted {wire.Length}"));
            Assert.DoesNotContain(echoed, wire => wire.Length >= 312 && wire.Length <= 532);
            link.Send(echoed, fromClient: false);
            RawIpDatagram atClient = Assert.Single(link.Client.TakeReady());
            Assert.Equal(packet, atClient.Payload);
        }
    }

    [Fact]
    public void PinnedWindow_SurvivesPathMtuCalibration_AndIsDeclaredToPeer()
    {
        var pinned = new PathMtuWindow(300, 500);
        TransportOptions options = DirectOptions() with
        {
            PathMtuWindowLow = pinned.Lo,
            PathMtuWindowHigh = pinned.Hi,
        };
        var link = new DirectLink(options, pinned, 1000, dropBySize: true);
        link.DriveUntilCompleted(1);

        TransportPathMtuStatistics client = link.Client.PathMtuStatistics;
        Assert.True(client.Found);
        Assert.Equal(300, client.WindowLow);
        Assert.Equal(500, client.WindowHigh);
        Assert.Equal(1000, client.MaxWire);
        Assert.Equal(1, client.CalibrationApplied);
        Assert.Equal(300, link.Server.PathMtuStatistics.WindowLow);
        Assert.Equal(500, link.Server.PathMtuStatistics.WindowHigh);

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 3000);
        List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddMilliseconds(10));
        Assert.NotEmpty(sent);
        Assert.All(sent, wire => Assert.True(wire.Length <= 1000));
        Assert.DoesNotContain(sent, wire => wire.Length >= 300 && wire.Length <= 500);
        link.Send(sent, fromClient: true);
        Assert.Equal(packet, Assert.Single(link.Server.TakeReady()).Payload);
    }

    [Fact]
    public void PeriodicLook_DetectsMovedWindowAndReducedMtu_AndRedeclaresShape()
    {
        var link = new DirectLink(DirectOptions(), PathMtuWire.CanonicalWindow, 900, dropBySize: true);
        link.DriveUntilCompleted(1);
        DateTime due = link.Client.PathMtuStatistics.NextDueUtc
            ?? throw new InvalidOperationException("periodic calibration is not scheduled");
        Assert.True(due > link.Now);

        link.Window = new PathMtuWindow(360, 600);
        link.Mtu = 1000;
        link.Step(due.AddMilliseconds(10));
        link.DriveUntilCompleted(2);

        TransportPathMtuStatistics client = link.Client.PathMtuStatistics;
        Assert.Equal(2, client.CompletedRuns);
        Assert.True(client.Found);
        Assert.Equal(360, client.WindowLow);
        Assert.Equal(600, client.WindowHigh);
        Assert.Equal(1000, client.MaxWire);
        Assert.Equal(1000, client.EffectiveMaxWire);
        Assert.Equal(2, client.CalibrationApplied);
        Assert.True(client.ShapeDeclarationsSent >= 2);
        Assert.Equal(0, client.CalibrationRejected);

        TransportPathMtuStatistics server = link.Server.PathMtuStatistics;
        Assert.Equal(360, server.WindowLow);
        Assert.Equal(600, server.WindowHigh);
        Assert.Equal(1000, server.MaxWire);
        Assert.Equal(1000, server.EffectiveMaxWire);
        Assert.True(server.ShapeApplied >= 2);
        Assert.Equal(0, server.ShapeRejected);
        Assert.Equal(0, link.Client.Statistics().MalformedFrames);
        Assert.Equal(0, link.Server.Statistics().MalformedFrames);

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 2000);
        List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddMilliseconds(10));
        Assert.All(sent, wire => Assert.True(wire.Length <= 1000 && !(wire.Length >= 360 && wire.Length <= 600)));
        link.Send(sent, fromClient: true);
        Assert.Equal(packet, Assert.Single(link.Server.TakeReady()).Payload);
    }

    [Fact]
    public void DirectPair_Ipv6Path_UsesTheReducedCeilingInBothDirectionsIncludingMaxSizeDatagrams()
    {
        // The link filter enforces the IPv6-reduced ceiling itself: a frame sized for the
        // IPv4 ceiling would be dropped rather than merely counted.
        var link = new DirectLink(DirectOptions(), default, 1432, dropBySize: true, ipv6: true);
        Assert.True(link.Client.PathMtuStatistics.Ipv6Path);
        Assert.True(link.Server.PathMtuStatistics.Ipv6Path);
        Assert.Equal(1452, link.Client.PathMtuStatistics.ConfiguredMaxWire);
        Assert.Equal(1432, link.Client.PathMtuStatistics.MaxWire);
        Assert.Equal(1432, link.Client.PathMtuStatistics.EffectiveMaxWire);

        link.DriveUntilCompleted(1);
        TransportPathMtuStatistics client = link.Client.PathMtuStatistics;
        Assert.False(client.Found);
        Assert.False(client.WindowActive);
        Assert.Equal(1452, client.ConfiguredMaxWire);
        Assert.Equal(1432, client.MaxWire);
        Assert.Equal(1432, client.EffectiveMaxWire);
        Assert.Equal(1, client.CompletedRuns);
        Assert.Equal(1, client.CalibrationApplied);
        Assert.True(client.ProbeRequestsSent > 0);
        Assert.True(client.ProbesReceived > 0);

        TransportPathMtuStatistics server = link.Server.PathMtuStatistics;
        Assert.Equal(1432, server.MaxWire);
        Assert.Equal(1432, server.EffectiveMaxWire);
        Assert.True(server.ShapeApplied >= 2, "initial IPv6 shape and calibrated shape are both applied");
        Assert.Equal(0, server.ShapeRejected);

        // Raw IPv6 length 1404 plus 24 wire overhead and a 4-byte short DATA
        // header is exactly 1432. Larger payloads split; both survive the filtered link.
        foreach (int payloadLength in new[] { 64, 1364, 3000 })
        {
            byte[] packet = TestSupport.V6("2001:db8::10", "2001:db8::99", payloadLength);
            List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddMilliseconds(10));
            Assert.NotEmpty(sent);
            Assert.All(sent, wire => Assert.True(wire.Length <= 1432, "client emitted " + wire.Length));
            link.Send(sent, fromClient: true);
            RawIpDatagram atServer = Assert.Single(link.Server.TakeReady());
            Assert.Equal(packet, atServer.Payload);

            List<byte[]> echoed = link.Server.SendRawIp(atServer.Payload, link.Now.AddMilliseconds(20));
            Assert.NotEmpty(echoed);
            Assert.All(echoed, wire => Assert.True(wire.Length <= 1432, "server emitted " + wire.Length));
            link.Send(echoed, fromClient: false);
            Assert.Equal(packet, Assert.Single(link.Client.TakeReady()).Payload);
        }
        Assert.Equal(0, link.Client.Statistics().MalformedFrames);
        Assert.Equal(0, link.Server.Statistics().MalformedFrames);
    }

    [Fact]
    public void CalibrationDisabled_StopsRequestsAndResponses_ButNormalTrafficStillWorks()
    {
        var link = new DirectLink(DirectOptions(calibration: false), default, 1452, dropBySize: false);
        link.Step(T0);
        link.Step(T0.AddSeconds(10));
        link.Step(T0.AddMinutes(10));

        TransportPathMtuStatistics client = link.Client.PathMtuStatistics;
        Assert.False(client.Enabled);
        Assert.Equal("Disabled", client.Phase);
        Assert.Equal(0, client.CompletedRuns);
        Assert.Equal(0, client.ProbeRequestsSent);
        Assert.Equal(0, client.ProbesReceived);
        Assert.Equal(0, client.ShapeDeclarationsSent);
        Assert.Null(client.NextDueUtc);
        Assert.Equal(0, client.CalibrationApplied);
        Assert.Equal(0, client.LossLooks);

        TransportPathMtuStatistics server = link.Server.PathMtuStatistics;
        Assert.Equal(0, server.ProbeRequestsReceived);
        Assert.Equal(0, server.ProbesSent);
        Assert.Equal(0, server.ShapeApplied);
        Assert.Equal(0, server.LookNoticesSent);

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 3000);
        List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddSeconds(1));
        Assert.NotEmpty(sent);
        Assert.All(sent, wire => Assert.True(wire.Length <= 1452));
        link.Send(sent, fromClient: true);
        Assert.Equal(packet, Assert.Single(link.Server.TakeReady()).Payload);
        Assert.Equal(0, link.Client.Statistics().MalformedFrames);
    }

    [Theory]
    [InlineData(PathMtuPolicy.Auto, false)]
    [InlineData(PathMtuPolicy.Split, true)]
    public void SizingPolicy_ChoosesPaddingOrSplitting_ForTheSameWindow(PathMtuPolicy policy, bool expectFragment)
    {
        var link = new DirectLink(DirectOptions(policy: policy), PathMtuWire.CanonicalWindow, 1452, dropBySize: true);
        link.DriveUntilCompleted(1);
        Assert.Equal(0, link.Client.PathMtuStatistics.CalibrationRejected);
        Assert.Equal(policy, link.Client.PathMtuStatistics.SizingPolicy);

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 400);
        TransportCounters before = link.Client.Statistics();
        List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddMilliseconds(10));
        TransportCounters after = link.Client.Statistics();

        byte[] wire = Assert.Single(sent);
        Assert.Equal(533, wire.Length);
        Assert.Equal(expectFragment ? 1 : 0, after.FragFramesSent - before.FragFramesSent);
        Assert.Equal(expectFragment ? 0 : 1, after.DataFramesSent - before.DataFramesSent);

        link.Send(sent, fromClient: true);
        Assert.Equal(packet, Assert.Single(link.Server.TakeReady()).Payload);
        Assert.Equal(0, link.Server.Statistics().MalformedFrames);
    }

    [Fact]
    public void FecSession_ReservesRepairHeadroom_AndKeepsSourcesAndRepairsOutOfTheWindow()
    {
        TransportOptions options = DirectOptions() with
        {
            FecEnabled = true,
            FecRepairs = 2,
            FecFlushInterval = TimeSpan.FromMilliseconds(25),
            HarqEnabled = true,
            ReorderEnabled = true,
            ReorderHold = TimeSpan.FromMilliseconds(10),
        };
        var link = new DirectLink(options, PathMtuWire.CanonicalWindow, 900, dropBySize: true);
        link.DriveUntilCompleted(1);

        TransportPathMtuStatistics client = link.Client.PathMtuStatistics;
        Assert.True(client.Found);
        Assert.Equal(900, client.MaxWire);
        Assert.Equal(3, client.FecReserve);
        Assert.Equal(897, client.EffectiveMaxWire);
        Assert.Equal(0, client.CalibrationRejected);

        TransportPathMtuStatistics server = link.Server.PathMtuStatistics;
        Assert.Equal(900, server.MaxWire);
        Assert.Equal(3, server.FecReserve);
        Assert.Equal(897, server.EffectiveMaxWire);
        Assert.Equal(0, server.ShapeRejected);

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 400);
        TransportCounters beforeSend = link.Client.Statistics();
        List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddMilliseconds(10));
        Assert.All(sent, wire => Assert.True(wire.Length <= 900 && !(wire.Length >= 312 && wire.Length <= 532),
            "source frame " + wire.Length));
        link.Send(sent, fromClient: true);
        Assert.Equal(packet, Assert.Single(link.Server.TakeReady()).Payload);

        link.Step(link.Now.AddMilliseconds(50));
        Assert.True(link.Client.Statistics().FecRepairsSent > beforeSend.FecRepairsSent);
        Assert.NotEmpty(link.LastClientTickWireLengths);
        Assert.All(link.LastClientTickWireLengths, length =>
            Assert.True(length <= 900 && !(length >= 312 && length <= 532), "tick frame " + length));
        Assert.Equal(0, link.Client.Statistics().MalformedFrames);
        Assert.Equal(0, link.Server.Statistics().MalformedFrames);
    }

    [Fact]
    public async Task Loopback_DefaultCalibration_EmitsMaxSizeSingleDataFrameAndEchoes()
    {
        var serverOptions = new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions);
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(10),
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, clientOptions);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(startCts.Token);
        Assert.True(client.IsEstablished);

        await TestSupport.WaitUntilAsync(() => client.PathMtuStatistics.CompletedRuns >= 1, TimeSpan.FromSeconds(10), "calibration");
        await TestSupport.WaitUntilAsync(() =>
        {
            IReadOnlyList<ServerSessionInfo> sessions = server.Sessions;
            return sessions.Count == 1 && server.GetPathMtuStatistics(sessions[0].SessionId).ShapeApplied >= 1;
        }, TimeSpan.FromSeconds(5), "peer shape application");
        await Task.Delay(150);

        TransportPathMtuStatistics stats = client.PathMtuStatistics;
        Assert.False(stats.Found);
        Assert.False(stats.WindowActive);
        Assert.Equal(1452, stats.MaxWire);
        Assert.Equal(1452, stats.EffectiveMaxWire);
        Assert.True(stats.ProbeRequestsSent > 0);
        Assert.True(stats.ProbesReceived > 0);
        Assert.True(stats.NextDueUtc > DateTime.UtcNow);
        Assert.Equal(0, stats.CalibrationRejected);

        uint sessionId = server.Sessions[0].SessionId;
        Assert.True(server.GetPathMtuStatistics(sessionId).ShapeApplied >= 1);
        Assert.Equal(0, server.GetPathMtuStatistics(sessionId).ShapeRejected);

        // Raw IPv4 length 1424 + 24 wire overhead + short DATA header 4 = 1452, one DATA frame.
        byte[] maxPacket = TestSupport.V4("192.0.2.10", "198.51.100.7", 1404);
        var echo = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnDatagram(RawIpDatagram d) { if (d.Payload.AsSpan().SequenceEqual(maxPacket)) echo.TrySetResult(d); }
        client.DatagramReceived += OnDatagram;
        try
        {
            TransportCounters before = client.Statistics;
            await client.SendAsync(maxPacket);
            RawIpDatagram datagram = await TestSupport.WithTimeout(echo.Task);
            Assert.Equal(maxPacket, datagram.Payload);
            TransportCounters after = client.Statistics;
            Assert.Equal(1, after.DataFramesSent - before.DataFramesSent);
            Assert.Equal(0, after.FragFramesSent - before.FragFramesSent);
        }
        finally
        {
            client.DatagramReceived -= OnDatagram;
        }

        byte[] largePacket = TestSupport.V4("192.0.2.10", "198.51.100.7", 5000);
        var largeEcho = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnLarge(RawIpDatagram d) { if (d.Payload.AsSpan().SequenceEqual(largePacket)) largeEcho.TrySetResult(d); }
        client.DatagramReceived += OnLarge;
        try
        {
            await client.SendAsync(largePacket);
            RawIpDatagram datagram = await TestSupport.WithTimeout(largeEcho.Task);
            Assert.Equal(largePacket, datagram.Payload);
        }
        finally
        {
            client.DatagramReceived -= OnLarge;
        }
        Assert.Equal(0, client.Statistics.MalformedFrames);
        Assert.Equal(0, server.Statistics.MalformedFrames);
    }

    [Fact]
    public async Task Loopback_Ipv6DefaultCalibration_UsesReducedCeilingAndEchoesMaxSize()
    {
        if (!Socket.OSSupportsIPv6) return;
        var serverOptions = new TransportOptions { Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10) };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.IPv6Loopback, 0), serverOptions);
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("2001:db8::10"), 128) },
            ReorderHold = TimeSpan.FromMilliseconds(10),
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, clientOptions);
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(startCts.Token);
        Assert.True(client.IsEstablished);

        await TestSupport.WaitUntilAsync(() => client.PathMtuStatistics.CompletedRuns >= 1, TimeSpan.FromSeconds(10), "IPv6 calibration");
        await TestSupport.WaitUntilAsync(() =>
        {
            IReadOnlyList<ServerSessionInfo> sessions = server.Sessions;
            return sessions.Count == 1 && server.GetPathMtuStatistics(sessions[0].SessionId).ShapeApplied >= 2;
        }, TimeSpan.FromSeconds(5), "IPv6 peer shape application");
        await Task.Delay(150);

        TransportPathMtuStatistics stats = client.PathMtuStatistics;
        Assert.True(stats.Ipv6Path);
        Assert.Equal(1452, stats.ConfiguredMaxWire);
        Assert.Equal(1432, stats.MaxWire);
        Assert.Equal(1432, stats.EffectiveMaxWire);
        Assert.False(stats.Found);
        Assert.Equal(0, stats.CalibrationRejected);
        uint sessionId = server.Sessions[0].SessionId;
        Assert.True(server.GetPathMtuStatistics(sessionId).Ipv6Path);
        Assert.Equal(1432, server.GetPathMtuStatistics(sessionId).MaxWire);
        Assert.Equal(0, server.GetPathMtuStatistics(sessionId).ShapeRejected);

        // Raw IPv6 length 1404 + 24 wire overhead + short DATA header 4 = 1432.
        byte[] maxPacket = TestSupport.V6("2001:db8::10", "2001:db8::99", 1364);
        var echo = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnDatagram(RawIpDatagram d) { if (d.Payload.AsSpan().SequenceEqual(maxPacket)) echo.TrySetResult(d); }
        client.DatagramReceived += OnDatagram;
        try
        {
            TransportCounters before = client.Statistics;
            await client.SendAsync(maxPacket);
            RawIpDatagram datagram = await TestSupport.WithTimeout(echo.Task);
            Assert.Equal(maxPacket, datagram.Payload);
            TransportCounters after = client.Statistics;
            Assert.Equal(1, after.DataFramesSent - before.DataFramesSent);
            Assert.Equal(0, after.FragFramesSent - before.FragFramesSent);
        }
        finally
        {
            client.DatagramReceived -= OnDatagram;
        }
        Assert.Equal(0, client.Statistics.MalformedFrames);
        Assert.Equal(0, server.Statistics.MalformedFrames);
    }

    [Fact]
    public void DiscoveryDisabled_FindsTheDropWindowButKeepsTheConfiguredCeiling()
    {
        var link = new DirectLink(DirectOptions(discovery: false), PathMtuWire.CanonicalWindow, 1452, dropBySize: true);
        link.DriveUntilCompleted(1);
        TransportPathMtuStatistics stats = link.Client.PathMtuStatistics;
        Assert.True(stats.Enabled);
        Assert.False(stats.DiscoveryEnabled);
        Assert.True(stats.Found);
        Assert.Equal(312, stats.WindowLow);
        Assert.Equal(532, stats.WindowHigh);
        Assert.Equal(1452, stats.MaxWire);
        Assert.Equal(1452, stats.EffectiveMaxWire);
        Assert.Equal(0, stats.CalibrationRejected);
        Assert.Equal(312, link.Server.PathMtuStatistics.WindowLow);
        Assert.Equal(532, link.Server.PathMtuStatistics.WindowHigh);
    }

    [Fact]
    public void LossAtLongestWire_TriggersLook_AndReprobesAMovedPath()
    {
        var link = new DirectLink(DirectOptions(), default, 1452, dropBySize: true);
        link.DriveUntilCompleted(1);
        Assert.False(link.Client.PathMtuStatistics.Found);
        Assert.Equal(0, link.Client.PathMtuStatistics.LossLooks);
        DateTime firstDone = link.Now;
        Assert.True(link.Client.PathMtuStatistics.NextDueUtc > firstDone.AddMinutes(1));

        // The path now drops everything above 700 and everything in [312, 532].
        // The periodic calibration is minutes away; a burst of long packets should
        // make the receiver's cumulative reports show the longest wire vanished.
        link.Mtu = 700;
        link.Window = PathMtuWire.CanonicalWindow;
        byte[] big = TestSupport.V4("192.0.2.10", "198.51.100.7", 1440);
        byte[] small = TestSupport.V4("192.0.2.10", "198.51.100.7", 32);
        for (int i = 0; i < 80 && link.Client.PathMtuStatistics.LossLooks == 0; i++)
        {
            for (int j = 0; j < 8; j++)
                link.Send(link.Client.SendRawIp(big, link.Now.AddMilliseconds(10)), fromClient: true);
            link.Send(link.Client.SendRawIp(small, link.Now.AddMilliseconds(20)), fromClient: true);
            while (link.Server.ReadyCount > 0) link.Server.TakeReady();
            link.Step(link.Now.AddMilliseconds(300));
            while (link.Server.ReadyCount > 0) link.Server.TakeReady();
        }
        Assert.True(link.Client.PathMtuStatistics.LossLooks > 0, "cumulative reports should reveal vanished long packets");
        Assert.True(link.Client.PathMtuStatistics.NextDueUtc <= link.Now.AddSeconds(16),
            "the canary Look should be queued before the five-minute periodic recheck");

        link.DriveUntilCompleted(2);
        TransportPathMtuStatistics client = link.Client.PathMtuStatistics;
        Assert.True(client.Found);
        Assert.Equal(312, client.WindowLow);
        Assert.Equal(532, client.WindowHigh);
        Assert.Equal(700, client.MaxWire);
        Assert.Equal(700, client.EffectiveMaxWire);
        Assert.True(client.CompletedRuns >= 2);
        Assert.True(client.CalibrationApplied >= 2);
        TransportPathMtuStatistics server = link.Server.PathMtuStatistics;
        Assert.Equal(312, server.WindowLow);
        Assert.Equal(532, server.WindowHigh);
        Assert.Equal(700, server.MaxWire);
        Assert.True(server.ShapeApplied >= 2);
        Assert.Equal(0, client.CalibrationRejected);
        Assert.Equal(0, server.ShapeRejected);
        Assert.Equal(0, link.Server.Statistics().MalformedFrames);
    }

    [Fact]
    public void FecPeerRest_PlainFallbackIsRepaddedOutOfTheDropWindow()
    {
        TransportOptions options = DirectOptions() with
        {
            FecEnabled = true,
            FecRepairs = 2,
            FecFlushInterval = TimeSpan.FromMilliseconds(25),
            HarqEnabled = true,
            ReorderEnabled = true,
            ReorderHold = TimeSpan.FromMilliseconds(10),
        };
        var link = new DirectLink(options, PathMtuWire.CanonicalWindow, 900, dropBySize: true);
        link.DriveUntilCompleted(1);
        Assert.Equal(900, link.Client.PathMtuStatistics.MaxWire);
        Assert.Equal(0, link.Client.PathMtuStatistics.CalibrationRejected);

        // The peer's FEC declaration grants Rest: little traffic is now sent as
        // plain DATA without the FEC source header. The wire must be repadded above
        // the drop window instead of shrinking from 533 into [312, 532].
        link.Client.ApplyFecDeclaration(2, (byte)(FieldCodec.FecFlagHarq | FieldCodec.FecFlagRest));
        link.Step(link.Now.AddMilliseconds(50));
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 400);
        TransportCounters before = link.Client.Statistics();
        List<byte[]> sent = link.Client.SendRawIp(packet, link.Now.AddMilliseconds(10));
        TransportCounters after = link.Client.Statistics();
        Assert.Single(sent);
        Assert.Equal(1, after.DataFramesSent - before.DataFramesSent);
        Assert.Equal(0, after.FecSourcesSent - before.FecSourcesSent);
        Assert.All(sent, wire => Assert.Equal(533, wire.Length));
        link.Send(sent, fromClient: true);
        Assert.Equal(packet, Assert.Single(link.Server.TakeReady()).Payload);
        Assert.Equal(0, link.Client.Statistics().MalformedFrames);
        Assert.Equal(0, link.Server.Statistics().MalformedFrames);
    }
}
