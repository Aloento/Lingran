using System.Collections.Concurrent;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

/// <summary>Deterministic and real-UDP coverage for opt-in per-path congestion control wiring.</summary>
public sealed class CongestionWiringTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static (LatestSession Client, LatestSession Server) CreatePair(TransportOptions options, uint sessionId = 0x11223344u)
    {
        byte[] c2s = Enumerable.Repeat((byte)0x61, 32).ToArray();
        byte[] s2c = Enumerable.Repeat((byte)0x62, 32).ToArray();
        var client = LatestSession.Adopt(new TransportNegotiatedSession(sessionId, true, LatestCapabilities.Offered, c2s, s2c),
            options, T0, TimeSpan.FromMilliseconds(10));
        var server = LatestSession.Adopt(new TransportNegotiatedSession(sessionId, false, LatestCapabilities.Offered, c2s, s2c),
            options, T0, TimeSpan.FromMilliseconds(10));
        return (client, server);
    }

    private static TransportOptions DirectOptions(bool cc, int maxDatagrams = 256, int maxBytes = 1_048_576, TimeSpan? maxWait = null) => new()
    {
        Psk = TestSupport.Psk,
        UdpListenerEnabled = false,
        ReorderEnabled = false,
        RequireDeclaredSource = false,
        KeepaliveInterval = TimeSpan.FromMinutes(5),
        CongestionControlEnabled = cc,
        CongestionQueueMaxDatagrams = maxDatagrams,
        CongestionQueueMaxBytes = maxBytes,
        CongestionMaxPacingWait = maxWait ?? TimeSpan.FromMilliseconds(50),
    };

    [Fact]
    public void DirectSessionPair_ReportEstablishesRateThenQueueDelaysDrainsAndEnforcesDatagramBound()
    {
        TransportOptions options = DirectOptions(true, maxDatagrams: 2);
        (LatestSession client, LatestSession server) = CreatePair(options);
        Assert.True(client.CongestionControlEnabled);
        Assert.True(client.CongestionStatistics.Enabled);

        byte[] first = TestSupport.V4("10.9.0.2", "198.51.100.7", 80, 0x11);
        List<byte[]> sent = client.SendRawIp(first, T0);
        Assert.Single(sent);
        Assert.Empty(server.HandleDatagram(sent[0], T0.AddMilliseconds(5)));
        RawIpDatagram serverPacket = Assert.Single(server.TakeReady());
        Assert.Equal(first, serverPacket.Payload);
        // The first authenticated datagram carries the Every declaration. A following
        // datagram is what makes a periodic report due; no report is fabricated by the test.
        byte[] warmup = TestSupport.V4("10.9.0.2", "198.51.100.7", 60, 0x12);
        List<byte[]> warmupSent = client.SendRawIp(warmup, T0.AddMilliseconds(6));
        List<byte[]> replies = server.HandleDatagram(Assert.Single(warmupSent), T0.AddMilliseconds(10));
        Assert.NotEmpty(replies);
        Assert.Equal(warmup, Assert.Single(server.TakeReady()).Payload);
        Assert.Empty(client.HandleDatagram(replies[0], T0.AddMilliseconds(15)));

        TransportCongestionPathStatistics estimated = client.CongestionStatistics.Paths[0];
        Assert.True(estimated.HasReport, "acknowledgement report reached estimator");
        Assert.True(estimated.Srtt > TimeSpan.Zero);
        Assert.True(estimated.PacingRate > 0);
        Assert.True(client.CongestionStatistics.Paths[1].HasReport == false);

        byte[] second = TestSupport.V4("10.9.0.2", "198.51.100.8", 90, 0x21);
        Assert.Empty(client.SendRawIp(second, T0.AddMilliseconds(16)));
        Assert.Equal(1, client.CongestionStatistics.QueuedDatagrams);
        Assert.Equal(second.Length, client.CongestionStatistics.QueuedBytes);
        Assert.Equal(1, client.Statistics().CongestionDelayed);

        byte[] third = TestSupport.V4("10.9.0.2", "198.51.100.9", 100, 0x31);
        Assert.Empty(client.SendRawIp(third, T0.AddMilliseconds(16)));
        Assert.Equal(2, client.CongestionStatistics.QueuedDatagrams);

        byte[] fourth = TestSupport.V4("10.9.0.2", "198.51.100.10", 110, 0x41);
        Assert.Empty(client.SendRawIp(fourth, T0.AddMilliseconds(16)));
        Assert.Equal(2, client.CongestionStatistics.QueuedDatagrams);
        Assert.Equal(1, client.Statistics().CongestionQueueDropped);

        var delivered = new List<byte[]>();
        DateTime now = T0.AddMilliseconds(16);
        for (int i = 0; i < 20 && client.CongestionStatistics.QueuedDatagrams > 0; i++)
        {
            now = now.AddMilliseconds(20);
            foreach (byte[] wire in client.Tick(now))
            {
                List<byte[]> followups = server.HandleDatagram(wire, now.AddMilliseconds(1));
                if (followups.Count > 0) _ = client.HandleDatagram(followups[0], now.AddMilliseconds(2));
            }
            foreach (RawIpDatagram packet in server.TakeReady()) delivered.Add(packet.Payload);
        }
        Assert.Equal(0, client.CongestionStatistics.QueuedDatagrams);
        Assert.Equal(0, client.CongestionStatistics.QueuedBytes);
        Assert.Equal(2, delivered.Count);
        Assert.Equal(second, delivered[0]);
        Assert.Equal(third, delivered[1]);
        Assert.DoesNotContain(fourth, delivered);

        // A forced-path item accepted while the path was active is dropped after that
        // path becomes disabled; it never leaks onto path 0.
        DateTime pathOneTime = now.AddMilliseconds(100);
        client.EnablePath(1);
        List<byte[]> pathOneA = client.SendPayload(new byte[] { 1, 2, 3, 4 }, 1, pathOneTime);
        List<byte[]> pathOneReplies = server.HandleDatagram(Assert.Single(pathOneA), pathOneTime.AddMilliseconds(5));
        Assert.NotEmpty(pathOneReplies);
        _ = client.HandleDatagram(pathOneReplies[0], pathOneTime.AddMilliseconds(10));
        Assert.True(client.CongestionStatistics.Paths[1].HasReport);
        List<byte[]> pathOneB = client.SendPayload(new byte[] { 5, 6, 7, 8 }, 1, pathOneTime.AddMilliseconds(11));
        _ = server.HandleDatagram(Assert.Single(pathOneB), pathOneTime.AddMilliseconds(15));
        // Drain whatever token allowance remains at this instant until the next item
        // is genuinely paced (not sent immediately) while path 1 is still enabled.
        List<byte[]> refused = new();
        for (int i = 0; i < 128; i++)
        {
            refused = client.SendPayload(new byte[1000], 1, pathOneTime.AddMilliseconds(12));
            if (refused.Count == 0) break;
        }
        Assert.Empty(refused);
        Assert.True(client.CongestionStatistics.QueuedDatagrams > 0);
        client.DisablePath(1);
        _ = client.Tick(pathOneTime.AddMilliseconds(12));
        Assert.Equal(1, client.Statistics().CongestionPathDropped);
        Assert.Equal(0, client.CongestionStatistics.QueuedDatagrams);
    }

    [Fact]
    public void DirectSessionPair_ShortMaxPacingWaitShedsAfterEstimate_AndDefaultOffHasNoState()
    {
        TransportOptions options = DirectOptions(true, maxWait: TimeSpan.FromTicks(1));
        (LatestSession client, LatestSession server) = CreatePair(options);
        byte[] first = TestSupport.V4("10.9.0.2", "198.51.100.7", 80, 0x51);
        List<byte[]> sent = client.SendRawIp(first, T0);
        Assert.Empty(server.HandleDatagram(sent[0], T0.AddMilliseconds(5)));
        Assert.Equal(first, Assert.Single(server.TakeReady()).Payload);
        byte[] warmup = TestSupport.V4("10.9.0.2", "198.51.100.7", 60, 0x53);
        List<byte[]> warmupSent = client.SendRawIp(warmup, T0.AddMilliseconds(6));
        List<byte[]> replies = server.HandleDatagram(Assert.Single(warmupSent), T0.AddMilliseconds(10));
        Assert.NotEmpty(replies);
        Assert.Empty(client.HandleDatagram(replies[0], T0.AddMilliseconds(15)));
        Assert.True(client.CongestionStatistics.Paths[0].HasReport);
        byte[] oversized = TestSupport.V4("10.9.0.2", "198.51.100.8", 200, 0x52);
        Assert.Empty(client.SendRawIp(oversized, T0.AddMilliseconds(16)));
        Assert.Equal(1, client.Statistics().CongestionShed);
        Assert.Equal(0, client.CongestionStatistics.QueuedDatagrams);
        Assert.Equal(warmup, Assert.Single(server.TakeReady()).Payload);

        (LatestSession plainClient, LatestSession plainServer) = CreatePair(DirectOptions(false));
        Assert.False(plainClient.CongestionControlEnabled);
        Assert.False(plainClient.CongestionStatistics.Enabled);
        Assert.Empty(plainClient.CongestionStatistics.Paths);
        List<byte[]> raw = plainClient.SendRawIp(first, T0);
        Assert.Single(raw);
        _ = plainServer.HandleDatagram(raw[0], T0.AddMilliseconds(5));
        Assert.Equal(first, Assert.Single(plainServer.TakeReady()).Payload);
    }

    [Fact]
    public async Task RealUdpLoopback_CongestionEnabled_BothEndsEchoAndExposePerPathDiagnostics()
    {
        var serverOptions = new TransportOptions
        {
            Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10), CongestionControlEnabled = true,
        };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), serverOptions);
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk, ReorderHold = TimeSpan.FromMilliseconds(10), CongestionControlEnabled = true,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, clientOptions);
        var echoSignal = new SemaphoreSlim(0, 32);
        var echoes = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += d => { echoes.Enqueue(d); echoSignal.Release(); };
        using var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(startCts.Token);
        Assert.True(client.CongestionControlEnabled);
        Assert.True(client.CongestionStatistics.Enabled);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].ClientPrefixes.Count == 1,
            TimeSpan.FromSeconds(5), "CC server session");
        uint sessionId = client.SessionId;
        Assert.True(server.IsCongestionControlEnabled(sessionId));

        for (int i = 0; i < 8; i++)
        {
            byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 400 + i * 137, (byte)(0x60 + i));
            await client.SendAsync(packet);
            RawIpDatagram echo = await TestSupport.WithTimeout(Task.Run(async () =>
            {
                if (!await echoSignal.WaitAsync(TimeSpan.FromSeconds(12))) throw new TimeoutException("echo signal");
                Assert.True(echoes.TryDequeue(out RawIpDatagram? got));
                return got!;
            }));
            Assert.Equal(packet, echo.Payload);
        }
        // Pacing can become positive one estimator update before the first bandwidth sample.
        // Pacing and bandwidth arrive on asynchronous estimator intervals. Allow ample time
        // when the whole test suite competes for CPU rather than treating load as a lost session.
        await TestSupport.WaitUntilAsync(() => client.CongestionStatistics.Paths.Any(p => p.Path == 0 && p.HasReport && p.PacingRate > 0 && p.Bandwidth > 0),
            TimeSpan.FromSeconds(30), "client measured path pacing and bandwidth");
        await TestSupport.WaitUntilAsync(() => server.GetCongestionStatistics(sessionId).Paths.Any(p => p.Path == 0 && p.HasReport && p.PacingRate > 0),
            TimeSpan.FromSeconds(30), "server measured path pacing");
        TransportCongestionPathStatistics clientPath = client.CongestionStatistics.Paths.Single(p => p.Path == 0);
        Assert.True(clientPath.PathEnabled);
        Assert.True(clientPath.Srtt > TimeSpan.Zero);
        Assert.True(clientPath.CongestionWindow > 0);
        Assert.True(clientPath.Bandwidth > 0);
        TransportCongestionPathStatistics serverPath = server.GetCongestionStatistics(sessionId).Paths.Single(p => p.Path == 0);
        Assert.True(serverPath.PathEnabled);
        Assert.True(serverPath.CongestionWindow > 0);
        Assert.True(client.Statistics.DataFramesReceived >= 8);
        Assert.True(server.Statistics.DataFramesReceived >= 8);
        Assert.Equal(0, client.CongestionStatistics.QueuedDatagrams);
    }
}
