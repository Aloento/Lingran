using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class StreamWireShaperTests
{
    [Fact]
    public void CountedWireBytes_IncludesIpAndUdpHeadersForBothFamilies()
    {
        var v4 = new IPEndPoint(IPAddress.Loopback, 4000);
        var v6 = new IPEndPoint(IPAddress.IPv6Loopback, 4000);
        Assert.Equal(1028, StreamWireShaper.CountedWireBytes(1000, v4));
        Assert.Equal(1048, StreamWireShaper.CountedWireBytes(1000, v6));
        var mapped = new IPEndPoint(IPAddress.Parse("::ffff:127.0.0.1"), 4000);
        Assert.Equal(1028, StreamWireShaper.CountedWireBytes(1000, mapped));
    }

    [Fact]
    public void Shaper_ChargesWireBytes_NotPayload_AndAllowsOnlyAtDueTime()
    {
        var remote = new IPEndPoint(IPAddress.Loopback, 4000);
        var sent = new List<byte[]>();
        using var shaper = new StreamWireShaper(80_000, (wire, _) => sent.Add(wire), startWorker: false);
        byte[] a = new byte[1000]; a[0] = 1;
        byte[] b = new byte[1000]; b[0] = 2;
        int counted = StreamWireShaper.CountedWireBytes(a.Length, remote);
        Assert.Equal(1028, counted);
        Assert.True(shaper.Enqueue(1, a, remote, counted));
        Assert.Equal(1, shaper.DrainDue(0));
        Assert.Same(a, Assert.Single(sent));
        // 1028 bytes * 8 / 80000 bit/s = 102800000 ns. A payload-only charge
        // would be shorter; this also pins the exact no-catch-up start.
        Assert.Equal(102_800_000, shaper.FreeAtNanoseconds);
        Assert.Equal(0, shaper.DrainDue(102_799_999));
        Assert.True(shaper.Enqueue(2, b, remote, counted));
        Assert.Equal(1, shaper.DrainDue(102_800_000, limit: 1));
        Assert.Same(b, sent[1]);
        StreamWireShaperStatistics stats = shaper.Snapshot();
        Assert.Equal(2, stats.SentPackets);
        Assert.Equal(2056, stats.SentWireBytes);
        Assert.Equal(0, stats.QueuedPackets);
    }

    [Fact]
    public void Shaper_RoundRobinsAcrossActiveSessions_AndSkipsIdleClients()
    {
        var remote = new IPEndPoint(IPAddress.Loopback, 4000);
        var sent = new List<byte>();
        using var recorder = new StreamWireShaper(1_000_000_000, (wire, _) => sent.Add(wire[0]), startWorker: false);
        var wire1 = new byte[40]; wire1[0] = 1;
        var wire2 = new byte[40]; wire2[0] = 2;
        var wire3 = new byte[40]; wire3[0] = 3;
        var wire4 = new byte[40]; wire4[0] = 4;
        int bytes = StreamWireShaper.CountedWireBytes(40, remote);
        Assert.True(recorder.Enqueue(7, wire1, remote, bytes));
        Assert.True(recorder.Enqueue(7, wire2, remote, bytes));
        Assert.True(recorder.Enqueue(8, wire3, remote, bytes));
        Assert.True(recorder.Enqueue(8, wire4, remote, bytes));
        long now = 0;
        Assert.Equal(1, recorder.DrainDue(now, 1));
        now = recorder.FreeAtNanoseconds; Assert.Equal(1, recorder.DrainDue(now, 1));
        now = recorder.FreeAtNanoseconds; Assert.Equal(1, recorder.DrainDue(now, 1));
        now = recorder.FreeAtNanoseconds; Assert.Equal(1, recorder.DrainDue(now, 1));
        Assert.Equal(new byte[] { 1, 3, 2, 4 }, sent);
    }

    [Fact]
    public void Shaper_BoundsGlobalAndPerSessionQueues_AndRemovesClosedSessionPackets()
    {
        var remote = new IPEndPoint(IPAddress.Loopback, 4000);
        var sent = new List<byte>();
        using var shaper = new StreamWireShaper(1_000_000_000, (wire, _) => sent.Add(wire[0]), maxQueuedPackets: 3, maxQueuedPacketsPerSession: 2, startWorker: false);
        int bytes = StreamWireShaper.CountedWireBytes(40, remote);
        byte[] Wire(byte id) { var w = new byte[40]; w[0] = id; return w; }
        Assert.True(shaper.Enqueue(1, Wire(1), remote, bytes));
        Assert.True(shaper.Enqueue(1, Wire(2), remote, bytes));
        Assert.False(shaper.Enqueue(1, Wire(99), remote, bytes)); // per-session bound
        Assert.True(shaper.Enqueue(2, Wire(3), remote, bytes));
        Assert.False(shaper.Enqueue(3, Wire(98), remote, bytes)); // global bound
        StreamWireShaperStatistics full = shaper.Snapshot();
        Assert.Equal(3, full.QueuedPackets);
        Assert.Equal(2, full.QueuedSessions);
        Assert.Equal(2, full.DroppedQueueFull);
        shaper.RemoveSession(1);
        StreamWireShaperStatistics afterRemove = shaper.Snapshot();
        Assert.Equal(1, afterRemove.QueuedPackets);
        Assert.Equal(1, afterRemove.QueuedSessions);
        Assert.Equal(2, afterRemove.DroppedSessionClosed);
        Assert.Equal(1, shaper.DrainDue(shaper.FreeAtNanoseconds + 10_000_000_000, 10));
        Assert.Equal(new byte[] { 3 }, sent);
        Assert.True(shaper.Enqueue(1, Wire(4), remote, bytes));
    }

    [Fact]
    public async Task ShaperWorker_PacesSendOrderAndCountsEmittedPackets()
    {
        var remote = new IPEndPoint(IPAddress.Loopback, 4000);
        var sent = new ConcurrentQueue<byte>();
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var shaper = new StreamWireShaper(200_000, (wire, _) => { sent.Enqueue(wire[0]); if (sent.Count == 2) done.TrySetResult(); });
        int bytes = StreamWireShaper.CountedWireBytes(1000, remote); // 41.12 ms each
        var first = new byte[1000]; first[0] = 11;
        var second = new byte[1000]; second[0] = 22;
        var started = Stopwatch.GetTimestamp();
        Assert.True(shaper.Enqueue(1, first, remote, bytes));
        Assert.True(shaper.Enqueue(2, second, remote, bytes));
        await done.Task.WaitAsync(TimeSpan.FromSeconds(5));
        double elapsedMs = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
        Assert.True(elapsedMs >= 35, $"two full-wire datagrams should be spaced by at least ~41 ms; elapsed {elapsedMs:F1} ms");
        Assert.Equal(new byte[] { 11, 22 }, sent);
        Assert.Equal(2, shaper.Snapshot().SentPackets);
        Assert.Equal(2L * bytes, shaper.Snapshot().SentWireBytes);
    }

    [Fact]
    public async Task UdpTransportServer_StreamRateCap_PacesRealServerStreams_AndLeavesRawIpUnshaped()
    {
        var transport = new TransportOptions
        {
            Psk = TestSupport.Psk,
            ReorderHold = TimeSpan.FromMilliseconds(5),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            PathMtuCalibrationEnabled = false,
            PathMtuDiscoveryEnabled = false,
        };
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), transport, maxStreamWireBitsPerSecond: 100_000);
        await server.StartAsync();
        var clientOptions = new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5),
            ConnectTimeout = TimeSpan.FromSeconds(10),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            PathMtuCalibrationEnabled = false,
            PathMtuDiscoveryEnabled = false,
        };
        await using var client = new UdpTransportClient(server.LocalEndPoint, clientOptions);
        var streamArrivals = new ConcurrentQueue<(byte[] Payload, long Timestamp)>();
        client.StreamPacketReceived += packet => streamArrivals.Enqueue((packet.Payload, Stopwatch.GetTimestamp()));
        var rawArrivals = new ConcurrentQueue<RawIpDatagram>();
        client.DatagramReceived += packet => rawArrivals.Enqueue(packet);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await client.StartAsync(cts.Token);
        Assert.True(server.SupportsStream(client.SessionId));
        const uint token = 0x11223344;
        byte[] payload = new byte[1000];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 3);
        await server.SendStreamPacketAsync(client.SessionId, token, payload, 0);
        await server.SendStreamPacketAsync(client.SessionId, token, payload, 0);
        await TestSupport.WaitUntilAsync(() => streamArrivals.Count == 2, TimeSpan.FromSeconds(8), "two paced server stream frames");
        (byte[] firstPayload, long firstAt) = streamArrivals.ElementAt(0);
        (byte[] secondPayload, long secondAt) = streamArrivals.ElementAt(1);
        Assert.Equal(payload, firstPayload);
        Assert.Equal(payload, secondPayload);
        StreamWireShaperStatistics stats = server.StreamWireShaperStatistics;
        await TestSupport.WaitUntilAsync(() => server.StreamWireShaperStatistics.SentPackets == 2, TimeSpan.FromSeconds(3), "shaper sent stats");
        stats = server.StreamWireShaperStatistics;
        Assert.True(stats.Enabled);
        Assert.Equal(100_000, stats.MaxBitsPerSecond);
        Assert.Equal(2, stats.EnqueuedPackets);
        Assert.Equal(2, stats.SentPackets);
        Assert.Equal(stats.EnqueuedWireBytes, stats.SentWireBytes);
        Assert.True(stats.EnqueuedWireBytes > 2L * (payload.Length + 28), "the cap charges sealed frame plus IP and UDP headers, not just payload");
        double gapMs = (secondAt - firstAt) * 1000.0 / Stopwatch.Frequency;
        Assert.True(gapMs >= 70, $"two ~1 KB stream frames at 100 kbit/s must be paced; gap {gapMs:F1} ms");
        byte[] raw = TestSupport.V4("10.9.0.2", "198.51.100.7", 100);
        await server.SendAsync(client.SessionId, raw);
        await TestSupport.WaitUntilAsync(() => rawArrivals.Count == 1, TimeSpan.FromSeconds(3), "raw-IP server datagram");
        Assert.Equal(raw, rawArrivals.Single().Payload);
        StreamWireShaperStatistics afterRaw = server.StreamWireShaperStatistics;
        Assert.Equal(2, afterRaw.EnqueuedPackets);
        Assert.Equal(2, afterRaw.SentPackets);
        Assert.Equal(stats.EnqueuedWireBytes, afterRaw.EnqueuedWireBytes);
    }

    [Fact]
    public async Task UdpTransportServer_StreamRateCap_ChargesPreparedCarrierWireBytes_AndSendsOnShaperWorker()
    {
        var transport = new TransportOptions
        {
            Psk = TestSupport.Psk,
            ReorderHold = TimeSpan.FromMilliseconds(5),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            PathMtuCalibrationEnabled = false,
            PathMtuDiscoveryEnabled = false,
        };
        var keyring = TransportPeerKeyring.Create(null, TestSupport.Psk);
        await using var server = new UdpTransportServer(transport, keyring, null, maxStreamWireBitsPerSecond: 100_000);
        Assert.False(server.UdpListenerEnabled);
        await server.StartAsync();
        (MemoryCarrier clientCarrier, MemoryCarrier serverCarrier) = MemoryCarrier.CreatePair();
        await server.AcceptCarrierAsync(serverCarrier);
        await using var client = new UdpTransportClient(clientCarrier, new IPEndPoint(IPAddress.Parse("203.0.113.1"), 4444), new TransportOptions
        {
            Psk = TestSupport.Psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("10.9.0.2"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(5),
            ConnectTimeout = TimeSpan.FromSeconds(10),
            StreamLaneEnabled = true,
            StreamDatagramEnabled = true,
            StreamCap310Enabled = true,
            PathMtuCalibrationEnabled = false,
            PathMtuDiscoveryEnabled = false,
        });
        var arrivals = new ConcurrentQueue<long>();
        client.StreamPacketReceived += _ => arrivals.Enqueue(Stopwatch.GetTimestamp());
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(server.SupportsStream(client.SessionId));
        byte[] payload = new byte[1000]; payload[0] = 0x5A;
        await server.SendStreamPacketAsync(client.SessionId, 0x11223344, payload, 0);
        await server.SendStreamPacketAsync(client.SessionId, 0x11223344, payload, 0);
        await TestSupport.WaitUntilAsync(() => arrivals.Count == 2, TimeSpan.FromSeconds(8), "carrier stream frames");
        await TestSupport.WaitUntilAsync(() => server.StreamWireShaperStatistics.SentPackets == 2, TimeSpan.FromSeconds(3), "carrier shaper sent stats");
        int[] lengths = serverCarrier.PreparedStreamLengths.ToArray();
        Assert.Equal(2, lengths.Length);
        StreamWireShaperStatistics stats = server.StreamWireShaperStatistics;
        Assert.Equal(2, stats.EnqueuedPackets);
        Assert.Equal(lengths.Sum() + 2 * 28, stats.EnqueuedWireBytes);
        Assert.Equal(stats.EnqueuedWireBytes, stats.SentWireBytes);
        double gapMs = (arrivals.ElementAt(1) - arrivals.ElementAt(0)) * 1000.0 / Stopwatch.Frequency;
        Assert.True(gapMs >= 70, $"carrier STREAM frames must be paced on the shaper worker; gap {gapMs:F1} ms");
    }
}
