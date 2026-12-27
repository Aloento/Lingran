using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

/// <summary>Deterministic multipath scheduling, WAYS attribution, COPY duplication, and summaries.</summary>
public sealed class StreamConnectionMultipathTests
{
    private sealed class TestClock { public long Now; }

    private sealed class ScriptedPathScheduler : IStreamSendScheduler
    {
        private readonly PriorityLatencyScheduler _inner = new(new StreamSendSchedulerOptions { MaxUrgentInFlightPackets = 64 });
        public int AllowedPackets;
        public int PreferredPath;

        public StreamSendDecision Choose(StreamSendDemand demand, IReadOnlyList<StreamPathView> paths)
        {
            if (AllowedPackets <= 0) return new StreamSendDecision(StreamSendClass.None, -1, false, 0);
            for (int i = 0; i < paths.Count; i++)
            {
                if (paths[i].PathId != PreferredPath || !paths[i].Available) continue;
                StreamSendDecision decision = _inner.Choose(demand, new[] { paths[i] });
                if (decision.Class != StreamSendClass.None) return decision;
            }
            return new StreamSendDecision(StreamSendClass.None, -1, false, 0);
        }

        public void OnSent(StreamPathView path, StreamSendClass trafficClass, long wireBytes)
        {
            _inner.OnSent(path, trafficClass, wireBytes);
            AllowedPackets = Math.Max(0, AllowedPackets - 1);
        }
    }

    private sealed class TwoPathBus
    {
        public TestClock Clock { get; } = new();
        public Queue<(byte Path, byte[] Bytes)> ToServer { get; } = new();
        public Queue<(byte Path, byte[] Bytes)> ToClient { get; } = new();
        public List<StreamPathEndpoint> ClientEndpoints { get; } = new();
        public List<StreamPathEndpoint> ServerEndpoints { get; } = new();
        public List<byte[]> UnexpectedClient { get; } = new();
        public List<byte[]> UnexpectedServer { get; } = new();
        public StreamConnection Client { get; }
        public StreamConnection Server { get; }

        public TwoPathBus(IStreamSendScheduler? scheduler = null, int maxCopies = 2)
        {
            ClientEndpoints.Add(new StreamPathEndpoint(0, data => ToServer.Enqueue(((byte)0, data.ToArray()))));
            ClientEndpoints.Add(new StreamPathEndpoint(1, data => ToServer.Enqueue(((byte)1, data.ToArray()))));
            ServerEndpoints.Add(new StreamPathEndpoint(0, data => ToClient.Enqueue(((byte)0, data.ToArray()))));
            ServerEndpoints.Add(new StreamPathEndpoint(1, data => ToClient.Enqueue(((byte)1, data.ToArray()))));
            Client = new StreamConnection(new StreamConnectionOptions
            {
                Reads312 = true,
                NowMilliseconds = () => Clock.Now,
                PathProvider = () => ClientEndpoints,
                SendScheduler = scheduler,
                MaxPacketCopies = maxCopies,
            }, data => UnexpectedClient.Add(data.ToArray()));
            Server = new StreamConnection(new StreamConnectionOptions
            {
                IsClient = false,
                Reads312 = true,
                NowMilliseconds = () => Clock.Now,
                PathProvider = () => ServerEndpoints,
                MaxPacketCopies = maxCopies,
            }, data => UnexpectedServer.Add(data.ToArray()));
        }

        public void Pump()
        {
            int guard = 0;
            while (ToServer.Count > 0 || ToClient.Count > 0)
            {
                if (++guard > 100000) throw new InvalidOperationException("multipath loopback did not settle");
                if (ToServer.Count > 0)
                {
                    var item = ToServer.Dequeue();
                    Server.ReceivePacket(item.Path, item.Bytes);
                }
                else
                {
                    var item = ToClient.Dequeue();
                    Client.ReceivePacket(item.Path, item.Bytes);
                }
            }
        }
    }

    private static async Task DrainAsync(TwoPathBus bus, ValueTask operation)
    {
        for (int i = 0; i < 3000 && !operation.IsCompleted; i++)
        {
            bus.Pump();
            bus.Client.Tick();
            bus.Server.Tick();
        }
        await operation.AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        bus.Pump();
    }

    private static (StreamConnection Connection, List<(byte Path, byte[] Bytes)> Sent, List<StreamPathEndpoint> Endpoints)
        CreateManual(TestClock clock, IStreamSendScheduler? scheduler, int maxCopies, bool isClient = true)
    {
        List<(byte Path, byte[] Bytes)> sent = new();
        List<StreamPathEndpoint> endpoints = new()
        {
            new StreamPathEndpoint(0, data => sent.Add(((byte)0, data.ToArray()))),
            new StreamPathEndpoint(1, data => sent.Add(((byte)1, data.ToArray()))),
        };
        StreamConnection connection = new(new StreamConnectionOptions
        {
            IsClient = isClient,
            Reads312 = true,
            NowMilliseconds = () => clock.Now,
            PathProvider = () => endpoints,
            SendScheduler = scheduler,
            MaxPacketCopies = maxCopies,
        }, _ => throw new InvalidOperationException("the fallback sender must not be used while paths are offered"));
        return (connection, sent, endpoints);
    }

    private static void Report(StreamConnection connection, TallyFrame tally, WaysFrame? ways = null)
    {
        StreamFrame[] frames = ways is null ? new StreamFrame[] { tally } : new StreamFrame[] { tally, ways };
        connection.ReceivePacket(StreamPacket.ReportOnly(frames).Encode());
    }

    [Fact]
    public async Task TrafficSpreadsAcrossPathsWithIndependentSummaries()
    {
        TwoPathBus bus = new(maxCopies: 0);
        ValueTask<StreamChannel> accepting = bus.Server.AcceptAsync();
        StreamChannel local = bus.Client.Open("bulk");
        byte[] payload = new byte[96 * 1024];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 31 + 7);

        ValueTask write = local.WriteAsync(payload);
        for (int i = 0; i < 1000 && !write.IsCompleted; i++)
        {
            bus.Pump();
            bus.Client.Tick();
            bus.Server.Tick();
        }
        await write.AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        bus.Pump();

        StreamChannel remote = await accepting.AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        byte[] received = new byte[payload.Length];
        int total = 0;
        while (total < received.Length)
        {
            int read = await remote.ReadAsync(received.AsMemory(total)).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(read > 0);
            total += read;
        }
        Assert.Equal(payload, received);
        Assert.Empty(bus.UnexpectedClient);
        Assert.Empty(bus.UnexpectedServer);

        IReadOnlyList<StreamPathStatistics> stats = bus.Client.GetPathStatistics();
        Assert.Equal(new byte[] { 0, 1 }, stats.Select(item => item.PathId).ToArray());
        Assert.All(stats, item =>
        {
            Assert.True(item.PacketsSent > 0, "ordinary data should use both offered paths when the first window fills");
            Assert.True(item.WireBytesSent > 0);
            Assert.True(item.CongestionWindowBytes >= 16384);
            Assert.True(item.EstimatedBandwidthBytesPerSecond >= 0);
            Assert.True(item.SmoothedRoundTripMilliseconds >= 0);
        });
        Assert.True(stats.Sum(item => item.WireBytesSent) > payload.Length);
    }

    [Fact]
    public async Task RouteChangesHideDoubtfulPathsAndRetainEstimatorStateById()
    {
        TwoPathBus bus = new(maxCopies: 0);
        StreamPathEndpoint original0 = bus.ClientEndpoints[0];
        StreamPathEndpoint original1 = bus.ClientEndpoints[1];
        StreamChannel channel = bus.Client.Open("route");
        await channel.WriteAsync(new byte[100]);
        bus.Pump();
        StreamPathStatistics before = bus.Client.GetPathStatistics().Single(item => item.PathId == 0);
        Assert.True(before.PacketsSent >= 1);
        Assert.Equal(0, bus.Client.GetPathStatistics().Single(item => item.PathId == 1).PacketsSent);

        // A suspected failure is usable only when no non-doubtful route is available.
        bus.ClientEndpoints.Clear();
        bus.ClientEndpoints.Add(original0 with { Doubt = true });
        bus.ClientEndpoints.Add(original1);
        long path0Before = before.PacketsSent;
        long path1Before = bus.Client.GetPathStatistics().Single(item => item.PathId == 1).PacketsSent;
        await channel.WriteAsync(new byte[200]);
        bus.Pump();
        StreamPathStatistics doubtful = bus.Client.GetPathStatistics().Single(item => item.PathId == 0);
        Assert.True(doubtful.Available);
        Assert.True(doubtful.Doubt);
        Assert.Equal(path0Before, doubtful.PacketsSent);
        Assert.True(bus.Client.GetPathStatistics().Single(item => item.PathId == 1).PacketsSent > path1Before);

        // Empty offers mean outage: work stays queued and no fallback path is invented.
        bus.ClientEndpoints.Clear();
        long path0Outage = doubtful.PacketsSent;
        long path1Outage = bus.Client.GetPathStatistics().Single(item => item.PathId == 1).PacketsSent;
        ValueTask blocked = channel.WriteAsync(new byte[64]);
        bus.Client.Tick();
        Assert.Equal(path0Outage, bus.Client.GetPathStatistics().Single(item => item.PathId == 0).PacketsSent);
        Assert.Equal(path1Outage, bus.Client.GetPathStatistics().Single(item => item.PathId == 1).PacketsSent);
        Assert.Empty(bus.UnexpectedClient);

        // Reoffering id 0 resumes the same estimator and pacing account instead of starting anew.
        bus.ClientEndpoints.Add(original0);
        bus.Client.Tick();
        await DrainAsync(bus, blocked);
        StreamPathStatistics resumed = bus.Client.GetPathStatistics().Single(item => item.PathId == 0);
        Assert.True(resumed.PacketsSent > path0Outage);
        StreamPathStatistics stillAbsent = bus.Client.GetPathStatistics().Single(item => item.PathId == 1);
        Assert.False(stillAbsent.Available);
        Assert.Equal(path1Outage, stillAbsent.PacketsSent);
        Assert.Equal(2, bus.Client.GetPathStatistics().Count);
    }

    [Fact]
    public async Task ShortBulkCopyUsesAnotherPathAndSharesExactOwnBytesWithoutANewNumber()
    {
        TestClock clock = new();
        (StreamConnection connection, List<(byte Path, byte[] Bytes)> sent, _) = CreateManual(clock, scheduler: null, maxCopies: 2);
        StreamChannel channel = connection.Open("copy");
        await channel.WriteAsync(new byte[120]);

        List<(byte Path, StreamPacket Packet, byte[] Bytes)> parsed = sent
            .Select(item => (item.Path, Packet: StreamPacket.Parse(item.Bytes), item.Bytes)).ToList();
        var dataPackets = parsed.Where(item => item.Packet.Frames.OfType<StreamDataFrame>().Any()).ToList();
        Assert.Equal(2, dataPackets.Count);
        var original = dataPackets.Single(item => item.Packet.ReportFrames.Count == 0);
        var copy = dataPackets.Single(item => item.Packet.ReportFrames.Count > 0);
        Assert.NotEqual(original.Path, copy.Path);
        Assert.Equal(original.Packet.PacketNumber, copy.Packet.PacketNumber);
        Assert.Equal(original.Packet.Below, copy.Packet.Below);
        Assert.NotEmpty(copy.Packet.ReportFrames);
        Assert.All(copy.Packet.ReportFrames, frame => Assert.IsType<CopyFrame>(frame));
        Assert.True(copy.Packet.OwnPart.AsSpan().SequenceEqual(original.Packet.OwnPart));
        Assert.Equal(120, original.Packet.Frames.OfType<StreamDataFrame>().Single().Data.Length);

        IReadOnlyList<StreamPathStatistics> stats = connection.GetPathStatistics();
        StreamPathStatistics originalStats = stats.Single(item => item.PathId == original.Path);
        StreamPathStatistics copyStats = stats.Single(item => item.PathId == copy.Path);
        Assert.True(originalStats.PacketsSent >= 2); // OPEN and the numbered data packet
        Assert.Equal(0, copyStats.PacketsSent);
        Assert.Equal(1, copyStats.CopiesSent);
        Assert.Equal(copy.Bytes.Length + 28, copyStats.WireBytesSent);
        Assert.Equal(0, copyStats.InFlightBytes);
        Assert.Equal(0, originalStats.CopiesSent);
        Assert.Equal(sent.Count, (int)(originalStats.PacketsSent + copyStats.PacketsSent + copyStats.CopiesSent));

        // A connection that forbids copies sends the same short work just once.
        (StreamConnection noCopy, List<(byte Path, byte[] Bytes)> plain, _) = CreateManual(clock, scheduler: null, maxCopies: 0);
        StreamChannel plainChannel = noCopy.Open("copy");
        await plainChannel.WriteAsync(new byte[120]);
        Assert.Single(plain.Select(item => StreamPacket.Parse(item.Bytes)),
            packet => packet.Frames.OfType<StreamDataFrame>().Any());
        Assert.All(noCopy.GetPathStatistics(), item => Assert.Equal(0, item.CopiesSent));
    }

    [Fact]
    public async Task ReceiverAcceptsCopiedPacketBeforeOriginalWithoutDoubleDelivery()
    {
        TestClock clock = new();
        (StreamConnection client, List<(byte Path, byte[] Bytes)> sent, _) = CreateManual(clock, scheduler: null, maxCopies: 2);
        List<byte[]> serverWire = new();
        List<StreamPathEndpoint> serverPaths = new()
        {
            new StreamPathEndpoint(0, data => serverWire.Add(data.ToArray())),
            new StreamPathEndpoint(1, data => serverWire.Add(data.ToArray())),
        };
        StreamConnection server = new(new StreamConnectionOptions
        {
            IsClient = false, Reads312 = true, NowMilliseconds = () => clock.Now,
            PathProvider = () => serverPaths, MaxPacketCopies = 0,
        }, _ => throw new InvalidOperationException("server path provider should be used"));
        StreamChannel channel = client.Open("copy");
        byte[] payload = new byte[120];
        await channel.WriteAsync(payload);

        var parsed = sent.Select(item => (item.Path, Packet: StreamPacket.Parse(item.Bytes))).ToList();
        var open = parsed.Single(item => item.Packet.Frames.OfType<OpenFrame>().Any());
        var data = parsed.Where(item => item.Packet.Frames.OfType<StreamDataFrame>().Any()).ToList();
        var original = data.Single(item => item.Packet.ReportFrames.Count == 0);
        var copy = data.Single(item => item.Packet.ReportFrames.Count > 0);

        // The copy reaches the receiver first, then the original arrives later as a duplicate.
        server.ReceivePacket(open.Path, open.Packet.Encode());
        ValueTask<StreamChannel> accepting = server.AcceptAsync();
        server.ReceivePacket(copy.Path, copy.Packet.Encode());
        server.ReceivePacket(original.Path, original.Packet.Encode());
        StreamChannel remote = await accepting.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        byte[] received = new byte[256];
        int read = await remote.ReadAsync(received).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(payload, received[..read]);
        Task<int> second = remote.ReadAsync(new byte[1]).AsTask();
        Assert.False(second.IsCompleted, "the original must be treated as a copy, not delivered a second time");
        server.Close();
        await Assert.ThrowsAnyAsync<StreamConnectionClosedException>(async () => await second);
    }

    [Fact]
    public void ReceiverDefersGapsAndAnnouncesOnlyProgressAheadOfCommonSettlement()
    {
        TestClock clock = new();
        (StreamConnection receiver, List<(byte Path, byte[] Bytes)> sent, _) = CreateManual(clock, scheduler: null, maxCopies: 0, isClient: false);

        receiver.ReceivePacket(0, StreamPacket.Create(1, 0, new StreamFrame[] { new PingFrame() }).Encode());
        TallyFrame first = Assert.IsType<TallyFrame>(StreamPacket.Parse(sent[^1].Bytes).ReportFrames[0]);
        Assert.Equal(2UL, first.Settled);
        Assert.Equal(2UL, first.Next);
        Assert.DoesNotContain(StreamPacket.Parse(sent[^1].Bytes).ReportFrames, frame => frame is WaysFrame);

        // Number 3 arrives on path 1 while number 2 is still outstanding on path 0.
        clock.Now = 100;
        sent.Clear();
        receiver.ReceivePacket(1, StreamPacket.Create(3, 2, new StreamFrame[] { new PingFrame() }).Encode());
        StreamPacket partial = StreamPacket.Parse(sent[^1].Bytes);
        TallyFrame gap = Assert.IsType<TallyFrame>(partial.ReportFrames[0]);
        Assert.Equal(3UL, gap.Largest);
        Assert.Equal(2UL, gap.Settled);
        Assert.Equal(2UL, gap.Next);
        WaysFrame ways = Assert.IsType<WaysFrame>(Assert.Single(partial.ReportFrames.OfType<WaysFrame>()));
        WaysProgress progress = Assert.Single(ways.Paths);
        Assert.Equal((byte)1, progress.PathId);
        Assert.Equal(0UL, progress.OldestOutstanding); // largest+1 - path below = 4 - 4

        // No new arrival is needed: the grace timer sends a report that settles the gap.
        clock.Now = 150;
        sent.Clear();
        receiver.Tick();
        StreamPacket timedOut = StreamPacket.Parse(Assert.Single(sent).Bytes);
        TallyFrame settled = Assert.IsType<TallyFrame>(timedOut.ReportFrames[0]);
        Assert.Equal(3UL, settled.Largest);
        Assert.Equal(4UL, settled.Settled);
        Assert.Equal(2UL, settled.Next);
        Assert.DoesNotContain(timedOut.ReportFrames, frame => frame is WaysFrame);

        // The missing packet finally arrives, closing the contiguous watermark as well.
        clock.Now = 160;
        sent.Clear();
        receiver.ReceivePacket(0, StreamPacket.Create(2, 1, new StreamFrame[] { new PingFrame() }).Encode());
        StreamPacket complete = StreamPacket.Parse(sent[^1].Bytes);
        TallyFrame arrived = Assert.IsType<TallyFrame>(complete.ReportFrames[0]);
        Assert.Equal(4UL, arrived.Settled);
        Assert.Equal(4UL, arrived.Next);
        Assert.DoesNotContain(complete.ReportFrames, frame => frame is WaysFrame);
    }

    [Fact]
    public void LateArrivalExtendsGraceForLaterGapsAtTheReceiver()
    {
        TestClock clock = new();
        (StreamConnection receiver, List<(byte Path, byte[] Bytes)> sent, _) = CreateManual(clock, scheduler: null, maxCopies: 0, isClient: false);
        receiver.ReceivePacket(0, StreamPacket.Create(1, 0, new StreamFrame[] { new PingFrame() }).Encode());
        clock.Now = 10;
        receiver.ReceivePacket(1, StreamPacket.Create(3, 2, new StreamFrame[] { new PingFrame() }).Encode());
        clock.Now = 200;
        receiver.ReceivePacket(0, StreamPacket.Create(2, 1, new StreamFrame[] { new PingFrame() }).Encode());
        TallyFrame caughtUp = Assert.IsType<TallyFrame>(StreamPacket.Parse(sent[^1].Bytes).ReportFrames[0]);
        Assert.Equal(3UL, caughtUp.Largest);
        Assert.Equal(4UL, caughtUp.Settled);

        // Number 4 is missing and number 5 is on path 1. The 190 ms late arrival above now
        // buys a future gap the same grace; the older 50 ms default would have settled it.
        clock.Now = 210;
        sent.Clear();
        receiver.ReceivePacket(1, StreamPacket.Create(5, 4, new StreamFrame[] { new PingFrame() }).Encode());
        TallyFrame waiting = Assert.IsType<TallyFrame>(StreamPacket.Parse(sent[^1].Bytes).ReportFrames[0]);
        Assert.Equal(5UL, waiting.Largest);
        Assert.Equal(4UL, waiting.Settled);
        Assert.Equal(4UL, waiting.Next);
        Assert.Contains(StreamPacket.Parse(sent[^1].Bytes).ReportFrames, frame => frame is WaysFrame);

        clock.Now = 300;
        receiver.Tick();
        TallyFrame stillWaiting = Assert.IsType<TallyFrame>(StreamPacket.Parse(sent[^1].Bytes).ReportFrames[0]);
        Assert.Equal(4UL, stillWaiting.Settled); // 100 ms after the gap, less than its 190 ms grace
    }

    [Fact]
    public void PathOutageDuringAGapKeepsDeferredSettlement()
    {
        TestClock clock = new();
        (StreamConnection receiver, List<(byte Path, byte[] Bytes)> sent, List<StreamPathEndpoint> endpoints) =
            CreateManual(clock, scheduler: null, maxCopies: 0, isClient: false);
        StreamPathEndpoint original0 = endpoints[0];
        receiver.ReceivePacket(0, StreamPacket.Create(1, 0, new StreamFrame[] { new PingFrame() }).Encode());
        clock.Now = 10;
        receiver.ReceivePacket(1, StreamPacket.Create(3, 2, new StreamFrame[] { new PingFrame() }).Encode());
        sent.Clear();

        // Path 1 goes away while number 2 is still missing. Number 4 arriving on path 0 must
        // not make the receiver eagerly settle the common cursor past that hole.
        endpoints.Clear();
        endpoints.Add(original0);
        clock.Now = 20;
        receiver.ReceivePacket(0, StreamPacket.Create(4, 3, new StreamFrame[] { new PingFrame() }).Encode());
        StreamPacket report = StreamPacket.Parse(sent[^1].Bytes);
        TallyFrame tally = Assert.IsType<TallyFrame>(report.ReportFrames[0]);
        Assert.Equal(4UL, tally.Largest);
        Assert.Equal(2UL, tally.Settled);
        Assert.Equal(2UL, tally.Next);
        WaysFrame ways = Assert.IsType<WaysFrame>(Assert.Single(report.ReportFrames.OfType<WaysFrame>()));
        Assert.Contains(ways.Paths, item => item.PathId == 0 && item.OldestOutstanding == 0);
        Assert.Contains(ways.Paths, item => item.PathId == 1 && item.OldestOutstanding == 1);

        // After the grace window the gap is still settled by the timer and reported.
        clock.Now = 100;
        sent.Clear();
        receiver.Tick();
        TallyFrame settled = Assert.IsType<TallyFrame>(StreamPacket.Parse(Assert.Single(sent).Bytes).ReportFrames[0]);
        Assert.Equal(5UL, settled.Settled);
        Assert.Equal(2UL, settled.Next);
    }

    [Fact]
    public async Task WaysProgressRetiresOnlyPacketsThatWereSentOnThatPath()
    {
        TestClock clock = new();
        ScriptedPathScheduler scheduler = new() { PreferredPath = 0, AllowedPackets = 1 };
        (StreamConnection connection, List<(byte Path, byte[] Bytes)> sent, _) = CreateManual(clock, scheduler, maxCopies: 0);
        StreamChannel channel = connection.Open("ways");
        scheduler.PreferredPath = 1;
        scheduler.AllowedPackets = 1;
        await channel.WriteAsync(new byte[16]);
        Assert.Equal(2UL, connection.LastSentPacketNumber);
        Assert.Equal((byte)0, sent[0].Path);
        Assert.Equal((byte)1, sent[1].Path);

        // A copy of number 2 arrived on path 0. WAYS says path 0 passed both numbers, but number
        // 2's original went by path 1: only number 1 (sent on path 0) may be retired here.
        Report(connection, new TallyFrame(2, 2, 1, Array.Empty<TallyStripe>()),
            new WaysFrame(new[] { new WaysProgress(0, 0) }));
        StreamPathStatistics path0 = connection.GetPathStatistics().Single(item => item.PathId == 0);
        StreamPathStatistics path1 = connection.GetPathStatistics().Single(item => item.PathId == 1);
        Assert.Equal(0, path0.InFlightBytes);
        Assert.True(path1.InFlightBytes > 0);

        // The same report naming path 1 retires the original packet on path 1.
        Report(connection, new TallyFrame(2, 2, 1, Array.Empty<TallyStripe>()),
            new WaysFrame(new[] { new WaysProgress(1, 0) }));
        path1 = connection.GetPathStatistics().Single(item => item.PathId == 1);
        Assert.Equal(0, path1.InFlightBytes);
    }

    [Fact]
    public async Task AckSamplesUpdateOnlyThePathThatCarriedEachPacket()
    {
        TestClock clock = new();
        ScriptedPathScheduler scheduler = new() { PreferredPath = 0, AllowedPackets = 1 };
        (StreamConnection connection, List<(byte Path, byte[] Bytes)> sent, _) = CreateManual(clock, scheduler, maxCopies: 0);
        StreamChannel channel = connection.Open("rtt");
        clock.Now = 10;
        scheduler.PreferredPath = 1;
        scheduler.AllowedPackets = 1;
        await channel.WriteAsync(new byte[16]);
        Assert.Equal(2, sent.Count);
        Assert.Equal((byte)0, sent[0].Path);
        Assert.Equal((byte)1, sent[1].Path);

        clock.Now = 500;
        Report(connection, new TallyFrame(2, 2, 2, Array.Empty<TallyStripe>()));
        StreamPathStatistics path0 = connection.GetPathStatistics().Single(item => item.PathId == 0);
        StreamPathStatistics path1 = connection.GetPathStatistics().Single(item => item.PathId == 1);
        Assert.Equal(0, path0.InFlightBytes);
        Assert.True(path1.InFlightBytes > 0);
        Assert.InRange(path0.SmoothedRoundTripMilliseconds, 499.0, 501.0);
        Assert.Equal(0.0, path1.SmoothedRoundTripMilliseconds);

        clock.Now = 700;
        Report(connection, new TallyFrame(2, 3, 3, Array.Empty<TallyStripe>()));
        StreamPathStatistics path0After = connection.GetPathStatistics().Single(item => item.PathId == 0);
        StreamPathStatistics path1After = connection.GetPathStatistics().Single(item => item.PathId == 1);
        Assert.Equal(0, path1After.InFlightBytes);
        Assert.Equal(path0.SmoothedRoundTripMilliseconds, path0After.SmoothedRoundTripMilliseconds);
        Assert.InRange(path1After.SmoothedRoundTripMilliseconds, 689.0, 691.0);
        Assert.True(path0After.EstimatedBandwidthBytesPerSecond > 0);
        Assert.True(path1After.EstimatedBandwidthBytesPerSecond > 0);
        Assert.True(path0After.PacingRateBytesPerSecond > 0);
        Assert.True(path1After.PacingRateBytesPerSecond > 0);
    }

    [Fact]
    public async Task ConnectionWidensToAnUntriedPathOnlyAfterSteadyMainAndBacklog()
    {
        TestClock clock = new();
        (StreamConnection connection, List<(byte Path, byte[] Bytes)> sent, _) =
            CreateManual(clock, scheduler: null, maxCopies: 0);
        StreamChannel channel = connection.Open("widen");
        ValueTask write = channel.WriteAsync(new byte[256 * 1024]);
        Assert.True(write.IsCompleted);
        Assert.NotEmpty(sent);
        Assert.True(sent.All(item => item.Path == 0),
            $"initial roles: {string.Join(" | ", connection.GetPathStatistics())}; paths={string.Join(",", sent.Select(item => item.Path))}");

        int ackRounds = 0;
        while (ackRounds < 40 && sent.All(item => item.Path == 0))
        {
            clock.Now += 100;
            ulong largest = connection.LastSentPacketNumber;
            Report(connection, new TallyFrame(largest, largest + 1, largest + 1, Array.Empty<TallyStripe>()));
            connection.Tick();
            ackRounds++;
        }

        StreamPathStatistics path1 = connection.GetPathStatistics().Single(item => item.PathId == 1);
        Assert.Contains(sent, item => item.Path == 1);
        Assert.True(path1.IsTrialPath, $"path1={path1}, rounds={ackRounds}, sent={sent.Count}");
        Assert.True(path1.IsTrialActive, $"path1={path1}, rounds={ackRounds}, sent={sent.Count}");
        Assert.False(path1.IsHelpingPath, $"path1={path1}, rounds={ackRounds}, sent={sent.Count}");
        Assert.Equal((byte)0, connection.CapturePathMemory().MainPathId);

        // Keep delivering equal round trips. Once both routes have enough samples the
        // paired trial receives equal arrivals each interval and promotes the path to
        // helper through the unresolved-own-line fallback rather than an arbitrary count.
        int trialRounds = 0;
        while (trialRounds < 80 && !connection.GetPathStatistics().Single(item => item.PathId == 1).IsHelpingPath)
        {
            clock.Now += 100;
            ulong largest = connection.LastSentPacketNumber;
            Report(connection, new TallyFrame(largest, largest + 1, largest + 1, Array.Empty<TallyStripe>()));
            connection.Tick();
            trialRounds++;
        }
        StreamPathStatistics helper = connection.GetPathStatistics().Single(item => item.PathId == 1);
        Assert.True(helper.IsHelpingPath, $"helper={helper}, trialRounds={trialRounds}, sent={sent.Count}");
        Assert.True(helper.IsTrialPath == false);
        Assert.Equal((byte)0, connection.CapturePathMemory().MainPathId);
    }
}
