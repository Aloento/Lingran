using System.Text;
using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

public sealed class StreamConnectionReliabilityTests
{
    private static byte[] Utf8(string value) => Encoding.UTF8.GetBytes(value);

    private sealed class LoopClock { public long Now; }

    private sealed class WireTap
    {
        public Queue<byte[]> ClientToServer { get; } = new();
        public Queue<byte[]> ServerToClient { get; } = new();
        public List<byte[]> FromClient { get; } = new();
        public List<byte[]> FromServer { get; } = new();
        public Func<byte[], bool>? DropClientToServer { get; set; }
        public int DroppedFromClient { get; set; }
        public StreamConnection Client { get; set; } = null!;
        public StreamConnection Server { get; set; } = null!;

        public void SendFromClient(ReadOnlyMemory<byte> packet)
        {
            byte[] copy = packet.ToArray();
            FromClient.Add(copy);
            if (DropClientToServer is not null && DropClientToServer(copy))
            {
                DroppedFromClient++;
                return;
            }
            ClientToServer.Enqueue(copy);
        }

        public void SendFromServer(ReadOnlyMemory<byte> packet)
        {
            byte[] copy = packet.ToArray();
            FromServer.Add(copy);
            ServerToClient.Enqueue(copy);
        }

        public void Pump()
        {
            int guard = 0;
            while (ClientToServer.Count > 0 || ServerToClient.Count > 0)
            {
                if (++guard > 100000) throw new InvalidOperationException("loopback pump did not settle");
                if (ClientToServer.Count > 0) Server.ReceivePacket(ClientToServer.Dequeue());
                else Client.ReceivePacket(ServerToClient.Dequeue());
            }
        }
    }

    private sealed record TestPair(StreamConnection Client, StreamConnection Server, WireTap Tap, LoopClock Clock);

    private static TestPair CreatePair(
        Func<LoopClock, StreamConnectionOptions>? clientOptions = null,
        Func<LoopClock, StreamConnectionOptions>? serverOptions = null)
    {
        LoopClock clock = new();
        StreamConnectionOptions client = clientOptions?.Invoke(clock) ?? new StreamConnectionOptions { NowMilliseconds = () => clock.Now };
        StreamConnectionOptions server = serverOptions?.Invoke(clock) ?? new StreamConnectionOptions { IsClient = false, NowMilliseconds = () => clock.Now };
        WireTap tap = new();
        StreamConnection clientConnection = new(client, tap.SendFromClient);
        StreamConnection serverConnection = new(server, tap.SendFromServer);
        tap.Client = clientConnection;
        tap.Server = serverConnection;
        return new TestPair(clientConnection, serverConnection, tap, clock);
    }

    private static async Task<(StreamChannel Local, StreamChannel Remote)> OpenAndAcceptAsync(TestPair pair, string address = "echo")
    {
        StreamChannel local = pair.Client.Open(address);
        ValueTask<StreamChannel> pending = pair.Server.AcceptAsync();
        pair.Tap.Pump();
        StreamChannel remote = await pending.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        return (local, remote);
    }

    private static List<StreamFrame> AllFrames(IEnumerable<byte[]> packets)
    {
        List<StreamFrame> frames = new();
        foreach (byte[] bytes in packets)
        {
            StreamPacket parsed = StreamPacket.Parse(bytes);
            frames.AddRange(parsed.ReportFrames);
            frames.AddRange(parsed.Frames);
        }
        return frames;
    }

    [Fact]
    public async Task WholeRepairFramesRecoverStripeWithOnlyOneMemberReceived()
    {
        TestPair pair = CreatePair(clientOptions: c => new StreamConnectionOptions { MaxPacketSize = 256, NowMilliseconds = () => c.Now });
        var (local, remote) = await OpenAndAcceptAsync(pair);
        ulong baseline = pair.Client.LastSentPacketNumber;
        byte[] payload = new byte[2500];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 7 + 3);

        pair.Tap.DropClientToServer = packet =>
        {
            StreamPacket parsed = StreamPacket.Parse(packet);
            if (parsed.PacketNumber == baseline + 1) return false;
            return parsed.PacketNumber > baseline && parsed.Frames.Any(f => f is MemberFrame);
        };

        await local.WriteAsync(payload);
        local.CompleteWrites();
        pair.Tap.Pump();
        Assert.True(pair.Tap.DroppedFromClient > 1);

        List<StreamPacket> clientPackets = pair.Tap.FromClient.Select(b => StreamPacket.Parse(b)).ToList();
        List<MemberFrame> members = clientPackets.Where(p => p.PacketNumber > baseline)
            .SelectMany(p => p.Frames.OfType<MemberFrame>()).ToList();
        int k = members.Select(m => m.Index).Distinct().Count();
        Assert.True(k > 2);
        ulong maxOffset = members.Max(m => m.Offset);

        List<WholeRepairFrame> repairs = AllFrames(pair.Tap.FromClient).OfType<WholeRepairFrame>().ToList();
        int needed = k - 1;
        Assert.True(repairs.Count >= needed);
        Assert.All(repairs, r =>
        {
            Assert.Equal((ulong)k, r.K);
            Assert.Equal(maxOffset, r.Span);
            Assert.Equal(repairs[0].Coded.Length, r.Coded.Length);
            Assert.Equal(baseline + 1, r.First);
        });
        for (int i = 0; i < needed; i++) Assert.Equal(StreamFec.RepairSeed(i), repairs[i].Seed);
        Assert.Equal(repairs.Count, repairs.Select(r => r.Seed).Distinct().Count());

        byte[] received = new byte[payload.Length];
        int offset = 0;
        while (offset < received.Length)
        {
            int n = await remote.ReadAsync(received.AsMemory(offset, Math.Min(311, received.Length - offset))).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(n > 0);
            offset += n;
        }
        Assert.Equal(payload, received);
        Assert.Equal(0, await remote.ReadAsync(new byte[3]).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(0, pair.Client.UnacknowledgedPacketCount);
    }

    [Fact]
    public async Task DatagramsAreDeliveredOnTheStreamWithoutByteOrdering()
    {
        TestPair pair = CreatePair();
        var (local, remote) = await OpenAndAcceptAsync(pair);
        local.SendDatagram(Utf8("one"));
        await local.WriteAsync(Utf8("abc"));
        local.SendDatagram(Utf8("two"));
        pair.Tap.Pump();

        Assert.Equal("one", Encoding.UTF8.GetString((await remote.ReadDatagramAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)))!));
        byte[] buffer = new byte[8];
        int n = await remote.ReadAsync(buffer);
        Assert.Equal(3, n);
        Assert.Equal("abc", Encoding.UTF8.GetString(buffer, 0, n));
        Assert.Equal("two", Encoding.UTF8.GetString((await remote.ReadDatagramAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)))!));

        Assert.Throws<ArgumentOutOfRangeException>(() => local.SendDatagram(new byte[pair.Client.MaxDatagramSize + 1]));
        local.CompleteWrites();
        Assert.Throws<InvalidOperationException>(() => local.SendDatagram(new byte[1]));
        pair.Tap.Pump();
        Assert.Equal(0, await remote.ReadAsync(buffer));
        Assert.Null(await remote.ReadDatagramAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Contains(pair.Tap.FromClient, p => StreamPacket.Parse(p).Frames.Any(f => f is DatagramFrame d && d.StreamId == 1 && d.Data.Span.SequenceEqual(Utf8("one"))));
    }

    [Fact]
    public async Task DatagramQueueIsBoundedAndDropsOldest()
    {
        TestPair pair = CreatePair();
        var (local, remote) = await OpenAndAcceptAsync(pair);
        for (int i = 0; i < 70; i++) local.SendDatagram(Utf8(i.ToString()));
        pair.Tap.Pump();

        List<string> delivered = new();
        while (true)
        {
            ValueTask<byte[]?> pending = remote.ReadDatagramAsync();
            if (!pending.IsCompleted) break;
            byte[]? data = await pending;
            if (data is null) break;
            delivered.Add(Encoding.UTF8.GetString(data));
        }
        Assert.Equal(64, delivered.Count);
        Assert.Equal("6", delivered[0]);
        Assert.Equal("69", delivered[^1]);
    }

    [Fact]
    public async Task RoundTripSampleTriggersAckFrequencyNegotiation()
    {
        TestPair pair = CreatePair();
        StreamChannel local = pair.Client.Open("echo");
        ValueTask<StreamChannel> pending = pair.Server.AcceptAsync();
        pair.Clock.Now = 50;
        pair.Tap.Pump();
        StreamChannel remote = await pending.AsTask().WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(50d, pair.Client.SmoothedRoundTripMilliseconds, 3);
        Assert.Equal(0d, pair.Server.SmoothedRoundTripMilliseconds, 3);
        AckFrequencyFrame frequency = Assert.Single(AllFrames(pair.Tap.FromClient).OfType<AckFrequencyFrame>());
        Assert.Equal(1UL, frequency.Sequence);
        Assert.Equal(4UL, frequency.Every);
        Assert.Equal(5000UL, frequency.DelayMicroseconds);
        Assert.Equal(4, pair.Server.PeerAckEvery);
        Assert.Equal(5000, pair.Server.PeerAckDelayMicroseconds);
        Assert.Equal(8, pair.Client.PeerAckEvery);
        Assert.Equal(5000, pair.Client.PeerAckDelayMicroseconds);
        Assert.False(local.IsReset);
        Assert.Equal(0, pair.Client.UnacknowledgedPacketCount);
    }

    [Fact]
    public async Task CongestionWindowHalvesOnReportedLossAndGrowsOnDelivery()
    {
        List<byte[]> sent = new();
        long now = 0;
        StreamConnection connection = new(new StreamConnectionOptions { NowMilliseconds = () => now }, p => sent.Add(p.ToArray()));
        StreamChannel channel = connection.Open("a");
        await channel.WriteAsync(Utf8("hello"));
        long initial = connection.CongestionWindow;
        Assert.Equal(16L * StreamProtocol.DefaultMaxPacketSize, initial);
        Assert.Equal(2, connection.UnacknowledgedPacketCount);

        connection.ReceivePacket(StreamPacket.ReportOnly(new TallyFrame(1, 2, 1, Array.Empty<TallyStripe>())).Encode());
        long afterLoss = Math.Max(2L * StreamProtocol.DefaultMaxPacketSize, initial / 2);
        Assert.Equal(afterLoss, connection.CongestionWindow);
        Assert.Equal(2, connection.UnacknowledgedPacketCount); // one lost member remains, plus its whole-symbol replacement
        Assert.Contains(AllFrames(sent), f => f is WholeRepairFrame);

        connection.ReceivePacket(StreamPacket.ReportOnly(new TallyFrame(2, 3, 3, Array.Empty<TallyStripe>())).Encode());
        Assert.Equal(afterLoss + StreamProtocol.DefaultMaxPacketSize, connection.CongestionWindow);
        connection.ReceivePacket(StreamPacket.ReportOnly(new TallyFrame(2, 0, 1, Array.Empty<TallyStripe>())).Encode());
        Assert.Equal(afterLoss + StreamProtocol.DefaultMaxPacketSize, connection.CongestionWindow);
        Assert.False(connection.IsClosed);
    }

    [Fact]
    public async Task PacingLimitsBurstsUntilTimeAdvances()
    {
        TestPair pair = CreatePair(clientOptions: c => new StreamConnectionOptions { MaxPacketSize = 300, SendBuffer = 1 << 20, NowMilliseconds = () => c.Now });
        StreamChannel local = pair.Client.Open("echo");
        ValueTask<StreamChannel> pending = pair.Server.AcceptAsync();
        pair.Clock.Now = 40;
        pair.Tap.Pump();
        StreamChannel remote = await pending.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(40d, pair.Client.SmoothedRoundTripMilliseconds, 3);
        pair.Clock.Now += 5;
        pair.Client.Tick();
        pair.Tap.Pump();

        // Leave this a long transfer so its rate is governed by the estimator and ordinary
        // pacing window, not by the separate short-burst allowance after a rest.
        byte[] payload = new byte[300 * 1024];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 13 + 5);
        await local.WriteAsync(payload);
        local.CompleteWrites();
        pair.Tap.Pump();
        pair.Server.Tick();
        pair.Tap.Pump();

        byte[] received = new byte[payload.Length];
        int offset = 0;
        int guard = 0;
        while (offset < received.Length)
        {
            ValueTask<int> readValue = remote.ReadAsync(received.AsMemory(offset));
            while (!readValue.IsCompleted)
            {
                if (guard++ > 1000) throw new TimeoutException("paced transfer did not complete");
                pair.Clock.Now += 50;
                pair.Client.Tick();
                pair.Server.Tick();
                pair.Tap.Pump();
            }
            int n = await readValue.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            if (n > 0) offset += n;
            if (offset >= received.Length) break;
            if (guard++ > 1000) throw new TimeoutException("paced transfer did not complete");
            pair.Clock.Now += 50;
            pair.Client.Tick();
            pair.Server.Tick();
            pair.Tap.Pump();
        }
        Assert.True(guard > 0, "the whole transfer fit in the initial pacing burst");
        Assert.Equal(payload, received);
        Assert.Equal(0, await remote.ReadAsync(new byte[1]));
        for (int i = 0; i < 4 && pair.Client.UnacknowledgedPacketCount > 0; i++)
        {
            pair.Clock.Now += 50;
            pair.Server.Tick();
            pair.Client.Tick();
            pair.Tap.Pump();
        }
        Assert.Equal(0, pair.Client.UnacknowledgedPacketCount);
    }

    private static int StreamPayloadBytes(IEnumerable<byte[]> packets, ulong streamId)
    {
        int total = 0;
        foreach (byte[] bytes in packets)
            foreach (StreamDataFrame frame in StreamPacket.Parse(bytes).Frames.OfType<StreamDataFrame>())
                if (frame.StreamId == streamId) total += frame.Data.Length;
        return total;
    }

    [Fact]
    public void ConnectionWindowRejectsExcessDataWithoutChargingDuplicates()
    {
        List<byte[]> sent = new();
        var receiver = new StreamConnection(new StreamConnectionOptions
        {
            IsClient = false,
            StreamWindow = StreamProtocol.DefaultConnectionWindow + 1000,
            ConnectionWindow = StreamProtocol.DefaultConnectionWindow + 1000,
        }, packet => sent.Add(packet.ToArray()));
        receiver.ReceivePacket(StreamPacket.Create(1, 0, new StreamFrame[] { new OpenFrame(1, "large") }).Encode());
        Assert.Equal(0UL, receiver.ConnectionReceived);

        ulong start = StreamProtocol.DefaultConnectionWindow - 100;
        receiver.ReceivePacket(StreamPacket.Create(2, 0, new StreamFrame[] { new StreamDataFrame(1, start, new byte[100]) }).Encode());
        Assert.Equal(StreamProtocol.DefaultConnectionWindow, receiver.ConnectionReceived);
        // A fresh numbered packet repeating the same bytes is valid on the wire but occupies no
        // additional receive-window credit.
        receiver.ReceivePacket(StreamPacket.Create(3, 0, new StreamFrame[] { new StreamDataFrame(1, start, new byte[100]) }).Encode());
        Assert.Equal(StreamProtocol.DefaultConnectionWindow, receiver.ConnectionReceived);

        receiver.ReceivePacket(StreamPacket.Create(4, 0, new StreamFrame[] { new StreamDataFrame(1, StreamProtocol.DefaultConnectionWindow, new byte[500]) }).Encode());
        receiver.ReceivePacket(StreamPacket.Create(5, 0, new StreamFrame[] { new StreamDataFrame(1, StreamProtocol.DefaultConnectionWindow + 500, new byte[500]) }).Encode());
        Assert.Equal(StreamProtocol.DefaultConnectionWindow + 1000UL, receiver.ConnectionReceived);
        Assert.DoesNotContain(AllFrames(sent), frame => frame is ResetFrame);

        receiver.ReceivePacket(StreamPacket.Create(6, 0, new StreamFrame[] { new StreamDataFrame(1, StreamProtocol.DefaultConnectionWindow + 1000, new byte[1]) }).Encode());
        Assert.Equal(StreamProtocol.DefaultConnectionWindow + 1000UL, receiver.ConnectionReceived);
        Assert.Contains(AllFrames(sent), frame => frame is ResetFrame reset
            && reset.StreamId == 1 && reset.Code == StreamResetCodes.FlowControlViolation);
    }

    [Fact]
    public void ResetStreamsStillConsumeConnectionWindowWithoutDoubleCounting()
    {
        List<byte[]> sent = new();
        var receiver = new StreamConnection(new StreamConnectionOptions { IsClient = false }, packet => sent.Add(packet.ToArray()));
        receiver.ReceivePacket(StreamPacket.Create(1, 0, new StreamFrame[] { new OpenFrame(1, "reset") }).Encode());
        receiver.ReceivePacket(StreamPacket.Create(2, 0, new StreamFrame[] { new StreamDataFrame(1, 0, new byte[10]) }).Encode());
        Assert.Equal(10UL, receiver.ConnectionReceived);
        receiver.ReceivePacket(StreamPacket.Create(3, 0, new StreamFrame[] { new ResetFrame(1, StreamResetCodes.Stopped) }).Encode());
        receiver.ReceivePacket(StreamPacket.Create(4, 0, new StreamFrame[] { new StreamDataFrame(1, 100, new byte[50]) }).Encode());
        Assert.Equal(150UL, receiver.ConnectionReceived);
        receiver.ReceivePacket(StreamPacket.Create(5, 0, new StreamFrame[] { new StreamDataFrame(1, 100, new byte[50]) }).Encode());
        Assert.Equal(150UL, receiver.ConnectionReceived);
    }

    [Fact]
    public async Task PerStreamAllowanceSharesConnectionWindowAndRefillsOnMaxData()
    {
        TestPair pair = CreatePair(serverOptions: c => new StreamConnectionOptions
        {
            IsClient = false,
            StreamWindow = 1UL << 20,
            ConnectionWindow = 4096,
            NowMilliseconds = () => c.Now,
        });
        var (first, _) = await OpenAndAcceptAsync(pair, "first");
        StreamChannel second = pair.Client.Open("second");
        ValueTask<StreamChannel> secondPending = pair.Server.AcceptAsync();
        pair.Tap.Pump();
        _ = await secondPending.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        pair.Tap.FromClient.Clear();

        await first.WriteAsync(new byte[4096]);
        await second.WriteAsync(new byte[4096]);
        pair.Tap.Pump();
        Assert.Equal(1024, StreamPayloadBytes(pair.Tap.FromClient, first.Id));
        Assert.Equal(1024, StreamPayloadBytes(pair.Tap.FromClient, second.Id));
        Assert.Equal(2048UL, pair.Client.ConnectionSent);
        Assert.Equal(4096UL, pair.Client.ConnectionPeerMaximum);

        // Only the first stream is spoken for here. It gets a quarter of the remaining shared
        // window; the paused second stream keeps its own untouched allowance.
        ulong nextServerPacket = pair.Server.LastSentPacketNumber + 1;
        pair.Client.ReceivePacket(StreamPacket.Create(nextServerPacket, 0,
            new StreamFrame[] { new MaxDataFrame(first.Id, 2UL << 20) }).Encode());
        pair.Tap.Pump();
        Assert.Equal(1536, StreamPayloadBytes(pair.Tap.FromClient, first.Id));
        Assert.Equal(1024, StreamPayloadBytes(pair.Tap.FromClient, second.Id));
        Assert.Equal(2560UL, pair.Client.ConnectionSent);
    }

    [Fact]
    public void AckFrequencyEveryBatchesOrderedPacketsUntilTheEighth()
    {
        LoopClock clock = new();
        List<byte[]> sent = new();
        var receiver = new StreamConnection(new StreamConnectionOptions
        {
            IsClient = false, NowMilliseconds = () => clock.Now,
        }, packet => sent.Add(packet.ToArray()));
        receiver.ReceivePacket(StreamPacket.Create(1, 0, new StreamFrame[] { new OpenFrame(1, "ack") }).Encode());
        receiver.ReceivePacket(StreamPacket.Create(2, 0, new StreamFrame[] { new AckFrequencyFrame(1, 8, 5000) }).Encode());
        sent.Clear();

        for (int i = 0; i < 7; i++)
            receiver.ReceivePacket(StreamPacket.Create((ulong)(3 + i), 0,
                new StreamFrame[] { new StreamDataFrame(1, (ulong)i, new byte[] { 1 }) }).Encode());
        Assert.DoesNotContain(AllFrames(sent), frame => frame is TallyFrame);

        receiver.ReceivePacket(StreamPacket.Create(10, 0,
            new StreamFrame[] { new StreamDataFrame(1, 7, new byte[] { 1 }) }).Encode());
        Assert.Contains(AllFrames(sent), frame => frame is TallyFrame);
    }

    [Fact]
    public void AckFrequencyDelaySendsReportOnTick()
    {
        LoopClock clock = new();
        List<byte[]> sent = new();
        var receiver = new StreamConnection(new StreamConnectionOptions
        {
            IsClient = false, NowMilliseconds = () => clock.Now,
        }, packet => sent.Add(packet.ToArray()));
        receiver.ReceivePacket(StreamPacket.Create(1, 0, new StreamFrame[] { new OpenFrame(1, "delay") }).Encode());
        receiver.ReceivePacket(StreamPacket.Create(2, 0, new StreamFrame[] { new AckFrequencyFrame(1, 8, 5000) }).Encode());
        sent.Clear();

        clock.Now = 2000;
        receiver.ReceivePacket(StreamPacket.Create(3, 0, new StreamFrame[] { new StreamDataFrame(1, 0, new byte[] { 1 }) }).Encode());
        Assert.DoesNotContain(AllFrames(sent), frame => frame is TallyFrame);
        clock.Now = 2004;
        receiver.Tick();
        Assert.DoesNotContain(AllFrames(sent), frame => frame is TallyFrame);
        clock.Now = 2005;
        receiver.Tick();
        Assert.Contains(AllFrames(sent), frame => frame is TallyFrame);
    }

    [Fact]
    public void AckFrequencyStillReportsHolesAndFinImmediately()
    {
        LoopClock clock = new();
        List<byte[]> sent = new();
        var receiver = new StreamConnection(new StreamConnectionOptions
        {
            IsClient = false, NowMilliseconds = () => clock.Now,
        }, packet => sent.Add(packet.ToArray()));
        receiver.ReceivePacket(StreamPacket.Create(1, 0, new StreamFrame[] { new OpenFrame(1, "urgent") }).Encode());
        receiver.ReceivePacket(StreamPacket.Create(2, 0, new StreamFrame[] { new AckFrequencyFrame(1, 8, 5000) }).Encode());
        sent.Clear();

        receiver.ReceivePacket(StreamPacket.Create(3, 0, new StreamFrame[] { new StreamDataFrame(1, 0, new byte[] { 1 }) }).Encode());
        Assert.DoesNotContain(AllFrames(sent), frame => frame is TallyFrame);
        receiver.ReceivePacket(StreamPacket.Create(5, 1, new StreamFrame[] { new StreamDataFrame(1, 2, new byte[] { 3 }) }).Encode());
        Assert.Contains(AllFrames(sent), frame => frame is TallyFrame);
        sent.Clear();

        receiver.ReceivePacket(StreamPacket.Create(4, 0, new StreamFrame[] { new StreamDataFrame(1, 1, new byte[] { 2 }) }).Encode());
        Assert.Contains(AllFrames(sent), frame => frame is TallyFrame);
        sent.Clear();
        receiver.ReceivePacket(StreamPacket.Create(6, 0,
            new StreamFrame[] { new StreamDataFrame(1, 3, new byte[] { 4 }, Fin: true) }).Encode());
        Assert.Contains(AllFrames(sent), frame => frame is TallyFrame);
    }

    [Fact]
    public async Task TallyReportsDoNotCloseAnOpenNormalStripe()
    {
        TestPair pair = CreatePair(clientOptions: c => new StreamConnectionOptions
        {
            MaxPacketSize = 256, NowMilliseconds = () => c.Now,
        });
        var (local, _) = await OpenAndAcceptAsync(pair);
        for (int i = 0; i < 5; i++) await local.WriteAsync(new byte[] { (byte)i });
        pair.Tap.Pump();

        Assert.Contains(pair.Tap.FromServer, packet => StreamPacket.Parse(packet).ReportFrames.Any(frame => frame is TallyFrame));
        Assert.DoesNotContain(AllFrames(pair.Tap.FromClient), frame => frame is WholeRepairFrame or RepairFrame);
    }

    [Fact]
    public async Task DisablingTailRepairLeavesOnlyReportDrivenRecovery()
    {
        TestPair pair = CreatePair(clientOptions: c => new StreamConnectionOptions
        {
            MaxPacketSize = 256,
            TailRepairEnabled = false,
            NowMilliseconds = () => c.Now,
        });
        var (local, remote) = await OpenAndAcceptAsync(pair);
        ulong baseline = pair.Client.LastSentPacketNumber;
        bool dropped = false;
        pair.Tap.DropClientToServer = packet =>
        {
            if (dropped) return false;
            StreamPacket parsed = StreamPacket.Parse(packet);
            if (parsed.PacketNumber > baseline && parsed.Frames.Any(frame => frame is MemberFrame))
            {
                dropped = true;
                return true;
            }
            return false;
        };
        byte[] payload = new byte[1000];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)(i * 17 + 3);
        await local.WriteAsync(payload);
        local.CompleteWrites();
        Assert.True(dropped);
        Assert.DoesNotContain(AllFrames(pair.Tap.FromClient), frame => frame is WholeRepairFrame or RepairFrame);
        pair.Tap.Pump();
        Assert.Contains(AllFrames(pair.Tap.FromClient), frame => frame is WholeRepairFrame);

        byte[] received = new byte[payload.Length];
        int offset = 0;
        while (offset < received.Length)
        {
            int n = await remote.ReadAsync(received.AsMemory(offset)).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(n > 0);
            offset += n;
        }
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task HalfRepairUsesTwoHalvesAndRecoversAMostlyLostStripe()
    {
        TestPair pair = CreatePair(clientOptions: c => new StreamConnectionOptions
        {
            MaxPacketSize = 256,
            ForceHalfRepairs = true,
            NowMilliseconds = () => c.Now,
        });
        var (local, remote) = await OpenAndAcceptAsync(pair);
        ulong baseline = pair.Client.LastSentPacketNumber;
        int deliveredMembers = 0;
        int droppedMembers = 0;
        pair.Tap.DropClientToServer = packet =>
        {
            StreamPacket parsed = StreamPacket.Parse(packet);
            if (parsed.PacketNumber > baseline && parsed.Frames.Any(frame => frame is MemberFrame))
            {
                if (deliveredMembers++ == 0) return false;
                droppedMembers++;
                return true;
            }
            return false;
        };
        byte[] payload = new byte[StreamProtocol.StripeMin];
        for (int i = 0; i < payload.Length; i++)
        {
            payload[i] = (byte)(i * 29 + 1);
            await local.WriteAsync(payload.AsMemory(i, 1));
        }

        List<byte[]> memberPackets = pair.Tap.FromClient
            .Where(bytes => StreamPacket.Parse(bytes) is StreamPacket packet
                && packet.PacketNumber > baseline
                && packet.Frames.Any(frame => frame is MemberFrame))
            .ToList();
        Assert.Equal(StreamProtocol.StripeMin, memberPackets.Count);
        List<RepairFrame> initialRepairs = AllFrames(pair.Tap.FromClient).OfType<RepairFrame>().ToList();
        Assert.NotEmpty(initialRepairs);
        Assert.All(initialRepairs, repair => Assert.Equal((ulong)StreamProtocol.StripeMin, repair.K));
        Assert.DoesNotContain(AllFrames(pair.Tap.FromClient), frame => frame is WholeRepairFrame);
        int longestMemberPacket = memberPackets.Max(bytes => bytes.Length);
        Assert.All(initialRepairs, repair => Assert.Equal((longestMemberPacket + 1) / 2 + 2, repair.Coded.Length));

        Assert.Equal(StreamProtocol.StripeMin - 1, droppedMembers);
        pair.Tap.Pump();
        Assert.DoesNotContain(AllFrames(pair.Tap.FromClient), frame => frame is WholeRepairFrame);

        byte[] received = new byte[payload.Length];
        int offset = 0;
        while (offset < received.Length)
        {
            int n = await remote.ReadAsync(received.AsMemory(offset)).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(n > 0);
            offset += n;
        }
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task DefaultTickDoesNotRetransmitNumberedDataPackets()
    {
        TestPair pair = CreatePair(clientOptions: c => new StreamConnectionOptions
        {
            MaxPacketSize = 256,
            TailRepairEnabled = false,
            NowMilliseconds = () => c.Now,
        });
        var (local, _) = await OpenAndAcceptAsync(pair);
        await local.WriteAsync(new byte[700]);
        int before = pair.Tap.FromClient.Count;
        Assert.True(before > 0);
        pair.Clock.Now += 5000;
        pair.Client.Tick();
        Assert.Equal(before, pair.Tap.FromClient.Count);
    }

    [Fact]
    public async Task TimeoutTopUpRecoversEntireLostStripeWithRepairsOnly()
    {
        TestPair pair = CreatePair(clientOptions: c => new StreamConnectionOptions
        {
            MaxPacketSize = 256,
            NowMilliseconds = () => c.Now,
        });
        var (local, remote) = await OpenAndAcceptAsync(pair);
        ulong baseline = pair.Client.LastSentPacketNumber;
        pair.Tap.DropClientToServer = packet =>
            StreamPacket.Parse(packet).PacketNumber > baseline;
        byte[] payload = new byte[StreamProtocol.StripeMin];
        for (int i = 0; i < payload.Length; i++)
        {
            payload[i] = (byte)(i * 31 + 7);
            await local.WriteAsync(payload.AsMemory(i, 1));
        }
        local.CompleteWrites();
        Assert.True(pair.Tap.DroppedFromClient > StreamProtocol.StripeMin);

        int beforeTick = pair.Tap.FromClient.Count;
        pair.Clock.Now += 1000;
        pair.Client.Tick();
        List<StreamPacket> recovery = pair.Tap.FromClient.Skip(beforeTick)
            .Select(bytes => StreamPacket.Parse(bytes)).ToList();
        Assert.NotEmpty(recovery);
        Assert.All(recovery, packet => Assert.DoesNotContain(packet.Frames, frame => frame is MemberFrame));
        Assert.Contains(recovery, packet => packet.Frames.Any(frame => frame is WholeRepairFrame));

        pair.Tap.DropClientToServer = null;
        for (int i = 0; i < 32; i++)
        {
            pair.Tap.Pump();
            pair.Clock.Now += 10;
            pair.Client.Tick();
            pair.Server.Tick();
            pair.Tap.Pump();
        }
        byte[] received = new byte[payload.Length];
        int offset = 0;
        while (offset < received.Length)
        {
            int n = await remote.ReadAsync(received.AsMemory(offset)).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(n > 0);
            offset += n;
        }
        Assert.Equal(payload, received);
    }
}
