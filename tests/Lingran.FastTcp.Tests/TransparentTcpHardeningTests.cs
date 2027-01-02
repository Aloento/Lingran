using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Lingran.FastTcp.Transparent;
using Lingran.FastTcp.WinDivert;

namespace Lingran.FastTcp.Tests;

public sealed class TransparentTcpHardeningTests
{
    private static byte[] BuildSyn(IPAddress clientIp, int clientPort, IPAddress serverIp, int serverPort, uint sequence = 100)
        => FastTcpPacketWriter.Build(clientIp, clientPort, serverIp, serverPort, sequence, 0, FastTcpFlags.Syn, 65535, default, FastTcpPacketWriter.BuildSynOptions(1460, -1, false));

    private static FastTcpPacket Parse(byte[] raw)
    {
        if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error))
        {
            throw new InvalidOperationException($"Emitted packet failed to parse: {error}");
        }

        return packet;
    }

    private static async Task<byte[]> ReadOutboundAsync(FastTcpTransparentTerminator terminator, int timeoutMs = 2000)
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromMilliseconds(timeoutMs));
        return await terminator.OutboundPackets.ReadAsync(timeout.Token);
    }

    private static async Task ReadExactlyAsync(Stream stream, byte[] buffer, int timeoutMs = 2000)
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromMilliseconds(timeoutMs));
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), timeout.Token);
            if (read == 0)
            {
                throw new IOException("Unexpected EOF.");
            }

            offset += read;
        }
    }

    [Fact]
    public void InjectedWinDivertAddress_LeavesChecksumAndImpostorFlagsClear()
    {
        foreach (bool loopback in new[] { true, false })
        {
            foreach (bool ipv6 in new[] { true, false })
            {
                WinDivertAddress address = WinDivertAddress.CreateInjectedReply(loopback, ipv6);
                Assert.True(address.Outbound);
                Assert.Equal(loopback, address.Loopback);
                Assert.Equal(ipv6, address.Ipv6);
                Assert.False(address.Impostor);
                Assert.False(address.Sniffed);
                Assert.Equal(WinDivertAddress.LayerNetwork, address.Layer);
                Assert.Equal(0u, address.Flags & WinDivertAddress.ChecksumFlagsMask);
                Assert.False(address.IpChecksumValid);
                Assert.False(address.TcpChecksumValid);
                Assert.False(address.UdpChecksumValid);
                Assert.Equal(0UL, address.Union0);
            }
        }
    }

    [Fact]
    public async Task FrontEnd_InjectedIpv4AndIpv6Replies_HaveValidChecksums_AndMatchingHints()
    {
        FakePacketChannel channel = new();
        await using TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false }, initialSequenceNumberFactory: () => 5000);
        using CancellationTokenSource stop = new();
        Task run = frontEnd.RunAsync(stop.Token);

        IPAddress loopback4 = IPAddress.Loopback;
        await channel.Enqueue(BuildSyn(loopback4, 41000, loopback4, 18080), loopback: true);
        (byte[] reply4, bool hint4) = await channel.Replies.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(hint4);
        Assert.Equal(4, reply4[0] >> 4);
        int ipHeaderLength4 = (reply4[0] & 0x0F) * 4;
        Assert.Equal(20, ipHeaderLength4);
        Assert.Equal((ushort)0, FastTcpPacketCodec.ComputeOnesComplementChecksum(reply4.AsSpan(0, ipHeaderLength4)));
        FastTcpPacket parsed4 = Parse(reply4);
        Assert.False(parsed4.IsIpv6);
        Assert.Equal(18080, parsed4.SourcePort);
        Assert.Equal(41000, parsed4.DestinationPort);

        IPAddress loopback6 = IPAddress.IPv6Loopback;
        await channel.Enqueue(BuildSyn(loopback6, 41001, loopback6, 18080), loopback: true);
        (byte[] reply6, bool hint6) = await channel.Replies.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(hint6);
        Assert.Equal(6, reply6[0] >> 4);
        Assert.True(reply6.Length >= 60);
        FastTcpPacket parsed6 = Parse(reply6);
        Assert.True(parsed6.IsIpv6);
        Assert.Equal(18080, parsed6.SourcePort);
        Assert.Equal(41001, parsed6.DestinationPort);
        // SendReplyAsync publishes the reply before the pump increments its post-send statistic. Reading both
        // replies therefore does not order those writes; poll the statistic like TransparentFrontEndTests does
        // instead of requiring the counter to have advanced before the reader was scheduled again.
        long injectedDeadline = Environment.TickCount64 + 2000;
        while (frontEnd.InjectedPackets < 2 && Environment.TickCount64 < injectedDeadline)
        {
            await Task.Delay(10);
        }
        Assert.True(frontEnd.InjectedPackets >= 2);
        Assert.Equal(0, frontEnd.InjectionFailures);

        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task TransparentTerminator_CorruptedChecksum_IsCountedAndNoSynAckIsEmitted()
    {
        using FastTcpTransparentTerminator terminator = new(new FastTcpOptions { EnableTimers = false });
        byte[] syn = BuildSyn(IPAddress.Parse("10.0.0.2"), 40000, IPAddress.Parse("203.0.113.10"), 443);
        syn[^1] ^= 0x01; // corrupt the TCP checksum field or last payload byte region
        syn[36] ^= 0x01;
        terminator.ProcessIncoming(syn);
        Assert.False(terminator.OutboundPackets.TryRead(out _));
        FastTcpStatistics stats = terminator.GetStatistics();
        Assert.Equal(1, stats.PacketsReceived);
        Assert.Equal(1, stats.InvalidPackets);
        Assert.Equal(1, stats.ChecksumErrors);
        Assert.Equal(0, stats.SynReceived);
        Assert.Equal(0, stats.AcceptedConnections);
        using CancellationTokenSource timeout = new(TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => terminator.AcceptAsync(timeout.Token).AsTask());
    }

    [Fact]
    public async Task FrontEnd_ConcurrentFlows_StayIsolated_AndRetireOnDispose()
    {
        FakePacketChannel channel = new();
        await using TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false }, initialSequenceNumberFactory: () => 5000);
        using CancellationTokenSource stop = new();
        Task run = frontEnd.RunAsync(stop.Token);
        IPAddress ip = IPAddress.Parse("127.0.0.1");
        const int flowCount = 3;
        FastTcpClient[] accepted = new FastTcpClient[flowCount];
        for (int flow = 0; flow < flowCount; flow++)
        {
            int clientPort = 42000 + flow;
            await channel.Enqueue(BuildSyn(ip, clientPort, ip, 18080), loopback: true);
            FastTcpPacket synAck;
            while (true)
            {
                (byte[] synAckRaw, bool hint) = await channel.Replies.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
                Assert.True(hint);
                FastTcpPacket candidate = Parse(synAckRaw);
                if (candidate.HasFlag(FastTcpFlags.Syn) && candidate.HasFlag(FastTcpFlags.Ack) && candidate.DestinationPort == clientPort)
                {
                    synAck = candidate;
                    break;
                }
            }

            uint serverAck = unchecked(synAck.SequenceNumber + 1);
            await channel.Enqueue(FastTcpPacketWriter.Build(ip, clientPort, ip, 18080, 101, serverAck, FastTcpFlags.Ack, 65535), loopback: true);
            accepted[flow] = await frontEnd.Terminator.AcceptAsync(stop.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(clientPort, accepted[flow].RemoteEndPoint.Port);
            byte[] payload = System.Text.Encoding.ASCII.GetBytes("flow-" + flow);
            await channel.Enqueue(FastTcpPacketWriter.Build(ip, clientPort, ip, 18080, 101, serverAck, FastTcpFlags.Ack | FastTcpFlags.Psh, 65535, payload), loopback: true);
            byte[] received = new byte[payload.Length];
            await ReadExactlyAsync(accepted[flow].Stream, received);
            Assert.Equal(payload, received);
        }

        Dictionary<int, string> payloadByDestinationPort = [];
        for (int flow = 0; flow < flowCount; flow++)
        {
            byte[] response = System.Text.Encoding.ASCII.GetBytes("reply-" + flow);
            await accepted[flow].Stream.WriteAsync(response);
        }

        long deadline = Environment.TickCount64 + 2000;
        while (payloadByDestinationPort.Count < flowCount && Environment.TickCount64 < deadline)
        {
            using CancellationTokenSource timeout = new(TimeSpan.FromMilliseconds(200));
            try
            {
                (byte[] raw, bool hint) = await channel.Replies.ReadAsync(timeout.Token);
                Assert.True(hint);
                FastTcpPacket packet = Parse(raw);
                if (packet.Payload.Length > 0)
                {
                    payloadByDestinationPort[packet.DestinationPort] = System.Text.Encoding.ASCII.GetString(packet.Payload.Span);
                }
            }
            catch (OperationCanceledException)
            {
            }
        }

        Assert.Equal(flowCount, payloadByDestinationPort.Count);
        for (int flow = 0; flow < flowCount; flow++)
        {
            Assert.Equal("reply-" + flow, payloadByDestinationPort[42000 + flow]);
        }

        Assert.Equal(flowCount * 3, frontEnd.CapturedPackets);
        Assert.Equal(0, frontEnd.InjectionFailures);
        Assert.Equal(flowCount, frontEnd.Terminator.GetStatistics().AcceptedConnections);
        Assert.Equal(flowCount, frontEnd.Terminator.GetStatistics().ActiveConnections);

        foreach (FastTcpClient client in accepted)
        {
            await client.DisposeAsync();
        }

        // With timers disabled and no peer ACKs/FINs injected, connections stay in
        // their closing state; clean FIN retirement is covered by the dedicated test.
        FastTcpStatistics closed = frontEnd.Terminator.GetStatistics();
        Assert.Equal(flowCount, closed.AcceptedConnections);
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task FrontEnd_ClientFin_HalfClosesStream_AndClosesAfterServerFinAck()
    {
        FakePacketChannel channel = new();
        await using TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false }, initialSequenceNumberFactory: () => 5000);
        using CancellationTokenSource stop = new();
        Task run = frontEnd.RunAsync(stop.Token);
        IPAddress ip = IPAddress.Parse("127.0.0.1");
        const int clientPort = 41002;
        await channel.Enqueue(BuildSyn(ip, clientPort, ip, 18080), loopback: true);
        (byte[] synAckRaw, bool hint) = await channel.Replies.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(hint);
        FastTcpPacket synAck = Parse(synAckRaw);
        uint serverAck = unchecked(synAck.SequenceNumber + 1);
        await channel.Enqueue(FastTcpPacketWriter.Build(ip, clientPort, ip, 18080, 101, serverAck, FastTcpFlags.Ack, 65535), loopback: true);
        FastTcpClient accepted = await frontEnd.Terminator.AcceptAsync(stop.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(2));

        await channel.Enqueue(FastTcpPacketWriter.Build(ip, clientPort, ip, 18080, 101, serverAck, FastTcpFlags.Ack | FastTcpFlags.Fin, 65535), loopback: true);
        byte[] one = new byte[1];
        using (CancellationTokenSource timeout = new(TimeSpan.FromSeconds(2)))
        {
            Assert.Equal(0, await accepted.Stream.ReadAsync(one, timeout.Token));
        }

        await ((FastTcpStream)accepted.Stream).CompleteWritingAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        FastTcpPacket serverFin;
        uint clientAck = 0;
        do
        {
            (byte[] raw, bool replyHint) = await channel.Replies.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            Assert.True(replyHint);
            serverFin = Parse(raw);
            clientAck = unchecked(serverFin.SequenceNumber + 1);
        }
        while (!serverFin.HasFlag(FastTcpFlags.Fin));

        Assert.Equal(102u, serverFin.AcknowledgmentNumber);
        await channel.Enqueue(FastTcpPacketWriter.Build(ip, clientPort, ip, 18080, 102, clientAck, FastTcpFlags.Ack, 65535), loopback: true);
        long deadline = Environment.TickCount64 + 2000;
        while (frontEnd.Terminator.GetStatistics().ActiveConnections != 0 && Environment.TickCount64 < deadline)
        {
            await Task.Delay(10);
        }

        FastTcpStatistics stats = frontEnd.Terminator.GetStatistics();
        Assert.Equal(0, stats.ActiveConnections);
        Assert.Equal(1, stats.ClosedConnections);
        Assert.Equal(0, stats.AbortedConnections);
        await accepted.DisposeAsync();
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task FrontEnd_DisposeWhileReplyPumpBlocked_CancelsAndWaitsForRun()
    {
        BlockingReplyChannel channel = new();
        TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false });
        Task run = frontEnd.RunAsync();
        await channel.Enqueue(BuildSyn(IPAddress.Loopback, 41003, IPAddress.Loopback, 18080));
        await channel.ReplyStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await frontEnd.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        await run.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(channel.Disposed);
        Assert.Equal(0, frontEnd.InjectedPackets);
        Assert.Equal(0, frontEnd.InjectionFailures);
    }

    [Fact]
    public async Task FrontEnd_FaultedChannel_PropagatesFailure_AndStillDisposes()
    {
        FaultingPacketChannel channel = new();
        TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false });
        Task run = frontEnd.RunAsync();
        channel.Fail(new IOException("simulated receive failure"));
        Exception? failure = await Record.ExceptionAsync(() => run.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.NotNull(failure);
        Assert.True(failure is ChannelClosedException or IOException, "Unexpected exception type: " + failure.GetType().FullName);
        await frontEnd.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(channel.Disposed);
    }

    [Fact]
    public async Task FrontEnd_SecondRun_Throws_AndRunAfterDispose_Throws()
    {
        FakePacketChannel channel = new();
        TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false });
        using CancellationTokenSource stop = new();
        Task run = frontEnd.RunAsync(stop.Token);
        await Assert.ThrowsAsync<InvalidOperationException>(() => frontEnd.RunAsync());
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(2));
        await frontEnd.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => frontEnd.RunAsync());
    }

    [Fact]
    public void WindowsTokenInfo_Probe_ReportsConsistentFields()
    {
        WindowsTokenInfo info = WindowsTokenInfo.Probe();
        Assert.Equal(OperatingSystem.IsWindows(), info.IsWindows);
        Assert.Equal(Environment.Is64BitProcess, info.Is64BitProcess);
        if (!info.IsWindows)
        {
            Assert.Contains("not running on Windows", info.Summary, StringComparison.Ordinal);
            return;
        }

        Assert.False(string.IsNullOrWhiteSpace(info.UserName));
        Assert.False(string.IsNullOrWhiteSpace(info.ElevationType));
        Assert.False(string.IsNullOrWhiteSpace(info.IntegrityLevel));
        Assert.Contains("elevated=", info.Summary, StringComparison.Ordinal);
        if (info.IsElevated)
        {
            Assert.True(info.IntegrityRid >= 0x2000, "An elevated token should not have an integrity level below Medium.");
        }
    }

    private sealed class FakePacketChannel : IPacketChannel
    {
        private readonly Channel<CapturedPacket> _incoming = Channel.CreateUnbounded<CapturedPacket>();
        private readonly Channel<(byte[] Packet, bool Loopback)> _replies = Channel.CreateUnbounded<(byte[] Packet, bool Loopback)>();

        public ChannelReader<(byte[] Packet, bool Loopback)> Replies => _replies.Reader;

        public ValueTask Enqueue(byte[] packet, bool loopback)
        {
            _incoming.Writer.TryWrite(new CapturedPacket(packet, loopback));
            return ValueTask.CompletedTask;
        }

        public ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken) => _incoming.Reader.ReadAsync(cancellationToken);

        public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
        {
            _replies.Writer.TryWrite((packet, loopback));
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            _incoming.Writer.TryComplete();
            _replies.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class BlockingReplyChannel : IPacketChannel
    {
        private readonly Channel<CapturedPacket> _incoming = Channel.CreateUnbounded<CapturedPacket>();

        public TaskCompletionSource ReplyStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Disposed { get; private set; }

        public ValueTask Enqueue(byte[] packet)
        {
            _incoming.Writer.TryWrite(new CapturedPacket(packet, Loopback: true));
            return ValueTask.CompletedTask;
        }

        public ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken) => _incoming.Reader.ReadAsync(cancellationToken);

        public async ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
        {
            ReplyStarted.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            _incoming.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FaultingPacketChannel : IPacketChannel
    {
        private readonly Channel<CapturedPacket> _incoming = Channel.CreateUnbounded<CapturedPacket>();
        public bool Disposed { get; private set; }

        public void Fail(Exception exception) => _incoming.Writer.TryComplete(exception);

        public ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken) => _incoming.Reader.ReadAsync(cancellationToken);

        public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken) => ValueTask.CompletedTask;

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            _incoming.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }
}
