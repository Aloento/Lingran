using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Lingran.FastTcp.Linux;
using Lingran.FastTcp.Transparent;
using Lingran.FastTcp.WinDivert;

namespace Lingran.FastTcp.Tests;

public sealed class TransparentFrontEndTests
{
    private static async Task<byte[]> ReadOutboundAsync(FastTcpTransparentTerminator terminator, int timeoutMs = 2000)
    {
        using CancellationTokenSource timeout = new(TimeSpan.FromMilliseconds(timeoutMs));
        return await terminator.OutboundPackets.ReadAsync(timeout.Token);
    }

    private static FastTcpPacket Parse(byte[] raw)
    {
        if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error))
        {
            throw new InvalidOperationException($"Emitted packet failed to parse: {error}");
        }

        return packet;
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

    private static byte[] BuildSyn(IPAddress clientIp, int clientPort, IPAddress serverIp, int serverPort, uint sequence = 100)
        => FastTcpPacketWriter.Build(clientIp, clientPort, serverIp, serverPort, sequence, 0, FastTcpFlags.Syn, 65535, default, FastTcpPacketWriter.BuildSynOptions(1460, -1, false));

    [Fact]
    public async Task TransparentTerminator_AnswersRawSyn_AndExposesAcceptedStream()
    {
        IPAddress clientIp = IPAddress.Parse("10.0.0.2");
        IPAddress serverIp = IPAddress.Parse("203.0.113.10");
        using FastTcpTransparentTerminator terminator = new(new FastTcpOptions { EnableTimers = false }, initialSequenceNumberFactory: () => 5000);
        terminator.ProcessIncoming(BuildSyn(clientIp, 40000, serverIp, 443));

        FastTcpPacket synAck = Parse(await ReadOutboundAsync(terminator));
        Assert.True(synAck.HasFlag(FastTcpFlags.Syn));
        Assert.True(synAck.HasFlag(FastTcpFlags.Ack));
        Assert.Equal(serverIp, synAck.SourceAddress);
        Assert.Equal(443, synAck.SourcePort);
        Assert.Equal(clientIp, synAck.DestinationAddress);
        Assert.Equal(40000, synAck.DestinationPort);

        uint serverAck = unchecked(synAck.SequenceNumber + 1);
        terminator.ProcessIncoming(FastTcpPacketWriter.Build(clientIp, 40000, serverIp, 443, 101, serverAck, FastTcpFlags.Ack, 65535));
        FastTcpClient accepted = await terminator.AcceptAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(443, accepted.LocalEndPoint.Port);
        Assert.Equal(40000, accepted.RemoteEndPoint.Port);

        byte[] ping = "ping"u8.ToArray();
        terminator.ProcessIncoming(FastTcpPacketWriter.Build(clientIp, 40000, serverIp, 443, 101, serverAck, FastTcpFlags.Ack | FastTcpFlags.Psh, 65535, ping));
        byte[] received = new byte[ping.Length];
        await ReadExactlyAsync(accepted.Stream, received);
        Assert.Equal(ping, received);

        // Drain the ACK emitted for the inbound data segment, then inspect the segment carrying server bytes.
        while (terminator.OutboundPackets.TryRead(out _))
        {
        }

        byte[] pong = "pong"u8.ToArray();
        await accepted.Stream.WriteAsync(pong);
        FastTcpPacket reply;
        do
        {
            reply = Parse(await ReadOutboundAsync(terminator));
        }
        while (reply.Payload.Length == 0);

        Assert.Equal(pong, reply.Payload.ToArray());
        Assert.Equal(105u, reply.AcknowledgmentNumber);
        Assert.Equal(clientIp, reply.DestinationAddress);
        Assert.Equal(40000, reply.DestinationPort);
        await accepted.DisposeAsync();
    }

    [Fact]
    public async Task FrontEnd_CapturesSyn_InjectsLoopbackReply_AndExchangesStreamData()
    {
        FakePacketChannel channel = new();
        await using TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false }, initialSequenceNumberFactory: () => 5000);
        using CancellationTokenSource stop = new();
        Task run = frontEnd.RunAsync(stop.Token);
        IPAddress clientIp = IPAddress.Parse("127.0.0.1");
        IPAddress serverIp = IPAddress.Parse("127.0.0.1");
        await channel.Enqueue(BuildSyn(clientIp, 40001, serverIp, 18080), loopback: true);

        (byte[] synAckRaw, bool loopback) = await channel.Replies.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(loopback);
        FastTcpPacket synAck = Parse(synAckRaw);
        Assert.True(synAck.HasFlag(FastTcpFlags.Syn));
        Assert.True(synAck.HasFlag(FastTcpFlags.Ack));
        Assert.Equal(serverIp, synAck.SourceAddress);
        Assert.Equal(18080, synAck.SourcePort);
        Assert.Equal(clientIp, synAck.DestinationAddress);
        Assert.Equal(40001, synAck.DestinationPort);

        uint serverAck = unchecked(synAck.SequenceNumber + 1);
        await channel.Enqueue(FastTcpPacketWriter.Build(clientIp, 40001, serverIp, 18080, 101, serverAck, FastTcpFlags.Ack, 65535), loopback: true);
        FastTcpClient accepted = await frontEnd.Terminator.AcceptAsync(stop.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(18080, accepted.LocalEndPoint.Port);
        Assert.Equal(40001, accepted.RemoteEndPoint.Port);

        byte[] hello = "hello"u8.ToArray();
        await channel.Enqueue(FastTcpPacketWriter.Build(clientIp, 40001, serverIp, 18080, 101, serverAck, FastTcpFlags.Ack | FastTcpFlags.Psh, 65535, hello), loopback: true);
        byte[] received = new byte[hello.Length];
        await ReadExactlyAsync(accepted.Stream, received);
        Assert.Equal(hello, received);
        int repliesRead = 0;
        while (channel.Replies.TryRead(out _))
        {
            repliesRead++;
        }

        byte[] world = "world"u8.ToArray();
        await accepted.Stream.WriteAsync(world);
        while (true)
        {
            (byte[] replyRaw, bool replyLoopback) = await channel.Replies.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            repliesRead++;
            Assert.True(replyLoopback);
            FastTcpPacket reply = Parse(replyRaw);
            if (reply.Payload.Length == world.Length)
            {
                Assert.Equal(world, reply.Payload.ToArray());
                Assert.Equal(106u, reply.AcknowledgmentNumber);
                break;
            }

            Assert.Equal(0, reply.Payload.Length);
        }

        long injectedDeadline = Environment.TickCount64 + 2000;
        while (frontEnd.InjectedPackets < repliesRead && Environment.TickCount64 < injectedDeadline)
        {
            await Task.Delay(10);
        }

        Assert.True(repliesRead >= 2);
        Assert.True(frontEnd.InjectedPackets >= repliesRead);
        Assert.Equal(3, frontEnd.CapturedPackets);
        Assert.Equal(0, frontEnd.InjectionFailures);

        await accepted.DisposeAsync();
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task FrontEnd_CountsInjectionFailures_WhenChannelRejectsReply()
    {
        FakePacketChannel channel = new() { ThrowOnReply = true };
        await using TransparentTcpFrontEnd frontEnd = new(channel, new FastTcpOptions { EnableTimers = false }, isLocalAddress: IPAddress.IsLoopback);
        using CancellationTokenSource stop = new();
        Task run = frontEnd.RunAsync(stop.Token);
        await channel.Enqueue(BuildSyn(IPAddress.Loopback, 40002, IPAddress.Loopback, 18080), loopback: true);
        long deadline = Environment.TickCount64 + 2000;
        while (frontEnd.InjectionFailures == 0 && Environment.TickCount64 < deadline)
        {
            await Task.Delay(10);
        }

        Assert.Equal(1, frontEnd.InjectionFailures);
        Assert.Equal(1, channel.ReplyAttempts);
        Assert.Equal(0, frontEnd.InjectedPackets);
        stop.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public void WinDivertAddress_IsEightyBytes_AndRepliesAreAlwaysOutbound()
    {
        Assert.Equal(80, Marshal.SizeOf<WinDivertAddress>());
        Assert.Equal(0, Marshal.OffsetOf<WinDivertAddress>(nameof(WinDivertAddress.Timestamp)).ToInt32());
        Assert.Equal(8, Marshal.OffsetOf<WinDivertAddress>(nameof(WinDivertAddress.Flags)).ToInt32());
        Assert.Equal(24, Marshal.OffsetOf<WinDivertAddress>(nameof(WinDivertAddress.Union0)).ToInt32());

        WinDivertAddress captured = default;
        captured.Flags = WinDivertAddress.OutboundFlag | WinDivertAddress.LoopbackFlag;
        Assert.True(captured.Outbound);
        Assert.True(captured.Loopback);
        Assert.Equal(WinDivertAddress.LayerNetwork, captured.Layer);

        WinDivertAddress loopbackReply = WinDivertAddress.CreateInjectedReply(loopback: true, ipv6: false);
        Assert.True(loopbackReply.Outbound);
        Assert.True(loopbackReply.Loopback);
        Assert.False(loopbackReply.Ipv6);
        Assert.Equal(WinDivertAddress.OutboundFlag | WinDivertAddress.LoopbackFlag, loopbackReply.Flags);

        WinDivertAddress lanIpv6Reply = WinDivertAddress.CreateInjectedReply(loopback: false, ipv6: true);
        Assert.True(lanIpv6Reply.Outbound);
        Assert.False(lanIpv6Reply.Loopback);
        Assert.True(lanIpv6Reply.Ipv6);
    }

    [Fact]
    public void WinDivertDivertChannel_BuildsNarrowPortFilter_AndRejectsInvalidPorts()
    {
        Assert.Equal("tcp and tcp.DstPort == 18080", WinDivertDivertChannel.BuildFilter(18080));
        Assert.Equal("tcp and tcp.DstPort == 1", WinDivertDivertChannel.BuildFilter(1));
        Assert.Equal("tcp and tcp.DstPort == 65535", WinDivertDivertChannel.BuildFilter(65535));
        Assert.Throws<ArgumentOutOfRangeException>(() => WinDivertDivertChannel.BuildFilter(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => WinDivertDivertChannel.BuildFilter(65536));
        Assert.Throws<ArgumentOutOfRangeException>(() => WinDivertDivertChannel.BuildFilter(-1));
    }

    [Fact]
    public void WinDivertSupply_RejectsMissingFiles_AndHashMismatch()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        {
            Assert.Throws<PlatformNotSupportedException>(() => WinDivertSupply.ValidateDirectory("unused"));
            return;
        }

        string directory = Path.Combine(Path.GetTempPath(), "lingran-fasttcp-supply-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            WinDivertSupplyException missing = Assert.Throws<WinDivertSupplyException>(() => WinDivertSupply.ValidateDirectory(directory));
            Assert.Contains("WinDivert.dll was not found", missing.Message, StringComparison.Ordinal);
            File.WriteAllBytes(Path.Combine(directory, "WinDivert.dll"), new byte[64]);
            WinDivertSupplyException mismatch = Assert.Throws<WinDivertSupplyException>(() => WinDivertSupply.ValidateDirectory(directory));
            Assert.Contains("WinDivert.dll SHA-256 mismatch", mismatch.Message, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void WinDivertHandle_MissingDll_FailsClosedWithFileNotFoundError()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        {
            return;
        }

        string missingDirectory = Path.Combine(Path.GetTempPath(), "lingran-fasttcp-missing-" + Guid.NewGuid().ToString("N"));
        WinDivertException exception = Assert.Throws<WinDivertException>(() => new WinDivertHandle(missingDirectory, "tcp and tcp.DstPort == 18080"));
        Assert.Equal(2, exception.Win32Error);
        Assert.Contains("WinDivert.dll was not found", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void LinuxTunDevice_OpenOffLinux_ThrowsPlatformNotSupported()
    {
        if (OperatingSystem.IsLinux())
        {
            return;
        }

        Assert.Throws<PlatformNotSupportedException>(() => LinuxTunDevice.Open("lingran-probe0"));
    }

    private sealed class FakePacketChannel : IPacketChannel
    {
        private readonly Channel<CapturedPacket> _incoming = Channel.CreateUnbounded<CapturedPacket>();
        private readonly Channel<(byte[] Packet, bool Loopback)> _replies = Channel.CreateUnbounded<(byte[] Packet, bool Loopback)>();
        private int _replyAttempts;

        public bool ThrowOnReply { get; init; }

        public int ReplyAttempts => Volatile.Read(ref _replyAttempts);

        public ChannelReader<(byte[] Packet, bool Loopback)> Replies => _replies.Reader;

        public ValueTask Enqueue(byte[] packet, bool loopback)
        {
            _incoming.Writer.TryWrite(new CapturedPacket(packet, loopback));
            return ValueTask.CompletedTask;
        }

        public ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken)
            => _incoming.Reader.ReadAsync(cancellationToken);

        public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _replyAttempts);
            if (ThrowOnReply)
            {
                throw new IOException("simulated injection failure");
            }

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
}
