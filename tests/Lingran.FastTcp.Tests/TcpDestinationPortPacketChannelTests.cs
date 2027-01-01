using System.Net;
using System.Threading.Channels;
using Lingran.FastTcp.Transparent;

namespace Lingran.FastTcp.Tests;

public sealed class TcpDestinationPortPacketChannelTests
{
    [Fact]
    public async Task Receive_ForwardsOnlyMatchingDestinationPort_AndForwardsRepliesAndDisposal()
    {
        IPAddress ip = IPAddress.Loopback;
        FakeChannel inner = new();
        await using TcpDestinationPortPacketChannel filter = new(inner, 18080);
        byte[] matching = FastTcpPacketWriter.Build(ip, 40000, ip, 18080, 100, 0, FastTcpFlags.Syn, 65535);
        byte[] otherPort = FastTcpPacketWriter.Build(ip, 40001, ip, 18081, 100, 0, FastTcpFlags.Syn, 65535);
        inner.Enqueue(new CapturedPacket(otherPort, Loopback: false));
        inner.Enqueue(new CapturedPacket([0x45, 0x00, 0x00, 0x14, 0x01], Loopback: false));
        inner.Enqueue(new CapturedPacket(matching, Loopback: true));

        CapturedPacket received = await filter.ReceiveAsync(CancellationToken.None);
        Assert.Equal(matching, received.Data);
        Assert.True(received.Loopback);
        Assert.Equal(2, filter.DroppedPackets);
        Assert.Equal(18080, filter.DestinationPort);

        await filter.SendReplyAsync(matching, loopback: false, CancellationToken.None);
        CapturedPacket sent = Assert.Single(inner.Replies);
        Assert.Equal(matching, sent.Data);
        Assert.False(sent.Loopback);

        await filter.DisposeAsync();
        Assert.True(inner.Disposed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public void InvalidDestinationPort_IsRejected(int port)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TcpDestinationPortPacketChannel(new FakeChannel(), port));
    }

    [Fact]
    public void NullInnerChannel_IsRejected()
    {
        Assert.Throws<ArgumentNullException>(() => new TcpDestinationPortPacketChannel(null!, 18080));
    }

    private sealed class FakeChannel : IPacketChannel
    {
        private readonly Channel<CapturedPacket> _incoming = Channel.CreateUnbounded<CapturedPacket>();
        public List<CapturedPacket> Replies { get; } = [];
        public bool Disposed { get; private set; }

        public void Enqueue(CapturedPacket packet) => _incoming.Writer.TryWrite(packet);

        public ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken) => _incoming.Reader.ReadAsync(cancellationToken);

        public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
        {
            Replies.Add(new CapturedPacket(packet, loopback));
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }
}
