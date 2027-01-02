using Lingran.TcpStack;

namespace Lingran.Client.Net.Tests;

public class VpnHoodTcpStackIpv6Tests
{
    private sealed class UnusedHandler : ITcpConnectionHandler
    {
        public ValueTask<Stream> HandleAsync(TcpFlowContext context, CancellationToken cancellationToken)
            => ValueTask.FromResult<Stream>(new MemoryStream());
    }

    [Fact]
    public async Task Ipv6SynIsHandledByRealTcpTerminatorAndProducesChecksummedSynAck()
    {
        var device = new FakeTunDevice();
        var router = new FakeRouter();
        await using var pipeline = new TunPipeline(device, router, new TunPipelineOptions { AllowIpv6 = true });
        var terminator = new VpnHoodTcpTerminator(new UnusedHandler());
        try
        {
            pipeline.TcpTerminator = terminator;
            terminator.AttachSink(pipeline);
            byte[] syn = Packets.Tcp6(Packets.ClientV6, 40001, Packets.ServerV6, 443, 1000, 0, TcpFlags.Syn);

            await pipeline.ProcessPacketAsync(syn);

            byte[] reply = await device.ReadWrittenAsync();
            var (ip, tcp, payload) = Packets.DecodeTcp(reply);
            Assert.Equal(IpVersion.IPv6, ip.Version);
            Assert.Equal(Packets.ServerV6, ip.Source);
            Assert.Equal(Packets.ClientV6, ip.Destination);
            Assert.Equal(443, tcp.SourcePort);
            Assert.Equal(40001, tcp.DestinationPort);
            Assert.Equal(TcpFlags.Syn | TcpFlags.Ack, tcp.Flags);
            Assert.Equal(1001u, tcp.AcknowledgmentNumber);
            Assert.Empty(payload);
            Assert.False(device.TryReadWritten(out _));

            PipelineSnapshot snap = pipeline.Counters.GetSnapshot();
            Assert.Equal(1, snap.TcpDelegated);
            Assert.Equal(1, snap.PacketsOut);
            Assert.Equal(0, snap.Dropped);
            Assert.Equal(0, snap.Ipv6Disabled);
            Assert.True(terminator.GetStatistics().TcpPacketsProcessed >= 1);
        }
        finally
        {
            await terminator.DisposeAsync();
        }
    }

    [Fact]
    public async Task Ipv6SynIsDroppedWhenIpv6IsDisabledAndNeverReachesTerminator()
    {
        var device = new FakeTunDevice();
        var router = new FakeRouter();
        await using var pipeline = new TunPipeline(device, router, new TunPipelineOptions());
        var terminator = new VpnHoodTcpTerminator(new UnusedHandler());
        try
        {
            pipeline.TcpTerminator = terminator;
            terminator.AttachSink(pipeline);
            byte[] syn = Packets.Tcp6(Packets.ClientV6, 40001, Packets.ServerV6, 443, 1000, 0, TcpFlags.Syn);

            await pipeline.ProcessPacketAsync(syn);

            PipelineSnapshot snap = pipeline.Counters.GetSnapshot();
            Assert.Equal(1, snap.Ipv6Disabled);
            Assert.Equal(1, snap.Dropped);
            Assert.Equal(0, snap.TcpDelegated);
            Assert.Equal(0, snap.PacketsOut);
            Assert.Equal(0, terminator.GetStatistics().TcpPacketsProcessed);
            Assert.False(device.TryReadWritten(out _));
        }
        finally
        {
            await terminator.DisposeAsync();
        }
    }
}
