using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

public sealed class StreamHasteConnectionTests
{
    [Fact]
    public async Task FirstResponseAfterReceivingOpenStartsAShortBurst()
    {
        long now = 0;
        List<byte[]> toServer = new();
        List<byte[]> serverSent = new();
        StreamConnection client = new(new StreamConnectionOptions { NowMilliseconds = () => now },
            packet => toServer.Add(packet.ToArray()));
        StreamConnection server = new(new StreamConnectionOptions { IsClient = false, NowMilliseconds = () => now },
            packet => serverSent.Add(packet.ToArray()));
        StreamChannel local = client.Open("haste");
        Assert.NotEmpty(toServer);
        for (int i = 0; i < toServer.Count; i++) server.ReceivePacket(toServer[i]);
        StreamChannel remote = await server.AcceptAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, server.GetPathStatistics()[0].InFlightBytes);
        Assert.Equal(0, serverSent.Count(packet => StreamPacket.Parse(packet).PacketNumber != 0));

        now = 20;
        await remote.WriteAsync(new byte[6000]);
        StreamPathStatistics response = server.GetPathStatistics()[0];
        Assert.True(response.HasteBurstActive, $"burst active; rtt={response.SmoothedRoundTripMilliseconds}, rate={response.PacingRateBytesPerSecond}");
        Assert.Equal(0, response.HasteLearnedRateBytesPerSecond);
        Assert.True(response.HastePaceBytesPerSecond > 0);
        Assert.True(serverSent.Count(packet => StreamPacket.Parse(packet).PacketNumber > 0) > 0);
    }
}
