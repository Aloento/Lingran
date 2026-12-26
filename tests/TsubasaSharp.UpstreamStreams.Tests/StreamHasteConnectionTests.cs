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

    [Fact]
    public void PathMemorySeedsPrimaryAndMultipathLanesWithHASTEState()
    {
        StreamHasteMemory haste = new(500_000, Held: false, SuccessesBeforeRetry: 1,
            SuccessfulBursts: 0, FailedBursts: 0, RetryPaceBytesPerSecond: 0,
            new[] { new StreamHasteSample(450_000, 0.01, 12_000) });
        StreamPathMemory memory = new(null, new[]
        {
            new StreamPathMemoryEntry(0, false, 0, 0) { Haste = haste },
            new StreamPathMemoryEntry(2, false, 0, 0) { Haste = haste with { LearnedRateBytesPerSecond = 700_000 } },
        });
        List<StreamPathEndpoint> endpoints = new()
        {
            new StreamPathEndpoint(0, _ => { }),
            new StreamPathEndpoint(2, _ => { }),
        };
        StreamConnection connection = new(new StreamConnectionOptions
        {
            NowMilliseconds = () => 0,
            PathMemory = memory,
            PathProvider = () => endpoints,
        }, _ => { });
        connection.Tick();

        StreamPathStatistics primary = connection.GetPathStatistics().Single(item => item.PathId == 0);
        Assert.Equal(500_000, primary.HasteLearnedRateBytesPerSecond, 6);
        StreamPathStatistics secondary = connection.GetPathStatistics().Single(item => item.PathId == 2);
        Assert.Equal(700_000, secondary.HasteLearnedRateBytesPerSecond, 6);

        StreamPathMemory captured = connection.CapturePathMemory();
        Assert.Equal(500_000, captured.Paths.Single(entry => entry.PathId == 0).Haste!.LearnedRateBytesPerSecond, 6);
        Assert.Equal(700_000, captured.Paths.Single(entry => entry.PathId == 2).Haste!.LearnedRateBytesPerSecond, 6);
        Assert.Single(captured.Paths.Single(entry => entry.PathId == 0).Haste!.History);
    }
}
