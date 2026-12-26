using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

/// <summary>Deterministic final-flight promotion: only silence, not an RTO, enables tail bypass.</summary>
public sealed class StreamConnectionTailRepairTests
{
    private sealed class TestClock { public long Now; }

    private static StreamConnection Create(TestClock clock, List<byte[]> sent) =>
        new(new StreamConnectionOptions { NowMilliseconds = () => clock.Now }, packet => sent.Add(packet.ToArray()));

    [Fact]
    public async Task QuietWindowHeldSenderSendsTailRepairThenOnePacketPastWindow()
    {
        TestClock clock = new();
        List<byte[]> sent = new();
        StreamConnection connection = Create(clock, sent);
        StreamChannel channel = connection.Open("tail");
        await channel.WriteAsync(new byte[64 * 1024]);
        int before = sent.Count;
        Assert.True(before >= 8, "the first flight should fill the initial congestion window");

        clock.Now = 1;
        connection.Tick();
        Assert.Equal(before, sent.Count); // no promotion before the two millisecond quiet boundary

        clock.Now = 2;
        connection.Tick();
        List<StreamPacket> added = sent.Skip(before).Select(bytes => StreamPacket.Parse(bytes)).ToList();
        Assert.NotEmpty(added);
        Assert.Contains(added[0].Frames, frame => frame is WholeRepairFrame);
        Assert.DoesNotContain(added[0].Frames, frame => frame is StreamDataFrame);

        // Once the owed tail repair has gone, one data packet may follow past the normal
        // window. The pass is consumed by that member and does not turn into a new window.
        StreamPacket? passedData = added.Skip(1).FirstOrDefault(packet => packet.Frames.Any(frame => frame is StreamDataFrame));
        Assert.NotNull(passedData);
        Assert.True(added.Skip(1).All(packet => packet.Frames.Any(frame => frame is StreamDataFrame)));
        Assert.Equal(2, added.Count);
        Assert.Equal(1, added.Count(packet => packet.Frames.Any(frame => frame is WholeRepairFrame)));
        ulong last = connection.LastSentPacketNumber;
        clock.Now = 3;
        connection.Tick();
        Assert.Equal(last, connection.LastSentPacketNumber);
    }

    [Fact]
    public async Task IdleSenderCertifiesClosedStripeWithoutWaitingForLossReport()
    {
        TestClock clock = new();
        List<byte[]> sent = new();
        StreamConnection connection = Create(clock, sent);
        StreamChannel channel = connection.Open("idle-tail");
        await channel.WriteAsync(new byte[2_000]);
        int before = sent.Count;
        int dataPacketsBefore = sent.Select(bytes => StreamPacket.Parse(bytes))
            .Count(packet => packet.Frames.Any(frame => frame is StreamDataFrame));
        Assert.True(dataPacketsBefore >= 2, "the payload should form a multi-member stripe");

        clock.Now = 2;
        connection.Tick();
        List<StreamPacket> added = sent.Skip(before).Select(bytes => StreamPacket.Parse(bytes)).ToList();
        Assert.Contains(added, packet => packet.Frames.Any(frame => frame is WholeRepairFrame));
        // No delivery report named a missing member. The repair is forward protection for the
        // stopped sender, not a retransmission of the original data packet.
        Assert.DoesNotContain(added, packet => packet.Frames.Any(frame => frame is StreamDataFrame));
        Assert.True(connection.LastSentPacketNumber > 0);
    }
}
