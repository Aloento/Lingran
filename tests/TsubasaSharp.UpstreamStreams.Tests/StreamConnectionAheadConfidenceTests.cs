using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

public sealed class StreamConnectionAheadConfidenceTests
{
    [Fact]
    public async Task BulkStripeClosesAtEvenOddsWithoutSpeculativeRepairs()
    {
        List<byte[]> sent = new();
        StreamConnection connection = new(new StreamConnectionOptions { NowMilliseconds = () => 0 },
            packet => sent.Add(packet.ToArray()));
        StreamChannel channel = connection.Open("bulk");
        await channel.WriteAsync(new byte[400 * 1024]);

        ulong acknowledged = 0;
        for (int turn = 0; turn < 64; turn++)
        {
            List<StreamPacket> sentPackets = sent.Select(packet => StreamPacket.Parse(packet))
                .Where(packet => packet.PacketNumber > acknowledged).ToList();
            if (sentPackets.Count == 0) break;
            acknowledged = sentPackets.Max(packet => packet.PacketNumber);
            connection.ReceivePacket(StreamPacket.ReportOnly(
                new TallyFrame(acknowledged, acknowledged + 1, acknowledged + 1, Array.Empty<TallyStripe>())).Encode());
        }

        List<StreamPacket> numbered = sent.Select(packet => StreamPacket.Parse(packet))
            .Where(packet => packet.PacketNumber != 0).ToList();
        Assert.True(numbered.Count > 16, $"acknowledged={acknowledged}, numbered={numbered.Count}");
        Assert.True(numbered.Count(packet => packet.Frames.OfType<MemberFrame>().Any(member => member.Index == 0)) >= 2,
            "a report must close the first stripe while more bulk bytes wait");
        Assert.DoesNotContain(numbered, packet => packet.Frames.Any(frame => frame is WholeRepairFrame));
    }
}
