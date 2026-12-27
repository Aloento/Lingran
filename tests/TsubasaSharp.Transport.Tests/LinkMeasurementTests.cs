using Xunit;

namespace TsubasaSharp.Transport.Tests;

/// <summary>Always-on path and application measurement used by --report, without congestion control.</summary>
public sealed class LinkMeasurementTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static (LatestSession Client, LatestSession Server) CreatePair()
    {
        byte[] c2s = Enumerable.Repeat((byte)0x61, 32).ToArray();
        byte[] s2c = Enumerable.Repeat((byte)0x62, 32).ToArray();
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, UdpListenerEnabled = false, ReorderEnabled = false,
            RequireDeclaredSource = false, KeepaliveInterval = TimeSpan.FromMinutes(5),
        };
        var client = LatestSession.Adopt(new TransportNegotiatedSession(0x11223344u, true, LatestCapabilities.Offered, c2s, s2c), options, T0, TimeSpan.FromMilliseconds(10));
        var server = LatestSession.Adopt(new TransportNegotiatedSession(0x11223344u, false, LatestCapabilities.Offered, c2s, s2c), options, T0, TimeSpan.FromMilliseconds(10));
        return (client, server);
    }

    [Fact]
    public void ClientPathAccount_MeasuresVariationQueueAndInboundLoss_AndServerCountsUniqueApplicationDatagrams()
    {
        (LatestSession client, LatestSession server) = CreatePair();
        DateTime now = T0;
        for (int i = 0; i < 5; i++)
        {
            byte[] packet = TestSupport.V4("10.9.0.2", "198.51.100.7", 80 + i, (byte)(0x10 + i));
            now = now.AddMilliseconds(300);
            List<byte[]> sent = client.SendRawIp(packet, now);
            Assert.NotEmpty(sent);
            foreach (byte[] wire in sent)
            {
                List<byte[]> replies = server.HandleDatagram(wire, now.AddMilliseconds(2));
                foreach (byte[] reply in replies) client.HandleDatagram(reply, now.AddMilliseconds(4));
            }
            server.TakeReady();
        }
        TransportPathStatistics path = Assert.Single(client.PathStatistics);
        Assert.True(path.HasReport);
        Assert.NotNull(path.RttMilliseconds);
        Assert.NotNull(path.RttVariationMilliseconds);
        Assert.True(path.RttVariationMilliseconds >= 0);
        Assert.NotNull(path.QueueMilliseconds);
        Assert.True(path.QueueMilliseconds >= 0);
        Assert.NotNull(path.LossInbound);
        Assert.InRange(path.LossInbound.Value, 0.0, 1.0);
        TransportCounters serverCounters = server.Statistics();
        Assert.Equal(5, serverCounters.ApplicationDatagramsReceived);
        Assert.True(serverCounters.PeerApplicationDatagramsSent >= 5);
        Assert.Equal(0, serverCounters.ApplicationDatagramsRebuilt);
        Assert.True(server.Statistics().DataFramesReceived + server.Statistics().FragsReassembled >= 5);
    }
}
