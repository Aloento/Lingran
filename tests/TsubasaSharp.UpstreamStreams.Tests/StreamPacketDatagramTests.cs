using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

public sealed class StreamPacketDatagramTests
{
    [Fact]
    public void PacketDatagramHookFallsBackToStreamQueueUntilCapabilityIsAvailable()
    {
        bool enabled = false;
        List<byte[]> sent = new();
        List<byte[]> direct = new();
        var client = new StreamConnection(new StreamConnectionOptions
        {
            IsClient = true,
            PacketDatagramSender = (_, payload) => direct.Add(payload.ToArray()),
            PacketDatagramEnabled = () => enabled,
        }, packet => sent.Add(packet.ToArray()));
        StreamChannel channel = client.Open("udp");
        sent.Clear();

        Assert.Equal(1136, client.MaxDatagramSize);
        channel.SendDatagram(new byte[] { 5, 6, 7 });
        Assert.Single(sent);
        Assert.Empty(direct);
        Assert.Equal(1, client.DatagramsSent);

        sent.Clear();
        enabled = true;
        Assert.Equal(65507, client.MaxDatagramSize);
        channel.SendDatagram(new byte[] { 1, 2, 3 });
        Assert.Empty(sent);
        Assert.Equal(new byte[] { 1, 2, 3 }, Assert.Single(direct));
        Assert.Equal(1, client.DatagramsSent);
    }

    [Fact]
    public async Task PacketDatagramHookBypassesStreamQueue_AndReceiveBuffersBeforeOpen()
    {
        List<byte[]> clientPackets = new();
        List<(ulong StreamId, byte[] Payload)> direct = new();
        var client = new StreamConnection(new StreamConnectionOptions
        {
            IsClient = true,
            PacketDatagramSender = (streamId, payload) => direct.Add((streamId, payload.ToArray())),
        }, packet => clientPackets.Add(packet.ToArray()));
        var server = new StreamConnection(new StreamConnectionOptions { IsClient = false }, _ => { });
        StreamChannel channel = client.Open("udp");
        Assert.NotEmpty(clientPackets);
        byte[] open = clientPackets[^1];
        clientPackets.Clear();

        byte[] early = [9, 8, 7, 6];
        server.ReceiveDatagram(channel.Id, early);
        Assert.Equal(1, server.DatagramsReceived);
        server.ReceivePacket(open);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        StreamChannel accepted = await server.AcceptAsync(timeout.Token);
        Assert.Equal(channel.Id, accepted.Id);
        Assert.Equal(early, await accepted.ReadDatagramAsync(timeout.Token));

        byte[] payload = [1, 2, 3, 4];
        channel.SendDatagram(payload);
        (ulong StreamId, byte[] Payload) sent = Assert.Single(direct);
        Assert.Equal(channel.Id, sent.StreamId);
        Assert.Equal(payload, sent.Payload);
        Assert.Empty(clientPackets);
        Assert.Equal(0, client.DatagramsSent);
        Assert.Equal(65507, client.MaxDatagramSize);
        Assert.Throws<ArgumentOutOfRangeException>(() => channel.SendDatagram(new byte[65508]));
        Assert.Single(direct);
    }
}
