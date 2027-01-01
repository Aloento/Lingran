using System.Net;
using System.Text;

namespace Lingran.FastTcp.Tests;

public sealed class HandshakeAndDataTests
{
    [Fact]
    public void Handshake_NegotiatesMssWindowScaleAndSack()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness);
        FastTcpPacket synAck = client.LastPackets[0];
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
        Assert.Equal(101u, synAck.AcknowledgmentNumber);
        Assert.Equal(5000u, synAck.SequenceNumber);
        Assert.Equal(1460, synAck.Mss);
        Assert.Equal(5, synAck.WindowScale);
        Assert.True(synAck.SackPermitted);

        FastTcpConnectionSnapshot snapshot = client.Accepted.GetSnapshot();
        Assert.Equal("Established", snapshot.State);
        Assert.Equal("cubic", snapshot.CongestionControl);
        Assert.Equal(14600, snapshot.CwndBytes);
        Assert.Equal(1 << 20, snapshot.ReceiveWindowBytes);
        FastTcpStatistics stats = harness.Stack.GetStatistics();
        Assert.Equal(1, stats.SynReceived);
        Assert.Equal(1, stats.AcceptedConnections);
        Assert.Equal(1, stats.ActiveConnections);
        Assert.Equal(1, stats.PacketsSent);
    }

    [Fact]
    public void ClientData_ReachesStream_AndServerReplyIsEmitted()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness);
        byte[] request = Encoding.ASCII.GetBytes("GET /smoke HTTP/1.1\r\nHost: fasttcp\r\n\r\n");
        List<FastTcpPacket> acks = client.SendData(request);
        Assert.Single(acks);
        Assert.True(acks[0].HasFlag(FastTcpFlags.Ack));
        Assert.Equal(client.Seq, acks[0].AcknowledgmentNumber);
        Assert.Empty(acks[0].Payload.ToArray());

        byte[] received = client.ReadAcceptedExactly(request.Length);
        Assert.Equal(request, received);

        byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        client.Accepted.Stream.Write(response);
        List<FastTcpPacket> emitted = harness.DrainOutbox();
        byte[] payload = TestUtil.Concat(emitted);
        Assert.Equal(response, payload);
        Assert.All(emitted, packet =>
        {
            Assert.True(packet.HasFlag(FastTcpFlags.Ack));
            Assert.True(packet.HasFlag(FastTcpFlags.Psh));
            Assert.Equal(client.Seq, packet.AcknowledgmentNumber);
            Assert.True(packet.Payload.Length <= 1460);
        });
        Assert.Equal(unchecked(client.ServerIss + 1), emitted[0].SequenceNumber);
        Assert.Equal(client.Seq, emitted[0].AcknowledgmentNumber);
        Assert.Empty(client.AcknowledgeAll(emitted));

        FastTcpConnectionSnapshot snapshot = client.Accepted.GetSnapshot();
        Assert.Equal(response.Length, snapshot.BytesSent);
        Assert.Equal(request.Length, snapshot.BytesReceived);
        Assert.Equal(0, snapshot.InFlightBytes);
    }

    [Fact]
    public void ServerSend_RespectsInitialCwnd_ThenGrowsAfterAcks()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness, windowBytes: 4 << 20);
        byte[] data = new byte[100_000];
        new Random(7).NextBytes(data);
        client.Accepted.Stream.Write(data);

        List<FastTcpPacket> first = harness.DrainOutbox();
        Assert.Equal(10, first.Count);
        Assert.All(first, packet => Assert.Equal(1460, packet.Payload.Length));
        Assert.Equal(14_600, first.Sum(packet => packet.Payload.Length));
        for (int index = 1; index < first.Count; index++)
        {
            Assert.Equal(TestUtil.EndOf(first[index - 1]), first[index].SequenceNumber);
        }

        Assert.Equal(14_600, client.Accepted.GetSnapshot().InFlightBytes);
        List<FastTcpPacket> second = client.AcknowledgeAll(first);
        Assert.True(second.Sum(packet => packet.Payload.Length) > 0);
        FastTcpConnectionSnapshot snapshot = client.Accepted.GetSnapshot();
        Assert.Equal(16_060, snapshot.CwndBytes);
        Assert.Equal(16_060, snapshot.InFlightBytes);
    }

    [Fact]
    public void NoWindowScale_DoesNotAdvertiseScale_AndCapsWindow()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness, windowScale: false);
        FastTcpPacket synAck = client.LastPackets[0];
        Assert.Equal(-1, synAck.WindowScale);
        FastTcpConnectionSnapshot snapshot = client.Accepted.GetSnapshot();
        Assert.True(snapshot.ReceiveWindowBytes <= 65535);
        Assert.Equal(65535, synAck.Window);

        byte[] response = new byte[70_000];
        client.Accepted.Stream.Write(response);
        List<FastTcpPacket> emitted = harness.DrainOutbox();
        Assert.True(emitted.Sum(packet => packet.Payload.Length) <= 14_600);
        Assert.All(emitted, packet => Assert.Equal(65535, packet.Window));
    }

    [Fact]
    public void ReceiveWindow_ShrinksToZero_ThenOpensWithWindowUpdate()
    {
        using TestHarness harness = new(new FastTcpOptions { EnableTimers = false, ReceiveBufferBytes = 65536 });
        TestClient client = TestClient.Connect(harness);
        FastTcpPacket synAck = client.LastPackets[0];
        Assert.Equal(1, synAck.WindowScale);
        Assert.Equal(65535, synAck.Window);

        byte[] chunks = Enumerable.Repeat((byte)0x5A, 50 * 1460).ToArray();
        client.SendData(chunks);
        FastTcpConnectionSnapshot full = client.Accepted.GetSnapshot();
        Assert.Equal(0, full.ReceiveWindowBytes);
        Assert.Equal(65536, harness.Stack.GetStatistics().BytesToApplication);

        byte[] read = client.ReadAcceptedExactly(65536);
        Assert.Equal(65536, read.Length);
        List<FastTcpPacket> updates = harness.DrainOutbox();
        Assert.Contains(updates, packet => packet.Window > 0 && packet.HasFlag(FastTcpFlags.Ack));
        Assert.True(harness.Stack.GetStatistics().WindowUpdates >= 1);
        Assert.True(client.Accepted.GetSnapshot().ReceiveWindowBytes > 0);
    }

    [Fact]
    public async Task FinHalfClose_DeliversEof_ThenServerFinCloses()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness);
        byte[] request = "last-bytes"u8.ToArray();
        client.SendData(request);
        List<FastTcpPacket> finAck = client.SendFin();
        Assert.Single(finAck);
        Assert.Equal(client.Seq, finAck[0].AcknowledgmentNumber);
        Assert.Equal(request.Length, client.ReadAcceptedExactly(request.Length).Length);
        Assert.Equal(0, client.Accepted.Stream.Read(new byte[8], 0, 8));
        Assert.Equal("CloseWait", client.Accepted.GetSnapshot().State);

        await ((FastTcpStream)client.Accepted.Stream).CompleteWritingAsync();
        List<FastTcpPacket> serverFin = harness.DrainOutbox();
        Assert.Contains(serverFin, packet => packet.HasFlag(FastTcpFlags.Fin));
        Assert.Equal("LastAck", client.Accepted.GetSnapshot().State);

        List<FastTcpPacket> afterFinAck = client.AcknowledgeAll(serverFin);
        Assert.Empty(afterFinAck);
        Assert.Empty(harness.Stack.GetConnectionSnapshots());
        FastTcpStatistics stats = harness.Stack.GetStatistics();
        Assert.Equal(1, stats.ClosedConnections);
        Assert.Equal(0, stats.AbortedConnections);
        Assert.Equal(0, stats.ActiveConnections);
    }

    [Fact]
    public async Task Rst_AbortsConnection_AndFaultsPendingRead()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness);
        Task<int> pendingRead = client.Accepted.Stream.ReadAsync(new byte[16]).AsTask();
        client.SendRaw(FastTcpFlags.Rst | FastTcpFlags.Ack, client.Seq, client.Ack);

        await Assert.ThrowsAsync<IOException>(() => pendingRead);
        Assert.Throws<IOException>(() => client.Accepted.Stream.Write("x"u8.ToArray()));
        FastTcpStatistics stats = harness.Stack.GetStatistics();
        Assert.Equal(1, stats.AbortedConnections);
        Assert.Equal(0, stats.ActiveConnections);
        Assert.Empty(harness.Stack.GetConnectionSnapshots());
    }

    [Fact]
    public void InvalidChecksum_IsDropped_AndUnknownFlowGetsReset()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness, clientPort: 41000);
        byte[] syn = client.BuildRaw(
            FastTcpFlags.Syn,
            77,
            0,
            [],
            FastTcpPacketWriter.BuildSynOptions(1460, 7, true),
            65535);
        syn[^1] ^= 0xFF;
        Assert.Empty(harness.Deliver(syn));
        Assert.Equal(1, harness.Stack.GetStatistics().ChecksumErrors);

        byte[] unknownAck = FastTcpPacketWriter.Build(
            IPAddress.Parse(TestClient.DefaultClientIp),
            42000,
            IPAddress.Parse(TestClient.DefaultServerIp),
            443,
            1,
            1,
            FastTcpFlags.Ack,
            100);
        List<FastTcpPacket> resets = harness.Deliver(unknownAck);
        FastTcpPacket reset = Assert.Single(resets);
        Assert.Equal(FastTcpFlags.Rst, reset.Flags);
        Assert.Equal(1u, reset.SequenceNumber);
        Assert.Equal(1, harness.Stack.GetStatistics().ConnectRefusals);
    }

    [Fact]
    public void IPv6_HandshakeAndData()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness, clientIp: "2001:db8::2", serverIp: "2001:db8::1");
        Assert.True(client.LastPackets[0].IsIpv6);
        byte[] payload = "ipv6-user-space-tcp"u8.ToArray();
        client.SendData(payload);
        Assert.Equal(payload, client.ReadAcceptedExactly(payload.Length));
        byte[] reply = "ipv6-reply"u8.ToArray();
        client.Accepted.Stream.Write(reply);
        List<FastTcpPacket> emitted = harness.DrainOutbox();
        Assert.True(emitted[0].IsIpv6);
        Assert.Equal(reply, TestUtil.Concat(emitted));
    }
}
