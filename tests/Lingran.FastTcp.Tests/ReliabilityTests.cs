using System.Net;

namespace Lingran.FastTcp.Tests;

public sealed class ReliabilityAndFairnessPrimitiveTests
{
    [Fact]
    public void OutOfOrderSegments_AreReassembled_AndSackBlocksReported()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness);
        byte[] first = "first-"u8.ToArray();
        byte[] second = "second"u8.ToArray();
        byte[] third = "third"u8.ToArray();
        uint start = client.Seq;

        List<FastTcpPacket> ack1 = client.SendRaw(FastTcpFlags.Ack | FastTcpFlags.Psh, start, client.Ack, first);
        Assert.Equal(start + (uint)first.Length, ack1[0].AcknowledgmentNumber);
        uint thirdStart = start + (uint)first.Length + (uint)second.Length;
        List<FastTcpPacket> ack3 = client.SendRaw(FastTcpFlags.Ack | FastTcpFlags.Psh, thirdStart, client.Ack, third);
        FastTcpPacket gapAck = Assert.Single(ack3);
        Assert.Equal(start + (uint)first.Length, gapAck.AcknowledgmentNumber);
        FastTcpSackBlock block = Assert.Single(gapAck.SackBlocks);
        Assert.Equal(thirdStart, block.Left);
        Assert.Equal(thirdStart + (uint)third.Length, block.Right);
        Assert.Equal(1, harness.Stack.GetStatistics().OutOfOrderSegments);

        List<FastTcpPacket> ack2 = client.SendRaw(FastTcpFlags.Ack | FastTcpFlags.Psh, start + (uint)first.Length, client.Ack, second);
        FastTcpPacket filled = Assert.Single(ack2);
        Assert.Equal(thirdStart + (uint)third.Length, filled.AcknowledgmentNumber);
        Assert.Empty(filled.SackBlocks);
        byte[] delivered = client.ReadAcceptedExactly(first.Length + second.Length + third.Length);
        Assert.Equal("first-secondthird"u8.ToArray(), delivered);
        Assert.Equal(1, client.Accepted.GetSnapshot().OutOfOrderSegments);
    }

    [Fact]
    public void DuplicateSegment_IsAcknowledgedOnce_WithoutDuplicatingBytes()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness);
        byte[] payload = "0123456789"u8.ToArray();
        uint start = client.Seq;
        client.SendRaw(FastTcpFlags.Ack | FastTcpFlags.Psh, start, client.Ack, payload);
        List<FastTcpPacket> duplicateAck = client.SendRaw(FastTcpFlags.Ack | FastTcpFlags.Psh, start, client.Ack, payload);
        Assert.Equal(start + 10, Assert.Single(duplicateAck).AcknowledgmentNumber);
        Assert.Equal(payload, client.ReadAcceptedExactly(10));
        client.Seq = start + 10;
        client.SendFin();
        Assert.Equal(0, client.Accepted.Stream.Read(new byte[1], 0, 1));
    }

    [Fact]
    public void RetransmissionTimeout_BacksOff_AndAbortsAfterLimit()
    {
        using TestHarness harness = new(new FastTcpOptions
        {
            EnableTimers = false,
            InitialRtoMs = 1000,
            MinRtoMs = 200,
            MaxRtoMs = 60000,
            MaxRetransmissions = 3,
        });
        TestClient client = TestClient.Connect(harness);
        byte[] data = new byte[2000];
        new Random(3).NextBytes(data);
        client.Accepted.Stream.Write(data);
        List<FastTcpPacket> initial = harness.DrainOutbox();
        Assert.Equal(2, initial.Count);

        Assert.Empty(harness.Advance(999));
        List<FastTcpPacket> retransmit1 = harness.Advance(1);
        FastTcpPacket firstRetransmit = Assert.Single(retransmit1);
        Assert.Equal(initial[0].SequenceNumber, firstRetransmit.SequenceNumber);
        Assert.Equal(initial[0].Payload.ToArray(), firstRetransmit.Payload.ToArray());
        Assert.Equal(2000, client.Accepted.GetSnapshot().RtoMs);
        Assert.Equal(1, harness.Stack.GetStatistics().TimeoutRetransmissions);

        Assert.Empty(harness.Advance(1999));
        List<FastTcpPacket> retransmit2 = harness.Advance(1);
        Assert.Single(retransmit2);
        Assert.Equal(4000, client.Accepted.GetSnapshot().RtoMs);

        Assert.Empty(harness.Advance(3999));
        Assert.Single(harness.Advance(1));
        Assert.Equal(8000, client.Accepted.GetSnapshot().RtoMs);
        Assert.Equal(3, harness.Stack.GetStatistics().TimeoutRetransmissions);
        Assert.Equal(0, harness.Stack.GetStatistics().AbortedConnections);

        List<FastTcpPacket> terminal = harness.Advance(8000);
        Assert.Contains(terminal, packet => packet.HasFlag(FastTcpFlags.Rst));
        FastTcpStatistics stats = harness.Stack.GetStatistics();
        Assert.Equal(1, stats.AbortedConnections);
        Assert.Equal(0, stats.ActiveConnections);
        Assert.Empty(harness.Stack.GetConnectionSnapshots());
    }

    [Fact]
    public void FastRetransmit_AfterThreeDuplicateAcks_AndPartialAckRecovery()
    {
        using TestHarness harness = new(new FastTcpOptions
        {
            EnableTimers = false,
            CongestionControl = FastTcpCongestionControl.Reno,
        });
        TestClient client = TestClient.Connect(harness);
        byte[] data = new byte[20 * 1460];
        new Random(11).NextBytes(data);
        client.Accepted.Stream.Write(data);
        List<FastTcpPacket> initial = harness.DrainOutbox();
        Assert.Equal(10, initial.Count);
        Assert.Equal(14_600, client.Accepted.GetSnapshot().CwndBytes);

        Assert.Empty(client.SendAck());
        Assert.Empty(client.SendAck());
        List<FastTcpPacket> fast = client.SendAck();
        FastTcpPacket fastRetransmit = Assert.Single(fast);
        Assert.Equal(initial[0].SequenceNumber, fastRetransmit.SequenceNumber);
        Assert.Equal(initial[0].Payload.ToArray(), fastRetransmit.Payload.ToArray());
        FastTcpConnectionSnapshot recovery = client.Accepted.GetSnapshot();
        Assert.True(recovery.InRecovery);
        Assert.Equal(7300, recovery.CwndBytes);
        Assert.Equal(7300, recovery.SsthreshBytes);
        Assert.Equal(1, harness.Stack.GetStatistics().FastRetransmits);
        Assert.Equal(1, harness.Stack.GetStatistics().Retransmissions);

        // A fourth duplicate ACK in recovery releases the next unsacked hole exactly once (simplified SACK recovery).
        FastTcpPacket secondRetransmit = Assert.Single(client.SendAck());
        Assert.Equal(initial[1].SequenceNumber, secondRetransmit.SequenceNumber);
        Assert.Equal(initial[1].Payload.ToArray(), secondRetransmit.Payload.ToArray());
        Assert.Equal(1, harness.Stack.GetStatistics().FastRetransmits);
        Assert.Equal(2, harness.Stack.GetStatistics().Retransmissions);

        // Partial ACK: acknowledge the first two segments; NewReno retransmits the next unacked segment.
        client.Ack = initial[1].SequenceNumber + (uint)initial[1].Payload.Length;
        List<FastTcpPacket> partial = client.SendAck();
        FastTcpPacket nextRetransmit = Assert.Single(partial);
        Assert.Equal(initial[2].SequenceNumber, nextRetransmit.SequenceNumber);
        Assert.Equal(initial[2].Payload.ToArray(), nextRetransmit.Payload.ToArray());
        Assert.True(client.Accepted.GetSnapshot().InRecovery);

        List<FastTcpPacket> rest = client.AcknowledgeAll(initial);
        Assert.True(rest.Count > 0);
        Assert.Equal(5, rest.Count); // cwnd remained 7300 bytes after recovery; 5 full segments are in flight.
        Assert.False(client.Accepted.GetSnapshot().InRecovery);
        Assert.Equal(7300, client.Accepted.GetSnapshot().CwndBytes);
    }

    [Fact]
    public void PeerWindow_LimitsFlight_ThenWindowUpdateReleasesMore()
    {
        using TestHarness harness = new();
        TestClient client = TestClient.Connect(harness, windowBytes: 128 * 10);
        Assert.Equal(1280, client.Accepted.GetSnapshot().PeerWindowBytes);
        byte[] data = new byte[5 * 1460];
        new Random(5).NextBytes(data);
        client.Accepted.Stream.Write(data);
        List<FastTcpPacket> limited = harness.DrainOutbox();
        Assert.Equal(1280, limited.Sum(packet => packet.Payload.Length));
        Assert.Equal(1280, limited[0].Payload.Length);
        Assert.Equal(1280, client.Accepted.GetSnapshot().InFlightBytes);

        client.WindowBytes = 128 * 100;
        List<FastTcpPacket> released = client.Acknowledge(limited[0]);
        Assert.Equal(data.Length - 1280, released.Sum(packet => packet.Payload.Length));
    }

    [Fact]
    public void SynRetransmissions_BackOff_AndAbortAtLimit()
    {
        using TestHarness harness = new(new FastTcpOptions
        {
            EnableTimers = false,
            InitialRtoMs = 1000,
            MinRtoMs = 200,
            MaxRtoMs = 60000,
            MaxRetransmissions = 2,
        });
        byte[] syn = FastTcpPacketWriter.Build(
            IPAddress.Parse(TestClient.DefaultClientIp),
            40000,
            IPAddress.Parse(TestClient.DefaultServerIp),
            443,
            100,
            0,
            FastTcpFlags.Syn,
            65535,
            default,
            FastTcpPacketWriter.BuildSynOptions(1460, 7, true));
        List<FastTcpPacket> first = harness.Deliver(syn);
        Assert.Equal(5000u, Assert.Single(first).SequenceNumber);
        Assert.Empty(harness.Advance(999));
        List<FastTcpPacket> retry1 = harness.Advance(1);
        Assert.Equal(5000u, Assert.Single(retry1).SequenceNumber);
        Assert.Equal(1, harness.Stack.GetStatistics().SynRetransmits);
        Assert.Empty(harness.Advance(1999));
        List<FastTcpPacket> retry2 = harness.Advance(1);
        Assert.Equal(5000u, Assert.Single(retry2).SequenceNumber);
        Assert.Equal(2, harness.Stack.GetStatistics().SynRetransmits);
        Assert.Empty(harness.Advance(3999));
        List<FastTcpPacket> afterLimit = harness.Advance(1);
        Assert.Empty(afterLimit);
        FastTcpStatistics stats = harness.Stack.GetStatistics();
        Assert.Equal(1, stats.AbortedConnections);
        Assert.Equal(0, stats.ActiveConnections);
    }
}
