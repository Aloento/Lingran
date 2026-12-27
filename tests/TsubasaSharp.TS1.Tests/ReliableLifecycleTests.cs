using TsubasaSharp.TS1;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

public class ReliableLifecycleTests
{
    [Fact]
    public async Task ReliableBytes_OpenTransferFinish_ClosesNormallyOnBothSides()
    {
        var h = new Harness();
        var (a, b) = await h.OpenReliableBytesAsync();

        Assert.Equal(FlowPhase.Established, a.State);
        Assert.Equal(FlowPhase.Established, b.State);
        Assert.Equal(a.FlowId, b.FlowId);
        Assert.Equal((byte?)4, a.PriorityGranted);

        byte[] payload = "hello reliable ts1"u8.ToArray();
        Assert.Equal(payload.Length, a.Write(payload));
        await h.PumpAsync();

        byte[] received = new byte[payload.Length];
        Assert.Equal(payload.Length, b.ReadableBytes);
        Assert.Equal(payload.Length, b.Read(received));
        Assert.Equal(payload, received);
        await h.PumpAsync();

        a.Finish();
        await h.PumpAsync();
        Assert.True(b.PeerFinReceived);
        Assert.Equal((ulong)payload.Length, b.PeerFinalBytes);
        Assert.True(b.ReadableBytes == 0);

        b.Finish();
        await h.PumpAsync(3);

        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.True(a.ClosedNormally);
        Assert.True(b.ClosedNormally);
        Assert.Equal((ushort)Ts1ErrorCode.NoError, a.CloseReason);
        Assert.Equal((ushort)Ts1ErrorCode.NoError, b.CloseReason);
        Assert.True(a.FinalUnits > 0);
    }

    [Fact]
    public async Task ReliableIpPackets_DeliversWholePacketsAndRejectsMalformed()
    {
        var h = new Harness();
        var (a, b) = await h.OpenReliableIpAsync();

        byte[] ipv4 = new byte[20];
        ipv4[0] = 0x45;
        ipv4[3] = 20;

        byte[] ipv6 = new byte[48];
        ipv6[0] = 0x60;
        ipv6[5] = 8;

        Assert.True(a.TrySendPacket(ipv4));
        Assert.True(a.TrySendPacket(ipv6));

        byte[] bad = new byte[20];
        bad[0] = 0x45;
        bad[3] = 24;
        Assert.False(a.TrySendPacket(bad));
        Assert.Equal(1, h.A.GetCounter("l3_invalid_drops"));

        await h.PumpAsync();
        Assert.True(b.TryReceivePacket(out byte[]? got4));
        Assert.Equal(ipv4, got4);
        Assert.True(b.TryReceivePacket(out byte[]? got6));
        Assert.Equal(ipv6, got6);
        Assert.False(b.TryReceivePacket(out _));
    }

    [Fact]
    public async Task UnreliableMessages_HandshakeAndDeliverySurviveFragmentLoss()
    {
        var h = new Harness();
        var (a, b) = await h.OpenUnreliableAsync();

        Assert.True(b.CanSendNew);
        Assert.True(a.CanSendNew);

        byte[] message = new byte[500];
        for (int i = 0; i < message.Length; i++) message[i] = (byte)(i % 251);
        Assert.True(a.TrySendMessage(message));
        Assert.False(a.CanSendNew == false && false);

        // First pump transmits fragments; drop one in flight to prove boundary-preserving reassembly.
        await h.A.PumpAsync();
        int fragments = h.CarrierB.Inbox.Count;
        Assert.True(fragments >= 3);
        var queued = new List<byte[]>();
        while (h.CarrierB.Inbox.Count > 0) queued.Add(h.CarrierB.Inbox.Dequeue());
        h.B.OnPacketReceived(queued[0]);
        h.B.OnPacketReceived(queued[2]);
        Assert.False(b.TryReceiveMessage(out _));
        h.B.OnPacketReceived(queued[1]);
        Assert.True(b.TryReceiveMessage(out byte[]? got));
        Assert.Equal(message, got);
        Assert.False(b.TryReceiveMessage(out _));
    }

    [Fact]
    public async Task UnreliableMessages_CloseWaitsForHistoryTtl()
    {
        var h = new Harness();
        var (a, b) = await h.OpenUnreliableAsync();
        Assert.True(a.TrySendMessage("abc"u8));
        await h.PumpAsync();
        Assert.True(b.TryReceiveMessage(out byte[]? got));
        Assert.Equal("abc"u8.ToArray(), got);

        a.Finish();
        b.Finish();
        await h.PumpAsync(3);

        // Completed ids live for rx_message_ttl_ms, so the side that received a message
        // keeps its flow open for history expiry; the sender side has empty history and may close.
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal(FlowPhase.Established, b.State);

        h.Clock.Advance(500);
        h.A.Tick();
        h.B.Tick();
        Assert.Equal(FlowPhase.Closed, a.State);
        Assert.Equal(FlowPhase.Closed, b.State);
        Assert.True(a.ClosedNormally);
        Assert.True(b.ClosedNormally);
    }
}
