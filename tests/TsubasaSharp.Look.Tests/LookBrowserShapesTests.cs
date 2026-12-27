using System.Net;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class LookBrowserShapesTests
{
    [Fact]
    public void ServerFront_AcknowledgesBothClientInitialPackets()
    {
        byte[] psk = Enumerable.Range(0, 32).Select(i => (byte)(0x41 + i * 5)).ToArray();
        var clock = new FixedTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));
        var remote = new IPEndPoint(IPAddress.Parse("203.0.113.19"), 443);
        ulong caps = ProtocolV2.BaselineCapabilities;
        using var front = new QuicLookServerFront(psk, caps, new SequenceRandom(0x33, 1), clock);
        using var client = new QuicLookClientHandshake(psk, "shapes.test", caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        Assert.Equal(2, flight.Length);
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        using Session session = answer.Session!;

        (QuicInitialKeys _, QuicInitialKeys serverKeys) = QuicInitialKeys.Derive(client.DestinationConnectionId);
        long largest = -1;
        OpenedInitial reply = TestWire.OpenInitial(serverKeys, answer.Datagrams[0], ref largest);
        ReadOnlySpan<byte> payload = reply.Payload;
        int p = 0;
        Assert.True(QuicVarInt.TryRead(payload[p..], out ulong frameType, out int n)); p += n;
        Assert.Equal((ulong)QuicFrames.FrameAck, frameType);
        Assert.True(QuicVarInt.TryRead(payload[p..], out ulong largestAck, out n)); p += n;
        Assert.True(QuicVarInt.TryRead(payload[p..], out ulong delay, out n)); p += n;
        Assert.True(QuicVarInt.TryRead(payload[p..], out ulong rangeCount, out n)); p += n;
        Assert.True(QuicVarInt.TryRead(payload[p..], out ulong firstRange, out n)); p += n;
        Assert.Equal(1UL, largestAck);
        Assert.Equal(0UL, delay);
        Assert.Equal(0UL, rangeCount);
        Assert.Equal(1UL, firstRange); // largest - firstRange = 0: both PN 0 and 1 are acknowledged
        Assert.True(QuicFrameParser.TryParse(payload, new List<CryptoRange>(), new List<(int Offset, byte[] Data)>(), out bool acknowledges));
        Assert.True(acknowledges);
    }
}
