using Xunit;

namespace TsubasaSharp.RelayPaths.Tests;

/// <summary>
/// Deterministic checks of relay-chain composition against the pinned upstream 0fcb1e0
/// behaviour. These exercise only the IO-free helpers: a middle hop forwards classed
/// carried payloads without consuming their inner channel prefix, and relays replace
/// their cached hop picture by hop index rather than append or sort by quality.
/// </summary>
public sealed class UpstreamRelayParityTests
{
    [Fact]
    public void MiddleForwardsClassedCarriedDatagramsAndBareSidebandUnchanged()
    {
        using var origin = new CarryPort();
        using var farEnd = new CarryPort();
        CarryChannel originOne = origin.OpenChannel();
        CarryChannel originTwo = origin.OpenChannel();
        CarryChannel farOne = farEnd.OpenChannel();
        CarryChannel farTwo = farEnd.OpenChannel();

        // The payload itself starts with bytes that look like a channel prefix. A chain
        // must forward the classed datagram opaquely, not consume a second prefix.
        byte[] payload = [0x00, 0x02, 0xDE, 0xAD, 0xBE, 0xEF];
        Assert.True(originOne.Send(payload));
        Assert.True(origin.TryDequeueOutbound(out CarriedPacket? classed));
        Assert.False(classed!.Bare);
        Assert.Equal(1, classed.Channel);
        Assert.Equal(payload, classed.Payload);
        byte[] onChain = classed.ToDatagram();
        Assert.Equal([0x00, 0x01, .. payload], onChain);

        // A middle's application write is the whole classed datagram. The far end is
        // the first hop that interprets its outer channel prefix.
        byte[] middleForwarded = onChain.ToArray();
        farEnd.WritePacket(middleForwarded);
        Assert.True(farOne.TryRead(out byte[] atFar));
        Assert.Equal(payload, atFar);

        byte[] reply = [0x00, 0x01, 0x42];
        Assert.True(farTwo.Send(reply));
        Assert.True(farEnd.TryDequeueOutbound(out CarriedPacket? replyClassed));
        Assert.Equal([0x00, 0x02, .. reply], replyClassed!.ToDatagram());
        origin.WritePacket(replyClassed.ToDatagram());
        Assert.True(originTwo.TryRead(out byte[] atOrigin));
        Assert.Equal(reply, atOrigin);

        // A bare packet travels as sideband channel plus the untouched payload. A middle
        // retains both across the hop without wrapping the payload in a channel prefix.
        byte[] barePayload = [0x00, 0x07, 0x11, 0x22];
        Assert.True(originOne.Send(barePayload, bare: true));
        Assert.True(origin.TryDequeueOutbound(out CarriedPacket? bare));
        Assert.True(bare!.Bare);
        Assert.Equal(1, bare.Channel);
        Assert.Equal(barePayload, bare.Payload);
        farEnd.DeliverBare(bare.Channel, bare.Payload);
        Assert.True(farOne.TryRead(out byte[] bareAtFar));
        Assert.Equal(barePayload, bareAtFar);
        Assert.Equal(1UL, farEnd.BareReceived);
        Assert.False(originOne.TryRead(out _));
        Assert.False(farTwo.TryRead(out _));
    }

    [Fact]
    public void HopChainReplacementUsesUpstreamMapSemanticsAndKeepsOrderByHop()
    {
        var chain = new RelayHopChain();
        var own = new HopStatus(0, TimeSpan.FromMilliseconds(4), 0, 1000, 100, 200);
        var atZero = new HopStatus(0, TimeSpan.FromMilliseconds(10), 0.01, 1000, 100, 200);
        var firstAtOne = new HopStatus(1, TimeSpan.FromMilliseconds(20), 0.02, 2000, 200, 300);
        var lastAtOne = new HopStatus(1, TimeSpan.FromMilliseconds(90), 0.09, 9000, 900, 1000);
        var atThree = new HopStatus(3, TimeSpan.FromMilliseconds(30), 0.03, 3000, 300, 400);

        // Upstream's setHops assigns into a map after incrementing Hop: later entries
        // with the same index replace earlier ones, not shift or reorder each other.
        chain.ReplaceBeyond([atZero, firstAtOne, lastAtOne, atThree]);
        Assert.Equal(3, chain.CachedCount);
        Assert.Equal(
            [own, atZero with { Hop = 1 }, lastAtOne with { Hop = 2 }, atThree with { Hop = 4 }],
            chain.Snapshot(own));
        Assert.Equal(0, atZero.Hop);

        // A complete, empty reply replaces the set with nothing rather than retaining
        // stale hops from the earlier picture.
        chain.ReplaceBeyond([]);
        Assert.Equal(0, chain.CachedCount);
        Assert.Equal([own], chain.Snapshot(own));
        Assert.Empty(chain.Snapshot());
    }
}
