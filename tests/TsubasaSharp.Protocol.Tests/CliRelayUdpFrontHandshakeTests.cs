using TsubasaSharp.Cli;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliRelayUdpFrontHandshakeTests
{
    private static byte[] Handshake(int length, byte ephemeral, byte padding)
    {
        byte[] wire = new byte[length];
        for (int i = 4; i < 36; i++) wire[i] = (byte)(ephemeral + i);
        for (int i = 36; i < length; i++) wire[i] = (byte)(padding ^ i);
        return wire;
    }

    [Fact]
    public void RelayUdpFront_RecognizesARetransmitWhoseRandomPaddingLengthChanged()
    {
        byte[] first = Handshake(148, 7, 3);
        byte[] retransmit = Handshake(233, 7, 91);
        Assert.False(first.AsSpan().SequenceEqual(retransmit));
        Assert.True(RelayUdpFront.IsHandshakeRetransmit(first, retransmit));
        Assert.True(RelayUdpFront.IsHandshakeRetransmit(first, first));
    }

    [Fact]
    public void RelayUdpFront_DoesNotTreatADifferentClientEphemeralAsARetransmit()
    {
        byte[] first = Handshake(148, 7, 3);
        byte[] otherClient = Handshake(148, 8, 3);
        byte[] notAnInit = Handshake(148, 7, 3);
        notAnInit[2] = 1;
        Assert.False(RelayUdpFront.IsHandshakeRetransmit(first, otherClient));
        Assert.False(RelayUdpFront.IsHandshakeRetransmit(first, notAnInit));
        Assert.False(RelayUdpFront.IsHandshakeRetransmit(null, first));
        Assert.False(RelayUdpFront.IsHandshakeRetransmit(first, new byte[20]));
    }
}