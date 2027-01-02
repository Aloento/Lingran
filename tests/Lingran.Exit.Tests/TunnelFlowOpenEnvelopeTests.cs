using Lingran.Exit;

namespace Lingran.Exit.Tests;

public sealed class TunnelFlowOpenEnvelopeTests
{
    [Fact]
    public void Untagged_open_payload_is_treated_as_legacy_tcp()
    {
        byte[] open = [1, 1, 4, 0x01, 0xBB, 203, 0, 113, 10];
        Assert.True(TunnelFlowOpenEnvelope.TryDecode(open, out TunnelFlowKind kind, out ReadOnlySpan<byte> payload));
        Assert.Equal(TunnelFlowKind.Tcp, kind);
        Assert.Equal(open, payload.ToArray());
    }

    [Theory]
    [InlineData(TunnelFlowKind.Udp)]
    [InlineData(TunnelFlowKind.Icmp)]
    [InlineData(TunnelFlowKind.Tcp)]
    public void Envelope_roundtrips_each_kind(TunnelFlowKind kind)
    {
        byte[] inner = [1, 2, 3, 4];
        byte[] encoded = TunnelFlowOpenEnvelope.Encode(kind, inner);
        Assert.Equal(TunnelFlowOpenEnvelope.Marker, encoded[0]);
        Assert.True(TunnelFlowOpenEnvelope.TryDecode(encoded, out TunnelFlowKind decodedKind, out ReadOnlySpan<byte> payload));
        Assert.Equal(kind, decodedKind);
        Assert.Equal(inner, payload.ToArray());
    }

    [Fact]
    public void Invalid_envelopes_are_rejected()
    {
        Assert.False(TunnelFlowOpenEnvelope.TryDecode([], out _, out _));
        Assert.False(TunnelFlowOpenEnvelope.TryDecode([TunnelFlowOpenEnvelope.Marker], out _, out _));
        Assert.False(TunnelFlowOpenEnvelope.TryDecode([TunnelFlowOpenEnvelope.Marker, 9, 1, 2], out _, out _));
        Assert.False(TunnelFlowOpenEnvelope.TryDecode([TunnelFlowOpenEnvelope.Marker, 0, 1, 2], out _, out _));
        Assert.False(TunnelFlowOpenEnvelope.TryDecode([TunnelFlowOpenEnvelope.Marker, (byte)TunnelFlowKind.Udp, 1], out _, out _));
    }
}
