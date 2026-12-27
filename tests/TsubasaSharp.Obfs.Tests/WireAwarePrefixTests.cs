using System.Buffers.Binary;
using System.Text;
using Xunit;

namespace TsubasaSharp.Obfs.Tests;

public sealed class WireAwarePrefixTests
{
    private static readonly byte[] Psk = Encoding.ASCII.GetBytes("wire-aware-obfs-test-psk");

    [Fact]
    public void Auto_FollowsWire_AndIsSafeOverUdp()
    {
        Assert.Equal(ObfsPrefixStyle.Random, ObfsCodec.ResolveForWire(ObfsPrefixStyle.Auto, tcpHeaders: false));
        Assert.Equal(ObfsPrefixStyle.TlsRecord, ObfsCodec.ResolveForWire(ObfsPrefixStyle.Auto, tcpHeaders: true));

        byte[] payload = Enumerable.Range(0, 300).Select(static i => (byte)i).ToArray();
        using var codec = new ObfsCodec(Psk);
        Assert.Equal(ObfsPrefixStyle.Auto, codec.PrefixStyle);
        byte[] wrapped = codec.Wrap(payload);
        Assert.False(wrapped.AsSpan(0, 3).SequenceEqual(new byte[] { 0x17, 0x03, 0x03 }));
        Assert.False(ObfsCodec.HasTlsRecordPrefix(wrapped));
        Assert.True(codec.TryUnwrap(wrapped, out byte[] recovered));
        Assert.Equal(payload, recovered);

        byte[] packet = payload.AsSpan(0, 80).ToArray();
        byte[] shortPacket = codec.WrapShort(packet);
        Assert.Equal(packet.Length, shortPacket.Length);
        Assert.True(codec.TryUnwrapShort(shortPacket, out byte[] recoveredShort));
        Assert.Equal(packet, recoveredShort);
    }

    [Fact]
    public void ExplicitTls_WritesMatchingRecordHeader_AndRandomNeverDoes()
    {
        byte[] payload = new byte[77];
        using var codec = new ObfsCodec(Psk, ObfsPrefixStyle.TlsRecord);
        byte[] wrapped = codec.Wrap(payload);
        Assert.True(ObfsCodec.HasTlsRecordPrefix(wrapped));
        Assert.Equal(0x17, wrapped[0]);
        Assert.Equal(0x03, wrapped[1]);
        Assert.Equal(0x03, wrapped[2]);
        Assert.Equal(wrapped.Length - ObfsCodec.PrefixLength, BinaryPrimitives.ReadUInt16BigEndian(wrapped.AsSpan(3, 2)));
        byte[] shortTls = codec.WrapShort(payload.AsSpan(0, 40).ToArray());
        Assert.Equal(new byte[] { 0x17, 0x03, 0x03, 0x00, 40 }, shortTls.AsSpan(0, 5).ToArray());
        Assert.True(ObfsCodec.HasTlsRecordPrefix(shortTls));
    }

    [Fact]
    public void RandomPrefix_RedrawsATlsLookingDraw()
    {
        using var codec = new ObfsCodec(Psk);
        int draws = 0;
        byte[] wrapped = codec.WrapWithRandom(new byte[] { 1, 2, 3 }, ObfsPrefixStyle.Auto, span =>
        {
            draws++;
            if (span.Length == ObfsCodec.Overhead)
            {
                span.Fill(0x5A);
                span[0] = 0x17; span[1] = 0x03; span[2] = 0x03; span[3] = 0; span[4] = 0;
            }
            else
            {
                Assert.Equal(ObfsCodec.PrefixLength, span.Length);
                span.Clear();
                span[0] = 0xAA; span[1] = 0xBB;
            }
        });
        Assert.Equal(2, draws);
        Assert.Equal(new byte[] { 0xAA, 0xBB, 0, 0, 0 }, wrapped.AsSpan(0, 5).ToArray());
        Assert.True(codec.TryUnwrap(wrapped, out byte[] recovered));
        Assert.Equal(new byte[] { 1, 2, 3 }, recovered);
    }
}
