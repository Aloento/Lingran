using System.Buffers.Binary;
using TsubasaSharp.Cli;

namespace TsubasaSharp.Protocol.Tests;

public sealed class FakeTcpAutoFrontClassificationTests
{
    [Fact]
    public void AutoFront_DistinguishesHandshakeEstablishedSessionAndUnknownTls()
    {
        byte[] hello = new byte[24];
        Assert.True(RelayFakeTcpAutoFront.IsPlainLatestFirstDatagram(hello, _ => false));
        Assert.False(RelayFakeTcpAutoFront.IsPlainLatestFirstDatagram(hello.AsMemory(0, 23), _ => true));

        byte[] established = new byte[66];
        BinaryPrimitives.WriteUInt32BigEndian(established, 0x12345678);
        uint asked = 0;
        Assert.True(RelayFakeTcpAutoFront.IsPlainLatestFirstDatagram(established, id => { asked = id; return true; }));
        Assert.Equal(0x12345678u, asked);
        Assert.False(RelayFakeTcpAutoFront.IsPlainLatestFirstDatagram(established, _ => false));
        Assert.False(RelayFakeTcpAutoFront.IsPlainLatestFirstDatagram(established.AsMemory(0, 3), _ => true));
    }
}
