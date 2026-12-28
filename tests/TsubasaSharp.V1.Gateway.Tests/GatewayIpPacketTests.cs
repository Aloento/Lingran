using System.Net;
using System.Net.Sockets;
using Xunit;

namespace TsubasaSharp.V1.Gateway.Tests;

public class GatewayIpPacketTests
{
    private static readonly IPAddress V4A = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress V4B = IPAddress.Parse("198.51.100.20");
    private static readonly IPAddress V6A = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress V6B = IPAddress.Parse("2001:db8::20");

    private static byte[] Mutate(byte[] packet, Action<byte[]> mutate)
    {
        byte[] copy = (byte[])packet.Clone();
        mutate(copy);
        return copy;
    }

    private static void AssertError(byte[] packet, GatewayIpPacketError expected)
    {
        Assert.False(GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out GatewayIpPacketError error));
        Assert.Equal(expected, error);
        Assert.Equal(default, info);
    }

    [Fact]
    public void TryParse_ValidTcpIPv4_ReturnsMetadata()
    {
        byte[] packet = TestPackets.TcpV4(V4A, V4B, 40000, 443, [1, 2, 3, 4, 5]);
        Assert.True(GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out GatewayIpPacketError error));

        Assert.Equal(GatewayIpPacketError.None, error);
        Assert.Equal(AddressFamily.InterNetwork, info.AddressFamily);
        Assert.False(info.IsIpv6);
        Assert.Equal(GatewayIpProtocol.Tcp, info.Protocol);
        Assert.Equal(V4A, info.SourceAddress);
        Assert.Equal(V4B, info.DestinationAddress);
        Assert.Equal(20, info.PayloadOffset);
        Assert.Equal(25, info.PayloadLength);
        Assert.Equal((ushort)40000, info.SourcePort);
        Assert.Equal((ushort)443, info.DestinationPort);
        Assert.Equal(GatewayIcmpKind.None, info.IcmpKind);
        Assert.Equal(packet.Length, info.PacketLength);
    }

    [Fact]
    public void TryParse_ValidTcpIPv6_ReturnsMetadata()
    {
        byte[] packet = TestPackets.TcpV6(V6A, V6B, 40001, 8443, [7, 8]);
        Assert.True(GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out GatewayIpPacketError error));

        Assert.Equal(GatewayIpPacketError.None, error);
        Assert.Equal(AddressFamily.InterNetworkV6, info.AddressFamily);
        Assert.True(info.IsIpv6);
        Assert.Equal(GatewayIpProtocol.Tcp, info.Protocol);
        Assert.Equal(V6A, info.SourceAddress);
        Assert.Equal(V6B, info.DestinationAddress);
        Assert.Equal(40, info.PayloadOffset);
        Assert.Equal(22, info.PayloadLength);
        Assert.Equal((ushort)40001, info.SourcePort);
        Assert.Equal((ushort)8443, info.DestinationPort);
        Assert.Equal(packet.Length, info.PacketLength);
    }

    [Fact]
    public void TryParse_UdpIPv4_AllowsZeroChecksum()
    {
        byte[] packet = TestPackets.UdpV4(V4A, V4B, 5353, 53, [9, 10, 11]);
        Assert.True(GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out _));
        Assert.Equal(GatewayIpProtocol.Udp, info.Protocol);
        Assert.Equal((ushort)5353, info.SourcePort);
        Assert.Equal((ushort)53, info.DestinationPort);
        Assert.Equal(11, info.PayloadLength);

        packet[26] = 0;
        packet[27] = 0;
        Assert.True(GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo withoutChecksum, out GatewayIpPacketError error));
        Assert.Equal(GatewayIpPacketError.None, error);
        Assert.Equal(GatewayIpProtocol.Udp, withoutChecksum.Protocol);
    }

    [Fact]
    public void TryParse_UdpIPv6_RequiresChecksumAndTransportLength()
    {
        byte[] packet = TestPackets.UdpV6(V6A, V6B, 5353, 53, [9, 10, 11]);
        Assert.True(GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out _));
        Assert.Equal(GatewayIpProtocol.Udp, info.Protocol);
        Assert.Equal(11, info.PayloadLength);

        byte[] zero = Mutate(packet, p => { p[46] = 0; p[47] = 0; });
        AssertError(zero, GatewayIpPacketError.TransportChecksum);

        byte[] badLength = Mutate(packet, p => { p[44] = 0; p[45] = 9; });
        AssertError(badLength, GatewayIpPacketError.InvalidTransportHeader);

        byte[] badChecksum = Mutate(packet, p => p[46] ^= 1);
        AssertError(badChecksum, GatewayIpPacketError.TransportChecksum);
    }

    [Fact]
    public void TryParse_IcmpEcho_ClassifiesIPv4AndIPv6()
    {
        Assert.True(GatewayIpPacket.TryParse(TestPackets.IcmpEchoV4(V4A, V4B), out GatewayIpPacketInfo v4, out _));
        Assert.Equal(GatewayIpProtocol.Icmp, v4.Protocol);
        Assert.Equal(GatewayIcmpKind.EchoRequest, v4.IcmpKind);
        Assert.Equal((byte)8, v4.IcmpType);
        Assert.Equal((byte)0, v4.IcmpCode);
        Assert.Equal((ushort)0, v4.SourcePort);
        Assert.Equal((ushort)0, v4.DestinationPort);
        Assert.Equal(20, v4.PayloadOffset);

        Assert.True(GatewayIpPacket.TryParse(TestPackets.IcmpEchoV6(V6A, V6B), out GatewayIpPacketInfo v6, out _));
        Assert.Equal(GatewayIpProtocol.Icmpv6, v6.Protocol);
        Assert.Equal(GatewayIcmpKind.EchoRequest, v6.IcmpKind);
        Assert.Equal((byte)128, v6.IcmpType);
        Assert.Equal(40, v6.PayloadOffset);

        AssertError(Mutate(TestPackets.IcmpEchoV4(V4A, V4B), p => p[22] ^= 1), GatewayIpPacketError.TransportChecksum);
        AssertError(Mutate(TestPackets.IcmpEchoV6(V6A, V6B), p => p[43] ^= 1), GatewayIpPacketError.TransportChecksum);
    }

    [Fact]
    public void TryParse_RejectsEmptyWrongVersionAndShortIPv4()
    {
        AssertError([], GatewayIpPacketError.Truncated);
        byte[] wrongVersion = TestPackets.TcpV4(V4A, V4B, 1000, 2000);
        wrongVersion[0] = 0x55;
        AssertError(wrongVersion, GatewayIpPacketError.UnsupportedVersion);
        AssertError(TestPackets.TcpV4(V4A, V4B, 1000, 2000)[..19], GatewayIpPacketError.Truncated);
        AssertError(Mutate(TestPackets.TcpV4(V4A, V4B, 1000, 2000), p => p[0] = 0x44), GatewayIpPacketError.InvalidHeader);
    }

    [Fact]
    public void TryParse_IPv4_RejectsLengthFragmentHeaderAndChecksumErrors()
    {
        byte[] valid = TestPackets.TcpV4(V4A, V4B, 1000, 2000);

        AssertError(Mutate(valid, p => { p[2] = 0; p[3] = 19; }), GatewayIpPacketError.InvalidHeader);
        AssertError(Mutate(valid, p => { p[2] = 0xff; p[3] = 0xff; }), GatewayIpPacketError.Truncated);
        AssertError([.. valid, 0], GatewayIpPacketError.LengthMismatch);
        AssertError(Mutate(valid, p => p[6] |= 0x20), GatewayIpPacketError.Fragmented);
        AssertError(Mutate(valid, p => p[7] |= 0x01), GatewayIpPacketError.Fragmented);
        AssertError(Mutate(valid, p => p[6] |= 0x80), GatewayIpPacketError.InvalidHeader);
        AssertError(Mutate(valid, p => p[8] = 0), GatewayIpPacketError.InvalidHeader);
        AssertError(Mutate(valid, p => p[10] ^= 1), GatewayIpPacketError.HeaderChecksum);
    }

    [Fact]
    public void TryParse_IPv4_RejectsUnsupportedProtocolAndMalformedTransport()
    {
        byte[] valid = TestPackets.TcpV4(V4A, V4B, 1000, 2000);
        byte[] unsupported = Mutate(valid, p => p[9] = 47);
        TestPackets.FixIPv4HeaderChecksum(unsupported);
        AssertError(unsupported, GatewayIpPacketError.UnsupportedProtocol);

        AssertError(Mutate(valid, p => { p[20] = 0; p[21] = 0; }), GatewayIpPacketError.InvalidTransportHeader);
        AssertError(Mutate(valid, p => p[32] = 0x40), GatewayIpPacketError.InvalidTransportHeader);
        AssertError(Mutate(valid, p => p[36] ^= 1), GatewayIpPacketError.TransportChecksum);
        AssertError(TestPackets.TcpV4(V4A, V4B, 1000, 2000)[..39], GatewayIpPacketError.Truncated);
    }

    [Fact]
    public void TryParse_IPv6_RejectsLengthExtensionHeaderAndMalformedTransport()
    {
        byte[] valid = TestPackets.TcpV6(V6A, V6B, 1000, 2000);
        byte[] shortHopLimit = Mutate(valid, p => p[7] = 0);
        AssertError(shortHopLimit, GatewayIpPacketError.InvalidHeader);
        AssertError(Mutate(valid, p => { p[4] = 0; p[5] = 0; }), GatewayIpPacketError.LengthMismatch);
        AssertError(Mutate(valid, p => { p[4] = 0xff; p[5] = 0xff; }), GatewayIpPacketError.Truncated);
        AssertError([.. valid, 0], GatewayIpPacketError.LengthMismatch);
        AssertError(Mutate(valid, p => p[6] = 44), GatewayIpPacketError.ExtensionHeader);
        AssertError(Mutate(valid, p => p[6] = 59), GatewayIpPacketError.UnsupportedProtocol);
        AssertError(Mutate(valid, p => p[52] = 0x40), GatewayIpPacketError.InvalidTransportHeader);
        AssertError(Mutate(valid, p => p[56] ^= 1), GatewayIpPacketError.TransportChecksum);
        AssertError(valid[..39], GatewayIpPacketError.Truncated);
    }

    [Fact]
    public void TryParse_IPv4Options_AreIncludedInHeaderLengthAndChecksum()
    {
        byte[] basePacket = TestPackets.TcpV4(V4A, V4B, 1000, 2000, [1, 2, 3]);
        byte[] packet = new byte[basePacket.Length + 4];
        basePacket.AsSpan(0, 20).CopyTo(packet);
        packet[0] = 0x46;
        packet[20] = 1;
        packet[21] = 1;
        packet[22] = 1;
        packet[23] = 1;
        basePacket.AsSpan(20).CopyTo(packet.AsSpan(24));
        int totalLength = packet.Length;
        packet[2] = (byte)(totalLength >> 8);
        packet[3] = (byte)totalLength;
        TestPackets.FixIPv4HeaderChecksum(packet);

        Assert.True(GatewayIpPacket.TryParse(packet, out GatewayIpPacketInfo info, out GatewayIpPacketError error));
        Assert.Equal(GatewayIpPacketError.None, error);
        Assert.Equal(24, info.PayloadOffset);
        Assert.Equal((ushort)1000, info.SourcePort);
        Assert.Equal(packet.Length, info.PacketLength);
    }
}
