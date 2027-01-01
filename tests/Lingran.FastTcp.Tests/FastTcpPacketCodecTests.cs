using System.Net;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpPacketCodecTests
{
    [Fact]
    public void IPv4_RoundTrips_OptionsChecksumAndPayload()
    {
        byte[] payload = "hello-fasttcp"u8.ToArray();
        byte[] options = FastTcpPacketWriter.BuildSynOptions(1460, 7, sackPermitted: true);
        byte[] raw = FastTcpPacketWriter.Build(
            IPAddress.Parse("10.0.0.2"),
            40000,
            IPAddress.Parse("203.0.113.10"),
            443,
            0x11223344,
            0x55667788,
            FastTcpFlags.Ack | FastTcpFlags.Psh,
            8192,
            payload,
            options);

        Assert.True(FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error), error.ToString());
        Assert.False(packet.IsIpv6);
        Assert.Equal(IPAddress.Parse("10.0.0.2"), packet.SourceAddress);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), packet.DestinationAddress);
        Assert.Equal(40000, packet.SourcePort);
        Assert.Equal(443, packet.DestinationPort);
        Assert.Equal(0x11223344u, packet.SequenceNumber);
        Assert.Equal(0x55667788u, packet.AcknowledgmentNumber);
        Assert.Equal(FastTcpFlags.Ack | FastTcpFlags.Psh, packet.Flags);
        Assert.Equal(8192, packet.Window);
        Assert.Equal(payload, packet.Payload.ToArray());
        Assert.Equal(1460, packet.Mss);
        Assert.Equal(7, packet.WindowScale);
        Assert.True(packet.SackPermitted);
    }

    [Fact]
    public void IPv6_RoundTrips_AndChecksumRejectsCorruption()
    {
        byte[] payload = "v6-segment"u8.ToArray();
        byte[] raw = FastTcpPacketWriter.Build(
            IPAddress.Parse("2001:db8::2"),
            50000,
            IPAddress.Parse("2001:db8::1"),
            8443,
            10,
            20,
            FastTcpFlags.Ack,
            1024,
            payload);
        Assert.True(FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error), error.ToString());
        Assert.True(packet.IsIpv6);
        Assert.Equal(payload, packet.Payload.ToArray());
        Assert.Equal(50000, packet.SourcePort);
        Assert.Equal(8443, packet.DestinationPort);

        raw[^1] ^= 0x01;
        Assert.False(FastTcpPacketCodec.TryParse(raw, out _, out FastTcpParseError corruptError));
        Assert.Equal(FastTcpParseError.BadTcpChecksum, corruptError);
    }

    [Fact]
    public void Corruption_IsRejectedAsBadChecksum()
    {
        byte[] raw = FastTcpPacketWriter.Build(
            IPAddress.Parse("10.0.0.2"),
            40000,
            IPAddress.Parse("203.0.113.10"),
            443,
            1,
            2,
            FastTcpFlags.Ack | FastTcpFlags.Psh,
            100,
            "payload"u8.ToArray());

        byte[] badIp = [.. raw];
        badIp[10] ^= 0x01;
        Assert.False(FastTcpPacketCodec.TryParse(badIp, out _, out FastTcpParseError ipError));
        Assert.Equal(FastTcpParseError.BadIpChecksum, ipError);

        byte[] badTcp = [.. raw];
        badTcp[^1] ^= 0x01;
        Assert.False(FastTcpPacketCodec.TryParse(badTcp, out _, out FastTcpParseError tcpError));
        Assert.Equal(FastTcpParseError.BadTcpChecksum, tcpError);
    }

    [Fact]
    public void SackBlocks_RoundTrip()
    {
        byte[] options = FastTcpPacketWriter.BuildSackOptions(
        [
            new FastTcpSackBlock(1000, 2000),
            new FastTcpSackBlock(3000, 4500),
            new FastTcpSackBlock(5000, 6000),
            new FastTcpSackBlock(7000, 8000),
            new FastTcpSackBlock(9000, 10000),
            new FastTcpSackBlock(11000, 12000),
        ]);
        byte[] raw = FastTcpPacketWriter.Build(
            IPAddress.Parse("10.0.0.2"),
            40000,
            IPAddress.Parse("203.0.113.10"),
            443,
            10,
            20,
            FastTcpFlags.Ack,
            100,
            default,
            options);
        Assert.True(FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error), error.ToString());
        Assert.Equal(4, packet.SackBlocks.Length);
        Assert.Equal(new FastTcpSackBlock(1000, 2000), packet.SackBlocks[0]);
        Assert.Equal(new FastTcpSackBlock(7000, 8000), packet.SackBlocks[3]);
    }

    [Fact]
    public void Short_NonTcp_AndFragmentedPackets_AreRejected()
    {
        Assert.False(FastTcpPacketCodec.TryParse(new byte[10], out _, out FastTcpParseError shortError));
        Assert.Equal(FastTcpParseError.TooShort, shortError);

        byte[] udp = new byte[20];
        udp[0] = 0x45;
        udp[3] = 20;
        udp[9] = 17;
        Assert.False(FastTcpPacketCodec.TryParse(udp, out _, out FastTcpParseError protocolError));
        Assert.Equal(FastTcpParseError.NotTcp, protocolError);

        byte[] fragmented = FastTcpPacketWriter.Build(
            IPAddress.Parse("10.0.0.2"),
            40000,
            IPAddress.Parse("203.0.113.10"),
            443,
            1,
            2,
            FastTcpFlags.Ack,
            100);
        fragmented[6] = 0x20;
        fragmented[7] = 0x01;
        fragmented[10] = 0;
        fragmented[11] = 0;
        ushort headerChecksum = FastTcpPacketCodec.ComputeOnesComplementChecksum(fragmented.AsSpan(0, 20));
        fragmented[10] = (byte)(headerChecksum >> 8);
        fragmented[11] = (byte)headerChecksum;
        Assert.False(FastTcpPacketCodec.TryParse(fragmented, out _, out FastTcpParseError fragmentError));
        Assert.Equal(FastTcpParseError.BadHeader, fragmentError);
    }
}
