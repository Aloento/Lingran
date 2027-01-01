using System.Net;
using System.Security.Cryptography;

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

    [Fact]
    public void Checksum_SIMDMatchesScalarReference_AcrossLengthsAndOddBytes()
    {
        foreach (int length in new[] { 0, 1, 2, 3, 15, 16, 17, 19, 20, 31, 32, 33, 63, 64, 65, 127, 511, 1439, 1440, 1441, 4096, 16383, 16384, 65000 })
        {
            byte[] data = RandomNumberGenerator.GetBytes(length);
            uint sum = 0;
            for (int i = 0; i + 1 < data.Length; i += 2) sum += (uint)((data[i] << 8) | data[i + 1]);
            if ((data.Length & 1) != 0) sum += (uint)(data[^1] << 8);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            ushort expected = (ushort)~sum;
            Assert.Equal(expected, FastTcpPacketCodec.ComputeOnesComplementChecksum(data));
            // Appending the checksum in network order must make the ones-complement sum verify as zero.
            byte[] withChecksum = (data.Length & 1) == 0
                ? [.. data, (byte)(expected >> 8), (byte)expected]
                : [.. data, 0, (byte)(expected >> 8), (byte)expected];
            Assert.Equal((ushort)0, FastTcpPacketCodec.ComputeOnesComplementChecksum(withChecksum));
        }
    }

    [Fact]
    public void WriteIntoReusableBuffer_MatchesBuildByteForByte_IPv4AndIPv6()
    {
        foreach ((IPAddress source, IPAddress destination, byte[] options) in new[]
        {
            (IPAddress.Parse("10.0.0.2"), IPAddress.Parse("203.0.113.10"), FastTcpPacketWriter.BuildSynOptions(1460, 7, true)),
            (IPAddress.Parse("2001:db8::2"), IPAddress.Parse("2001:db8::1"), FastTcpPacketWriter.BuildSynOptions(1408, 7, false)),
        })
        {
            foreach (byte[] payload in new[] { Array.Empty<byte>(), "x"u8.ToArray(), RandomNumberGenerator.GetBytes(1439), RandomNumberGenerator.GetBytes(1440) })
            {
                byte[] expected = FastTcpPacketWriter.Build(source, 40000, destination, 443, 0x11223344, 0x55667788,
                    FastTcpFlags.Ack | FastTcpFlags.Psh, 8192, payload, options);
                byte[] scratch = new byte[expected.Length + 17];
                scratch.AsSpan().Fill(0xA5);
                int written = FastTcpPacketWriter.Write(scratch, source, 40000, destination, 443, 0x11223344, 0x55667788,
                    FastTcpFlags.Ack | FastTcpFlags.Psh, 8192, payload, options);
                Assert.Equal(expected.Length, written);
                Assert.Equal(expected, scratch.AsSpan(0, written).ToArray());
                foreach (byte value in scratch.AsSpan(written)) Assert.Equal(0xA5, value);
                Assert.Throws<ArgumentException>(() => FastTcpPacketWriter.Write(scratch.AsSpan(0, expected.Length - 1), source, 40000,
                    destination, 443, 0x11223344, 0x55667788, FastTcpFlags.Ack | FastTcpFlags.Psh, 8192, payload, options));
                Assert.True(FastTcpPacketCodec.TryParse(scratch.AsMemory(0, written), out FastTcpPacket parsed, out FastTcpParseError error), error.ToString());
                Assert.Equal(payload, parsed.Payload.ToArray());
            }
        }
    }
}
