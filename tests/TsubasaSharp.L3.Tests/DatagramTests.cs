using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TsubasaSharp.L3.Tests;

public sealed class DatagramTests
{
    private static byte[] Raw(
        byte version = 1,
        byte type = 1,
        byte flags = 0,
        byte reserved = 0,
        ulong packetId = 1,
        ushort offset = 0,
        ushort total = 10,
        int payloadLength = 10,
        byte payloadByte = 0)
    {
        byte[] bytes = new byte[16 + payloadLength];
        bytes[0] = version;
        bytes[1] = type;
        bytes[2] = flags;
        bytes[3] = reserved;
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(4, 8), packetId);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(12, 2), offset);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(14, 2), total);
        bytes.AsSpan(16).Fill(payloadByte);
        return bytes;
    }

    [Fact]
    public void Golden_data_header_and_unfragmented_payload()
    {
        L3DatagramHeader header = L3DatagramHeader.Create(7, 0, 5, false);
        byte[] datagram = L3DatagramCodec.Encode(header, [0x00, 0x01, 0x02, 0x03, 0x04]);
        const string expectedHex = "010100000000000000000007000000050001020304";
        Assert.Equal(expectedHex, TestHex.Text(datagram));
        Assert.True(L3DatagramCodec.TryParse(datagram, out L3DatagramHeader parsed, out ReadOnlySpan<byte> fragment, out L3ProtocolError error));
        Assert.Equal(L3ProtocolError.None, error);
        Assert.Equal(header, parsed);
        Assert.Equal(new byte[] { 0, 1, 2, 3, 4 }, fragment.ToArray());
    }

    [Fact]
    public void Golden_fragmentation_of_1500_byte_ipv4_packet_with_minimum_cap()
    {
        byte[] packet = TestPackets.Ipv4();
        Assert.Equal("450005dc123440004006a49664400a0208080808", TestHex.Text(packet.AsSpan(0, 20)));
        Assert.True(L3PacketFragmenter.TryFragment(packet, 1, 512, 1500, out L3FragmentPlan? plan, out L3ProtocolError error));
        Assert.Equal(L3ProtocolError.None, error);
        Assert.NotNull(plan);
        Assert.Equal(496, plan.ChunkLength);
        Assert.Equal(4, plan.Headers.Count);
        string[] expectedHeaders =
        [
            "010101000000000000000001000005dc",
            "01010100000000000000000101f005dc",
            "01010100000000000000000103e005dc",
            "01010000000000000000000105d005dc",
        ];
        int[] expectedLengths = [512, 512, 512, 28];
        using MemoryStream all = new();
        for (int i = 0; i < plan.Datagrams.Count; i++)
        {
            byte[] datagram = plan.Datagrams[i];
            Assert.Equal(expectedLengths[i], datagram.Length);
            Assert.Equal(expectedHeaders[i], TestHex.Text(datagram.AsSpan(0, 16)));
            Assert.True(L3DatagramCodec.TryParse(datagram, out L3DatagramHeader parsed, out ReadOnlySpan<byte> fragment, out L3ProtocolError parseError));
            Assert.Equal(L3ProtocolError.None, parseError);
            Assert.Equal(plan.Headers[i], parsed);
            Assert.Equal(i < 3 ? 496 : 12, fragment.Length);
            Assert.Equal(i < 3, parsed.MoreFragments);
            Assert.Equal(i * 496, parsed.FragmentOffset);
            all.Write(datagram);
        }

        Assert.Equal("4f5e8bf600c2f3738b844790d3b42101cceb9602df0afddb5e9fa1747bccf0b8", Convert.ToHexString(SHA256.HashData(all.ToArray())).ToLowerInvariant());
        List<byte> rebuilt = [];
        foreach (byte[] datagram in plan.Datagrams)
        {
            Assert.True(L3DatagramCodec.TryParse(datagram, out _, out ReadOnlySpan<byte> fragment, out _));
            rebuilt.AddRange(fragment.ToArray());
        }

        Assert.Equal(packet, rebuilt.ToArray());
    }

    [Fact]
    public void Fragmenter_uses_1400_ceiling_and_honors_current_cap()
    {
        byte[] ipv6 = TestPackets.Ipv6(1500);
        Assert.True(L3PacketFragmenter.TryFragment(ipv6, 2, 1200, 1500, out L3FragmentPlan? cap1200, out L3ProtocolError error));
        Assert.Equal(L3ProtocolError.None, error);
        Assert.Equal(1184, cap1200!.ChunkLength);
        Assert.Equal(2, cap1200.Datagrams.Count);
        Assert.Equal(1200, cap1200.Datagrams[0].Length);
        Assert.Equal(332, cap1200.Datagrams[1].Length);
        Assert.Equal(1184, cap1200.Headers[1].FragmentOffset);
        Assert.False(cap1200.Headers[1].MoreFragments);

        Assert.True(L3PacketFragmenter.TryFragment(ipv6, 2, 65535, 1500, out L3FragmentPlan? ceiling, out error));
        Assert.Equal(1400, ceiling!.ChunkLength);
        Assert.Equal(2, ceiling.Datagrams.Count);
        Assert.Equal(1400, ceiling.Headers[1].FragmentOffset);
        Assert.Equal(1416, ceiling.Datagrams[0].Length);
        Assert.Equal(116, ceiling.Datagrams[1].Length);

        Assert.True(L3PacketFragmenter.TryFragment(ipv6, 2, 1416, 1500, out L3FragmentPlan? exactCap, out error));
        Assert.Equal(1400, exactCap!.ChunkLength);

        byte[] exactlyChunk = new byte[496];
        Assert.True(L3PacketFragmenter.TryFragment(exactlyChunk, 3, 512, 1500, out L3FragmentPlan? single, out error));
        Assert.Single(single!.Datagrams);
        Assert.Equal(512, single.Datagrams[0].Length);
        Assert.False(single.Headers[0].MoreFragments);

        byte[] chunkPlusOne = new byte[497];
        Assert.True(L3PacketFragmenter.TryFragment(chunkPlusOne, 4, 512, 1500, out L3FragmentPlan? two, out error));
        Assert.Equal(2, two!.Datagrams.Count);
        Assert.Equal(496, two.Headers[1].FragmentOffset);
        Assert.Equal(1, two.Datagrams[1].Length - 16);
        Assert.False(two.Headers[1].MoreFragments);
    }

    [Fact]
    public void Fragmenter_fails_closed_below_512_cap_with_0x1102()
    {
        byte[] packet = TestPackets.Ipv4(100);
        foreach (int cap in new[] { 511, 16, 0, -1, int.MinValue })
        {
            Assert.False(L3PacketFragmenter.TryFragment(packet, 1, cap, 1500, out L3FragmentPlan? plan, out L3ProtocolError error), cap.ToString());
            Assert.Null(plan);
            Assert.Equal(L3ProtocolError.TunnelUnavailable, error);
            Assert.Equal(L3CloseCodes.TunnelUnavailable, error.ToCloseCode());
        }
    }

    [Fact]
    public void Fragmenter_rejects_invalid_inputs()
    {
        byte[] packet = TestPackets.Ipv4(1400);
        Assert.False(L3PacketFragmenter.TryFragment(packet, 1, 512, 1279, out _, out L3ProtocolError mtuLow));
        Assert.Equal(L3ProtocolError.InvalidMtu, mtuLow);
        Assert.False(L3PacketFragmenter.TryFragment(packet, 1, 512, 1501, out _, out L3ProtocolError mtuHigh));
        Assert.Equal(L3ProtocolError.InvalidMtu, mtuHigh);
        Assert.False(L3PacketFragmenter.TryFragment(packet, 1, 512, 1280, out _, out L3ProtocolError tooBig));
        Assert.Equal(L3ProtocolError.PacketTooLarge, tooBig);
        Assert.False(L3PacketFragmenter.TryFragment(packet, 0, 512, 1500, out _, out L3ProtocolError zeroId));
        Assert.Equal(L3ProtocolError.InvalidPacketId, zeroId);
        Assert.False(L3PacketFragmenter.TryFragment([], 1, 512, 1500, out _, out L3ProtocolError empty));
        Assert.Equal(L3ProtocolError.InvalidTotalLength, empty);
        Assert.False(L3PacketFragmenter.TryFragment(new byte[1501], 1, 512, 1500, out _, out L3ProtocolError over));
        Assert.Equal(L3ProtocolError.PacketTooLarge, over);
        Assert.Equal(L3CloseCodes.ProtocolViolation, tooBig.ToCloseCode());
    }

    [Fact]
    public void Parse_rejects_every_malformed_datagram_shape()
    {
        (string Name, byte[] Datagram, L3ProtocolError Expected)[] cases =
        [
            ("short header", new byte[15], L3ProtocolError.Truncated),
            ("bad version", Raw(version: 2), L3ProtocolError.UnsupportedVersion),
            ("bad type", Raw(type: 2), L3ProtocolError.UnknownFrameType),
            ("unknown flag bit 1", Raw(flags: 0x02), L3ProtocolError.UnknownFlags),
            ("unknown flag bit 7", Raw(flags: 0x80), L3ProtocolError.UnknownFlags),
            ("reserved nonzero", Raw(reserved: 1), L3ProtocolError.ReservedNonZero),
            ("packet id zero", Raw(packetId: 0), L3ProtocolError.InvalidPacketId),
            ("total length zero and empty", Raw(total: 0, payloadLength: 0), L3ProtocolError.InvalidTotalLength),
            ("total length above 1500", Raw(total: 1501, payloadLength: 10), L3ProtocolError.PacketTooLarge),
            ("empty fragment", Raw(total: 10, payloadLength: 0), L3ProtocolError.FragmentEmpty),
            ("fragment above 1400", Raw(total: 1500, payloadLength: 1401), L3ProtocolError.FragmentTooLarge),
            ("fragment beyond total", Raw(total: 10, payloadLength: 11), L3ProtocolError.FragmentExceedsTotal),
            ("more flag with sub-minimum chunk", Raw(flags: 1, total: 1500, payloadLength: 495), L3ProtocolError.FragmentTooSmall),
            ("more flag ending at total", Raw(flags: 1, total: 496, payloadLength: 496), L3ProtocolError.InconsistentMoreFlag),
            ("last flag not ending at total", Raw(total: 1500, payloadLength: 496), L3ProtocolError.InconsistentMoreFlag),
            ("last flag with short non-fragmented body", Raw(total: 10, payloadLength: 9), L3ProtocolError.InconsistentMoreFlag),
        ];

        foreach ((string name, byte[] datagram, L3ProtocolError expected) in cases)
        {
            bool result = L3DatagramCodec.TryParse(datagram, out _, out _, out L3ProtocolError error);
            Assert.False(result, name);
            Assert.True(error == expected, name + ": expected " + expected + " got " + error);
            Assert.Equal(L3CloseCodes.ProtocolViolation, error.ToCloseCode());
        }
    }

    [Fact]
    public void Encode_rejects_invalid_headers_and_requires_room()
    {
        byte[] fragment = new byte[10];
        L3DatagramHeader valid = L3DatagramHeader.Create(1, 0, 10, false);
        L3DatagramHeader[] invalid =
        [
            valid with { Version = 2 },
            valid with { Type = 2 },
            valid with { Flags = 0x02 },
            valid with { Reserved = 1 },
            valid with { PacketId = 0 },
            valid with { TotalLength = 0 },
            valid with { TotalLength = 1501 },
            valid with { Flags = 1 },
        ];

        foreach (L3DatagramHeader header in invalid)
        {
            Assert.Throws<ArgumentException>(() => L3DatagramCodec.Encode(header, fragment));
            Assert.False(L3DatagramCodec.TryEncode(header, fragment, new byte[100], out _, out _));
        }

        Assert.Throws<ArgumentException>(() => L3DatagramCodec.Encode(valid, []));
        Assert.Throws<ArgumentException>(() => L3DatagramCodec.Encode(valid with { TotalLength = 11 }, fragment));
        byte[] small = new byte[25];
        Assert.Throws<ArgumentException>(() => L3DatagramCodec.TryEncode(valid, fragment, small, out _, out _));
        Assert.True(L3DatagramCodec.TryEncode(valid, fragment, new byte[26], out int written, out L3ProtocolError error));
        Assert.Equal(26, written);
        Assert.Equal(L3ProtocolError.None, error);
    }
}
