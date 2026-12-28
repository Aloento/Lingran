using TsubasaSharp.V1.Tun.Packets;

namespace TsubasaSharp.V1.Tun.Tests;

public sealed class IpPacketParserTests
{
    [Fact]
    public void Ipv4_ValidPacketWithOptions_PreservesOriginalBytesAndMetadata()
    {
        byte[] packet = PacketBuilder.Ipv4(17, PacketBuilder.Udp(data: [9, 8, 7, 6]), flags: Ipv4FragmentFlags.DontFragment, optionsLength: 8, ttl: 37);
        byte[] original = packet.ToArray();
        ParsedIpPacket parsed = IpPacketParser.ParseSingle(packet);
        Assert.Equal(IpVersion.IPv4, parsed.Version);
        Assert.Equal(28, parsed.HeaderLength);
        Assert.Equal(packet.Length, parsed.TotalLength);
        Assert.Equal(packet.Length - 28, parsed.PayloadLength);
        Assert.Equal(17, parsed.Protocol);
        Assert.Equal(37, parsed.HopLimit);
        Assert.Equal(Ipv4FragmentFlags.DontFragment, parsed.Ipv4FragmentFlags);
        Assert.False(parsed.IsFragmented);
        Assert.True(parsed.IsFirstFragment);
        Assert.True(parsed.CanInspectTransportHeader);
        Assert.Equal(28, parsed.TransportHeaderOffset);
        Assert.Equal((ushort)0x1234, parsed.Ipv4Identification);
        Assert.Equal(packet.AsSpan(28).ToArray(), parsed.Payload.ToArray());
        Assert.Equal(packet, parsed.Bytes.ToArray());
        Assert.Equal(original, parsed.Bytes.ToArray());
        packet[0] = 0;
        Assert.Equal(original, parsed.Bytes.ToArray());
    }

    [Fact]
    public void Ipv4_FragmentFlagsAndNonFirstFragment_RemainRawAndHideTransportHeader()
    {
        byte[] udpLookingBytes = [0x9C, 0x40, 0xD1, 0x1F, 0x00, 0x08, 0x12, 0x34];
        byte[] first = PacketBuilder.Ipv4(17, udpLookingBytes, identification: 0xABCD, flags: Ipv4FragmentFlags.MoreFragments);
        byte[] later = PacketBuilder.Ipv4(17, udpLookingBytes, identification: 0xABCD, flags: Ipv4FragmentFlags.MoreFragments, fragmentOffsetBytes: 16);
        Assert.Equal(0, IpPacketParser.ParseSingle(first).FragmentOffsetBytes);
        Assert.True(IpPacketParser.ParseSingle(first).CanInspectTransportHeader);
        ParsedIpPacket parsed = IpPacketParser.ParseSingle(later);
        Assert.Equal(16, parsed.FragmentOffsetBytes);
        Assert.Equal((ushort)0x2002, parsed.Ipv4FlagsAndFragmentOffset);
        Assert.Equal(Ipv4FragmentFlags.MoreFragments, parsed.Ipv4FragmentFlags);
        Assert.True(parsed.IsFragmented);
        Assert.False(parsed.IsFirstFragment);
        Assert.False(parsed.CanInspectTransportHeader);
        Assert.Equal(20, parsed.TransportHeaderOffset);
        Assert.Equal(later, parsed.Bytes.ToArray());
    }

    [Theory]
    [InlineData(0, PacketBoundaryError.Empty)]
    [InlineData(1, PacketBoundaryError.NotIp)]
    [InlineData(2, PacketBoundaryError.NotIp)]
    [InlineData(3, PacketBoundaryError.NotIp)]
    [InlineData(5, PacketBoundaryError.NotIp)]
    public void NonIpOrEmpty_Rejected(int firstByte, PacketBoundaryError error)
    {
        byte[] bytes = firstByte == 0 ? [] : [firstByte == 1 ? (byte)0 : (byte)(firstByte << 4), 0, 0, 0];
        TunPacketFormatException exception = Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(bytes));
        Assert.Equal(error, exception.Error);
    }

    [Fact]
    public void Ipv4_MalformedLengthsAndChecksum_AreRejectedByCategory()
    {
        byte[] valid = PacketBuilder.Ipv4(6, new byte[13]);
        Assert.Equal(PacketBoundaryError.Truncated, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(valid.AsSpan(0, valid.Length - 1))).Error);
        Assert.Equal(PacketBoundaryError.TrailingBytes, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(PacketBuilder.Concat(valid, valid))).Error);
        Assert.Equal(PacketBoundaryError.Truncated, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(valid.AsSpan(0, 10))).Error);
        byte[] badIhl = valid.ToArray();
        badIhl[0] = 0x44;
        Assert.Equal(PacketBoundaryError.InvalidIpv4HeaderLength, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(badIhl)).Error);
        byte[] shortTotal = PacketBuilder.Ipv4(6, new byte[8], totalLengthOverride: 16);
        Assert.Equal(PacketBoundaryError.InvalidIpv4TotalLength, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(shortTotal)).Error);
        byte[] badChecksum = valid.ToArray();
        badChecksum[10] ^= 0x01;
        Assert.Equal(PacketBoundaryError.InvalidIpv4Checksum, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(badChecksum)).Error);
        byte[] declaredLonger = PacketBuilder.Ipv4(6, new byte[12], totalLengthOverride: (ushort)(valid.Length + 3));
        Assert.Equal(PacketBoundaryError.Truncated, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(declaredLonger)).Error);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(17)]
    [InlineData(47)]
    [InlineData(255)]
    public void Ipv4_AnyProtocolByteAndOddOrEvenPayload_IsPreserved(int protocol)
    {
        byte[] payload = Enumerable.Range(0, 21).Select(index => (byte)(index * 7 + protocol)).ToArray();
        byte[] packet = PacketBuilder.Ipv4((byte)protocol, payload);
        ParsedIpPacket parsed = IpPacketParser.ParseSingle(packet);
        Assert.Equal(protocol, parsed.Protocol);
        Assert.Equal(payload, parsed.Payload.ToArray());
        Assert.Equal(packet, parsed.Bytes.ToArray());
    }

    [Fact]
    public void Ipv6_ValidBaseAndExtensionHeaders_ExposeFirstTransportOffset()
    {
        byte[] udp = PacketBuilder.Udp();
        byte[] packet = PacketBuilder.Ipv6(17, udp, trafficClass: 0xAB, hopLimit: 42, flowLabel: 0x12345);
        ParsedIpPacket plain = IpPacketParser.ParseSingle(packet);
        Assert.Equal(IpVersion.IPv6, plain.Version);
        Assert.Equal(40, plain.HeaderLength);
        Assert.Equal(40, plain.TransportHeaderOffset);
        Assert.Equal(17, plain.Protocol);
        Assert.Equal((byte)0xAB, plain.TrafficClass);
        Assert.Equal(42, plain.HopLimit);
        Assert.False(plain.HasIpv6ExtensionHeaders);
        Assert.False(plain.IsFragmented);
        Assert.True(plain.CanInspectTransportHeader);
        Assert.Null(plain.Ipv4Identification);
        Assert.Equal(packet, plain.Bytes.ToArray());

        byte[] hop = PacketBuilder.Extension(43, new byte[6]);
        byte[] routing = PacketBuilder.Extension(60, new byte[14]);
        byte[] destination = PacketBuilder.Extension(51, new byte[6]);
        byte[] ah = new byte[16];
        ah[0] = 17;
        ah[1] = 2;
        byte[] extended = PacketBuilder.Ipv6(0, PacketBuilder.Concat(hop, routing, destination, ah, udp));
        ParsedIpPacket parsed = IpPacketParser.ParseSingle(extended);
        Assert.Equal(40, parsed.HeaderLength);
        Assert.Equal((byte)0, parsed.Ipv6BaseNextHeader);
        Assert.True(parsed.HasIpv6ExtensionHeaders);
        Assert.False(parsed.IsFragmented);
        Assert.True(parsed.CanInspectTransportHeader);
        Assert.Equal(17, parsed.Protocol);
        Assert.Equal(40 + 8 + 16 + 8 + 16, parsed.TransportHeaderOffset);
        Assert.Equal(extended, parsed.Bytes.ToArray());
    }

    [Fact]
    public void Ipv6_Fragments_OnlyFirstWithFragmentHeaderCanInspectUpperLayer()
    {
        byte[] udp = PacketBuilder.Udp();
        byte[] firstFragment = PacketBuilder.Ipv6(44, PacketBuilder.Fragment(17, 0, moreFragments: true, 0xCAFEBABE, udp));
        ParsedIpPacket first = IpPacketParser.ParseSingle(firstFragment);
        Assert.Equal((byte)44, first.Ipv6BaseNextHeader);
        Assert.Equal(17, first.Protocol);
        Assert.True(first.Ipv6FragmentHeaderPresent);
        Assert.Equal(0xCAFEBABE, first.Ipv6Identification);
        Assert.True(first.Ipv6MoreFragments);
        Assert.True(first.IsFragmented);
        Assert.True(first.IsFirstFragment);
        Assert.True(first.CanInspectTransportHeader);
        Assert.Equal(48, first.TransportHeaderOffset);

        byte[] laterBytes = [0x9C, 0x40, 0xD1, 0x1F, 0x00, 0x08, 0x12, 0x34];
        byte[] laterFragment = PacketBuilder.Ipv6(44, PacketBuilder.Fragment(17, 16, moreFragments: true, 0xCAFEBABE, laterBytes));
        ParsedIpPacket later = IpPacketParser.ParseSingle(laterFragment);
        Assert.Equal(16, later.FragmentOffsetBytes);
        Assert.False(later.IsFirstFragment);
        Assert.True(later.IsFragmented);
        Assert.False(later.CanInspectTransportHeader);
        Assert.Equal(17, later.Protocol);
        Assert.Equal(48, later.TransportHeaderOffset);
        Assert.Equal(laterFragment, later.Bytes.ToArray());

        byte[] finalFragment = PacketBuilder.Ipv6(0, PacketBuilder.Concat(PacketBuilder.Extension(44, new byte[6]), PacketBuilder.Fragment(17, 32, moreFragments: false, 0xCAFEBABE, laterBytes)));
        ParsedIpPacket final = IpPacketParser.ParseSingle(finalFragment);
        Assert.False(final.CanInspectTransportHeader);
        Assert.Equal(32, final.FragmentOffsetBytes);
        Assert.False(final.IsFirstFragment);
    }

    [Fact]
    public void Ipv6_AtomicAndNonFragmentHeaderCases_AreDistinguished()
    {
        byte[] atomic = PacketBuilder.Ipv6(44, PacketBuilder.Fragment(17, 0, moreFragments: false, 7, PacketBuilder.Udp()));
        ParsedIpPacket parsed = IpPacketParser.ParseSingle(atomic);
        Assert.True(parsed.Ipv6FragmentHeaderPresent);
        Assert.False(parsed.IsFragmented);
        Assert.True(parsed.CanInspectTransportHeader);
        byte[] esp = PacketBuilder.Ipv6(50, new byte[24]);
        ParsedIpPacket encrypted = IpPacketParser.ParseSingle(esp);
        Assert.Equal(50, encrypted.Protocol);
        Assert.False(encrypted.CanInspectTransportHeader);
        byte[] noNext = PacketBuilder.Ipv6(59, []);
        Assert.False(IpPacketParser.ParseSingle(noNext).CanInspectTransportHeader);
        byte[] extensionThenEsp = PacketBuilder.Ipv6(60, PacketBuilder.Concat(PacketBuilder.Extension(50, new byte[6]), new byte[20]));
        Assert.False(IpPacketParser.ParseSingle(extensionThenEsp).CanInspectTransportHeader);
    }

    [Fact]
    public void Ipv6_MalformedBuffers_AreRejectedByCategory()
    {
        byte[] valid = PacketBuilder.Ipv6(17, PacketBuilder.Udp());
        Assert.Equal(PacketBoundaryError.Truncated, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(valid.AsSpan(0, 39))).Error);
        Assert.Equal(PacketBoundaryError.Truncated, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(valid.AsSpan(0, valid.Length - 1))).Error);
        Assert.Equal(PacketBoundaryError.TrailingBytes, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(PacketBuilder.Concat(valid, [0]))).Error);
        Assert.Equal(PacketBoundaryError.TrailingBytes, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(PacketBuilder.Concat(valid, valid))).Error);
        byte[] jumbogram = PacketBuilder.Ipv6(59, [0], payloadLengthOverride: 0);
        Assert.Equal(PacketBoundaryError.UnsupportedIpv6Jumbogram, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(jumbogram)).Error);
        byte[] emptyBase = PacketBuilder.Ipv6(59, []);
        Assert.Equal(40, IpPacketParser.ParseSingle(emptyBase).TotalLength);
        byte[] badExtension = PacketBuilder.Ipv6(0, [17, 200, 0, 0, 0, 0, 0, 0]);
        Assert.Equal(PacketBoundaryError.InvalidIpv6ExtensionHeader, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(badExtension)).Error);
        byte[] truncatedExtension = PacketBuilder.Ipv6(43, [17, 0, 0, 0]);
        Assert.Equal(PacketBoundaryError.InvalidIpv6ExtensionHeader, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(truncatedExtension)).Error);
        byte[] duplicateFragment = PacketBuilder.Ipv6(44, PacketBuilder.Concat(PacketBuilder.Fragment(44, 0, true, 1), PacketBuilder.Fragment(17, 0, false, 1)));
        Assert.Equal(PacketBoundaryError.InvalidIpv6ExtensionHeader, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(duplicateFragment)).Error);
        byte[] badAh = PacketBuilder.Ipv6(51, [17, 0, 0, 0, 0, 0, 0, 0]);
        Assert.Equal(PacketBoundaryError.InvalidIpv6ExtensionHeader, Assert.Throws<TunPacketFormatException>(() => IpPacketParser.ParseSingle(badAh)).Error);
    }
}
