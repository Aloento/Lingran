using System.Net;

namespace TsubasaSharp.L3.Tests;

public sealed class IpPacketTests
{
    private static void AssertInvalid(byte[] packet, L3IpValidationContext context, L3IpPacketError expected, string name = "")
    {
        bool result = L3IpPacket.TryValidate(packet, context, out L3IpPacketInfo info, out L3IpPacketError error);
        Assert.False(result, name);
        Assert.Equal(default, info);
        Assert.True(error == expected, name + ": expected " + expected + " got " + error);
    }

    [Fact]
    public void Validates_golden_ipv4_packet_and_header_checksum()
    {
        byte[] packet = TestPackets.Ipv4();
        Assert.Equal("450005dc123440004006a49664400a0208080808", TestHex.Text(packet.AsSpan(0, 20)));
        L3IpValidationContext context = new(1500, L3AddressFamilies.All);
        Assert.True(L3IpPacket.TryValidate(packet, context, out L3IpPacketInfo info, out L3IpPacketError error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.Equal(4, info.Version);
        Assert.Equal(20, info.HeaderLength);
        Assert.Equal(1500, info.TotalLength);
        Assert.Equal(IPAddress.Parse("100.64.10.2"), info.Source);
        Assert.Equal(IPAddress.Parse("8.8.8.8"), info.Destination);
        Assert.Equal(6, info.NextHeader);
        Assert.Equal(64, info.HopLimit);
        Assert.False(info.IsFragment);
        Assert.Equal(0, info.FragmentOffset);
        Assert.False(info.MoreFragments);
        Assert.Equal(0, L3IpPacket.ComputeIpv4HeaderChecksum(packet.AsSpan(0, 20)));
        Assert.Equal((ushort)0xA496, L3IpPacket.ComputeIpv4HeaderChecksum(TestHex.Bytes("450005dc123440004006000064400a0208080808")));
        Assert.Throws<ArgumentException>(() => L3IpPacket.ComputeIpv4HeaderChecksum(packet.AsSpan(0, 19)));
        Assert.Throws<ArgumentException>(() => L3IpPacket.ComputeIpv4HeaderChecksum(packet.AsSpan(0, 21)));
    }

    [Fact]
    public void Validates_golden_ipv6_packet_without_parsing_upper_layers()
    {
        byte[] packet = TestPackets.Ipv6();
        Assert.Equal("6000000000103a40fd00001000000000000000000000000226064700470000000000000000001111", TestHex.Text(packet.AsSpan(0, 40)));
        L3IpValidationContext context = new(1500, L3AddressFamilies.All);
        Assert.True(L3IpPacket.TryValidate(packet, context, out L3IpPacketInfo info, out L3IpPacketError error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.Equal(6, info.Version);
        Assert.Equal(40, info.HeaderLength);
        Assert.Equal(56, info.TotalLength);
        Assert.Equal(IPAddress.Parse("fd00:10::2"), info.Source);
        Assert.Equal(IPAddress.Parse("2606:4700:4700::1111"), info.Destination);
        Assert.Equal(58, info.NextHeader);
        Assert.Equal(64, info.HopLimit);
        Assert.False(info.IsFragment);
        Assert.Equal(16, packet[4] << 8 | packet[5]);

        byte[] withExtensionHeader = TestPackets.Ipv6(nextHeader: 0);
        Assert.True(L3IpPacket.TryValidate(withExtensionHeader, context, out L3IpPacketInfo extInfo, out L3IpPacketError extError));
        Assert.Equal(L3IpPacketError.None, extError);
        Assert.Equal(0, extInfo.NextHeader);
        Assert.Equal(56, extInfo.TotalLength);
    }

    [Fact]
    public void Allows_ipv4_options_inner_fragments_and_unknown_protocols()
    {
        L3IpValidationContext context = new(1500, L3AddressFamilies.All);
        byte[] withOptions = TestPackets.Ipv4(totalLength: 64, ihl: 24);
        Assert.True(L3IpPacket.TryValidate(withOptions, context, out L3IpPacketInfo optionsInfo, out L3IpPacketError error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.Equal(24, optionsInfo.HeaderLength);
        Assert.Equal(64, optionsInfo.TotalLength);
        Assert.Equal(0, L3IpPacket.ComputeIpv4HeaderChecksum(withOptions.AsSpan(0, 24)));

        byte[] moreFragments = TestPackets.Ipv4(totalLength: 40, flagsAndOffset: 0x2000, protocol: 17);
        Assert.True(L3IpPacket.TryValidate(moreFragments, context, out L3IpPacketInfo mfInfo, out error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.True(mfInfo.IsFragment);
        Assert.True(mfInfo.MoreFragments);
        Assert.Equal(0, mfInfo.FragmentOffset);
        Assert.Equal(17, mfInfo.NextHeader);

        byte[] offsetFragment = TestPackets.Ipv4(totalLength: 36, flagsAndOffset: 0x0010, protocol: 17);
        Assert.True(L3IpPacket.TryValidate(offsetFragment, context, out L3IpPacketInfo offsetInfo, out error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.True(offsetInfo.IsFragment);
        Assert.False(offsetInfo.MoreFragments);
        Assert.Equal(128, offsetInfo.FragmentOffset);

        byte[] dfOnly = TestPackets.Ipv4(totalLength: 40, flagsAndOffset: 0x4000);
        Assert.True(L3IpPacket.TryValidate(dfOnly, context, out L3IpPacketInfo dfInfo, out error));
        Assert.False(dfInfo.IsFragment);

        byte[] unknownProtocol = TestPackets.Ipv4(totalLength: 20, protocol: 253);
        Assert.True(L3IpPacket.TryValidate(unknownProtocol, context, out L3IpPacketInfo protoInfo, out error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.Equal(253, protoInfo.NextHeader);
        Assert.Equal(20, protoInfo.TotalLength);
    }

    [Fact]
    public void Rejects_short_wrong_version_disabled_family_oversize_and_bad_context()
    {
        L3IpValidationContext v4Only = new(1500, L3AddressFamilies.IPv4);
        L3IpValidationContext v6Only = new(1500, L3AddressFamilies.IPv6);
        byte[] v4 = TestPackets.Ipv4();
        byte[] v6 = TestPackets.Ipv6();
        AssertInvalid([], v4Only, L3IpPacketError.TooShort, "empty");
        AssertInvalid([0x45], v4Only, L3IpPacketError.TooShort, "one byte v4");
        AssertInvalid(Enumerable.Repeat((byte)0x45, 19).ToArray(), v4Only, L3IpPacketError.TooShort, "19 bytes v4");
        AssertInvalid(Enumerable.Repeat((byte)0x60, 39).ToArray(), v6Only, L3IpPacketError.TooShort, "39 bytes v6");
        AssertInvalid(Enumerable.Repeat((byte)0x50, 20).ToArray(), v4Only, L3IpPacketError.UnsupportedVersion, "version 5");
        AssertInvalid(Enumerable.Repeat((byte)0x70, 20).ToArray(), v4Only, L3IpPacketError.UnsupportedVersion, "version 7");
        AssertInvalid(v4, v6Only, L3IpPacketError.FamilyDisabled, "v4 when disabled");
        AssertInvalid(v6, v4Only, L3IpPacketError.FamilyDisabled, "v6 when disabled");
        AssertInvalid(v4, new L3IpValidationContext(1280, L3AddressFamilies.All), L3IpPacketError.TooLarge, "v4 exceeds mtu");
        AssertInvalid(TestPackets.Ipv6(totalLength: 1500), new L3IpValidationContext(1280, L3AddressFamilies.All), L3IpPacketError.TooLarge, "v6 exceeds mtu");
        AssertInvalid(v4, new L3IpValidationContext(1279, L3AddressFamilies.All), L3IpPacketError.InvalidContext, "mtu low");
        AssertInvalid(v4, new L3IpValidationContext(1501, L3AddressFamilies.All), L3IpPacketError.InvalidContext, "mtu high");
        AssertInvalid(v4, new L3IpValidationContext(1500, 0), L3IpPacketError.InvalidContext, "mask zero");
        AssertInvalid(v4, new L3IpValidationContext(1500, 0x80), L3IpPacketError.InvalidContext, "mask unknown");
        byte[] overMtu = Enumerable.Repeat((byte)0, 1501).ToArray();
        overMtu[0] = 0x45;
        AssertInvalid(overMtu, new L3IpValidationContext(1500, L3AddressFamilies.All), L3IpPacketError.TooLarge, "1501 bytes");
    }

    [Fact]
    public void Rejects_bad_ipv4_header_lengths_totals_and_checksums()
    {
        L3IpValidationContext context = new(1500, L3AddressFamilies.All);
        byte[] ihlTooSmall = TestPackets.Ipv4();
        ihlTooSmall[0] = 0x44;
        AssertInvalid(ihlTooSmall, context, L3IpPacketError.Ipv4InvalidHeaderLength, "ihl 16");
        byte[] ihlBeyondPacket = TestPackets.Ipv4(20, ihl: 20);
        ihlBeyondPacket[0] = 0x4F;
        AssertInvalid(ihlBeyondPacket, context, L3IpPacketError.Ipv4InvalidHeaderLength, "ihl 60 on a 20 byte packet");

        byte[] totalBelowHeader = TestPackets.Ipv4(totalLength: 40);
        totalBelowHeader[2] = 0x00;
        totalBelowHeader[3] = 0x10;
        TestPackets.FixIpv4Checksum(totalBelowHeader);
        AssertInvalid(totalBelowHeader, context, L3IpPacketError.Ipv4TotalLengthTooSmall, "total 16 ihl 20");

        byte[] truncated = TestPackets.Ipv4(totalLength: 100)[..99];
        AssertInvalid(truncated, context, L3IpPacketError.LengthMismatch, "truncated v4");
        byte[] extended = TestPackets.Ipv4(totalLength: 100).Concat(new byte[] { 0x00 }).ToArray();
        AssertInvalid(extended, context, L3IpPacketError.LengthMismatch, "extra v4 byte");

        byte[] badChecksum = TestPackets.Ipv4();
        badChecksum[8] ^= 0x01;
        AssertInvalid(badChecksum, context, L3IpPacketError.Ipv4BadHeaderChecksum, "ttl changed");
        byte[] allZeroHeader = TestPackets.Ipv4();
        allZeroHeader[10] = 0;
        allZeroHeader[11] = 0;
        AssertInvalid(allZeroHeader, context, L3IpPacketError.Ipv4BadHeaderChecksum, "zero checksum");
    }

    [Fact]
    public void Rejects_bad_ipv6_payload_lengths()
    {
        L3IpValidationContext context = new(1500, L3AddressFamilies.All);
        byte[] zeroLength = TestPackets.Ipv6();
        zeroLength[4] = 0;
        zeroLength[5] = 0;
        AssertInvalid(zeroLength, context, L3IpPacketError.Ipv6PayloadLengthZero, "zero payload length");

        byte[] shortLength = TestPackets.Ipv6();
        shortLength[5] = 15;
        AssertInvalid(shortLength, context, L3IpPacketError.LengthMismatch, "payload length 15");
        byte[] longLength = TestPackets.Ipv6();
        longLength[5] = 17;
        AssertInvalid(longLength, context, L3IpPacketError.LengthMismatch, "payload length 17");
        byte[] truncated = TestPackets.Ipv6(totalLength: 100)[..99];
        AssertInvalid(truncated, context, L3IpPacketError.LengthMismatch, "truncated v6");

        byte[] bare = new byte[40];
        bare[0] = 0x60;
        AssertInvalid(bare, context, L3IpPacketError.Ipv6PayloadLengthZero, "bare header");
    }

    [Fact]
    public void Rejects_non_unicast_addresses_but_accepts_policy_blocked_unicast()
    {
        L3IpValidationContext context = new(1500, L3AddressFamilies.All);
        string[] nonUnicastV4Sources = ["0.0.0.0", "0.1.2.3", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.255"];
        foreach (string source in nonUnicastV4Sources)
        {
            AssertInvalid(TestPackets.Ipv4(totalLength: 40, source: source), context, L3IpPacketError.NonUnicastSource, source);
        }

        foreach (string destination in new[] { "0.0.0.0", "224.0.0.1", "240.0.0.1", "255.255.255.255" })
        {
            AssertInvalid(TestPackets.Ipv4(totalLength: 40, destination: destination), context, L3IpPacketError.NonUnicastDestination, destination);
        }

        foreach (string source in new[] { "::", "ff02::1", "ff00::1", "::ffff:8.8.8.8" })
        {
            AssertInvalid(TestPackets.Ipv6(source: source), context, L3IpPacketError.NonUnicastSource, source);
        }

        foreach (string destination in new[] { "::", "ff02::1", "ff00::1", "::ffff:8.8.8.8" })
        {
            AssertInvalid(TestPackets.Ipv6(destination: destination), context, L3IpPacketError.NonUnicastDestination, destination);
        }

        // Unicast but special-purpose destinations are rejected by policy, not by IP boundary validation.
        byte[] loopbackToPrivate = TestPackets.Ipv4(totalLength: 40, source: "127.0.0.1", destination: "10.0.0.5");
        Assert.True(L3IpPacket.TryValidate(loopbackToPrivate, context, out L3IpPacketInfo info, out L3IpPacketError error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.Equal(IPAddress.Parse("10.0.0.5"), info.Destination);
        byte[] linkLocalV6 = TestPackets.Ipv6(source: "::1", destination: "fe80::1");
        Assert.True(L3IpPacket.TryValidate(linkLocalV6, context, out _, out error));
        Assert.Equal(L3IpPacketError.None, error);
    }

    [Fact]
    public void Enforces_required_source_destination_and_optional_unicast()
    {
        byte[] v4 = TestPackets.Ipv4(totalLength: 40);
        L3IpValidationContext matching = new(1500, L3AddressFamilies.All, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("8.8.8.8"));
        Assert.True(L3IpPacket.TryValidate(v4, matching, out _, out L3IpPacketError error));
        Assert.Equal(L3IpPacketError.None, error);

        L3IpValidationContext wrongSource = new(1500, L3AddressFamilies.All, IPAddress.Parse("100.64.10.3"), IPAddress.Parse("8.8.8.8"));
        AssertInvalid(v4, wrongSource, L3IpPacketError.SourceMismatch, "wrong v4 source");
        L3IpValidationContext wrongFamilySource = new(1500, L3AddressFamilies.All, IPAddress.Parse("fd00::2"), IPAddress.Parse("8.8.8.8"));
        AssertInvalid(v4, wrongFamilySource, L3IpPacketError.SourceMismatch, "v6 required source");
        L3IpValidationContext wrongDestination = new(1500, L3AddressFamilies.All, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("8.8.4.4"));
        AssertInvalid(v4, wrongDestination, L3IpPacketError.DestinationMismatch, "wrong v4 destination");
        L3IpValidationContext wrongFamilyDestination = new(1500, L3AddressFamilies.All, IPAddress.Parse("100.64.10.2"), IPAddress.Parse("2606:4700:4700::1111"));
        AssertInvalid(v4, wrongFamilyDestination, L3IpPacketError.DestinationMismatch, "v6 required destination");

        byte[] v6 = TestPackets.Ipv6();
        L3IpValidationContext matching6 = new(1500, L3AddressFamilies.All, IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::1111"));
        Assert.True(L3IpPacket.TryValidate(v6, matching6, out _, out error));
        Assert.Equal(L3IpPacketError.None, error);
        L3IpValidationContext wrong6 = new(1500, L3AddressFamilies.All, IPAddress.Parse("fd00:10::3"), IPAddress.Parse("2606:4700:4700::1111"));
        AssertInvalid(v6, wrong6, L3IpPacketError.SourceMismatch, "wrong v6 source");

        byte[] oddPacket = TestPackets.Ipv4(totalLength: 40, source: "0.0.0.0", destination: "255.255.255.255");
        L3IpValidationContext unicastDisabled = new(1500, L3AddressFamilies.All, RequireUnicast: false);
        Assert.True(L3IpPacket.TryValidate(oddPacket, unicastDisabled, out L3IpPacketInfo info, out error));
        Assert.Equal(L3IpPacketError.None, error);
        Assert.Equal(IPAddress.Any, info.Source);
        Assert.Equal(IPAddress.Broadcast, info.Destination);
    }
}
