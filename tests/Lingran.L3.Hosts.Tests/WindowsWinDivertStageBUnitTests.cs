// privacy-scan: allow-file ip.cgnat,ip.linklocal,ip.public reason="Synthetic Windows L3 tunnel test-fixture IP literals; not deployed hosts"
using System.Buffers.Binary;
using System.Net;
using Lingran.L3;
using Lingran.L3.Hosts;
using Lingran.L3.Quic;
using Xunit;

namespace Lingran.L3.Hosts.Tests;

public sealed class WindowsWinDivertStageBUnitTests
{
    private static L3WinDivertEngineOptions Options(L3PolicyTable? policy = null)
    {
        policy ??= L3PolicyTable.Create([]);
        return new L3WinDivertEngineOptions(
            "C:\\windivert",
            new[] { new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24), new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64) },
            Array.Empty<IPAddress>(),
            IPAddress.Parse("1.0.0.1"), IPAddress.Parse("2606:4700:4700::1"), 19, 20, policy);
    }

    private static byte[] BuildUdpV4(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload, bool computeChecksum = true, byte[]? ipOptions = null)
    {
        int optionLength = ipOptions?.Length ?? 0;
        int ihl = 20 + optionLength;
        byte[] packet = new byte[ihl + 8 + payload.Length];
        packet[0] = (byte)(0x40 | (ihl / 4));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x1111);
        packet[8] = 64;
        packet[9] = 17;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        if (ipOptions is not null) ipOptions.CopyTo(packet, 20);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
        int l4 = ihl;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4 + 2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4 + 4, 2), (ushort)(8 + payload.Length));
        payload.CopyTo(packet, l4 + 8);
        if (computeChecksum)
        {
            Assert.True(L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _));
            L3WinDivertPackets.WriteTcpUdpChecksum(packet, info!, 6);
        }
        return packet;
    }

    private static byte[] BuildUdpV6(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] payload, byte[]? extensionHeader = null)
    {
        int extensionLength = extensionHeader?.Length ?? 0;
        byte[] packet = new byte[40 + extensionLength + 8 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(extensionLength + 8 + payload.Length));
        packet[6] = extensionHeader is null ? (byte)17 : (byte)60;
        packet[7] = 64;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        if (extensionHeader is not null) extensionHeader.CopyTo(packet, 40);
        int l4 = 40 + extensionLength;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4 + 2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(l4 + 4, 2), (ushort)(8 + payload.Length));
        payload.CopyTo(packet, l4 + 8);
        Assert.True(L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _));
        L3WinDivertPackets.WriteTcpUdpChecksum(packet, info!, 6);
        return packet;
    }

    private static byte[] BuildTcpV4(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte flags, byte[] payload)
    {
        byte[] packet = new byte[20 + 20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        packet[8] = 64;
        packet[9] = 6;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(24, 4), 0x01020304);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(28, 4), 0);
        packet[32] = 0x50;
        packet[33] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(34, 2), 65535);
        payload.CopyTo(packet, 40);
        Assert.True(L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info, out _, out _));
        L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
        L3WinDivertPackets.WriteTcpUdpChecksum(packet, info!, 16);
        return packet;
    }

    [Fact]
    public void Parse_UdpV4V6_WithIpv4OptionsAndIpv6DestinationOptions()
    {
        byte[] payload = [1, 2, 3, 4, 5];
        byte[] v4 = BuildUdpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 53, payload, ipOptions: [1, 1, 1, 1]);
        Assert.True(L3WinDivertPackets.TryParse(v4, out L3WinDivertPacketInfo? info4, out bool frag4, out bool ext4));
        Assert.False(frag4); Assert.False(ext4);
        Assert.Equal(24, info4!.L4Offset);
        Assert.Equal((byte)17, info4.Protocol);
        Assert.Equal(IPAddress.Parse("100.64.10.2"), info4.Source);
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(v4, info4, 6));
        IPAddress.Parse("1.0.0.1").GetAddressBytes().CopyTo(v4, 12);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(v4, 0);
        L3WinDivertPackets.WriteTcpUdpChecksum(v4, info4, 6);
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(v4, info4, 6));

        byte[] extension = [17, 0, 1, 1, 0, 0, 0, 0]; // Next Header = UDP, Hdr Ext Len = 0 (8 bytes), PADN/PAD options
        byte[] v6 = BuildUdpV6(IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::2"), 40001, 443, payload, extension);
        Assert.True(L3WinDivertPackets.TryParse(v6, out L3WinDivertPacketInfo? info6, out bool frag6, out bool ext6));
        Assert.False(frag6); Assert.False(ext6);
        Assert.True(info6!.Ipv6);
        Assert.Equal(1, info6.ExtensionHeaderCount);
        Assert.Equal(48, info6.L4Offset);
        Assert.Equal((byte)17, info6.Protocol);
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(v6, info6, 6));
    }

    [Fact]
    public void Parse_RejectsFragmentsRoutingAhEsp_ButMarksThemSeparately()
    {
        byte[] payload = [9, 9, 9, 9];
        byte[] v4 = BuildUdpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 53, payload);
        byte[] v4Mf = (byte[])v4.Clone(); v4Mf[6] = 0x20;
        Assert.False(L3WinDivertPackets.TryParse(v4Mf, out _, out bool frag, out _)); Assert.True(frag);
        byte[] v4Offset = (byte[])v4.Clone(); v4Offset[7] = 0x01;
        Assert.False(L3WinDivertPackets.TryParse(v4Offset, out _, out frag, out _)); Assert.True(frag);
        byte[] v4ProtoAh = (byte[])v4.Clone(); v4ProtoAh[9] = 51;
        Assert.False(L3WinDivertPackets.TryParse(v4ProtoAh, out _, out _, out bool ext)); Assert.True(ext);

        byte[] v6 = BuildUdpV6(IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::2"), 40001, 443, payload);
        byte[] fragment = (byte[])v6.Clone(); fragment[6] = 44; // Fragment header at offset 40
        Assert.False(L3WinDivertPackets.TryParse(fragment, out _, out frag, out _)); Assert.True(frag);
        foreach (byte next in new byte[] { 43, 51, 50 })
        {
            byte[] unsupported = (byte[])v6.Clone(); unsupported[6] = next;
            Assert.False(L3WinDivertPackets.TryParse(unsupported, out _, out _, out ext)); Assert.True(ext);
        }
        byte[] truncated = (byte[])v6.Clone(); truncated[6] = 60; // extension header promised but too short after cutting payload
        Assert.False(L3WinDivertPackets.TryParse(truncated.AsSpan(0, 42), out _, out _, out ext));
    }

    [Fact]
    public void TcpUdpChecksum_RewritesSourceIpAndPort_AndRoundTrips()
    {
        byte[] payload = [10, 20, 30, 40, 50, 60, 70];
        byte[] tcp = BuildTcpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 443, 0x02, payload);
        Assert.True(L3WinDivertPackets.TryParse(tcp, out L3WinDivertPacketInfo? info, out _, out _));
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp, info!, 16));
        IPAddress.Parse("1.0.0.1").GetAddressBytes().CopyTo(tcp, 12);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(20, 2), 50000);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(tcp, 0);
        Assert.False(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp, info!, 16));
        L3WinDivertPackets.WriteTcpUdpChecksum(tcp, info!, 16);
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp, info!, 16));

        byte[] udpZero = BuildUdpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 53, payload, computeChecksum: false);
        Assert.True(L3WinDivertPackets.TryParse(udpZero, out L3WinDivertPacketInfo? infoUdp, out _, out _));
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(udpZero.AsSpan(26, 2)));
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udpZero, infoUdp!, 6));
        L3WinDivertPackets.WriteTcpUdpChecksum(udpZero, infoUdp!, 6, preserveZeroUdp: true);
        Assert.Equal(0, BinaryPrimitives.ReadUInt16BigEndian(udpZero.AsSpan(26, 2))); // IPv4 UDP zero checksum stays zero
        L3WinDivertPackets.WriteTcpUdpChecksum(udpZero, infoUdp!, 6);
        Assert.NotEqual(0, BinaryPrimitives.ReadUInt16BigEndian(udpZero.AsSpan(26, 2)));
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udpZero, infoUdp!, 6));

        byte[] udp6 = BuildUdpV6(IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::2"), 40001, 443, payload);
        Assert.True(L3WinDivertPackets.TryParse(udp6, out L3WinDivertPacketInfo? info6, out _, out _));
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp6, info6!, 6));
        IPAddress.Parse("2606:4700:4700::1").GetAddressBytes().CopyTo(udp6, 8);
        BinaryPrimitives.WriteUInt16BigEndian(udp6.AsSpan(40, 2), 50001);
        Assert.False(L3WinDivertPackets.VerifyTcpUdpChecksum(udp6, info6!, 6));
        L3WinDivertPackets.WriteTcpUdpChecksum(udp6, info6!, 6);
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp6, info6!, 6));
    }

    [Fact]
    public void IncrementalChecksum_MatchesFullRecompute_ForUdpAndTcpHeaderChanges()
    {
        byte[] payload = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3];
        byte[] udp = BuildUdpV6(IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::2"), 40001, 443, payload);
        Assert.True(L3WinDivertPackets.TryParse(udp, out L3WinDivertPacketInfo? info, out _, out _));
        ushort oldChecksum = BinaryPrimitives.ReadUInt16BigEndian(udp.AsSpan(46, 2));
        byte[] oldSource = IPAddress.Parse("fd00:10::2").GetAddressBytes();
        byte[] newSource = IPAddress.Parse("2606:4700:4700::1").GetAddressBytes();
        byte[] oldPort = [0x9c, 0x41];
        byte[] newPort = [0xc3, 0x51];
        ushort incremental = L3WinDivertPackets.IncrementalChecksum(oldChecksum, oldSource, newSource);
        incremental = L3WinDivertPackets.IncrementalChecksum(incremental, oldPort, newPort);
        newSource.CopyTo(udp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(40, 2), 50001);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(46, 2), incremental);
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(udp, info!, 6));
        L3WinDivertPackets.WriteTcpUdpChecksum(udp, info!, 6);
        Assert.Equal(BinaryPrimitives.ReadUInt16BigEndian(udp.AsSpan(46, 2)), incremental);

        byte[] tcp = BuildTcpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 443, 0x10, payload);
        Assert.True(L3WinDivertPackets.TryParse(tcp, out L3WinDivertPacketInfo? infoTcp, out _, out _));
        ushort oldTcp = BinaryPrimitives.ReadUInt16BigEndian(tcp.AsSpan(36, 2));
        byte[] oldV4 = [100, 64, 10, 2];
        byte[] newV4 = [1, 0, 0, 1];
        ushort tcpIncremental = L3WinDivertPackets.IncrementalChecksum(oldTcp, oldV4, newV4);
        tcpIncremental = L3WinDivertPackets.IncrementalChecksum(tcpIncremental, [0x9c, 0x40], [0xc3, 0x50]);
        newV4.CopyTo(tcp, 12);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(20, 2), 50000);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.AsSpan(36, 2), tcpIncremental);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(tcp, 0);
        Assert.True(L3WinDivertPackets.VerifyTcpUdpChecksum(tcp, infoTcp!, 16));
        L3WinDivertPackets.WriteTcpUdpChecksum(tcp, infoTcp!, 16);
        Assert.Equal(BinaryPrimitives.ReadUInt16BigEndian(tcp.AsSpan(36, 2)), tcpIncremental);
    }

    [Fact]
    public void PolicyAllows_MatchesDestinationProtocolAndDestinationPort()
    {
        L3PolicyTable policy = L3PolicyTable.Create(new[]
        {
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.0.0.0"), 24), L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(443, 443)),
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.0.0.0"), 24), L3TransportProtocols.Udp, new L3PortRange(53, 53)),
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("1.0.0.0"), 24), L3TransportProtocols.Icmp),
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::"), 48), L3TransportProtocols.Tcp, new L3PortRange(8443, 8443)),
        });
        L3WinDivertEngineOptions options = Options(policy);
        Assert.True(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Tcp, 443));
        Assert.True(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Udp, 443));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Tcp, 80));
        Assert.True(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Udp, 53));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Tcp, 53));
        Assert.True(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Icmp, 0));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Icmpv6, 0));
        // ICMP rules carry no port constraint; the destinationPort argument is ignored for non-TCP/UDP protocols.
        Assert.True(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.2"), L3TransportProtocols.Icmp, 443));
        Assert.True(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("2606:4700:4700::2"), L3TransportProtocols.Tcp, 8443));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("2606:4700:4700::2"), L3TransportProtocols.Tcp, 443));
        Assert.True(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("1.0.0.3"), L3TransportProtocols.Tcp, 443));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllows(options, IPAddress.Parse("9.9.9.9"), L3TransportProtocols.Tcp, 443));
    }

    [Fact]
    public void Options_StageBFields_AreValidated()
    {
        string dir = Path.Combine(Path.GetTempPath(), "tsl3-stagebopts-" + Guid.NewGuid().ToString("N"));
        try
        {
            L3WindowsGatewayOptions options = WindowsHostTestOptions.Create(dir);
            options.Validate();
            Assert.Equal(60, options.WinDivertUdpIdleSeconds);
            Assert.Equal(300, options.WinDivertTcpIdleSeconds);
            Assert.Equal(60, options.WinDivertIcmpIdleSeconds);
            Assert.Equal(49152, options.WinDivertPortRangeStart);
            Assert.Equal(65535, options.WinDivertPortRangeEnd);
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertUdpIdleSeconds = 0 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertTcpIdleSeconds = 3601 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertIcmpIdleSeconds = 0 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertPortRangeStart = 1023 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertPortRangeStart = 50000, WinDivertPortRangeEnd = 49999 }).Validate());
            Assert.Throws<ArgumentOutOfRangeException>(() => (options with { WinDivertPortRangeEnd = 0 }).Validate());
            var tuned = options with { WinDivertUdpIdleSeconds = 1, WinDivertTcpIdleSeconds = 2, WinDivertIcmpIdleSeconds = 3, WinDivertPortRangeStart = 50000, WinDivertPortRangeEnd = 50001 };
            tuned.Validate();
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void Engine_RejectsInvalidEgressMtu_BeforeOpeningWinDivert()
    {
        L3WinDivertEngineOptions options = Options() with { EgressMtu = 575 };
        ArgumentOutOfRangeException ex = Assert.Throws<ArgumentOutOfRangeException>(() => new L3WindowsWinDivertEngine(options));
        Assert.Contains("Egress MTU", ex.Message, StringComparison.Ordinal);
    }

    private static byte[] BuildIcmpErrorForTest(IPAddress source, IPAddress destination, bool ipv6, byte type, byte code, uint rest, byte[] embedded)
    {
        byte[] packet;
        if (ipv6)
        {
            packet = new byte[40 + 8 + embedded.Length];
            packet[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(8 + embedded.Length));
            packet[6] = 58;
            packet[7] = 64;
            source.GetAddressBytes().CopyTo(packet, 8);
            destination.GetAddressBytes().CopyTo(packet, 24);
            packet[40] = type;
            packet[41] = code;
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(44, 4), rest);
            embedded.CopyTo(packet, 48);
            Assert.True(L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info6, out _, out _));
            L3WinDivertPackets.WriteIcmpv6Checksum(packet, 40);
            Assert.True(L3WinDivertPackets.VerifyIcmpv6Checksum(packet, 40));
            _ = info6;
        }
        else
        {
            packet = new byte[20 + 8 + embedded.Length];
            packet[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x4646);
            packet[8] = 64;
            packet[9] = 1;
            source.GetAddressBytes().CopyTo(packet, 12);
            destination.GetAddressBytes().CopyTo(packet, 16);
            packet[20] = type;
            packet[21] = code;
            BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(24, 4), rest);
            embedded.CopyTo(packet, 28);
            Assert.True(L3WinDivertPackets.TryParse(packet, out L3WinDivertPacketInfo? info4, out _, out _));
            L3WinDivertPackets.WriteIcmpv4PacketChecksums(packet, info4!);
            Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(packet, 20));
        }
        return packet;
    }

    [Fact]
    public void EmbeddedTransportMinimum_AllowsEightByteTcpUdpQuotes_AndRejectsShortQuotes()
    {
        Assert.Equal(20, L3WinDivertPackets.TransportHeaderMinimum(L3WinDivertPackets.ProtocolTcp));
        Assert.Equal(8, L3WinDivertPackets.EmbeddedTransportMinimum(L3WinDivertPackets.ProtocolTcp));
        Assert.Equal(8, L3WinDivertPackets.EmbeddedTransportMinimum(L3WinDivertPackets.ProtocolUdp));
        Assert.Equal(8, L3WinDivertPackets.EmbeddedTransportMinimum(L3WinDivertPackets.ProtocolIcmp));
        Assert.Equal(8, L3WinDivertPackets.EmbeddedTransportMinimum(L3WinDivertPackets.ProtocolIcmpv6));
        byte[] tcp = BuildTcpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 9000, 0x02, []);
        byte[] quote8 = tcp.AsSpan(0, 28).ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(quote8.AsSpan(2, 2), 28); // embedded IPv4 total length covers only 8 TCP bytes
        L3WinDivertPackets.WriteIpv4HeaderChecksum(quote8, 0);
        Assert.True(L3WinDivertPackets.TryParse(quote8, out L3WinDivertPacketInfo? embedded, out _, out _, allowTruncated: true));
        Assert.Equal(8, embedded!.TotalLength - embedded.L4Offset);
        Assert.True(embedded.TotalLength >= embedded.L4Offset + L3WinDivertPackets.EmbeddedTransportMinimum(embedded.Protocol));
        byte[] quote7 = quote8.AsSpan(0, 27).ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(quote7.AsSpan(2, 2), 27);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(quote7, 0);
        Assert.True(L3WinDivertPackets.TryParse(quote7, out L3WinDivertPacketInfo? shortEmbedded, out _, out _, allowTruncated: true));
        Assert.True(shortEmbedded!.TotalLength - shortEmbedded.L4Offset < L3WinDivertPackets.EmbeddedTransportMinimum(shortEmbedded.Protocol));
        // Verify that an ICMPv4 error quoting exactly 8 TCP header bytes passes the outer checksum and quote predicate.
        byte[] error = BuildIcmpErrorForTest(IPAddress.Parse("1.0.0.2"), IPAddress.Parse("1.0.0.1"), false, 3, 3, 0, quote8);
        Assert.True(L3WinDivertPackets.TryParse(error, out _, out _, out _));
    }

    [Fact]
    public void InputChecksumValidation_RejectsCorruptClaimedChecksums_RespectsOffload_AndEnforcesStrictUdpLength()
    {
        // Valid flags indicate the captured bytes claim valid checksums.
        var claimed = new L3WinDivertAddress { Flags = (1u << 21) | (1u << 22) | (1u << 23) };
        var offloaded = new L3WinDivertAddress();

        byte[] udp = BuildUdpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 53, [1, 2, 3, 4]);
        Assert.True(L3WinDivertPackets.TryParse(udp, out L3WinDivertPacketInfo? udpInfo, out _, out _));
        int udpL4 = udpInfo!.TotalLength - udpInfo.L4Offset;
        Assert.True(L3WindowsWinDivertEngine.ValidateInputChecksums(udp, udpInfo, udpL4, claimed, out _));
        udp[26] ^= 0x01; if (udp[26] == 0 && udp[27] == 0) udp[27] ^= 0x01;
        Assert.False(L3WindowsWinDivertEngine.ValidateInputChecksums(udp, udpInfo, udpL4, claimed, out string reason));
        Assert.Equal("UDP", reason);
        Assert.True(L3WindowsWinDivertEngine.ValidateInputChecksums(udp, udpInfo, udpL4, offloaded, out _));

        byte[] udpLen = BuildUdpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 53, [1, 2, 3, 4]);
        BinaryPrimitives.WriteUInt16BigEndian(udpLen.AsSpan(24, 2), 10);
        Assert.True(L3WinDivertPackets.TryParse(udpLen, out L3WinDivertPacketInfo? lenInfo, out _, out _));
        Assert.False(L3WindowsWinDivertEngine.ValidateInputChecksums(udpLen, lenInfo!, lenInfo!.TotalLength - lenInfo.L4Offset, offloaded, out reason));
        Assert.Equal("UDP_LENGTH", reason);
        BinaryPrimitives.WriteUInt16BigEndian(udpLen.AsSpan(24, 2), 14);
        Assert.False(L3WindowsWinDivertEngine.ValidateInputChecksums(udpLen, lenInfo!, lenInfo!.TotalLength - lenInfo.L4Offset, claimed, out reason));
        Assert.Equal("UDP_LENGTH", reason);

        byte[] tcp = BuildTcpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 443, 0x02, [5, 6, 7]);
        Assert.True(L3WinDivertPackets.TryParse(tcp, out L3WinDivertPacketInfo? tcpInfo, out _, out _));
        int tcpL4 = tcpInfo!.TotalLength - tcpInfo.L4Offset;
        Assert.True(L3WindowsWinDivertEngine.ValidateInputChecksums(tcp, tcpInfo, tcpL4, claimed, out _));
        tcp[36] ^= 0x01; if (tcp[36] == 0 && tcp[37] == 0) tcp[37] ^= 0x01;
        Assert.False(L3WindowsWinDivertEngine.ValidateInputChecksums(tcp, tcpInfo, tcpL4, claimed, out reason));
        Assert.Equal("TCP", reason);
        Assert.True(L3WindowsWinDivertEngine.ValidateInputChecksums(tcp, tcpInfo, tcpL4, offloaded, out _));

        byte[] badIp = BuildUdpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 53, [1, 2, 3]);
        Assert.True(L3WinDivertPackets.TryParse(badIp, out L3WinDivertPacketInfo? ipInfo, out _, out _));
        badIp[10] ^= 0xFF;
        Assert.False(L3WindowsWinDivertEngine.ValidateInputChecksums(badIp, ipInfo!, ipInfo!.TotalLength - ipInfo.L4Offset, claimed, out reason));
        Assert.Equal("IPV4_HEADER", reason);
        Assert.True(L3WindowsWinDivertEngine.ValidateInputChecksums(badIp, ipInfo!, ipInfo!.TotalLength - ipInfo.L4Offset, offloaded, out _));

        byte[] icmp = BuildIcmpErrorForTest(IPAddress.Parse("1.0.0.2"), IPAddress.Parse("100.64.10.2"), false, 8, 0, 0x1234, [9, 8, 7, 6]);
        Assert.True(L3WinDivertPackets.TryParse(icmp, out L3WinDivertPacketInfo? icmpInfo, out _, out _));
        int icmpL4 = icmpInfo!.TotalLength - icmpInfo.L4Offset;
        Assert.True(L3WindowsWinDivertEngine.ValidateInputChecksums(icmp, icmpInfo, icmpL4, claimed, out _));
        icmp[22] ^= 0x01; if (icmp[22] == 0 && icmp[23] == 0) icmp[23] ^= 0x01;
        Assert.False(L3WindowsWinDivertEngine.ValidateInputChecksums(icmp, icmpInfo, icmpL4, offloaded, out reason));
        Assert.Equal("ICMPV4", reason);

        byte[] icmp6 = BuildIcmpErrorForTest(IPAddress.Parse("2606:4700:4700::2"), IPAddress.Parse("fd00:10::2"), true, 128, 0, 0x1234, [9, 8, 7, 6]);
        Assert.True(L3WinDivertPackets.TryParse(icmp6, out L3WinDivertPacketInfo? icmp6Info, out _, out _));
        int icmp6L4 = icmp6Info!.TotalLength - icmp6Info.L4Offset;
        Assert.True(L3WindowsWinDivertEngine.ValidateInputChecksums(icmp6, icmp6Info, icmp6L4, offloaded, out _));
        icmp6[42] ^= 0x01; if (icmp6[42] == 0 && icmp6[43] == 0) icmp6[43] ^= 0x01;
        Assert.False(L3WindowsWinDivertEngine.ValidateInputChecksums(icmp6, icmp6Info, icmp6L4, offloaded, out reason));
        Assert.Equal("ICMPV6", reason);
    }

    [Fact]
    public void InboundIcmpErrorSpecialOrPoolOuterSource_IsRewrittenToExternal_AndPassesQuicLeaseValidation()
    {
        IPAddress leaseV4 = IPAddress.Parse("100.64.10.2"), leaseV6 = IPAddress.Parse("fd00:10::2");
        IPAddress externalV4 = IPAddress.Parse("1.0.0.1"), externalV6 = IPAddress.Parse("2606:4700:4700::1");
        IPAddress peerV4 = IPAddress.Parse("1.0.0.2"), peerV6 = IPAddress.Parse("2606:4700:4700::2");
        var pools = new[] { new L3IpPrefix(IPAddress.Parse("100.64.10.0"), 24), new L3IpPrefix(IPAddress.Parse("fd00:10::"), 64) };
        var lease = new L3LeaseSnapshot(1, L3LeaseState.Active, L3AddressFamilies.All, 1500, 60, leaseV4, leaseV6, TimeSpan.Zero, TimeSpan.FromMinutes(1));

        byte[] quoted4 = BuildUdpV4(leaseV4, peerV4, 40000, 9001, [1, 2, 3, 4]);
        byte[] error4 = BuildIcmpErrorForTest(IPAddress.Parse("169.254.10.1"), externalV4, false, 3, 4, 1280, quoted4);
        Assert.True(L3WinDivertPackets.TryParse(error4, out L3WinDivertPacketInfo? info4, out _, out _));
        Assert.True(L3SpecialAddresses.IsSpecial(info4!.Source));
        IPAddress source4 = L3WindowsWinDivertEngine.NormalizeInboundIcmpErrorOuterSource(error4, info4, externalV4, pools);
        Assert.Equal(externalV4, source4);
        leaseV4.GetAddressBytes().CopyTo(error4, 16); // engine also rewrites outer destination to the lease
        L3WinDivertPackets.WriteIcmpv4PacketChecksums(error4, info4); // engine recomputes outer IPv4+ICMP checksums after rewriting
        Assert.True(L3WinDivertPackets.VerifyIcmpv4Checksums(error4, info4.L4Offset));
        Assert.True(L3WinDivertPackets.TryParse(error4, out L3WinDivertPacketInfo? rewritten4, out _, out _));
        Assert.Equal(externalV4, rewritten4!.Source);
        Assert.False(L3SpecialAddresses.IsSpecial(rewritten4.Source));
        Assert.DoesNotContain(pools, p => p.Contains(rewritten4.Source));
        Assert.True(L3QuicPacketValidation.TryValidate(error4, lease, requireSourceIsLease: false, requireDestinationIsLease: true, out _, out L3IpPacketError error));
        Assert.Equal(L3IpPacketError.None, error);

        byte[] quoted6 = BuildUdpV6(leaseV6, peerV6, 40001, 9001, [5, 6, 7, 8]);
        byte[] error6 = BuildIcmpErrorForTest(IPAddress.Parse("fe80::1"), externalV6, true, 2, 0, 1280, quoted6);
        Assert.True(L3WinDivertPackets.TryParse(error6, out L3WinDivertPacketInfo? info6, out _, out _));
        Assert.True(L3SpecialAddresses.IsSpecial(info6!.Source));
        IPAddress source6 = L3WindowsWinDivertEngine.NormalizeInboundIcmpErrorOuterSource(error6, info6, externalV6, pools);
        Assert.Equal(externalV6, source6);
        leaseV6.GetAddressBytes().CopyTo(error6, 24); // engine also rewrites outer destination to the lease
        L3WinDivertPackets.WriteIcmpv6Checksum(error6, info6.L4Offset);
        Assert.True(L3WinDivertPackets.TryParse(error6, out L3WinDivertPacketInfo? rewritten6, out _, out _));
        Assert.Equal(externalV6, rewritten6!.Source);
        Assert.False(L3SpecialAddresses.IsSpecial(rewritten6.Source));
        Assert.DoesNotContain(pools, p => p.Contains(rewritten6.Source));
        Assert.True(L3QuicPacketValidation.TryValidate(error6, lease, requireSourceIsLease: false, requireDestinationIsLease: true, out _, out error));
        Assert.Equal(L3IpPacketError.None, error);
    }

    [Fact]
    public void Parse_TracksDontFragmentAndDeclaredLength_IncludingTruncatedPmtuEmbedding()
    {
        byte[] v4 = BuildUdpV4(IPAddress.Parse("100.64.10.2"), IPAddress.Parse("1.0.0.2"), 40000, 9001, new byte[1400]);
        Assert.True(L3WinDivertPackets.TryParse(v4, out L3WinDivertPacketInfo? info4, out _, out _));
        Assert.False(info4!.DontFragment);
        Assert.Equal(v4.Length, info4.DeclaredLength);
        BinaryPrimitives.WriteUInt16BigEndian(v4.AsSpan(6, 2), 0x4000);
        Assert.True(L3WinDivertPackets.TryParse(v4, out info4, out _, out _));
        Assert.True(info4!.DontFragment);
        byte[] truncated = v4.AsSpan(0, 28).ToArray();
        Assert.True(L3WinDivertPackets.TryParse(truncated, out L3WinDivertPacketInfo? embedded, out _, out _, allowTruncated: true));
        Assert.Equal(v4.Length, embedded!.DeclaredLength);
        Assert.Equal(28, embedded.TotalLength);
        Assert.Equal(20, embedded.L4Offset);
        byte[] v6 = BuildUdpV6(IPAddress.Parse("fd00:10::2"), IPAddress.Parse("2606:4700:4700::2"), 40001, 9001, new byte[1400]);
        Assert.True(L3WinDivertPackets.TryParse(v6, out L3WinDivertPacketInfo? info6, out _, out _));
        Assert.Equal(v6.Length, info6!.DeclaredLength);
        Assert.False(info6.DontFragment);
    }

    private static byte[] BuildKernelPmtuOuterHeader()
    {
        byte[] packet = new byte[36];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
        packet[8] = 127;
        packet[9] = 1;
        IPAddress.Parse("1.0.0.1").GetAddressBytes().CopyTo(packet, 12);
        IPAddress.Parse("100.64.10.2").GetAddressBytes().CopyTo(packet, 16);
        packet[20] = 3;
        packet[21] = 4;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(26, 2), 1280);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(packet, 0);
        return packet;
    }

    [Fact]
    public void KernelPmtuIpv4OuterHeader_ZeroUncomputedIsNormalized_NonzeroForgeryIsRejected()
    {
        byte[] valid = BuildKernelPmtuOuterHeader();
        Assert.True(L3WindowsWinDivertEngine.TryValidateKernelPmtuIpv4OuterHeader(valid, 20, out bool uncomputed, out string reason));
        Assert.False(uncomputed);
        Assert.Equal(string.Empty, reason);

        // Empirical Windows/Wintun shape: WinDivert reports IPChecksum=1 while the outer header field is 0x0000.
        byte[] zero = BuildKernelPmtuOuterHeader();
        zero[10] = 0;
        zero[11] = 0;
        Assert.NotEqual((ushort)0, L3WinDivertPackets.Fold(zero.AsSpan(0, 20)));
        Assert.True(L3WindowsWinDivertEngine.TryValidateKernelPmtuIpv4OuterHeader(zero, 20, out uncomputed, out reason));
        Assert.True(uncomputed);
        Assert.Equal(string.Empty, reason);
        L3WinDivertPackets.WriteIpv4HeaderChecksum(zero, 0);
        Assert.True(L3WinDivertPackets.VerifyIpv4HeaderChecksum(zero, 20));
        Assert.True(L3WindowsWinDivertEngine.TryValidateKernelPmtuIpv4OuterHeader(zero, 20, out uncomputed, out _));
        Assert.False(uncomputed);

        // A nonzero invalid checksum field is corruption/forgery: rejected, never repaired by the validator.
        byte[] forged = BuildKernelPmtuOuterHeader();
        forged[10] ^= 0x12;
        forged[11] ^= 0x34;
        Assert.NotEqual((ushort)0, BinaryPrimitives.ReadUInt16BigEndian(forged.AsSpan(10, 2)));
        Assert.False(L3WindowsWinDivertEngine.TryValidateKernelPmtuIpv4OuterHeader(forged, 20, out uncomputed, out reason));
        Assert.False(uncomputed);
        Assert.Contains("BAD_ICMPV4_HEADER_CHECKSUM", reason);
        Assert.NotEqual((ushort)0, L3WinDivertPackets.Fold(forged.AsSpan(0, 20)));
    }

    [Fact]
    public void PolicyAllowsForwardIcmpError_OnlyExactPmtuTypeCodeForAllowlistedDestinations()
    {
        L3PolicyTable policy = L3PolicyTable.Create([
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("8.8.8.8"), 32), L3TransportProtocols.Tcp, L3PortRange.Any),
            new L3PolicyRule(new L3IpPrefix(IPAddress.Parse("2606:4700:4700::1111"), 128), L3TransportProtocols.Udp, L3PortRange.Any),
        ]);
        L3WinDivertEngineOptions options = Options(policy);
        IPAddress v4 = IPAddress.Parse("8.8.8.8");
        IPAddress v6 = IPAddress.Parse("2606:4700:4700::1111");

        // The shared server's synthesized signals pass even though the rules only allow TCP/UDP.
        Assert.True(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v4, false, 3, 4));
        Assert.True(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v6, true, 2, 0));
        // Every other ICMP error type/code remains fail-closed on TCP/UDP-only rules.
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v4, false, 3, 3));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v4, false, 3, 0));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v4, false, 11, 0));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v4, false, 8, 0));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v6, true, 2, 1));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v6, true, 1, 0));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, v6, true, 128, 0));
        // Destinations outside the allowlist and mandatory special destinations never gain the PMTU exception.
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, IPAddress.Parse("9.9.9.9"), false, 3, 4));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, IPAddress.Parse("2606:4700:4700::1001"), true, 2, 0));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, IPAddress.Parse("127.0.0.1"), false, 3, 4));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, IPAddress.Parse("::1"), true, 2, 0));
        Assert.False(L3WindowsWinDivertEngine.PolicyAllowsForwardIcmpError(options, IPAddress.Parse("100.64.10.2"), false, 3, 4));
        Assert.False(L3WindowsWinDivertEngine.IsPmtuError(3, 4, true));
        Assert.False(L3WindowsWinDivertEngine.IsPmtuError(2, 0, false));
    }
}
