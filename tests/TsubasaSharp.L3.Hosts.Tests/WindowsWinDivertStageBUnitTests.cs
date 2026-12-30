using System.Buffers.Binary;
using System.Net;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using Xunit;

namespace TsubasaSharp.L3.Hosts.Tests;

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
}
