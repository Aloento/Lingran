using System.Net;
using System.Buffers.Binary;
using TsubasaSharp.L3;

namespace TsubasaSharp.L3.Quic.Tests;

public sealed class L3QuicGatewayReturnTests
{
    private static L3LeaseSnapshot LeaseFor(L3LeaseOptions options, byte host)
    {
        byte[] bytes = options.Ipv4Pool!.Network.GetAddressBytes();
        bytes[3] = host;
        return new L3LeaseSnapshot(1, L3LeaseState.Active, L3AddressFamilies.All, options.Mtu, 60, new IPAddress(bytes), IPAddress.Parse("fd00:10::2"), TimeSpan.Zero, TimeSpan.FromSeconds(60));
    }

    private static L3PolicyTable Policy() => L3PolicyTable.Create([
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV4), 32), L3TransportProtocols.Tcp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV4), 32), L3TransportProtocols.Udp, L3PortRange.Any),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV4), 32), L3TransportProtocols.Icmp),
        new L3PolicyRule(new L3IpPrefix(IPAddress.Parse(L3TestPackets.PublicV6), 128), L3TransportProtocols.Tcp | L3TransportProtocols.Udp | L3TransportProtocols.Icmpv6, L3PortRange.Any),
    ]);

    private static bool Accepts(L3LeaseOptions options, L3LeaseSnapshot lease, L3PolicyTable policy, byte[] packet)
    {
        Assert.True(L3IpPacket.TryValidate(packet, new L3IpValidationContext(lease.Mtu, lease.FamilyMask), out L3IpPacketInfo info, out L3IpPacketError error), error.ToString());
        return L3QuicGatewayReturn.IsGatewayFragmentationNeeded(packet, info, lease, options, policy);
    }

    private static bool AcceptsIcmpError(L3LeaseOptions options, L3LeaseSnapshot lease, L3PolicyTable policy, byte[] packet)
    {
        Assert.True(L3IpPacket.TryValidate(packet, new L3IpValidationContext(lease.Mtu, lease.FamilyMask), out L3IpPacketInfo info, out L3IpPacketError error), error.ToString());
        return L3QuicGatewayReturn.IsGatewayIcmpError(packet, info, lease, options, policy);
    }

    private static ushort Checksum(ReadOnlySpan<byte> bytes)
    {
        uint sum = 0;
        for (int i = 0; i + 1 < bytes.Length; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(bytes.Slice(i, 2));
        if ((bytes.Length & 1) != 0) sum += (uint)bytes[^1] << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static byte[] Ipv6IcmpError(string source, string destination, byte type, byte code, uint mtu, byte[] quoted)
    {
        byte[] icmp = new byte[8 + quoted.Length];
        icmp[0] = type;
        icmp[1] = code;
        if (mtu != 0) BinaryPrimitives.WriteUInt32BigEndian(icmp.AsSpan(4), mtu);
        quoted.CopyTo(icmp, 8);
        byte[] pseudo = new byte[40 + icmp.Length];
        IPAddress.Parse(source).GetAddressBytes().CopyTo(pseudo, 0);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(pseudo, 16);
        BinaryPrimitives.WriteUInt32BigEndian(pseudo.AsSpan(32), (uint)icmp.Length);
        pseudo[39] = 58;
        icmp.CopyTo(pseudo, 40);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), Checksum(pseudo));
        return L3TestPackets.Ipv6(source, destination, 58, icmp);
    }

    [Fact]
    public void Gateway_fragmentation_needed_is_accepted_only_for_exact_valid_icmp_type3_code4_quoting_this_lease()
    {
        L3LeaseOptions options = L3LeaseOptions.CreateDefault();
        L3LeaseSnapshot lease = LeaseFor(options, 2);
        L3PolicyTable policy = Policy();
        string leaseText = lease.Ipv4Address.ToString();
        string otherLeaseText = LeaseFor(options, 3).Ipv4Address.ToString();
        string gateway = options.Ipv4Gateway!.ToString();
        byte[] udp = [0x30, 0x39, 0x82, 0x9A, 0x00, 0x1C, 0x00, 0x00];
        byte[] quoted = L3TestPackets.Ipv4(leaseText, L3TestPackets.PublicV4, 17, udp);
        byte[] valid = L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 4, quoted, nextHopMtu: 1280);
        Assert.True(Accepts(options, lease, policy, valid));

        byte[] badChecksum = (byte[])valid.Clone();
        badChecksum[^1] ^= 0x01;
        Assert.False(Accepts(options, lease, policy, badChecksum));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 3, quoted, nextHopMtu: 1280)));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 4, quoted, nextHopMtu: 575)));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 4, quoted, nextHopMtu: 1501)));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 4, quoted, nextHopMtu: 0)));
        byte[] wrongQuoteSource = L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 4, L3TestPackets.Ipv4(otherLeaseText, L3TestPackets.PublicV4, 17, udp), nextHopMtu: 1280);
        Assert.False(Accepts(options, lease, policy, wrongQuoteSource));
        byte[] poolQuoteDestination = L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 4, L3TestPackets.Ipv4(leaseText, otherLeaseText, 17, udp), nextHopMtu: 1280);
        Assert.False(Accepts(options, lease, policy, poolQuoteDestination));
        byte[] policyDeniedQuoteDestination = L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 4, L3TestPackets.Ipv4(leaseText, "1.1.1.1", 17, udp), nextHopMtu: 1280);
        Assert.False(Accepts(options, lease, policy, policyDeniedQuoteDestination));
        byte[] badQuotedHeader = (byte[])valid.Clone();
        badQuotedHeader[20 + 8 + 10] ^= 0x01;
        Assert.False(Accepts(options, lease, policy, badQuotedHeader));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4(gateway, leaseText, 17, udp)));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4IcmpEcho(leaseText, gateway, 32, reply: true)));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, otherLeaseText, 3, 4, quoted, nextHopMtu: 1280)));
        Assert.False(Accepts(options, lease, policy, L3TestPackets.Ipv4IcmpError(otherLeaseText, leaseText, 3, 4, quoted, nextHopMtu: 1280)));
    }

    [Fact]
    public void Gateway_ipv4_time_exceeded_and_parameter_problem_are_accepted_only_for_valid_errors_quoting_this_lease()
    {
        L3LeaseOptions options = L3LeaseOptions.CreateDefault();
        L3LeaseSnapshot lease = LeaseFor(options, 2);
        L3PolicyTable policy = Policy();
        string leaseText = lease.Ipv4Address.ToString();
        string otherLeaseText = LeaseFor(options, 3).Ipv4Address.ToString();
        string gateway = options.Ipv4Gateway!.ToString();
        byte[] udp = [0x30, 0x39, 0x82, 0x9A, 0x00, 0x1C, 0x00, 0x00];
        byte[] quoted = L3TestPackets.Ipv4(leaseText, L3TestPackets.PublicV4, 17, udp);
        byte[] validTimeExceeded = L3TestPackets.Ipv4IcmpError(gateway, leaseText, 11, 0, quoted);
        Assert.True(AcceptsIcmpError(options, lease, policy, validTimeExceeded));
        Assert.True(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 11, 1, quoted)));
        Assert.True(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 12, 0, quoted)));
        byte[] badChecksum = (byte[])validTimeExceeded.Clone();
        badChecksum[^1] ^= 0x01;
        Assert.False(AcceptsIcmpError(options, lease, policy, badChecksum));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 11, 2, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 12, 1, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 3, 3, quoted, nextHopMtu: 1280)));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 11, 0, L3TestPackets.Ipv4(otherLeaseText, L3TestPackets.PublicV4, 17, udp))));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 11, 0, L3TestPackets.Ipv4(leaseText, otherLeaseText, 17, udp))));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, leaseText, 11, 0, L3TestPackets.Ipv4(leaseText, "1.1.1.1", 17, udp))));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(gateway, otherLeaseText, 11, 0, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpError(otherLeaseText, leaseText, 11, 0, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv4IcmpEcho(gateway, leaseText, 32, reply: true)));
    }

    [Fact]
    public void Gateway_ipv6_icmp_errors_are_accepted_only_for_valid_gateway_packets_quoting_this_lease()
    {
        L3LeaseOptions options = L3LeaseOptions.CreateDefault();
        L3LeaseSnapshot lease = LeaseFor(options, 2);
        L3PolicyTable policy = Policy();
        string leaseText = lease.Ipv6Address.ToString();
        string otherLeaseText = "fd00:10::3";
        string gateway = options.Ipv6Gateway!.ToString();
        byte[] udp = [0x30, 0x39, 0x82, 0x9A, 0x00, 0x1C, 0x00, 0x00];
        byte[] quoted = L3TestPackets.Ipv6(leaseText, L3TestPackets.PublicV6, 17, udp);
        byte[] validPmtu = Ipv6IcmpError(gateway, leaseText, 2, 0, 1280, quoted);
        Assert.True(AcceptsIcmpError(options, lease, policy, validPmtu));
        Assert.True(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 3, 0, 0, quoted)));
        Assert.True(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 3, 1, 0, quoted)));
        Assert.True(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 4, 0, 0, quoted)));
        Assert.True(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 4, 2, 0, quoted)));
        byte[] badChecksum = (byte[])validPmtu.Clone();
        badChecksum[^1] ^= 0x01;
        Assert.False(AcceptsIcmpError(options, lease, policy, badChecksum));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 2, 0, 1279, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 2, 0, 1501, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 2, 1, 1280, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 3, 2, 0, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 4, 3, 0, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 1, 4, 0, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 2, 0, 1280, L3TestPackets.Ipv6(otherLeaseText, L3TestPackets.PublicV6, 17, udp))));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 2, 0, 1280, L3TestPackets.Ipv6(leaseText, otherLeaseText, 17, udp))));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, leaseText, 2, 0, 1280, L3TestPackets.Ipv6(leaseText, "2606:4700:4700::1112", 17, udp))));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(gateway, otherLeaseText, 2, 0, 1280, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, Ipv6IcmpError(otherLeaseText, leaseText, 2, 0, 1280, quoted)));
        Assert.False(AcceptsIcmpError(options, lease, policy, L3TestPackets.Ipv6IcmpEcho(gateway, leaseText, 32, reply: true)));
    }
}
