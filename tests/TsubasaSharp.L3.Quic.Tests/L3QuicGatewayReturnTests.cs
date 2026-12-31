using System.Net;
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
    ]);

    private static bool Accepts(L3LeaseOptions options, L3LeaseSnapshot lease, L3PolicyTable policy, byte[] packet)
    {
        Assert.True(L3IpPacket.TryValidate(packet, new L3IpValidationContext(lease.Mtu, lease.FamilyMask), out L3IpPacketInfo info, out L3IpPacketError error), error.ToString());
        return L3QuicGatewayReturn.IsGatewayFragmentationNeeded(packet, info, lease, options, policy);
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
}