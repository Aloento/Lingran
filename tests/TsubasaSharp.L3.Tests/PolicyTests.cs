using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3.Tests;

public sealed class PolicyTests
{
    private static L3IpPrefix Prefix(string cidr)
    {
        int slash = cidr.IndexOf('/');
        return new L3IpPrefix(IPAddress.Parse(cidr[..slash]), int.Parse(cidr[(slash + 1)..], System.Globalization.CultureInfo.InvariantCulture));
    }

    private static L3PolicyRule Rule(string cidr, L3TransportProtocols protocols, L3PortRange? ports = null)
    {
        return new L3PolicyRule(Prefix(cidr), protocols, ports);
    }

    [Fact]
    public void Special_destination_classification_matches_boundaries()
    {
        (string Address, L3SpecialAddressKind Kind)[] cases =
        [
            ("0.0.0.0", L3SpecialAddressKind.ThisNetwork),
            ("0.255.255.255", L3SpecialAddressKind.ThisNetwork),
            ("1.0.0.0", L3SpecialAddressKind.None),
            ("8.8.8.8", L3SpecialAddressKind.None),
            ("9.255.255.255", L3SpecialAddressKind.None),
            ("10.0.0.0", L3SpecialAddressKind.Private),
            ("10.255.255.255", L3SpecialAddressKind.Private),
            ("11.0.0.0", L3SpecialAddressKind.None),
            ("100.63.255.255", L3SpecialAddressKind.None),
            ("100.64.0.0", L3SpecialAddressKind.SharedAddressSpace),
            ("100.127.255.255", L3SpecialAddressKind.SharedAddressSpace),
            ("100.128.0.0", L3SpecialAddressKind.None),
            ("126.255.255.255", L3SpecialAddressKind.None),
            ("127.0.0.0", L3SpecialAddressKind.Loopback),
            ("127.255.255.255", L3SpecialAddressKind.Loopback),
            ("128.0.0.0", L3SpecialAddressKind.None),
            ("169.253.255.255", L3SpecialAddressKind.None),
            ("169.254.0.0", L3SpecialAddressKind.LinkLocal),
            ("169.254.169.254", L3SpecialAddressKind.LinkLocal),
            ("169.255.0.0", L3SpecialAddressKind.None),
            ("172.15.255.255", L3SpecialAddressKind.None),
            ("172.16.0.0", L3SpecialAddressKind.Private),
            ("172.31.255.255", L3SpecialAddressKind.Private),
            ("172.32.0.0", L3SpecialAddressKind.None),
            ("192.0.0.0", L3SpecialAddressKind.IetfProtocolAssignment),
            ("192.0.0.255", L3SpecialAddressKind.IetfProtocolAssignment),
            ("192.0.1.0", L3SpecialAddressKind.None),
            ("192.0.2.1", L3SpecialAddressKind.Documentation),
            ("192.0.3.0", L3SpecialAddressKind.None),
            ("192.31.196.1", L3SpecialAddressKind.IetfProtocolAssignment),
            ("192.31.195.255", L3SpecialAddressKind.None),
            ("192.52.193.1", L3SpecialAddressKind.IetfProtocolAssignment),
            ("192.88.99.1", L3SpecialAddressKind.Deprecated),
            ("192.168.0.0", L3SpecialAddressKind.Private),
            ("192.168.255.255", L3SpecialAddressKind.Private),
            ("192.167.255.255", L3SpecialAddressKind.None),
            ("192.175.48.1", L3SpecialAddressKind.IetfProtocolAssignment),
            ("198.17.255.255", L3SpecialAddressKind.None),
            ("198.18.0.0", L3SpecialAddressKind.Benchmarking),
            ("198.19.255.255", L3SpecialAddressKind.Benchmarking),
            ("198.20.0.0", L3SpecialAddressKind.None),
            ("198.51.100.1", L3SpecialAddressKind.Documentation),
            ("198.51.101.0", L3SpecialAddressKind.None),
            ("203.0.113.1", L3SpecialAddressKind.Documentation),
            ("203.0.114.0", L3SpecialAddressKind.None),
            ("223.255.255.255", L3SpecialAddressKind.None),
            ("224.0.0.0", L3SpecialAddressKind.Multicast),
            ("239.255.255.255", L3SpecialAddressKind.Multicast),
            ("240.0.0.0", L3SpecialAddressKind.Reserved),
            ("254.255.255.255", L3SpecialAddressKind.Reserved),
            ("255.255.255.254", L3SpecialAddressKind.Reserved),
            ("255.255.255.255", L3SpecialAddressKind.Broadcast),
            ("::", L3SpecialAddressKind.Unspecified),
            ("::1", L3SpecialAddressKind.Loopback),
            ("::2", L3SpecialAddressKind.Deprecated),
            ("::ffff:8.8.8.8", L3SpecialAddressKind.Translation),
            ("64:ff9b::1", L3SpecialAddressKind.Translation),
            ("64:ff9b:1::1", L3SpecialAddressKind.Translation),
            ("64:ff9b:2::1", L3SpecialAddressKind.None),
            ("100::1", L3SpecialAddressKind.DiscardOnly),
            ("100:0:0:1::1", L3SpecialAddressKind.None),
            ("2001::1", L3SpecialAddressKind.IetfProtocolAssignment),
            ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", L3SpecialAddressKind.IetfProtocolAssignment),
            ("2001:200::1", L3SpecialAddressKind.None),
            ("2001:db8::1", L3SpecialAddressKind.Documentation),
            ("2001:db9::1", L3SpecialAddressKind.None),
            ("2002::1", L3SpecialAddressKind.Deprecated),
            ("2620:4f:8000::1", L3SpecialAddressKind.IetfProtocolAssignment),
            ("2620:4f:8000:ffff:ffff:ffff:ffff:ffff", L3SpecialAddressKind.IetfProtocolAssignment),
            ("2620:4f:8001::1", L3SpecialAddressKind.None),
            ("3fff::1", L3SpecialAddressKind.Documentation),
            ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", L3SpecialAddressKind.Documentation),
            ("3fff:1000::1", L3SpecialAddressKind.None),
            ("5f00::1", L3SpecialAddressKind.Reserved),
            ("5f01::1", L3SpecialAddressKind.None),
            ("fc00::1", L3SpecialAddressKind.Private),
            ("fd12::1", L3SpecialAddressKind.Private),
            ("fe7f::1", L3SpecialAddressKind.None),
            ("fe80::1", L3SpecialAddressKind.LinkLocal),
            ("febf::1", L3SpecialAddressKind.LinkLocal),
            ("fec0::1", L3SpecialAddressKind.SiteLocal),
            ("ff02::1", L3SpecialAddressKind.Multicast),
            ("ff00::", L3SpecialAddressKind.Multicast),
            ("2001:4860:4860::8888", L3SpecialAddressKind.None),
            ("2606:4700:4700::1111", L3SpecialAddressKind.None),
        ];

        foreach ((string address, L3SpecialAddressKind kind) in cases)
        {
            IPAddress parsed = IPAddress.Parse(address);
            L3SpecialAddressKind actual = L3SpecialAddresses.Classify(parsed);
            Assert.True(kind == actual, address + ": expected " + kind + " got " + actual);
            Assert.Equal(kind != L3SpecialAddressKind.None, L3SpecialAddresses.IsSpecial(parsed));
        }
    }

    [Fact]
    public void Prefixes_validate_canonical_form_and_containment()
    {
        L3IpPrefix v4 = Prefix("100.64.10.0/24");
        Assert.True(v4.Contains(IPAddress.Parse("100.64.10.0")));
        Assert.True(v4.Contains(IPAddress.Parse("100.64.10.255")));
        Assert.False(v4.Contains(IPAddress.Parse("100.64.11.0")));
        Assert.False(v4.Contains(IPAddress.Parse("fd00::1")));
        Assert.True(v4.Contains(Prefix("100.64.10.128/25")));
        Assert.False(v4.Contains(Prefix("100.64.0.0/16")));
        Assert.False(v4.Contains(Prefix("100.65.0.0/16")));
        Assert.Equal("100.64.10.0/24", v4.ToString());
        Assert.Equal(v4, Prefix("100.64.10.0/24"));
        Assert.Equal(v4.GetHashCode(), Prefix("100.64.10.0/24").GetHashCode());
        Assert.NotEqual(v4, Prefix("100.64.10.0/25"));

        L3IpPrefix v6 = Prefix("fd00:10::/64");
        Assert.True(v6.Contains(IPAddress.Parse("fd00:10::2")));
        Assert.True(v6.Contains(IPAddress.Parse("fd00:10::ffff:ffff:ffff:ffff")));
        Assert.False(v6.Contains(IPAddress.Parse("fd00:11::1")));
        Assert.True(v6.Contains(Prefix("fd00:10:0:0:1::/96")));
        Assert.False(v6.Contains(Prefix("fd00:10:0:1::/64")));
        Assert.False(v6.Contains(Prefix("fd00:10::/48")));
        Assert.False(v6.Contains(IPAddress.Parse("100.64.10.2")));
        Assert.Equal("fd00:10::/64", v6.ToString());

        Assert.True(Prefix("0.0.0.0/0").Contains(IPAddress.Parse("8.8.8.8")));
        Assert.False(Prefix("0.0.0.0/0").Contains(IPAddress.Parse("2606:4700:4700::1111")));
        Assert.True(Prefix("::/0").Contains(IPAddress.Parse("2606:4700:4700::1111")));
        Assert.False(Prefix("::/0").Contains(IPAddress.Parse("8.8.8.8")));
        Assert.True(Prefix("1.2.3.4/32").Contains(IPAddress.Parse("1.2.3.4")));

        Assert.Throws<ArgumentException>(() => Prefix("100.64.10.1/24"));
        Assert.Throws<ArgumentException>(() => Prefix("fd00:10::1/64"));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3IpPrefix(IPAddress.Parse("10.0.0.0"), -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3IpPrefix(IPAddress.Parse("10.0.0.0"), 33));
        Assert.Throws<ArgumentOutOfRangeException>(() => new L3IpPrefix(IPAddress.Parse("fd00::"), 129));
        Assert.Throws<ArgumentNullException>(() => new L3IpPrefix(null!, 24));
    }

    [Fact]
    public void Policy_table_allows_only_public_destinations_matching_a_rule()
    {
        L3PolicyTable table = L3PolicyTable.Create(
        [
            Rule("0.0.0.0/0", L3TransportProtocols.Tcp, L3PortRange.Any),
            Rule("0.0.0.0/0", L3TransportProtocols.Icmp),
            Rule("::/0", L3TransportProtocols.Udp, L3PortRange.Any),
        ]);
        Assert.Equal(3, table.Rules.Count);
        Assert.Equal(L3PolicyVerdict.Allowed, table.EvaluateDestination(IPAddress.Parse("8.8.8.8")));
        Assert.Equal(L3PolicyVerdict.Allowed, table.EvaluateDestination(IPAddress.Parse("1.1.1.1")));
        Assert.Equal(L3PolicyVerdict.Allowed, table.EvaluateDestination(IPAddress.Parse("2606:4700:4700::1111")));
        Assert.Equal(L3PolicyVerdict.Allowed, table.EvaluateDestination(IPAddress.Parse("2001:4860:4860::8888")));
        Assert.True(table.IsAllowedDestination(IPAddress.Parse("8.8.8.8")));

        string[] specialDestinations =
        [
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1",
            "192.0.2.1", "192.168.1.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "::", "::1", "::ffff:8.8.8.8", "fc00::1", "fd00::1", "fe80::1", "2001:db8::1", "2002::1", "ff02::1",
        ];
        foreach (string destination in specialDestinations)
        {
            Assert.True(table.EvaluateDestination(IPAddress.Parse(destination)) == L3PolicyVerdict.DeniedSpecial, destination);
            Assert.False(table.IsAllowedDestination(IPAddress.Parse(destination)));
        }

        L3PolicyTable empty = L3PolicyTable.Create([]);
        Assert.Equal(L3PolicyVerdict.DeniedNoRule, empty.EvaluateDestination(IPAddress.Parse("8.8.8.8")));
        Assert.Equal(L3PolicyVerdict.DeniedNoRule, empty.EvaluateDestination(IPAddress.Parse("2606:4700:4700::1111")));
        Assert.Equal(L3PolicyVerdict.DeniedSpecial, empty.EvaluateDestination(IPAddress.Parse("10.0.0.1")));

        L3PolicyTable v4Only = L3PolicyTable.Create([Rule("8.8.8.0/24", L3TransportProtocols.Icmp)]);
        Assert.Equal(L3PolicyVerdict.Allowed, v4Only.EvaluateDestination(IPAddress.Parse("8.8.8.8")));
        Assert.Equal(L3PolicyVerdict.DeniedNoRule, v4Only.EvaluateDestination(IPAddress.Parse("8.8.4.4")));
        Assert.Equal(L3PolicyVerdict.DeniedNoRule, v4Only.EvaluateDestination(IPAddress.Parse("2606:4700:4700::1111")));
        Assert.Equal(L3PolicyVerdict.DeniedSpecial, v4Only.EvaluateDestination(IPAddress.Parse("192.168.1.1")));

        // Destination-only by design: protocol and port constraints are kernel-filter intent, not parsed here.
        L3PolicyTable tcp443 = L3PolicyTable.Create([Rule("8.8.8.0/24", L3TransportProtocols.Tcp, new L3PortRange(443, 443))]);
        Assert.True(tcp443.IsAllowedDestination(IPAddress.Parse("8.8.8.8")));
        Assert.Throws<ArgumentNullException>(() => tcp443.EvaluateDestination(null!));
    }

    [Fact]
    public void Policy_creation_rejects_invalid_rule_shapes_and_special_only_prefixes()
    {
        L3PolicyRule valid = Rule("8.8.8.0/24", L3TransportProtocols.Icmp);
        Assert.Throws<ArgumentNullException>(() => L3PolicyTable.Create(null!));
        Assert.ThrowsAny<ArgumentException>(() => L3PolicyTable.Create([null!]));
        Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([.. Enumerable.Repeat(valid, 257)]));
        Assert.Equal(256, L3PolicyTable.Create([.. Enumerable.Repeat(valid, 256)]).Rules.Count);

        L3PolicyRule[] invalidShapes =
        [
            Rule("8.8.8.0/24", L3TransportProtocols.None),
            Rule("8.8.8.0/24", (L3TransportProtocols)0x10),
            Rule("8.8.8.0/24", (L3TransportProtocols)0xFF),
            Rule("8.8.8.0/24", L3TransportProtocols.Tcp),
            Rule("8.8.8.0/24", L3TransportProtocols.Udp),
            Rule("8.8.8.0/24", L3TransportProtocols.Tcp | L3TransportProtocols.Icmp),
            Rule("8.8.8.0/24", L3TransportProtocols.Icmp, L3PortRange.Any),
            Rule("8.8.8.0/24", L3TransportProtocols.Icmpv6, new L3PortRange(1, 2)),
            Rule("8.8.8.0/24", L3TransportProtocols.Icmpv6),
            Rule("2606:4700:4700::1111/128", L3TransportProtocols.Icmp),
            Rule("8.8.8.0/24", L3TransportProtocols.Tcp, new L3PortRange(443, 80)),
        ];
        foreach (L3PolicyRule rule in invalidShapes)
        {
            Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([rule]));
        }

        L3PolicyRule[] validShapes =
        [
            Rule("8.8.8.0/24", L3TransportProtocols.Tcp, L3PortRange.Any),
            Rule("8.8.8.0/24", L3TransportProtocols.Tcp | L3TransportProtocols.Udp, new L3PortRange(53, 53)),
            Rule("8.8.8.0/24", L3TransportProtocols.Tcp | L3TransportProtocols.Icmp, L3PortRange.Any),
            Rule("2606:4700:4700::1111/128", L3TransportProtocols.Icmpv6),
        ];
        Assert.Equal(validShapes.Length, L3PolicyTable.Create(validShapes).Rules.Count);

        string[] specialOnly =
        [
            "0.0.0.0/8", "10.0.0.0/8", "10.1.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.169.254/32",
            "172.16.0.0/12", "192.0.2.0/24", "192.168.1.0/24", "198.18.0.0/15", "224.0.0.0/4",
            "240.0.0.0/4", "255.255.255.255/32",
            "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001::/23",
            "2001:db8::/32", "2002::/16", "fc00::/7", "fd00::/8", "fe80::/10", "ff00::/8",
            "fe80::/9", "2620:4f:8000::/48",
        ];
        foreach (string cidr in specialOnly)
        {
            L3PolicyRule rule = Rule(cidr, cidr.Contains(':') ? L3TransportProtocols.Icmpv6 : L3TransportProtocols.Icmp);
            Assert.Throws<ArgumentException>(() => L3PolicyTable.Create([rule]));
        }

        L3PolicyRule[] partiallySpecialButAllowed =
        [
            Rule("0.0.0.0/0", L3TransportProtocols.Icmp),
            Rule("::/0", L3TransportProtocols.Icmpv6),
            Rule("8.0.0.0/6", L3TransportProtocols.Icmp),
            Rule("192.0.0.0/23", L3TransportProtocols.Icmp),
            Rule("fe00::/8", L3TransportProtocols.Icmpv6),
        ];
        foreach (L3PolicyRule rule in partiallySpecialButAllowed)
        {
            Assert.Single(L3PolicyTable.Create([rule]).Rules);
        }
    }

    [Fact]
    public void Port_ranges_validate_and_contain()
    {
        L3PortRange any = L3PortRange.Any;
        Assert.True(any.IsAny);
        Assert.True(any.Contains(0));
        Assert.True(any.Contains(65535));
        L3PortRange https = new(443, 443);
        Assert.False(https.IsAny);
        Assert.True(https.Contains(443));
        Assert.False(https.Contains(442));
        Assert.False(https.Contains(444));
        L3PortRange dns = new(53, 53);
        Assert.True(dns.Contains(53));
    }
}
