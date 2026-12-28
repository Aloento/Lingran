using System.Numerics;
// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Synthetic classifier and routing-plan fixture addresses only; no routing, probing or deployed endpoints"
using TsubasaSharp.V1.SplitTun.Addressing;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class AddressingTests
{
    private static IpPrefix P(string value) => IpPrefix.Parse(value);

    [Fact]
    public void Prefix_parse_canonicalizes_host_bits_and_checks_exact_v4_boundaries()
    {
        IpPrefix prefix = P("192.0.2.77/24");

        Assert.Equal("192.0.2.0/24", prefix.ToString());
        Assert.Equal(new BigInteger(256), IpPrefixMath.Count(prefix));
        Assert.True(prefix.Contains(System.Net.IPAddress.Parse("192.0.2.0")));
        Assert.True(prefix.Contains(System.Net.IPAddress.Parse("192.0.2.255")));
        Assert.False(prefix.Contains(System.Net.IPAddress.Parse("192.0.1.255")));
        Assert.False(prefix.Contains(System.Net.IPAddress.Parse("192.0.3.0")));
        Assert.False(prefix.Contains(System.Net.IPAddress.Parse("2001:db8::1")));
        Assert.True(P("192.0.2.0/31").Contains(System.Net.IPAddress.Parse("192.0.2.1")));
        Assert.False(P("192.0.2.0/31").Contains(System.Net.IPAddress.Parse("192.0.2.2")));
        Assert.Equal("192.0.2.7/32", P("192.0.2.7/32").ToString());
        Assert.False(P("192.0.2.7/32").Contains(System.Net.IPAddress.Parse("192.0.2.6")));
    }

    [Fact]
    public void Prefix_parse_canonicalizes_host_bits_and_checks_exact_v6_boundaries()
    {
        IpPrefix prefix = P("2001:db8:abcd:12ff::1/52");

        Assert.Equal("2001:db8:abcd:1000::/52", prefix.ToString());
        Assert.True(prefix.Contains(System.Net.IPAddress.Parse("2001:db8:abcd:1000::")));
        Assert.True(prefix.Contains(System.Net.IPAddress.Parse("2001:db8:abcd:1fff:ffff:ffff:ffff:ffff")));
        Assert.False(prefix.Contains(System.Net.IPAddress.Parse("2001:db8:abcd:0fff:ffff:ffff:ffff:ffff")));
        Assert.False(prefix.Contains(System.Net.IPAddress.Parse("2001:db8:abcd:2000::")));
        Assert.True(P("::/0").Contains(System.Net.IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        Assert.True(P("::1/128").Contains(System.Net.IPAddress.IPv6Loopback));
        Assert.False(P("::1/128").Contains(System.Net.IPAddress.IPv6Any));
        Assert.False(P("::/0").Contains(System.Net.IPAddress.Parse("203.0.113.1")));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("192.0.2.1")]
    [InlineData("192.0.2.1/-1")]
    [InlineData("192.0.2.1/33")]
    [InlineData("2001:db8::1/129")]
    [InlineData("2001:db8::1/")]
    [InlineData("192.0.2.1/24/1")]
    [InlineData("fe80::1%3/64")]
    [InlineData("not-an-address/24")]
    public void Malformed_prefix_text_is_rejected(string? text)
    {
        Assert.False(IpPrefix.TryParse(text, out IpPrefix parsed));
        Assert.Null(parsed.Network);
        if (text is not null)
        {
            Assert.Throws<FormatException>(() => IpPrefix.Parse(text));
        }
    }

    [Theory]
    [InlineData(" 192.0.2.9/24 ")]
    [InlineData("192.0.2.9 / 24")]
    public void Prefix_parse_trims_surrounding_text(string text)
    {
        Assert.True(IpPrefix.TryParse(text, out IpPrefix parsed));
        Assert.Equal("192.0.2.0/24", parsed.ToString());
    }

    [Fact]
    public void Prefix_create_rejects_out_of_range_lengths()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => IpPrefix.Create(System.Net.IPAddress.Any, -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => IpPrefix.Create(System.Net.IPAddress.Any, 33));
        Assert.Throws<ArgumentOutOfRangeException>(() => IpPrefix.Create(System.Net.IPAddress.IPv6Any, 129));
        Assert.Throws<ArgumentNullException>(() => IpPrefix.Create(null!, 0));
    }

    [Fact]
    public void IPv4_mapped_addresses_normalize_across_prefixes_and_interfaces()
    {
        var mapped = System.Net.IPAddress.Parse("::ffff:203.0.113.9");
        var plain = System.Net.IPAddress.Parse("203.0.113.9");

        Assert.True(IpAddressNormalizer.IsIPv4Mapped(mapped));
        Assert.False(IpAddressNormalizer.IsIPv4Mapped(plain));
        Assert.Equal(plain, IpAddressNormalizer.Normalize(mapped));
        Assert.True(IpAddressNormalizer.AreSame(mapped, plain));
        Assert.Equal(IpAddressNormalizer.Key(plain), IpAddressNormalizer.Key(mapped));

        IpPrefix mappedPrefix = P("::ffff:203.0.113.77/120");
        Assert.True(mappedPrefix.IsIPv4);
        Assert.Equal("203.0.113.0/24", mappedPrefix.ToString());
        Assert.True(mappedPrefix.Contains(mapped));
        Assert.True(mappedPrefix.Contains(plain));
        Assert.Equal("0.0.0.0/0", P("::ffff:0:0/96").ToString());
        Assert.False(P("2001:db8::/32").Contains(mapped));
        Assert.False(P("192.0.2.0/24").Contains(mapped));

        var iface = new TsubasaSharp.V1.SplitTun.Protection.LocalInterface(System.Net.IPAddress.Parse("::ffff:192.0.2.10"), 120);
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, iface.Address.AddressFamily);
        Assert.Equal(24, iface.PrefixLength);
        Assert.Equal("192.0.2.255", iface.GetSubnetBroadcast()?.ToString());
    }

    [Fact]
    public void Prefix_relationship_checks_cover_adjacency_and_families()
    {
        IpPrefix parent = P("10.0.0.0/8");
        IpPrefix child = P("10.1.0.0/16");

        Assert.Equal("10.0.0.0/8", P("10.255.255.255/8").ToString());
        Assert.True(parent.IsSupersetOf(child));
        Assert.True(child.IsSubnetOf(parent));
        Assert.True(parent.Overlaps(child));
        Assert.False(child.IsSupersetOf(parent));
        Assert.False(parent.Overlaps(P("11.0.0.0/8")));
        Assert.False(parent.Overlaps(P("192.168.0.0/16")));
        Assert.False(parent.Overlaps(P("::/0")));
        Assert.False(P("10.0.0.0/24").Overlaps(P("10.0.1.0/24")));
        Assert.False(default(IpPrefix).IsSupersetOf(parent));
        Assert.False(parent.IsSupersetOf(default));
    }

    [Fact]
    public void Prefix_math_coalesces_adjacent_and_protected_sibling_prefixes()
    {
        IpPrefix[] inputs =
        [
            P("8000::/1"),
            P("10.0.1.0/24"),
            P("::/1"),
            P("10.0.0.0/24"),
            P("10.0.0.0/25"),
            P("172.16.0.0/12"),
        ];

        Assert.Equal(
            new[] { "10.0.0.0/23", "172.16.0.0/12", "::/0" },
            IpPrefixMath.Coalesce(inputs).Select(prefix => prefix.ToString()).ToArray());
        Assert.Equal(
            new[] { "0.0.0.0/0" },
            IpPrefixMath.Coalesce([P("128.0.0.0/1"), P("0.0.0.0/1")]).Select(prefix => prefix.ToString()).ToArray());
        Assert.Empty(IpPrefixMath.Coalesce([]));
        Assert.Throws<ArgumentException>(() => IpPrefixMath.Coalesce([default]));
    }

    [Fact]
    public void Prefix_math_counts_full_ranges_without_double_counting()
    {
        BigInteger ipv4 = BigInteger.One << 32;
        BigInteger ipv6 = BigInteger.One << 128;

        Assert.Equal(ipv4, IpPrefixMath.Count(IpPrefix.IPv4All));
        Assert.Equal(ipv6, IpPrefixMath.Count(IpPrefix.IPv6All));
        Assert.Equal(new BigInteger(1), IpPrefixMath.Count(P("192.0.2.1/32")));
        Assert.Equal(BigInteger.One << 24, IpPrefixMath.CountUnion([P("10.0.0.0/8"), P("10.1.0.0/16")]));
        Assert.Equal(ipv4 + ipv6, IpPrefixMath.CountUnion([IpPrefix.IPv4All, IpPrefix.IPv6All]));
        Assert.Equal(BigInteger.Zero, IpPrefixMath.CountUnion([]));
    }

    [Fact]
    public void Prefix_math_intersect_keeps_only_real_overlap()
    {
        string[] actual = IpPrefixMath.Intersect(
            [P("10.0.0.0/8"), P("192.168.0.0/16")],
            [P("10.1.0.0/16"), P("10.2.3.0/24"), P("10.1.128.0/17"), P("172.16.0.0/12")])
            .Select(prefix => prefix.ToString()).ToArray();

        Assert.Equal(new[] { "10.1.0.0/16", "10.2.3.0/24" }, actual);
        Assert.Empty(IpPrefixMath.Intersect([P("10.0.0.0/8")], [P("::/0")]));
        Assert.Equal(new[] { "::/0" }, IpPrefixMath.Intersect([P("::/0")], [P("::/1"), P("8000::/1")]).Select(x => x.ToString()).ToArray());
    }

    [Fact]
    public void Prefix_math_subtract_is_exact_at_v4_host_and_subnet_boundaries()
    {
        IpPrefix subnet = P("192.0.2.0/24");
        IpPrefix[] excluded = [P("192.0.2.0/32"), P("192.0.2.255/32")];
        var remainder = IpPrefixMath.Subtract([subnet], excluded);

        Assert.Equal(new BigInteger(254), IpPrefixMath.CountUnion(remainder));
        Assert.Equal(new BigInteger(254), IpPrefixMath.CountUnion(remainder));
        Assert.True(IpPrefixMath.Coalesce([.. remainder, .. excluded]).SequenceEqual([subnet]));
        Assert.Empty(IpPrefixMath.Intersect(remainder, excluded));
        Assert.False(remainder.Any(prefix => prefix.Contains(System.Net.IPAddress.Parse("192.0.2.0"))));
        Assert.False(remainder.Any(prefix => prefix.Contains(System.Net.IPAddress.Parse("192.0.2.255"))));
        Assert.True(remainder.Any(prefix => prefix.Contains(System.Net.IPAddress.Parse("192.0.2.1"))));
        Assert.True(remainder.Any(prefix => prefix.Contains(System.Net.IPAddress.Parse("192.0.2.254"))));
    }

    [Fact]
    public void Prefix_math_subtract_reproduces_parent_when_exclusions_are_added_back()
    {
        IpPrefix parent = P("10.0.0.0/8");
        IpPrefix[] exclusions = [P("10.1.0.0/16"), P("10.2.3.0/24")];
        var remainder = IpPrefixMath.Subtract([parent], exclusions);

        Assert.NotEmpty(remainder);
        Assert.Equal(new BigInteger(16_777_216 - 65_536 - 256), IpPrefixMath.CountUnion(remainder));
        Assert.Empty(IpPrefixMath.Intersect(remainder, exclusions));
        Assert.Equal(new[] { "10.0.0.0/8" }, IpPrefixMath.Coalesce([.. remainder, .. exclusions]).Select(x => x.ToString()).ToArray());
    }

    [Fact]
    public void Prefix_math_subtract_handles_defaults_and_complete_removal()
    {
        Assert.Equal(new[] { "128.0.0.0/1" }, IpPrefixMath.Subtract([P("0.0.0.0/0")], [P("0.0.0.0/1")]).Select(x => x.ToString()).ToArray());
        Assert.Equal(new[] { "8000::/1" }, IpPrefixMath.Subtract([P("::/0")], [P("::/1")]).Select(x => x.ToString()).ToArray());
        Assert.Equal(new[] { "128.0.0.0/1" }, IpPrefixMath.Subtract([P("0.0.0.0/0")], [P("::/0"), P("0.0.0.0/1")]).Select(x => x.ToString()).ToArray());
        Assert.Empty(IpPrefixMath.Subtract([P("10.0.0.0/8")], [P("10.0.0.0/8")]));
        Assert.Empty(IpPrefixMath.Subtract([P("10.0.0.0/8")], [P("0.0.0.0/0")]));
        Assert.Empty(IpPrefixMath.Subtract([P("::/0")], [P("::/0")]));
        Assert.Equal(new[] { "::/0" }, IpPrefixMath.Subtract([P("::/0")], [P("0.0.0.0/0")]).Select(x => x.ToString()).ToArray());
        Assert.Throws<ArgumentException>(() => IpPrefixMath.Subtract([default], []));
    }

    [Fact]
    public void Domain_normalization_is_case_and_trailing_dot_insensitive_with_validation()
    {
        Assert.Equal("example.com", DomainName.Normalize("  Example.COM. "));
        Assert.Equal("api.example.com", DomainName.Normalize("api.example.com"));
        Assert.Equal("xn--bcher-kva.example", DomainName.Normalize("XN--BCHER-KVA.example."));

        Assert.Throws<ArgumentNullException>(() => DomainName.Normalize(null!));
        Assert.Throws<ArgumentException>(() => DomainName.Normalize(""));
        Assert.Throws<ArgumentException>(() => DomainName.Normalize("   "));
        Assert.Throws<ArgumentException>(() => DomainName.Normalize("."));
        Assert.Throws<ArgumentException>(() => DomainName.Normalize("a..b"));
        Assert.Throws<ArgumentException>(() => DomainName.Normalize("bad name.example"));
        Assert.Throws<ArgumentException>(() => DomainName.Normalize("bad/path.example"));
        Assert.Throws<ArgumentException>(() => DomainName.Normalize(new string('a', 64) + ".example"));
    }
}
