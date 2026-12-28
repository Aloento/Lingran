using System.Net;

namespace TsubasaSharp.V1.Entry.Tests;

public class EntrySourceAclTests
{
    [Fact]
    public void Loopback_matches_only_loopback_ranges()
    {
        EntrySourceAcl acl = EntrySourceAcl.Loopback;

        Assert.True(acl.Allows(IPAddress.Loopback));
        Assert.True(acl.Allows(IPAddress.Parse("127.200.1.1")));
        Assert.True(acl.Allows(IPAddress.IPv6Loopback));
        Assert.True(acl.Allows(IPAddress.Parse("::ffff:127.0.0.1")));
        Assert.False(acl.Allows(IPAddress.Parse("192.0.2.10")));
        Assert.False(acl.Allows(IPAddress.Parse("2001:db8::10")));
        Assert.Equal(2, acl.Count);
        Assert.Equal(["127.0.0.0/8", "::1/128"], acl.Networks);
    }

    [Fact]
    public void Create_accepts_canonical_cidr_entries_and_matches_them()
    {
        EntrySourceAcl acl = EntrySourceAcl.Create(" 192.0.2.0/24 ", "2001:db8::/32");

        Assert.True(acl.Allows(IPAddress.Parse("192.0.2.1")));
        Assert.True(acl.Allows(IPAddress.Parse("192.0.2.254")));
        Assert.False(acl.Allows(IPAddress.Parse("198.51.100.1")));
        Assert.True(acl.Allows(IPAddress.Parse("2001:db8:1::1")));
        Assert.False(acl.Allows(IPAddress.Parse("2001:db9::1")));
        Assert.Equal(["192.0.2.0/24", "2001:db8::/32"], acl.Networks);
    }

    [Fact]
    public void Entry_without_prefix_matches_only_that_address()
    {
        EntrySourceAcl acl = EntrySourceAcl.Create("127.0.0.1");

        Assert.True(acl.Allows(IPAddress.Loopback));
        Assert.False(acl.Allows(IPAddress.Parse("127.0.0.2")));
    }

    [Fact]
    public void Empty_allow_list_denies_everything_and_is_never_a_default()
    {
        EntrySourceAcl acl = EntrySourceAcl.Create();

        Assert.Equal(0, acl.Count);
        Assert.False(acl.Allows(IPAddress.Loopback));
    }

    [Fact]
    public void Mapped_ipv4_network_matches_the_reduced_ipv4_source()
    {
        EntrySourceAcl acl = EntrySourceAcl.Create("::ffff:192.0.2.0/120");

        Assert.True(acl.Allows(IPAddress.Parse("192.0.2.42")));
        Assert.True(acl.Allows(IPAddress.Parse("::ffff:192.0.2.42")));
        Assert.False(acl.Allows(IPAddress.Parse("198.51.100.42")));
    }

    [Theory]
    [InlineData("192.0.2.1/24")]
    [InlineData("192.0.2.0/24", "192.0.2.0/24")]
    [InlineData("not-an-address/24")]
    [InlineData("192.0.2.0/33")]
    [InlineData("2001:db8::/129")]
    [InlineData("192.0.2.010/24")]
    [InlineData("2001:db8::1/64")]
    [InlineData("::ffff:192.0.2.0/80")]
    [InlineData("")]
    public void Malformed_or_duplicate_entries_are_rejected(params string[] entries)
    {
        Assert.ThrowsAny<ArgumentException>(() => EntrySourceAcl.Create(entries));
    }

    [Fact]
    public void IsLoopback_normalizes_mapped_ipv6()
    {
        Assert.True(EntrySourceAcl.IsLoopback(IPAddress.Parse("::ffff:127.0.0.1")));
        Assert.False(EntrySourceAcl.IsLoopback(IPAddress.Parse("192.0.2.1")));
    }
}
