using System.Collections.Immutable;
using System.Net;
using Lingran.Config;
using Lingran.Exit;

namespace Lingran.ServerHost.Tests;

public sealed class UdpExitAllowlistAuthorizerTests
{
    private static ExitAllowRuleConfig Rule(string cidr, params int[] ports) => new()
    {
        Cidr = cidr,
        Ports = ports.ToImmutableArray(),
    };

    [Fact]
    public async Task Authorizes_only_destinations_inside_configured_prefixes()
    {
        var authorizer = new UdpExitAllowlistAuthorizer([Rule("10.1.1.0/24", 443), Rule("fd00:4700:4700::/48", 53)]);
        Assert.True(authorizer.IsAddressAllowed(IPAddress.Parse("10.1.1.1")));
        Assert.True(authorizer.IsAddressAllowed(IPAddress.Parse("10.1.1.254")));
        Assert.False(authorizer.IsAddressAllowed(IPAddress.Parse("10.1.2.1")));
        Assert.True(authorizer.IsAddressAllowed(IPAddress.Parse("fd00:4700:4700::1111")));
        Assert.False(authorizer.IsAddressAllowed(IPAddress.Parse("fd00:4701::1")));
        Assert.True(await authorizer.AuthorizeAsync(new IcmpExitAuthorizationContext(1, new IcmpExitRequest(IPAddress.Parse("10.1.1.1")))));
        Assert.False(await authorizer.AuthorizeAsync(new IcmpExitAuthorizationContext(2, new IcmpExitRequest(IPAddress.Parse("10.9.9.9")))));
    }

    [Fact]
    public void Empty_allowlist_denies_every_destination()
    {
        var authorizer = new UdpExitAllowlistAuthorizer([]);
        Assert.False(authorizer.IsAddressAllowed(IPAddress.Parse("10.1.1.1")));
    }

    [Theory]
    [InlineData("10.1.1.1")]
    [InlineData("/24")]
    [InlineData("10.1.1.0/0")]
    [InlineData("10.1.1.0/33")]
    [InlineData("not-a-prefix/24")]
    public void Invalid_prefixes_are_rejected(string cidr)
    {
        Assert.Throws<ArgumentException>(() => new UdpExitAllowlistAuthorizer([Rule(cidr, 443)]));
    }
}
