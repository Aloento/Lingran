using System.Net;

namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

public sealed class NetworkAddressPolicyTests
{
    public static TheoryData<IPAddress, string> RejectedAddresses { get; } = new()
    {
        { HostProbeTestData.V4(0, 0, 0, 0), "unspecified" },
        { HostProbeTestData.V4(0, 1, 2, 3), "this-network" },
        { HostProbeTestData.V4(127, 0, 0, 1), "loopback" },
        { HostProbeTestData.V4(10, 1, 2, 3), "private" },
        { HostProbeTestData.V4(172, 16, 1, 1), "private" },
        { HostProbeTestData.V4(192, 168, 1, 1), "private" },
        { HostProbeTestData.V4(169, 254, 169, 254), "link-local" },
        { HostProbeTestData.V4(100, 64, 0, 1), "cgnat" },
        { HostProbeTestData.V4(192, 0, 0, 1), "ietf-special" },
        { HostProbeTestData.V4(192, 0, 2, 1), "documentation" },
        { HostProbeTestData.V4(198, 51, 100, 7), "documentation" },
        { HostProbeTestData.V4(203, 0, 113, 9), "documentation" },
        { HostProbeTestData.V4(198, 18, 0, 1), "benchmarking" },
        { HostProbeTestData.V4(192, 88, 99, 1), "reserved" },
        { HostProbeTestData.V4(224, 0, 0, 1), "multicast" },
        { HostProbeTestData.V4(240, 0, 0, 1), "reserved" },
        { HostProbeTestData.V6(0x00), "unspecified" },
        { HostProbeTestData.V6(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1), "loopback" },
        { HostProbeTestData.V6(0xFD, 0x12, 0x34, 0x56), "private" },
        { HostProbeTestData.V6(0xFE, 0x80), "link-local" },
        { HostProbeTestData.V6(0xFE, 0xC0), "site-local" },
        { HostProbeTestData.V6(0xFF, 0x02), "multicast" },
        { HostProbeTestData.V6(0x20, 0x01, 0x0D, 0xB8), "documentation" },
        { HostProbeTestData.V6(0x20, 0x02), "6to4" },
        { HostProbeTestData.V6(0x20, 0x01, 0x00, 0x01), "ietf-special" },
        { HostProbeTestData.V6(0x3F, 0xFF, 0x0F, 0xFF), "documentation" },
        { HostProbeTestData.V6(0x40), "reserved" },
        { HostProbeTestData.V4(1, 1, 1, 1).MapToIPv6(), "ipv4-mapped" },
    };

    [Theory]
    [MemberData(nameof(RejectedAddresses))]
    public void NonPublicAddress_IsRejectedWithStableCategory(IPAddress address, string expectedCategory)
    {
        var allowed = NetworkAddressPolicy.TryClassifyPublicUnicast(address, out var rejection);

        Assert.False(allowed);
        Assert.Equal(expectedCategory, rejection);
    }

    [Fact]
    public void PublicUnicastAddresses_AreAllowed()
    {
        var addresses = new[]
        {
            HostProbeTestData.V4(1, 1, 1, 1),
            HostProbeTestData.V4(8, 8, 8, 8),
            HostProbeTestData.V6(0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11),
            HostProbeTestData.V6(0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88),
        };
        foreach (var address in addresses)
        {
            Assert.True(NetworkAddressPolicy.TryClassifyPublicUnicast(address, out var rejection));
            Assert.Equal("public-unicast", rejection);
        }
    }

    [Fact]
    public void ScopedIpv6_IsRejectedEvenWhenTheAddressIsLoopback()
    {
        var scopedLoopback = new IPAddress(IPAddress.IPv6Loopback.GetAddressBytes(), 1);

        Assert.False(NetworkAddressPolicy.IsLoopback(scopedLoopback));
        Assert.False(NetworkAddressPolicy.TryClassifyPublicUnicast(scopedLoopback, out var rejection));
        Assert.Equal("scoped", rejection);
    }

    [Fact]
    public void Loopback_IsOnlyIpv4Rfc1918RangeAndUnscopedNativeIpv6Loopback()
    {
        Assert.True(NetworkAddressPolicy.IsLoopback(HostProbeTestData.V4(127, 0, 0, 1)));
        Assert.True(NetworkAddressPolicy.IsLoopback(HostProbeTestData.V4(127, 200, 3, 4)));
        Assert.True(NetworkAddressPolicy.IsLoopback(IPAddress.IPv6Loopback));
        Assert.False(NetworkAddressPolicy.IsLoopback(HostProbeTestData.V4(10, 0, 0, 1)));
        Assert.False(NetworkAddressPolicy.IsLoopback(HostProbeTestData.V4(0, 0, 0, 0)));
        Assert.False(NetworkAddressPolicy.IsLoopback(HostProbeTestData.V4(1, 1, 1, 1).MapToIPv6()));
    }
}
