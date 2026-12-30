using System.Net;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.iOS.Core;
using Xunit;

namespace TsubasaSharp.Mobile.iOS.Tests;

public sealed class IosTunnelPlanTests
{
    private static L3LeaseSnapshot Lease(
        byte familyMask = L3AddressFamilies.All,
        ushort mtu = 1400,
        string ipv4 = "192.0.2.10",
        string ipv6 = "2001:db8::10") =>
        new(7, L3LeaseState.Reserved, familyMask, mtu, 60, IPAddress.Parse(ipv4), IPAddress.Parse(ipv6), TimeSpan.Zero, TimeSpan.FromSeconds(10));

    [Fact]
    public void Create_DualStackLease_UsesOfferedAddressesMtuDefaultRoutesAndFailClosedDns()
    {
        IosTunnelPlan plan = IosTunnelPlan.Create(Lease(mtu: 1380), "Tsubasa Test");

        Assert.Equal("Tsubasa Test", plan.SessionName);
        Assert.Equal(IosTunnelPlan.DefaultTunnelRemoteAddress, plan.TunnelRemoteAddress);
        Assert.Equal(1380, plan.Mtu);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), plan.TunnelIPv4Address);
        Assert.Equal(32, plan.IPv4PrefixLength);
        Assert.Equal(IPAddress.Parse("2001:db8::10"), plan.TunnelIPv6Address);
        Assert.Equal(128, plan.IPv6PrefixLength);
        Assert.True(plan.Ipv6Offered);
        Assert.True(plan.CaptureIpv6);
        Assert.Equal(IPAddress.Parse("192.0.2.53"), plan.DnsServer);
        IosTunnelRoute route4 = Assert.Single(plan.IPv4IncludedRoutes);
        Assert.Equal("0.0.0.0", route4.DestinationAddress);
        Assert.Equal(0, route4.PrefixLength);
        IosTunnelRoute route6 = Assert.Single(plan.IPv6IncludedRoutes);
        Assert.Equal("::", route6.DestinationAddress);
        Assert.Equal(0, route6.PrefixLength);
    }

    [Fact]
    public void Create_IPv4OnlyLease_AssignsBlackholeIpv6AndStillCapturesIpv6()
    {
        IosTunnelPlan plan = IosTunnelPlan.Create(Lease(L3AddressFamilies.IPv4, mtu: 1280, ipv6: "2001:db8::99"));

        Assert.False(plan.Ipv6Offered);
        // privacy-scan: allow-next-line ip.private reason="asserted local blackhole ULA from the fail-closed plan; never a network destination"
        Assert.Equal(IPAddress.Parse("fd7a:5ba5:0:1::1"), plan.TunnelIPv6Address);
        Assert.Equal(128, plan.IPv6PrefixLength);
        Assert.True(plan.CaptureIpv6);
        IosTunnelRoute route6 = Assert.Single(plan.IPv6IncludedRoutes);
        Assert.Equal("::", route6.DestinationAddress);
        Assert.Equal(0, route6.PrefixLength);
        Assert.Equal(1280, plan.Mtu);
    }

    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)0x04)]
    [InlineData(L3AddressFamilies.IPv6)]
    public void Create_InvalidOrIPv6OnlyFamilyOffer_IsRejectedBeforeConfirm(byte familyMask)
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(familyMask)));
        Assert.Equal("lease", error.ParamName);
    }

    [Fact]
    public void Create_IPv6OnlyOffer_ExplainsIPv4Requirement()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(L3AddressFamilies.IPv6)));
        Assert.Contains("IPv4", error.Message, StringComparison.Ordinal);
        Assert.Contains("before CONFIRM", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData((ushort)1279)]
    [InlineData((ushort)1501)]
    [InlineData((ushort)0)]
    public void Create_MtuOutsideOfferRange_IsRejected(ushort mtu)
    {
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(mtu: mtu)));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("224.0.0.1")]
    [InlineData("0.0.0.0")]
    public void Create_NonUnicastOrLoopbackIpv4_IsRejected(string ipv4)
    {
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(L3AddressFamilies.IPv4, ipv4: ipv4)));
    }

    [Fact]
    public void Create_OfferedIpv6MustBeUsableUnicast()
    {
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(L3AddressFamilies.All, ipv6: "::")));
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(L3AddressFamilies.All, ipv6: "ff02::1")));
    }

    [Fact]
    public void Validate_RejectsUnsafeOverrides()
    {
        IosTunnelPlan valid = IosTunnelPlan.Create(Lease());
        Assert.Throws<ArgumentException>(() => (valid with { CaptureIpv6 = false }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { DnsServer = valid.TunnelIPv4Address }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv4IncludedRoutes = [] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv6IncludedRoutes = [] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv4IncludedRoutes = [new IosTunnelRoute("2001:db8::1", 0)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv6IncludedRoutes = [new IosTunnelRoute("0.0.0.0", 0)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv4PrefixLength = 0 }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv6PrefixLength = 129 }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv4IncludedRoutes = [new IosTunnelRoute("0.0.0.0", 33)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { TunnelRemoteAddress = " " }).Validate());
    }

    [Fact]
    public void Validate_RejectsNarrowOrAdditionalRoutesToPreventLeaks()
    {
        IosTunnelPlan valid = IosTunnelPlan.Create(Lease());

        // A narrow private route list (or a default route plus extras) would bypass capture.
        Assert.Throws<ArgumentException>(() => (valid with { IPv4IncludedRoutes = [new IosTunnelRoute("10.0.0.0", 8)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv6IncludedRoutes = [new IosTunnelRoute("fd00::", 8)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv4IncludedRoutes = [new IosTunnelRoute("0.0.0.0", 0), new IosTunnelRoute("10.0.0.0", 8)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv6IncludedRoutes = [new IosTunnelRoute("::", 0), new IosTunnelRoute("fd00::", 8)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv4IncludedRoutes = [new IosTunnelRoute("128.0.0.0", 1)] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { IPv6IncludedRoutes = [new IosTunnelRoute("8000::", 1)] }).Validate());

        Assert.Same(valid, valid.Validate());
    }

    [Theory]
    [InlineData(0, "0.0.0.0")]
    [InlineData(1, "128.0.0.0")]
    [InlineData(24, "255.255.255.0")]
    [InlineData(32, "255.255.255.255")]
    public void Ipv4Mask_FormatsDottedDecimal(int prefixLength, string expected)
    {
        Assert.Equal(expected, IosIpv4Mask.Format(prefixLength));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(33)]
    public void Ipv4Mask_RejectsOutOfRangePrefix(int prefixLength)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => IosIpv4Mask.Format(prefixLength));
    }

    [Fact]
    public void Create_SplitCapture_InstallsOnlyConfiguredCanonicalRoutesAndNoDnsOverride()
    {
        var capture = new IosTunnelCapture(IosTunnelCaptureMode.Split, [new("203.0.113.0", 24), new("2001:db8:1::", 48)]);
        IosTunnelPlan plan = IosTunnelPlan.Create(Lease(), capture);
        Assert.Equal(IosTunnelCaptureMode.Split, plan.CaptureMode);
        Assert.Null(plan.DnsServer);
        Assert.Equal(new IosTunnelRoute("203.0.113.0", 24), Assert.Single(plan.IPv4IncludedRoutes));
        Assert.Equal(new IosTunnelRoute("2001:db8:1::", 48), Assert.Single(plan.IPv6IncludedRoutes));
    }

    [Fact]
    public void Create_SplitCapture_RejectsNonCanonicalDuplicateAndUnnegotiatedFamilyRoutes()
    {
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(), new IosTunnelCapture(IosTunnelCaptureMode.Split, [new("203.0.113.7", 24)])));
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(), new IosTunnelCapture(IosTunnelCaptureMode.Split, [new("203.0.113.0", 24), new("203.0.113.0", 24)])));
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(L3AddressFamilies.IPv4), new IosTunnelCapture(IosTunnelCaptureMode.Split, [new("2001:db8:1::", 48)])));
        Assert.Throws<ArgumentException>(() => IosTunnelPlan.Create(Lease(), new IosTunnelCapture(IosTunnelCaptureMode.Split, [])));
    }

    [Fact]
    public void Validate_SplitPlan_RejectsEmptyFamiliesWhenAllEmptyAndRejectsRouteForUnofferedIpv6()
    {
        IosTunnelPlan splitV4Only = IosTunnelPlan.Create(Lease(), new IosTunnelCapture(IosTunnelCaptureMode.Split, [new("203.0.113.0", 24)]));
        Assert.Empty(splitV4Only.IPv6IncludedRoutes);
        Assert.Throws<ArgumentException>(() => (splitV4Only with { IPv4IncludedRoutes = [], IPv6IncludedRoutes = [] }).Validate());
        IosTunnelPlan v4OnlyLease = IosTunnelPlan.Create(Lease(L3AddressFamilies.IPv4), IosTunnelCapture.Full);
        Assert.Throws<ArgumentException>(() => (v4OnlyLease with { CaptureMode = IosTunnelCaptureMode.Split, IPv6IncludedRoutes = [new("2001:db8::", 32)] }).Validate());
    }

    [Fact]
    public void PacketProtocol_UsesDarwinAddressFamilyNumbers()
    {
        Assert.Equal(2, IosPacketProtocol.GetDarwinAddressFamily(new byte[] { 0x45, 0, 0, 0 }));
        Assert.Equal(30, IosPacketProtocol.GetDarwinAddressFamily(new byte[] { 0x60, 0, 0, 0 }));
        // Managed AddressFamily.InterNetworkV6 is 23; Darwin AF_INET6 must still be 30.
        Assert.NotEqual((int)System.Net.Sockets.AddressFamily.InterNetworkV6, IosPacketProtocol.DarwinAfInet6);
    }

    [Fact]
    public void PacketProtocol_RejectsEmptyAndNonIpPackets()
    {
        Assert.Throws<ArgumentException>(() => IosPacketProtocol.GetDarwinAddressFamily(ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => IosPacketProtocol.GetDarwinAddressFamily(new byte[] { 0x00 }));
        Assert.Throws<ArgumentException>(() => IosPacketProtocol.GetDarwinAddressFamily(new byte[] { 0x50 }));
    }
}