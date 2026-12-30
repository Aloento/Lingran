using System.Net;
using System.Net.Sockets;
using TsubasaSharp.L3;
using TsubasaSharp.Mobile.Core.Tun;
using Xunit;

namespace TsubasaSharp.Mobile.Core.Tests;

public sealed class VpnCapturePlanTests
{
    [Theory]
    [InlineData("10.0.0.0/8", AddressFamily.InterNetwork, "10.0.0.0/8")]
    [InlineData("0.0.0.0/0", AddressFamily.InterNetwork, "0.0.0.0/0")]
    [InlineData("192.0.2.39/32", AddressFamily.InterNetwork, "192.0.2.39/32")]
    [InlineData("fd00::/8", AddressFamily.InterNetworkV6, "fd00::/8")]
    [InlineData("::/0", AddressFamily.InterNetworkV6, "::/0")]
    public void Parse_accepts_canonical_cidr_routes(string input, AddressFamily family, string expected)
    {
        VpnRoute route = VpnRoute.Parse(input);
        Assert.Equal(family, route.Family);
        Assert.Equal(expected, route.Cidr);
        Assert.Equal(expected, route.ToString());
        Assert.Same(route, route.Validate());
    }

    [Theory]
    [InlineData("")]
    [InlineData("10.0.0.0")]
    [InlineData("10.0.0.0/8/1")]
    [InlineData("/8")]
    [InlineData("10.1.2.3/8")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("fd00::1/8")]
    [InlineData("[fd00::]/8")]
    [InlineData(" 10.0.0.0/8")]
    [InlineData("010.0.0.0/8")]
    [InlineData("::ffff:10.0.0.0/104")]
    public void Parse_rejects_noncanonical_or_invalid_routes(string input) =>
        Assert.ThrowsAny<ArgumentException>(() => VpnRoute.Parse(input));

    [Fact]
    public void Default_routes_expose_zero_prefix_lengths()
    {
        Assert.Equal("0.0.0.0/0", VpnRoute.IPv4Default.Cidr);
        Assert.Equal("::/0", VpnRoute.IPv6Default.Cidr);
        Assert.Equal(0, VpnRoute.IPv4Default.Validate().PrefixLength);
        Assert.Equal(0, VpnRoute.IPv6Default.Validate().PrefixLength);
    }

    [Fact]
    public void Full_capture_requires_both_families_and_forbids_explicit_routes()
    {
        VpnCapturePlan plan = VpnCapturePlan.Full.Validate();
        Assert.Equal(VpnCaptureMode.Full, plan.Mode);
        Assert.Empty(plan.Routes);
        Assert.Equal(L3AddressFamilies.All, plan.RequiredFamilies);
        Assert.Throws<ArgumentException>(() => new VpnCapturePlan { Mode = VpnCaptureMode.Full, Routes = [VpnRoute.Parse("10.0.0.0/8")] }.Validate());
    }

    [Fact]
    public void Split_capture_derives_required_families_from_routes_and_requires_ipv4()
    {
        VpnCapturePlan ipv4 = VpnCapturePlan.Split([VpnRoute.Parse("10.0.0.0/8")]);
        Assert.Equal(VpnCaptureMode.Split, ipv4.Mode);
        Assert.Equal(L3AddressFamilies.IPv4, ipv4.RequiredFamilies);

        VpnCapturePlan dual = VpnCapturePlan.Split([VpnRoute.Parse("10.0.0.0/8"), VpnRoute.Parse("fd00::/8")]);
        Assert.Equal(L3AddressFamilies.All, dual.RequiredFamilies);

        ArgumentException only6 = Assert.Throws<ArgumentException>(() => VpnCapturePlan.Split([VpnRoute.Parse("fd00::/8")]));
        Assert.Contains("IPv4", only6.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    public void Split_capture_rejects_default_routes(string cidr)
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() => VpnCapturePlan.Split([VpnRoute.Parse("10.0.0.0/8"), VpnRoute.Parse(cidr)]));
        Assert.Contains("capture.mode=full", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Split_capture_rejects_empty_duplicate_excess_and_null_routes()
    {
        Assert.Throws<ArgumentException>(() => VpnCapturePlan.Split([]));
        Assert.Throws<ArgumentException>(() => VpnCapturePlan.Split([VpnRoute.Parse("10.0.0.0/8"), VpnRoute.Parse("10.0.0.0/8")]));
        Assert.Throws<ArgumentException>(() => VpnCapturePlan.Split([VpnRoute.Parse("10.0.0.0/8"), null!]));

        VpnRoute[] tooMany = new VpnRoute[VpnCapturePlan.MaxSplitRoutes + 1];
        for (int i = 0; i < tooMany.Length; i++) tooMany[i] = VpnRoute.Parse("10." + i + ".0.0/16");
        Assert.Throws<ArgumentException>(() => VpnCapturePlan.Split(tooMany));
    }

    [Fact]
    public void Full_capture_plan_requires_dual_stack_lease_and_configures_default_routes_and_dns()
    {
        L3LeaseSnapshot lease = MobileTestData.Lease(L3AddressFamilies.All, 1400, "192.0.2.37", "2001:db8::5");
        VpnTunnelPlan plan = VpnTunnelPlan.Create(lease, VpnCapturePlan.Full);

        Assert.True(plan.CaptureIpv4);
        Assert.True(plan.CaptureIpv6);
        Assert.True(plan.Ipv6Offered);
        Assert.True(plan.ConfigureDnsServer);
        Assert.Equal(1400, plan.Mtu);
        Assert.Equal(IPAddress.Parse("192.0.2.37"), plan.TunnelIPv4Address);
        Assert.Equal(IPAddress.Parse("2001:db8::5"), plan.TunnelIPv6Address);
        Assert.Equal(["0.0.0.0/0", "::/0"], plan.Routes.Select(r => r.Cidr).ToArray());
        Assert.Equal(IPAddress.Parse("192.0.2.53"), plan.DnsServer);
        Assert.Same(plan, plan.Validate());
    }

    [Fact]
    public void Full_capture_plan_rejects_ipv4_only_lease_before_confirm()
    {
        L3LeaseSnapshot lease = MobileTestData.Lease();
        ArgumentException error = Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(lease, VpnCapturePlan.Full));
        Assert.Contains("family mask", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Split_ipv4_plan_does_not_capture_ipv6_or_take_over_dns()
    {
        VpnCapturePlan capture = VpnCapturePlan.Split([VpnRoute.Parse("10.0.0.0/8")]);
        VpnTunnelPlan plan = VpnTunnelPlan.Create(MobileTestData.Lease(), capture);

        Assert.True(plan.CaptureIpv4);
        Assert.False(plan.CaptureIpv6);
        Assert.False(plan.Ipv6Offered);
        Assert.False(plan.ConfigureDnsServer);
        Assert.Equal(["10.0.0.0/8"], plan.Routes.Select(r => r.Cidr).ToArray());
        Assert.Same(plan, plan.Validate());
    }

    [Fact]
    public void Split_dual_stack_plan_requires_dual_stack_lease_and_keeps_system_dns()
    {
        VpnCapturePlan capture = VpnCapturePlan.Split([VpnRoute.Parse("10.0.0.0/8"), VpnRoute.Parse("fd00::/8")]);
        VpnTunnelPlan plan = VpnTunnelPlan.Create(MobileTestData.Lease(L3AddressFamilies.All, 1280, "192.0.2.37", "2001:db8::5"), capture);

        Assert.True(plan.CaptureIpv6);
        Assert.True(plan.Ipv6Offered);
        Assert.False(plan.ConfigureDnsServer);
        Assert.Equal(1280, plan.Mtu);
        Assert.Equal(["10.0.0.0/8", "fd00::/8"], plan.Routes.Select(r => r.Cidr).ToArray());

        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(MobileTestData.Lease(), capture));
    }

    [Fact]
    public void Validate_enforces_dns_route_family_and_default_route_consistency()
    {
        VpnRoute v4 = VpnRoute.Parse("10.0.0.0/8");
        VpnRoute v6 = VpnRoute.Parse("fd00::/8");
        VpnTunnelPlan validSplit = new()
        {
            CaptureIpv6 = false,
            ConfigureDnsServer = false,
            Routes = [v4],
            TunnelIPv4Address = IPAddress.Parse("192.0.2.39"),
        };
        Assert.Same(validSplit, validSplit.Validate());

        // Fail-closed DNS requires an IPv4 default route; a split route list must not configure DNS.
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan
        {
            CaptureIpv6 = false,
            ConfigureDnsServer = true,
            Routes = [v4],
            TunnelIPv4Address = IPAddress.Parse("192.0.2.39"),
        }.Validate());
        // An IPv6 route requires IPv6 capture, and vice versa.
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan
        {
            CaptureIpv6 = false,
            ConfigureDnsServer = false,
            Routes = [v4, v6],
            TunnelIPv4Address = IPAddress.Parse("192.0.2.39"),
        }.Validate());
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan
        {
            CaptureIpv6 = true,
            ConfigureDnsServer = false,
            Routes = [v4],
            TunnelIPv6Address = IPAddress.Parse("2001:db8::5"),
        }.Validate());
        // IPv4 capture needs an IPv4 route.
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan
        {
            CaptureIpv6 = true,
            ConfigureDnsServer = false,
            Routes = [v6],
            TunnelIPv6Address = IPAddress.Parse("2001:db8::5"),
        }.Validate());
        // Host bits and duplicates are rejected.
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan
        {
            CaptureIpv6 = false,
            ConfigureDnsServer = false,
            Routes = [new VpnRoute { Network = IPAddress.Parse("10.1.2.3"), PrefixLength = 8 }],
        }.Validate());
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan
        {
            CaptureIpv6 = false,
            ConfigureDnsServer = false,
            Routes = [v4, v4],
        }.Validate());
        Assert.Throws<ArgumentException>(() => new VpnTunnelPlan { Routes = null! }.Validate());
    }
}
