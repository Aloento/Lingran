using System.Net;
using System.Net.Sockets;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;
using Lingran.Mobile.iOS.Core;
using Xunit;

namespace Lingran.Mobile.iOS.Tests;

public sealed class MobileGlobalTunPlanGuardTests
{
    private static L3LeaseSnapshot Lease(
        byte familyMask = L3AddressFamilies.All,
        ushort mtu = 1380,
        string ipv4 = "192.0.2.10",
        string ipv6 = "2001:db8::10") =>
        new(7, L3LeaseState.Reserved, familyMask, mtu, 60, IPAddress.Parse(ipv4), IPAddress.Parse(ipv6), TimeSpan.Zero, TimeSpan.FromSeconds(10));

    [Fact]
    public void Ios_full_plan_routes_dns_mtu_and_bypass_guard_match_global_capture()
    {
        MobileGlobalTunPlan global = MobileGlobalTunPlan.Create(1380);
        IosTunnelPlan plan = IosTunnelPlan.Create(Lease(), IosTunnelCapture.Full);

        Assert.Equal(global.Mtu, plan.Mtu);
        Assert.Equal(global.DnsServer, plan.DnsServer);
        Assert.Equal(IosTunnelCaptureMode.Full, plan.CaptureMode);
        Assert.True(plan.CaptureIpv6);
        VpnRoute globalV4 = Assert.Single(global.Routes, static route => route.Family == AddressFamily.InterNetwork);
        VpnRoute globalV6 = Assert.Single(global.Routes, static route => route.Family == AddressFamily.InterNetworkV6);
        Assert.Equal("0.0.0.0/0", globalV4.Cidr);
        Assert.Equal("::/0", globalV6.Cidr);
        IosTunnelRoute iosV4 = Assert.Single(plan.IPv4IncludedRoutes);
        IosTunnelRoute iosV6 = Assert.Single(plan.IPv6IncludedRoutes);
        Assert.Equal("0.0.0.0", iosV4.DestinationAddress);
        Assert.Equal(0, iosV4.PrefixLength);
        Assert.Equal("::", iosV6.DestinationAddress);
        Assert.Equal(0, iosV6.PrefixLength);
        Assert.True(plan.Ipv6Offered);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), plan.TunnelIPv4Address);

        IosTunnelBypassGuard guard = IosTunnelBypassGuard.ForCapture(IosTunnelCapture.Full);
        Assert.True(guard.IncludeAllNetworks);
        Assert.False(guard.ExcludeLocalNetworks);
        Assert.True(guard.EnforceRoutes);
        Assert.False(global.DnsProxyImplemented);
    }

    [Fact]
    public void Ios_ipv4_only_lease_still_matches_global_dual_stack_capture_with_blackhole_ipv6()
    {
        MobileGlobalTunPlan global = MobileGlobalTunPlan.Create(1280);
        IosTunnelPlan plan = IosTunnelPlan.Create(Lease(L3AddressFamilies.IPv4, mtu: 1280));

        Assert.Equal(global.Mtu, plan.Mtu);
        Assert.Equal(global.DnsServer, plan.DnsServer);
        Assert.True(plan.CaptureIpv6);
        Assert.False(plan.Ipv6Offered);
        Assert.Equal(AddressFamily.InterNetworkV6, plan.TunnelIPv6Address.AddressFamily);
        IosTunnelRoute route6 = Assert.Single(plan.IPv6IncludedRoutes);
        Assert.Equal("::", route6.DestinationAddress);
        Assert.Equal(0, route6.PrefixLength);
    }

    [Fact]
    public void Ios_split_plan_does_not_claim_global_dns_or_bypass_guard()
    {
        MobileGlobalTunPlan global = MobileGlobalTunPlan.Create();
        IosTunnelCapture split = new(
            IosTunnelCaptureMode.Split,
            [new IosTunnelRoute("192.0.2.0", 24)]);
        IosTunnelPlan plan = IosTunnelPlan.Create(Lease(), split);

        Assert.Null(plan.DnsServer);
        Assert.NotEqual(global.DnsServer, plan.DnsServer);
        Assert.Equal(IosTunnelCaptureMode.Split, plan.CaptureMode);
        IosTunnelRoute route = Assert.Single(plan.IPv4IncludedRoutes);
        Assert.Equal("192.0.2.0", route.DestinationAddress);
        Assert.Equal(24, route.PrefixLength);
        IosTunnelBypassGuard guard = IosTunnelBypassGuard.ForCapture(split);
        Assert.False(guard.IncludeAllNetworks);
        Assert.Null(guard.ExcludeLocalNetworks);
        Assert.Null(guard.EnforceRoutes);
    }
}
