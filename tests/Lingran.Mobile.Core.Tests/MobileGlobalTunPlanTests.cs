using System.Net;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;
using Xunit;

namespace Lingran.Mobile.Core.Tests;

public sealed class MobileGlobalTunPlanTests
{
    [Fact]
    public void Create_defaults_to_dual_stack_global_capture_with_fail_closed_dns_placeholder()
    {
        MobileGlobalTunPlan plan = MobileGlobalTunPlan.Create();

        Assert.Equal(1500, plan.Mtu);
        Assert.True(plan.CaptureIpv4);
        Assert.True(plan.CaptureIpv6);
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, plan.Routes.Select(static route => route.Cidr));
        Assert.Equal(IPAddress.Parse("192.0.2.53"), plan.DnsServer);
        Assert.False(plan.DnsProxyImplemented);
        Assert.Same(VpnCapturePlan.Full, plan.ToCapturePlan());
    }

    [Fact]
    public void Create_preserves_requested_mtu_and_exposes_matching_engine_options()
    {
        MobileGlobalTunPlan plan = MobileGlobalTunPlan.Create(1380);
        ClientHostTunEngineOptions options = plan.ToEngineOptions();

        Assert.Equal(1380, plan.Mtu);
        Assert.Equal(1380, options.Mtu);
        Assert.True(options.CaptureIpv4);
        Assert.True(options.CaptureIpv6);
        options.Validate();
        Assert.Throws<ArgumentException>(() => MobileGlobalTunPlan.Create(1279));
        Assert.Throws<ArgumentException>(() => MobileGlobalTunPlan.Create(1501));
    }

    [Fact]
    public void Validate_rejects_non_global_or_incomplete_plan_fields()
    {
        MobileGlobalTunPlan valid = MobileGlobalTunPlan.Create();
        Assert.Throws<ArgumentException>(() => (valid with { CaptureIpv4 = false }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { CaptureIpv6 = false }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { Routes = [VpnRoute.IPv4Default] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { Routes = [VpnRoute.IPv4Default, VpnRoute.Parse("10.0.0.0/8")] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { Routes = [VpnRoute.IPv4Default, VpnRoute.IPv4Default] }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { DnsServer = IPAddress.Parse("192.0.2.54") }).Validate());
        Assert.Throws<ArgumentException>(() => (valid with { Mtu = 1279 }).Validate());
    }

    [Fact]
    public void Android_full_plan_matches_global_capture_routes_dns_and_mtu()
    {
        MobileGlobalTunPlan global = MobileGlobalTunPlan.Create(1380);
        L3LeaseSnapshot lease = MobileTestData.Lease(
            L3AddressFamilies.All, mtu: 1380, ipv4: "192.0.2.39", ipv6: "2001:db8::39");

        VpnTunnelPlan platform = VpnTunnelPlan.Create(lease, global.ToCapturePlan());

        Assert.Equal(global.Mtu, platform.Mtu);
        Assert.Equal(global.Routes.Select(static route => route.Cidr), platform.Routes.Select(static route => route.Cidr));
        Assert.Equal(global.DnsServer, platform.DnsServer);
        Assert.True(platform.CaptureIpv4);
        Assert.True(platform.CaptureIpv6);
        Assert.True(platform.Ipv6Offered);
        Assert.True(platform.ConfigureDnsServer);

        // The global plan deliberately carries no DNS proxy; the platform placeholder is the same gap.
        Assert.False(global.DnsProxyImplemented);
        Assert.Throws<ArgumentException>(() => VpnTunnelPlan.Create(
            MobileTestData.Lease(L3AddressFamilies.IPv4, mtu: 1380), global.ToCapturePlan()));
    }
}
