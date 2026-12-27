using System.Net;
// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Synthetic classifier and routing-plan fixture addresses only; no routing, probing or deployed endpoints"
using System.Net.Sockets;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.FakeIp;
using TsubasaSharp.V1.SplitTun.Platform;
using TsubasaSharp.V1.SplitTun.Protection;
using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class PlatformPlanTests
{
    private static IpPrefix P(string value) => IpPrefix.Parse(value);
    private static IPAddress A(string value) => IPAddress.Parse(value);

    private static PlatformTunPlan Plan(CapturePlan capturePlan) =>
        PlatformTunPlan.Create(capturePlan, new TunInterfaceRequest("tun-sim"));

    private static bool Captures(PlatformTunPlan plan, string address) =>
        plan.CaptureRoutes.Any(route => route.Prefix.Contains(A(address)));

    private static bool Bypasses(PlatformTunPlan plan, string address) =>
        plan.BypassRoutes.Any(route => route.Prefix.Contains(A(address)));

    private static void AssertCaptureAndBypassAreDisjoint(PlatformTunPlan plan)
    {
        Assert.Empty(IpPrefixMath.Intersect(
            plan.CaptureRoutes.Select(route => route.Prefix),
            plan.BypassRoutes.Select(route => route.Prefix)));
        foreach (PlatformRouteRequirement capture in plan.CaptureRoutes)
        {
            Assert.Equal(PlatformRoutePurpose.Capture, capture.Purpose);
            foreach (PlatformRouteRequirement bypass in plan.BypassRoutes)
            {
                Assert.False(capture.Prefix.Overlaps(bypass.Prefix), $"Capture {capture.Prefix} overlaps bypass {bypass.Prefix}.");
            }
        }
    }

    [Fact]
    public void Default_plan_projects_effective_capture_and_bypass_requirements()
    {
        PlatformTunPlan plan = Plan(CapturePlan.Create(CaptureConfiguration.Default));

        // A default capture is projected as the effective carved routes, not as a single 0.0.0.0/0 route.
        Assert.NotEmpty(plan.CaptureRoutes);
        Assert.Equal(
            plan.CapturePlan.EffectiveRoutes.Select(prefix => prefix.ToString()).ToArray(),
            plan.CaptureRoutes.Select(route => route.Prefix.ToString()).ToArray());
        for (int index = 0; index < plan.CaptureRoutes.Length; index++)
        {
            Assert.Equal($"tun.capture.{index}", plan.CaptureRoutes[index].Id);
        }
        Assert.All(plan.CaptureRoutes, route => Assert.Contains("tun-sim", route.Reason));
        Assert.NotEmpty(plan.BypassRoutes);
        Assert.Equal(plan.BypassRoutes.Length, plan.BypassRoutes.Select(route => route.Prefix).Distinct().Count());
        AssertCaptureAndBypassAreDisjoint(plan);
        Assert.Equal("tun-sim", plan.Interface.Name);
        Assert.Null(plan.Interface.IPv4Address);
        Assert.Null(plan.Interface.IPv6Address);
        Assert.Equal(1500, plan.Interface.Mtu);

        string[] protectedAddresses =
        [
            "127.0.0.1", "::1", "169.254.10.20", "fe80::1", "224.0.0.251", "ff02::fb", "255.255.255.255",
            "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "fd00::1",
        ];
        foreach (string address in protectedAddresses)
        {
            Assert.True(Bypasses(plan, address), $"{address} must have a bypass requirement.");
            Assert.False(Captures(plan, address), $"{address} must not have a capture requirement.");
        }
        Assert.True(Captures(plan, "203.0.113.10"));
        Assert.True(Captures(plan, "2001:db8::10"));
        Assert.False(Bypasses(plan, "203.0.113.10"));
    }

    [Fact]
    public void Split_empty_has_no_capture_requirement_but_keeps_the_full_bypass_floor()
    {
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.SplitEmpty);
        PlatformTunPlan plan = Plan(capture);
        PlatformTunPlan defaultPlan = Plan(CapturePlan.Create(CaptureConfiguration.Default));

        Assert.Empty(plan.CaptureRoutes);
        Assert.NotEmpty(plan.BypassRoutes);
        Assert.Equal(
            defaultPlan.BypassRoutes.Select(route => route.Prefix).ToArray(),
            plan.BypassRoutes.Select(route => route.Prefix).ToArray());
        Assert.Equal("tun.bypass.0", plan.BypassRoutes[0].Id);
        Assert.All(plan.BypassRoutes, route => Assert.Equal(PlatformRoutePurpose.Bypass, route.Purpose));
        Assert.True(Bypasses(plan, "127.0.0.1"));
        Assert.True(Bypasses(plan, "10.1.2.3"));
        Assert.False(Captures(plan, "203.0.113.10"));
        Assert.False(Bypasses(plan, "203.0.113.10"));
        Assert.Equal(RouteDisposition.NotCapturedByScope, capture.Assess(new FlowQuery { Destination = A("203.0.113.10") }).Disposition);
    }

    [Theory]
    [InlineData("0.0.0.0/0", "203.0.113.10", "2001:db8::10")]
    [InlineData("::/0", "2001:db8::10", "203.0.113.10")]
    public void Explicit_single_family_default_adds_no_requirement_for_the_other_family(string included, string captured, string uncaptured)
    {
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Split(P(included)));
        PlatformTunPlan plan = Plan(capture);
        AddressFamily includedFamily = P(included).Family;

        Assert.False(capture.Capture.UsesIpv6HalfDefault);
        Assert.True(P(included).Family == AddressFamily.InterNetwork ? capture.Capture.HasFullIpv4Route : capture.Capture.HasFullIpv6Route);
        Assert.NotEmpty(plan.CaptureRoutes);
        Assert.All(plan.CaptureRoutes, route => Assert.Equal(includedFamily, route.Prefix.Family));
        Assert.True(Captures(plan, captured));
        Assert.False(Captures(plan, uncaptured));
        Assert.False(Bypasses(plan, uncaptured));
        AssertCaptureAndBypassAreDisjoint(plan);
        RouteAssessment outside = capture.Assess(new FlowQuery { Destination = A(uncaptured) });
        Assert.Equal(RouteDisposition.NotCapturedByScope, outside.Disposition);
        Assert.Null(outside.MatchedCaptureRule);
    }

    [Fact]
    public void Explicit_include_list_projects_only_the_effective_included_prefixes()
    {
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Split(P("203.0.112.0/23"), P("2001:db8:42::/48")));
        PlatformTunPlan plan = Plan(capture);

        Assert.True(Captures(plan, "203.0.113.1"));
        Assert.True(Captures(plan, "2001:db8:42:1::1"));
        Assert.False(Captures(plan, "203.0.114.1"));
        Assert.False(Captures(plan, "2001:db8:43::1"));
        Assert.False(Captures(plan, "127.0.0.1"));
        Assert.True(Bypasses(plan, "127.0.0.1"));
        Assert.False(Bypasses(plan, "203.0.114.1"));
        Assert.Equal(
            capture.EffectiveRoutes.Select(prefix => prefix.ToString()).ToArray(),
            plan.CaptureRoutes.Select(route => route.Prefix.ToString()).ToArray());
        AssertCaptureAndBypassAreDisjoint(plan);
    }

    [Fact]
    public void Private_opt_in_appears_in_capture_and_is_carved_out_of_bypass()
    {
        IpPrefix optIn = P("10.20.0.0/16");
        ProtectionPolicy protections = ProtectionPolicy.Create(
            remotePrivateOptIns: [optIn],
            relayEndpoints: [A("203.0.113.9")],
            platformReservedPrefixes: [P("192.0.0.0/24")]);
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Default, protections);
        PlatformTunPlan plan = Plan(capture);

        Assert.Contains(plan.CaptureRoutes, route => route.Prefix == optIn);
        Assert.True(Captures(plan, "10.20.0.1"));
        Assert.False(Bypasses(plan, "10.20.0.1"));
        Assert.Equal(RouteDisposition.Captured, capture.Assess(new FlowQuery { Destination = A("10.20.0.1") }).Disposition);
        Assert.Equal(RouteDisposition.ProtectionBypass, capture.Assess(new FlowQuery { Destination = A("10.21.0.1") }).Disposition);
        Assert.False(Captures(plan, "10.21.0.1"));
        Assert.True(Bypasses(plan, "10.21.0.1"));

        Assert.False(Captures(plan, "203.0.113.9"));
        Assert.True(Bypasses(plan, "203.0.113.9"));
        Assert.False(Captures(plan, "192.0.0.5"));
        Assert.True(Bypasses(plan, "192.0.0.5"));
        Assert.False(Captures(plan, "127.0.0.1"));
        Assert.True(Bypasses(plan, "127.0.0.1"));
        Assert.True(Captures(plan, "203.0.113.10"));
        AssertCaptureAndBypassAreDisjoint(plan);
    }

    [Fact]
    public void Local_host_and_subnet_broadcast_are_projected_as_bypass()
    {
        ProtectionPolicy protections = ProtectionPolicy.Create(
            localInterfaces: [new LocalInterface(A("192.168.50.10"), 24)],
            relayEndpoints: [A("198.51.100.7")],
            platformReservedPrefixes: [P("203.0.113.0/24")]);
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Default, protections);
        PlatformTunPlan plan = Plan(capture);

        foreach (string address in new[] { "192.168.50.10", "192.168.50.255", "198.51.100.7", "203.0.113.12" })
        {
            Assert.False(Captures(plan, address));
            Assert.True(Bypasses(plan, address));
            Assert.Equal(RouteDisposition.ProtectionBypass, capture.Assess(new FlowQuery { Destination = A(address) }).Disposition);
        }
        Assert.False(Captures(plan, "192.168.50.20"));
        Assert.True(Bypasses(plan, "192.168.50.20"));
        Assert.True(Captures(plan, "198.51.100.8"));
        Assert.Contains(plan.BypassRoutes, route => route.Prefix.Contains(A("192.168.50.10")) && route.Reason.Contains("never be forwarded", StringComparison.Ordinal));
    }

    [Fact]
    public void Fake_ip_collision_with_an_opted_in_private_range_is_projected_as_capture_not_private_bypass()
    {
        IpPrefix virtualRange = P("10.98.0.0/15");
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: [virtualRange]);
        FakeIpConfiguration fakeIp = FakeIpConfiguration.Create([virtualRange]);
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Default, protections, fakeIp);
        PlatformTunPlan plan = Plan(capture);

        Assert.True(Captures(plan, "10.98.1.7"));
        Assert.False(Bypasses(plan, "10.98.1.7"));
        AssertCaptureAndBypassAreDisjoint(plan);
        RouteAssessment missing = capture.Assess(new FlowQuery { Destination = A("10.98.1.7") });
        Assert.Equal(RouteDisposition.FakeIpMappingMissing, missing.Disposition);
        Assert.True(missing.IsFakeIp);
        Assert.Null(missing.Policy);
    }

    [Fact]
    public void Standard_fake_ip_prefix_is_a_capture_requirement_without_a_bypass_overlap()
    {
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Default, fakeIp: FakeIpConfiguration.Create([P("198.18.0.0/15")]));
        PlatformTunPlan plan = Plan(capture);

        Assert.True(Captures(plan, "198.18.1.7"));
        Assert.False(Bypasses(plan, "198.18.1.7"));
        Assert.Contains(plan.CaptureRoutes, route => route.Prefix.IsSupersetOf(P("198.18.0.0/15")));
        AssertCaptureAndBypassAreDisjoint(plan);
    }

    [Fact]
    public void Platform_plan_rejects_null_inputs()
    {
        TunInterfaceRequest request = new("tun-sim");
        CapturePlan capture = CapturePlan.Create(CaptureConfiguration.Default);
        Assert.Throws<ArgumentNullException>(() => PlatformTunPlan.Create(null!, request));
        Assert.Throws<ArgumentNullException>(() => PlatformTunPlan.Create(capture, null!));
    }

    [Fact]
    public void Interface_request_normalizes_mapped_ipv4_and_keeps_native_ipv6()
    {
        TunInterfaceRequest request = new("tun-sim", A("::ffff:192.0.2.4"), A("2001:db8:1::4"), 576);

        Assert.Equal(AddressFamily.InterNetwork, request.IPv4Address?.AddressFamily);
        Assert.Equal(A("192.0.2.4"), request.IPv4Address);
        Assert.Equal(AddressFamily.InterNetworkV6, request.IPv6Address?.AddressFamily);
        Assert.Equal(A("2001:db8:1::4"), request.IPv6Address);
        Assert.Equal(576, request.Mtu);
        Assert.Equal(65535, new TunInterfaceRequest("tun-sim", mtu: 65535).Mtu);
    }

    [Theory]
    [InlineData("tun-sim", 575)]
    [InlineData("tun-sim", 65536)]
    public void Interface_request_rejects_out_of_range_mtu(string name, int mtu)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TunInterfaceRequest(name, mtu: mtu));
    }

    [Fact]
    public void Interface_request_validates_name_family_and_address_roles()
    {
        Assert.Throws<ArgumentNullException>(() => new TunInterfaceRequest(null!));
        Assert.Throws<ArgumentException>(() => new TunInterfaceRequest("   "));
        Assert.Throws<ArgumentException>(() => new TunInterfaceRequest("tun\nsim"));
        Assert.Throws<ArgumentException>(() => new TunInterfaceRequest("tun-sim", ipv4Address: A("2001:db8::1")));
        Assert.Throws<ArgumentException>(() => new TunInterfaceRequest("tun-sim", ipv6Address: A("192.0.2.1")));
        Assert.Throws<ArgumentException>(() => new TunInterfaceRequest("tun-sim", ipv6Address: A("::ffff:192.0.2.1")));
    }
}
