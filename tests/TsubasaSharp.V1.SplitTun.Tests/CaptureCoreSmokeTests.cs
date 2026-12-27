using System.Net;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.FakeIp;
using TsubasaSharp.V1.SplitTun.Protection;
using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class CaptureCoreSmokeTests
{
    private static FlowQuery Query(string destination, string? domain = null) => new()
    {
        Destination = IPAddress.Parse(destination),
        DestinationPort = 443,
        Protocol = TransportProtocol.Tcp,
        Domain = domain,
    };

    [Fact]
    public void Default_capture_is_dual_stack_and_excludes_loopback()
    {
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default);

        RouteAssessment publicFlow = plan.Assess(Query("203.0.113.10"));
        RouteAssessment v6Flow = plan.Assess(Query("2001:db8::10"));
        RouteAssessment loopback = plan.Assess(Query("127.0.0.1"));

        Assert.Equal(RouteDisposition.Captured, publicFlow.Disposition);
        Assert.Equal(RouteDisposition.Captured, v6Flow.Disposition);
        Assert.Equal(RouteDisposition.ProtectionBypass, loopback.Disposition);
        Assert.Equal(ProtectionKind.Loopback, loopback.MatchedProtection?.Kind);
        Assert.Null(loopback.Policy);
    }

    [Fact]
    public void Empty_explicit_split_is_distinct_from_omitted_routes()
    {
        CapturePlan empty = CapturePlan.Create(CaptureConfiguration.SplitEmpty);
        CapturePlan omitted = CapturePlan.Create(CaptureConfiguration.Default);

        Assert.Equal(RouteDisposition.NotCapturedByScope, empty.Assess(Query("203.0.113.10")).Disposition);
        Assert.Equal(RouteDisposition.Captured, omitted.Assess(Query("203.0.113.10")).Disposition);
        Assert.Throws<SplitTunConfigurationException>(() =>
            CapturePlan.Create(new CaptureConfiguration { Mode = CaptureMode.SplitTunnel, IncludedRoutes = null }));
    }

    [Fact]
    public void FakeIp_mapping_restores_domain_and_retains_virtual_ip()
    {
        FakeIpConfiguration fakeIp = FakeIpConfiguration.Create([IpPrefix.Parse("198.18.0.0/15")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default, fakeIp: fakeIp);
        FakeIpTable table = FakeIpTable.Empty(fakeIp).WithMapping(IPAddress.Parse("198.18.1.7"), "Example.COM.");

        RouteAssessment assessment = plan.Assess(Query("198.18.1.7", "ignored.example"), table);

        Assert.Equal(RouteDisposition.Captured, assessment.Disposition);
        Assert.True(assessment.IsFakeIp);
        Assert.Equal("example.com", assessment.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, assessment.DomainOrigin);
        Assert.Equal(IPAddress.Parse("198.18.1.7"), assessment.FakeIpVirtualAddress);
    }

    [Fact]
    public void Unmapped_fake_ip_is_an_explicit_error()
    {
        FakeIpConfiguration fakeIp = FakeIpConfiguration.Create([IpPrefix.Parse("198.18.0.0/15")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default, fakeIp: fakeIp);

        RouteAssessment assessment = plan.Assess(Query("198.18.1.7"));

        Assert.Equal(RouteDisposition.FakeIpMappingMissing, assessment.Disposition);
        Assert.True(assessment.IsError);
        Assert.Null(assessment.Domain);
        Assert.Null(assessment.Policy);
    }
}