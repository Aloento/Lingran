using System.Net;
// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Synthetic classifier and routing-plan fixture addresses only; no routing, probing or deployed endpoints"
using System.Numerics;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.Protection;
using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class CapturePlanningTests
{
    private static IpPrefix P(string value) => IpPrefix.Parse(value);
    private static IPAddress A(string value) => IPAddress.Parse(value);
    private static FlowQuery Query(string destination, string? domain = null) => new()
    {
        Destination = A(destination),
        DestinationPort = 443,
        Protocol = TransportProtocol.Tcp,
        Domain = domain,
    };

    [Fact]
    public void Omitted_default_is_IPv4_default_plus_two_IPv6_half_defaults()
    {
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default);
        PlannedCapture capture = plan.Capture;

        Assert.Equal(CaptureMode.Default, capture.Mode);
        Assert.True(capture.UsesIpv6HalfDefault);
        Assert.Equal(new[] { "::/1", "8000::/1" }, PlannedCapture.Ipv6HalfDefaultRoutes.Select(x => x.ToString()).ToArray());
        Assert.Equal(new[] { "::/1", "8000::/1" }, capture.DefaultIpv6HalfRoutes.Select(x => x.ToString()).ToArray());
        Assert.Equal(3, capture.RouteRules.Length);
        Assert.Equal("capture.default.ipv4", capture.RouteRules[0].Id);
        Assert.Equal("0.0.0.0/0", capture.RouteRules[0].Prefix.ToString());
        Assert.Equal(CaptureRouteSource.FullTunnelDefault, capture.RouteRules[0].Source);
        Assert.Equal(0, capture.RouteRules[0].Order);
        Assert.Equal("capture.default.ipv6.lower", capture.RouteRules[1].Id);
        Assert.Equal("::/1", capture.RouteRules[1].Prefix.ToString());
        Assert.Equal(1, capture.RouteRules[1].Order);
        Assert.Equal("capture.default.ipv6.upper", capture.RouteRules[2].Id);
        Assert.Equal("8000::/1", capture.RouteRules[2].Prefix.ToString());
        Assert.Equal(2, capture.RouteRules[2].Order);
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, capture.ConfiguredRoutes.Select(x => x.ToString()).ToArray());
        Assert.DoesNotContain(capture.RouteRules, rule => rule.Prefix.ToString() == "::/0");
        Assert.True(capture.HasFullIpv4Route);
        Assert.True(capture.HasFullIpv6Route);
        Assert.True(capture.IsDualStackDefault);
        Assert.Empty(IpPrefixMath.Intersect(capture.EffectiveRoutes, capture.Protections.PrivateDefaultPrefixes));
        Assert.Empty(IpPrefixMath.Intersect(capture.EffectiveRoutes, capture.NeverProxyPrefixes));

        RouteAssessment lower = plan.Assess(Query("2001:db8::1"));
        RouteAssessment upper = plan.Assess(Query("9000::1"));
        RouteAssessment ipv4 = plan.Assess(Query("203.0.113.10"));

        Assert.Equal("capture.default.ipv6.lower", lower.MatchedCaptureRule?.Id);
        Assert.Equal("capture.default.ipv6.upper", upper.MatchedCaptureRule?.Id);
        Assert.Equal("capture.default.ipv4", ipv4.MatchedCaptureRule?.Id);
        Assert.All(new[] { lower, upper, ipv4 }, assessment => Assert.Equal(RouteDisposition.Captured, assessment.Disposition));
    }

    [Fact]
    public void Explicit_full_tunnel_uses_one_explicit_default_per_family_without_half_rules()
    {
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.FullTunnel);
        PlannedCapture capture = plan.Capture;

        Assert.Equal(CaptureMode.FullTunnel, capture.Mode);
        Assert.False(capture.UsesIpv6HalfDefault);
        Assert.Empty(capture.DefaultIpv6HalfRoutes);
        Assert.Equal(new[] { "capture.full.ipv4", "capture.full.ipv6" }, capture.RouteRules.Select(x => x.Id).ToArray());
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, capture.RouteRules.Select(x => x.Prefix.ToString()).ToArray());
        Assert.All(capture.RouteRules, rule => Assert.Equal(CaptureRouteSource.FullTunnelDefault, rule.Source));
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, capture.ConfiguredRoutes.Select(x => x.ToString()).ToArray());
        Assert.DoesNotContain(capture.RouteRules, rule => rule.Id.Contains("default", StringComparison.Ordinal));
        Assert.True(capture.HasFullIpv4Route);
        Assert.True(capture.HasFullIpv6Route);
        Assert.True(capture.IsDualStackDefault);
        Assert.Equal("capture.full.ipv6", plan.Assess(Query("2606:4700::1111")).MatchedCaptureRule?.Id);
        Assert.Equal("capture.full.ipv4", plan.Assess(Query("8.8.8.8")).MatchedCaptureRule?.Id);
    }

    [Fact]
    public void Capture_modes_reject_route_list_shapes_that_contradict_their_semantics()
    {
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(new CaptureConfiguration
        {
            Mode = CaptureMode.Default,
            IncludedRoutes = [],
        }));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(new CaptureConfiguration
        {
            Mode = CaptureMode.Default,
            IncludedRoutes = [P("203.0.113.0/24")],
        }));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(new CaptureConfiguration
        {
            Mode = CaptureMode.FullTunnel,
            IncludedRoutes = [],
        }));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(new CaptureConfiguration
        {
            Mode = CaptureMode.FullTunnel,
            IncludedRoutes = [P("203.0.113.0/24")],
        }));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(new CaptureConfiguration
        {
            Mode = CaptureMode.SplitTunnel,
            IncludedRoutes = null,
        }));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(CaptureConfiguration.Split((IpPrefix[]?)null!)));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(new CaptureConfiguration
        {
            Mode = (CaptureMode)999,
        }));

        Assert.Null(CaptureConfiguration.Default.IncludedRoutes);
        Assert.Null(CaptureConfiguration.FullTunnel.IncludedRoutes);
        Assert.NotNull(CaptureConfiguration.SplitEmpty.IncludedRoutes);
        Assert.Empty(CaptureConfiguration.SplitEmpty.IncludedRoutes!);
        Assert.Empty(CaptureConfiguration.Split().IncludedRoutes!);
    }

    [Fact]
    public void Explicit_split_captures_only_listed_prefixes_and_policy_runs_only_there()
    {
        var matcher = new RecordingPolicyMatcher();
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Split(P("203.0.113.0/24"), P("2001:db8:abcd::/48")));
        PlannedCapture capture = plan.Capture;

        Assert.Equal(CaptureMode.SplitTunnel, capture.Mode);
        Assert.Equal(2, capture.RouteRules.Length);
        Assert.Equal(new[] { "capture.include.0", "capture.include.1" }, capture.RouteRules.Select(x => x.Id).ToArray());
        Assert.Equal(new[] { "203.0.113.0/24", "2001:db8:abcd::/48" }, capture.RouteRules.Select(x => x.Prefix.ToString()).ToArray());
        Assert.All(capture.RouteRules, rule => Assert.Equal(CaptureRouteSource.ExplicitInclude, rule.Source));
        Assert.Equal(new[] { 0, 1 }, capture.RouteRules.Select(x => x.Order).ToArray());
        Assert.Equal(new[] { "203.0.113.0/24", "2001:db8:abcd::/48" }, capture.EffectiveRoutes.Select(x => x.ToString()).ToArray());
        Assert.False(capture.HasFullIpv4Route);
        Assert.False(capture.HasFullIpv6Route);
        Assert.False(capture.IsDualStackDefault);
        Assert.False(capture.UsesIpv6HalfDefault);
        Assert.Empty(capture.DefaultIpv6HalfRoutes);

        string[] capturedDestinations =
        [
            "203.0.113.0", "203.0.113.128", "203.0.113.255", "2001:db8:abcd::",
            "2001:db8:abcd:ffff:ffff:ffff:ffff:ffff",
        ];
        foreach (string destination in capturedDestinations)
        {
            RouteAssessment assessment = plan.Assess(Query(destination, "inside.example."), null, matcher);
            Assert.Equal(RouteDisposition.Captured, assessment.Disposition);
            Assert.Equal(PolicyAction.Route, assessment.Policy?.Action);
            Assert.NotNull(assessment.MatchedCaptureRule);
            Assert.Equal("inside.example", matcher.Calls[^1].Domain);
        }
        Assert.Equal(capturedDestinations.Length, matcher.CallCount);
        Assert.Equal("capture.include.0", plan.Assess(Query("203.0.113.255")).MatchedCaptureRule?.Id);
        Assert.Equal("capture.include.1", plan.Assess(Query("2001:db8:abcd:ffff::1")).MatchedCaptureRule?.Id);

        string[] outsideDestinations =
        [
            "203.0.112.255", "203.0.114.0", "192.0.2.1", "2001:db8:abce::1", "2001:db8:ffff::1", "2606:4700::1111",
        ];
        int callsBeforeOutside = matcher.CallCount;
        foreach (string destination in outsideDestinations)
        {
            RouteAssessment assessment = plan.Assess(Query(destination, "outside.example."), null, matcher);
            Assert.Equal(RouteDisposition.NotCapturedByScope, assessment.Disposition);
            Assert.Null(assessment.Policy);
            Assert.Null(assessment.MatchedCaptureRule);
            Assert.Null(assessment.MatchedProtection);
            Assert.Equal(DomainOrigin.ExplicitFact, assessment.DomainOrigin);
            Assert.Equal("outside.example", assessment.Domain);
            Assert.Contains("not a policy Direct verdict", assessment.Reason, StringComparison.Ordinal);
            Assert.Equal(TraceStage.Capture, assessment.Trace[^1].Stage);
            Assert.Equal("capture.not-included", assessment.Trace[^1].Code);
            Assert.False(assessment.Trace[^1].Matched);
        }
        Assert.Equal(callsBeforeOutside, matcher.CallCount);
    }

    [Fact]
    public void Explicit_split_empty_captures_nothing_and_never_synthesizes_a_policy_direct()
    {
        var matcher = new RecordingPolicyMatcher();
        CapturePlan emptyPlan = CapturePlan.Create(CaptureConfiguration.SplitEmpty);
        PlannedCapture capture = emptyPlan.Capture;

        Assert.Equal(CaptureMode.SplitTunnel, capture.Mode);
        Assert.NotNull(CaptureConfiguration.SplitEmpty.IncludedRoutes);
        Assert.Empty(capture.RouteRules);
        Assert.Empty(capture.ConfiguredRoutes);
        Assert.Empty(capture.EffectiveRoutes);
        Assert.False(capture.HasFullIpv4Route);
        Assert.False(capture.HasFullIpv6Route);
        Assert.False(capture.UsesIpv6HalfDefault);

        RouteAssessment assessment = emptyPlan.Assess(Query("203.0.113.10", "example.com"), null, matcher);
        Assert.Equal(RouteDisposition.NotCapturedByScope, assessment.Disposition);
        Assert.False(assessment.IsCaptured);
        Assert.False(assessment.IsPolicyEligible);
        Assert.Null(assessment.Policy);
        Assert.Null(assessment.MatchedCaptureRule);
        Assert.Equal(0, matcher.CallCount);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.Protection, TraceStage.Capture }, assessment.Trace.Select(x => x.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "protection.none", "capture.not-included" }, assessment.Trace.Select(x => x.Code).ToArray());
        Assert.Contains("not a policy Direct verdict", assessment.Reason, StringComparison.Ordinal);

        // The omitted default captures the same destination; explicit emptiness is not omission.
        Assert.Equal(RouteDisposition.Captured, CapturePlan.Create(CaptureConfiguration.Default).Assess(Query("203.0.113.10")).Disposition);
        Assert.Equal(RouteDisposition.Captured, CapturePlan.Create(CaptureConfiguration.FullTunnel).Assess(Query("203.0.113.10")).Disposition);
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(new CaptureConfiguration { Mode = CaptureMode.SplitTunnel }));
    }

    [Fact]
    public void Explicit_default_prefixes_in_split_are_explicit_includes_even_when_they_cover_all_ipv6()
    {
        CapturePlan ipv4Only = CapturePlan.Create(CaptureConfiguration.Split(IpPrefix.IPv4All));
        Assert.True(ipv4Only.Capture.HasFullIpv4Route);
        Assert.False(ipv4Only.Capture.HasFullIpv6Route);
        Assert.False(ipv4Only.Capture.IsDualStackDefault);
        Assert.False(ipv4Only.Capture.UsesIpv6HalfDefault);
        Assert.Equal("capture.include.0", ipv4Only.Capture.RouteRules.Single().Id);
        Assert.Equal(RouteDisposition.Captured, ipv4Only.Assess(Query("203.0.113.1")).Disposition);
        Assert.Equal(RouteDisposition.NotCapturedByScope, ipv4Only.Assess(Query("2001:db8::1")).Disposition);

        CapturePlan both = CapturePlan.Create(CaptureConfiguration.Split(IpPrefix.IPv4All, IpPrefix.IPv6All));
        Assert.True(both.Capture.HasFullIpv4Route);
        Assert.True(both.Capture.HasFullIpv6Route);
        Assert.True(both.Capture.IsDualStackDefault);
        Assert.False(both.Capture.UsesIpv6HalfDefault);
        Assert.Empty(both.Capture.DefaultIpv6HalfRoutes);
        Assert.Equal(new[] { "capture.include.0", "capture.include.1" }, both.Capture.RouteRules.Select(x => x.Id).ToArray());
        Assert.Equal("capture.include.1", both.Assess(Query("2606:4700::1111")).MatchedCaptureRule?.Id);
        Assert.DoesNotContain(both.Capture.RouteRules, rule => rule.Id.Contains("default", StringComparison.Ordinal));

        CapturePlan halves = CapturePlan.Create(CaptureConfiguration.Split(P("::/1"), P("8000::/1")));
        Assert.True(halves.Capture.HasFullIpv6Route);
        Assert.False(halves.Capture.UsesIpv6HalfDefault);
        Assert.Equal(new[] { "capture.include.0", "capture.include.1" }, halves.Capture.RouteRules.Select(x => x.Id).ToArray());
        Assert.Equal("capture.include.1", halves.Assess(Query("9000::1")).MatchedCaptureRule?.Id);
    }

    [Fact]
    public void Overlapping_capture_rules_use_longest_prefix_then_lowest_configured_order()
    {
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Split(
            P("203.0.113.0/24"), P("203.0.113.7/32"), P("203.0.113.7/32")));

        Assert.Equal("capture.include.1", plan.Assess(Query("203.0.113.7")).MatchedCaptureRule?.Id);
        Assert.Equal(1, plan.Assess(Query("203.0.113.7")).MatchedCaptureRule?.Order);
        Assert.Equal("capture.include.0", plan.Assess(Query("203.0.113.8")).MatchedCaptureRule?.Id);
        Assert.Equal("capture.include.0", plan.Assess(Query("203.0.113.255")).MatchedCaptureRule?.Id);
        Assert.Equal(3, plan.Capture.RouteRules.Length);
    }

    [Fact]
    public void Explicit_private_opt_in_can_add_capture_scope_and_a_more_specific_include_keeps_route_attribution()
    {
        var matcher = new RecordingPolicyMatcher();
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: [P("10.0.0.0/8")]);
        CapturePlan plan = CapturePlan.Create(
            CaptureConfiguration.Split(P("10.5.0.0/16"), P("203.0.113.0/24")), protections);
        PlannedCapture capture = plan.Capture;

        Assert.Equal(3, capture.RouteRules.Length);
        Assert.Equal(new[] { "capture.include.0", "capture.include.1", "capture.private-opt-in.2" }, capture.RouteRules.Select(x => x.Id).ToArray());
        Assert.Equal(CaptureRouteSource.RemotePrivateOptIn, capture.RouteRules[2].Source);
        Assert.Equal("10.0.0.0/8", capture.RouteRules[2].Prefix.ToString());
        Assert.True(plan.PrivateOptInPreview.Requested.SequenceEqual([P("10.0.0.0/8")]));
        Assert.True(plan.PrivateOptInPreview.Effective.SequenceEqual([P("10.0.0.0/8")]));
        Assert.True(capture.EffectivePrivateOptInRoutes.SequenceEqual([P("10.0.0.0/8")]));

        RouteAssessment specific = plan.Assess(Query("10.5.1.1"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, specific.Disposition);
        Assert.Equal("capture.include.0", specific.MatchedCaptureRule?.Id);
        Assert.Equal(CaptureRouteSource.ExplicitInclude, specific.MatchedCaptureRule?.Source);
        Assert.Equal(P("10.0.0.0/8"), specific.AppliedPrivateOptIn);
        Assert.Equal(PolicyAction.Route, specific.Policy?.Action);
        Assert.True(specific.IsCaptured);
        Assert.True(specific.IsPolicyEligible);
        Assert.Contains(specific.Trace, step => step.Code == "protection.private-opt-in" && step.Reference == "10.0.0.0/8" && step.Matched == true);

        RouteAssessment optInOnly = plan.Assess(Query("10.6.1.1"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, optInOnly.Disposition);
        Assert.Equal("capture.private-opt-in.2", optInOnly.MatchedCaptureRule?.Id);
        Assert.Equal(CaptureRouteSource.RemotePrivateOptIn, optInOnly.MatchedCaptureRule?.Source);
        Assert.Equal(P("10.0.0.0/8"), optInOnly.AppliedPrivateOptIn);
        Assert.Equal(2, matcher.CallCount);

        Assert.Equal(RouteDisposition.NotCapturedByScope, plan.Assess(Query("203.0.114.1"), null, matcher).Disposition);
        Assert.Equal(2, matcher.CallCount);
    }

    [Fact]
    public void Opt_in_changes_private_capture_scope_and_preview_for_both_address_families()
    {
        var matcher = new RecordingPolicyMatcher();
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: [P("10.1.0.0/16"), P("fd12::/16")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default, protections);
        PlannedCapture capture = plan.Capture;
        IpPrefix[] expectedOptIns = [P("10.1.0.0/16"), P("fd12::/16")];

        Assert.Equal(new[] { "10.1.0.0/16", "fd12::/16" }, plan.PrivateOptInPreview.Requested.Select(x => x.ToString()).ToArray());
        Assert.Equal(expectedOptIns, plan.PrivateOptInPreview.Effective);
        Assert.Empty(plan.PrivateOptInPreview.Exclusions);
        Assert.True(capture.EffectivePrivateOptInRoutes.SequenceEqual(expectedOptIns));
        Assert.Equal(expectedOptIns, IpPrefixMath.Intersect(capture.EffectiveRoutes, capture.Protections.PrivateDefaultPrefixes));
        Assert.Equal(5, capture.RouteRules.Length);
        Assert.Equal(new[] { "capture.default.ipv4", "capture.default.ipv6.lower", "capture.default.ipv6.upper", "capture.private-opt-in.3", "capture.private-opt-in.4" }, capture.RouteRules.Select(x => x.Id).ToArray());

        RouteAssessment v4Captured = plan.Assess(Query("10.1.2.3"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, v4Captured.Disposition);
        Assert.Equal(P("10.1.0.0/16"), v4Captured.AppliedPrivateOptIn);
        Assert.Equal("capture.private-opt-in.3", v4Captured.MatchedCaptureRule?.Id);
        Assert.Equal(P("10.1.0.0/16"), v4Captured.MatchedCaptureRule?.Prefix);
        RouteAssessment v6Captured = plan.Assess(Query("fd12:3456::1"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, v6Captured.Disposition);
        Assert.Equal(P("fd12::/16"), v6Captured.AppliedPrivateOptIn);
        Assert.Equal("capture.private-opt-in.4", v6Captured.MatchedCaptureRule?.Id);
        Assert.Equal(2, matcher.CallCount);

        RouteAssessment v4Direct = plan.Assess(Query("10.2.2.3"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, v4Direct.Disposition);
        Assert.Equal("private.ipv4.10", v4Direct.MatchedProtection?.Id);
        Assert.Equal(ProtectionKind.PrivateNetwork, v4Direct.MatchedProtection?.Kind);
        Assert.Null(v4Direct.MatchedCaptureRule);
        Assert.Null(v4Direct.AppliedPrivateOptIn);
        Assert.Null(v4Direct.Policy);
        Assert.Equal(2, matcher.CallCount);
        Assert.Equal(RouteDisposition.ProtectionBypass, plan.Assess(Query("fc00::1"), null, matcher).Disposition);
        Assert.Equal(RouteDisposition.ProtectionBypass, plan.Assess(Query("192.168.1.1"), null, matcher).Disposition);
        Assert.Equal(RouteDisposition.ProtectionBypass, plan.Assess(Query("172.16.0.1"), null, matcher).Disposition);
        Assert.Equal(RouteDisposition.ProtectionBypass, plan.Assess(Query("100.64.0.1"), null, matcher).Disposition);
        Assert.Equal(2, matcher.CallCount);
    }

    [Fact]
    public void Full_tunnel_keeps_all_private_defaults_direct_without_an_explicit_opt_in()
    {
        var matcher = new RecordingPolicyMatcher();
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.FullTunnel);

        string[] privateDestinations =
        [
            "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1",
            "192.168.255.255", "100.64.0.1", "100.127.255.255", "fc00::1", "fdff::1",
        ];
        foreach (string destination in privateDestinations)
        {
            RouteAssessment assessment = plan.Assess(Query(destination, "private.example"), null, matcher);
            Assert.Equal(RouteDisposition.ProtectionBypass, assessment.Disposition);
            Assert.Equal(ProtectionKind.PrivateNetwork, assessment.MatchedProtection?.Kind);
            Assert.True(assessment.MatchedProtection!.IsPrivateOptInCandidate);
            Assert.False(assessment.MatchedProtection.IsNeverProxy);
            Assert.Null(assessment.Policy);
            Assert.False(assessment.IsCaptured);
            Assert.Null(assessment.MatchedCaptureRule);
            Assert.Equal(TraceStage.Protection, assessment.Trace[^1].Stage);
            Assert.Equal("protection.bypass", assessment.Trace[^1].Code);
        }
        Assert.Equal(0, matcher.CallCount);

        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("203.0.113.1"), null, matcher).Disposition);
        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("2001:db8::1"), null, matcher).Disposition);
        Assert.Equal(2, matcher.CallCount);
        Assert.Empty(plan.PrivateOptInPreview.Requested);
        Assert.Empty(plan.PrivateOptInPreview.Effective);
    }

    [Fact]
    public void Full_tunnel_and_explicit_opt_in_only_capture_the_opted_in_private_prefix()
    {
        var matcher = new RecordingPolicyMatcher();
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: [P("10.1.0.0/16")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);

        RouteAssessment allowed = plan.Assess(Query("10.1.2.3"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, allowed.Disposition);
        Assert.Equal(P("10.1.0.0/16"), allowed.AppliedPrivateOptIn);
        Assert.Equal("capture.private-opt-in.2", allowed.MatchedCaptureRule?.Id);
        Assert.Equal(CaptureRouteSource.RemotePrivateOptIn, allowed.MatchedCaptureRule?.Source);
        Assert.Equal(PolicyAction.Route, allowed.Policy?.Action);
        Assert.Equal(1, matcher.CallCount);

        RouteAssessment stillDirect = plan.Assess(Query("10.2.2.3"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, stillDirect.Disposition);
        Assert.Equal("private.ipv4.10", stillDirect.MatchedProtection?.Id);
        Assert.Null(stillDirect.Policy);
        Assert.Equal(1, matcher.CallCount);
    }

    [Fact]
    public void Protected_prefixes_and_services_stay_outside_capture_even_when_explicitly_included_as_host_routes()
    {
        var matcher = new RecordingPolicyMatcher();
        var iface = new LocalInterface(A("192.168.1.10"), 24);
        ProtectionPolicy protections = ProtectionPolicy.Create(
            relayEndpoints: [A("203.0.113.9")],
            localInterfaces: [iface],
            platformReservedPrefixes: [P("198.51.100.0/24")]);
        string[] destinations =
        [
            "127.0.0.1", "224.0.0.251", "ff02::fb", "192.168.1.10", "192.168.1.255",
            "203.0.113.9", "198.51.100.42", "255.255.255.255", "239.255.255.250", "ff02::1",
        ];
        ProtectionKind[] expectedKinds =
        [
            ProtectionKind.Loopback, ProtectionKind.LocalService, ProtectionKind.LocalService, ProtectionKind.LocalHost,
            ProtectionKind.SubnetBroadcast, ProtectionKind.RelayEndpoint, ProtectionKind.PlatformReserved,
            ProtectionKind.LocalService, ProtectionKind.LocalService, ProtectionKind.LocalService,
        ];
        IpPrefix[] includes = [.. destinations.Select(destination => P(destination + (destination.Contains(':', StringComparison.Ordinal) ? "/128" : "/32")))];
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Split(includes), protections);
        PlannedCapture capture = plan.Capture;

        Assert.Equal(includes.Length, capture.ConfiguredRoutes.Length);
        Assert.Empty(capture.EffectiveRoutes);
        Assert.Empty(IpPrefixMath.Intersect(capture.EffectiveRoutes, protections.NeverProxyPrefixes));
        for (int index = 0; index < destinations.Length; index++)
        {
            RouteAssessment assessment = plan.Assess(Query(destinations[index], "any.example"), null, matcher);
            Assert.Equal(RouteDisposition.ProtectionBypass, assessment.Disposition);
            Assert.NotNull(assessment.MatchedProtection);
            Assert.Equal(expectedKinds[index], assessment.MatchedProtection!.Kind);
            Assert.True(assessment.MatchedProtection.IsNeverProxy);
            Assert.Null(assessment.Policy);
            Assert.Null(assessment.MatchedCaptureRule);
            Assert.Null(assessment.AppliedPrivateOptIn);
            Assert.Null(capture.MatchCapturedRule(A(destinations[index])));
            Assert.False(capture.CapturesDestination(A(destinations[index])));
            Assert.Contains(capture.RouteRules, rule => rule.Prefix.Contains(A(destinations[index])));
            Assert.Equal(new[] { TraceStage.Ingress, TraceStage.Protection }, assessment.Trace.Select(step => step.Stage).ToArray());
            Assert.Equal("protection.bypass", assessment.Trace[^1].Code);
            Assert.Equal(assessment.MatchedProtection.Id, assessment.Trace[^1].Reference);
            Assert.True(assessment.Trace[^1].Matched);
        }
        Assert.Equal(0, matcher.CallCount);
    }

    [Fact]
    public void Relay_endpoint_bypass_beats_an_equal_length_explicit_host_include_and_default_capture()
    {
        var matcher = new RecordingPolicyMatcher();
        ProtectionPolicy protections = ProtectionPolicy.Create(relayEndpoints: [A("203.0.113.9")]);
        CapturePlan split = CapturePlan.Create(
            CaptureConfiguration.Split(P("203.0.113.9/32"), P("203.0.113.0/24")), protections);
        IpPrefix relayPrefix = P("203.0.113.9/32");

        Assert.Equal(2, split.Capture.RouteRules.Length);
        Assert.Equal("203.0.113.9/32", split.Capture.RouteRules[0].Prefix.ToString());
        Assert.DoesNotContain(split.Capture.EffectiveRoutes, prefix => prefix.Contains(A("203.0.113.9")));
        Assert.Equal(new[] { "203.0.113.0/24" }, IpPrefixMath.Coalesce(split.Capture.EffectiveRoutes.Concat([relayPrefix])).Select(prefix => prefix.ToString()).ToArray());
        Assert.False(split.Capture.CapturesDestination(A("203.0.113.9")));
        Assert.Null(split.Capture.MatchCapturedRule(A("203.0.113.9")));
        Assert.True(split.Capture.MatchCapturedRule(A("203.0.113.10")) is not null);
        Assert.Empty(IpPrefixMath.Intersect(split.Capture.EffectiveRoutes, [relayPrefix]));

        RouteAssessment relay = split.Assess(Query("203.0.113.9"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, relay.Disposition);
        Assert.Equal(ProtectionKind.RelayEndpoint, relay.MatchedProtection?.Kind);
        Assert.Equal("relay.endpoint.CB007109", relay.MatchedProtection?.Id);
        Assert.Equal(relayPrefix, relay.MatchedProtection?.Prefix);
        Assert.Null(relay.MatchedCaptureRule);
        Assert.Null(relay.Policy);
        RouteAssessment peer = split.Assess(Query("203.0.113.10"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, peer.Disposition);
        Assert.Equal("capture.include.1", peer.MatchedCaptureRule?.Id);
        Assert.Equal(1, matcher.CallCount);

        CapturePlan full = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);
        RouteAssessment fullRelay = full.Assess(Query("203.0.113.9"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, fullRelay.Disposition);
        Assert.Equal(ProtectionKind.RelayEndpoint, fullRelay.MatchedProtection?.Kind);
        Assert.Equal(1, matcher.CallCount);
    }

    [Fact]
    public void Opt_in_policy_carves_all_never_proxy_holes_out_of_capture()
    {
        var matcher = new RecordingPolicyMatcher();
        var iface = new LocalInterface(A("10.20.30.40"), 24);
        ProtectionPolicy protections = ProtectionPolicy.Create(
            remotePrivateOptIns: [P("10.0.0.0/8")],
            relayEndpoints: [A("10.60.0.1")],
            localInterfaces: [iface],
            platformReservedPrefixes: [P("10.50.0.0/16")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections);
        PlannedCapture capture = plan.Capture;

        Assert.Equal(4, plan.PrivateOptInPreview.Exclusions.Length);
        Assert.True(plan.PrivateOptInPreview.Requested.SequenceEqual([P("10.0.0.0/8")]));
        Assert.Empty(IpPrefixMath.Intersect(capture.EffectiveRoutes, capture.NeverProxyPrefixes));
        Assert.Empty(IpPrefixMath.Intersect(capture.EffectivePrivateOptInRoutes, capture.NeverProxyPrefixes));
        Assert.True(plan.PrivateOptInPreview.Effective.Length > 1);

        RouteAssessment allowed = plan.Assess(Query("10.9.9.9"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, allowed.Disposition);
        Assert.NotNull(allowed.AppliedPrivateOptIn);
        Assert.Equal("capture.private-opt-in.2", allowed.MatchedCaptureRule?.Id);
        Assert.Equal(PolicyAction.Route, allowed.Policy?.Action);
        Assert.Equal(1, matcher.CallCount);

        RouteAssessment allowedPeer = plan.Assess(Query("10.20.30.41"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, allowedPeer.Disposition);
        Assert.NotNull(allowedPeer.AppliedPrivateOptIn);
        Assert.Equal(2, matcher.CallCount);

        (string Destination, ProtectionKind Kind, string RuleId)[] blocked =
        [
            ("10.20.30.40", ProtectionKind.LocalHost, "local.host.0A141E28"),
            ("10.20.30.255", ProtectionKind.SubnetBroadcast, "local.broadcast.10.20.30.0/24"),
            ("10.50.1.1", ProtectionKind.PlatformReserved, "reserved.0"),
            ("10.60.0.1", ProtectionKind.RelayEndpoint, "relay.endpoint.0A3C0001"),
        ];
        foreach (var item in blocked)
        {
            RouteAssessment assessment = plan.Assess(Query(item.Destination, "local.example"), null, matcher);
            Assert.Equal(RouteDisposition.ProtectionBypass, assessment.Disposition);
            Assert.Equal(item.Kind, assessment.MatchedProtection?.Kind);
            Assert.Equal(item.RuleId, assessment.MatchedProtection?.Id);
            Assert.Null(assessment.Policy);
            Assert.Null(assessment.MatchedCaptureRule);
            Assert.Null(assessment.AppliedPrivateOptIn);
            Assert.False(capture.CapturesDestination(A(item.Destination)));
        }
        Assert.Equal(2, matcher.CallCount);
    }

    [Fact]
    public void Input_lists_are_copied_and_public_plan_collections_are_immutable()
    {
        List<IpPrefix> includes = [P("203.0.113.0/24")];
        List<IpPrefix> optIns = [P("10.1.0.0/16")];
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: optIns);
        CapturePlan plan = CapturePlan.Create(
            new CaptureConfiguration { Mode = CaptureMode.SplitTunnel, IncludedRoutes = includes }, protections);

        includes[0] = P("198.51.100.0/24");
        optIns[0] = P("10.2.0.0/16");

        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("203.0.113.10")).Disposition);
        Assert.Equal(RouteDisposition.NotCapturedByScope, plan.Assess(Query("198.51.100.10")).Disposition);
        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("10.1.2.3")).Disposition);
        Assert.Equal(RouteDisposition.ProtectionBypass, plan.Assess(Query("10.2.2.3")).Disposition);
        Assert.Equal("private.ipv4.10", plan.Assess(Query("10.2.2.3")).MatchedProtection?.Id);
        Assert.Equal(new[] { "capture.include.0", "capture.private-opt-in.1" }, plan.Capture.RouteRules.Select(rule => rule.Id).ToArray());
        Assert.Equal(new[] { "10.1.0.0/16", "203.0.113.0/24" }, plan.Capture.EffectiveRoutes.Select(prefix => prefix.ToString()).ToArray());

        var mutableRoutes = (IList<CaptureRouteRule>)plan.Capture.RouteRules;
        var mutableEffective = (IList<IpPrefix>)plan.Capture.EffectiveRoutes;
        var mutablePolicyRules = (IList<ProtectionRule>)protections.Rules;
        Assert.True(mutableRoutes.IsReadOnly);
        Assert.True(mutableEffective.IsReadOnly);
        Assert.True(mutablePolicyRules.IsReadOnly);
        Assert.Throws<NotSupportedException>(() => mutableRoutes.Add(plan.Capture.RouteRules[0]));
        Assert.Throws<NotSupportedException>(() => mutableEffective[0] = P("0.0.0.0/0"));
        Assert.Throws<NotSupportedException>(() => mutablePolicyRules.Clear());
        Assert.Equal(2, plan.Capture.RouteRules.Length);
        Assert.Equal(2, plan.Capture.EffectiveRoutes.Length);
        Assert.Null(typeof(PlannedCapture).GetProperty(nameof(PlannedCapture.EffectiveRoutes))!.SetMethod);
        Assert.Null(typeof(CapturePlan).GetProperty(nameof(CapturePlan.EffectiveRoutes))!.SetMethod);
    }
}
