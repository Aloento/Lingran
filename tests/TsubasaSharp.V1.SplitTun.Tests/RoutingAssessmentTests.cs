using System.Net;
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.FakeIp;
using TsubasaSharp.V1.SplitTun.Protection;
using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class RoutingAssessmentTests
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

    private static CapturePlan MixedPlan()
    {
        FakeIpConfiguration fakeIp = FakeIpConfiguration.Create([P("198.18.0.0/15")]);
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: [P("10.1.0.0/16")]);
        return CapturePlan.Create(
            CaptureConfiguration.Split(P("203.0.113.0/24"), P("198.18.0.0/15")),
            protections,
            fakeIp);
    }

    private static CapturedFlowFacts AssertCapturedInvocation(RecordingPolicyMatcher matcher, int index, string destination)
    {
        CapturedFlowFacts facts = matcher.Calls[index];
        Assert.Equal(A(destination), facts.Destination);
        Assert.NotNull(facts.MatchedCaptureRule);
        return facts;
    }

    [Fact]
    public void Policy_is_invoked_only_for_flows_proven_captured()
    {
        var matcher = new RecordingPolicyMatcher();
        CapturePlan plan = MixedPlan();
        FakeIpTable table = FakeIpTable.Empty(plan.FakeIp).WithMapping(A("198.18.1.7"), "fake.example");

        RouteAssessment inside = plan.Assess(Query("203.0.113.10"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, inside.Disposition);
        Assert.Equal(PolicyAction.Route, inside.Policy?.Action);
        Assert.Equal("capture.include.0", inside.MatchedCaptureRule?.Id);
        Assert.Equal(1, matcher.CallCount);
        CapturedFlowFacts insideFacts = AssertCapturedInvocation(matcher, 0, "203.0.113.10");
        Assert.Equal("capture.include.0", insideFacts.MatchedCaptureRule.Id);
        Assert.Null(insideFacts.Domain);
        Assert.Equal(DomainOrigin.None, insideFacts.DomainOrigin);
        Assert.Null(insideFacts.AppliedPrivateOptIn);
        Assert.False(insideFacts.IsFakeIp);

        RouteAssessment outside = plan.Assess(Query("198.51.100.10", "outside.example"), null, matcher);
        Assert.Equal(RouteDisposition.NotCapturedByScope, outside.Disposition);
        Assert.Null(outside.Policy);
        Assert.Null(outside.MatchedProtection);
        Assert.Null(outside.MatchedCaptureRule);
        Assert.Equal(1, matcher.CallCount);

        RouteAssessment loopback = plan.Assess(Query("127.0.0.1", "loopback.example"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, loopback.Disposition);
        Assert.Equal(ProtectionKind.Loopback, loopback.MatchedProtection?.Kind);
        Assert.Null(loopback.Policy);
        Assert.Equal(1, matcher.CallCount);

        RouteAssessment privateBypass = plan.Assess(Query("10.9.9.9", "private.example"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, privateBypass.Disposition);
        Assert.Equal(ProtectionKind.PrivateNetwork, privateBypass.MatchedProtection?.Kind);
        Assert.Null(privateBypass.Policy);
        Assert.Equal(1, matcher.CallCount);

        RouteAssessment optIn = plan.Assess(Query("10.1.2.3"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, optIn.Disposition);
        Assert.Equal("capture.private-opt-in.2", optIn.MatchedCaptureRule?.Id);
        Assert.Equal(P("10.1.0.0/16"), optIn.AppliedPrivateOptIn);
        Assert.Equal(PolicyAction.Route, optIn.Policy?.Action);
        Assert.Equal(2, matcher.CallCount);
        CapturedFlowFacts optInFacts = AssertCapturedInvocation(matcher, 1, "10.1.2.3");
        Assert.Equal(P("10.1.0.0/16"), optInFacts.AppliedPrivateOptIn);
        Assert.Equal(CaptureRouteSource.RemotePrivateOptIn, optInFacts.MatchedCaptureRule.Source);

        RouteAssessment missing = plan.Assess(Query("198.18.1.8", "never.guess.example"), table, matcher);
        Assert.Equal(RouteDisposition.FakeIpMappingMissing, missing.Disposition);
        Assert.Null(missing.Policy);
        Assert.Null(missing.MatchedProtection);
        Assert.Null(missing.MatchedCaptureRule);
        Assert.Equal(2, matcher.CallCount);

        RouteAssessment missingFromEmptySnapshot = plan.Assess(Query("198.18.1.7"), FakeIpTable.Empty(plan.FakeIp), matcher);
        Assert.Equal(RouteDisposition.FakeIpMappingMissing, missingFromEmptySnapshot.Disposition);
        Assert.Null(missingFromEmptySnapshot.Policy);
        Assert.Equal(2, matcher.CallCount);

        RouteAssessment fakeMapped = plan.Assess(Query("198.18.1.7", "spoofed.example"), table, matcher);
        Assert.Equal(RouteDisposition.Captured, fakeMapped.Disposition);
        Assert.Equal("fake.example", fakeMapped.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, fakeMapped.DomainOrigin);
        Assert.True(fakeMapped.IsFakeIp);
        Assert.Equal(PolicyAction.Route, fakeMapped.Policy?.Action);
        Assert.Equal(3, matcher.CallCount);
        CapturedFlowFacts fakeFacts = AssertCapturedInvocation(matcher, 2, "198.18.1.7");
        Assert.True(fakeFacts.IsFakeIp);
        Assert.Equal("fake.example", fakeFacts.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, fakeFacts.DomainOrigin);
        Assert.Equal(A("198.18.1.7"), fakeFacts.FakeIpVirtualAddress);
        Assert.Equal("capture.include.1", fakeFacts.MatchedCaptureRule.Id);

        Assert.Equal(new[] { "203.0.113.10", "10.1.2.3", "198.18.1.7" }, matcher.Calls.Select(facts => facts.Destination.ToString()).ToArray());
        Assert.All(matcher.Calls, facts => Assert.NotNull(facts.MatchedCaptureRule));
        Assert.Equal(3, matcher.CallCount);
    }

    [Fact]
    public void Policy_matcher_receives_normalized_facts_and_attribution_is_carried_in_policy_reason_and_trace()
    {
        var matcher = new RecordingPolicyMatcher
        {
            Behavior = _ => new PolicyAttribution
            {
                Action = PolicyAction.Route,
                RuleId = "rule.api.geo",
                Policy = "unit-policy",
                Reason = "matched API rule",
            },
        };
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Split(P("203.0.113.0/24")));
        FlowQuery query = new()
        {
            Destination = A("::ffff:203.0.113.10"),
            Source = A("::ffff:192.0.2.33"),
            DestinationPort = 8443,
            Protocol = TransportProtocol.Udp,
            Domain = " API.Example. ",
        };

        RouteAssessment assessment = plan.Assess(query, null, matcher);

        Assert.Equal(RouteDisposition.Captured, assessment.Disposition);
        Assert.Equal(A("203.0.113.10"), assessment.Destination);
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, assessment.Destination.AddressFamily);
        Assert.Equal("api.example", assessment.Domain);
        Assert.Equal(DomainOrigin.ExplicitFact, assessment.DomainOrigin);
        Assert.False(assessment.IsFakeIp);
        Assert.Null(assessment.FakeIpVirtualAddress);
        Assert.Equal("capture.include.0", assessment.MatchedCaptureRule?.Id);
        Assert.Equal(PolicyAction.Route, assessment.Policy?.Action);
        Assert.Equal("rule.api.geo", assessment.Policy?.RuleId);
        Assert.Equal("unit-policy", assessment.Policy?.Policy);
        Assert.Equal("matched API rule", assessment.Policy?.Reason);
        Assert.Contains("Policy attribution", assessment.Reason, StringComparison.Ordinal);
        Assert.Contains("action Route", assessment.Reason, StringComparison.Ordinal);
        Assert.Contains("rule.api.geo", assessment.Reason, StringComparison.Ordinal);
        Assert.Contains("unit-policy", assessment.Reason, StringComparison.Ordinal);
        Assert.Contains("matched API rule", assessment.Reason, StringComparison.Ordinal);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.Protection, TraceStage.Capture, TraceStage.Policy }, assessment.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "protection.none", "capture.included", "policy.attributed" }, assessment.Trace.Select(step => step.Code).ToArray());
        Assert.Contains("IPv4-mapped IPv6", assessment.Trace[0].Message, StringComparison.Ordinal);
        Assert.Contains("normalized to IPv4", assessment.Trace[0].Message, StringComparison.Ordinal);
        Assert.Equal("capture.include.0", assessment.Trace[2].Reference);
        Assert.Equal("rule.api.geo", assessment.Trace[3].Reference);
        Assert.True(assessment.Trace[3].Matched);
        Assert.Contains("matched API rule", assessment.Trace[3].Message, StringComparison.Ordinal);

        CapturedFlowFacts facts = Assert.Single(matcher.Calls);
        Assert.Equal(A("203.0.113.10"), facts.Destination);
        Assert.Equal(A("192.0.2.33"), facts.Source);
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, facts.Source!.AddressFamily);
        Assert.Equal(8443, facts.DestinationPort);
        Assert.Equal(TransportProtocol.Udp, facts.Protocol);
        Assert.Equal("api.example", facts.Domain);
        Assert.Equal(DomainOrigin.ExplicitFact, facts.DomainOrigin);
        Assert.False(facts.IsFakeIp);
        Assert.Null(facts.FakeIpVirtualAddress);
        Assert.Equal("capture.include.0", facts.MatchedCaptureRule.Id);
        Assert.Null(facts.AppliedPrivateOptIn);
    }

    [Fact]
    public void Captured_flow_without_matcher_is_still_captured_but_has_no_policy_attribution()
    {
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Split(P("203.0.113.0/24")));

        RouteAssessment assessment = plan.Assess(Query("203.0.113.10", "api.example"));

        Assert.Equal(RouteDisposition.Captured, assessment.Disposition);
        Assert.True(assessment.IsCaptured);
        Assert.True(assessment.IsPolicyEligible);
        Assert.False(assessment.IsError);
        Assert.Null(assessment.Policy);
        Assert.Null(assessment.MatchedProtection);
        Assert.Equal("capture.include.0", assessment.MatchedCaptureRule?.Id);
        Assert.Equal("api.example", assessment.Domain);
        Assert.Equal(DomainOrigin.ExplicitFact, assessment.DomainOrigin);
        Assert.Equal(new[] { "ingress.normalized", "protection.none", "capture.included", "policy.not-evaluated" }, assessment.Trace.Select(step => step.Code).ToArray());
        Assert.Equal(TraceStage.Policy, assessment.Trace[^1].Stage);
        Assert.Null(assessment.Trace[^1].Reference);
        Assert.Null(assessment.Trace[^1].Matched);
        Assert.DoesNotContain("Direct", assessment.Reason, StringComparison.Ordinal);
        Assert.Contains("captured", assessment.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("eligible for policy evaluation", assessment.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Policy_direct_verdict_exists_only_for_captured_flows_and_never_comes_from_capture_scope()
    {
        var matcher = new RecordingPolicyMatcher
        {
            Behavior = _ => new PolicyAttribution
            {
                Action = PolicyAction.Direct,
                RuleId = "rule.direct.example",
                Policy = "unit-policy",
                Reason = "domain explicitly direct",
            },
        };
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Split(P("203.0.113.0/24")));

        RouteAssessment captured = plan.Assess(Query("203.0.113.10", "direct.example"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, captured.Disposition);
        Assert.True(captured.IsCaptured);
        Assert.Equal(PolicyAction.Direct, captured.Policy?.Action);
        Assert.Equal("rule.direct.example", captured.Policy?.RuleId);
        Assert.Equal("direct.example", matcher.Calls.Single().Domain);
        Assert.Equal(1, matcher.CallCount);

        RouteAssessment notCaptured = plan.Assess(Query("198.51.100.10", "direct.example"), null, matcher);
        Assert.Equal(RouteDisposition.NotCapturedByScope, notCaptured.Disposition);
        Assert.False(notCaptured.IsCaptured);
        Assert.False(notCaptured.IsPolicyEligible);
        Assert.Null(notCaptured.Policy);
        Assert.Equal("direct.example", notCaptured.Domain);
        Assert.DoesNotContain(notCaptured.Trace, step => step.Stage == TraceStage.Policy);
        Assert.Contains("not a policy Direct verdict", notCaptured.Reason, StringComparison.Ordinal);
        Assert.Equal(1, matcher.CallCount);

        Assert.Equal(1, matcher.CallCount);
    }

    [Fact]
    public void Trace_codes_references_and_match_flags_are_deterministic_for_each_decision_path()
    {
        var matcher = new RecordingPolicyMatcher();
        CapturePlan plan = MixedPlan();
        FakeIpTable mapped = FakeIpTable.Empty(plan.FakeIp).WithMapping(A("198.18.1.7"), "fake.example");

        RouteAssessment bypass = plan.Assess(Query("::ffff:127.0.0.1", "loopback.example"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, bypass.Disposition);
        Assert.Equal(A("127.0.0.1"), bypass.Destination);
        Assert.Contains("IPv4-mapped IPv6", bypass.Trace[0].Message, StringComparison.Ordinal);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.Protection }, bypass.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "protection.bypass" }, bypass.Trace.Select(step => step.Code).ToArray());
        Assert.Equal("ipv4.loopback", bypass.Trace[1].Reference);
        Assert.True(bypass.Trace[1].Matched);
        Assert.Equal("ipv4.loopback", bypass.MatchedProtection?.Id);
        Assert.Equal("loopback.example", bypass.Domain);
        Assert.Equal(DomainOrigin.ExplicitFact, bypass.DomainOrigin);
        Assert.Null(bypass.Policy);

        RouteAssessment notCaptured = plan.Assess(Query("198.51.100.20", "outside.example"), null, matcher);
        Assert.Equal(RouteDisposition.NotCapturedByScope, notCaptured.Disposition);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.Protection, TraceStage.Capture }, notCaptured.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "protection.none", "capture.not-included" }, notCaptured.Trace.Select(step => step.Code).ToArray());
        Assert.Null(notCaptured.Trace[0].Matched);
        Assert.False(notCaptured.Trace[1].Matched);
        Assert.False(notCaptured.Trace[2].Matched);
        Assert.Null(notCaptured.Trace[0].Reference);
        Assert.Null(notCaptured.Trace[1].Reference);
        Assert.Null(notCaptured.Trace[2].Reference);
        Assert.Null(notCaptured.Policy);
        Assert.Null(notCaptured.MatchedProtection);
        Assert.Null(notCaptured.MatchedCaptureRule);

        RouteAssessment optIn = plan.Assess(Query("10.1.2.3"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, optIn.Disposition);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.Protection, TraceStage.Capture, TraceStage.Policy }, optIn.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "protection.private-opt-in", "capture.included", "policy.attributed" }, optIn.Trace.Select(step => step.Code).ToArray());
        Assert.Equal("10.1.0.0/16", optIn.Trace[1].Reference);
        Assert.True(optIn.Trace[1].Matched);
        Assert.Equal("capture.private-opt-in.2", optIn.Trace[2].Reference);
        Assert.True(optIn.Trace[2].Matched);
        Assert.Equal("test.route", optIn.Trace[3].Reference);
        Assert.True(optIn.Trace[3].Matched);

        RouteAssessment publicCaptured = plan.Assess(Query("203.0.113.20"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, publicCaptured.Disposition);
        Assert.Equal(new[] { "ingress.normalized", "protection.none", "capture.included", "policy.attributed" }, publicCaptured.Trace.Select(step => step.Code).ToArray());
        Assert.Null(publicCaptured.Trace[0].Reference);
        Assert.Null(publicCaptured.Trace[1].Reference);
        Assert.False(publicCaptured.Trace[1].Matched);
        Assert.Equal("capture.include.0", publicCaptured.Trace[2].Reference);
        Assert.Equal("test.route", publicCaptured.Trace[3].Reference);

        RouteAssessment fakeMissing = plan.Assess(Query("198.18.1.8"), FakeIpTable.Empty(plan.FakeIp), matcher);
        Assert.Equal(RouteDisposition.FakeIpMappingMissing, fakeMissing.Disposition);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.FakeIp }, fakeMissing.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "fakeip.mapping-missing" }, fakeMissing.Trace.Select(step => step.Code).ToArray());
        Assert.Null(fakeMissing.Trace[0].Matched);
        Assert.False(fakeMissing.Trace[1].Matched);
        Assert.Null(fakeMissing.Trace[1].Reference);

        RouteAssessment fakeCaptured = plan.Assess(Query("198.18.1.7"), mapped, matcher);
        Assert.Equal(RouteDisposition.Captured, fakeCaptured.Disposition);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.FakeIp, TraceStage.Protection, TraceStage.Capture, TraceStage.Policy }, fakeCaptured.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "fakeip.restored", "protection.fakeip-not-real", "capture.included", "policy.attributed" }, fakeCaptured.Trace.Select(step => step.Code).ToArray());
        Assert.Equal("fake.example", fakeCaptured.Trace[1].Reference);
        Assert.True(fakeCaptured.Trace[1].Matched);
        Assert.Null(fakeCaptured.Trace[2].Reference);
        Assert.True(fakeCaptured.Trace[2].Matched);
        Assert.Equal("capture.include.1", fakeCaptured.Trace[3].Reference);
        Assert.Equal("test.route", fakeCaptured.Trace[4].Reference);
        Assert.Equal(3, matcher.CallCount);
    }

    [Fact]
    public void Invalid_queries_null_matcher_results_and_ports_are_explicit_errors_while_port_boundaries_work()
    {
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default);

        Assert.Throws<ArgumentNullException>(() => plan.Assess(null!));
        Assert.Throws<ArgumentException>(() => plan.Assess(Query("203.0.113.1") with { Destination = null! }));
        Assert.Throws<ArgumentOutOfRangeException>(() => plan.Assess(Query("203.0.113.1") with { DestinationPort = -1 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => plan.Assess(Query("203.0.113.1") with { DestinationPort = 65_536 }));
        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("203.0.113.1") with { DestinationPort = 0 }).Disposition);
        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("203.0.113.1") with { DestinationPort = 65_535 }).Disposition);
        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("203.0.113.1") with { DestinationPort = null, Protocol = TransportProtocol.Unknown }).Disposition);

        var matcher = new RecordingPolicyMatcher { Behavior = _ => null };
        InvalidOperationException error = Assert.Throws<InvalidOperationException>(() => plan.Assess(Query("203.0.113.1"), null, matcher));
        Assert.Contains("returned null", error.Message, StringComparison.Ordinal);
        Assert.Equal(1, matcher.CallCount);
    }
}
