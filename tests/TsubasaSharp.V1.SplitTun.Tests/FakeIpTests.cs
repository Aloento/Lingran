using System.Net;
// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Synthetic classifier and routing-plan fixture addresses only; no routing, probing or deployed endpoints"
using TsubasaSharp.V1.SplitTun.Addressing;
using TsubasaSharp.V1.SplitTun.FakeIp;
using TsubasaSharp.V1.SplitTun.Protection;
using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class FakeIpTests
{
    private static IpPrefix P(string value) => IpPrefix.Parse(value);
    private static IPAddress A(string value) => IPAddress.Parse(value);
    private static FlowQuery Query(string destination, string? domain = null) => new()
    {
        Destination = A(destination),
        DestinationPort = 8443,
        Protocol = TransportProtocol.Tcp,
        Domain = domain,
    };
    private static FakeIpConfiguration StandardFakeIp() => FakeIpConfiguration.Create([P("198.18.0.0/15")]);
    private static CapturePlan StandardPlan() => CapturePlan.Create(CaptureConfiguration.Default, fakeIp: StandardFakeIp());

    [Fact]
    public void FakeIp_configuration_is_explicit_disabled_by_default_and_coalesces_IPv4_prefixes()
    {
        FakeIpConfiguration disabled = FakeIpConfiguration.Disabled;
        Assert.False(disabled.IsEnabled);
        Assert.False(disabled.SupportsIPv6);
        Assert.Empty(disabled.Prefixes);
        Assert.True(ReferenceEquals(disabled, FakeIpConfiguration.Create([])));
        Assert.False(disabled.Contains(A("198.18.1.7")));
        Assert.False(disabled.Contains(A("2001:db8::1")));

        FakeIpConfiguration config = FakeIpConfiguration.Create([P("198.18.1.0/24"), P("198.18.0.0/24")]);
        Assert.True(config.IsEnabled);
        Assert.Equal(new[] { "198.18.0.0/23" }, config.Prefixes.Select(prefix => prefix.ToString()).ToArray());
        Assert.True(config.Contains(A("198.18.0.0")));
        Assert.True(config.Contains(A("198.18.1.255")));
        Assert.True(config.Contains(A("::ffff:198.18.1.7")));
        Assert.False(config.Contains(A("198.18.2.0")));
        Assert.False(config.Contains(A("2001:db8::1")));
        Assert.True(config.HasSamePrefixes(FakeIpConfiguration.Create([P("198.18.0.0/23")])));
        Assert.False(config.HasSamePrefixes(disabled));
        Assert.Throws<ArgumentNullException>(() => FakeIpConfiguration.Create(null!));
        Assert.Throws<ArgumentException>(() => FakeIpConfiguration.Create([default]));
    }

    [Fact]
    public void IPv6_FakeIp_cannot_be_configured_or_allocated_and_never_fabricates_a_mapping()
    {
        foreach (string prefix in new[] { "fc00::/7", "::/0", "2001:db8::/32", "::1/128" })
        {
            Assert.Throws<SplitTunConfigurationException>(() => FakeIpConfiguration.Create([P(prefix)]));
        }
        Assert.Throws<SplitTunConfigurationException>(() => new FakeIpMapping(A("fd00::1"), "example.com"));
        Assert.Throws<SplitTunConfigurationException>(() => new FakeIpMapping(A("2001:db8::1"), "example.com"));
        Assert.Throws<ArgumentNullException>(() => new FakeIpMapping(null!, "example.com"));
        Assert.Throws<ArgumentNullException>(() => new FakeIpMapping(A("198.18.1.7"), null!));

        FakeIpMapping mapped = new(A("::ffff:198.18.1.7"), "Example.COM.");
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, mapped.VirtualAddress.AddressFamily);
        Assert.Equal(A("198.18.1.7"), mapped.VirtualAddress);
        Assert.Equal("example.com", mapped.Domain);

        CapturePlan plan = StandardPlan();
        RouteAssessment ipv6 = plan.Assess(Query("2001:db8::1"));
        Assert.Equal(RouteDisposition.Captured, ipv6.Disposition);
        Assert.False(ipv6.IsFakeIp);
        Assert.Null(ipv6.FakeIpVirtualAddress);
        Assert.Null(ipv6.Domain);
        Assert.DoesNotContain(ipv6.Trace, step => step.Stage == TraceStage.FakeIp);
        Assert.Equal("capture.default.ipv6.lower", ipv6.MatchedCaptureRule?.Id);
    }

    [Fact]
    public void FakeIp_mapping_is_restored_before_capture_and_policy_with_domain_and_virtual_ip_retained()
    {
        var matcher = new RecordingPolicyMatcher();
        FakeIpConfiguration fakeIp = StandardFakeIp();
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default, fakeIp: fakeIp);
        FakeIpTable table = FakeIpTable.Empty(fakeIp).WithMapping(A("198.18.1.7"), "Example.COM.");

        RouteAssessment assessment = plan.Assess(Query("198.18.1.7", "spoofed.example"), table, matcher);

        Assert.Equal(RouteDisposition.Captured, assessment.Disposition);
        Assert.True(assessment.IsCaptured);
        Assert.True(assessment.IsPolicyEligible);
        Assert.False(assessment.IsError);
        Assert.True(assessment.IsFakeIp);
        Assert.Equal(A("198.18.1.7"), assessment.Destination);
        Assert.Equal(A("198.18.1.7"), assessment.FakeIpVirtualAddress);
        Assert.Equal("example.com", assessment.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, assessment.DomainOrigin);
        Assert.Equal("capture.default.ipv4", assessment.MatchedCaptureRule?.Id);
        Assert.Null(assessment.AppliedPrivateOptIn);
        Assert.Equal(PolicyAction.Route, assessment.Policy?.Action);
        Assert.Equal("test.route", assessment.Policy?.RuleId);
        Assert.Equal("recording-policy", assessment.Policy?.Policy);
        Assert.Contains("Fake-IP", assessment.Reason, StringComparison.Ordinal);
        Assert.Contains("example.com", assessment.Reason, StringComparison.Ordinal);
        Assert.Contains("test.route", assessment.Reason, StringComparison.Ordinal);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.FakeIp, TraceStage.Protection, TraceStage.Capture, TraceStage.Policy }, assessment.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal(new[] { "ingress.normalized", "fakeip.restored", "protection.fakeip-not-real", "capture.included", "policy.attributed" }, assessment.Trace.Select(step => step.Code).ToArray());
        Assert.Equal("example.com", assessment.Trace[1].Reference);
        Assert.True(assessment.Trace[1].Matched);
        Assert.True(assessment.Trace[2].Matched);
        Assert.DoesNotContain(assessment.Trace, step => step.Code == "protection.bypass");
        Assert.DoesNotContain(assessment.Trace, step => step.Code == "protection.private-opt-in");
        Assert.Equal("capture.default.ipv4", assessment.Trace[3].Reference);
        Assert.Equal("test.route", assessment.Trace[4].Reference);

        Assert.Equal(1, matcher.CallCount);
        CapturedFlowFacts facts = Assert.Single(matcher.Calls);
        Assert.Equal(A("198.18.1.7"), facts.Destination);
        Assert.Equal(A("198.18.1.7"), facts.FakeIpVirtualAddress);
        Assert.True(facts.IsFakeIp);
        Assert.Equal("example.com", facts.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, facts.DomainOrigin);
        Assert.Equal(8443, facts.DestinationPort);
        Assert.Equal(TransportProtocol.Tcp, facts.Protocol);
        Assert.Equal("capture.default.ipv4", facts.MatchedCaptureRule.Id);
        Assert.Null(facts.AppliedPrivateOptIn);
    }

    [Fact]
    public void Restored_FakeIp_domain_overrides_explicit_domain_while_unknown_mapping_does_not_guess()
    {
        var matcher = new RecordingPolicyMatcher();
        FakeIpConfiguration fakeIp = StandardFakeIp();
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default, fakeIp: fakeIp);
        FakeIpTable table = FakeIpTable.Empty(fakeIp).WithMapping(A("198.18.1.7"), "Mapped.Example.");

        RouteAssessment mapped = plan.Assess(Query("198.18.1.7", "spoofed.example"), table, matcher);
        Assert.Equal("mapped.example", mapped.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, mapped.DomainOrigin);
        Assert.Equal("mapped.example", matcher.Calls.Single().Domain);

        RouteAssessment unknown = plan.Assess(Query("198.18.1.8", "spoofed.example"), table, matcher);
        Assert.Equal(RouteDisposition.FakeIpMappingMissing, unknown.Disposition);
        Assert.True(unknown.IsError);
        Assert.True(unknown.IsFakeIp);
        Assert.False(unknown.IsCaptured);
        Assert.False(unknown.IsPolicyEligible);
        Assert.Null(unknown.Domain);
        Assert.Equal(DomainOrigin.None, unknown.DomainOrigin);
        Assert.Equal(A("198.18.1.8"), unknown.Destination);
        Assert.Equal(A("198.18.1.8"), unknown.FakeIpVirtualAddress);
        Assert.Null(unknown.Policy);
        Assert.Null(unknown.MatchedProtection);
        Assert.Null(unknown.MatchedCaptureRule);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.FakeIp }, unknown.Trace.Select(step => step.Stage).ToArray());
        Assert.Equal("fakeip.mapping-missing", unknown.Trace[^1].Code);
        Assert.False(unknown.Trace[^1].Matched);
        Assert.Equal(1, matcher.CallCount);
    }

    [Fact]
    public void Unknown_released_or_other_session_FakeIp_mapping_fails_closed_even_inside_private_capture()
    {
        var matcher = new RecordingPolicyMatcher();
        FakeIpConfiguration fakeIp = FakeIpConfiguration.Create([P("10.98.0.0/15")]);
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: [P("10.0.0.0/8")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections, fakeIp);
        FakeIpTable mapped = FakeIpTable.Empty(fakeIp).WithMapping(A("10.98.1.7"), "session.example");
        FakeIpTable released = mapped.WithoutMapping(A("10.98.1.7"));
        FakeIpTable anotherSession = FakeIpTable.Empty(fakeIp);

        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("10.98.1.7"), mapped, matcher).Disposition);
        Assert.Equal(1, matcher.CallCount);

        foreach (FakeIpTable table in new[] { released, anotherSession })
        {
            RouteAssessment missing = plan.Assess(Query("10.98.1.7", "spoofed.example"), table, matcher);
            Assert.Equal(RouteDisposition.FakeIpMappingMissing, missing.Disposition);
            Assert.True(missing.IsFakeIp);
            Assert.True(missing.IsError);
            Assert.False(missing.IsCaptured);
            Assert.Null(missing.Domain);
            Assert.Equal(DomainOrigin.None, missing.DomainOrigin);
            Assert.Null(missing.MatchedProtection);
            Assert.Null(missing.MatchedCaptureRule);
            Assert.Null(missing.Policy);
            Assert.Equal(A("10.98.1.7"), missing.Destination);
            Assert.Equal(A("10.98.1.7"), missing.FakeIpVirtualAddress);
            Assert.Contains("not private", missing.Reason, StringComparison.Ordinal);
            Assert.Contains("explicit mapping error", missing.Reason, StringComparison.Ordinal);
            Assert.All(missing.Trace, step => Assert.False(step.Stage is TraceStage.Capture or TraceStage.Policy));
        }
        Assert.Equal(1, matcher.CallCount);
        Assert.Same(released, released.WithoutMapping(A("10.98.9.9")));
    }

    [Fact]
    public void FakeIp_mapping_is_virtual_first_when_its_prefix_collides_with_private_cidr()
    {
        var matcher = new RecordingPolicyMatcher();
        FakeIpConfiguration fakeIp = FakeIpConfiguration.Create([P("10.98.0.0/15")]);
        ProtectionPolicy protections = ProtectionPolicy.Create(remotePrivateOptIns: [P("10.0.0.0/8")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.FullTunnel, protections, fakeIp);
        FakeIpTable table = FakeIpTable.Empty(fakeIp).WithMapping(A("10.98.1.7"), "Collision.Example.");

        Assert.True(plan.FakeIp.Contains(A("10.98.1.7")));
        Assert.Equal(ProtectionKind.PrivateNetwork, protections.Match(A("10.98.1.7"))!.Kind);

        RouteAssessment mapped = plan.Assess(Query("10.98.1.7", "spoofed.example"), table, matcher);
        Assert.Equal(RouteDisposition.Captured, mapped.Disposition);
        Assert.True(mapped.IsFakeIp);
        Assert.Equal("collision.example", mapped.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, mapped.DomainOrigin);
        Assert.Equal(A("10.98.1.7"), mapped.FakeIpVirtualAddress);
        Assert.Null(mapped.AppliedPrivateOptIn);
        Assert.Equal(PolicyAction.Route, mapped.Policy?.Action);
        Assert.Equal("capture.private-opt-in.2", mapped.MatchedCaptureRule?.Id);
        Assert.Contains(mapped.Trace, step => step.Code == "protection.fakeip-not-real");
        Assert.DoesNotContain(mapped.Trace, step => step.Code == "protection.private-opt-in");
        Assert.DoesNotContain(mapped.Trace, step => step.Code == "protection.bypass");

        CapturedFlowFacts facts = Assert.Single(matcher.Calls);
        Assert.True(facts.IsFakeIp);
        Assert.Equal("collision.example", facts.Domain);
        Assert.Equal(A("10.98.1.7"), facts.FakeIpVirtualAddress);
        Assert.Null(facts.AppliedPrivateOptIn);
    }

    [Fact]
    public void FakeIp_prefix_must_be_fully_covered_by_effective_capture_and_never_in_a_never_proxy_hole()
    {
        FakeIpConfiguration standard = StandardFakeIp();
        Assert.NotNull(CapturePlan.Create(CaptureConfiguration.Default, fakeIp: standard));
        Assert.NotNull(CapturePlan.Create(CaptureConfiguration.FullTunnel, fakeIp: standard));
        Assert.NotNull(CapturePlan.Create(CaptureConfiguration.Split(P("198.18.0.0/15")), fakeIp: standard));

        var uncovered = Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(
            CaptureConfiguration.Split(P("198.18.0.0/16")), fakeIp: standard));
        Assert.Contains("not fully covered", uncovered.Message, StringComparison.Ordinal);
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(
            CaptureConfiguration.Split(P("198.18.1.0/24")), fakeIp: standard));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(
            CaptureConfiguration.Split(P("198.19.0.0/16")), fakeIp: standard));

        FakeIpConfiguration loopbackFake = FakeIpConfiguration.Create([P("127.0.0.0/8")]);
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(CaptureConfiguration.Default, fakeIp: loopbackFake));
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(
            CaptureConfiguration.Split(P("127.0.0.0/8")), fakeIp: loopbackFake));

        FakeIpConfiguration multicastFake = FakeIpConfiguration.Create([P("224.0.0.0/24")]);
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(CaptureConfiguration.FullTunnel, fakeIp: multicastFake));

        FakeIpConfiguration privateFake = FakeIpConfiguration.Create([P("10.98.0.0/15")]);
        Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(CaptureConfiguration.FullTunnel, fakeIp: privateFake));
        ProtectionPolicy noHole = ProtectionPolicy.Create(remotePrivateOptIns: [P("10.0.0.0/8")]);
        Assert.NotNull(CapturePlan.Create(CaptureConfiguration.FullTunnel, noHole, privateFake));
        ProtectionPolicy withLocalHost = ProtectionPolicy.Create(
            remotePrivateOptIns: [P("10.0.0.0/8")],
            localInterfaces: [new LocalInterface(A("10.98.0.1"), 24)]);
        var hole = Assert.Throws<SplitTunConfigurationException>(() => CapturePlan.Create(
            CaptureConfiguration.FullTunnel, withLocalHost, privateFake));
        Assert.Contains("10.98.0.1/32", hole.Message, StringComparison.Ordinal);
        Assert.Contains("10.98.0.255/32", hole.Message, StringComparison.Ordinal);

        FakeIpConfiguration mappedPrefix = FakeIpConfiguration.Create([P("::ffff:198.18.0.0/111")]);
        Assert.Equal(new[] { "198.18.0.0/15" }, mappedPrefix.Prefixes.Select(prefix => prefix.ToString()).ToArray());
        Assert.NotNull(CapturePlan.Create(CaptureConfiguration.Default, fakeIp: mappedPrefix));
    }

    [Fact]
    public void FakeIp_table_deduplicates_normalized_mappings_and_rejects_conflicts_and_outside_prefixes()
    {
        FakeIpConfiguration config = StandardFakeIp();
        FakeIpTable table = FakeIpTable.Empty(config)
            .WithMapping(A("198.18.1.10"), "Ten.Example.")
            .WithMapping(A("::ffff:198.18.1.2"), "Two.Example.");

        Assert.Equal(new[] { "198.18.1.2", "198.18.1.10" }, table.Mappings.Select(mapping => mapping.VirtualAddress.ToString()).ToArray());
        Assert.Equal("two.example", table.Mappings[0].Domain);
        Assert.Equal("two.example", table.Lookup(A("198.18.1.2"))?.Domain);
        Assert.Equal("two.example", table.Lookup(A("::ffff:198.18.1.2"))?.Domain);
        Assert.Null(table.Lookup(A("198.18.1.3")));

        FakeIpTable deduplicated = new(config,
        [
            new FakeIpMapping(A("198.18.1.7"), "Example.COM."),
            new FakeIpMapping(A("::ffff:198.18.1.7"), "example.com."),
        ]);
        Assert.Single(deduplicated.Mappings);
        Assert.Equal("example.com", deduplicated.Lookup(A("198.18.1.7"))?.Domain);

        Assert.Throws<SplitTunConfigurationException>(() => new FakeIpTable(config,
        [
            new FakeIpMapping(A("198.18.1.7"), "a.example"),
            new FakeIpMapping(A("198.18.1.7"), "b.example"),
        ]));
        Assert.Throws<SplitTunConfigurationException>(() => table.WithMapping(A("198.18.1.2"), "other.example"));
        Assert.Equal("two.example", table.Lookup(A("198.18.1.2"))?.Domain);
        Assert.Throws<SplitTunConfigurationException>(() => table.WithMapping(A("198.20.0.1"), "outside.example"));
        Assert.Throws<SplitTunConfigurationException>(() => new FakeIpTable(config,
            [new FakeIpMapping(A("198.20.0.1"), "outside.example")]));
        Assert.Throws<SplitTunConfigurationException>(() => FakeIpTable.Empty(FakeIpConfiguration.Disabled).WithMapping(A("198.18.1.7"), "x.example"));
        Assert.Throws<SplitTunConfigurationException>(() => new FakeIpTable(FakeIpConfiguration.Disabled,
            [new FakeIpMapping(A("198.18.1.7"), "x.example")]));
        Assert.Empty(FakeIpTable.Empty(FakeIpConfiguration.Disabled).Mappings);
        Assert.Throws<ArgumentNullException>(() => new FakeIpTable(null!, []));
        Assert.Throws<ArgumentNullException>(() => FakeIpTable.Empty(null!));
        Assert.Throws<ArgumentNullException>(() => new FakeIpTable(config, [null!]));
    }

    [Fact]
    public void Assess_rejects_a_FakeIp_table_whose_configuration_differs_from_the_plan()
    {
        CapturePlan plan = StandardPlan();
        FakeIpTable wrongPrefix = FakeIpTable.Empty(FakeIpConfiguration.Create([P("198.19.0.0/16")]));
        FakeIpTable disabled = FakeIpTable.Empty(FakeIpConfiguration.Disabled);
        FakeIpTable partial = FakeIpTable.Empty(FakeIpConfiguration.Create([P("198.18.0.0/16")]));

        Assert.Throws<ArgumentException>(() => plan.Assess(Query("203.0.113.10"), wrongPrefix));
        Assert.Throws<ArgumentException>(() => plan.Assess(Query("198.18.1.7"), disabled));
        Assert.Throws<ArgumentException>(() => plan.Assess(Query("198.18.1.7"), partial));
        Assert.Throws<ArgumentException>(() => CapturePlan.Create(CaptureConfiguration.Default).Assess(Query("203.0.113.10"), wrongPrefix));
    }

    [Fact]
    public void IPv4_mapped_FakeIp_input_and_mapping_are_normalized_to_IPv4_before_lookup()
    {
        var matcher = new RecordingPolicyMatcher();
        FakeIpConfiguration config = FakeIpConfiguration.Create([P("::ffff:198.18.0.0/111")]);
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default, fakeIp: config);
        FakeIpTable table = FakeIpTable.Empty(config).WithMapping(A("::ffff:198.18.1.7"), "Mapped.Example.");

        RouteAssessment assessment = plan.Assess(Query("::ffff:198.18.1.7", "spoofed.example"), table, matcher);

        Assert.Equal(RouteDisposition.Captured, assessment.Disposition);
        Assert.True(assessment.IsFakeIp);
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, assessment.Destination.AddressFamily);
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, assessment.FakeIpVirtualAddress!.AddressFamily);
        Assert.Equal(A("198.18.1.7"), assessment.Destination);
        Assert.Equal(A("198.18.1.7"), assessment.FakeIpVirtualAddress);
        Assert.Equal("mapped.example", assessment.Domain);
        Assert.Equal(DomainOrigin.FakeIpMapping, assessment.DomainOrigin);
        Assert.Contains("IPv4-mapped IPv6", assessment.Trace[0].Message, StringComparison.Ordinal);
        Assert.Contains("normalized to IPv4", assessment.Trace[0].Message, StringComparison.Ordinal);
        Assert.Equal(A("198.18.1.7"), Assert.Single(matcher.Calls).Destination);
        Assert.Equal(new[] { TraceStage.Ingress, TraceStage.FakeIp, TraceStage.Protection, TraceStage.Capture, TraceStage.Policy }, assessment.Trace.Select(step => step.Stage).ToArray());
    }

    [Fact]
    public void FakeIp_table_updates_are_immutable_snapshots_and_removal_does_not_mutate_previous_snapshots()
    {
        FakeIpConfiguration config = StandardFakeIp();
        CapturePlan plan = CapturePlan.Create(CaptureConfiguration.Default, fakeIp: config);
        FakeIpTable empty = FakeIpTable.Empty(config);
        FakeIpTable added = empty.WithMapping(A("198.18.1.7"), "example.com");
        FakeIpTable removed = added.WithoutMapping(A("198.18.1.7"));

        Assert.Equal(RouteDisposition.FakeIpMappingMissing, plan.Assess(Query("198.18.1.7"), empty).Disposition);
        Assert.Equal(RouteDisposition.Captured, plan.Assess(Query("198.18.1.7"), added).Disposition);
        Assert.Equal(RouteDisposition.FakeIpMappingMissing, plan.Assess(Query("198.18.1.7"), removed).Disposition);
        Assert.Empty(empty.Mappings);
        Assert.Single(added.Mappings);
        Assert.Empty(removed.Mappings);
    }

    [Fact]
    public void Non_FakeIp_flows_keep_real_protection_and_domain_origin_semantics_in_an_enabled_plan()
    {
        var matcher = new RecordingPolicyMatcher();
        CapturePlan plan = StandardPlan();

        RouteAssessment explicitDomain = plan.Assess(Query("203.0.113.10", " API.Example. "), null, matcher);
        Assert.Equal(RouteDisposition.Captured, explicitDomain.Disposition);
        Assert.False(explicitDomain.IsFakeIp);
        Assert.Null(explicitDomain.FakeIpVirtualAddress);
        Assert.Equal("api.example", explicitDomain.Domain);
        Assert.Equal(DomainOrigin.ExplicitFact, explicitDomain.DomainOrigin);
        Assert.DoesNotContain(explicitDomain.Trace, step => step.Stage == TraceStage.FakeIp);
        Assert.Equal("api.example", matcher.Calls[^1].Domain);
        Assert.Equal(DomainOrigin.ExplicitFact, matcher.Calls[^1].DomainOrigin);
        Assert.False(matcher.Calls[^1].IsFakeIp);
        Assert.Null(matcher.Calls[^1].FakeIpVirtualAddress);

        RouteAssessment noDomain = plan.Assess(Query("8.8.8.8"), null, matcher);
        Assert.Equal(RouteDisposition.Captured, noDomain.Disposition);
        Assert.Null(noDomain.Domain);
        Assert.Equal(DomainOrigin.None, noDomain.DomainOrigin);
        Assert.Null(matcher.Calls[^1].Domain);
        Assert.Equal(DomainOrigin.None, matcher.Calls[^1].DomainOrigin);

        RouteAssessment privateFlow = plan.Assess(Query("10.0.0.1", "private.example"), null, matcher);
        Assert.Equal(RouteDisposition.ProtectionBypass, privateFlow.Disposition);
        Assert.Equal(ProtectionKind.PrivateNetwork, privateFlow.MatchedProtection?.Kind);
        Assert.Equal("private.example", privateFlow.Domain);
        Assert.Equal(DomainOrigin.ExplicitFact, privateFlow.DomainOrigin);
        Assert.Null(privateFlow.Policy);
        Assert.DoesNotContain(privateFlow.Trace, step => step.Stage == TraceStage.FakeIp);
        Assert.Equal(2, matcher.CallCount);
    }
}
