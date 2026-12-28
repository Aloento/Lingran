// privacy-scan: allow-file ip.public ip.private ip.linklocal ip.cgnat reason="Synthetic policy fixtures use private, link-local, CGNAT and numeric boundary addresses only; no network operations or deployed endpoints"

namespace TsubasaSharp.V1.Policy.Tests;

public sealed class ProtectionAndFakeIpTests
{
    private static PolicyDocument GlobalRouteDocument(string id = "global-protection") => new()
    {
        Id = id,
        Mode = PolicyMode.GlobalProxy,
        GlobalRoutePolicyId = "route",
        ExitPools = [TwoNodes()],
        RoutePolicies = [Route("route", ExitSelector.Smart(1, 1, 1))],
    };

    private static PolicyEvaluationContext HealthyContext() =>
        Context(Healthy("node-a", latencyMs: 5), Healthy("node-b", latencyMs: 20));

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.255.255.254")]
    [InlineData("169.254.10.20")]
    [InlineData("224.0.0.251")]
    [InlineData("255.255.255.255")]
    [InlineData("0.0.0.0")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("ff02::fb")]
    [InlineData("::")]
    public void PlatformProtectedDestinationsStayDirectInGlobalProxyMode(string destination)
    {
        CompiledPolicySnapshot snapshot = Snapshot(GlobalRouteDocument());

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(destination: destination), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal(PolicyDecisionBasis.BuiltinProtection, decision.Basis);
        Assert.Equal(PolicyProtectionKind.PlatformProtected, decision.Protection);
        Assert.Null(decision.MatchedRuleId);
        Assert.Null(decision.Exit);
        Assert.Empty(decision.Trace);
        Assert.True(decision.PermitsDirectEgress);
        Assert.False(decision.UsesPolicyExit);
    }

    [Fact]
    public void PlatformProtectionCannotBeOverriddenByAnEarlierBlockOrRouteRule()
    {
        PolicyDocument document = RuleDocument(
        [
            Rule("reroute-loopback", PolicyMatcher.DestinationPrefix("127.0.0.0/8"), PolicyActionDefinition.Route("route")),
            Rule("block-link-local", PolicyMatcher.DestinationPrefix("169.254.0.0/16"), PolicyActionDefinition.Block()),
            Rule("block-ula", PolicyMatcher.DestinationPrefix("fc00::/7"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ],
            [TwoNodes()],
            [Route("route", ExitSelector.Auto())]);
        CompiledPolicySnapshot snapshot = Snapshot(document);

        PolicyDecision loopback = PolicyEvaluator.Evaluate(snapshot, Facts(destination: "127.0.0.1"), HealthyContext());
        PolicyDecision linkLocal = PolicyEvaluator.Evaluate(snapshot, Facts(destination: "169.254.1.2"), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Direct, loopback.Kind);
        Assert.Equal(PolicyProtectionKind.PlatformProtected, loopback.Protection);
        Assert.Empty(loopback.Trace);
        Assert.Equal(PolicyDecisionKind.Direct, linkLocal.Kind);
        Assert.Equal(PolicyProtectionKind.PlatformProtected, linkLocal.Protection);
        Assert.Empty(linkLocal.Trace);
    }

    [Fact]
    public void DestinationEqualToSourceOrInterfaceAddressIsLocallyProtected()
    {
        FlowFacts sameAsSource = Facts(destination: "203.0.113.10").ToBuilder().SetSourceAddress("203.0.113.10").Build();
        FlowFacts sameAsInterface = Facts(destination: "2001:db8:1::10").ToBuilder()
            .AddInterfaceAddress(IPAddress.Parse("2001:db8:1::10"), "eth0")
            .Build();
        CompiledPolicySnapshot snapshot = Snapshot(GlobalRouteDocument());

        PolicyDecision sourceDecision = PolicyEvaluator.Evaluate(snapshot, sameAsSource, HealthyContext());
        PolicyDecision interfaceDecision = PolicyEvaluator.Evaluate(snapshot, sameAsInterface, HealthyContext());

        Assert.Equal(PolicyDecisionKind.Direct, sourceDecision.Kind);
        Assert.Equal(PolicyProtectionKind.LocalAddress, sourceDecision.Protection);
        Assert.Equal(PolicyDecisionBasis.BuiltinProtection, sourceDecision.Basis);
        Assert.Null(sourceDecision.MatchedRuleId);
        Assert.Equal(PolicyDecisionKind.Direct, interfaceDecision.Kind);
        Assert.Equal(PolicyProtectionKind.LocalAddress, interfaceDecision.Protection);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("100.64.0.1")]
    [InlineData("172.16.0.1")]
    [InlineData("192.168.1.1")]
    [InlineData("fc00::1")]
    [InlineData("fd12:3456::1")]
    public void PrivateDestinationsUsePrivateDefaultDirectInGlobalProxyMode(string destination)
    {
        CompiledPolicySnapshot snapshot = Snapshot(GlobalRouteDocument());

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(destination: destination), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal(PolicyDecisionBasis.PrivateDefaultDirect, decision.Basis);
        Assert.Equal(PolicyProtectionKind.PrivateDefaultDirect, decision.Protection);
        Assert.Null(decision.Exit);
        Assert.Empty(decision.Trace);
    }

    [Fact]
    public void RuleModeTerminalRouteDoesNotReroutePrivateDestination()
    {
        PolicyDocument document = RuleDocument(
        [
            Rule("public-route", PolicyMatcher.DomainExact("public.example"), PolicyActionDefinition.Route("route")),
            CatchAll(PolicyActionDefinition.Route("route")),
        ],
            [TwoNodes()],
            [Route("route", ExitSelector.Auto())]);
        CompiledPolicySnapshot snapshot = Snapshot(document);

        PolicyDecision privateDecision = PolicyEvaluator.Evaluate(snapshot, Facts(destination: "192.168.10.20"), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Direct, privateDecision.Kind);
        Assert.Equal(PolicyDecisionBasis.PrivateDefaultDirect, privateDecision.Basis);
        Assert.Equal(PolicyProtectionKind.PrivateDefaultDirect, privateDecision.Protection);
        Assert.Equal("match", privateDecision.MatchedRuleId);
        Assert.Equal(2, privateDecision.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, privateDecision.Trace[0].Outcome);
        RuleTrace terminal = privateDecision.Trace[^1];
        Assert.Equal(RuleTraceOutcome.Matched, terminal.Outcome);
        Assert.Equal("matched:private-default-direct", terminal.Reason);
        Assert.Null(privateDecision.Exit);
    }

    [Fact]
    public void VisibleExplicitRuleCanRoutePrivateDestinationInRuleMode()
    {
        PolicyDocument document = RuleDocument(
        [
            Rule("lan-to-proxy", PolicyMatcher.DestinationPrefix("192.168.0.0/16"), PolicyActionDefinition.Route("route")),
            CatchAll(PolicyActionDefinition.Direct()),
        ],
            [TwoNodes()],
            [Route("route", ExitSelector.Auto())]);
        CompiledPolicySnapshot snapshot = Snapshot(document);

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(destination: "192.168.10.20"), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Route, decision.Kind);
        Assert.Equal("lan-to-proxy", decision.MatchedRuleId);
        Assert.True(decision.UsesPolicyExit);
        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
    }

    [Fact]
    public void AdditionalPrivateDefaultPrefixIsDirectByDefaultButExplicitlyRoutable()
    {
        PolicyCompileOptions options = new() { AdditionalPrivateDefaultPrefixes = ["203.0.113.0/24"] };
        CompiledPolicySnapshot global = Snapshot(GlobalRouteDocument(), options);
        PolicyDocument ruleDocument = RuleDocument(
        [
            Rule("documentation-net", PolicyMatcher.DestinationPrefix("203.0.113.0/24"), PolicyActionDefinition.Route("route")),
            CatchAll(PolicyActionDefinition.Direct()),
        ],
            [TwoNodes()],
            [Route("route", ExitSelector.Auto())]);
        CompiledPolicySnapshot rule = Snapshot(ruleDocument, options);

        PolicyDecision defaultDecision = PolicyEvaluator.Evaluate(global, Facts(destination: "203.0.113.5"), HealthyContext());
        PolicyDecision explicitDecision = PolicyEvaluator.Evaluate(rule, Facts(destination: "203.0.113.5"), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Direct, defaultDecision.Kind);
        Assert.Equal(PolicyDecisionBasis.PrivateDefaultDirect, defaultDecision.Basis);
        Assert.Equal(PolicyDecisionKind.Route, explicitDecision.Kind);
        Assert.Equal("documentation-net", explicitDecision.MatchedRuleId);
    }

    [Fact]
    public void AdditionalProtectedPrefixCannotBeRoutedByRulesOrGlobalMode()
    {
        PolicyCompileOptions options = new() { AdditionalProtectedPrefixes = ["203.0.113.0/24"] };
        CompiledPolicySnapshot global = Snapshot(GlobalRouteDocument(), options);
        PolicyDocument ruleDocument = RuleDocument(
        [
            Rule("try-route", PolicyMatcher.DestinationPrefix("203.0.113.0/24"), PolicyActionDefinition.Route("route")),
            CatchAll(PolicyActionDefinition.Direct()),
        ],
            [TwoNodes()],
            [Route("route", ExitSelector.Auto())]);
        CompiledPolicySnapshot rule = Snapshot(ruleDocument, options);

        PolicyDecision globalDecision = PolicyEvaluator.Evaluate(global, Facts(destination: "203.0.113.5"), HealthyContext());
        PolicyDecision ruleDecision = PolicyEvaluator.Evaluate(rule, Facts(destination: "203.0.113.5"), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Direct, globalDecision.Kind);
        Assert.Equal(PolicyProtectionKind.PlatformProtected, globalDecision.Protection);
        Assert.Equal(PolicyDecisionBasis.BuiltinProtection, globalDecision.Basis);
        Assert.Equal(PolicyDecisionKind.Direct, ruleDecision.Kind);
        Assert.Equal(PolicyProtectionKind.PlatformProtected, ruleDecision.Protection);
        Assert.Empty(ruleDecision.Trace);
    }

    [Theory]
    [InlineData("198.18.0.1")]
    [InlineData("198.18.255.255")]
    [InlineData("198.19.0.0")]
    [InlineData("198.19.255.255")]
    public void FakeIpRangeWithoutMappingFailsClosedInsteadOfDirect(string destination)
    {
        CompiledPolicySnapshot snapshot = Snapshot(GlobalRouteDocument());

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(destination: destination), HealthyContext());

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.FakeIpUnmapped, decision.Failure!.Kind);
        Assert.Null(decision.Exit);
        Assert.Empty(decision.Trace);
        Assert.False(decision.PermitsDirectEgress);
    }

    [Fact]
    public void FakeIpOutsideRangeUsesOrdinaryRules()
    {
        CompiledPolicySnapshot snapshot = Snapshot(GlobalRouteDocument());

        PolicyDecision before = PolicyEvaluator.Evaluate(snapshot, Facts(destination: "198.17.255.255"), HealthyContext());
        PolicyDecision after = PolicyEvaluator.Evaluate(snapshot, Facts(destination: "198.20.0.0"), HealthyContext());

        Assert.Equal(PolicyDecisionKind.Route, before.Kind);
        Assert.Equal(PolicyDecisionKind.Route, after.Kind);
        Assert.NotEqual(PolicyProtectionKind.PrivateDefaultDirect, before.Protection);
        Assert.NotEqual(PolicyProtectionKind.PrivateDefaultDirect, after.Protection);
    }

    [Fact]
    public void FakeIpUnmappedFailsClosedEvenInExplicitDirectMode()
    {
        CompiledPolicySnapshot snapshot = Snapshot(new PolicyDocument { Id = "direct-all", Mode = PolicyMode.ExplicitDirect });

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(destination: "198.18.0.5"), Context());

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.FakeIpUnmapped, decision.Failure!.Kind);
        Assert.Null(decision.MatchedRuleId);
        Assert.False(decision.PermitsDirectEgress);
    }

    [Theory]
    [InlineData(FakeIpBindingState.Expired, PolicyFailureKind.FakeIpExpired)]
    [InlineData(FakeIpBindingState.ForeignSession, PolicyFailureKind.FakeIpForeignSession)]
    public void NonActiveFakeIpBindingFailsClosedWithDistinctReason(FakeIpBindingState state, PolicyFailureKind expected)
    {
        CompiledPolicySnapshot snapshot = Snapshot(GlobalRouteDocument());
        FlowFacts facts = Facts(destination: "198.18.0.8").ToBuilder()
            .SetFakeIpBinding(new FakeIpBinding("api.example.com", IPAddress.Parse("198.18.0.8"), state: state, sessionId: "other"))
            .Build();

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, HealthyContext());

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(expected, decision.Failure!.Kind);
        Assert.Null(decision.Exit);
        Assert.Empty(decision.Trace);
    }

    [Fact]
    public void FakeIpBindingForDifferentVirtualAddressIsRejectedAsMismatch()
    {
        CompiledPolicySnapshot snapshot = Snapshot(GlobalRouteDocument());
        FlowFacts facts = Facts(destination: "198.18.0.8").ToBuilder()
            .SetFakeIpBinding(new FakeIpBinding("api.example.com", IPAddress.Parse("198.18.0.9")))
            .Build();

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, HealthyContext());

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.FakeIpBindingMismatch, decision.Failure!.Kind);
        Assert.Null(decision.Exit);
    }

    [Fact]
    public void FakeIpBindingConstructorValidatesVirtualRangeAndTargetDomain()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new FakeIpBinding("api.example.com", IPAddress.Parse("203.0.113.42")));
        Assert.Throws<ArgumentException>(() => new FakeIpBinding("not a domain", IPAddress.Parse("198.18.0.1")));
        FakeIpBinding mapped = new("api.example.com", IPAddress.Parse("::ffff:198.18.0.1"), IPAddress.Parse("::ffff:203.0.113.42"));
        Assert.Equal("198.18.0.1", mapped.VirtualAddress.ToString());
        Assert.Equal("203.0.113.42", mapped.ResolvedAddress!.ToString());
    }

    [Fact]
    public void ActiveFakeIpIsVirtualAndNeverClassifiedPrivateOrDirect()
    {
        PolicyDocument document = RuleDocument(
        [
            Rule("allocated-domain", PolicyMatcher.DomainExact("api.example.com"), PolicyActionDefinition.Route("route")),
            Rule("virtual-range-ip", PolicyMatcher.DestinationPrefix("198.18.0.0/15"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ],
            [TwoNodes()],
            [Route("route", ExitSelector.Auto())]);
        CompiledPolicySnapshot snapshot = Snapshot(document);
        FlowFacts facts = Facts(destination: "198.18.0.10").ToBuilder()
            .SetFakeIpBinding(new FakeIpBinding("api.example.com", IPAddress.Parse("198.18.0.10"), IPAddress.Parse("203.0.113.42"), sessionId: "session-1"))
            .Build();

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, HealthyContext());

        Assert.Equal(PolicyDecisionKind.Route, decision.Kind);
        Assert.Equal("allocated-domain", decision.MatchedRuleId);
        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
        Assert.Equal(PolicyProtectionKind.None, decision.Protection);
        Assert.Equal(PolicyDecisionBasis.Rule, decision.Basis);
    }

    [Fact]
    public void ActiveFakeIpAllocationSuppliesDomainEvidenceAndIpMatcherStillSeesVirtualDestination()
    {
        CompiledPolicySnapshot snapshot = Snapshot(RuleDocument(
        [
            Rule("allocated-domain", PolicyMatcher.DomainExact("api.example.com"), PolicyActionDefinition.Direct()),
            Rule("virtual-range-ip", PolicyMatcher.DestinationPrefix("198.18.0.0/15"), PolicyActionDefinition.Block()),
            Rule("resolved-target-ip", PolicyMatcher.DestinationPrefix("203.0.113.42/32"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]));
        FlowFacts otherAllocation = Facts(destination: "198.18.0.10").ToBuilder()
            .SetFakeIpBinding(new FakeIpBinding("other.example.com", IPAddress.Parse("198.18.0.10"), IPAddress.Parse("203.0.113.42")))
            .Build();
        FlowFacts allocated = Facts(destination: "198.18.0.10").ToBuilder()
            .SetFakeIpBinding(new FakeIpBinding("api.example.com", IPAddress.Parse("198.18.0.10")))
            .Build();

        PolicyDecision ipRule = PolicyEvaluator.Evaluate(snapshot, otherAllocation);
        PolicyDecision domainRule = PolicyEvaluator.Evaluate(snapshot, allocated);

        Assert.Equal(PolicyDecisionKind.Block, ipRule.Kind);
        Assert.Equal("virtual-range-ip", ipRule.MatchedRuleId);
        Assert.Equal(PolicyDecisionKind.Direct, domainRule.Kind);
        Assert.Equal("allocated-domain", domainRule.MatchedRuleId);
        Assert.NotEqual("resolved-target-ip", ipRule.MatchedRuleId);
    }

    [Fact]
    public void ExplicitRequestDomainOutranksActiveFakeIpAllocationAndResolvedL3Clues()
    {
        CompiledPolicySnapshot snapshot = Snapshot(RuleDocument(
        [
            Rule("explicit", PolicyMatcher.DomainExact("request.example"), PolicyActionDefinition.Direct()),
            Rule("fake-allocation", PolicyMatcher.DomainSuffix("fake.example"), PolicyActionDefinition.Block()),
            Rule("resolved", PolicyMatcher.DomainExact("sni.example"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]));
        FlowFacts withExplicit = Facts(domain: "request.example", destination: "198.18.0.10").ToBuilder()
            .AddResolvedL3Domain("sni.example")
            .SetFakeIpBinding(new FakeIpBinding("fake.example", IPAddress.Parse("198.18.0.10")))
            .Build();
        FlowFacts withoutExplicit = Facts(destination: "198.18.0.10").ToBuilder()
            .AddResolvedL3Domain("sni.example")
            .SetFakeIpBinding(new FakeIpBinding("fake.example", IPAddress.Parse("198.18.0.10")))
            .Build();

        PolicyDecision explicitDecision = PolicyEvaluator.Evaluate(snapshot, withExplicit);
        PolicyDecision fakeDecision = PolicyEvaluator.Evaluate(snapshot, withoutExplicit);

        Assert.Equal(PolicyDecisionKind.Direct, explicitDecision.Kind);
        Assert.Equal("explicit", explicitDecision.MatchedRuleId);
        Assert.Equal(PolicyDecisionKind.Block, fakeDecision.Kind);
        Assert.Equal("fake-allocation", fakeDecision.MatchedRuleId);
    }

    [Fact]
    public void SearchOrderOfRulesIsPreservedAfterFakeIpDomainEvidence()
    {
        CompiledPolicySnapshot snapshot = Snapshot(RuleDocument(
        [
            Rule("first-block", PolicyMatcher.DomainExact("first.example"), PolicyActionDefinition.Block()),
            Rule("second-reject", PolicyMatcher.DomainExact("second.example"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]));
        FlowFacts facts = Facts(destination: "198.18.0.10").ToBuilder()
            .SetFakeIpBinding(new FakeIpBinding("second.example", IPAddress.Parse("198.18.0.10")))
            .Build();

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts);

        Assert.Equal(PolicyDecisionKind.Reject, decision.Kind);
        Assert.Equal("second-reject", decision.MatchedRuleId);
        Assert.Collection(decision.Trace,
            t => Assert.Equal(RuleTraceOutcome.SkippedNotMatched, t.Outcome),
            t => Assert.Equal(RuleTraceOutcome.Matched, t.Outcome));
    }
}
