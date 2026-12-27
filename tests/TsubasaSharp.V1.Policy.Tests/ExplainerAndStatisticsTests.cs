using System.Globalization;

namespace TsubasaSharp.V1.Policy.Tests;

public sealed class ExplainerAndStatisticsTests
{
    [Fact]
    public void FirstMatchStopsRuleEvaluationAndExplanationListsUnexaminedRules()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("does-not-match", PolicyMatcher.DomainSuffix("other.example"), PolicyActionDefinition.Block()),
            Rule("first-match", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Reject()),
            Rule("never-reached", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Direct()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, Facts(domain: "api.example.com"));

        Assert.Equal(PolicyDecisionKind.Reject, decision.Kind);
        Assert.Equal("first-match", decision.MatchedRuleId);
        Assert.Equal(1, decision.MatchedRuleIndex);
        Assert.Equal(2, decision.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedNotMatched, decision.Trace[0].Outcome);
        Assert.Equal("does-not-match", decision.Trace[0].RuleId);
        Assert.Equal(RuleTraceOutcome.Matched, decision.Trace[1].Outcome);
        Assert.Equal("first-match", decision.Trace[1].RuleId);
        Assert.Equal("matched:first-match", decision.Trace[1].Reason);
        Assert.False(decision.PermitsDirectEgress);
        Assert.False(decision.UsesPolicyExit);

        string explanation = PolicyExplainer.Explain(snapshot, decision);

        Assert.Contains("Decision: Reject", explanation, StringComparison.Ordinal);
        Assert.Contains("Matched rule: [1] first-match", explanation, StringComparison.Ordinal);
        Assert.Contains("Rule evaluation (in order; stops at first match or fail-closed matcher failure):", explanation, StringComparison.Ordinal);
        Assert.Contains("  [0] does-not-match: SkippedNotMatched", explanation, StringComparison.Ordinal);
        Assert.Contains("  [1] first-match: Matched (matched:first-match)", explanation, StringComparison.Ordinal);
        Assert.Contains("Rules not evaluated (evaluation stopped earlier):", explanation, StringComparison.Ordinal);
        Assert.Contains("  [2] never-reached: not-evaluated", explanation, StringComparison.Ordinal);
        Assert.Contains("  [3] match: not-evaluated", explanation, StringComparison.Ordinal);
        string withFacts = PolicyExplainer.Explain(snapshot, Facts(domain: "api.example.com"), decision);
        Assert.Equal(explanation, PolicyExplainer.Explain(snapshot, decision));
        Assert.Equal(withFacts, PolicyExplainer.Explain(snapshot, Facts(domain: "api.example.com"), decision));
        Assert.Contains("domain: api.example.com; source=ExplicitRequest; priority=300", withFacts, StringComparison.Ordinal);
        Assert.DoesNotContain("not-evaluated", PolicyExplainer.Explain(decision), StringComparison.Ordinal);
    }

    [Fact]
    public void ExplanationShowsSkippedUnknownRuleMissingFactAndThenTerminalMatch()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule(
                "needs-port",
                PolicyMatcher.And(PolicyMatcher.DomainSuffix("example.com"), PolicyMatcher.DestinationPort(443)),
                PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);
        FlowFacts facts = Facts(domain: "api.example.com");

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts);

        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal("match", decision.MatchedRuleId);
        Assert.Equal(1, decision.MatchedRuleIndex);
        Assert.Equal(2, decision.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, decision.Trace[0].Outcome);
        Assert.Equal(0, decision.Trace[0].Index);
        Assert.Equal("needs-port", decision.Trace[0].RuleId);
        Assert.Equal(RuleTraceOutcome.Matched, decision.Trace[1].Outcome);
        Assert.Equal(MatcherTraceStatus.Unknown, decision.Trace[0].Matcher.Status);

        string explanation = PolicyExplainer.Explain(snapshot, facts, decision);

        Assert.Contains("  [0] needs-port: SkippedUnknown", explanation, StringComparison.Ordinal);
        Assert.Contains("  [1] match: Matched (matched:first-match)", explanation, StringComparison.Ordinal);
        Assert.Contains("missing:destination-port", explanation, StringComparison.Ordinal);
        Assert.Contains("-> Unknown: missing:destination-port", explanation, StringComparison.Ordinal);
        Assert.Contains("domain: api.example.com; source=ExplicitRequest; priority=300", explanation, StringComparison.Ordinal);
        Assert.Contains("destination port: unknown", explanation, StringComparison.Ordinal);
        Assert.DoesNotContain("Rules not evaluated", explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void RouteExplanationShowsSelectedExitAndEveryCandidateAssessment()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
            [Rule("route-any", PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route"))],
            [TwoNodes()],
            [Route("route", ExitSelector.Auto())]);
        FlowFacts facts = Facts(domain: "api.example.com");
        PolicyEvaluationContext context = Context(Healthy("node-a", latencyMs: 30), Healthy("node-b", latencyMs: 10));

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, context);

        Assert.Equal(PolicyDecisionKind.Route, decision.Kind);
        Assert.True(decision.UsesPolicyExit);
        Assert.False(decision.PermitsDirectEgress);
        Assert.Equal("node-b", decision.Exit!.SelectedNodeId);

        string explanation = PolicyExplainer.Explain(snapshot, facts, decision);

        Assert.Contains("Exit selection: status=Selected; routePolicy=route; pool=pool; selector=Auto", explanation, StringComparison.Ordinal);
        Assert.Contains("Selected exit: node-b", explanation, StringComparison.Ordinal);
        Assert.Contains("Exit candidate assessments:", explanation, StringComparison.Ordinal);
        Assert.Contains("  - node-a: health=Healthy; eligible=yes; stickyPreserved=no; reason=", explanation, StringComparison.Ordinal);
        Assert.Contains("  - node-b: health=Healthy; eligible=yes; stickyPreserved=no; reason=", explanation, StringComparison.Ordinal);
        Assert.Contains("latencyMs=30", explanation, StringComparison.Ordinal);
        Assert.Contains("latencyMs=10", explanation, StringComparison.Ordinal);
        Assert.Contains("Warnings: none", explanation, StringComparison.Ordinal);
        Assert.Contains("Failure: none", explanation, StringComparison.Ordinal);
        Assert.Contains("Action: Route -> route policy 'route'", explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void ManualUnconfirmedFailureExplanationContainsFailureWarningsAndCandidateReasons()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
            [Rule("route-manual", PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-manual"))],
            [TwoNodes()],
            [Route("route-manual", ExitSelector.Manual("node-a"))]);
        FlowFacts facts = Facts(domain: "api.example.com");

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, context: new PolicyEvaluationContext());

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.True(decision.IsFailClosed);
        Assert.False(decision.PermitsDirectEgress);
        Assert.Equal(PolicyFailureKind.ManualConfirmationRequired, decision.Failure!.Kind);
        PolicyWarning warning = Assert.Single(decision.Warnings);
        Assert.Equal(PolicyWarningCode.ManualExitNotHealthy, warning.Code);

        string explanation = PolicyExplainer.Explain(snapshot, facts, decision);

        Assert.Contains("Decision: FailClosed", explanation, StringComparison.Ordinal);
        Assert.Contains("Failure: ManualConfirmationRequired:", explanation, StringComparison.Ordinal);
        Assert.Contains("Exit selection: status=Failed; routePolicy=route-manual; pool=pool; selector=Manual", explanation, StringComparison.Ordinal);
        Assert.DoesNotContain("Selected exit:", explanation, StringComparison.Ordinal);
        Assert.Contains("  - node-a: health=Unknown; eligible=yes; stickyPreserved=no; reason=selected:manual-forced", explanation, StringComparison.Ordinal);
        Assert.Contains("  - node-b: health=Unknown; eligible=no; stickyPreserved=no; reason=not-selected:manual-selector", explanation, StringComparison.Ordinal);
        Assert.Contains("Warnings (1):", explanation, StringComparison.Ordinal);
        Assert.Contains("[ManualExitNotHealthy]", explanation, StringComparison.Ordinal);
        Assert.Contains("[routePolicy=route-manual]", explanation, StringComparison.Ordinal);
        Assert.Contains("[exit=node-a]", explanation, StringComparison.Ordinal);
        Assert.Contains("Action: Route -> route policy 'route-manual'", explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void ExplainFactsRendersSuppliedValuesNormalizationSourcesAndPriorities()
    {
        FlowFactsBuilder builder = new();
        builder.AddTlsSniDomain("API.Example.COM")
            .SetDestinationAddress("2001:0db8:0:0:0:0:0:1")
            .SetDestinationPort(443);
        FlowFacts facts = builder.Build();

        string text = PolicyExplainer.ExplainFacts(facts);

        Assert.Contains("Flow facts (caller supplied; evaluation performs no resolution or probing):", text, StringComparison.Ordinal);
        Assert.Contains("  domain: api.example.com; source=TlsSni; priority=240", text, StringComparison.Ordinal);
        Assert.Contains("    evidence: value=api.example.com; source=TlsSni; priority=240", text, StringComparison.Ordinal);
        Assert.Contains("  destination IP: 2001:db8::1; source=PacketHeader; priority=", text, StringComparison.Ordinal);
        Assert.Contains("  destination port: 443; source=PacketHeader; priority=", text, StringComparison.Ordinal);
        Assert.Contains("  destination port: 443;", text, StringComparison.Ordinal);
    }

    [Fact]
    public void AmbiguousDomainEvidenceIsShownAndDomainRulesAreSkippedUnknown()
    {
        FlowFactsBuilder builder = new();
        builder.AddResolvedL3Domain("a.example", "resolver-a")
            .AddResolvedL3Domain("b.example", "resolver-b");
        FlowFacts facts = builder.Build();
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("exact-rule", PolicyMatcher.DomainExact("a.example"), PolicyActionDefinition.Block()),
            Rule("suffix-rule", PolicyMatcher.DomainSuffix("a.example"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);

        PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts);
        string factsText = PolicyExplainer.ExplainFacts(facts);
        string explanation = PolicyExplainer.Explain(snapshot, facts, decision);

        Assert.True(facts.Domain.IsAmbiguous);
        Assert.False(facts.Domain.IsKnown);
        Assert.Equal(2, facts.Domain.Candidates.Length);
        Assert.Contains("domain: ambiguous; conflicting same-priority evidence; dependent conditions are undecidable", factsText, StringComparison.Ordinal);
        Assert.Contains("evidence: value=a.example; source=ResolvedL3; priority=", factsText, StringComparison.Ordinal);
        Assert.Contains("evidence: value=b.example; source=ResolvedL3; priority=", factsText, StringComparison.Ordinal);
        Assert.DoesNotContain("  domain: a.example;", factsText, StringComparison.Ordinal);
        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.Equal("match", decision.MatchedRuleId);
        Assert.Equal(3, decision.Trace.Length);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, decision.Trace[0].Outcome);
        Assert.Equal(RuleTraceOutcome.SkippedUnknown, decision.Trace[1].Outcome);
        Assert.Equal(RuleTraceOutcome.Matched, decision.Trace[2].Outcome);
        Assert.Equal(MatcherTraceStatus.Unknown, decision.Trace[0].Matcher.Status);
        Assert.Equal("domain:ambiguous", decision.Trace[0].Matcher.Reason);
        Assert.Contains("domain: ambiguous; conflicting same-priority evidence; dependent conditions are undecidable", explanation, StringComparison.Ordinal);
        Assert.Contains("  [0] exact-rule: SkippedUnknown", explanation, StringComparison.Ordinal);
        Assert.Contains("  [1] suffix-rule: SkippedUnknown", explanation, StringComparison.Ordinal);
        Assert.Contains("  [2] match: Matched (matched:first-match)", explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void EmptyFactsExplainEveryFactAsUnknown()
    {
        string text = PolicyExplainer.ExplainFacts(FlowFacts.Empty);

        Assert.Contains("  domain: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  destination IP: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  source IP: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  destination port: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  source port: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  transport: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  application protocol clue: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  process: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  package: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  network type: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  Wi-Fi SSID: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  interface: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  interface addresses: unknown", text, StringComparison.Ordinal);
        Assert.Contains("  Fake-IP binding: none supplied", text, StringComparison.Ordinal);
        Assert.DoesNotContain("evidence:", text, StringComparison.Ordinal);
    }

    [Fact]
    public void NullInputsProduceExplicitPlaceholderText()
    {
        CompiledPolicySnapshot snapshot = Snapshot(RuleDocument([CatchAll(PolicyActionDefinition.Direct())]));

        Assert.Equal("No policy decision.", PolicyExplainer.Explain((PolicyDecision?)null));
        Assert.Equal("No policy assignment.", PolicyExplainer.Explain((PolicyAssignment?)null));
        Assert.Equal("No policy decision.", PolicyExplainer.Explain((CompiledPolicySnapshot?)null, null));
        Assert.Equal("No policy decision.", PolicyExplainer.Explain((PolicyDecision?)null, FlowFacts.Empty));
        Assert.Equal("No policy decision.", PolicyExplainer.Explain(snapshot, FlowFacts.Empty, null));
        Assert.Equal("Flow facts: not supplied." + Environment.NewLine, PolicyExplainer.ExplainFacts(null));
    }

    [Fact]
    public void ExplainAssignmentIncludesGenerationAndPinnedPolicyAndRepeatsDeterministically()
    {
        PolicyHandler handler = new();
        PolicyDocument document = RuleDocument([CatchAll(PolicyActionDefinition.Direct())], id: "assigned-policy");
        PolicyPublishResult published = handler.Publish(document);
        Assert.True(published.Succeeded);
        PolicyAssignment assignment = handler.Evaluate(Facts(domain: "api.example.com"));

        string first = PolicyExplainer.Explain(assignment);
        string second = PolicyExplainer.Explain(assignment);

        Assert.Equal(first, second);
        Assert.Contains("Policy: assigned-policy", first, StringComparison.Ordinal);
        Assert.Contains("Snapshot generation: 1", first, StringComparison.Ordinal);
        Assert.Contains("Snapshot fingerprint: " + assignment.Decision.SnapshotFingerprint, first, StringComparison.Ordinal);
        Assert.Contains("Decision: Direct", first, StringComparison.Ordinal);
        Assert.Contains("Matched rule: [0] match", first, StringComparison.Ordinal);
        Assert.Contains("Mode: RuleBased", first, StringComparison.Ordinal);
        Assert.Contains("Decision basis: Rule", first, StringComparison.Ordinal);
        Assert.Contains("Flow facts: not supplied.", first, StringComparison.Ordinal);
    }

    [Fact]
    public void ExplanationNumbersUseInvariantCulture()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
            [Rule("route-any", PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route"))],
            [TwoNodes()],
            [Route("route", ExitSelector.Smart())]);
        FlowFacts facts = Facts(domain: "api.example.com");
        PolicyEvaluationContext context = Context(Healthy("node-a", latencyMs: 30), Healthy("node-b", latencyMs: 10));
        CultureInfo original = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("de-DE");
            PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, context);
            string explanation = PolicyExplainer.Explain(snapshot, facts, decision);

            Assert.Contains("latencyMs=30", explanation, StringComparison.Ordinal);
            Assert.Contains("latencyMs=10", explanation, StringComparison.Ordinal);
            Assert.DoesNotContain("latencyMs=30,0", explanation, StringComparison.Ordinal);
            Assert.Contains("score=", explanation, StringComparison.Ordinal);
            Assert.DoesNotContain("score=0,", explanation, StringComparison.Ordinal);
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }
    }

    [Fact]
    public void StatisticsGroupAllDecisionKindsRulesFailuresWarningsAndReset()
    {
        PolicyDecision direct = PolicyEvaluator.Evaluate(
            Snapshot(RuleDocument([CatchAll(PolicyActionDefinition.Direct())], id: "direct-document")),
            Facts(domain: "outside.example"));
        PolicyDecision block = PolicyEvaluator.Evaluate(
            RuleSnapshot(
            [
                Rule("block-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Block()),
                CatchAll(PolicyActionDefinition.Direct()),
            ]),
            Facts(domain: "api.example.com"));
        PolicyDecision reject = PolicyEvaluator.Evaluate(
            RuleSnapshot(
            [
                Rule("reject-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Reject()),
                CatchAll(PolicyActionDefinition.Direct()),
            ]),
            Facts(domain: "api.example.com"));
        PolicyDecision dns = PolicyEvaluator.Evaluate(
            RuleSnapshot(
            [
                Rule("dns-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Dns("custom-doh")),
                CatchAll(PolicyActionDefinition.Direct()),
            ]),
            Facts(domain: "api.example.com"));
        PolicyDecision route = PolicyEvaluator.Evaluate(
            RuleSnapshot(
                [Rule("route-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Route("route-auto")), CatchAll(PolicyActionDefinition.Direct())],
                [TwoNodes()],
                [Route("route-auto", ExitSelector.Auto())]),
            Facts(domain: "api.example.com"),
            Context(Healthy("node-a", latencyMs: 5), Healthy("node-b", latencyMs: 30)));
        PolicyDecision noSnapshot = PolicyEvaluator.Evaluate(null, Facts(domain: "api.example.com"), Context(Healthy("node-a")));
        PolicyDecision manualFailure = PolicyEvaluator.Evaluate(
            RuleSnapshot(
                [Rule("route-manual", PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-manual"))],
                [TwoNodes()],
                [Route("route-manual", ExitSelector.Manual("node-a"))]),
            Facts(domain: "api.example.com"),
            context: new PolicyEvaluationContext());
        PolicyDecision[] decisions = [direct, block, reject, dns, route, noSnapshot, manualFailure];

        Assert.Equal(PolicyDecisionKind.Direct, direct.Kind);
        Assert.Equal(PolicyDecisionKind.Block, block.Kind);
        Assert.Equal(PolicyDecisionKind.Reject, reject.Kind);
        Assert.Equal(PolicyDecisionKind.Dns, dns.Kind);
        Assert.Equal(PolicyDecisionKind.Route, route.Kind);
        Assert.Equal(PolicyDecisionKind.FailClosed, noSnapshot.Kind);
        Assert.Equal(PolicyFailureKind.NoSnapshotLoaded, noSnapshot.Failure!.Kind);
        Assert.Equal(PolicyDecisionKind.FailClosed, manualFailure.Kind);
        Assert.Equal(PolicyFailureKind.ManualConfirmationRequired, manualFailure.Failure!.Kind);
        Assert.Equal(PolicyWarningCode.ManualExitNotHealthy, Assert.Single(manualFailure.Warnings).Code);

        PolicyStatistics statistics = new();
        Assert.Equal(0, statistics.TotalDecisions);
        foreach (PolicyDecision decision in decisions)
        {
            statistics.Record(decision);
        }

        statistics.Record(null);
        PolicyStatisticsSnapshot snapshot = statistics.GetSnapshot();

        Assert.Equal(7, statistics.TotalDecisions);
        Assert.Equal(7, snapshot.TotalDecisions);
        Assert.Equal(1, snapshot.DirectDecisions);
        Assert.Equal(1, snapshot.BlockDecisions);
        Assert.Equal(1, snapshot.RejectDecisions);
        Assert.Equal(1, snapshot.DnsDecisions);
        Assert.Equal(1, snapshot.RouteDecisions);
        Assert.Equal(2, snapshot.FailClosedDecisions);
        Assert.Equal(1, statistics.GetCount(PolicyDecisionKind.Direct));
        Assert.Equal(1, statistics.GetCount(PolicyDecisionKind.Block));
        Assert.Equal(1, statistics.GetCount(PolicyDecisionKind.Reject));
        Assert.Equal(1, statistics.GetCount(PolicyDecisionKind.Dns));
        Assert.Equal(1, statistics.GetCount(PolicyDecisionKind.Route));
        Assert.Equal(2, statistics.GetCount(PolicyDecisionKind.FailClosed));
        Assert.Equal(1, snapshot.DecisionsByRule["block-example"]);
        Assert.Equal(1, snapshot.DecisionsByRule["reject-example"]);
        Assert.Equal(1, snapshot.DecisionsByRule["dns-example"]);
        Assert.Equal(1, snapshot.DecisionsByRule["route-example"]);
        Assert.Equal(1, snapshot.FailClosedByFailure[PolicyFailureKind.NoSnapshotLoaded]);
        Assert.Equal(1, snapshot.FailClosedByFailure[PolicyFailureKind.ManualConfirmationRequired]);
        Assert.Equal(1, snapshot.WarningsByCode[PolicyWarningCode.ManualExitNotHealthy]);
        Dictionary<string, long> expectedRuleCounts = decisions
            .Where(d => d.MatchedRuleId is not null)
            .GroupBy(d => d.MatchedRuleId!)
            .ToDictionary(g => g.Key, g => (long)g.Count(), StringComparer.Ordinal);
        Assert.Equal(expectedRuleCounts.Count, snapshot.DecisionsByRule.Count);
        foreach (KeyValuePair<string, long> expected in expectedRuleCounts)
        {
            Assert.Equal(expected.Value, snapshot.DecisionsByRule[expected.Key]);
        }

        // A side-table snapshot is immutable and independent from later recording.
        statistics.Record(direct);
        Assert.Equal(7, snapshot.TotalDecisions);
        Assert.Equal(1, snapshot.DirectDecisions);
        Assert.Equal(8, statistics.TotalDecisions);

        statistics.Reset();
        PolicyStatisticsSnapshot cleared = statistics.GetSnapshot();
        Assert.Equal(0, statistics.TotalDecisions);
        Assert.Equal(0, cleared.TotalDecisions);
        foreach (PolicyDecisionKind kind in Enum.GetValues<PolicyDecisionKind>())
        {
            Assert.Equal(0, GetSnapshotCount(cleared, kind));
            Assert.Equal(0, statistics.GetCount(kind));
        }

        Assert.Empty(cleared.DecisionsByRule);
        Assert.Empty(cleared.FailClosedByFailure);
        Assert.Empty(cleared.WarningsByCode);
    }

    [Fact]
    public void StatisticsRemainConsistentUnderConcurrentRecordingAndDoNotAffectPolicies()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
        [
            Rule("block-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ]);
        FlowFacts facts = Facts(domain: "api.example.com");
        PolicyDecision block = PolicyEvaluator.Evaluate(snapshot, facts);
        PolicyDecision failClosed = PolicyEvaluator.Evaluate(null, facts);
        PolicyDecision[] decisions = [block, failClosed, block, block, failClosed];
        const int iterations = 5000;
        Dictionary<PolicyDecisionKind, long> expectedByKind = decisions
            .GroupBy(d => d.Kind)
            .ToDictionary(g => g.Key, g => (long)g.Count() * (iterations / decisions.Length));
        for (int i = 0; i < iterations % decisions.Length; i++)
        {
            PolicyDecisionKind kind = decisions[i].Kind;
            expectedByKind[kind] = expectedByKind.GetValueOrDefault(kind) + 1;
        }

        PolicyStatistics statistics = new();
        Parallel.For(0, iterations, i => statistics.Record(decisions[i % decisions.Length]));

        PolicyStatisticsSnapshot recorded = statistics.GetSnapshot();
        Assert.Equal(iterations, statistics.TotalDecisions);
        Assert.Equal(iterations, recorded.TotalDecisions);
        foreach (KeyValuePair<PolicyDecisionKind, long> expected in expectedByKind)
        {
            Assert.Equal(expected.Value, statistics.GetCount(expected.Key));
        }

        Assert.Equal(3L * (iterations / decisions.Length), recorded.DecisionsByRule["block-example"]);
        Assert.Equal(2L * (iterations / decisions.Length), recorded.FailClosedByFailure[PolicyFailureKind.NoSnapshotLoaded]);

        string fingerprintBefore = snapshot.Fingerprint;
        int ruleCountBefore = snapshot.Rules.Length;
        PolicyDecision afterRecording = PolicyEvaluator.Evaluate(snapshot, facts);
        Assert.Equal(fingerprintBefore, snapshot.Fingerprint);
        Assert.Equal(ruleCountBefore, snapshot.Rules.Length);
        Assert.Equal(block.Kind, afterRecording.Kind);
        Assert.Equal(block.MatchedRuleId, afterRecording.MatchedRuleId);
        Assert.Equal(block.SnapshotFingerprint, afterRecording.SnapshotFingerprint);
    }

    private static long GetSnapshotCount(PolicyStatisticsSnapshot snapshot, PolicyDecisionKind kind) => kind switch
    {
        PolicyDecisionKind.Direct => snapshot.DirectDecisions,
        PolicyDecisionKind.Block => snapshot.BlockDecisions,
        PolicyDecisionKind.Reject => snapshot.RejectDecisions,
        PolicyDecisionKind.Dns => snapshot.DnsDecisions,
        PolicyDecisionKind.Route => snapshot.RouteDecisions,
        PolicyDecisionKind.FailClosed => snapshot.FailClosedDecisions,
        _ => 0,
    };
}
