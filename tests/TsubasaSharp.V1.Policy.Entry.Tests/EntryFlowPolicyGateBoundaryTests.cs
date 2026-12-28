namespace TsubasaSharp.V1.Policy.Entry.Tests;

public sealed class EntryFlowPolicyGateBoundaryTests
{
    [Fact]
    public async Task Unsupported_ruleset_matcher_fails_closed_and_never_delegates()
    {
        EntryPolicySnapshotProvider provider = new();
        PolicyDocument document = GateFixtures.Document(
            "gate-unsupported-ruleset",
            GateFixtures.Rule(
                "provisional-adguard-rule",
                PolicyMatcher.RuleSet("provisional-adguard", "v-provisional-1"),
                PolicyActionDefinition.Block()),
            GateFixtures.CatchAll(PolicyActionDefinition.Direct(), "default-direct"));
        GateFixtures.Publish(
            provider,
            document,
            "unsupported-ruleset-generation",
            new PolicyCompileOptions { RuleSets = new UnsupportedRuleSetCatalog() });
        RecordingDispatcher downstream = new();
        List<EntryPolicyEvaluation> observed = [];
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions { Observer = evaluation => observed.Add(evaluation) });

        EntryFlowDispatchException exception = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
        {
            await gate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });

        Assert.Equal(EntryFlowFailure.Denied, exception.Failure);
        EntryPolicyEvaluation evaluation = Assert.Single(observed);
        Assert.Equal(EntryPolicyDisposition.FailClosed, evaluation.Disposition);
        Assert.False(evaluation.CanDelegate);
        Assert.Equal(PolicyDecisionKind.FailClosed, evaluation.Decision!.Kind);
        Assert.Equal(PolicyFailureKind.MatcherUnsupported, evaluation.Failure!.Kind);
        Assert.Contains("Matcher for rule 'provisional-adguard-rule' is unsupported at evaluation time:", evaluation.Failure.Message, StringComparison.Ordinal);
        RuleTrace trace = Assert.Single(evaluation.Decision.Trace);
        Assert.Equal("provisional-adguard-rule", trace.RuleId);
        Assert.Equal(RuleTraceOutcome.Failed, trace.Outcome);
        Assert.Equal("failed:matcher-unsupported", trace.Reason);
        Assert.Equal(MatcherTraceStatus.Unsupported, trace.Matcher.Status);
        Assert.Equal("ruleset:unsupported", trace.Matcher.Reason);
        Assert.Contains("provisional-adguard-unsupported", trace.Matcher.Detail ?? string.Empty, StringComparison.Ordinal);
        Assert.Contains("fail closed", evaluation.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(0, downstream.UdpCalls);
        Assert.Equal(1L, gate.Counters.Evaluations);
        Assert.Equal(1L, gate.Counters.FailClosed);
        Assert.Equal(0L, gate.Counters.DirectUnsupported);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    [Fact]
    public async Task Observer_exception_aborts_before_downstream_dispatch()
    {
        EntryPolicySnapshotProvider provider = new();
        GateFixtures.Publish(provider, RoutedDocument("observer-route"), "observer-generation");
        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions
            {
                EvaluationContext = GateFixtures.HealthyContext(("node-a", 25)),
                Observer = _ => throw new InvalidOperationException("observer stopped the flow"),
            });

        InvalidOperationException exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await gate.DispatchTcpAsync(GateFixtures.TcpDomain());
        });

        Assert.Equal("observer stopped the flow", exception.Message);
        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(1L, gate.Counters.Route);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    [Fact]
    public void Pre_cancelled_token_short_circuits_before_evaluation_or_downstream_dispatch()
    {
        EntryPolicySnapshotProvider provider = new();
        GateFixtures.Publish(provider, RoutedDocument("cancelled-route"), "cancelled-generation");
        RecordingDispatcher downstream = new();
        EntryFlowPolicyGate gate = new(
            provider,
            downstream,
            new EntryFlowPolicyGateOptions { EvaluationContext = GateFixtures.HealthyContext(("node-a", 25)) });
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();

        Assert.ThrowsAny<OperationCanceledException>(() =>
        {
            gate.DispatchTcpAsync(GateFixtures.TcpDomain(), cancellation.Token);
        });

        Assert.Equal(0, downstream.TcpCalls);
        Assert.Equal(0L, gate.Counters.Evaluations);
        Assert.Equal(0L, gate.Counters.Route);
        Assert.Equal(0L, gate.Counters.DownstreamDispatches);
    }

    private static PolicyDocument RoutedDocument(string id)
    {
        ExitCandidateDefinition[] candidates = [new ExitCandidateDefinition("node-a")];
        return new PolicyDocument
        {
            Id = id,
            Rules =
            [
                GateFixtures.Rule("route-all-example", PolicyMatcher.DomainSuffix("example"), PolicyActionDefinition.Route("route-auto")),
                GateFixtures.CatchAll(PolicyActionDefinition.Block(), "block-rest"),
            ],
            ExitPools = [new ExitPoolDefinition("pool", candidates)],
            RoutePolicies = [new RoutePolicyDefinition("route-auto", "pool", ExitSelector.Auto())],
        };
    }

    private sealed class UnsupportedRuleSetCatalog : IRuleSetCatalog
    {
        public RuleSetResolution Resolve(string ruleSetId, string? requiredVersion)
        {
            if (!string.Equals(ruleSetId, "provisional-adguard", StringComparison.Ordinal))
            {
                return RuleSetResolution.NotFound("Only the synthetic unsupported matcher is known to this test catalog.");
            }

            if (!string.IsNullOrWhiteSpace(requiredVersion)
                && !string.Equals(requiredVersion, "v-provisional-1", StringComparison.Ordinal))
            {
                return RuleSetResolution.VersionMismatch(
                    "v-provisional-1",
                    "The synthetic matcher only exposes v-provisional-1.");
            }

            return RuleSetResolution.Resolved(new UnsupportedMatcher());
        }
    }

    private sealed class UnsupportedMatcher : IRuleSetMatcher
    {
        public string Id => "provisional-adguard";
        public string Version => "v-provisional-1";

        public RuleSetMatchResult Match(FlowFacts facts) =>
            RuleSetMatchResult.Unsupported(
                "provisional-adguard-unsupported",
                "The synthetic provisional matcher is intentionally not representable at evaluation time.");
    }
}
