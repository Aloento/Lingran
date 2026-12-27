namespace TsubasaSharp.V1.Policy.Tests;

public sealed class HandlerAndSimulatorTests
{
    private static PolicyDocument BlockingDocument(string id = "blocking") => new()
    {
        Id = id,
        Rules =
        [
            Rule("block-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        ],
    };

    [Fact]
    public void HandlerWithoutSnapshotFailsClosedAtGenerationZero()
    {
        PolicyHandler handler = new();

        PolicyAssignment assignment = handler.Evaluate(Facts(domain: "api.example.com"), Context(Healthy("node-a")));

        Assert.False(handler.HasSnapshot);
        Assert.Equal(0, handler.CurrentGeneration);
        Assert.Null(handler.CurrentSnapshot);
        Assert.Null(assignment.Snapshot);
        Assert.Equal(0, assignment.Generation);
        Assert.True(assignment.IsFailClosed);
        Assert.Equal(PolicyDecisionKind.FailClosed, assignment.Kind);
        Assert.Equal(PolicyFailureKind.NoSnapshotLoaded, assignment.Decision.Failure!.Kind);
        Assert.Empty(assignment.Decision.Trace);
    }

    [Fact]
    public void SuccessfulPublishReplacesSnapshotAndFailedPublishKeepsLastGoodAndGeneration()
    {
        PolicyHandler handler = new();
        PolicyDocument firstDocument = new[]
        {
            Rule("block-one", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Direct()),
        }.ToBlockingDocument("publish-v1");

        PolicyPublishResult first = handler.Publish(firstDocument);

        Assert.True(first.Succeeded);
        Assert.False(first.KeptLastGood);
        Assert.Equal(1, first.Generation);
        Assert.NotNull(first.Snapshot);
        Assert.Empty(first.Diagnostics);
        Assert.Equal(1, handler.CurrentGeneration);
        Assert.Same(first.Snapshot, handler.CurrentSnapshot);
        PolicyAssignment pinned = handler.Evaluate(Facts(domain: "api.example.com"));
        Assert.Equal(1, pinned.Generation);
        Assert.Equal(PolicyDecisionKind.Block, pinned.Kind);
        Assert.Equal("block-one", pinned.Decision.MatchedRuleId);
        string oldFingerprint = pinned.Snapshot!.Fingerprint;

        PolicyDocument invalid = RuleDocument(
        [
            Rule("no-terminal", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Reject()),
        ],
        id: "broken");
        long generationBeforeFailure = handler.CurrentGeneration;
        CompiledPolicySnapshot? snapshotBeforeFailure = handler.CurrentSnapshot;

        PolicyPublishResult failed = handler.Publish(invalid);

        Assert.False(failed.Succeeded);
        Assert.True(failed.KeptLastGood);
        Assert.Equal(generationBeforeFailure, failed.Generation);
        Assert.Same(snapshotBeforeFailure, failed.Snapshot);
        Assert.Contains(failed.Diagnostics, d => d.Severity == PolicyDiagnosticSeverity.Error);
        Assert.Same(snapshotBeforeFailure, handler.CurrentSnapshot);
        Assert.Equal(generationBeforeFailure, handler.CurrentGeneration);
        PolicyAssignment afterFailure = handler.Evaluate(Facts(domain: "api.example.com"));
        Assert.Equal(oldFingerprint, afterFailure.Decision.SnapshotFingerprint);
        Assert.Equal(PolicyDecisionKind.Block, afterFailure.Kind);
        Assert.Equal("block-one", afterFailure.Decision.MatchedRuleId);

        PolicyDocument secondDocument = new[]
        {
            Rule("reject-two", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Direct()),
        }.ToBlockingDocument("publish-v2");
        PolicyPublishResult second = handler.Publish(secondDocument);

        Assert.True(second.Succeeded);
        Assert.Equal(generationBeforeFailure + 1, second.Generation);
        Assert.Equal(2, handler.CurrentGeneration);
        Assert.NotEqual(oldFingerprint, second.Snapshot!.Fingerprint);
        PolicyAssignment current = handler.Evaluate(Facts(domain: "api.example.com"));
        Assert.Equal(2, current.Generation);
        Assert.Equal(PolicyDecisionKind.Reject, current.Kind);
        Assert.Equal("reject-two", current.Decision.MatchedRuleId);

        // The earlier assignment and its snapshot remain pinned to generation 1 and its original semantics.
        Assert.Equal(1, pinned.Generation);
        Assert.Equal(oldFingerprint, pinned.Snapshot.Fingerprint);
        Assert.Equal(PolicyDecisionKind.Block, pinned.Kind);
        Assert.Equal("block-one", pinned.Decision.MatchedRuleId);
    }

    [Fact]
    public void PublishSnapshotPublishesExactReferenceWithoutRecompilation()
    {
        CompiledPolicySnapshot blocking = Snapshot(BlockingDocument("pinned-blocking"));
        CompiledPolicySnapshot rejecting = Snapshot(new PolicyDocument
        {
            Id = "pinned-rejecting",
            Rules =
            [
                Rule("reject-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Reject()),
                CatchAll(PolicyActionDefinition.Direct()),
            ],
        });
        PolicyHandler handler = new(blocking);
        Assert.Equal(1, handler.CurrentGeneration);
        Assert.Same(blocking, handler.CurrentSnapshot);

        PolicyPublishResult result = handler.PublishSnapshot(rejecting);

        Assert.True(result.Succeeded);
        Assert.False(result.KeptLastGood);
        Assert.Equal(2, result.Generation);
        Assert.Same(rejecting, result.Snapshot);
        Assert.Same(rejecting, handler.CurrentSnapshot);
        Assert.Equal(2, handler.CurrentGeneration);
        Assert.Equal(rejecting.Diagnostics, result.Diagnostics);
        PolicyAssignment assignment = handler.Evaluate(Facts(domain: "api.example.com"));
        Assert.Equal(2, assignment.Generation);
        Assert.Same(rejecting, assignment.Snapshot);
        Assert.Equal(PolicyDecisionKind.Reject, assignment.Kind);
        Assert.Equal("reject-example", assignment.Decision.MatchedRuleId);
        Assert.Equal(rejecting.Fingerprint, assignment.Decision.SnapshotFingerprint);
        Assert.Throws<ArgumentNullException>(() => handler.PublishSnapshot(null!));
    }

    [Fact]
    public void ConcurrentReadsAndSnapshotPublicationsStayInternallyConsistent()
    {
        CompiledPolicySnapshot snapshotA = Snapshot(new PolicyDocument
        {
            Id = "concurrent-a",
            Rules =
            [
                Rule("rule-a", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Block()),
                CatchAll(PolicyActionDefinition.Direct()),
            ],
        });
        CompiledPolicySnapshot snapshotB = Snapshot(new PolicyDocument
        {
            Id = "concurrent-b",
            Rules =
            [
                Rule("rule-b", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Reject()),
                CatchAll(PolicyActionDefinition.Direct()),
            ],
        });
        PolicyHandler handler = new(snapshotA);
        int publications = 0;
        FlowFacts facts = Facts(domain: "api.example.com");

        Parallel.For(0, 600, i =>
        {
            if ((i % 3) == 0)
            {
                bool chooseA = ((i / 3) % 2) == 0;
                PolicyPublishResult published = handler.PublishSnapshot(chooseA ? snapshotA : snapshotB);
                Assert.True(published.Succeeded);
                Interlocked.Increment(ref publications);
            }
            else
            {
                Thread.Yield();
                PolicyAssignment assignment = handler.Evaluate(facts);
                Assert.NotNull(assignment.Snapshot);
                Assert.True(assignment.Generation >= 1);
                PolicyDecision decision = assignment.Decision;
                Assert.Equal(assignment.Snapshot!.Fingerprint, decision.SnapshotFingerprint);
                Assert.Equal(assignment.Snapshot.PolicyId, decision.SnapshotId);
                if (decision.SnapshotFingerprint == snapshotA.Fingerprint)
                {
                    Assert.Equal("rule-a", decision.MatchedRuleId);
                    Assert.Equal(PolicyDecisionKind.Block, decision.Kind);
                }
                else
                {
                    Assert.Equal(snapshotB.Fingerprint, decision.SnapshotFingerprint);
                    Assert.Equal("rule-b", decision.MatchedRuleId);
                    Assert.Equal(PolicyDecisionKind.Reject, decision.Kind);
                }
            }
        });

        Assert.Equal(600 / 3, publications);
        Assert.Equal(1L + publications, handler.CurrentGeneration);
        Assert.NotNull(handler.CurrentSnapshot);
    }

    [Fact]
    public void SimulateUsesRuntimeEvaluatorAndExplainsEachSyntheticFlow()
    {
        PolicyDocument document = new()
        {
            Id = "simulation-policy",
            SourceVersion = "rev-42",
            Rules =
            [
                Rule("block-example", PolicyMatcher.DomainSuffix("example.com"), PolicyActionDefinition.Block()),
                CatchAll(PolicyActionDefinition.Direct()),
            ],
        };
        CompiledPolicySnapshot snapshot = Snapshot(document);
        FlowFacts?[] flows = [Facts(domain: "api.example.com"), null, Facts(domain: "outside.example")];

        PolicySimulationReport report = PolicySimulator.Simulate(snapshot, flows);

        Assert.False(PolicySimulationReport.PerformsNetworkIo);
        Assert.False(PolicySimulationReport.PerformsDnsResolution);
        Assert.Equal("simulation-policy", report.SnapshotId);
        Assert.Equal("rev-42", report.SnapshotVersion);
        Assert.Equal(snapshot.Fingerprint, report.SnapshotFingerprint);
        Assert.Equal(3, report.Steps.Length);
        Assert.Equal([0, 1, 2], report.Steps.Select(s => s.Index));
        Assert.Equal(PolicyDecisionKind.Block, report.Steps[0].Kind);
        Assert.Equal(PolicyDecisionKind.Direct, report.Steps[1].Kind);
        Assert.Equal(PolicyDecisionKind.Direct, report.Steps[2].Kind);
        Assert.NotNull(report.Steps[1].Facts);
        Assert.False(report.Steps[1].Facts.Domain.IsKnown);
        Assert.False(report.Steps[1].Facts.DestinationAddress.HasValue);
        Assert.Contains("Decision: Block", report.Steps[0].Explanation, StringComparison.Ordinal);
        Assert.Contains("Matched rule: [0] block-example", report.Steps[0].Explanation, StringComparison.Ordinal);
        Assert.Contains("[1] match: not-evaluated", report.Steps[0].Explanation, StringComparison.Ordinal);
        Assert.Contains("domain: unknown", report.Steps[1].Explanation, StringComparison.Ordinal);
        Assert.Contains("Policy: simulation-policy", report.Steps[2].Explanation, StringComparison.Ordinal);
        Assert.Equal(report.SnapshotFingerprint, report.Steps[0].Decision.SnapshotFingerprint);
        Assert.Empty(PolicySimulator.Simulate(snapshot, []).Steps);
    }

    [Fact]
    public void SimulateWithNullSnapshotAndNoFlowsReturnsNoSteps()
    {
        PolicySimulationReport noFlows = PolicySimulator.Simulate(null, null);

        Assert.Equal(string.Empty, noFlows.SnapshotId);
        Assert.Equal(string.Empty, noFlows.SnapshotFingerprint);
        Assert.Null(noFlows.SnapshotVersion);
        Assert.Empty(noFlows.Steps);
    }

    [Fact]
    public void SimulateNullSnapshotFailsClosedForSuppliedFlow()
    {
        PolicySimulationReport report = PolicySimulator.Simulate(null, [Facts(domain: "api.example.com")]);

        PolicySimulationStep step = Assert.Single(report.Steps);
        Assert.Equal(PolicyDecisionKind.FailClosed, step.Kind);
        Assert.Equal(PolicyFailureKind.NoSnapshotLoaded, step.Decision.Failure!.Kind);
        Assert.Equal(string.Empty, report.SnapshotFingerprint);
        Assert.Contains("Decision: FailClosed", step.Explanation, StringComparison.Ordinal);
        Assert.Contains("NoSnapshotLoaded", step.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void SimulationIsolatesStickyStateButKeepsItAcrossStepsInOneReport()
    {
        CompiledPolicySnapshot snapshot = RuleSnapshot(
            [Rule("route-flow", PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route"))],
            [Pool("pool", ("node-a", 1.0), ("node-b", 1.0))],
            [Route("route", ExitSelector.LoadBalance(StickyScope.Flow))]);
        ExitStickyState live = new();
        live.Set("route|flow:sim-key", "node-a");
        PolicyEvaluationContext context = new()
        {
            Health = new ExitHealthSnapshot([Healthy("node-a"), Healthy("node-b")]),
            Sticky = live,
            StickyKey = "sim-key",
        };
        FlowFacts flow = Facts(domain: "api.example.com");

        PolicySimulationReport isolated = PolicySimulator.Simulate(snapshot, [flow, flow], context);

        Assert.Equal(2, isolated.Steps.Length);
        Assert.True(isolated.Steps[0].Decision.UsesPolicyExit);
        var firstExit = isolated.Steps[0].Decision.Exit ?? throw new Xunit.Sdk.XunitException("First step did not select an exit.");
        var secondExit = isolated.Steps[1].Decision.Exit ?? throw new Xunit.Sdk.XunitException("Second step did not select an exit.");
        Assert.False(firstExit.Assessments.Single(a => a.NodeId == firstExit.SelectedNodeId).StickyPreserved);
        Assert.Equal("selected:weighted-hash", firstExit.Assessments.Single(a => a.NodeId == firstExit.SelectedNodeId).Reason);
        Assert.Equal(firstExit.SelectedNodeId, secondExit.SelectedNodeId);
        Assert.True(secondExit.Assessments.Single(a => a.NodeId == secondExit.SelectedNodeId).StickyPreserved);
        Assert.Equal("selected:sticky-affinity", secondExit.Assessments.Single(a => a.NodeId == secondExit.SelectedNodeId).Reason);
        Assert.True(live.TryGet("route|flow:sim-key", out string liveValue));
        Assert.Equal("node-a", liveValue);
        Assert.Equal(1, live.Count);

        PolicySimulationReport shared = PolicySimulator.Simulate(snapshot, [flow], context, isolateStickyState: false);

        PolicySimulationStep sharedStep = Assert.Single(shared.Steps);
        var sharedExit = sharedStep.Decision.Exit ?? throw new Xunit.Sdk.XunitException("Shared simulation did not select an exit.");
        Assert.Equal("node-a", sharedExit.SelectedNodeId);
        Assert.True(sharedExit.Assessments.Single(a => a.NodeId == "node-a").StickyPreserved);
        Assert.Equal("selected:sticky-affinity", sharedExit.Assessments.Single(a => a.NodeId == "node-a").Reason);
        Assert.Equal(1, live.Count);
    }

    [Fact]
    public void CompareReportsChangedAndUnchangedFlowsAgainstTheFrozenFlowList()
    {
        PolicyCompilationResult beforeResult = Compile(RuleDocument(
        [
            Rule("legacy-block", PolicyMatcher.DomainSuffix("legacy.example"), PolicyActionDefinition.Block()),
            CatchAll(PolicyActionDefinition.Block(), "fallback"),
        ],
        id: "before"));
        PolicyCompilationResult afterResult = Compile(RuleDocument(
        [
            Rule("legacy-reject", PolicyMatcher.DomainSuffix("legacy.example"), PolicyActionDefinition.Reject()),
            CatchAll(PolicyActionDefinition.Block(), "fallback"),
        ],
        id: "after"));
        Assert.True(beforeResult.Succeeded, Diagnostics(beforeResult));
        Assert.True(afterResult.Succeeded, Diagnostics(afterResult));
        FlowFacts[] flows =
        [
            Facts(domain: "www.legacy.example"),
            Facts(domain: "other.example"),
            FlowFacts.Empty,
        ];

        PolicySimulationComparison comparison = PolicySimulator.Compare(beforeResult.Snapshot, afterResult.Snapshot, flows);

        Assert.True(comparison.SnapshotChanged);
        Assert.True(comparison.HasDecisionChanges);
        Assert.Equal(3, comparison.Differences.Length);
        Assert.Equal([0, 1, 2], comparison.Differences.Select(d => d.FlowIndex));
        Assert.Equal(3, comparison.Before.Steps.Length);
        Assert.Equal(3, comparison.After.Steps.Length);
        Assert.True(comparison.Differences[0].DecisionChanged);
        Assert.Equal(PolicyDecisionKind.Block, comparison.Differences[0].Before.Kind);
        Assert.Equal("legacy-block", comparison.Differences[0].Before.MatchedRuleId);
        Assert.Equal(PolicyDecisionKind.Reject, comparison.Differences[0].After.Kind);
        Assert.Equal("legacy-reject", comparison.Differences[0].After.MatchedRuleId);
        Assert.False(comparison.Differences[1].DecisionChanged);
        Assert.Equal("fallback", comparison.Differences[1].Before.MatchedRuleId);
        Assert.Equal("fallback", comparison.Differences[1].After.MatchedRuleId);
        Assert.False(comparison.Differences[2].DecisionChanged);
        Assert.Equal(PolicyDecisionKind.Block, comparison.Differences[2].After.Kind);
    }

    [Fact]
    public void CompareUsesFreshContextFromFactoryForEachSide()
    {
        CompiledPolicySnapshot before = Snapshot(BlockingDocument("compare-before"));
        CompiledPolicySnapshot after = Snapshot(BlockingDocument("compare-after"));
        int calls = 0;

        PolicySimulationComparison comparison = PolicySimulator.Compare(before, after, [Facts(domain: "api.example.com")], () =>
        {
            calls++;
            return Context(Healthy("node-a"));
        });

        Assert.Equal(2, calls);
        Assert.True(comparison.SnapshotChanged);
        Assert.False(comparison.HasDecisionChanges);
        Assert.Equal(PolicyDecisionKind.Block, comparison.Differences[0].Before.Kind);
        Assert.Equal("block-example", comparison.Differences[0].After.MatchedRuleId);
        Assert.Equal(PolicyDecisionKind.Block, comparison.Differences[0].After.Kind);
    }
}

internal static class HandlerTestDocumentExtensions
{
    public static PolicyDocument ToBlockingDocument(this PolicyRuleDefinition[] rules, string id) => new()
    {
        Id = id,
        Rules = rules,
    };
}
