namespace TsubasaSharp.V1.Policy.Tests;

public sealed class ExitSelectorTests
{
    private static CompiledPolicySnapshot SnapshotFor(ExitSelectorDefinition selector, params (string Node, double Weight)[] nodes) =>
        RuleSnapshot(
            [Rule("route-flow", PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route"))],
            [Pool("pool", nodes)],
            [Route("route", selector)]);

    private static CompiledPolicySnapshot TwoNodeSnapshot(ExitSelectorDefinition selector) =>
        SnapshotFor(selector, ("node-a", 1.0), ("node-b", 1.0));

    private static PolicyDecision Decide(CompiledPolicySnapshot snapshot, PolicyEvaluationContext context) =>
        PolicyEvaluator.Evaluate(snapshot, Facts(domain: "api.example.com"), context);

    [Fact]
    public void AutoSelectsLowestMeasuredLatencyAmongHealthyNodes()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Auto(), ("node-a", 1.0), ("node-b", 1.0), ("node-c", 1.0));
        PolicyEvaluationContext context = Context(
            Healthy("node-a", latencyMs: 100),
            Healthy("node-b", latencyMs: 12),
            Healthy("node-c", latencyMs: 40));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.Route, decision.Kind);
        Assert.Equal("node-b", decision.Exit!.SelectedNodeId);
        Assert.Equal(ExitSelectorKind.Auto, decision.Exit.Selector);
        Assert.Equal("pool", decision.Exit.PoolId);
        Assert.Equal("route", decision.Exit.RoutePolicyId);
        Assert.Null(decision.Exit.SelectedScore);
        Assert.True(decision.UsesPolicyExit);
        Assert.Equal("selected:lowest-latency", decision.Exit.Assessments.Single(a => a.NodeId == "node-b").Reason);
        Assert.Equal("eligible:slower-latency", decision.Exit.Assessments.Single(a => a.NodeId == "node-a").Reason);
        Assert.All(decision.Exit.Assessments, a => Assert.True(a.Eligible));
        Assert.Empty(decision.Warnings);
    }

    [Fact]
    public void AutoTiesKeepDeclaredPoolOrder()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Auto(), ("node-a", 1.0), ("node-b", 1.0), ("node-c", 1.0));
        PolicyEvaluationContext context = Context(
            Healthy("node-a", latencyMs: 20),
            Healthy("node-b", latencyMs: 20),
            Healthy("node-c", latencyMs: 20));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
        Assert.Equal("selected:lowest-latency", decision.Exit.Assessments[0].Reason);
        Assert.Equal("eligible:slower-latency", decision.Exit.Assessments[1].Reason);
    }

    [Fact]
    public void AutoOrdersHealthyUnknownLatencyAfterMeasuredNodesAndWarns()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Auto(), ("node-a", 1.0), ("node-b", 1.0));
        PolicyEvaluationContext context = Context(
            new ExitObservation("node-a", ExitHealth.Healthy),
            Healthy("node-b", latencyMs: 80));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-b", decision.Exit!.SelectedNodeId);
        ExitCandidateAssessment unmeasured = decision.Exit.Assessments.Single(a => a.NodeId == "node-a");
        Assert.True(unmeasured.Eligible);
        Assert.Equal("eligible:unknown-latency", unmeasured.Reason);
        Assert.Null(unmeasured.LatencyMilliseconds);
        PolicyWarning warning = Assert.Single(decision.Warnings);
        Assert.Equal(PolicyWarningCode.UnknownLatencyOrderedLast, warning.Code);
        Assert.Equal("node-a", warning.ExitNodeId);
        Assert.Equal("route", warning.RoutePolicyId);
        Assert.Equal("route-flow", warning.RuleId);
    }

    [Fact]
    public void AutoSelectsOnlyHealthyUnmeasuredNodeWhenAllLatencyIsUnknown()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Auto(), ("node-a", 1.0), ("node-b", 1.0));
        PolicyEvaluationContext context = Context(
            Healthy("node-b", latencyMs: 10) with { Latency = null },
            new ExitObservation("node-a", ExitHealth.Healthy));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
        Assert.Equal("selected:unknown-latency", decision.Exit.Assessments.Single(a => a.NodeId == "node-a").Reason);
        Assert.Equal("eligible:unknown-latency", decision.Exit.Assessments.Single(a => a.NodeId == "node-b").Reason);
        Assert.Equal(2, decision.Warnings.Count(w => w.Code == PolicyWarningCode.UnknownLatencyOrderedLast));
    }

    [Fact]
    public void AutoNeverTreatsUnknownDegradedOrUnhealthyAsEligible()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Auto(), ("node-a", 1.0), ("node-b", 1.0), ("node-c", 1.0));
        PolicyEvaluationContext context = Context(
            new ExitObservation("node-a", ExitHealth.Unknown, TimeSpan.FromMilliseconds(1)),
            new ExitObservation("node-b", ExitHealth.Degraded, TimeSpan.FromMilliseconds(2)),
            new ExitObservation("node-c", ExitHealth.Unhealthy, TimeSpan.FromMilliseconds(3)));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.NoEligibleExit, decision.Failure!.Kind);
        Assert.Equal("route-flow", decision.Failure.RuleId);
        Assert.Null(decision.Exit!.SelectedNodeId);
        Assert.Equal(ExitSelectionStatus.Failed, decision.Exit.Status);
        Assert.All(decision.Exit.Assessments, a => Assert.False(a.Eligible));
        Assert.Equal(["health:unknown", "health:degraded", "health:unhealthy"], decision.Exit.Assessments.Select(a => a.Reason));
        Assert.False(decision.PermitsDirectEgress);
        Assert.Null(decision.Exit.Warnings is { IsDefaultOrEmpty: false } ? decision.Exit.Warnings[0] : null);
    }

    [Fact]
    public void AutoWithoutAnyHealthObservationFailsClosedInsteadOfDirect()
    {
        PolicyDecision decision = Decide(TwoNodeSnapshot(ExitSelector.Auto()), Context());

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.NoEligibleExit, decision.Failure!.Kind);
        Assert.Equal("health:unknown", decision.Exit!.Assessments.Single(a => a.NodeId == "node-a").Reason);
        Assert.False(decision.PermitsDirectEgress);
    }

    [Fact]
    public void FailoverSelectsFirstHealthyCandidateInDeclaredOrderRegardlessOfLatency()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Failover(), ("node-a", 1.0), ("node-b", 1.0), ("node-c", 1.0));
        PolicyEvaluationContext context = Context(
            new ExitObservation("node-a", ExitHealth.Degraded, TimeSpan.FromMilliseconds(1)),
            Healthy("node-b", latencyMs: 300),
            Healthy("node-c", latencyMs: 2));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-b", decision.Exit!.SelectedNodeId);
        Assert.Equal("selected:first-healthy", decision.Exit.Assessments[1].Reason);
        Assert.Equal("health:degraded", decision.Exit.Assessments[0].Reason);
        Assert.Equal("eligible:not-first-healthy", decision.Exit.Assessments[2].Reason);
        Assert.Empty(decision.Warnings);
    }

    [Fact]
    public void FailoverWithNoHealthyCandidateFailsClosedWithDistinctPoolReason()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Failover(), ("node-a", 1.0), ("node-b", 1.0));
        PolicyEvaluationContext context = Context(
            Healthy("node-a") with { Health = ExitHealth.Unhealthy },
            new ExitObservation("node-b", ExitHealth.Degraded));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.NoEligibleExit, decision.Failure!.Kind);
        Assert.Contains("pool 'pool'", decision.Failure.Message, StringComparison.Ordinal);
        Assert.Contains("failover", decision.Failure.Message, StringComparison.Ordinal);
        Assert.Equal(ExitSelectorKind.Failover, decision.Exit!.Selector);
        Assert.Null(decision.Exit.SelectedNodeId);
    }

    [Fact]
    public void ManualSelectsConfiguredNodeWhenHealthyWithoutConfirmation()
    {
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Manual("node-a"));
        PolicyEvaluationContext context = Context(Healthy("node-a", latencyMs: 500), Healthy("node-b", latencyMs: 1));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.Route, decision.Kind);
        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
        Assert.Equal("selected:manual-healthy", decision.Exit.Assessments[0].Reason);
        Assert.Equal("not-selected:manual-selector", decision.Exit.Assessments[1].Reason);
        Assert.Empty(decision.Warnings);
    }

    [Theory]
    [InlineData(ExitHealth.Unhealthy)]
    [InlineData(ExitHealth.Degraded)]
    [InlineData(ExitHealth.Unknown)]
    public void ManualUnhealthyNodeFailsClosedUntilExplicitlyConfirmed(ExitHealth health)
    {
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Manual("node-a"));
        PolicyEvaluationContext context = Context(
            new ExitObservation("node-a", health, TimeSpan.FromMilliseconds(5)),
            Healthy("node-b"));

        PolicyDecision blocked = Decide(snapshot, context);
        PolicyDecision confirmed = Decide(snapshot, context with { ManualUnhealthyConfirmed = true });

        Assert.Equal(PolicyDecisionKind.FailClosed, blocked.Kind);
        Assert.Equal(PolicyFailureKind.ManualConfirmationRequired, blocked.Failure!.Kind);
        Assert.Null(blocked.Exit!.SelectedNodeId);
        Assert.Equal(ExitSelectionStatus.Failed, blocked.Exit.Status);
        ExitCandidateAssessment forced = blocked.Exit.Assessments[0];
        Assert.Equal("selected:manual-forced", forced.Reason);
        Assert.Equal(health, forced.Health);
        Assert.True(forced.Eligible);
        PolicyWarning warning = Assert.Single(blocked.Warnings);
        Assert.Equal(PolicyWarningCode.ManualExitNotHealthy, warning.Code);
        Assert.Equal("node-a", warning.ExitNodeId);
        Assert.Contains(health.ToString(), warning.Message, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(PolicyDecisionKind.Route, confirmed.Kind);
        Assert.Equal("node-a", confirmed.Exit!.SelectedNodeId);
        Assert.Equal("selected:manual-forced", confirmed.Exit.Assessments[0].Reason);
        PolicyWarning confirmedWarning = Assert.Single(confirmed.Warnings);
        Assert.Equal(PolicyWarningCode.ManualExitNotHealthy, confirmedWarning.Code);
        Assert.False(confirmed.PermitsDirectEgress);
        Assert.True(confirmed.UsesPolicyExit);
    }

    [Fact]
    public void SmartScoresArePublicAndWeightChangesRanking()
    {
        CompiledPolicySnapshot defaultSnapshot = TwoNodeSnapshot(ExitSelector.Smart(1, 1, 1));
        CompiledPolicySnapshot successSnapshot = TwoNodeSnapshot(ExitSelector.Smart(0, 0, 1));
        PolicyEvaluationContext context = Context(
            Healthy("node-a", latencyMs: 100, successRate: 0.9),
            Healthy("node-b", latencyMs: 50, successRate: 0.5));

        PolicyDecision defaultDecision = Decide(defaultSnapshot, context);
        PolicyDecision successDecision = Decide(successSnapshot, context);

        Assert.Equal("node-b", defaultDecision.Exit!.SelectedNodeId);
        Assert.Equal(0.8333333333333334d, defaultDecision.Exit.SelectedScore!.Value, 10);
        ExitCandidateAssessment nodeA = defaultDecision.Exit.Assessments.Single(a => a.NodeId == "node-a");
        Assert.Equal(0.8d, nodeA.Score!.Value, 10);
        Assert.Equal("eligible:lower-or-tied-score", nodeA.Reason);
        Assert.Equal("node-a", successDecision.Exit!.SelectedNodeId);
        Assert.Equal(0.9d, successDecision.Exit.SelectedScore!.Value, 10);
        Assert.Equal(0.5d, successDecision.Exit.Assessments.Single(a => a.NodeId == "node-b").Score!.Value, 10);
        Assert.Equal(1.0d, successDecision.Exit.Assessments.Single(a => a.NodeId == "node-a").EligibilityWeight(), 10);
    }

    [Fact]
    public void SmartDegradedNodeIsEligibleWithLowerHealthComponent()
    {
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Smart(1, 1, 1));
        PolicyEvaluationContext context = Context(
            Healthy("node-a", latencyMs: 100, successRate: 0.5),
            new ExitObservation("node-b", ExitHealth.Degraded, TimeSpan.FromMilliseconds(10), 0.9));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-b", decision.Exit!.SelectedNodeId);
        Assert.Equal(0.8d, decision.Exit.SelectedScore!.Value, 10);
        Assert.True(decision.Exit.Assessments.Single(a => a.NodeId == "node-b").Eligible);
        Assert.Equal("selected:highest-score", decision.Exit.Assessments.Single(a => a.NodeId == "node-b").Reason);
    }

    [Fact]
    public void SmartTreatsMissingMeasurementsAsZeroWithPublicWarnings()
    {
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Smart(1, 1, 1));
        PolicyEvaluationContext context = Context(
            new ExitObservation("node-a", ExitHealth.Healthy),
            Healthy("node-b", latencyMs: 100, successRate: 0.5));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-b", decision.Exit!.SelectedNodeId);
        ExitCandidateAssessment unmeasured = decision.Exit.Assessments.Single(a => a.NodeId == "node-a");
        Assert.Equal(0.3333333333333333d, unmeasured.Score!.Value, 10);
        Assert.Equal("eligible:lower-or-tied-score", unmeasured.Reason);
        Assert.Equal(2, decision.Warnings.Count(w => w.Code == PolicyWarningCode.MissingMeasurementsScoredZero && w.ExitNodeId == "node-a"));
        Assert.All(decision.Warnings, w => Assert.Equal("node-a", w.ExitNodeId));
    }

    [Fact]
    public void SmartZeroWeightComponentsDoNotWarnAboutMissingMeasurements()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(
            ExitSelector.Smart(new SmartSelectorWeights { Health = 1, Latency = 0, SuccessRate = 0 }),
            ("node-a", 1.0), ("node-b", 1.0));
        PolicyEvaluationContext context = Context(
            new ExitObservation("node-a", ExitHealth.Healthy),
            new ExitObservation("node-b", ExitHealth.Healthy));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
        Assert.Equal(1.0d, decision.Exit.SelectedScore!.Value, 10);
        Assert.Equal(1.0d, decision.Exit.Assessments.Single(a => a.NodeId == "node-b").Score!.Value, 10);
        Assert.Empty(decision.Warnings);
    }

    [Fact]
    public void SmartExcludesUnknownAndUnhealthyEvenWithPerfectMeasurements()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Smart(1, 1, 1), ("node-a", 1.0), ("node-b", 1.0));
        PolicyEvaluationContext context = Context(
            new ExitObservation("node-a", ExitHealth.Unknown, TimeSpan.FromMilliseconds(1), 1.0),
            new ExitObservation("node-b", ExitHealth.Unhealthy, TimeSpan.FromMilliseconds(1), 1.0));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.NoEligibleExit, decision.Failure!.Kind);
        Assert.Equal(ExitSelectorKind.Smart, decision.Exit!.Selector);
        Assert.All(decision.Exit.Assessments, a => Assert.False(a.Eligible));
        Assert.Null(decision.Exit.Assessments[0].Score);
    }

    [Fact]
    public void SmartTiesKeepPoolOrder()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.Smart(1, 0, 0), ("node-a", 1.0), ("node-b", 1.0));
        PolicyEvaluationContext context = Context(Healthy("node-a"), Healthy("node-b"));

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
        Assert.Equal("selected:highest-score", decision.Exit.Assessments[0].Reason);
        Assert.Equal("eligible:lower-or-tied-score", decision.Exit.Assessments[1].Reason);
    }

    [Fact]
    public void LoadBalanceKeepsFlowAffinityAcrossEvaluationsAndHealthChanges()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.LoadBalance(StickyScope.Flow), ("node-a", 0.1), ("node-b", 0.9));
        ExitStickyState sticky = new();
        FlowFacts facts = Facts(domain: "login.example");
        PolicyEvaluationContext firstContext = new()
        {
            Health = new ExitHealthSnapshot([Healthy("node-a", 10), Healthy("node-b", 20)]),
            Sticky = sticky,
            StickyKey = "session-42",
        };

        PolicyDecision first = Decide(snapshot, firstContext);
        string selected = first.Exit!.SelectedNodeId!;
        PolicyEvaluationContext secondContext = firstContext with
        {
            Health = new ExitHealthSnapshot([Healthy("node-a", 999), Healthy("node-b", 1)]),
        };
        PolicyDecision second = Decide(snapshot, secondContext);

        Assert.Equal(PolicyDecisionKind.Route, first.Kind);
        Assert.Equal("selected:weighted-hash", first.Exit.Assessments.Single(a => a.NodeId == selected).Reason);
        Assert.False(first.Exit.Assessments.Single(a => a.NodeId == selected).StickyPreserved);
        Assert.Equal("route|flow:session-42", first.Exit.StickyKey);
        Assert.Equal(selected, second.Exit!.SelectedNodeId);
        Assert.Equal("selected:sticky-affinity", second.Exit.Assessments.Single(a => a.NodeId == selected).Reason);
        Assert.True(second.Exit.Assessments.Single(a => a.NodeId == selected).StickyPreserved);
        Assert.Equal("eligible:not-selected", second.Exit.Assessments.Single(a => a.NodeId != selected).Reason);
        Assert.Empty(second.Warnings);
        Assert.Equal(1, sticky.Count);
    }

    [Fact]
    public void LoadBalanceWeightsProduceDeterministicSkewedAssignments()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.LoadBalance(StickyScope.Flow), ("node-a", 1.0), ("node-b", 3.0));
        int selectedA = 0;
        int selectedB = 0;
        int stickyHits = 0;
        for (int i = 0; i < 400; i++)
        {
            ExitStickyState sticky = new();
            PolicyEvaluationContext context = new()
            {
                Health = new ExitHealthSnapshot([Healthy("node-a"), Healthy("node-b")]),
                Sticky = sticky,
                StickyKey = "flow-" + i.ToString(System.Globalization.CultureInfo.InvariantCulture),
            };
            PolicyDecision first = Decide(snapshot, context);
            PolicyDecision repeat = Decide(snapshot, context);
            Assert.Equal(first.Exit!.SelectedNodeId, repeat.Exit!.SelectedNodeId);
            if (repeat.Exit.Assessments.Single(a => a.Eligible && a.StickyPreserved).NodeId == first.Exit.SelectedNodeId)
            {
                stickyHits++;
            }

            if (first.Exit.SelectedNodeId == "node-a")
            {
                selectedA++;
            }
            else if (first.Exit.SelectedNodeId == "node-b")
            {
                selectedB++;
            }
        }

        Assert.Equal(400, selectedA + selectedB);
        Assert.True(selectedB > selectedA * 2, $"Expected weight-3 node-b to dominate deterministic assignments, got A={selectedA}, B={selectedB}.");
        Assert.True(selectedA > 0, "Both positive-weight candidates should receive some deterministic keys in this sample.");
        Assert.Equal(400, stickyHits);
    }

    [Fact]
    public void LoadBalanceTargetAffinityIsSharedAcrossFlowKeysForSameTarget()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.LoadBalance(StickyScope.Target), ("node-a", 0.2), ("node-b", 0.8));
        ExitStickyState sticky = new();
        ExitHealthSnapshot health = new([Healthy("node-a"), Healthy("node-b")]);
        PolicyEvaluationContext firstContext = new() { Health = health, Sticky = sticky, StickyKey = "flow-1" };
        PolicyEvaluationContext secondContext = new() { Health = health, Sticky = sticky, StickyKey = "flow-2" };
        FlowFacts login = Facts(domain: "login.example");
        FlowFacts otherDomain = Facts(domain: "other.example");

        PolicyDecision firstLogin = PolicyEvaluator.Evaluate(snapshot, login, firstContext);
        PolicyDecision secondLogin = PolicyEvaluator.Evaluate(snapshot, login, secondContext);
        PolicyDecision otherLogin = PolicyEvaluator.Evaluate(snapshot, otherDomain, secondContext);

        Assert.Equal("route|target:domain:login.example", firstLogin.Exit!.StickyKey);
        Assert.Equal(firstLogin.Exit.SelectedNodeId, secondLogin.Exit!.SelectedNodeId);
        Assert.True(secondLogin.Exit.Assessments.Single(a => a.NodeId == secondLogin.Exit.SelectedNodeId).StickyPreserved);
        Assert.Equal("selected:sticky-affinity", secondLogin.Exit.Assessments.Single(a => a.NodeId == secondLogin.Exit.SelectedNodeId).Reason);
        Assert.Equal("route|target:domain:other.example", otherLogin.Exit!.StickyKey);
        Assert.Equal(2, sticky.Count);
    }

    [Fact]
    public void LoadBalanceTargetAffinityFallsBackToDestinationIpWhenDomainMissing()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.LoadBalance(StickyScope.Target), ("node-a", 1.0), ("node-b", 1.0));
        ExitStickyState sticky = new();
        PolicyEvaluationContext context = new() { Health = new ExitHealthSnapshot([Healthy("node-a"), Healthy("node-b")]), Sticky = sticky };
        FlowFacts facts = Facts(destination: "93.184.216.34");

        PolicyDecision first = PolicyEvaluator.Evaluate(snapshot, facts, context);
        PolicyDecision second = PolicyEvaluator.Evaluate(snapshot, facts, context);

        Assert.Equal("route|target:ip:93.184.216.34", first.Exit!.StickyKey);
        Assert.Equal(first.Exit.SelectedNodeId, second.Exit!.SelectedNodeId);
        Assert.True(second.Exit.Assessments.Single(a => a.NodeId == second.Exit.SelectedNodeId).StickyPreserved);
    }

    [Fact]
    public void LoadBalanceRequiresStickySideTableFlowKeyAndTarget()
    {
        CompiledPolicySnapshot flowSnapshot = TwoNodeSnapshot(ExitSelector.LoadBalance(StickyScope.Flow));
        CompiledPolicySnapshot targetSnapshot = TwoNodeSnapshot(ExitSelector.LoadBalance(StickyScope.Target));
        ExitHealthSnapshot health = new([Healthy("node-a"), Healthy("node-b")]);

        PolicyDecision noTable = PolicyEvaluator.Evaluate(flowSnapshot, Facts(domain: "api.example.com"), new PolicyEvaluationContext { Health = health });
        PolicyDecision noKey = PolicyEvaluator.Evaluate(flowSnapshot, Facts(domain: "api.example.com"), new PolicyEvaluationContext { Health = health, Sticky = new ExitStickyState() });
        PolicyDecision noTarget = PolicyEvaluator.Evaluate(targetSnapshot, FlowFacts.Empty, new PolicyEvaluationContext { Health = health, Sticky = new ExitStickyState() });

        Assert.Equal(PolicyDecisionKind.FailClosed, noTable.Kind);
        Assert.Equal(PolicyFailureKind.StickyStateMissing, noTable.Failure!.Kind);
        Assert.Equal(PolicyDecisionKind.FailClosed, noKey.Kind);
        Assert.Equal(PolicyFailureKind.StickyKeyMissing, noKey.Failure!.Kind);
        Assert.Equal(PolicyDecisionKind.FailClosed, noTarget.Kind);
        Assert.Equal(PolicyFailureKind.StickyTargetMissing, noTarget.Failure!.Kind);
    }

    [Fact]
    public void LoadBalanceReassignsAffinityOnlyWhenPreviousNodeIsIneligible()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.LoadBalance(StickyScope.Flow), ("node-a", 1.0), ("node-b", 1.0));
        ExitStickyState sticky = new();
        PolicyEvaluationContext healthyContext = new()
        {
            Health = new ExitHealthSnapshot([Healthy("node-a"), Healthy("node-b")]),
            Sticky = sticky,
            StickyKey = "session-7",
        };
        PolicyDecision first = Decide(snapshot, healthyContext);
        string previous = first.Exit!.SelectedNodeId!;
        ExitObservation[] changedObservations = previous == "node-a"
            ? [new ExitObservation("node-a", ExitHealth.Unhealthy), Healthy("node-b")]
            : [Healthy("node-a"), new ExitObservation("node-b", ExitHealth.Unhealthy)];

        PolicyDecision reassigned = Decide(snapshot, healthyContext with { Health = new ExitHealthSnapshot(changedObservations) });

        Assert.Equal(PolicyDecisionKind.Route, reassigned.Kind);
        Assert.NotEqual(previous, reassigned.Exit!.SelectedNodeId);
        Assert.Equal("selected:weighted-hash", reassigned.Exit.Assessments.Single(a => a.NodeId == reassigned.Exit.SelectedNodeId).Reason);
        Assert.False(reassigned.Exit.Assessments.Single(a => a.NodeId == reassigned.Exit.SelectedNodeId).StickyPreserved);
        PolicyWarning warning = Assert.Single(reassigned.Warnings);
        Assert.Equal(PolicyWarningCode.StickyAffinityReassigned, warning.Code);
        Assert.Contains(previous, warning.Message, StringComparison.Ordinal);
        Assert.Equal(reassigned.Exit.SelectedNodeId, warning.ExitNodeId);
        Assert.True(sticky.TryGet("route|flow:session-7", out string stored));
        Assert.Equal(reassigned.Exit.SelectedNodeId, stored);
    }

    [Fact]
    public void LoadBalanceWithNoHealthyCandidateFailsClosedWithoutReplacingAffinity()
    {
        CompiledPolicySnapshot snapshot = SnapshotFor(ExitSelector.LoadBalance(StickyScope.Flow), ("node-a", 1.0), ("node-b", 1.0));
        ExitStickyState sticky = new();
        sticky.Set("route|flow:session-9", "node-a");
        PolicyEvaluationContext context = new()
        {
            Health = new ExitHealthSnapshot([new ExitObservation("node-a", ExitHealth.Unhealthy), Healthy("node-b") with { Health = ExitHealth.Unknown }]),
            Sticky = sticky,
            StickyKey = "session-9",
        };

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.NoEligibleExit, decision.Failure!.Kind);
        Assert.Equal(ExitSelectionStatus.Failed, decision.Exit!.Status);
        Assert.Null(decision.Exit.SelectedNodeId);
        Assert.Empty(decision.Warnings);
        Assert.True(sticky.TryGet("route|flow:session-9", out string stored));
        Assert.Equal("node-a", stored);
    }

    [Fact]
    public void StickyStateIsBoundedLru()
    {
        ExitStickyState sticky = new(capacity: 2);
        sticky.Set("k1", "node-a");
        sticky.Set("k2", "node-b");
        Assert.True(sticky.TryGet("k1", out string first));
        Assert.Equal("node-a", first);

        sticky.Set("k3", "node-c");

        Assert.Equal(2, sticky.Capacity);
        Assert.Equal(2, sticky.Count);
        Assert.True(sticky.TryGet("k1", out _));
        Assert.False(sticky.TryGet("k2", out _));
        Assert.True(sticky.TryGet("k3", out string third));
        Assert.Equal("node-c", third);
        sticky.Remove("k1");
        Assert.False(sticky.TryGet("k1", out _));
        sticky.Clear();
        Assert.Equal(0, sticky.Count);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ExitStickyState(0));
    }

    [Fact]
    public void StaleObservationsAreDowngradedWithWarningUnderFreshnessPolicy()
    {
        PolicyCompileOptions options = new();
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Auto());
        DateTimeOffset evaluationTime = At("2026-12-27T12:00:00Z");
        PolicyEvaluationContext context = new()
        {
            EvaluationTime = evaluationTime,
            MaxObservationAge = TimeSpan.FromMinutes(5),
            Health = new ExitHealthSnapshot(
            [
                Healthy("node-a", latencyMs: 100, observedAt: evaluationTime - TimeSpan.FromMinutes(5)),
                Healthy("node-b", latencyMs: 1, observedAt: evaluationTime - TimeSpan.FromMinutes(5) - TimeSpan.FromTicks(1)),
            ]),
        };

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.Route, decision.Kind);
        Assert.Equal("node-a", decision.Exit!.SelectedNodeId);
        ExitCandidateAssessment stale = decision.Exit.Assessments.Single(a => a.NodeId == "node-b");
        Assert.False(stale.Eligible);
        Assert.Equal(ExitHealth.Unknown, stale.Health);
        Assert.Equal("health:unknown", stale.Reason);
        PolicyWarning warning = Assert.Single(decision.Warnings);
        Assert.Equal(PolicyWarningCode.ObservationStale, warning.Code);
        Assert.Equal("node-b", warning.ExitNodeId);
        Assert.Equal("route", warning.RoutePolicyId);
        Assert.NotNull(options);
    }

    [Fact]
    public void MissingOrFutureObservationTimestampIsStaleWhenFreshnessPolicyIsEnabled()
    {
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Auto());
        DateTimeOffset evaluationTime = At("2026-12-27T12:00:00Z");
        PolicyEvaluationContext context = new()
        {
            EvaluationTime = evaluationTime,
            MaxObservationAge = TimeSpan.FromMinutes(5),
            Health = new ExitHealthSnapshot(
            [
                Healthy("node-a", latencyMs: 100, observedAt: evaluationTime + TimeSpan.FromSeconds(1)),
                Healthy("node-b", latencyMs: 1),
            ]),
        };

        PolicyDecision decision = Decide(snapshot, context);

        Assert.Equal(PolicyDecisionKind.FailClosed, decision.Kind);
        Assert.Equal(PolicyFailureKind.NoEligibleExit, decision.Failure!.Kind);
        Assert.Equal(2, decision.Warnings.Count(w => w.Code == PolicyWarningCode.ObservationStale));
        Assert.All(decision.Exit!.Assessments, a => Assert.Equal(ExitHealth.Unknown, a.Health));
    }

    [Fact]
    public void FreshnessIsNotAppliedUnlessBothEvaluationTimeAndMaxAgeAreProvided()
    {
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Auto());
        DateTimeOffset evaluationTime = At("2026-12-27T12:00:00Z");
        ExitHealthSnapshot health = new([Healthy("node-a", latencyMs: 10, observedAt: evaluationTime - TimeSpan.FromDays(10))]);

        PolicyDecision withoutMaxAge = Decide(snapshot, new PolicyEvaluationContext { EvaluationTime = evaluationTime, Health = health });
        PolicyDecision withoutTime = Decide(snapshot, new PolicyEvaluationContext { MaxObservationAge = TimeSpan.FromSeconds(1), Health = health });

        Assert.Equal(PolicyDecisionKind.Route, withoutMaxAge.Kind);
        Assert.Equal("node-a", withoutMaxAge.Exit!.SelectedNodeId);
        Assert.Equal(PolicyDecisionKind.Route, withoutTime.Kind);
        Assert.Empty(withoutMaxAge.Warnings);
        Assert.Empty(withoutTime.Warnings);
    }

    [Fact]
    public void StaleManualObservationNeedsFreshnessAndManualConfirmations()
    {
        CompiledPolicySnapshot snapshot = TwoNodeSnapshot(ExitSelector.Manual("node-a"));
        DateTimeOffset evaluationTime = At("2026-12-27T12:00:00Z");
        PolicyEvaluationContext context = new()
        {
            EvaluationTime = evaluationTime,
            MaxObservationAge = TimeSpan.FromSeconds(5),
            Health = new ExitHealthSnapshot([Healthy("node-a", observedAt: evaluationTime - TimeSpan.FromSeconds(10)), Healthy("node-b")]),
        };

        PolicyDecision blocked = Decide(snapshot, context);
        PolicyDecision confirmed = Decide(snapshot, context with { ManualUnhealthyConfirmed = true });

        Assert.Equal(PolicyDecisionKind.FailClosed, blocked.Kind);
        Assert.Equal(PolicyFailureKind.ManualConfirmationRequired, blocked.Failure!.Kind);
        Assert.Equal(["ObservationStale", "ObservationStale", "ManualExitNotHealthy"], blocked.Warnings.Select(w => w.Code.ToString()));
        Assert.Contains(blocked.Warnings, w => w.Code == PolicyWarningCode.ObservationStale && w.ExitNodeId == "node-a");
        Assert.Contains(blocked.Warnings, w => w.Code == PolicyWarningCode.ObservationStale && w.ExitNodeId == "node-b");
        Assert.Equal("selected:manual-forced", blocked.Exit!.Assessments.Single(a => a.NodeId == "node-a").Reason);
        Assert.Equal(ExitHealth.Unknown, blocked.Exit.Assessments.Single(a => a.NodeId == "node-a").Health);

        Assert.Equal(PolicyDecisionKind.Route, confirmed.Kind);
        Assert.Equal("node-a", confirmed.Exit!.SelectedNodeId);
        Assert.Equal(["ObservationStale", "ObservationStale", "ManualExitNotHealthy"], confirmed.Warnings.Select(w => w.Code.ToString()));
    }

    [Fact]
    public void ObservationAndHealthSnapshotValidateInputs()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ExitObservation("node-a", ExitHealth.Healthy, TimeSpan.FromMilliseconds(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ExitObservation("node-a", ExitHealth.Healthy, successRate: 1.1));
        Assert.Throws<ArgumentException>(() => new ExitHealthSnapshot([Healthy("node-a"), Healthy("node-a")]));
        ExitHealthSnapshot snapshot = ExitHealthSnapshot.From(Healthy("node-b"));
        Assert.Equal(ExitHealth.Unknown, snapshot.GetOrUnknown("node-a").Health);
        Assert.Equal(ExitHealth.Healthy, snapshot.GetOrUnknown("node-b").Health);
        Assert.True(snapshot.TryGetObservation("node-b", out ExitObservation b));
        Assert.Equal("node-b", b.ExitNodeId);
    }
}

internal static class ExitCandidateAssessmentTestExtensions
{
    public static double EligibilityWeight(this ExitCandidateAssessment assessment) =>
        assessment.Health == ExitHealth.Healthy ? 1.0 : assessment.Health == ExitHealth.Degraded ? 0.5 : 0.0;
}
