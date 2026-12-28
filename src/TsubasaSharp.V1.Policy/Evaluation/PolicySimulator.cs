using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

/// <summary>One synthetic flow evaluated step by step. The supplied facts are kept for explanation only.</summary>
public sealed record PolicySimulationStep(int Index, FlowFacts Facts, PolicyDecision Decision, string Explanation)
{
    public PolicyDecisionKind Kind => Decision.Kind;
}

/// <summary>Result of an offline policy simulation. No packet is sent and no name is resolved.</summary>
public sealed record PolicySimulationReport
{
    public const bool PerformsNetworkIo = false;
    public const bool PerformsDnsResolution = false;

    public required string SnapshotId { get; init; }
    public string? SnapshotVersion { get; init; }
    public required string SnapshotFingerprint { get; init; }
    public required ImmutableArray<PolicySimulationStep> Steps { get; init; }
}

/// <summary>Side-by-side offline evaluation of the same synthetic flows under two snapshots.</summary>
public sealed record PolicySimulationDifference(int FlowIndex, PolicyDecision Before, PolicyDecision After)
{
    public bool DecisionChanged =>
        Before.Kind != After.Kind
        || !string.Equals(Before.MatchedRuleId, After.MatchedRuleId, StringComparison.Ordinal)
        || !string.Equals(Before.Exit?.SelectedNodeId, After.Exit?.SelectedNodeId, StringComparison.Ordinal);
}

public sealed record PolicySimulationComparison
{
    public required PolicySimulationReport Before { get; init; }
    public required PolicySimulationReport After { get; init; }
    public required ImmutableArray<PolicySimulationDifference> Differences { get; init; }

    public bool SnapshotChanged => !string.Equals(Before.SnapshotFingerprint, After.SnapshotFingerprint, StringComparison.Ordinal);
    public bool HasDecisionChanges => Differences.Any(static d => d.DecisionChanged);
}

/// <summary>
/// Pure offline simulation over caller-supplied facts. It calls the same evaluator as the runtime, but never the
/// host's enforcement layer. It does not read or establish real connections, probe exits or resolve domains.
/// </summary>
public static class PolicySimulator
{
    public static PolicySimulationReport Simulate(
        CompiledPolicySnapshot? snapshot,
        IEnumerable<FlowFacts?>? flows,
        PolicyEvaluationContext? context = null,
        bool isolateStickyState = true)
    {
        PolicyEvaluationContext effectiveContext = context ?? PolicyEvaluationContext.Empty;
        if (isolateStickyState && effectiveContext.Sticky is not null)
        {
            effectiveContext = effectiveContext with { Sticky = new ExitStickyState(effectiveContext.Sticky.Capacity) };
        }

        ImmutableArray<PolicySimulationStep>.Builder steps = ImmutableArray.CreateBuilder<PolicySimulationStep>();
        int index = 0;
        foreach (FlowFacts? supplied in flows ?? [])
        {
            FlowFacts facts = supplied ?? FlowFacts.Empty;
            PolicyDecision decision = PolicyEvaluator.Evaluate(snapshot, facts, effectiveContext);
            string explanation = PolicyExplainer.Explain(snapshot, facts, decision);
            steps.Add(new PolicySimulationStep(index++, facts, decision, explanation));
        }

        return new PolicySimulationReport
        {
            SnapshotId = snapshot?.PolicyId ?? string.Empty,
            SnapshotVersion = snapshot?.SourceVersion,
            SnapshotFingerprint = snapshot?.Fingerprint ?? string.Empty,
            Steps = steps.ToImmutable(),
        };
    }

    public static PolicySimulationComparison Compare(
        CompiledPolicySnapshot? before,
        CompiledPolicySnapshot? after,
        IEnumerable<FlowFacts?>? flows,
        Func<PolicyEvaluationContext>? contextFactory = null)
    {
        FlowFacts?[] frozen = [.. flows ?? []];
        PolicySimulationReport left = Simulate(before, frozen, contextFactory?.Invoke(), isolateStickyState: true);
        PolicySimulationReport right = Simulate(after, frozen, contextFactory?.Invoke(), isolateStickyState: true);
        ImmutableArray<PolicySimulationDifference>.Builder differences = ImmutableArray.CreateBuilder<PolicySimulationDifference>(left.Steps.Length);
        for (int i = 0; i < left.Steps.Length && i < right.Steps.Length; i++)
        {
            differences.Add(new PolicySimulationDifference(i, left.Steps[i].Decision, right.Steps[i].Decision));
        }

        return new PolicySimulationComparison
        {
            Before = left,
            After = right,
            Differences = differences.ToImmutable(),
        };
    }
}
