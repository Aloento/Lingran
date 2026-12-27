using System.Collections.Immutable;
using System.Globalization;
using System.Text;

namespace TsubasaSharp.V1.Policy;

/// <summary>
/// Renders a deterministic, human-readable explanation from a decision, its matcher trace, and (when available)
/// the snapshot. Explanations are observational only; the host remains responsible for enforcing the decision.
/// </summary>
public static class PolicyExplainer
{
    public static string Explain(PolicyDecision? decision)
    {
        if (decision is null)
        {
            return "No policy decision.";
        }

        return ExplainCore(snapshot: null, decision, generation: null);
    }

    public static string Explain(PolicyAssignment? assignment)
    {
        if (assignment is null)
        {
            return "No policy assignment.";
        }

        return ExplainCore(assignment.Snapshot, assignment.Decision, assignment.Generation);
    }

    public static string Explain(CompiledPolicySnapshot? snapshot, PolicyDecision? decision)
    {
        if (decision is null)
        {
            return "No policy decision.";
        }

        return ExplainCore(snapshot, decision, generation: null);
    }

    private static string ExplainCore(CompiledPolicySnapshot? snapshot, PolicyDecision decision, long? generation)
    {
        StringBuilder builder = new();
        builder.Append("Policy: ").AppendLine(string.IsNullOrEmpty(decision.SnapshotId) ? "<none>" : decision.SnapshotId);
        if (generation is { } value)
        {
            builder.Append("Snapshot generation: ").AppendLine(value.ToString(CultureInfo.InvariantCulture));
        }

        builder.Append("Snapshot fingerprint: ").AppendLine(string.IsNullOrEmpty(decision.SnapshotFingerprint) ? "<none>" : decision.SnapshotFingerprint);
        builder.Append("Mode: ").AppendLine(decision.Mode.ToString());
        builder.Append("Decision: ").AppendLine(decision.Kind.ToString());
        if (decision.MatchedRuleId is not null)
        {
            builder.Append("Matched rule: [")
                .Append(decision.MatchedRuleIndex?.ToString(CultureInfo.InvariantCulture) ?? "?")
                .Append("] ")
                .AppendLine(decision.MatchedRuleId);
        }
        else
        {
            builder.AppendLine("Matched rule: none");
        }

        builder.Append("Action: ").AppendLine(DescribeAction(decision.Action));
        AppendFailure(builder, decision.Failure);
        AppendExit(builder, decision.Exit);
        AppendWarnings(builder, decision.Warnings);

        if (decision.Trace.Length > 0)
        {
            builder.AppendLine("Rule evaluation (in order; stops at first match or fail-closed matcher failure):");
            foreach (RuleTrace ruleTrace in decision.Trace)
            {
                builder.Append("  [")
                    .Append(ruleTrace.Index.ToString(CultureInfo.InvariantCulture))
                    .Append("] ")
                    .Append(ruleTrace.RuleId)
                    .Append(": ")
                    .Append(ruleTrace.Outcome.ToString())
                    .Append(" (")
                    .Append(ruleTrace.Reason)
                    .AppendLine(")");
                AppendMatcher(builder, ruleTrace.Matcher, "      ");
            }
        }
        else
        {
            builder.AppendLine("Rule evaluation: none (no evaluated rule trace is available).");
        }

        if (snapshot is not null)
        {
            AppendNotEvaluated(builder, snapshot, decision.Trace);
        }

        return builder.ToString();
    }

    private static void AppendMatcher(StringBuilder builder, MatcherTrace trace, string indent)
    {
        builder.Append(indent)
            .Append(trace.Kind)
            .Append(" -> ")
            .Append(trace.Status)
            .Append(": ")
            .Append(trace.Reason);
        if (!string.IsNullOrEmpty(trace.Detail))
        {
            builder.Append(" [").Append(trace.Detail).Append(']');
        }

        builder.AppendLine();
        foreach (MatcherTrace child in trace.Children)
        {
            AppendMatcher(builder, child, indent + "  ");
        }
    }

    private static void AppendFailure(StringBuilder builder, PolicyFailure? failure)
    {
        if (failure is null)
        {
            builder.AppendLine("Failure: none");
            return;
        }

        builder.Append("Failure: ").Append(failure.Kind).Append(": ").Append(failure.Message);
        if (failure.RuleId is not null)
        {
            builder.Append(" [rule=").Append(failure.RuleId).Append(']');
        }

        if (failure.RoutePolicyId is not null)
        {
            builder.Append(" [routePolicy=").Append(failure.RoutePolicyId).Append(']');
        }

        if (failure.PoolId is not null)
        {
            builder.Append(" [pool=").Append(failure.PoolId).Append(']');
        }

        builder.AppendLine();
    }

    private static void AppendExit(StringBuilder builder, ExitSelection? exit)
    {
        if (exit is null)
        {
            return;
        }

        builder.Append("Exit selection: status=").Append(exit.Status)
            .Append("; routePolicy=").Append(exit.RoutePolicyId)
            .Append("; pool=").Append(exit.PoolId)
            .Append("; selector=").AppendLine(exit.Selector.ToString());
        if (exit.SelectedNodeId is not null)
        {
            builder.Append("Selected exit: ").Append(exit.SelectedNodeId);
            if (!string.IsNullOrEmpty(exit.SelectedDisplayName))
            {
                builder.Append(" (").Append(exit.SelectedDisplayName).Append(')');
            }

            if (exit.SelectedScore is { } score)
            {
                builder.Append("; score=").Append(FormatNumber(score));
            }

            if (exit.StickyKey is not null)
            {
                builder.Append("; stickyKey=").Append(exit.StickyKey);
            }

            builder.AppendLine();
        }

        if (exit.Assessments.Length > 0)
        {
            builder.AppendLine("Exit candidate assessments:");
            foreach (ExitCandidateAssessment assessment in exit.Assessments)
            {
                builder.Append("  - ").Append(assessment.NodeId)
                    .Append(": health=").Append(assessment.Health)
                    .Append("; eligible=").Append(assessment.Eligible ? "yes" : "no")
                    .Append("; stickyPreserved=").Append(assessment.StickyPreserved ? "yes" : "no")
                    .Append("; reason=").Append(assessment.Reason);
                if (assessment.Score is { } candidateScore)
                {
                    builder.Append("; score=").Append(FormatNumber(candidateScore));
                }

                if (assessment.Weight != 1.0d)
                {
                    builder.Append("; weight=").Append(FormatNumber(assessment.Weight));
                }

                if (assessment.LatencyMilliseconds is { } latency)
                {
                    builder.Append("; latencyMs=").Append(FormatNumber(latency));
                }

                if (assessment.SuccessRate is { } successRate)
                {
                    builder.Append("; successRate=").Append(FormatNumber(successRate));
                }

                builder.AppendLine();
            }
        }
    }

    private static void AppendWarnings(StringBuilder builder, ImmutableArray<PolicyWarning> warnings)
    {
        if (warnings.IsDefaultOrEmpty)
        {
            builder.AppendLine("Warnings: none");
            return;
        }

        builder.Append("Warnings (").Append(warnings.Length.ToString(CultureInfo.InvariantCulture)).AppendLine("):");
        foreach (PolicyWarning warning in warnings)
        {
            builder.Append("  - [").Append(warning.Code).Append("] ").Append(warning.Message);
            if (warning.RuleId is not null)
            {
                builder.Append(" [rule=").Append(warning.RuleId).Append(']');
            }

            if (warning.RoutePolicyId is not null)
            {
                builder.Append(" [routePolicy=").Append(warning.RoutePolicyId).Append(']');
            }

            if (warning.ExitNodeId is not null)
            {
                builder.Append(" [exit=").Append(warning.ExitNodeId).Append(']');
            }

            builder.AppendLine();
        }
    }

    private static void AppendNotEvaluated(StringBuilder builder, CompiledPolicySnapshot snapshot, ImmutableArray<RuleTrace> trace)
    {
        HashSet<int> evaluatedIndexes = new();
        foreach (RuleTrace ruleTrace in trace)
        {
            evaluatedIndexes.Add(ruleTrace.Index);
        }

        List<CompiledPolicyRule>? notEvaluated = null;
        for (int i = 0; i < snapshot.RuleCount; i++)
        {
            if (snapshot.TryGetRule(i, out CompiledPolicyRule rule) && !evaluatedIndexes.Contains(rule.Index))
            {
                (notEvaluated ??= []).Add(rule);
            }
        }

        if (notEvaluated is null)
        {
            return;
        }

        builder.AppendLine("Rules not evaluated (evaluation stopped earlier):");
        foreach (CompiledPolicyRule rule in notEvaluated)
        {
            builder.Append("  [").Append(rule.Index.ToString(CultureInfo.InvariantCulture)).Append("] ").Append(rule.Id).AppendLine(": not-evaluated");
        }
    }

    private static string DescribeAction(PolicyActionDefinition? action)
    {
        if (action is null)
        {
            return "none";
        }

        return action.Kind switch
        {
            PolicyActionKind.Direct => "Direct: explicit direct egress permitted for this flow",
            PolicyActionKind.Block => "Block: host returns a local error (RST/ICMP/DNS error); no egress or direct fallback",
            PolicyActionKind.Reject => "Reject: host silently drops the flow; no egress or direct fallback",
            PolicyActionKind.Dns => $"Dns -> behavior '{action.TargetId}': named behavior selected; host enforces it",
            PolicyActionKind.Route => $"Route -> route policy '{action.TargetId}'",
            _ => $"undefined action kind '{(int)action.Kind}' (host must fail closed)",
        };
    }

    private static string FormatNumber(double value) => value.ToString("0.######", CultureInfo.InvariantCulture);
}
