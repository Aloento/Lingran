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

    public static string Explain(PolicyDecision? decision, FlowFacts? facts)
    {
        if (decision is null)
        {
            return "No policy decision.";
        }

        return ExplainCore(snapshot: null, decision, generation: null, facts);
    }

    public static string Explain(CompiledPolicySnapshot? snapshot, FlowFacts? facts, PolicyDecision? decision)
    {
        if (decision is null)
        {
            return "No policy decision.";
        }

        return ExplainCore(snapshot, decision, generation: null, facts);
    }

    private static string ExplainCore(CompiledPolicySnapshot? snapshot, PolicyDecision decision, long? generation, FlowFacts? facts = null)
    {
        StringBuilder builder = new();
        builder.Append("Policy: ").AppendLine(string.IsNullOrEmpty(decision.SnapshotId) ? "<none>" : decision.SnapshotId);
        if (generation is { } value)
        {
            builder.Append("Snapshot generation: ").AppendLine(value.ToString(CultureInfo.InvariantCulture));
        }

        builder.Append("Snapshot fingerprint: ").AppendLine(string.IsNullOrEmpty(decision.SnapshotFingerprint) ? "<none>" : decision.SnapshotFingerprint);
        builder.Append("Mode: ").AppendLine(decision.Mode.ToString());
        builder.Append("Decision basis: ").AppendLine(decision.Basis.ToString());
        if (decision.Protection != PolicyProtectionKind.None)
        {
            builder.Append("Protection: ").AppendLine(decision.Protection.ToString());
        }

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
        AppendFacts(builder, facts);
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

    /// <summary>Renders the caller-supplied facts and provenance. Nothing is resolved, measured or filled in.</summary>
    public static string ExplainFacts(FlowFacts? facts)
    {
        StringBuilder builder = new();
        AppendFacts(builder, facts);
        return builder.ToString();
    }

    private static void AppendFacts(StringBuilder builder, FlowFacts? facts)
    {
        if (facts is null)
        {
            builder.AppendLine("Flow facts: not supplied.");
            return;
        }

        builder.AppendLine("Flow facts (caller supplied; evaluation performs no resolution or probing):");
        if (facts.Domain.IsKnown)
        {
            builder.Append("  domain: ").Append(facts.Domain.Value)
                .Append("; source=").Append(facts.Domain.Source)
                .Append("; priority=").Append(facts.Domain.Priority.ToString(CultureInfo.InvariantCulture))
                .AppendLine();
        }
        else if (facts.Domain.IsAmbiguous)
        {
            builder.AppendLine("  domain: ambiguous; conflicting same-priority evidence; dependent conditions are undecidable");
        }
        else
        {
            builder.AppendLine("  domain: unknown");
        }

        foreach (DomainEvidence evidence in facts.Domain.Candidates)
        {
            builder.Append("    evidence: value=").Append(evidence.Value)
                .Append("; source=").Append(evidence.Source)
                .Append("; priority=").Append(evidence.Priority.ToString(CultureInfo.InvariantCulture));
            if (!string.IsNullOrEmpty(evidence.Detail))
            {
                builder.Append("; detail=").Append(evidence.Detail);
            }

            builder.AppendLine();
        }

        AppendFact(builder, "destination IP", facts.DestinationAddress, static a => a.ToString());
        AppendFact(builder, "source IP", facts.SourceAddress, static a => a.ToString());
        AppendFact(builder, "destination port", facts.DestinationPort, static p => p.ToString(CultureInfo.InvariantCulture));
        AppendFact(builder, "source port", facts.SourcePort, static p => p.ToString(CultureInfo.InvariantCulture));
        AppendFact(builder, "transport", facts.Transport, static t => t.ToString());
        AppendFact(builder, "application protocol clue", facts.ApplicationProtocol, static a => a.ToString());
        AppendFact(builder, "process", facts.ProcessName, static n => n);
        AppendFact(builder, "package", facts.PackageName, static n => n);
        AppendFact(builder, "network type", facts.NetworkType, static n => n.ToString());
        AppendFact(builder, "Wi-Fi SSID", facts.WifiSsid, static s => s);
        AppendFact(builder, "interface", facts.InterfaceName, static s => s);
        if (facts.InterfaceAddresses.IsDefaultOrEmpty)
        {
            builder.AppendLine("  interface addresses: unknown");
        }
        else
        {
            foreach (InterfaceAddressFact item in facts.InterfaceAddresses)
            {
                builder.Append("  interface address: ").Append(item.Address)
                    .Append("; interface=").Append(item.InterfaceName ?? "<unknown>")
                    .Append("; source=").Append(item.Origin.Source)
                    .Append("; priority=").Append(item.Origin.Priority.ToString(CultureInfo.InvariantCulture))
                    .AppendLine();
            }
        }

        if (facts.FakeIpBinding.TryGet(out FakeIpBinding binding))
        {
            builder.Append("  Fake-IP binding: target=").Append(binding.TargetDomain)
                .Append("; virtual=").Append(binding.VirtualAddress)
                .Append("; state=").Append(binding.State)
                .Append("; resolved=").Append(binding.ResolvedAddress?.ToString() ?? "<unknown>")
                .Append("; session=").Append(binding.SessionId ?? "<unspecified>")
                .Append("; source=").Append(facts.FakeIpBinding.Origin.Source)
                .Append("; priority=").Append(facts.FakeIpBinding.Origin.Priority.ToString(CultureInfo.InvariantCulture))
                .AppendLine();
        }
        else
        {
            builder.AppendLine("  Fake-IP binding: none supplied");
        }
    }

    private static void AppendFact<T>(StringBuilder builder, string name, FlowFact<T> fact, Func<T, string> format)
    {
        if (!fact.HasValue)
        {
            builder.Append("  ").Append(name).AppendLine(": unknown");
            return;
        }

        builder.Append("  ").Append(name).Append(": ").Append(format(fact.Value))
            .Append("; source=").Append(fact.Origin.Source)
            .Append("; priority=").Append(fact.Origin.Priority.ToString(CultureInfo.InvariantCulture));
        if (!string.IsNullOrEmpty(fact.Origin.Detail))
        {
            builder.Append("; detail=").Append(fact.Origin.Detail);
        }

        builder.AppendLine();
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

                if (assessment.ObservedAt is { } observedAt)
                {
                    builder.Append("; observedAt=").Append(observedAt.ToString("O", CultureInfo.InvariantCulture));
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
