using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

/// <summary>
/// Pure, thread-safe evaluator for an immutable compiled snapshot. First matching rule wins. A missing or unknown
/// fact skips its rule; an unsupported or failed matcher and any missing route-capable exit fail closed.
/// </summary>
public static class PolicyEvaluator
{
    private const string MatchedReason = "matched:first-match";
    private const string NotMatchedReason = "skipped:not-matched";
    private const string UnknownReason = "skipped:unknown-or-missing-fact";

    public static PolicyDecision Evaluate(
        CompiledPolicySnapshot? snapshot,
        FlowFacts? facts,
        PolicyEvaluationContext? context = null)
    {
        if (snapshot is null)
        {
            return new PolicyDecision
            {
                Kind = PolicyDecisionKind.FailClosed,
                Mode = PolicyMode.RuleBased,
                Failure = new PolicyFailure(
                    PolicyFailureKind.NoSnapshotLoaded,
                    "No compiled policy snapshot is available; fail closed instead of permitting Direct egress."),
            };
        }

        FlowFacts effectiveFacts = facts ?? FlowFacts.Empty;
        context ??= PolicyEvaluationContext.Empty;
        ImmutableArray<RuleTrace>.Builder trace = ImmutableArray.CreateBuilder<RuleTrace>();
        ImmutableArray<PolicyWarning>.Builder warnings = ImmutableArray.CreateBuilder<PolicyWarning>();

        if (snapshot.Mode == PolicyMode.ExplicitDirect)
        {
            warnings.Add(new PolicyWarning(
                PolicyWarningCode.ExplicitDirectModeActive,
                "ExplicitDirect mode selects Direct for every flow without evaluating rules.",
                RuleId: PolicyCompiler.ExplicitDirectRuleId));
        }

        if (!ProtectionClassifier.TryValidateFakeIp(effectiveFacts, out PolicyFailure? fakeIpFailure))
        {
            return FailClosed(
                snapshot,
                PolicyDecisionKind.FailClosed,
                null,
                [],
                warnings.ToImmutable(),
                fakeIpFailure!);
        }

        if (effectiveFacts.DestinationAddress.TryGet(out System.Net.IPAddress? destinationForFakeIp)
            && ProtectionClassifier.IsFakeIp(destinationForFakeIp)
            && effectiveFacts.FakeIpBinding.TryGet(out FakeIpBinding activeBinding)
            && activeBinding.State == FakeIpBindingState.Active)
        {
            effectiveFacts = effectiveFacts.WithDomainEvidence(
                DomainEvidence.FakeIpAllocation(activeBinding.TargetDomain, activeBinding.SessionId));
        }

        PolicyProtectionKind protection = ProtectionClassifier.Classify(snapshot, effectiveFacts);
        if (protection is PolicyProtectionKind.PlatformProtected or PolicyProtectionKind.LocalAddress
            || (protection == PolicyProtectionKind.PrivateDefaultDirect && snapshot.Mode != PolicyMode.RuleBased))
        {
            PolicyDecisionBasis basis = protection == PolicyProtectionKind.PrivateDefaultDirect
                ? PolicyDecisionBasis.PrivateDefaultDirect
                : PolicyDecisionBasis.BuiltinProtection;
            return BuiltinDirect(snapshot, protection, basis, [], warnings.ToImmutable());
        }

        for (int i = 0; i < snapshot.RuleCount; i++)
        {
            if (!snapshot.TryGetRule(i, out CompiledPolicyRule rule))
            {
                return FailClosed(
                    snapshot,
                    PolicyDecisionKind.FailClosed,
                    null,
                    trace.ToImmutable(),
                    warnings.ToImmutable(),
                    new PolicyFailure(PolicyFailureKind.InternalError, $"Compiled rule index {i} is missing from the snapshot."));
            }

            MatcherTrace matcherTrace;
            try
            {
                matcherTrace = rule.Matcher.Evaluate(effectiveFacts);
            }
            catch (Exception exception)
            {
                matcherTrace = new MatcherTrace(
                    "matcher",
                    MatcherTraceStatus.Error,
                    "matcher:exception",
                    $"{exception.GetType().Name}: {exception.Message}");
                trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.Failed, "failed:matcher-exception", matcherTrace));
                return FailClosed(
                    snapshot,
                    PolicyDecisionKind.FailClosed,
                    rule,
                    trace.ToImmutable(),
                    warnings.ToImmutable(),
                    new PolicyFailure(
                        PolicyFailureKind.MatcherException,
                        $"Evaluating matcher for rule '{rule.Id}' threw {exception.GetType().Name}; fail closed.",
                        RuleId: rule.Id));
            }

            switch (matcherTrace.Status)
            {
                case MatcherTraceStatus.False:
                    trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.SkippedNotMatched, NotMatchedReason, matcherTrace));
                    continue;

                case MatcherTraceStatus.Unknown:
                    trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.SkippedUnknown, UnknownReason, matcherTrace));
                    continue;

                case MatcherTraceStatus.Unsupported:
                {
                    trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.Failed, "failed:matcher-unsupported", matcherTrace));
                    return FailClosed(
                        snapshot,
                        PolicyDecisionKind.FailClosed,
                        rule,
                        trace.ToImmutable(),
                        warnings.ToImmutable(),
                        new PolicyFailure(
                            PolicyFailureKind.MatcherUnsupported,
                            $"Matcher for rule '{rule.Id}' is unsupported at evaluation time: {matcherTrace.Reason}; fail closed.",
                            RuleId: rule.Id));
                }

                case MatcherTraceStatus.Error:
                {
                    trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.Failed, "failed:matcher-error", matcherTrace));
                    return FailClosed(
                        snapshot,
                        PolicyDecisionKind.FailClosed,
                        rule,
                        trace.ToImmutable(),
                        warnings.ToImmutable(),
                        new PolicyFailure(
                            PolicyFailureKind.MatcherFailed,
                            $"Matcher for rule '{rule.Id}' failed: {matcherTrace.Detail ?? matcherTrace.Reason}; fail closed.",
                            RuleId: rule.Id));
                }

                case MatcherTraceStatus.True:
                    if (protection == PolicyProtectionKind.PrivateDefaultDirect
                        && snapshot.Mode == PolicyMode.RuleBased
                        && rule.IsTerminalMatchAll)
                    {
                        trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.Matched, "matched:private-default-direct", matcherTrace));
                        return BuiltinDirect(
                            snapshot,
                            protection,
                            PolicyDecisionBasis.PrivateDefaultDirect,
                            trace.ToImmutable(),
                            warnings.ToImmutable(),
                            rule);
                    }

                    trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.Matched, MatchedReason, matcherTrace));
                    return ApplyMatchedRule(snapshot, rule, effectiveFacts, context, trace.ToImmutable(), warnings.ToImmutable());

                default:
                {
                    trace.Add(new RuleTrace(rule.Index, rule.Id, RuleTraceOutcome.Failed, "failed:invalid-matcher-status", matcherTrace));
                    return FailClosed(
                        snapshot,
                        PolicyDecisionKind.FailClosed,
                        rule,
                        trace.ToImmutable(),
                        warnings.ToImmutable(),
                        new PolicyFailure(
                            PolicyFailureKind.MatcherFailed,
                            $"Matcher for rule '{rule.Id}' returned an undefined status {(int)matcherTrace.Status}; fail closed.",
                            RuleId: rule.Id));
                }
            }
        }

        return FailClosed(
            snapshot,
            PolicyDecisionKind.FailClosed,
            null,
            trace.ToImmutable(),
            warnings.ToImmutable(),
            new PolicyFailure(
                PolicyFailureKind.NoTerminalMatch,
                "No rule matched the flow and no terminal MATCH rule produced a decision; fail closed."));
    }

    private static PolicyDecision ApplyMatchedRule(
        CompiledPolicySnapshot snapshot,
        CompiledPolicyRule rule,
        FlowFacts facts,
        PolicyEvaluationContext context,
        ImmutableArray<RuleTrace> trace,
        ImmutableArray<PolicyWarning> warnings)
    {
        switch (rule.Action.Kind)
        {
            case PolicyActionKind.Direct:
                return Matched(snapshot, PolicyDecisionKind.Direct, rule, trace, warnings, exit: null, failure: null);

            case PolicyActionKind.Block:
                return Matched(snapshot, PolicyDecisionKind.Block, rule, trace, warnings, exit: null, failure: null);

            case PolicyActionKind.Reject:
                return Matched(snapshot, PolicyDecisionKind.Reject, rule, trace, warnings, exit: null, failure: null);

            case PolicyActionKind.Dns:
                if (string.IsNullOrWhiteSpace(rule.Action.TargetId))
                {
                    return FailClosed(
                        snapshot,
                        PolicyDecisionKind.FailClosed,
                        rule,
                        trace,
                        warnings,
                        new PolicyFailure(
                            PolicyFailureKind.InternalError,
                            $"Dns action on rule '{rule.Id}' has no behavior id; fail closed.",
                            RuleId: rule.Id));
                }

                return Matched(snapshot, PolicyDecisionKind.Dns, rule, trace, warnings, exit: null, failure: null);

            case PolicyActionKind.Route:
                if (string.IsNullOrWhiteSpace(rule.Action.TargetId)
                    || !snapshot.TryGetRoutePolicy(rule.Action.TargetId, out CompiledRoutePolicy routePolicy))
                {
                    return FailClosed(
                        snapshot,
                        PolicyDecisionKind.FailClosed,
                        rule,
                        trace,
                        warnings,
                        new PolicyFailure(
                            PolicyFailureKind.MissingRoutePolicy,
                            $"Rule '{rule.Id}' references a route policy that is not in the snapshot; fail closed.",
                            RuleId: rule.Id));
                }

                ExitSelection selection;
                try
                {
                    selection = ExitSelectorEngine.Select(routePolicy, facts, context, rule.Id);
                }
                catch (Exception exception)
                {
                    selection = new ExitSelection
                    {
                        Status = ExitSelectionStatus.Failed,
                        RoutePolicyId = routePolicy.Id,
                        PoolId = routePolicy.Pool.Id,
                        Selector = routePolicy.Definition.Kind,
                        Failure = new PolicyFailure(
                            PolicyFailureKind.InternalError,
                            $"Exit selection threw {exception.GetType().Name}: {exception.Message}; fail closed.",
                            RuleId: rule.Id,
                            RoutePolicyId: routePolicy.Id,
                            PoolId: routePolicy.Pool.Id),
                    };
                }

                ImmutableArray<PolicyWarning> selectionWarnings = selection.Warnings.IsDefault ? [] : selection.Warnings;
                ImmutableArray<PolicyWarning> combinedWarnings = warnings.AddRange(selectionWarnings);
                if (selection.Status == ExitSelectionStatus.Selected && !string.IsNullOrEmpty(selection.SelectedNodeId))
                {
                    return Matched(snapshot, PolicyDecisionKind.Route, rule, trace, combinedWarnings, selection, failure: null);
                }

                PolicyFailure routeFailure = selection.Failure ?? new PolicyFailure(
                    PolicyFailureKind.NoEligibleExit,
                    $"Route policy '{routePolicy.Id}' selected no exit; fail closed.",
                    RuleId: rule.Id,
                    RoutePolicyId: routePolicy.Id,
                    PoolId: routePolicy.Pool.Id);
                return Matched(snapshot, PolicyDecisionKind.FailClosed, rule, trace, combinedWarnings, selection, routeFailure);

            default:
                return FailClosed(
                    snapshot,
                    PolicyDecisionKind.FailClosed,
                    rule,
                    trace,
                    warnings,
                    new PolicyFailure(
                        PolicyFailureKind.InternalError,
                        $"Rule '{rule.Id}' has an undefined action kind {(int)rule.Action.Kind}; fail closed.",
                        RuleId: rule.Id));
        }
    }

    private static PolicyDecision BuiltinDirect(
        CompiledPolicySnapshot snapshot,
        PolicyProtectionKind protection,
        PolicyDecisionBasis basis,
        ImmutableArray<RuleTrace> trace,
        ImmutableArray<PolicyWarning> warnings,
        CompiledPolicyRule? terminalRule = null) =>
        new()
        {
            Kind = PolicyDecisionKind.Direct,
            Basis = basis,
            Protection = protection,
            Mode = snapshot.Mode,
            SnapshotId = snapshot.PolicyId,
            SnapshotFingerprint = snapshot.Fingerprint,
            MatchedRuleId = terminalRule?.Id,
            MatchedRuleIndex = terminalRule?.Index,
            Action = PolicyActionDefinition.Direct(),
            Failure = null,
            Trace = trace,
            Warnings = warnings,
        };

    private static PolicyDecision Matched(
        CompiledPolicySnapshot snapshot,
        PolicyDecisionKind kind,
        CompiledPolicyRule rule,
        ImmutableArray<RuleTrace> trace,
        ImmutableArray<PolicyWarning> warnings,
        ExitSelection? exit,
        PolicyFailure? failure) =>
        new()
        {
            Kind = kind,
            Basis = PolicyDecisionBasis.Rule,
            Mode = snapshot.Mode,
            SnapshotId = snapshot.PolicyId,
            SnapshotFingerprint = snapshot.Fingerprint,
            MatchedRuleId = rule.Id,
            MatchedRuleIndex = rule.Index,
            Action = rule.Action,
            Exit = exit,
            Failure = failure,
            Trace = trace,
            Warnings = warnings,
        };

    private static PolicyDecision FailClosed(
        CompiledPolicySnapshot? snapshot,
        PolicyDecisionKind kind,
        CompiledPolicyRule? rule,
        ImmutableArray<RuleTrace> trace,
        ImmutableArray<PolicyWarning> warnings,
        PolicyFailure failure) =>
        new()
        {
            Kind = PolicyDecisionKind.FailClosed,
            Basis = PolicyDecisionBasis.None,
            Mode = snapshot?.Mode ?? PolicyMode.RuleBased,
            SnapshotId = snapshot?.PolicyId ?? string.Empty,
            SnapshotFingerprint = snapshot?.Fingerprint ?? string.Empty,
            MatchedRuleId = rule?.Id,
            MatchedRuleIndex = rule?.Index,
            Action = rule?.Action,
            Exit = null,
            Failure = failure,
            Trace = trace,
            Warnings = warnings,
        };
}
