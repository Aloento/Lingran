using System.Collections.Immutable;
using System.Text;

namespace TsubasaSharp.V1.Policy;

/// <summary>Pure selector logic over externally supplied health. It never performs probes or opens connections.</summary>
internal static class ExitSelectorEngine
{
    public const double WeightScale = 1_000_000d;
    public const double MinCandidateWeight = 0.000001d;
    public const double MaxCandidateWeight = 1_000_000_000d;

    public static ExitSelection Select(CompiledRoutePolicy route, FlowFacts facts, PolicyEvaluationContext context, string ruleId)
    {
        CompiledExitPool pool = route.Pool;
        ExitSelectorDefinition definition = route.Definition;
        if (pool.Candidates.IsDefaultOrEmpty)
        {
            return Fail(route, definition.Kind, [], [], PolicyFailureKind.EmptyExitPool,
                $"Exit pool '{pool.Id}' has no candidates.", ruleId);
        }

        ExitHealthSnapshot health = context.Health ?? ExitHealthSnapshot.Empty;
        List<PolicyWarning> freshnessWarnings = [];
        health = ApplyFreshness(route, health, context, ruleId, freshnessWarnings);
        try
        {
            ExitSelection selection = definition switch
            {
                AutoSelectorDefinition => SelectAuto(route, health, ruleId),
                SmartSelectorDefinition smart => SelectSmart(route, health, smart.Weights ?? SmartSelectorWeights.Default, ruleId),
                ManualSelectorDefinition manual => SelectManual(route, health, manual, context, ruleId),
                FailoverSelectorDefinition => SelectFailover(route, health, ruleId),
                LoadBalanceSelectorDefinition loadBalance => SelectLoadBalance(route, facts, context, health, loadBalance, ruleId),
                _ => Fail(route, definition.Kind, [], [], PolicyFailureKind.InvalidSelector,
                    $"Route policy '{route.Id}' has an unsupported selector definition '{definition.GetType().Name}'.", ruleId),
            };
            if (freshnessWarnings.Count > 0)
            {
                ImmutableArray<PolicyWarning> existing = selection.Warnings.IsDefaultOrEmpty ? [] : selection.Warnings;
                selection = selection with { Warnings = [.. freshnessWarnings, .. existing] };
            }

            return selection;
        }
        catch (Exception ex)
        {
            return Fail(route, definition.Kind, [], [], PolicyFailureKind.InternalError,
                $"Exit selector for route policy '{route.Id}' failed unexpectedly: {ex.GetType().Name}: {ex.Message}", ruleId);
        }
    }

    private static ExitHealthSnapshot ApplyFreshness(
        CompiledRoutePolicy route,
        ExitHealthSnapshot supplied,
        PolicyEvaluationContext context,
        string ruleId,
        List<PolicyWarning> warnings)
    {
        if (context.EvaluationTime is not { } evaluationTime || context.MaxObservationAge is not { } maxAge)
        {
            return supplied;
        }

        List<ExitObservation> effective = [];
        bool changed = false;
        foreach (CompiledExitCandidate candidate in route.Pool.Candidates)
        {
            if (!supplied.TryGetObservation(candidate.NodeId, out ExitObservation observation))
            {
                continue;
            }

            bool fresh = maxAge >= TimeSpan.Zero
                && observation.ObservedAt is { } observedAt
                && observedAt <= evaluationTime
                && evaluationTime - observedAt <= maxAge;
            if (fresh)
            {
                effective.Add(observation);
                continue;
            }

            changed = true;
            effective.Add(new ExitObservation(candidate.NodeId, ExitHealth.Unknown, null, null, observation.ObservedAt));
            string timestamp = observation.ObservedAt?.ToString("O", System.Globalization.CultureInfo.InvariantCulture) ?? "missing";
            warnings.Add(new PolicyWarning(
                PolicyWarningCode.ObservationStale,
                $"Exit node '{candidate.NodeId}' has a stale or untimestamped observation (observedAt={timestamp}); treated as Unknown.",
                ruleId,
                route.Id,
                candidate.NodeId));
        }

        return changed ? new ExitHealthSnapshot(effective) : supplied;
    }

    private static ExitSelection SelectAuto(CompiledRoutePolicy route, ExitHealthSnapshot health, string ruleId)
    {
        CompiledExitCandidate[] candidates = [.. route.Pool.Candidates];
        ExitObservation[] observations = [.. candidates.Select(c => health.GetOrUnknown(c.NodeId))];
        List<int> eligible = [];
        for (int i = 0; i < candidates.Length; i++)
        {
            if (observations[i].Health == ExitHealth.Healthy)
            {
                eligible.Add(i);
            }
        }

        if (eligible.Count == 0)
        {
            ImmutableArray<ExitCandidateAssessment> all = [.. Enumerable.Range(0, candidates.Length)
                .Select(i => Assess(candidates[i], observations[i], false, HealthReason(observations[i].Health)))];
            return Fail(route, ExitSelectorKind.Auto, all, [], PolicyFailureKind.NoEligibleExit,
                $"No Healthy exit candidate is available in pool '{route.Pool.Id}' (auto selector); unknown health is not eligible.", ruleId);
        }

        // Pool order is the final tie-breaker; healthy nodes with unknown latency are ordered after measured nodes.
        int selectedIndex = eligible
            .OrderBy(i => observations[i].Latency is null ? 1 : 0)
            .ThenBy(i => observations[i].Latency ?? TimeSpan.MaxValue)
            .ThenBy(i => i)
            .First();

        ImmutableArray<ExitCandidateAssessment>.Builder assessments = ImmutableArray.CreateBuilder<ExitCandidateAssessment>(candidates.Length);
        List<PolicyWarning> warnings = [];
        for (int i = 0; i < candidates.Length; i++)
        {
            ExitObservation observation = observations[i];
            if (observation.Health != ExitHealth.Healthy)
            {
                assessments.Add(Assess(candidates[i], observation, false, HealthReason(observation.Health)));
                continue;
            }

            if (observation.Latency is null)
            {
                warnings.Add(new PolicyWarning(
                    PolicyWarningCode.UnknownLatencyOrderedLast,
                    $"Exit node '{candidates[i].NodeId}' is Healthy but has unknown latency; it is ordered after measured Healthy candidates.",
                    ruleId, route.Id, candidates[i].NodeId));
            }

            string reason = i == selectedIndex
                ? observation.Latency is null ? "selected:unknown-latency" : "selected:lowest-latency"
                : observation.Latency is null ? "eligible:unknown-latency" : "eligible:slower-latency";
            assessments.Add(Assess(candidates[i], observation, true, reason));
        }

        return Selected(route, ExitSelectorKind.Auto, candidates[selectedIndex].NodeId, null, null, assessments.ToImmutable(), warnings);
    }

    private static ExitSelection SelectFailover(CompiledRoutePolicy route, ExitHealthSnapshot health, string ruleId)
    {
        CompiledExitCandidate[] candidates = [.. route.Pool.Candidates];
        ExitObservation[] observations = [.. candidates.Select(c => health.GetOrUnknown(c.NodeId))];
        int selectedIndex = -1;
        for (int i = 0; i < candidates.Length; i++)
        {
            if (observations[i].Health == ExitHealth.Healthy)
            {
                selectedIndex = i;
                break;
            }
        }

        if (selectedIndex < 0)
        {
            ImmutableArray<ExitCandidateAssessment> all = [.. Enumerable.Range(0, candidates.Length)
                .Select(i => Assess(candidates[i], observations[i], false, HealthReason(observations[i].Health)))];
            return Fail(route, ExitSelectorKind.Failover, all, [], PolicyFailureKind.NoEligibleExit,
                $"No Healthy exit candidate is available in pool '{route.Pool.Id}' (failover selector); unknown health is not eligible.", ruleId);
        }

        ImmutableArray<ExitCandidateAssessment>.Builder assessments = ImmutableArray.CreateBuilder<ExitCandidateAssessment>(candidates.Length);
        for (int i = 0; i < candidates.Length; i++)
        {
            ExitObservation observation = observations[i];
            string reason = observation.Health != ExitHealth.Healthy
                ? HealthReason(observation.Health)
                : i == selectedIndex ? "selected:first-healthy" : "eligible:not-first-healthy";
            assessments.Add(Assess(candidates[i], observation, observation.Health == ExitHealth.Healthy, reason));
        }

        return Selected(route, ExitSelectorKind.Failover, candidates[selectedIndex].NodeId, null, null, assessments.ToImmutable(), []);
    }

    private static ExitSelection SelectManual(
        CompiledRoutePolicy route,
        ExitHealthSnapshot health,
        ManualSelectorDefinition manual,
        PolicyEvaluationContext context,
        string ruleId)
    {
        CompiledExitCandidate[] candidates = [.. route.Pool.Candidates];
        ExitObservation[] observations = [.. candidates.Select(c => health.GetOrUnknown(c.NodeId))];
        int selectedIndex = Array.FindIndex(candidates, c => string.Equals(c.NodeId, manual.ExitNodeId, StringComparison.Ordinal));
        if (selectedIndex < 0)
        {
            return Fail(route, ExitSelectorKind.Manual, [], [], PolicyFailureKind.UnknownExitNode,
                $"Manual selector for route policy '{route.Id}' refers to exit node '{manual.ExitNodeId}', which is not in pool '{route.Pool.Id}'.", ruleId);
        }

        ExitObservation selectedObservation = observations[selectedIndex];
        List<PolicyWarning> warnings = [];
        if (selectedObservation.Health != ExitHealth.Healthy)
        {
            warnings.Add(new PolicyWarning(
                PolicyWarningCode.ManualExitNotHealthy,
                $"Manual selector forced exit node '{candidates[selectedIndex].NodeId}' whose externally supplied health is {selectedObservation.Health}.",
                ruleId, route.Id, candidates[selectedIndex].NodeId));
        }

        ImmutableArray<ExitCandidateAssessment>.Builder assessments = ImmutableArray.CreateBuilder<ExitCandidateAssessment>(candidates.Length);
        for (int i = 0; i < candidates.Length; i++)
        {
            ExitObservation observation = observations[i];
            string reason = i == selectedIndex
                ? observation.Health == ExitHealth.Healthy ? "selected:manual-healthy" : "selected:manual-forced"
                : "not-selected:manual-selector";
            assessments.Add(Assess(candidates[i], observation, i == selectedIndex, reason));
        }

        ImmutableArray<ExitCandidateAssessment> manualAssessments = assessments.ToImmutable();
        if (selectedObservation.Health != ExitHealth.Healthy && !context.ManualUnhealthyConfirmed)
        {
            return Fail(
                route,
                ExitSelectorKind.Manual,
                manualAssessments,
                warnings,
                PolicyFailureKind.ManualConfirmationRequired,
                $"Manual selector chose exit node '{candidates[selectedIndex].NodeId}' whose externally supplied health is {selectedObservation.Health}; explicit confirmation is required.",
                ruleId);
        }

        return Selected(route, ExitSelectorKind.Manual, candidates[selectedIndex].NodeId, null, null, manualAssessments, warnings);
    }

    private static ExitSelection SelectSmart(CompiledRoutePolicy route, ExitHealthSnapshot health, SmartSelectorWeights weights, string ruleId)
    {
        CompiledExitCandidate[] candidates = [.. route.Pool.Candidates];
        ExitObservation[] observations = [.. candidates.Select(c => health.GetOrUnknown(c.NodeId))];
        double healthWeight = weights.Health;
        double latencyWeight = weights.Latency;
        double successWeight = weights.SuccessRate;
        double totalWeight = healthWeight + latencyWeight + successWeight;
        if (!(totalWeight > 0) || !double.IsFinite(totalWeight))
        {
            return Fail(route, ExitSelectorKind.Smart, [], [], PolicyFailureKind.InvalidSelector,
                $"Smart selector for route policy '{route.Id}' has invalid weights.", ruleId);
        }

        List<int> eligible = [];
        for (int i = 0; i < candidates.Length; i++)
        {
            if (observations[i].Health is ExitHealth.Healthy or ExitHealth.Degraded)
            {
                eligible.Add(i);
            }
        }

        if (eligible.Count == 0)
        {
            ImmutableArray<ExitCandidateAssessment> all = [.. Enumerable.Range(0, candidates.Length)
                .Select(i => Assess(candidates[i], observations[i], false, HealthReason(observations[i].Health)))];
            return Fail(route, ExitSelectorKind.Smart, all, [], PolicyFailureKind.NoEligibleExit,
                $"No Healthy or Degraded exit candidate is available in pool '{route.Pool.Id}' (smart selector); unknown health is not eligible.", ruleId);
        }

        double? fastestMs = null;
        foreach (int index in eligible)
        {
            if (observations[index].Latency is { } latency)
            {
                double ms = Math.Max(latency.TotalMilliseconds, 0.001d);
                fastestMs = fastestMs is null ? ms : Math.Min(fastestMs.Value, ms);
            }
        }

        double[] scores = new double[candidates.Length];
        bool[] isEligible = new bool[candidates.Length];
        List<PolicyWarning> warnings = [];
        foreach (int index in eligible)
        {
            isEligible[index] = true;
            ExitObservation observation = observations[index];
            double healthScore = observation.Health == ExitHealth.Healthy ? 1.0d : 0.5d;
            double latencyScore = 0.0d;
            if (observation.Latency is { } latency && fastestMs is not null)
            {
                latencyScore = Math.Clamp(fastestMs.Value / Math.Max(latency.TotalMilliseconds, 0.001d), 0.0d, 1.0d);
            }

            double successScore = observation.SuccessRate ?? 0.0d;
            scores[index] = ((healthWeight * healthScore) + (latencyWeight * latencyScore) + (successWeight * successScore)) / totalWeight;

            if (latencyWeight > 0 && observation.Latency is null)
            {
                warnings.Add(new PolicyWarning(
                    PolicyWarningCode.MissingMeasurementsScoredZero,
                    $"Smart selector scored missing latency as 0 for exit node '{candidates[index].NodeId}'.",
                    ruleId, route.Id, candidates[index].NodeId));
            }

            if (successWeight > 0 && observation.SuccessRate is null)
            {
                warnings.Add(new PolicyWarning(
                    PolicyWarningCode.MissingMeasurementsScoredZero,
                    $"Smart selector scored missing success rate as 0 for exit node '{candidates[index].NodeId}'.",
                    ruleId, route.Id, candidates[index].NodeId));
            }
        }

        int selectedIndex = eligible[0];
        for (int i = 1; i < eligible.Count; i++)
        {
            int index = eligible[i];
            if (scores[index] > scores[selectedIndex])
            {
                selectedIndex = index;
            }
        }

        ImmutableArray<ExitCandidateAssessment>.Builder assessments = ImmutableArray.CreateBuilder<ExitCandidateAssessment>(candidates.Length);
        for (int i = 0; i < candidates.Length; i++)
        {
            ExitObservation observation = observations[i];
            if (!isEligible[i])
            {
                assessments.Add(Assess(candidates[i], observation, false, HealthReason(observation.Health)));
                continue;
            }

            string reason = i == selectedIndex ? "selected:highest-score" : "eligible:lower-or-tied-score";
            assessments.Add(Assess(candidates[i], observation, true, reason, scores[i]));
        }

        return Selected(route, ExitSelectorKind.Smart, candidates[selectedIndex].NodeId, scores[selectedIndex], null, assessments.ToImmutable(), warnings);
    }

    private static ExitSelection SelectLoadBalance(
        CompiledRoutePolicy route,
        FlowFacts facts,
        PolicyEvaluationContext context,
        ExitHealthSnapshot health,
        LoadBalanceSelectorDefinition loadBalance,
        string ruleId)
    {
        if (context.Sticky is null)
        {
            return Fail(route, ExitSelectorKind.LoadBalance, [], [], PolicyFailureKind.StickyStateMissing,
                $"Load-balance route policy '{route.Id}' requires a sticky state side-table.", ruleId);
        }

        string fullKey;
        switch (loadBalance.Scope)
        {
            case StickyScope.Flow:
                if (string.IsNullOrWhiteSpace(context.StickyKey))
                {
                    return Fail(route, ExitSelectorKind.LoadBalance, [], [], PolicyFailureKind.StickyKeyMissing,
                        $"Load-balance route policy '{route.Id}' uses flow stickiness but no non-empty StickyKey was supplied.", ruleId);
                }

                fullKey = $"{route.Id}|flow:{context.StickyKey}";
                break;

            case StickyScope.Target:
                if (!facts.TryGetTargetIdentity(out string target))
                {
                    return Fail(route, ExitSelectorKind.LoadBalance, [], [], PolicyFailureKind.StickyTargetMissing,
                        $"Load-balance route policy '{route.Id}' uses target stickiness but neither a domain nor a destination IP is known.", ruleId);
                }

                fullKey = $"{route.Id}|target:{target}";
                break;

            default:
                return Fail(route, ExitSelectorKind.LoadBalance, [], [], PolicyFailureKind.InvalidSelector,
                    $"Load-balance route policy '{route.Id}' has an undefined sticky scope.", ruleId);
        }

        CompiledExitCandidate[] candidates = [.. route.Pool.Candidates];
        ExitObservation[] observations = [.. candidates.Select(c => health.GetOrUnknown(c.NodeId))];
        bool[] healthy = [.. observations.Select(o => o.Health == ExitHealth.Healthy)];
        if (!healthy.Any(h => h))
        {
            ImmutableArray<ExitCandidateAssessment> all = [.. Enumerable.Range(0, candidates.Length)
                .Select(i => Assess(candidates[i], observations[i], false, HealthReason(observations[i].Health)))];
            return Fail(route, ExitSelectorKind.LoadBalance, all, [], PolicyFailureKind.NoEligibleExit,
                $"No Healthy exit candidate is available in pool '{route.Pool.Id}' (load-balance selector); unknown health is not eligible.", ruleId);
        }

        bool hasPrevious = context.Sticky.TryGet(fullKey, out string previous);
        int selectedIndex = -1;
        bool stickyPreserved = false;
        if (hasPrevious)
        {
            for (int i = 0; i < candidates.Length; i++)
            {
                if (healthy[i] && string.Equals(candidates[i].NodeId, previous, StringComparison.Ordinal))
                {
                    selectedIndex = i;
                    stickyPreserved = true;
                    break;
                }
            }
        }

        string selectedReason = "selected:sticky-affinity";
        List<PolicyWarning> warnings = [];
        if (selectedIndex < 0)
        {
            long totalUnits = 0;
            long[] units = new long[candidates.Length];
            for (int i = 0; i < candidates.Length; i++)
            {
                if (!healthy[i])
                {
                    continue;
                }

                units[i] = (long)Math.Round(candidates[i].Weight * WeightScale, MidpointRounding.AwayFromZero);
                totalUnits += units[i];
            }

            if (totalUnits <= 0)
            {
                return Fail(route, ExitSelectorKind.LoadBalance, [], [], PolicyFailureKind.InvalidSelector,
                    $"Load-balance route policy '{route.Id}' has no positive eligible weight.", ruleId);
            }

            ulong hash = Fnv1a64(fullKey);
            long bucket = (long)(hash % (ulong)totalUnits);
            long cumulative = 0;
            for (int i = 0; i < candidates.Length; i++)
            {
                if (!healthy[i])
                {
                    continue;
                }

                cumulative += units[i];
                if (bucket < cumulative)
                {
                    selectedIndex = i;
                    break;
                }
            }

            if (selectedIndex < 0)
            {
                return Fail(route, ExitSelectorKind.LoadBalance, [], [], PolicyFailureKind.InternalError,
                    $"Weighted selection failed unexpectedly for route policy '{route.Id}'.", ruleId);
            }

            context.Sticky.Set(fullKey, candidates[selectedIndex].NodeId);
            selectedReason = "selected:weighted-hash";
            if (hasPrevious)
            {
                warnings.Add(new PolicyWarning(
                    PolicyWarningCode.StickyAffinityReassigned,
                    $"Sticky affinity for '{fullKey}' moved from '{previous}' to '{candidates[selectedIndex].NodeId}' because the previous node is no longer Healthy.",
                    ruleId, route.Id, candidates[selectedIndex].NodeId));
            }
        }

        ImmutableArray<ExitCandidateAssessment>.Builder assessments = ImmutableArray.CreateBuilder<ExitCandidateAssessment>(candidates.Length);
        for (int i = 0; i < candidates.Length; i++)
        {
            ExitObservation observation = observations[i];
            bool isSelected = i == selectedIndex;
            string reason = !healthy[i]
                ? HealthReason(observation.Health)
                : isSelected ? selectedReason : "eligible:not-selected";
            assessments.Add(Assess(candidates[i], observation, healthy[i], reason, null, isSelected && stickyPreserved));
        }

        return Selected(route, ExitSelectorKind.LoadBalance, candidates[selectedIndex].NodeId, null, fullKey, assessments.ToImmutable(), warnings);
    }

    private static ExitCandidateAssessment Assess(
        CompiledExitCandidate candidate,
        ExitObservation observation,
        bool eligible,
        string reason,
        double? score = null,
        bool stickyPreserved = false) =>
        new(
            candidate.NodeId,
            candidate.DisplayName,
            observation.Health,
            eligible,
            stickyPreserved,
            score,
            reason,
            candidate.Weight,
            observation.Latency?.TotalMilliseconds,
            observation.SuccessRate,
            observation.ObservedAt);

    private static string HealthReason(ExitHealth health) => $"health:{health.ToString().ToLowerInvariant()}";

    private static ExitSelection Selected(
        CompiledRoutePolicy route,
        ExitSelectorKind kind,
        string nodeId,
        double? score,
        string? stickyKey,
        ImmutableArray<ExitCandidateAssessment> assessments,
        IReadOnlyList<PolicyWarning> warnings)
    {
        CompiledExitCandidate candidate = route.Pool.Candidates.First(c => string.Equals(c.NodeId, nodeId, StringComparison.Ordinal));
        return new ExitSelection
        {
            Status = ExitSelectionStatus.Selected,
            RoutePolicyId = route.Id,
            PoolId = route.Pool.Id,
            Selector = kind,
            SelectedNodeId = candidate.NodeId,
            SelectedDisplayName = candidate.DisplayName,
            SelectedScore = score,
            StickyKey = stickyKey,
            Assessments = assessments,
            Warnings = [.. warnings],
        };
    }

    private static ExitSelection Fail(
        CompiledRoutePolicy route,
        ExitSelectorKind kind,
        ImmutableArray<ExitCandidateAssessment> assessments,
        IReadOnlyList<PolicyWarning> warnings,
        PolicyFailureKind failureKind,
        string message,
        string ruleId)
    {
        PolicyFailure failure = new(failureKind, message, ruleId, route.Id, route.Pool.Id);
        return new ExitSelection
        {
            Status = ExitSelectionStatus.Failed,
            RoutePolicyId = route.Id,
            PoolId = route.Pool.Id,
            Selector = kind,
            Assessments = assessments,
            Warnings = [.. warnings],
            Failure = failure,
        };
    }

    private static ulong Fnv1a64(string text)
    {
        const ulong offset = 14695981039346656037UL;
        const ulong prime = 1099511628211UL;
        ulong hash = offset;
        foreach (byte b in Encoding.UTF8.GetBytes(text))
        {
            hash ^= b;
            hash *= prime;
        }

        return hash;
    }
}
