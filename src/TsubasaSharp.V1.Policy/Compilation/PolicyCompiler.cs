using System.Collections.Immutable;
using System.Globalization;

namespace TsubasaSharp.V1.Policy;

/// <summary>
/// Compiles a policy document into an immutable snapshot. Compilation is pure: it performs no network or file I/O.
/// Rule-set references are resolved through the supplied catalog; any error produces diagnostics and no snapshot.
/// </summary>
public static class PolicyCompiler
{
    public const string GlobalRuleId = "mode:global";
    public const string ExplicitDirectRuleId = "mode:direct";
    public const string DnsErrorActionNote = "DNS action target is an opaque behavior identifier; enforcement belongs to the host.";

    public static PolicyCompilationResult Compile(PolicyDocument? document, PolicyCompileOptions? options = null)
    {
        DiagnosticBag bag = new();
        if (document is null)
        {
            bag.Error(PolicyDiagnosticCode.NullDocument, "Policy document is null.");
            return new PolicyCompilationResult { Diagnostics = bag.ToImmutable() };
        }

        options ??= PolicyCompileOptions.Default;
        PolicyLimits limits = options.Limits;
        if (limits is null)
        {
            limits = PolicyLimits.Default;
        }

        if (!AreLimitsValid(limits))
        {
            bag.Error(PolicyDiagnosticCode.InvalidPatternValue, "PolicyLimits values must all be positive.");
            return new PolicyCompilationResult { PolicyId = document.Id, Diagnostics = bag.ToImmutable() };
        }

        string? policyId = null;
        if (TryGetIdentifier(document.Id, limits.MaxIdentifierLength, out string normalizedPolicyId))
        {
            policyId = normalizedPolicyId;
        }
        else
        {
            bag.Error(PolicyDiagnosticCode.InvalidPolicyId, $"Policy id '{document.Id}' must be 1-{limits.MaxIdentifierLength} characters using ASCII letters, digits, '-', '_', '.', or ':'.");
        }

        string? policyName = NormalizeText(document.Name);
        string? sourceVersion = NormalizeText(document.SourceVersion);
        if (document.Mode == PolicyMode.GlobalProxy && document.GlobalRoutePolicyId is null && document.Rules is { Count: > 0 })
        {
            // Both diagnostics are reported by the mode-specific path below; this branch intentionally adds no error.
        }

        if (!Enum.IsDefined(document.Mode))
        {
            bag.Error(PolicyDiagnosticCode.InvalidMode, $"Undefined policy mode '{(int)document.Mode}'.");
        }

        Dictionary<string, CompiledExitPool> pools = BuildExitPools(document, limits, bag);
        Dictionary<string, CompiledRoutePolicy> routes = BuildRoutePolicies(document, pools, limits, bag);
        (ImmutableArray<IpPrefix> protectedPrefixes, ImmutableArray<IpPrefix> privatePrefixes) = ProtectionPrefixCompiler.Compile(options, bag);

        ImmutableArray<CompiledPolicyRule> rules;
        if (!Enum.IsDefined(document.Mode))
        {
            rules = [];
        }
        else if (document.Mode == PolicyMode.RuleBased)
        {
            rules = BuildRuleBasedRules(document, limits, options.RuleSets, routes, bag);
        }
        else if (document.Mode == PolicyMode.GlobalProxy)
        {
            rules = BuildGlobalProxyRules(document, limits, routes, bag);
        }
        else
        {
            rules = BuildExplicitDirectRules(document, bag);
        }

        if (bag.HasErrors || policyId is null)
        {
            return new PolicyCompilationResult { PolicyId = policyId ?? document.Id, Diagnostics = bag.ToImmutable() };
        }

        string fingerprint = PolicySnapshotFingerprint.Compute(
            policyId,
            policyName,
            document.Mode,
            sourceVersion,
            rules,
            pools,
            routes,
            protectedPrefixes,
            privatePrefixes);
        ImmutableArray<PolicyDiagnostic> diagnostics = bag.ToImmutable();
        CompiledPolicySnapshot snapshot = new(
            policyId,
            policyName,
            document.Mode,
            sourceVersion,
            fingerprint,
            rules,
            routes,
            diagnostics,
            protectedPrefixes,
            privatePrefixes);
        return new PolicyCompilationResult
        {
            PolicyId = policyId,
            Snapshot = snapshot,
            Diagnostics = diagnostics,
        };
    }

    private static ImmutableArray<CompiledPolicyRule> BuildRuleBasedRules(
        PolicyDocument document,
        PolicyLimits limits,
        IRuleSetCatalog? ruleSets,
        Dictionary<string, CompiledRoutePolicy> routes,
        DiagnosticBag bag)
    {
        IReadOnlyList<PolicyRuleDefinition> ruleList = document.Rules ?? Array.Empty<PolicyRuleDefinition>();
        if (ruleList.Count > limits.MaxRules)
        {
            bag.Error(PolicyDiagnosticCode.TooManyRules, $"Policy has {ruleList.Count} rules, exceeding the limit of {limits.MaxRules}.");
        }

        int count = Math.Min(ruleList.Count, limits.MaxRules);
        ImmutableArray<CompiledPolicyRule>.Builder rules = ImmutableArray.CreateBuilder<CompiledPolicyRule>(count);
        HashSet<string> ruleIds = new(StringComparer.Ordinal);
        MatcherCompilationContext matcherContext = new(bag, limits, ruleSets);
        bool lastCompiledRuleIsMatchAll = false;

        for (int i = 0; i < count; i++)
        {
            PolicyRuleDefinition? rule = ruleList[i];
            if (rule is null)
            {
                bag.Error(PolicyDiagnosticCode.NullRule, $"Rule at index {i} is null.", matcherPath: $"rules[{i}]");
                continue;
            }

            string rawRuleId = string.IsNullOrWhiteSpace(rule.Id) ? $"rule-{i + 1}" : rule.Id.Trim();
            string ruleId;
            if (!TryGetIdentifier(rawRuleId, limits.MaxIdentifierLength, out ruleId))
            {
                bag.Error(
                    PolicyDiagnosticCode.InvalidRuleId,
                    $"Rule id '{rawRuleId}' at index {i} must be 1-{limits.MaxIdentifierLength} characters using ASCII letters, digits, '-', '_', '.', or ':'.",
                    ruleId: rawRuleId,
                    matcherPath: $"rules[{i}]");
                ruleId = rawRuleId;
            }
            else if (!ruleIds.Add(ruleId))
            {
                bag.Error(
                    PolicyDiagnosticCode.DuplicateRuleId,
                    $"Rule id '{ruleId}' is used more than once.",
                    ruleId: ruleId,
                    matcherPath: $"rules[{i}]");
            }

            CompiledMatcher matcher = MatcherCompiler.Compile(rule.Matcher, matcherContext, ruleId, $"rules[{i}].matcher");
            PolicyActionDefinition action = CompileAction(rule.Action, limits, bag, ruleId);
            bool isTerminalMatchAll = rule.Matcher is AllMatcherDefinition;

            if (isTerminalMatchAll)
            {
                if (count == ruleList.Count && i == count - 1)
                {
                    lastCompiledRuleIsMatchAll = true;
                }
                else
                {
                    bag.Error(
                        PolicyDiagnosticCode.MatchAllNotLast,
                        $"Rule '{ruleId}' uses MATCH but is not the final rule; an explicit MATCH must appear only as the last rule.",
                        ruleId: ruleId,
                        matcherPath: $"rules[{i}].matcher");
                }
            }

            rules.Add(new CompiledPolicyRule(
                i,
                ruleId,
                NormalizeText(rule.Description),
                action,
                matcher,
                isTerminalMatchAll,
                DescribeMatcher(rule.Matcher)));
        }

        if (count == ruleList.Count && !lastCompiledRuleIsMatchAll)
        {
            bag.Error(
                PolicyDiagnosticCode.MissingTerminalMatch,
                "Rule-based policy must end with an explicit MATCH rule (an unconditional all matcher).");
        }

        foreach (CompiledPolicyRule rule in rules)
        {
            if (rule.Action.Kind == PolicyActionKind.Route
                && rule.Action.TargetId is { Length: > 0 } target
                && !routes.ContainsKey(target))
            {
                bag.Error(
                    PolicyDiagnosticCode.UnknownRoutePolicy,
                    $"Rule '{rule.Id}' routes to unknown route policy '{target}'.",
                    ruleId: rule.Id);
            }
        }

        return rules.ToImmutable();
    }

    private static ImmutableArray<CompiledPolicyRule> BuildGlobalProxyRules(
        PolicyDocument document,
        PolicyLimits limits,
        Dictionary<string, CompiledRoutePolicy> routes,
        DiagnosticBag bag)
    {
        if (document.Rules is { Count: > 0 })
        {
            bag.Error(PolicyDiagnosticCode.RulesNotAllowedInMode, "GlobalProxy mode must not declare policy rules; add another unconditional rule only in RuleBased mode.");
        }

        string rawGlobalId = document.GlobalRoutePolicyId?.Trim() ?? string.Empty;
        if (rawGlobalId.Length == 0)
        {
            bag.Error(PolicyDiagnosticCode.MissingGlobalRoutePolicy, "GlobalProxy mode requires GlobalRoutePolicyId.");
            return [];
        }

        if (!TryGetIdentifier(rawGlobalId, limits.MaxIdentifierLength, out string globalId))
        {
            bag.Error(
                PolicyDiagnosticCode.InvalidIdentifier,
                $"Global route policy id '{rawGlobalId}' is not a valid identifier.",
                routePolicyId: rawGlobalId);
            return [];
        }

        if (!routes.ContainsKey(globalId))
        {
            bag.Error(
                PolicyDiagnosticCode.GlobalRoutePolicyNotFound,
                $"GlobalProxy mode references unknown route policy '{globalId}'.",
                routePolicyId: globalId);
            return [];
        }

        return
        [
            new CompiledPolicyRule(
                0,
                GlobalRuleId,
                null,
                PolicyActionDefinition.Route(globalId),
                new AllMatcher(),
                true,
                "MATCH"),
        ];
    }

    private static ImmutableArray<CompiledPolicyRule> BuildExplicitDirectRules(PolicyDocument document, DiagnosticBag bag)
    {
        if (document.Rules is { Count: > 0 })
        {
            bag.Error(PolicyDiagnosticCode.RulesNotAllowedInMode, "ExplicitDirect mode must not declare policy rules.");
        }

        if (!string.IsNullOrWhiteSpace(document.GlobalRoutePolicyId))
        {
            bag.Error(
                PolicyDiagnosticCode.UnexpectedGlobalRoutePolicy,
                "ExplicitDirect mode must not specify GlobalRoutePolicyId.");
        }

        bag.Warning(
            PolicyDiagnosticCode.ExplicitDirectModeActive,
            "ExplicitDirect mode sends every flow Direct without evaluating rules. Use it only when direct egress is intended.",
            ruleId: ExplicitDirectRuleId);

        return
        [
            new CompiledPolicyRule(
                0,
                ExplicitDirectRuleId,
                "Explicit direct-all mode.",
                PolicyActionDefinition.Direct(),
                new AllMatcher(),
                true,
                "MATCH"),
        ];
    }

    private static Dictionary<string, CompiledExitPool> BuildExitPools(PolicyDocument document, PolicyLimits limits, DiagnosticBag bag)
    {
        Dictionary<string, CompiledExitPool> result = new(StringComparer.Ordinal);
        IReadOnlyList<ExitPoolDefinition> poolList = document.ExitPools ?? Array.Empty<ExitPoolDefinition>();
        if (poolList.Count > limits.MaxExitPools)
        {
            bag.Error(PolicyDiagnosticCode.TooManyExitPools, $"Policy has {poolList.Count} exit pools, exceeding the limit of {limits.MaxExitPools}.");
        }

        int poolCount = Math.Min(poolList.Count, limits.MaxExitPools);
        for (int i = 0; i < poolCount; i++)
        {
            ExitPoolDefinition? pool = poolList[i];
            if (pool is null)
            {
                bag.Error(PolicyDiagnosticCode.NullExitPool, $"Exit pool at index {i} is null.");
                continue;
            }

            if (!TryGetIdentifier(pool.Id, limits.MaxIdentifierLength, out string poolId))
            {
                bag.Error(PolicyDiagnosticCode.InvalidIdentifier, $"Exit pool id '{pool.Id}' at index {i} is not a valid identifier.");
                continue;
            }

            if (result.ContainsKey(poolId))
            {
                bag.Error(PolicyDiagnosticCode.DuplicateExitPoolId, $"Exit pool id '{poolId}' is used more than once.");
                continue;
            }

            IReadOnlyList<ExitCandidateDefinition> candidates = pool.Candidates ?? Array.Empty<ExitCandidateDefinition>();
            if (candidates.Count == 0)
            {
                bag.Error(PolicyDiagnosticCode.EmptyExitPool, $"Exit pool '{poolId}' has no candidates.", routePolicyId: null);
            }

            if (candidates.Count > limits.MaxCandidatesPerPool)
            {
                bag.Error(PolicyDiagnosticCode.TooManyCandidatesInPool, $"Exit pool '{poolId}' has {candidates.Count} candidates, exceeding the limit of {limits.MaxCandidatesPerPool}.");
            }

            int candidateCount = Math.Min(candidates.Count, limits.MaxCandidatesPerPool);
            ImmutableArray<CompiledExitCandidate>.Builder builtCandidates = ImmutableArray.CreateBuilder<CompiledExitCandidate>(candidateCount);
            HashSet<string> nodeIds = new(StringComparer.Ordinal);
            for (int j = 0; j < candidateCount; j++)
            {
                ExitCandidateDefinition? candidate = candidates[j];
                if (candidate is null)
                {
                    bag.Error(PolicyDiagnosticCode.NullExitCandidate, $"Exit pool '{poolId}' candidate at index {j} is null.");
                    continue;
                }

                if (!TryGetIdentifier(candidate.NodeId, limits.MaxIdentifierLength, out string nodeId))
                {
                    bag.Error(PolicyDiagnosticCode.InvalidIdentifier, $"Exit node id '{candidate.NodeId}' in pool '{poolId}' is not a valid identifier.");
                    continue;
                }

                if (!nodeIds.Add(nodeId))
                {
                    bag.Error(PolicyDiagnosticCode.DuplicateNodeInPool, $"Exit node id '{nodeId}' is duplicated in pool '{poolId}'.");
                    continue;
                }

                double weight = candidate.Weight;
                if (!double.IsFinite(weight) || weight < ExitSelectorEngine.MinCandidateWeight || weight > ExitSelectorEngine.MaxCandidateWeight)
                {
                    bag.Error(
                        PolicyDiagnosticCode.InvalidExitWeight,
                        $"Exit node '{nodeId}' in pool '{poolId}' has weight {weight.ToString("R", CultureInfo.InvariantCulture)}; expected a finite value from {ExitSelectorEngine.MinCandidateWeight.ToString("R", CultureInfo.InvariantCulture)} to {ExitSelectorEngine.MaxCandidateWeight.ToString("R", CultureInfo.InvariantCulture)}.");
                    weight = 1.0d;
                }

                builtCandidates.Add(new CompiledExitCandidate(nodeId, NormalizeText(candidate.DisplayName), weight));
            }

            result[poolId] = new CompiledExitPool(poolId, NormalizeText(pool.DisplayName), builtCandidates.ToImmutable());
        }

        return result;
    }

    private static Dictionary<string, CompiledRoutePolicy> BuildRoutePolicies(
        PolicyDocument document,
        Dictionary<string, CompiledExitPool> pools,
        PolicyLimits limits,
        DiagnosticBag bag)
    {
        Dictionary<string, CompiledRoutePolicy> result = new(StringComparer.Ordinal);
        IReadOnlyList<RoutePolicyDefinition> routeList = document.RoutePolicies ?? Array.Empty<RoutePolicyDefinition>();
        if (routeList.Count > limits.MaxRoutePolicies)
        {
            bag.Error(PolicyDiagnosticCode.TooManyRoutePolicies, $"Policy has {routeList.Count} route policies, exceeding the limit of {limits.MaxRoutePolicies}.");
        }

        int routeCount = Math.Min(routeList.Count, limits.MaxRoutePolicies);
        for (int i = 0; i < routeCount; i++)
        {
            RoutePolicyDefinition? route = routeList[i];
            if (route is null)
            {
                bag.Error(PolicyDiagnosticCode.NullRoutePolicy, $"Route policy at index {i} is null.");
                continue;
            }

            if (!TryGetIdentifier(route.Id, limits.MaxIdentifierLength, out string routeId))
            {
                bag.Error(PolicyDiagnosticCode.InvalidIdentifier, $"Route policy id '{route.Id}' at index {i} is not a valid identifier.");
                continue;
            }

            if (result.ContainsKey(routeId))
            {
                bag.Error(PolicyDiagnosticCode.DuplicateRoutePolicyId, $"Route policy id '{routeId}' is used more than once.", routePolicyId: routeId);
                continue;
            }

            string rawPoolId = route.PoolId?.Trim() ?? string.Empty;
            CompiledExitPool? pool = null;
            bool poolResolved = false;
            if (rawPoolId.Length == 0)
            {
                bag.Error(PolicyDiagnosticCode.MissingRoutePolicyReference, $"Route policy '{routeId}' requires a non-empty PoolId.", routePolicyId: routeId);
            }
            else if (!pools.TryGetValue(rawPoolId, out pool))
            {
                bag.Error(PolicyDiagnosticCode.UnknownExitPool, $"Route policy '{routeId}' references unknown exit pool '{rawPoolId}'.", routePolicyId: routeId);
            }
            else
            {
                poolResolved = true;
            }

            CompiledExitPool effectivePool = pool ?? new CompiledExitPool(rawPoolId.Length == 0 ? "<missing>" : rawPoolId, null, []);
            ExitSelectorDefinition selector = route.Selector;
            ExitSelectorDefinition canonicalSelector;
            if (selector is null)
            {
                bag.Error(PolicyDiagnosticCode.NullSelector, $"Route policy '{routeId}' has a null selector.", routePolicyId: routeId);
                canonicalSelector = new AutoSelectorDefinition();
            }
            else
            {
                canonicalSelector = ValidateSelector(selector, effectivePool, poolResolved, limits, routeId, bag);
            }

            result[routeId] = new CompiledRoutePolicy(routeId, NormalizeText(route.DisplayName), effectivePool, canonicalSelector);
        }

        return result;
    }

    private static ExitSelectorDefinition ValidateSelector(
        ExitSelectorDefinition selector,
        CompiledExitPool pool,
        bool poolResolved,
        PolicyLimits limits,
        string routeId,
        DiagnosticBag bag)
    {
        ExitSelectorKind? expectedKind = selector switch
        {
            AutoSelectorDefinition => ExitSelectorKind.Auto,
            SmartSelectorDefinition => ExitSelectorKind.Smart,
            ManualSelectorDefinition => ExitSelectorKind.Manual,
            FailoverSelectorDefinition => ExitSelectorKind.Failover,
            LoadBalanceSelectorDefinition => ExitSelectorKind.LoadBalance,
            _ => null,
        };

        if (expectedKind is null)
        {
            bag.Error(PolicyDiagnosticCode.InvalidSelector, $"Route policy '{routeId}' uses unsupported selector type '{selector.GetType().Name}'.", routePolicyId: routeId);
            return new AutoSelectorDefinition();
        }

        if (selector.Kind != expectedKind.Value)
        {
            bag.Error(
                PolicyDiagnosticCode.InvalidSelector,
                $"Route policy '{routeId}' selector declares Kind {selector.Kind} but its type is {selector.GetType().Name} (expected {expectedKind.Value}).",
                routePolicyId: routeId);
        }

        switch (selector)
        {
            case SmartSelectorDefinition smart:
            {
                SmartSelectorWeights weights = smart.Weights ?? SmartSelectorWeights.Default;
                double sum = weights.Health + weights.Latency + weights.SuccessRate;
                bool valid = double.IsFinite(weights.Health) && double.IsFinite(weights.Latency) && double.IsFinite(weights.SuccessRate)
                    && weights.Health >= 0 && weights.Latency >= 0 && weights.SuccessRate >= 0
                    && double.IsFinite(sum) && sum > 0;
                if (!valid)
                {
                    bag.Error(
                        PolicyDiagnosticCode.InvalidSmartWeights,
                        $"Route policy '{routeId}' smart selector weights must be finite, non-negative, and sum to more than zero.",
                        routePolicyId: routeId);
                    return new SmartSelectorDefinition(SmartSelectorWeights.Default);
                }

                return new SmartSelectorDefinition(new SmartSelectorWeights
                {
                    Health = weights.Health,
                    Latency = weights.Latency,
                    SuccessRate = weights.SuccessRate,
                });
            }

            case ManualSelectorDefinition manual:
            {
                string? rawNodeId = manual.ExitNodeId?.Trim();
                if (string.IsNullOrEmpty(rawNodeId) || !TryGetIdentifier(rawNodeId, limits.MaxIdentifierLength, out string nodeId))
                {
                    bag.Error(PolicyDiagnosticCode.InvalidSelector, $"Route policy '{routeId}' manual selector requires a valid exit node id.", routePolicyId: routeId);
                    return new ManualSelectorDefinition(rawNodeId ?? string.Empty);
                }

                if (poolResolved)
                {
                    if (!pool.Candidates.Any(c => string.Equals(c.NodeId, nodeId, StringComparison.Ordinal)))
                    {
                        bag.Error(
                            PolicyDiagnosticCode.ManualExitNodeNotFound,
                            $"Route policy '{routeId}' manual selector references exit node '{nodeId}', which is not in pool '{pool.Id}'.",
                            routePolicyId: routeId);
                    }
                    else
                    {
                        bag.Warning(
                            PolicyDiagnosticCode.ManualSelectorMaySelectUnhealthy,
                            $"Route policy '{routeId}' uses a manual selector; at evaluation time it may force exit node '{nodeId}' even when health is not Healthy.",
                            routePolicyId: routeId);
                    }
                }

                return new ManualSelectorDefinition(nodeId);
            }

            case LoadBalanceSelectorDefinition loadBalance:
            {
                if (!Enum.IsDefined(loadBalance.Scope))
                {
                    bag.Error(PolicyDiagnosticCode.InvalidSelector, $"Route policy '{routeId}' load-balance selector has undefined sticky scope '{(int)loadBalance.Scope}'.", routePolicyId: routeId);
                    return new LoadBalanceSelectorDefinition(StickyScope.Target);
                }

                return new LoadBalanceSelectorDefinition(loadBalance.Scope);
            }

            case AutoSelectorDefinition:
                return new AutoSelectorDefinition();

            case FailoverSelectorDefinition:
                return new FailoverSelectorDefinition();

            default:
                bag.Error(PolicyDiagnosticCode.InvalidSelector, $"Route policy '{routeId}' uses unsupported selector type '{selector.GetType().Name}'.", routePolicyId: routeId);
                return new AutoSelectorDefinition();
        }
    }

    private static PolicyActionDefinition CompileAction(
        PolicyActionDefinition? action,
        PolicyLimits limits,
        DiagnosticBag bag,
        string ruleId)
    {
        PolicyActionDefinition fallback = PolicyActionDefinition.Direct();
        if (action is null)
        {
            bag.Error(PolicyDiagnosticCode.NullAction, "Rule action is null.", ruleId: ruleId);
            return fallback;
        }

        if (!Enum.IsDefined(action.Kind))
        {
            bag.Error(PolicyDiagnosticCode.InvalidEnumValue, $"Undefined policy action kind '{(int)action.Kind}'.", ruleId: ruleId);
            return fallback;
        }

        string? target = NormalizeText(action.TargetId);
        switch (action.Kind)
        {
            case PolicyActionKind.Direct:
            case PolicyActionKind.Block:
            case PolicyActionKind.Reject:
                if (target is not null)
                {
                    bag.Error(PolicyDiagnosticCode.InvalidActionTarget, $"Action {action.Kind} must not carry a target id ('{target}').", ruleId: ruleId);
                }

                return new PolicyActionDefinition(action.Kind);

            case PolicyActionKind.Dns:
                if (target is null)
                {
                    bag.Error(PolicyDiagnosticCode.InvalidActionTarget, "Dns action requires a non-empty behavior id.", ruleId: ruleId);
                    return fallback;
                }

                if (!TryGetIdentifier(target, limits.MaxIdentifierLength, out target))
                {
                    bag.Error(PolicyDiagnosticCode.InvalidActionTarget, $"Dns behavior id '{action.TargetId}' is not a valid identifier.", ruleId: ruleId);
                    return fallback;
                }

                return PolicyActionDefinition.Dns(target);

            case PolicyActionKind.Route:
                if (target is null)
                {
                    bag.Error(PolicyDiagnosticCode.MissingRoutePolicyReference, "Route action requires a non-empty route policy id.", ruleId: ruleId);
                    return fallback;
                }

                if (!TryGetIdentifier(target, limits.MaxIdentifierLength, out target))
                {
                    bag.Error(PolicyDiagnosticCode.InvalidActionTarget, $"Route policy id '{action.TargetId}' is not a valid identifier.", ruleId: ruleId);
                    return fallback;
                }

                return PolicyActionDefinition.Route(target);

            default:
                bag.Error(PolicyDiagnosticCode.InvalidEnumValue, $"Undefined policy action kind '{(int)action.Kind}'.", ruleId: ruleId);
                return fallback;
        }
    }

    private static bool AreLimitsValid(PolicyLimits limits) =>
        limits.MaxRules > 0
        && limits.MaxMatcherDepth > 0
        && limits.MaxMatcherNodes > 0
        && limits.MaxRegexLength > 0
        && limits.MaxExitPools > 0
        && limits.MaxRoutePolicies > 0
        && limits.MaxCandidatesPerPool > 0
        && limits.MaxIdentifierLength > 0;

    private static bool TryGetIdentifier(string? value, int maxLength, out string normalized)
    {
        normalized = value?.Trim() ?? string.Empty;
        if (normalized.Length == 0 || normalized.Length > maxLength)
        {
            return false;
        }

        foreach (char c in normalized)
        {
            bool allowed = char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or ':';
            if (!allowed)
            {
                return false;
            }
        }

        return true;
    }

    private static string? NormalizeText(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string DescribeMatcher(MatcherDefinition? matcher) => matcher switch
    {
        null => "<null>",
        AllMatcherDefinition => "MATCH",
        AndMatcherDefinition and => "(" + string.Join(" AND ", and.Operands.Select(DescribeMatcher)) + ")",
        OrMatcherDefinition or => "(" + string.Join(" OR ", or.Operands.Select(DescribeMatcher)) + ")",
        NotMatcherDefinition not => "NOT " + DescribeMatcher(not.Operand),
        DomainMatcherDefinition domain => $"domain {domain.Kind.ToString().ToLowerInvariant()} \"{domain.Pattern}\"",
        IpCidrMatcherDefinition ip => $"{(ip.Subject == IpCidrSubject.DestinationAddress ? "dst-ip" : ip.Subject == IpCidrSubject.SourceAddress ? "src-ip" : "interface-ip")} {ip.Prefix}",
        PortRangeMatcherDefinition port when port.Start == port.End => $"{(port.Subject == PortSubject.DestinationPort ? "dst-port" : "src-port")} {port.Start}",
        PortRangeMatcherDefinition port => $"{(port.Subject == PortSubject.DestinationPort ? "dst-port" : "src-port")} {port.Start}-{port.End}",
        TransportMatcherDefinition transport => $"transport {transport.Protocol}",
        ApplicationProtocolMatcherDefinition application => $"application {application.Protocol}",
        NetworkTypeMatcherDefinition network => $"network {network.NetworkType}",
        ProcessNameMatcherDefinition process => $"process \"{process.Name}\"",
        PackageNameMatcherDefinition package => $"package \"{package.Name}\"",
        WifiSsidMatcherDefinition wifi => $"wifi \"{wifi.Ssid}\"",
        InterfaceNameMatcherDefinition interfaceName => $"interface \"{interfaceName.Name}\"",
        RuleSetMatcherDefinition ruleSet => $"ruleset \"{ruleSet.RuleSetId}\"{(ruleSet.RequiredVersion is null ? string.Empty : "@" + ruleSet.RequiredVersion)}",
        _ => matcher.GetType().Name,
    };
}
