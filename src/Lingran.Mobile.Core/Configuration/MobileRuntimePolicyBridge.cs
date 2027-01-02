using System.Collections.Immutable;
using System.Net;
using Lingran.ClientHost;
using Lingran.Policy;
using Lingran.Policy.RuleSets;
using ConfigExitSelectorKind = Lingran.Config.ExitSelectorKind;
using ConfigPolicyRule = Lingran.Config.ClientPolicyRuleConfig;
using ConfigPolicyRuleAction = Lingran.Config.ClientPolicyRuleAction;
using ConfigPolicyRuleMatch = Lingran.Config.ClientPolicyRuleMatchConfig;
using ConfigPolicyRuleTransport = Lingran.Config.ClientPolicyRuleTransport;

namespace Lingran.Mobile.Core.Configuration;

/// <summary>The result of mapping configured exit pools to a compiled TCP/UDP/ICMP policy.</summary>
internal sealed class MobilePolicyBuild
{
    internal CompiledPolicySnapshot? Snapshot { get; init; }
    internal IReadOnlyList<MobileClientDiagnostic> Errors { get; init; } = [];
    internal IReadOnlyList<MobileClientDiagnostic> Warnings { get; init; } = [];
    internal bool IsValid => Snapshot is not null && Errors.Count == 0;
}

/// <summary>
/// Strict bridge from a validated client host plan to the shared policy compiler. Ordered user
/// rules support only block, reject and route actions; a terminal MATCH rule routes every
/// unmatched flow to the configured default pool. The evaluator receives the real transport and
/// source/destination facts for each flow. Rule sets resolve only against the built-in catalog and
/// fail closed when unavailable.
/// </summary>
internal static class MobileRuntimePolicyBridge
{
    internal const string PolicyId = "mobile_runtime.v1";
    internal const string DefaultRuleId = "_mobile.default";

    internal static MobilePolicyBuild Build(ClientHostPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var errors = new List<MobileClientDiagnostic>();
        var warnings = new List<MobileClientDiagnostic>();
        var exitPools = new List<ExitPoolDefinition>(plan.Pools.Count);
        var routePolicies = new List<RoutePolicyDefinition>(plan.Pools.Count);
        var routeByPool = new Dictionary<string, string>(StringComparer.Ordinal);
        string? defaultRouteId = null;

        for (int index = 0; index < plan.Pools.Count; index++)
        {
            ClientHostPool pool = plan.Pools[index];
            exitPools.Add(new ExitPoolDefinition(
                pool.Id,
                pool.Members.Select(static member => new ExitCandidateDefinition(member)).ToArray()));
            ExitSelectorDefinition? selector = CreateSelector(pool, index, errors);
            if (selector is null)
            {
                continue;
            }

            string routeId = "mobile_runtime.route." + index.ToString(System.Globalization.CultureInfo.InvariantCulture);
            routePolicies.Add(new RoutePolicyDefinition(routeId, pool.Id, selector));
            routeByPool[pool.Id] = routeId;
            if (string.Equals(pool.Id, plan.DefaultPoolId, StringComparison.Ordinal))
            {
                defaultRouteId = routeId;
            }
        }

        if (defaultRouteId is null)
        {
            errors.Add(new MobileClientDiagnostic(
                "mobile.config.policy_default_pool_missing",
                "$.policy.defaultPool",
                "The configured default pool has no policy route."));
        }

        if (errors.Count != 0 || defaultRouteId is null)
        {
            return new MobilePolicyBuild { Errors = errors, Warnings = warnings };
        }

        var declaredRuleSets = new HashSet<string>(plan.RuleSetIds, StringComparer.Ordinal);
        IRuleSetCatalog? catalog = CheckRuleSetCatalog(plan, errors);
        if (errors.Count != 0)
        {
            return new MobilePolicyBuild { Errors = errors, Warnings = warnings };
        }

        List<PolicyRuleDefinition>? mappedRules = MapRules(plan, routeByPool, declaredRuleSets, errors);
        if (errors.Count != 0 || mappedRules is null)
        {
            return new MobilePolicyBuild { Errors = errors, Warnings = warnings };
        }

        mappedRules.Add(new PolicyRuleDefinition(
            PolicyMatcher.MatchAll(),
            PolicyActionDefinition.Route(defaultRouteId),
            DefaultRuleId));

        var document = new PolicyDocument
        {
            Id = PolicyId,
            Name = "Lingran mobile runtime strict rules",
            Mode = PolicyMode.RuleBased,
            Rules = mappedRules,
            ExitPools = exitPools,
            RoutePolicies = routePolicies,
        };

        PolicyCompilationResult compiled = PolicyCompiler.Compile(
            document,
            new PolicyCompileOptions { RuleSets = catalog });
        foreach (PolicyDiagnostic diagnostic in compiled.Diagnostics)
        {
            string path = diagnostic.RoutePolicyId is not null || diagnostic.MatcherPath is not null || diagnostic.RuleId is not null
                ? "$.policy"
                : "$.pools";
            var converted = new MobileClientDiagnostic("policy." + diagnostic.Code, path, diagnostic.Message);
            if (diagnostic.Severity == PolicyDiagnosticSeverity.Error)
            {
                errors.Add(converted);
            }
            else
            {
                warnings.Add(converted);
            }
        }

        if (compiled.Snapshot is null)
        {
            if (errors.Count == 0)
            {
                errors.Add(new MobileClientDiagnostic(
                    "mobile.config.policy_invalid",
                    "$.policy",
                    "The default route policy could not be compiled."));
            }

            return new MobilePolicyBuild { Errors = errors, Warnings = warnings };
        }

        ExitObservation[] observations = plan.Nodes
            .Select(static node => new ExitObservation(node.Id, ExitHealth.Healthy))
            .ToArray();
        var validationContext = new PolicyEvaluationContext
        {
            Health = new ExitHealthSnapshot(observations),
            Sticky = new ExitStickyState(),
        };

        PolicyDecision probe = PolicyEvaluator.Evaluate(compiled.Snapshot, CreateProbeFacts(), validationContext);
        AddProbeWarnings(warnings, probe);
        if (!IsPermittedProbeDecision(probe))
        {
            errors.Add(new MobileClientDiagnostic(
                "mobile.config.policy_probe_failed",
                "$.policy",
                probe.Failure?.Message ?? "The policy probe did not produce a route or an explicit block/reject decision."));
        }

        PolicyDecision udpProbe = PolicyEvaluator.Evaluate(compiled.Snapshot, CreateUdpProbeFacts(), validationContext);
        AddProbeWarnings(warnings, udpProbe);
        if (!IsPermittedProbeDecision(udpProbe))
        {
            errors.Add(new MobileClientDiagnostic(
                "mobile.config.policy_udp_probe_failed",
                "$.policy",
                udpProbe.Failure?.Message ?? "The UDP policy probe did not produce a route or an explicit block/reject decision."));
        }

        return errors.Count == 0
            ? new MobilePolicyBuild { Snapshot = compiled.Snapshot, Warnings = warnings }
            : new MobilePolicyBuild { Errors = errors, Warnings = warnings };
    }

    private static IRuleSetCatalog? CheckRuleSetCatalog(ClientHostPlan plan, List<MobileClientDiagnostic> errors)
    {
        bool needsCatalog = plan.RuleSetIds.Count != 0
            || plan.Rules.Any(static rule => rule?.Match?.RuleSet is not null);
        if (!needsCatalog)
            return null;

        BuiltinPolicyRuleSetCatalog catalog;
        try
        {
            catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
        }
        catch (Exception)
        {
            errors.Add(new MobileClientDiagnostic(
                "mobile.config.policy_rule_set_unavailable",
                "$.policy.ruleSetIds",
                "The built-in rule-set catalog could not be loaded."));
            return null;
        }

        for (int index = 0; index < plan.RuleSetIds.Count; index++)
        {
            string ruleSetId = plan.RuleSetIds[index] ?? string.Empty;
            RuleSetResolution resolution = catalog.Resolve(ruleSetId, null);
            if (resolution.Status != RuleSetResolutionStatus.Resolved)
            {
                errors.Add(new MobileClientDiagnostic(
                    "mobile.config.policy_rule_set_unknown",
                    $"$.policy.ruleSetIds[{index}]",
                    resolution.Message ?? "The declared rule set is not available in the built-in catalog."));
            }
        }

        return catalog;
    }

    private static List<PolicyRuleDefinition>? MapRules(
        ClientHostPlan plan,
        IReadOnlyDictionary<string, string> routeByPool,
        HashSet<string> declaredRuleSets,
        List<MobileClientDiagnostic> errors)
    {
        int errorsBefore = errors.Count;
        var rules = new List<PolicyRuleDefinition>(plan.Rules.Count);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (int index = 0; index < plan.Rules.Count; index++)
        {
            ConfigPolicyRule? rule = plan.Rules[index];
            string path = $"$.policy.rules[{index}]";
            if (rule is null)
            {
                AddRuleError(errors, path, "A policy rule is missing.");
                continue;
            }

            if (string.IsNullOrEmpty(rule.Id) || !ids.Add(rule.Id))
            {
                AddRuleError(errors, path + ".id", "Every rule needs a unique, non-empty identifier.");
                continue;
            }

            MatcherDefinition? matcher = MapRuleMatch(rule.Match, path + ".match", declaredRuleSets, errors);
            PolicyActionDefinition? action = MapRuleAction(rule, path, routeByPool, errors);
            if (matcher is not null && action is not null)
                rules.Add(new PolicyRuleDefinition(matcher, action, rule.Id));
        }

        return errors.Count == errorsBefore ? rules : null;
    }

    private static MatcherDefinition? MapRuleMatch(
        ConfigPolicyRuleMatch? match,
        string path,
        HashSet<string> declaredRuleSets,
        List<MobileClientDiagnostic> errors)
    {
        if (match is null)
        {
            AddRuleError(errors, path, "A rule match is required.");
            return null;
        }

        int errorsBefore = errors.Count;
        var conditions = new List<MatcherDefinition>();
        AddStringConditions(conditions, match.DomainExact, path + ".domainExact", PolicyMatcher.DomainExact, errors);
        AddStringConditions(conditions, match.DomainSuffix, path + ".domainSuffix", PolicyMatcher.DomainSuffix, errors);
        AddStringConditions(conditions, match.DestinationCidr, path + ".destinationCidr", PolicyMatcher.DestinationPrefix, errors);
        AddPortConditions(conditions, match.DestinationPorts, path + ".destinationPorts", errors);

        if (match.Transport is { } transport)
        {
            switch (transport)
            {
                case ConfigPolicyRuleTransport.Tcp:
                    conditions.Add(PolicyMatcher.Transport(TransportProtocol.Tcp));
                    break;
                case ConfigPolicyRuleTransport.Udp:
                    conditions.Add(PolicyMatcher.Transport(TransportProtocol.Udp));
                    break;
                default:
                    AddRuleError(errors, path + ".transport", "The transport must be tcp or udp.");
                    break;
            }
        }

        if (match.RuleSet is { } ruleSet)
        {
            if (!declaredRuleSets.Contains(ruleSet))
                AddRuleError(errors, path + ".ruleSet", "The rule set must be declared in policy.ruleSetIds.");
            else
                conditions.Add(PolicyMatcher.RuleSet(ruleSet, match.RuleSetVersion));

            if (match.RuleSetVersion is not null && string.IsNullOrWhiteSpace(match.RuleSetVersion))
                AddRuleError(errors, path + ".ruleSetVersion", "ruleSetVersion must not be empty.");
        }
        else if (match.RuleSetVersion is not null)
        {
            AddRuleError(errors, path + ".ruleSetVersion", "ruleSetVersion requires ruleSet.");
        }

        if (conditions.Count == 0)
        {
            if (errors.Count == errorsBefore)
                AddRuleError(errors, path, "A rule needs at least one match condition.");
            return null;
        }

        if (errors.Count != errorsBefore)
            return null;

        return conditions.Count == 1 ? conditions[0] : PolicyMatcher.And(conditions);
    }

    private static void AddStringConditions(
        List<MatcherDefinition> conditions,
        ImmutableArray<string> values,
        string path,
        Func<string, MatcherDefinition> create,
        List<MobileClientDiagnostic> errors)
    {
        if (values.IsDefault)
            return;
        if (values.Length == 0)
        {
            AddRuleError(errors, path, "A match condition list must not be empty.");
            return;
        }

        if (values.Any(static value => value is null))
        {
            AddRuleError(errors, path, "A match condition value must not be null.");
            return;
        }

        if (values.Length == 1)
            conditions.Add(create(values[0]));
        else
            conditions.Add(PolicyMatcher.Or(values.Select(create)));
    }

    private static void AddPortConditions(
        List<MatcherDefinition> conditions,
        ImmutableArray<int> values,
        string path,
        List<MobileClientDiagnostic> errors)
    {
        if (values.IsDefault)
            return;
        if (values.Length == 0)
        {
            AddRuleError(errors, path, "A match condition list must not be empty.");
            return;
        }

        if (values.Length == 1)
            conditions.Add(PolicyMatcher.DestinationPort(values[0]));
        else
            conditions.Add(PolicyMatcher.Or(values.Select(static port => PolicyMatcher.DestinationPort(port))));
    }

    private static PolicyActionDefinition? MapRuleAction(
        ConfigPolicyRule rule,
        string path,
        IReadOnlyDictionary<string, string> routeByPool,
        List<MobileClientDiagnostic> errors)
    {
        switch (rule.Action)
        {
            case ConfigPolicyRuleAction.Block:
                if (rule.Pool is not null)
                {
                    AddRuleError(errors, path + ".pool", "A block rule must not name a pool.");
                    return null;
                }

                return PolicyActionDefinition.Block();
            case ConfigPolicyRuleAction.Reject:
                if (rule.Pool is not null)
                {
                    AddRuleError(errors, path + ".pool", "A reject rule must not name a pool.");
                    return null;
                }

                return PolicyActionDefinition.Reject();
            case ConfigPolicyRuleAction.Route:
                if (string.IsNullOrEmpty(rule.Pool))
                {
                    AddRuleError(errors, path + ".pool", "A route rule must name an existing pool.");
                    return null;
                }

                if (!routeByPool.TryGetValue(rule.Pool, out string? routeId))
                {
                    AddRuleError(errors, path + ".pool", "The route target pool does not exist.");
                    return null;
                }

                return PolicyActionDefinition.Route(routeId);
            default:
                AddRuleError(errors, path + ".action", "The rule action must be block, reject, or route.");
                return null;
        }
    }

    private static void AddRuleError(List<MobileClientDiagnostic> errors, string path, string message) =>
        errors.Add(new MobileClientDiagnostic("mobile.config.policy_rule_invalid", path, message));

    private static bool IsPermittedProbeDecision(PolicyDecision decision) =>
        decision.UsesPolicyExit || decision.Kind is PolicyDecisionKind.Block or PolicyDecisionKind.Reject;

    private static ExitSelectorDefinition? CreateSelector(ClientHostPool pool, int index, List<MobileClientDiagnostic> errors)
    {
        switch (pool.Selector)
        {
            case ConfigExitSelectorKind.Auto:
                return ExitSelector.Auto();
            case ConfigExitSelectorKind.Smart:
                return ExitSelector.Smart();
            case ConfigExitSelectorKind.Manual:
                if (string.IsNullOrWhiteSpace(pool.ManualNodeId))
                {
                    errors.Add(new MobileClientDiagnostic(
                        "mobile.config.policy_selector_invalid",
                        $"$.pools[{index}].manualNodeId",
                        "A manual selector requires a manual node id."));
                    return null;
                }

                return ExitSelector.Manual(pool.ManualNodeId);
            case ConfigExitSelectorKind.Failover:
                return ExitSelector.Failover();
            case ConfigExitSelectorKind.LoadBalance:
                return ExitSelector.LoadBalance(StickyScope.Target);
            default:
                errors.Add(new MobileClientDiagnostic(
                    "mobile.config.policy_selector_invalid",
                    $"$.pools[{index}].selector",
                    "The pool selector is not supported by the mobile VPN."));
                return null;
        }
    }

    private static FlowFacts CreateProbeFacts()
    {
        var builder = new FlowFactsBuilder();
        builder.SetDestinationAddress(IPAddress.Parse("203.0.113.10"));
        builder.SetDestinationPort(443);
        builder.SetSourceAddress(IPAddress.Parse("198.51.100.20"));
        builder.SetSourcePort(50000);
        builder.SetTransport(TransportProtocol.Tcp);
        return builder.Build();
    }

    private static FlowFacts CreateUdpProbeFacts()
    {
        var builder = new FlowFactsBuilder();
        builder.SetDestinationAddress(IPAddress.Parse("203.0.113.10"));
        builder.SetDestinationPort(53);
        builder.SetSourceAddress(IPAddress.Parse("198.51.100.20"));
        builder.SetSourcePort(50000);
        builder.SetTransport(TransportProtocol.Udp);
        return builder.Build();
    }

    private static void AddProbeWarnings(List<MobileClientDiagnostic> warnings, PolicyDecision probe)
    {
        foreach (PolicyWarning warning in probe.Warnings)
        {
            var diagnostic = new MobileClientDiagnostic("policy." + warning.Code, "$.policy", warning.Message);
            if (!warnings.Contains(diagnostic))
                warnings.Add(diagnostic);
        }
    }
}