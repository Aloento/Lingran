using System.Collections.Immutable;
using System.Net;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Policy;
using TsubasaSharp.Policy.RuleSets;
using ConfigExitSelectorKind = TsubasaSharp.Config.ExitSelectorKind;
using ConfigPolicyRule = TsubasaSharp.Config.ClientPolicyRuleConfig;
using ConfigPolicyRuleAction = TsubasaSharp.Config.ClientPolicyRuleAction;
using ConfigPolicyRuleMatch = TsubasaSharp.Config.ClientPolicyRuleMatchConfig;
using ConfigPolicyRuleTransport = TsubasaSharp.Config.ClientPolicyRuleTransport;

namespace TsubasaSharp.Desktop.Runtime;

/// <summary>The result of mapping validated exit pools to a compiled TCP/UDP policy.</summary>
internal sealed class DesktopPolicyBuild
{
    internal CompiledPolicySnapshot? Snapshot { get; init; }
    /// <summary>Runtime evaluation context for a composed host; its health is intentionally empty because ClientHost derives it from live runtimes.</summary>
    internal PolicyEvaluationContext? RuntimeContext { get; init; }
    /// <summary>Validation-only context with synthetic all-Healthy observations for Build's startup probes. It is never installed on a ClientHost.</summary>
    internal PolicyEvaluationContext? ValidationContext { get; init; }
    internal PolicyDecision? Probe { get; init; }
    internal PolicyDecision? UdpProbe { get; init; }
    internal IReadOnlyList<DesktopRuntimeDiagnostic> Errors { get; init; } = [];
    internal IReadOnlyList<DesktopRuntimeDiagnostic> Warnings { get; init; } = [];
    internal bool IsValid => Snapshot is not null && RuntimeContext is not null && ValidationContext is not null && Errors.Count == 0;
}

/// <summary>
/// Small strict bridge from a validated ClientHostPlan to the existing Policy compiler and
/// evaluator. Ordered user rules use only the block, reject, and route actions; a terminal
/// MATCH rule routes every unmatched flow to the configured default pool. The evaluator
/// still receives the real transport and source/destination facts for each flow, so its
/// protection and missing-fact semantics apply unchanged.
/// </summary>
internal static class DesktopRuntimePolicyBridge
{
    internal const string PolicyId = "desktop_runtime.v1";
    internal const string DefaultRuleId = "_desktop.default";

    internal static DesktopPolicyBuild Build(ClientHostPlan plan, IRuleSetCatalog? ruleSetCatalog = null)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var errors = new List<DesktopRuntimeDiagnostic>();
        var warnings = new List<DesktopRuntimeDiagnostic>();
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
                continue;

            string routeId = "desktop_runtime.route." + index.ToString(System.Globalization.CultureInfo.InvariantCulture);
            routePolicies.Add(new RoutePolicyDefinition(routeId, pool.Id, selector));
            routeByPool[pool.Id] = routeId;
            if (string.Equals(pool.Id, plan.DefaultPoolId, StringComparison.Ordinal))
                defaultRouteId = routeId;
        }

        if (defaultRouteId is null)
        {
            errors.Add(new DesktopRuntimeDiagnostic(
                "desktop_runtime.policy_default_pool_missing",
                "$.policy.defaultPool",
                "The configured default pool has no policy route."));
        }

        if (errors.Count != 0 || defaultRouteId is null)
            return new DesktopPolicyBuild { Errors = errors, Warnings = warnings };

        var declaredRuleSets = new HashSet<string>(plan.RuleSetIds, StringComparer.Ordinal);
        IRuleSetCatalog? catalog = CheckRuleSetCatalog(plan, ruleSetCatalog, errors);
        if (errors.Count != 0)
            return new DesktopPolicyBuild { Errors = errors, Warnings = warnings };

        List<PolicyRuleDefinition>? mappedRules = MapRules(plan, routeByPool, declaredRuleSets, errors);
        if (errors.Count != 0 || mappedRules is null)
            return new DesktopPolicyBuild { Errors = errors, Warnings = warnings };

        mappedRules.Add(new PolicyRuleDefinition(
            PolicyMatcher.MatchAll(),
            PolicyActionDefinition.Route(defaultRouteId),
            DefaultRuleId));

        var document = new PolicyDocument
        {
            Id = PolicyId,
            Name = "TsubasaSharp desktop runtime strict rules",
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
            var converted = new DesktopRuntimeDiagnostic("policy." + diagnostic.Code, path, diagnostic.Message);
            if (diagnostic.Severity == PolicyDiagnosticSeverity.Error)
                errors.Add(converted);
            else
                warnings.Add(converted);
        }

        if (compiled.Snapshot is null)
        {
            if (errors.Count == 0)
            {
                errors.Add(new DesktopRuntimeDiagnostic(
                    "desktop_runtime.policy_invalid",
                    "$.policy",
                    "The default route policy could not be compiled."));
            }
            return new DesktopPolicyBuild { Errors = errors, Warnings = warnings };
        }

        // VALIDATION ONLY: Build has no live runtimes. Synthetic all-Healthy observations
        // let the startup probes validate policy shape (for example Auto needs an eligible
        // candidate and LoadBalance needs a sticky table) without claiming runtime health.
        // This context is never installed on a ClientHost; the probes get their own sticky
        // table so validation cannot seed runtime load-balance state.
        ExitObservation[] observations = plan.Nodes
            .Select(static node => new ExitObservation(node.Id, ExitHealth.Healthy))
            .ToArray();
        var validationContext = new PolicyEvaluationContext
        {
            Health = new ExitHealthSnapshot(observations),
            Sticky = new ExitStickyState(),
        };

        // Runtime evaluation starts without observations: ClientHost replaces Health with a
        // fresh live-runtime snapshot at each flow-evaluation point. The sticky side-table is
        // shared by all runtime context copies (it is thread-safe by design) so load-balance
        // affinity survives across flows. Health is intentionally absent here, not a claim
        // that any node is unhealthy.
        var runtimeContext = new PolicyEvaluationContext
        {
            Sticky = new ExitStickyState(),
        };

        PolicyDecision probe = PolicyEvaluator.Evaluate(compiled.Snapshot, CreateProbeFacts(), validationContext);
        AddProbeWarnings(warnings, probe);
        if (!IsPermittedProbeDecision(probe))
        {
            errors.Add(new DesktopRuntimeDiagnostic(
                "desktop_runtime.policy_probe_failed",
                "$.policy",
                probe.Failure?.Message ?? "The policy probe did not produce a route or an explicit block/reject decision."));
        }

        // Evaluate a UDP fact through the same compiled policy before the CLI opens its
        // listener. This proves the carrier exit path is permitted for UDP; it does not
        // authorize or resolve any destination on the application's behalf.
        PolicyDecision udpProbe = PolicyEvaluator.Evaluate(compiled.Snapshot, CreateUdpProbeFacts(), validationContext);
        AddProbeWarnings(warnings, udpProbe);
        if (!IsPermittedProbeDecision(udpProbe))
        {
            errors.Add(new DesktopRuntimeDiagnostic(
                "desktop_runtime.policy_udp_probe_failed",
                "$.policy",
                udpProbe.Failure?.Message ?? "The UDP policy probe did not produce a route or an explicit block/reject decision."));
        }

        return new DesktopPolicyBuild
        {
            Snapshot = compiled.Snapshot,
            RuntimeContext = runtimeContext,
            ValidationContext = validationContext,
            Probe = probe,
            UdpProbe = udpProbe,
            Errors = errors,
            Warnings = warnings,
        };
    }

    private static IRuleSetCatalog? CheckRuleSetCatalog(ClientHostPlan plan, IRuleSetCatalog? explicitCatalog, List<DesktopRuntimeDiagnostic> errors)
    {
        bool needsCatalog = plan.RuleSetIds.Count != 0
            || plan.Rules.Any(static rule => rule?.Match?.RuleSet is not null);
        if (!needsCatalog)
            return null;

        if (explicitCatalog is not null)
        {
            for (int index = 0; index < plan.RuleSetIds.Count; index++)
            {
                string ruleSetId = plan.RuleSetIds[index] ?? string.Empty;
                RuleSetResolution resolution = explicitCatalog.Resolve(ruleSetId, null);
                if (resolution.Status != RuleSetResolutionStatus.Resolved)
                {
                    errors.Add(new DesktopRuntimeDiagnostic(
                        "desktop_runtime.policy_rule_set_unknown",
                        $"$.policy.ruleSetIds[{index}]",
                        resolution.Message ?? "The declared rule set is not available in the configured rule-set store."));
                }
            }
            return explicitCatalog;
        }

        BuiltinPolicyRuleSetCatalog catalog;
        try
        {
            catalog = BuiltinPolicyRuleSetCatalog.OpenDefault();
        }
        catch (Exception)
        {
            errors.Add(new DesktopRuntimeDiagnostic(
                "desktop_runtime.policy_rule_set_unavailable",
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
                errors.Add(new DesktopRuntimeDiagnostic(
                    "desktop_runtime.policy_rule_set_unknown",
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
        List<DesktopRuntimeDiagnostic> errors)
    {
        int errorsBefore = errors.Count;
        var rules = new List<PolicyRuleDefinition>(plan.Rules.Count);
        if (plan.Rules.Count > TsubasaSharp.Config.ConfigLimits.MaxPolicyRules)
            AddRuleError(errors, "$.policy.rules", "The policy rule list exceeds its maximum length.");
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
        List<DesktopRuntimeDiagnostic> errors)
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
        List<DesktopRuntimeDiagnostic> errors)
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
        List<DesktopRuntimeDiagnostic> errors)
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
        List<DesktopRuntimeDiagnostic> errors)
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

    private static void AddRuleError(List<DesktopRuntimeDiagnostic> errors, string path, string message) =>
        errors.Add(new DesktopRuntimeDiagnostic("desktop_runtime.policy_rule_invalid", path, message));

    private static bool IsPermittedProbeDecision(PolicyDecision decision) =>
        decision.UsesPolicyExit || decision.Kind is PolicyDecisionKind.Block or PolicyDecisionKind.Reject;

    private static ExitSelectorDefinition? CreateSelector(ClientHostPool pool, int index, List<DesktopRuntimeDiagnostic> errors)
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
                    errors.Add(new DesktopRuntimeDiagnostic(
                        "desktop_runtime.policy_selector_invalid",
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
                errors.Add(new DesktopRuntimeDiagnostic(
                    "desktop_runtime.policy_selector_invalid",
                    $"$.pools[{index}].selector",
                    "The pool selector is not supported by the v1 client CLI."));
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

    internal static FlowFacts CreateUdpProbeFacts()
    {
        var builder = new FlowFactsBuilder();
        builder.SetDestinationAddress(IPAddress.Parse("203.0.113.10"));
        // Port 53 deliberately uses the ordinary UDP rule path: there is no DNS exception.
        builder.SetDestinationPort(53);
        builder.SetSourceAddress(IPAddress.Parse("198.51.100.20"));
        builder.SetSourcePort(50000);
        builder.SetTransport(TransportProtocol.Udp);
        return builder.Build();
    }

    private static void AddProbeWarnings(List<DesktopRuntimeDiagnostic> warnings, PolicyDecision probe)
    {
        foreach (PolicyWarning warning in probe.Warnings)
        {
            var diagnostic = new DesktopRuntimeDiagnostic("policy." + warning.Code, "$.policy", warning.Message);
            if (!warnings.Contains(diagnostic))
                warnings.Add(diagnostic);
        }
    }
}
