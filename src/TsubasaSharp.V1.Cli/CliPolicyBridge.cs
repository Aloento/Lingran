using System.Net;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.Policy;
using ConfigExitSelectorKind = TsubasaSharp.V1.Config.ExitSelectorKind;

namespace TsubasaSharp.V1.Cli;

/// <summary>The result of mapping validated exit pools to a compiled numeric TCP/UDP policy.</summary>
internal sealed class CliPolicyBuild
{
    internal CompiledPolicySnapshot? Snapshot { get; init; }
    internal PolicyEvaluationContext? Context { get; init; }
    internal PolicyDecision? Probe { get; init; }
    internal PolicyDecision? UdpProbe { get; init; }
    internal IReadOnlyList<CliDiagnostic> Errors { get; init; } = [];
    internal IReadOnlyList<CliDiagnostic> Warnings { get; init; } = [];
    internal bool IsValid => Snapshot is not null && Context is not null && Probe is { UsesPolicyExit: true } &&
        UdpProbe is { UsesPolicyExit: true } && Errors.Count == 0;
}

/// <summary>
/// Small strict bridge from a validated ClientHostPlan to the existing Policy compiler and
/// evaluator. It is intentionally all-or-nothing for numeric TCP and UDP traffic: one terminal
/// MATCH rule routes every destination to the configured default pool. The evaluator still
/// receives the real transport and source/destination facts for each flow, so its protection
/// decisions apply unchanged. Rule-set IDs and the rule-set catalog are not consumed here,
/// and the CLI rejects documents that name any.
/// </summary>
internal static class CliPolicyBridge
{
    internal const string PolicyId = "cli.v1";
    internal const string DefaultRuleId = "cli.route.default";

    internal static CliPolicyBuild Build(ClientHostPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        var errors = new List<CliDiagnostic>();
        var warnings = new List<CliDiagnostic>();
        var exitPools = new List<ExitPoolDefinition>(plan.Pools.Count);
        var routePolicies = new List<RoutePolicyDefinition>(plan.Pools.Count);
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

            string routeId = "cli.route." + index.ToString(System.Globalization.CultureInfo.InvariantCulture);
            routePolicies.Add(new RoutePolicyDefinition(routeId, pool.Id, selector));
            if (string.Equals(pool.Id, plan.DefaultPoolId, StringComparison.Ordinal))
                defaultRouteId = routeId;
        }

        if (defaultRouteId is null)
        {
            errors.Add(new CliDiagnostic(
                "cli.policy_default_pool_missing",
                "$.policy.defaultPool",
                "The configured default pool has no policy route."));
        }

        if (errors.Count != 0 || defaultRouteId is null)
            return new CliPolicyBuild { Errors = errors, Warnings = warnings };

        var document = new PolicyDocument
        {
            Id = PolicyId,
            Name = "TsubasaSharp v1 client CLI default route",
            Mode = PolicyMode.RuleBased,
            Rules =
            [
                new PolicyRuleDefinition(
                    PolicyMatcher.MatchAll(),
                    PolicyActionDefinition.Route(defaultRouteId),
                    DefaultRuleId),
            ],
            ExitPools = exitPools,
            RoutePolicies = routePolicies,
        };

        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        foreach (PolicyDiagnostic diagnostic in compiled.Diagnostics)
        {
            string path = diagnostic.RoutePolicyId is not null || diagnostic.MatcherPath is not null || diagnostic.RuleId is not null
                ? "$.policy"
                : "$.pools";
            var converted = new CliDiagnostic("policy." + diagnostic.Code, path, diagnostic.Message);
            if (diagnostic.Severity == PolicyDiagnosticSeverity.Error)
                errors.Add(converted);
            else
                warnings.Add(converted);
        }

        if (compiled.Snapshot is null)
        {
            if (errors.Count == 0)
            {
                errors.Add(new CliDiagnostic(
                    "cli.policy_invalid",
                    "$.policy",
                    "The default route policy could not be compiled."));
            }
            return new CliPolicyBuild { Errors = errors, Warnings = warnings };
        }

        // The client host has no independent exit-health source in this slice. Configured
        // nodes are therefore treated as eligible; the connected-runtime check in
        // ClientHost.DispatchTcpAsync is still the final gate for every flow. Load-balance
        // needs its side-table, which is shared across all flow evaluations in this context.
        ExitObservation[] observations = plan.Nodes
            .Select(static node => new ExitObservation(node.Id, ExitHealth.Healthy))
            .ToArray();
        var context = new PolicyEvaluationContext
        {
            Health = new ExitHealthSnapshot(observations),
            Sticky = new ExitStickyState(),
        };

        PolicyDecision probe = PolicyEvaluator.Evaluate(compiled.Snapshot, CreateProbeFacts(), context);
        AddProbeWarnings(warnings, probe);
        if (!probe.UsesPolicyExit)
        {
            errors.Add(new CliDiagnostic(
                "cli.policy_probe_failed",
                "$.policy",
                probe.Failure?.Message ?? "The default route policy did not select a TS1 exit for the probe flow."));
        }

        // Evaluate a UDP fact through the same compiled policy before the CLI opens its
        // listener. This proves the carrier exit path is permitted for UDP; it does not
        // authorize or resolve any destination on the application's behalf.
        PolicyDecision udpProbe = PolicyEvaluator.Evaluate(compiled.Snapshot, CreateUdpProbeFacts(), context);
        AddProbeWarnings(warnings, udpProbe);
        if (!udpProbe.UsesPolicyExit)
        {
            errors.Add(new CliDiagnostic(
                "cli.policy_udp_probe_failed",
                "$.policy",
                udpProbe.Failure?.Message ?? "The default route policy did not select a TS1 exit for the UDP probe flow."));
        }

        return new CliPolicyBuild
        {
            Snapshot = compiled.Snapshot,
            Context = context,
            Probe = probe,
            UdpProbe = udpProbe,
            Errors = errors,
            Warnings = warnings,
        };
    }

    private static ExitSelectorDefinition? CreateSelector(ClientHostPool pool, int index, List<CliDiagnostic> errors)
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
                    errors.Add(new CliDiagnostic(
                        "cli.policy_selector_invalid",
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
                errors.Add(new CliDiagnostic(
                    "cli.policy_selector_invalid",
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

    private static void AddProbeWarnings(List<CliDiagnostic> warnings, PolicyDecision probe)
    {
        foreach (PolicyWarning warning in probe.Warnings)
        {
            var diagnostic = new CliDiagnostic("policy." + warning.Code, "$.policy", warning.Message);
            if (!warnings.Contains(diagnostic))
                warnings.Add(diagnostic);
        }
    }
}
