using System.Globalization;

namespace TsubasaSharp.V1.Policy.Tests;

internal static class TestPolicies
{
    public static PolicyRuleDefinition Rule(string id, MatcherDefinition matcher, PolicyActionDefinition action) =>
        new(matcher, action, id);

    public static PolicyRuleDefinition CatchAll(PolicyActionDefinition action, string id = "match") =>
        new(PolicyMatcher.MatchAll(), action, id);

    public static ExitPoolDefinition Pool(string id, params (string Node, double Weight)[] nodes) =>
        new(id, [.. nodes.Select(n => new ExitCandidateDefinition(n.Node, Weight: n.Weight))]);

    public static ExitPoolDefinition TwoNodes(string id = "pool") =>
        Pool(id, ("node-a", 1.0), ("node-b", 1.0));

    public static RoutePolicyDefinition Route(string id, ExitSelectorDefinition selector, string poolId = "pool") =>
        new(id, poolId, selector);

    public static PolicyDocument RuleDocument(
        IReadOnlyList<PolicyRuleDefinition> rules,
        IReadOnlyList<ExitPoolDefinition>? pools = null,
        IReadOnlyList<RoutePolicyDefinition>? routes = null,
        string id = "test-policy") =>
        new()
        {
            Id = id,
            Rules = rules,
            ExitPools = pools ?? [],
            RoutePolicies = routes ?? [],
        };

    public static PolicyCompilationResult Compile(PolicyDocument document, PolicyCompileOptions? options = null) =>
        PolicyCompiler.Compile(document, options);

    public static PolicyCompilationResult CompileRule(
        IReadOnlyList<PolicyRuleDefinition> rules,
        IReadOnlyList<ExitPoolDefinition>? pools = null,
        IReadOnlyList<RoutePolicyDefinition>? routes = null,
        PolicyCompileOptions? options = null,
        string id = "test-policy") =>
        PolicyCompiler.Compile(RuleDocument(rules, pools, routes, id), options);

    public static CompiledPolicySnapshot Snapshot(PolicyDocument document, PolicyCompileOptions? options = null)
    {
        PolicyCompilationResult result = PolicyCompiler.Compile(document, options);
        Assert.True(result.Succeeded, Diagnostics(result));
        Assert.NotNull(result.Snapshot);
        return result.Snapshot!;
    }

    public static CompiledPolicySnapshot RuleSnapshot(
        IReadOnlyList<PolicyRuleDefinition> rules,
        IReadOnlyList<ExitPoolDefinition>? pools = null,
        IReadOnlyList<RoutePolicyDefinition>? routes = null,
        PolicyCompileOptions? options = null) =>
        Snapshot(RuleDocument(rules, pools, routes), options);

    public static string Diagnostics(PolicyCompilationResult result) =>
        string.Join(Environment.NewLine, result.Diagnostics.Select(d => $"{d.Severity} {d.Code}: {d.Message}"));

    public static FlowFacts Facts(string? domain = null, string? destination = null, int? port = null)
    {
        FlowFactsBuilder builder = new();
        if (domain is not null)
        {
            builder.SetExplicitRequestDomain(domain);
        }

        if (destination is not null)
        {
            builder.SetDestinationAddress(destination);
        }

        if (port is int value)
        {
            builder.SetDestinationPort(value);
        }

        return builder.Build();
    }

    public static PolicyEvaluationContext Context(
        params ExitObservation[] observations) =>
        new() { Health = new ExitHealthSnapshot(observations) };

    public static ExitObservation Healthy(string node, double latencyMs = 10, double successRate = 1.0, DateTimeOffset? observedAt = null) =>
        new(node, ExitHealth.Healthy, TimeSpan.FromMilliseconds(latencyMs), successRate, observedAt);

    public static DateTimeOffset At(string iso) =>
        DateTimeOffset.Parse(iso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
}
