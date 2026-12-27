using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

public enum ExitSelectorKind
{
    Auto = 1,
    Smart = 2,
    Manual = 3,
    Failover = 4,
    LoadBalance = 5,
}

public abstract record ExitSelectorDefinition(ExitSelectorKind Kind);

/// <summary>Healthy candidates only; lowest measured latency wins, unknown latency sorts last, ties keep pool order.</summary>
public sealed record AutoSelectorDefinition() : ExitSelectorDefinition(ExitSelectorKind.Auto);

/// <summary>Public, configurable weights for health, latency and success-rate components (each in [0, 1]).</summary>
public sealed record SmartSelectorWeights
{
    public static SmartSelectorWeights Default { get; } = new();
    public double Health { get; init; } = 1.0;
    public double Latency { get; init; } = 1.0;
    public double SuccessRate { get; init; } = 1.0;
}

public sealed record SmartSelectorDefinition(SmartSelectorWeights? Weights = null) : ExitSelectorDefinition(ExitSelectorKind.Smart);

/// <summary>Always selects the named node and warns when its externally supplied health is not Healthy.</summary>
public sealed record ManualSelectorDefinition(string ExitNodeId) : ExitSelectorDefinition(ExitSelectorKind.Manual);

/// <summary>First Healthy candidate in pool order. Unknown, Degraded and Unhealthy candidates are skipped.</summary>
public sealed record FailoverSelectorDefinition() : ExitSelectorDefinition(ExitSelectorKind.Failover);

public enum StickyScope
{
    Flow = 1,
    Target = 2,
}

public sealed record LoadBalanceSelectorDefinition(StickyScope Scope = StickyScope.Target) : ExitSelectorDefinition(ExitSelectorKind.LoadBalance);

public sealed record ExitCandidateDefinition(string NodeId, string? DisplayName = null, double Weight = 1.0);

public sealed record ExitPoolDefinition(string Id, IReadOnlyList<ExitCandidateDefinition> Candidates, string? DisplayName = null);

public sealed record RoutePolicyDefinition(string Id, string PoolId, ExitSelectorDefinition Selector, string? DisplayName = null);

public static class ExitSelector
{
    public static ExitSelectorDefinition Auto() => new AutoSelectorDefinition();

    public static ExitSelectorDefinition Smart(SmartSelectorWeights? weights = null) => new SmartSelectorDefinition(weights ?? SmartSelectorWeights.Default);

    public static ExitSelectorDefinition Smart(double healthWeight, double latencyWeight, double successRateWeight) =>
        new SmartSelectorDefinition(new SmartSelectorWeights { Health = healthWeight, Latency = latencyWeight, SuccessRate = successRateWeight });

    public static ExitSelectorDefinition Manual(string exitNodeId) => new ManualSelectorDefinition(exitNodeId);
    public static ExitSelectorDefinition Failover() => new FailoverSelectorDefinition();
    public static ExitSelectorDefinition LoadBalance(StickyScope scope = StickyScope.Target) => new LoadBalanceSelectorDefinition(scope);
}
