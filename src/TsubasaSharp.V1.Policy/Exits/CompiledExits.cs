using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

internal sealed class CompiledExitCandidate(string nodeId, string? displayName, double weight)
{
    public string NodeId { get; } = nodeId;
    public string? DisplayName { get; } = displayName;
    public double Weight { get; } = weight;
}

internal sealed class CompiledExitPool(string id, string? displayName, ImmutableArray<CompiledExitCandidate> candidates)
{
    public string Id { get; } = id;
    public string? DisplayName { get; } = displayName;
    public ImmutableArray<CompiledExitCandidate> Candidates { get; } = candidates;
}

internal sealed class CompiledRoutePolicy(string id, string? displayName, CompiledExitPool pool, ExitSelectorDefinition definition)
{
    public string Id { get; } = id;
    public string? DisplayName { get; } = displayName;
    public CompiledExitPool Pool { get; } = pool;
    public ExitSelectorDefinition Definition { get; } = definition;
}
