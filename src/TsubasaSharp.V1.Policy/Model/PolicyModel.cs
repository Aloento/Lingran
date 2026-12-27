using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

public enum PolicyMode
{
    RuleBased = 1,
    GlobalProxy = 2,
    ExplicitDirect = 3,
}

public enum PolicyActionKind
{
    Direct = 1,
    Block = 2,
    Reject = 3,
    Dns = 4,
    Route = 5,
}

/// <summary>
/// Action attached to a rule. Direct, Block, Reject and Dns are enforced by the host; Route asks the exit selector
/// for a candidate and fails closed if none is eligible. Dns carries the identifier of a named DNS behavior.
/// </summary>
public sealed record PolicyActionDefinition(PolicyActionKind Kind, string? TargetId = null)
{
    public static PolicyActionDefinition Direct() => new(PolicyActionKind.Direct);
    public static PolicyActionDefinition Block() => new(PolicyActionKind.Block);
    public static PolicyActionDefinition Reject() => new(PolicyActionKind.Reject);
    public static PolicyActionDefinition Dns(string behaviorId) => new(PolicyActionKind.Dns, behaviorId);
    public static PolicyActionDefinition Route(string routePolicyId) => new(PolicyActionKind.Route, routePolicyId);
}

public sealed record PolicyRuleDefinition(MatcherDefinition Matcher, PolicyActionDefinition Action, string? Id = null, string? Description = null);

/// <summary>A complete, serializable policy document. Compilation resolves rulesets and exit references into a snapshot.</summary>
public sealed record PolicyDocument
{
    public string Id { get; init; } = "default";
    public string? Name { get; init; }
    public PolicyMode Mode { get; init; } = PolicyMode.RuleBased;
    public IReadOnlyList<PolicyRuleDefinition> Rules { get; init; } = [];
    public IReadOnlyList<ExitPoolDefinition> ExitPools { get; init; } = [];
    public IReadOnlyList<RoutePolicyDefinition> RoutePolicies { get; init; } = [];
    public string? GlobalRoutePolicyId { get; init; }
    public string? SourceVersion { get; init; }
}

public sealed record PolicyLimits
{
    public static PolicyLimits Default { get; } = new();
    public int MaxRules { get; init; } = 1024;
    public int MaxMatcherDepth { get; init; } = 32;
    public int MaxMatcherNodes { get; init; } = 4096;
    public int MaxRegexLength { get; init; } = 512;
    public int MaxExitPools { get; init; } = 256;
    public int MaxRoutePolicies { get; init; } = 256;
    public int MaxCandidatesPerPool { get; init; } = 256;
    public int MaxIdentifierLength { get; init; } = 128;
}

public sealed record PolicyCompileOptions
{
    public static PolicyCompileOptions Default { get; } = new();
    public PolicyLimits Limits { get; init; } = PolicyLimits.Default;
    public IRuleSetCatalog? RuleSets { get; init; }

    /// <summary>Extra platform-reserved CIDRs supplied by the host (for example validated rule-set private metadata).</summary>
    public IReadOnlyList<string> AdditionalProtectedPrefixes { get; init; } = [];

    /// <summary>Extra private CIDRs that are Direct by default but remain explicitly routable in RuleBased mode.</summary>
    public IReadOnlyList<string> AdditionalPrivateDefaultPrefixes { get; init; } = [];
}
