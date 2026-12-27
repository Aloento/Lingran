namespace TsubasaSharp.V1.Policy;

/// <summary>
/// Stable integration point for rule-set storage. A compiled policy calls the resolved matcher at evaluation time;
/// the catalog itself is only consulted at compile time.
/// </summary>
public interface IRuleSetCatalog
{
    RuleSetResolution Resolve(string ruleSetId, string? requiredVersion);
}

public enum RuleSetResolutionStatus
{
    Resolved = 1,
    NotFound = 2,
    VersionMismatch = 3,
    Unavailable = 4,
    Unsupported = 5,
}

public sealed record RuleSetResolution(RuleSetResolutionStatus Status, IRuleSetMatcher? Matcher = null, string? ResolvedVersion = null, string? Message = null)
{
    public static RuleSetResolution Resolved(IRuleSetMatcher matcher) =>
        new(RuleSetResolutionStatus.Resolved, matcher, matcher.Version);

    public static RuleSetResolution NotFound(string? message = null) =>
        new(RuleSetResolutionStatus.NotFound, null, null, message);

    public static RuleSetResolution VersionMismatch(string? resolvedVersion = null, string? message = null) =>
        new(RuleSetResolutionStatus.VersionMismatch, null, resolvedVersion, message);

    public static RuleSetResolution Unavailable(string? message = null) =>
        new(RuleSetResolutionStatus.Unavailable, null, null, message);

    public static RuleSetResolution Unsupported(string? message = null) =>
        new(RuleSetResolutionStatus.Unsupported, null, null, message);
}

public interface IRuleSetMatcher
{
    string Id { get; }
    string Version { get; }
    RuleSetMatchResult Match(FlowFacts facts);
}

public enum RuleSetMatchStatus
{
    Matched = 1,
    NotMatched = 2,
    Unknown = 3,
    Unsupported = 4,
    Failed = 5,
}

public sealed record RuleSetMatchResult(RuleSetMatchStatus Status, string? Reason = null, string? Detail = null)
{
    public static RuleSetMatchResult Matched(string? reason = null, string? detail = null) => new(RuleSetMatchStatus.Matched, reason, detail);
    public static RuleSetMatchResult NotMatched(string? reason = null, string? detail = null) => new(RuleSetMatchStatus.NotMatched, reason, detail);
    public static RuleSetMatchResult Unknown(string? reason = null, string? detail = null) => new(RuleSetMatchStatus.Unknown, reason, detail);
    public static RuleSetMatchResult Unsupported(string? reason = null, string? detail = null) => new(RuleSetMatchStatus.Unsupported, reason, detail);
    public static RuleSetMatchResult Failed(string? reason = null, string? detail = null) => new(RuleSetMatchStatus.Failed, reason, detail);
}
