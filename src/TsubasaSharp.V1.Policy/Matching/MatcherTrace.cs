using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

public enum MatcherTraceStatus
{
    True = 1,
    False = 2,
    Unknown = 3,
    Unsupported = 4,
    Error = 5,
}

/// <summary>One evaluated matcher node. Children only contain nodes that were actually evaluated.</summary>
public sealed record MatcherTrace
{
    public MatcherTrace(
        string kind,
        MatcherTraceStatus status,
        string reason,
        string? detail = null,
        ImmutableArray<MatcherTrace> children = default)
    {
        Kind = kind;
        Status = status;
        Reason = reason;
        Detail = detail;
        Children = children.IsDefault ? ImmutableArray<MatcherTrace>.Empty : children;
    }

    public string Kind { get; }
    public MatcherTraceStatus Status { get; }
    public string Reason { get; }
    public string? Detail { get; }
    public ImmutableArray<MatcherTrace> Children { get; }
}
