using System.Collections.Concurrent;
using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

/// <summary>Point-in-time copy of side-table counters. Concurrent recording may produce a slightly non-atomic snapshot.</summary>
public sealed record PolicyStatisticsSnapshot
{
    public long TotalDecisions { get; init; }
    public long DirectDecisions { get; init; }
    public long BlockDecisions { get; init; }
    public long RejectDecisions { get; init; }
    public long DnsDecisions { get; init; }
    public long RouteDecisions { get; init; }
    public long FailClosedDecisions { get; init; }
    public ImmutableDictionary<string, long> DecisionsByRule { get; init; } = ImmutableDictionary<string, long>.Empty;
    public ImmutableDictionary<PolicyFailureKind, long> FailClosedByFailure { get; init; } = ImmutableDictionary<PolicyFailureKind, long>.Empty;
    public ImmutableDictionary<PolicyWarningCode, long> WarningsByCode { get; init; } = ImmutableDictionary<PolicyWarningCode, long>.Empty;
}

/// <summary>
/// Optional, thread-safe statistics side-table. It is never stored in a compiled snapshot, never persisted, and
/// recording cannot alter policy decisions. Callers choose where and when to record decisions.
/// </summary>
public sealed class PolicyStatistics
{
    private readonly long[] _byKind = new long[8];
    private long _total;
    private readonly ConcurrentDictionary<string, long> _byRule = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<PolicyFailureKind, long> _byFailure = new();
    private readonly ConcurrentDictionary<PolicyWarningCode, long> _byWarning = new();

    public long TotalDecisions => Interlocked.Read(ref _total);

    public long GetCount(PolicyDecisionKind kind)
    {
        int index = (int)kind;
        return index >= 0 && index < _byKind.Length ? Interlocked.Read(ref _byKind[index]) : 0;
    }

    public void Record(PolicyDecision? decision)
    {
        if (decision is null)
        {
            return;
        }

        Interlocked.Increment(ref _total);
        int index = (int)decision.Kind;
        if (index >= 0 && index < _byKind.Length)
        {
            Interlocked.Increment(ref _byKind[index]);
        }

        if (decision.MatchedRuleId is { Length: > 0 } ruleId)
        {
            _byRule.AddOrUpdate(ruleId, 1, static (_, existing) => existing + 1);
        }

        if (decision.Failure is { } failure)
        {
            _byFailure.AddOrUpdate(failure.Kind, 1, static (_, existing) => existing + 1);
        }

        foreach (PolicyWarning warning in decision.Warnings)
        {
            _byWarning.AddOrUpdate(warning.Code, 1, static (_, existing) => existing + 1);
        }
    }

    public PolicyStatisticsSnapshot GetSnapshot() => new()
    {
        TotalDecisions = Interlocked.Read(ref _total),
        DirectDecisions = GetCount(PolicyDecisionKind.Direct),
        BlockDecisions = GetCount(PolicyDecisionKind.Block),
        RejectDecisions = GetCount(PolicyDecisionKind.Reject),
        DnsDecisions = GetCount(PolicyDecisionKind.Dns),
        RouteDecisions = GetCount(PolicyDecisionKind.Route),
        FailClosedDecisions = GetCount(PolicyDecisionKind.FailClosed),
        DecisionsByRule = _byRule.ToImmutableDictionary(static pair => pair.Key, static pair => pair.Value, StringComparer.Ordinal),
        FailClosedByFailure = _byFailure.ToImmutableDictionary(static pair => pair.Key, static pair => pair.Value),
        WarningsByCode = _byWarning.ToImmutableDictionary(static pair => pair.Key, static pair => pair.Value),
    };

    public void Reset()
    {
        Interlocked.Exchange(ref _total, 0);
        for (int i = 0; i < _byKind.Length; i++)
        {
            Interlocked.Exchange(ref _byKind[i], 0);
        }

        _byRule.Clear();
        _byFailure.Clear();
        _byWarning.Clear();
    }
}
