namespace TsubasaSharp.V1.Policy.Entry;

/// <summary>Optional, immutable-on-construction settings for one <see cref="EntryFlowPolicyGate"/> instance.</summary>
public sealed record EntryFlowPolicyGateOptions
{
    /// <summary>Defaults to <see cref="PolicyEvaluationContext.Empty"/> and no observer.</summary>
    public static EntryFlowPolicyGateOptions Default { get; } = new();

    /// <summary>
    /// Caller-supplied health/sticky context for route selectors. Dispatch always uses this context; the
    /// gate itself never probes, measures, or persists exit health. Without caller-supplied observations,
    /// Auto/Smart route selectors fail closed; Manual/Failover still obey the engine selector semantics.
    /// </summary>
    public PolicyEvaluationContext EvaluationContext { get; init; } = PolicyEvaluationContext.Empty;

    /// <summary>
    /// Observes each per-flow evaluation made by <see cref="EntryFlowPolicyGate.DispatchTcpAsync"/> or
    /// <see cref="EntryFlowPolicyGate.DispatchUdpAsync"/>, before any downstream dispatch. Called once per
    /// dispatch attempt even when the gate then refuses. An observer exception propagates and no downstream
    /// is called. The observer must be thread-safe; the gate does not serialize or retain evaluations.
    /// </summary>
    public Action<EntryPolicyEvaluation>? Observer { get; init; }
}