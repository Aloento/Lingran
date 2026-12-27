using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

/// <summary>Decision plus the exact snapshot and generation that produced it. Pin this to keep a session's policy stable across reloads.</summary>
public sealed record PolicyAssignment(CompiledPolicySnapshot? Snapshot, long Generation, PolicyDecision Decision)
{
    public PolicyDecisionKind Kind => Decision.Kind;
    public bool IsFailClosed => Decision.Kind == PolicyDecisionKind.FailClosed;
}

/// <summary>Result of one publish attempt. On failure, Generation/Snapshot still identify the active last-good snapshot.</summary>
public sealed record PolicyPublishResult
{
    public required bool Succeeded { get; init; }
    public required bool KeptLastGood { get; init; }
    public required long Generation { get; init; }
    public CompiledPolicySnapshot? Snapshot { get; init; }
    public ImmutableArray<PolicyDiagnostic> Diagnostics { get; init; } = [];
}

/// <summary>
/// Thread-safe holder for an immutable compiled snapshot. Evaluation is lock-free; publish attempts are serialized,
/// and only a fully successful compilation can replace the active snapshot. Failed attempts retain the last-good snapshot
/// and its generation. Already returned assignments (and any pinned snapshot) never change after a reload.
/// </summary>
public sealed class PolicyHandler
{
    private sealed record Held(CompiledPolicySnapshot Snapshot, long Generation);

    private readonly object _publishGate = new();
    private Held? _current;

    public PolicyHandler(CompiledPolicySnapshot? initialSnapshot = null)
    {
        if (initialSnapshot is not null)
        {
            _current = new Held(initialSnapshot, 1);
        }
    }

    public CompiledPolicySnapshot? CurrentSnapshot => Volatile.Read(ref _current)?.Snapshot;

    public long CurrentGeneration
    {
        get
        {
            Held? held = Volatile.Read(ref _current);
            return held?.Generation ?? 0;
        }
    }

    public bool HasSnapshot => Volatile.Read(ref _current) is not null;

    /// <summary>Compiles and, only on success, atomically publishes the new snapshot.</summary>
    public PolicyPublishResult Publish(PolicyDocument? document, PolicyCompileOptions? options = null)
    {
        lock (_publishGate)
        {
            PolicyCompilationResult compilation = PolicyCompiler.Compile(document, options);
            Held? current = Volatile.Read(ref _current);
            if (!compilation.Succeeded || compilation.Snapshot is null)
            {
                return new PolicyPublishResult
                {
                    Succeeded = false,
                    KeptLastGood = current is not null,
                    Generation = current?.Generation ?? 0,
                    Snapshot = current?.Snapshot,
                    Diagnostics = compilation.Diagnostics,
                };
            }

            long nextGeneration = (current?.Generation ?? 0) + 1;
            Held replacement = new(compilation.Snapshot, nextGeneration);
            Volatile.Write(ref _current, replacement);
            return new PolicyPublishResult
            {
                Succeeded = true,
                KeptLastGood = false,
                Generation = nextGeneration,
                Snapshot = compilation.Snapshot,
                Diagnostics = compilation.Diagnostics,
            };
        }
    }

    /// <summary>
    /// Atomically publishes one already-compiled snapshot, for example the exact snapshot bound into an external
    /// node-manifest record. The snapshot's fingerprint and semantics are not recompiled and cannot change here.
    /// </summary>
    public PolicyPublishResult PublishSnapshot(CompiledPolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        lock (_publishGate)
        {
            Held? current = Volatile.Read(ref _current);
            long nextGeneration = (current?.Generation ?? 0) + 1;
            Volatile.Write(ref _current, new Held(snapshot, nextGeneration));
            return new PolicyPublishResult
            {
                Succeeded = true,
                KeptLastGood = false,
                Generation = nextGeneration,
                Snapshot = snapshot,
                Diagnostics = snapshot.Diagnostics,
            };
        }
    }

    /// <summary>Evaluates against whichever compiled snapshot is active at the read point. Never falls back to Direct.</summary>
    public PolicyAssignment Evaluate(FlowFacts? facts, PolicyEvaluationContext? context = null)
    {
        Held? held = Volatile.Read(ref _current);
        if (held is null)
        {
            PolicyDecision noSnapshot = PolicyEvaluator.Evaluate(null, facts, context);
            return new PolicyAssignment(null, 0, noSnapshot);
        }

        PolicyDecision decision = PolicyEvaluator.Evaluate(held.Snapshot, facts, context);
        return new PolicyAssignment(held.Snapshot, held.Generation, decision);
    }
}
