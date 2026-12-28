using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using TsubasaSharp.V1.Entry;

namespace TsubasaSharp.V1.Policy.Entry;

/// <summary>The gate-level outcome of evaluating one EntryFlowRequest against the active compiled policy.</summary>
public enum EntryPolicyDisposition
{
    /// <summary>The policy selected an exit. Only this disposition may reach the downstream dispatcher.</summary>
    Route = 1,
    /// <summary>The policy chose Block. The gate refuses locally and calls no downstream.</summary>
    Block = 2,
    /// <summary>The policy chose Reject. The gate drops locally and calls no downstream.</summary>
    Reject = 3,
    /// <summary>The policy chose Direct, but this slice has no Direct enforcement provider; denied.</summary>
    DirectUnsupported = 4,
    /// <summary>The policy chose Dns, but this slice executes no DNS action; denied.</summary>
    DnsUnsupported = 5,
    /// <summary>The policy engine failed closed (missing snapshot/rule/unsupported fact or unavailable exit), or the gate rejected a malformed result.</summary>
    FailClosed = 6,
    /// <summary>The entry target could not be represented as truthful policy facts; no rule was evaluated.</summary>
    InvalidTarget = 7,
}

/// <summary>Immutable, per-flow gate evaluation with provenance, the engine decision and its ordered trace.</summary>
public sealed class EntryPolicyEvaluation
{
    internal EntryPolicyEvaluation(
        EntryFlowRequest request,
        EntryPolicyGeneration? activeGeneration,
        FlowFacts? facts,
        PolicyDecision? decision,
        EntryPolicyDisposition disposition,
        string reason,
        ImmutableArray<EntryPolicyFactProvenance> factProvenance)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        Request = request;
        ActiveGeneration = activeGeneration;
        Facts = facts;
        Decision = decision;
        Disposition = disposition;
        Reason = reason;
        FactProvenance = factProvenance;
    }

    /// <summary>The exact entry request that was evaluated.</summary>
    public EntryFlowRequest Request { get; }

    /// <summary>The generation that was active at the single snapshot read for this evaluation, if any.</summary>
    public EntryPolicyGeneration? ActiveGeneration { get; }

    /// <summary>The compiled snapshot bound to <see cref="ActiveGeneration"/>.</summary>
    public CompiledPolicySnapshot? Snapshot => ActiveGeneration?.Snapshot;

    /// <summary>The truthful FlowFacts composed from the entry request; null only when the target was rejected as invalid.</summary>
    public FlowFacts? Facts { get; }

    /// <summary>The unmodified engine decision, including rule trace and exit selection; null when no rule was evaluated.</summary>
    public PolicyDecision? Decision { get; }

    /// <summary>The gate disposition used for enforcement. Only <see cref="EntryPolicyDisposition.Route"/> is delegable.</summary>
    public EntryPolicyDisposition Disposition { get; }

    /// <summary>Why the gate reached this disposition (rule, selector, or fail-closed failure).</summary>
    public string Reason { get; }

    /// <summary>Every FlowFacts slot with its value/origin or the reason it is missing; ordered like FlowFacts.</summary>
    public ImmutableArray<EntryPolicyFactProvenance> FactProvenance { get; }

    public long? GenerationNumber => ActiveGeneration?.Generation;
    public string? GenerationId => ActiveGeneration?.GenerationId;
    public string? SnapshotFingerprint => ActiveGeneration?.Fingerprint;
    public string? MatchedRuleId => Decision?.MatchedRuleId;
    public ExitSelection? Exit => Decision?.Exit;
    public PolicyFailure? Failure => Decision?.Failure;

    /// <summary>True only when the policy returned a selected exit and the downstream dispatcher may be called.</summary>
    public bool CanDelegate => Disposition == EntryPolicyDisposition.Route;

    /// <summary>Facts that were not available from the entry request (never filled by lookup, probing, or guessing).</summary>
    public ImmutableArray<EntryPolicyFactProvenance> MissingFacts
    {
        get
        {
            ImmutableArray<EntryPolicyFactProvenance>.Builder builder = ImmutableArray.CreateBuilder<EntryPolicyFactProvenance>();
            foreach (EntryPolicyFactProvenance fact in FactProvenance)
            {
                if (!fact.IsKnown)
                {
                    builder.Add(fact);
                }
            }

            return builder.ToImmutable();
        }
    }

    /// <summary>All rules that were skipped without a match, preserving engine order and matcher reasons.</summary>
    public ImmutableArray<RuleTrace> SkippedRules
    {
        get
        {
            if (Decision is null)
            {
                return [];
            }

            ImmutableArray<RuleTrace>.Builder builder = ImmutableArray.CreateBuilder<RuleTrace>();
            foreach (RuleTrace trace in Decision.Trace)
            {
                if (trace.Outcome is RuleTraceOutcome.SkippedUnknown or RuleTraceOutcome.SkippedNotMatched)
                {
                    builder.Add(trace);
                }
            }

            return builder.ToImmutable();
        }
    }

    /// <summary>Rules skipped specifically because a required fact was unknown or missing.</summary>
    public ImmutableArray<RuleTrace> UnknownFactSkips
    {
        get
        {
            if (Decision is null)
            {
                return [];
            }

            ImmutableArray<RuleTrace>.Builder builder = ImmutableArray.CreateBuilder<RuleTrace>();
            foreach (RuleTrace trace in Decision.Trace)
            {
                if (trace.Outcome == RuleTraceOutcome.SkippedUnknown)
                {
                    builder.Add(trace);
                }
            }

            return builder.ToImmutable();
        }
    }

    /// <summary>Renders the deterministic per-flow explanation, including generation, fact provenance, and skipped rules.</summary>
    public string Explain()
    {
        StringBuilder text = new();
        text.AppendLine("Entry policy gate evaluation");
        text.Append("Entry request: protocol=").Append(Request.Protocol.ToString())
            .Append(", transport=").Append(Request.Transport.ToString())
            .Append(", targetKind=").Append(Request.TargetKind.ToString())
            .Append(", host=\"").Append(Request.Host).Append('"')
            .Append(", destinationPort=").Append(Request.DestinationPort.ToString(CultureInfo.InvariantCulture))
            .Append(", sourceEndPoint=").Append(Request.SourceEndPoint.ToString())
            .Append(", listenerEndPoint=").Append(Request.ListenerEndPoint.ToString())
            .AppendLine();
        text.Append("Gate disposition: ").Append(Disposition.ToString()).AppendLine();
        text.Append("Gate reason: ").AppendLine(Reason);

        if (ActiveGeneration is null)
        {
            text.AppendLine("Policy generation: none (no snapshot is loaded; the gate fails closed).");
        }
        else
        {
            text.Append("Policy generation: ").Append(ActiveGeneration.Generation.ToString(CultureInfo.InvariantCulture))
                .Append(", id=").Append(ActiveGeneration.GenerationId)
                .Append(", snapshotFingerprint=").AppendLine(ActiveGeneration.Fingerprint);
        }

        text.AppendLine();
        if (Decision is null || Facts is null)
        {
            text.AppendLine("Policy evaluation: not performed; no truthful fact set was available.");
        }
        else
        {
            text.Append(PolicyExplainer.Explain(ActiveGeneration?.Snapshot, Facts, Decision));
        }

        text.AppendLine();
        text.AppendLine("Unavailable flow facts (never fabricated, resolved, or inferred):");
        ImmutableArray<EntryPolicyFactProvenance> missing = MissingFacts;
        if (missing.IsEmpty)
        {
            text.AppendLine("  none");
        }
        else
        {
            foreach (EntryPolicyFactProvenance fact in missing)
            {
                text.Append("  ").Append(fact.Name).Append(": ").AppendLine(fact.MissingReason);
            }
        }

        return text.ToString();
    }
}