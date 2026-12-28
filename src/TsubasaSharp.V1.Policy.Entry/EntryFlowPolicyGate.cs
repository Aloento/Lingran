using System.Collections.Immutable;
using System.Globalization;
using TsubasaSharp.V1.Entry;

namespace TsubasaSharp.V1.Policy.Entry;

/// <summary>
/// Policy point for V1.Entry flows. It turns a real EntryFlowRequest into truthful FlowFacts without DNS,
/// sockets, probing, or process introspection, evaluates the real V1.Policy engine against one immutable
/// compiled generation, and delegates to the supplied downstream dispatcher only for a selected Route exit.
/// Block, Reject, Direct, DNS, invalid targets, and every fail-closed outcome never reach the downstream.
/// </summary>
public sealed class EntryFlowPolicyGate : IEntryFlowDispatcher
{
    private readonly IEntryPolicySnapshotProvider _snapshotProvider;
    private readonly IEntryFlowDispatcher _downstream;
    private readonly EntryFlowPolicyGateOptions _options;
    private readonly EntryPolicyCounterStore _counters = new();

    /// <summary>
    /// Creates a gate over <paramref name="snapshotProvider"/> and a downstream dispatcher. The gate owns no
    /// socket and performs no DNS; a Route policy exit is delegated verbatim, with the original request, to
    /// <paramref name="downstream"/> once. Constructing the gate performs no evaluation or I/O.
    /// </summary>
    public EntryFlowPolicyGate(
        IEntryPolicySnapshotProvider snapshotProvider,
        IEntryFlowDispatcher downstream,
        EntryFlowPolicyGateOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(snapshotProvider);
        ArgumentNullException.ThrowIfNull(downstream);
        _snapshotProvider = snapshotProvider;
        _downstream = downstream;
        _options = options ?? EntryFlowPolicyGateOptions.Default;
    }

    /// <summary>The immutable snapshot provider read once per evaluation.</summary>
    public IEntryPolicySnapshotProvider SnapshotProvider => _snapshotProvider;

    /// <summary>The caller-supplied dispatcher used only after a selected Route exit.</summary>
    public IEntryFlowDispatcher Downstream => _downstream;

    /// <summary>Fixed-size, monotonically saturating counters; no per-domain/per-flow history is retained.</summary>
    public EntryPolicyCounterSnapshot Counters => _counters.Snapshot();

    /// <summary>
    /// Evaluates one entry request without dispatching and without changing flow state. Static policy context
    /// comes from <paramref name="context"/> when supplied, otherwise from the gate options. This method performs
    /// no DNS, socket I/O, clock reads, process inspection, or fact enrichment. The active generation is read
    /// exactly once and is the only snapshot evaluated.
    /// </summary>
    public EntryPolicyEvaluation Evaluate(EntryFlowRequest request, PolicyEvaluationContext? context = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        EntryPolicyEvaluation evaluation = EvaluateCore(request, context);
        _counters.RecordEvaluation(evaluation.Disposition);
        return evaluation;
    }

    /// <inheritdoc />
    public ValueTask<IEntryTcpFlow> DispatchTcpAsync(EntryFlowRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        EntryPolicyEvaluation evaluation = Evaluate(request);
        _options.Observer?.Invoke(evaluation);
        ThrowIfNotDelegable(evaluation);
        cancellationToken.ThrowIfCancellationRequested();
        _counters.RecordDownstreamDispatch();
        return _downstream.DispatchTcpAsync(request, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<IEntryUdpFlow> DispatchUdpAsync(EntryFlowRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        EntryPolicyEvaluation evaluation = Evaluate(request);
        _options.Observer?.Invoke(evaluation);
        ThrowIfNotDelegable(evaluation);
        cancellationToken.ThrowIfCancellationRequested();
        _counters.RecordDownstreamDispatch();
        return _downstream.DispatchUdpAsync(request, cancellationToken);
    }

    private EntryPolicyEvaluation EvaluateCore(EntryFlowRequest request, PolicyEvaluationContext? context)
    {
        // One volatile read: the generation and its compiled snapshot are one immutable object, so the
        // facts, trace, selector inputs and reported generation all belong to the same policy generation.
        EntryPolicyGeneration? generation = _snapshotProvider.Current;
        if (!EntryPolicyFacts.TryCompose(request, out FlowFacts? facts, out string? failure))
        {
            return new EntryPolicyEvaluation(
                request,
                generation,
                facts: null,
                decision: null,
                EntryPolicyDisposition.InvalidTarget,
                "Entry target could not be represented as truthful policy facts; no rule was evaluated. " + failure,
                []);
        }

        FlowFacts composedFacts = facts!;
        ImmutableArray<EntryPolicyFactProvenance> provenance = EntryPolicyFacts.Describe(composedFacts);
        PolicyDecision decision = PolicyEvaluator.Evaluate(
            generation?.Snapshot,
            composedFacts,
            context ?? _options.EvaluationContext ?? PolicyEvaluationContext.Empty);
        (EntryPolicyDisposition disposition, string reason) = Decide(decision);
        return new EntryPolicyEvaluation(
            request,
            generation,
            composedFacts,
            decision,
            disposition,
            reason,
            provenance);
    }

    private static (EntryPolicyDisposition Disposition, string Reason) Decide(PolicyDecision decision)
    {
        string subject = decision.MatchedRuleId is null
            ? "The policy decision"
            : "Rule [" + (decision.MatchedRuleIndex?.ToString(CultureInfo.InvariantCulture) ?? "?") + "] '" + decision.MatchedRuleId + "'";

        switch (decision.Kind)
        {
            case PolicyDecisionKind.Route when decision.UsesPolicyExit && decision.Exit is { } exit
                && !string.IsNullOrEmpty(exit.SelectedNodeId):
                return (EntryPolicyDisposition.Route,
                    subject + " chose Route: routePolicyId='" + exit.RoutePolicyId + "', poolId='" + exit.PoolId
                    + "', selector=" + exit.Selector.ToString() + ", selectedNodeId='" + exit.SelectedNodeId
                    + "'. The gate delegates the original entry request to the supplied downstream dispatcher once.");
            case PolicyDecisionKind.Route:
                return (EntryPolicyDisposition.FailClosed,
                    "The policy engine returned Route without a selected policy exit; the gate fails closed and does not delegate.");
            case PolicyDecisionKind.Block:
                return (EntryPolicyDisposition.Block,
                    subject + " chose Block. The gate refuses the flow locally; the downstream dispatcher is not called.");
            case PolicyDecisionKind.Reject:
                return (EntryPolicyDisposition.Reject,
                    subject + " chose Reject. The gate drops the flow locally without an egress or downstream dispatch.");
            case PolicyDecisionKind.Direct:
                return (EntryPolicyDisposition.DirectUnsupported,
                    subject + " chose Direct (basis=" + decision.Basis.ToString() + ", protection=" + decision.Protection.ToString()
                    + "). This slice has no Direct enforcement provider; Direct is denied rather than used as a TS1 bypass, and the downstream dispatcher is not called.");
            case PolicyDecisionKind.Dns:
                return (EntryPolicyDisposition.DnsUnsupported,
                    subject + " chose Dns. This slice executes no DNS action; the flow is denied and the downstream dispatcher is not called.");
            case PolicyDecisionKind.FailClosed:
                return (EntryPolicyDisposition.FailClosed,
                    decision.Failure is { } failure
                        ? "The policy engine failed closed (" + failure.Kind.ToString() + "): " + failure.Message
                        : "The policy engine failed closed without a failure detail; the gate does not delegate.");
            default:
                return (EntryPolicyDisposition.FailClosed,
                    "The policy engine returned undefined decision kind " + ((int)decision.Kind).ToString(CultureInfo.InvariantCulture)
                    + "; the gate fails closed and does not delegate.");
        }
    }

    private static void ThrowIfNotDelegable(EntryPolicyEvaluation evaluation)
    {
        if (evaluation.CanDelegate)
        {
            return;
        }

        EntryFlowFailure failure = evaluation.Disposition == EntryPolicyDisposition.InvalidTarget
            ? EntryFlowFailure.InvalidTarget
            : EntryFlowFailure.Denied;
        throw new EntryFlowDispatchException(
            failure,
            "The entry policy gate did not select a Route exit (" + evaluation.Disposition.ToString() + "): " + evaluation.Reason);
    }
}