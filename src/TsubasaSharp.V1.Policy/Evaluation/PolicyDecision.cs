using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

public enum PolicyDecisionKind
{
    Direct = 1,
    Block = 2,
    Reject = 3,
    Dns = 4,
    Route = 5,
    FailClosed = 6,
}

/// <summary>Which layer produced a non-failure decision.</summary>
public enum PolicyDecisionBasis
{
    None = 0,
    Rule = 1,
    BuiltinProtection = 2,
    PrivateDefaultDirect = 3,
}

public enum PolicyFailureKind
{
    None = 0,
    NoSnapshotLoaded,
    NoTerminalMatch,
    MissingRoutePolicy,
    UnknownExitPool,
    EmptyExitPool,
    InvalidSelector,
    NoEligibleExit,
    UnknownExitNode,
    StickyStateMissing,
    StickyKeyMissing,
    StickyTargetMissing,
    MatcherUnsupported,
    MatcherFailed,
    MatcherException,
    InternalError,
    FakeIpUnmapped,
    FakeIpExpired,
    FakeIpForeignSession,
    FakeIpBindingMismatch,
    ManualConfirmationRequired,
}

public enum PolicyWarningCode
{
    ExplicitDirectModeActive = 1,
    ManualExitNotHealthy = 2,
    MissingMeasurementsScoredZero = 3,
    UnknownLatencyOrderedLast = 4,
    StickyAffinityReassigned = 5,
    ObservationStale = 6,
}

public sealed record PolicyFailure(
    PolicyFailureKind Kind,
    string Message,
    string? RuleId = null,
    string? RoutePolicyId = null,
    string? PoolId = null);

public sealed record PolicyWarning(
    PolicyWarningCode Code,
    string Message,
    string? RuleId = null,
    string? RoutePolicyId = null,
    string? ExitNodeId = null);

public enum RuleTraceOutcome
{
    Matched = 1,
    SkippedNotMatched = 2,
    SkippedUnknown = 3,
    Failed = 4,
}

public sealed record RuleTrace(int Index, string RuleId, RuleTraceOutcome Outcome, string Reason, MatcherTrace Matcher);

public enum ExitSelectionStatus
{
    Selected = 1,
    Failed = 2,
}

/// <summary>Per-candidate selector explanation. Eligible means health-eligible for the selector, not necessarily chosen.</summary>
public sealed record ExitCandidateAssessment(
    string NodeId,
    string? DisplayName,
    ExitHealth Health,
    bool Eligible,
    bool StickyPreserved,
    double? Score,
    string Reason,
    double Weight = 1.0,
    double? LatencyMilliseconds = null,
    double? SuccessRate = null,
    DateTimeOffset? ObservedAt = null);

public sealed record ExitSelection
{
    public required ExitSelectionStatus Status { get; init; }
    public required string RoutePolicyId { get; init; }
    public required string PoolId { get; init; }
    public required ExitSelectorKind Selector { get; init; }
    public string? SelectedNodeId { get; init; }
    public string? SelectedDisplayName { get; init; }
    public double? SelectedScore { get; init; }
    public string? StickyKey { get; init; }
    public ImmutableArray<ExitCandidateAssessment> Assessments { get; init; } = [];
    public ImmutableArray<PolicyWarning> Warnings { get; init; } = [];
    public PolicyFailure? Failure { get; init; }
}

public sealed record PolicyEvaluationContext
{
    public static PolicyEvaluationContext Empty { get; } = new();

    /// <summary>Externally supplied health observations. Empty means every exit is Unknown.</summary>
    public ExitHealthSnapshot Health { get; init; } = ExitHealthSnapshot.Empty;

    /// <summary>Side-table used by load-balance route policies. Null makes such a rule fail closed.</summary>
    public ExitStickyState? Sticky { get; init; }

    /// <summary>Caller-defined flow affinity key, for example a session or connection-group identifier.</summary>
    public string? StickyKey { get; init; }

    /// <summary>Caller-supplied evaluation time. No clock is read by the evaluator.</summary>
    public DateTimeOffset? EvaluationTime { get; init; }

    /// <summary>
    /// When both EvaluationTime and MaxObservationAge are supplied, candidate observations without a timestamp or
    /// outside the age window are downgraded to Unknown for selection. Manual selection still requires confirmation.
    /// </summary>
    public TimeSpan? MaxObservationAge { get; init; }

    /// <summary>
    /// Explicit acknowledgement that the host displayed the unhealthy/unknown manual-node warning to the user.
    /// Without it, Manual selecting a non-Healthy node fails closed with ManualConfirmationRequired.
    /// </summary>
    public bool ManualUnhealthyConfirmed { get; init; }
}

public sealed record PolicyDecision
{
    public required PolicyDecisionKind Kind { get; init; }
    public PolicyDecisionBasis Basis { get; init; } = PolicyDecisionBasis.Rule;
    public PolicyProtectionKind Protection { get; init; } = PolicyProtectionKind.None;
    public required PolicyMode Mode { get; init; }
    public string SnapshotId { get; init; } = string.Empty;
    public string SnapshotFingerprint { get; init; } = string.Empty;
    public string? MatchedRuleId { get; init; }
    public int? MatchedRuleIndex { get; init; }
    public PolicyActionDefinition? Action { get; init; }
    public ExitSelection? Exit { get; init; }
    public PolicyFailure? Failure { get; init; }
    public ImmutableArray<RuleTrace> Trace { get; init; } = [];
    public ImmutableArray<PolicyWarning> Warnings { get; init; } = [];

    public bool IsFailClosed => Kind == PolicyDecisionKind.FailClosed;
    public bool PermitsDirectEgress => Kind == PolicyDecisionKind.Direct;
    public bool UsesPolicyExit => Kind == PolicyDecisionKind.Route && Exit is { Status: ExitSelectionStatus.Selected };
}
