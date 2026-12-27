using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

public enum PolicyDiagnosticSeverity
{
    Info = 1,
    Warning = 2,
    Error = 3,
}

public enum PolicyDiagnosticCode
{
    InvalidPolicyId,
    InvalidIdentifier,
    InvalidRuleId,
    TooManyRules,
    TooManyExitPools,
    TooManyRoutePolicies,
    MissingTerminalMatch,
    MatchAllNotLast,
    DuplicateRuleId,
    NullRule,
    NullMatcher,
    NullAction,
    InvalidActionTarget,
    InvalidMode,
    RulesNotAllowedInMode,
    MissingGlobalRoutePolicy,
    GlobalRoutePolicyNotFound,
    DuplicateExitPoolId,
    DuplicateRoutePolicyId,
    EmptyExitPool,
    TooManyCandidatesInPool,
    DuplicateNodeInPool,
    InvalidExitWeight,
    InvalidSmartWeights,
    InvalidSelector,
    ManualExitNodeNotFound,
    MissingRoutePolicyReference,
    UnknownRoutePolicy,
    UnknownExitPool,
    EmptyCompositeMatcher,
    NullMatcherOperand,
    MatcherDepthExceeded,
    MatcherNodeLimitExceeded,
    UnsupportedMatcher,
    InvalidDomainPattern,
    InvalidDomainKeyword,
    InvalidRegexPattern,
    RegexPatternTooLong,
    InvalidCidrPrefix,
    InvalidPortRange,
    InvalidEnumValue,
    InvalidPatternValue,
    RuleSetReferenceEmpty,
    RuleSetNotFound,
    RuleSetVersionMismatch,
    RuleSetUnavailable,
    RuleSetUnsupported,
    RuleSetInvalidResolution,
    RuleSetCatalogError,
    ExplicitDirectModeActive,
   ManualSelectorMaySelectUnhealthy,
    NullDocument,
    NullExitPool,
    NullRoutePolicy,
    NullExitCandidate,
    NullSelector,
    UnexpectedGlobalRoutePolicy,
    InvalidProtectionPrefix,
}

public sealed record PolicyDiagnostic(
    PolicyDiagnosticSeverity Severity,
    PolicyDiagnosticCode Code,
    string Message,
    string? RuleId = null,
    string? RuleSetId = null,
    string? RoutePolicyId = null,
    string? MatcherPath = null);

internal sealed class DiagnosticBag
{
    private readonly List<PolicyDiagnostic> _items = [];

    public bool HasErrors { get; private set; }

    public void Error(PolicyDiagnosticCode code, string message, string? ruleId = null, string? ruleSetId = null, string? routePolicyId = null, string? matcherPath = null)
    {
        HasErrors = true;
        _items.Add(new PolicyDiagnostic(PolicyDiagnosticSeverity.Error, code, message, ruleId, ruleSetId, routePolicyId, matcherPath));
    }

    public void Warning(PolicyDiagnosticCode code, string message, string? ruleId = null, string? routePolicyId = null)
    {
        _items.Add(new PolicyDiagnostic(PolicyDiagnosticSeverity.Warning, code, message, ruleId, null, routePolicyId));
    }

    public void Info(PolicyDiagnosticCode code, string message, string? ruleId = null, string? routePolicyId = null)
    {
        _items.Add(new PolicyDiagnostic(PolicyDiagnosticSeverity.Info, code, message, ruleId, null, routePolicyId));
    }

    public ImmutableArray<PolicyDiagnostic> ToImmutable() => [.. _items];
}
