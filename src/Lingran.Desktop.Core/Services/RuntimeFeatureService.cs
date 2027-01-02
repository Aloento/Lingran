using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.Services;

/// <summary>Live DNS engine status reported by the runtime for the current connection.</summary>
public sealed record RuntimeDnsStatus(
    string Mode,
    string State,
    bool InterceptActive,
    bool FakeIpEnabled,
    bool FakeIpActive,
    int FakeIpLeaseCount,
    string? Message);

/// <summary>Rule-set store, active bundle and update schedule status reported by the runtime.</summary>
public sealed record RuntimeRuleSetStatus(
    bool StoreConfigured,
    string? ActiveBundleId,
    long? BundleVersion,
    int SetCount,
    DateTimeOffset? UpdatedAtUtc,
    DateTimeOffset? ActivatedAtUtc,
    DateTimeOffset? LastCheckedAtUtc,
    DateTimeOffset? NextCheckAtUtc,
    string? LastErrorCode,
    string? LastErrorMessage,
    string HotSwitchState,
    string? PolicyFingerprint,
    long Generation);

/// <summary>One real policy evaluation recorded by the runtime for a TUN or local-entry flow.</summary>
public sealed record RuntimePolicyHit(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string? RuleId,
    string? RuleSet,
    string? Domain,
    string? DestinationAddress,
    int? DestinationPort,
    string Protocol,
    string Action,
    string? Pool,
    string? Reason,
    string Source);

/// <summary>
/// Optional runtime capability port for rule-set store, update schedule and policy hit data.
/// Runtimes that do not implement it are presented as unavailable without inventing data.
/// </summary>
public interface IRuntimeFeatureService
{
    /// <summary>Live DNS status for the connection, or null when no connection is active or DNS status is not reported.</summary>
    RuntimeDnsStatus? CurrentDns { get; }

    /// <summary>Rule-set store and update status, or null when the runtime has no status to report.</summary>
    RuntimeRuleSetStatus? CurrentRuleSets { get; }

    /// <summary>Recent policy hits in ascending sequence order.</summary>
    IReadOnlyList<RuntimePolicyHit> CurrentHits { get; }

    /// <summary>Reads the latest rule-set status snapshot once.</summary>
    Task<RuntimeRuleSetStatus> GetRuleSetStatusAsync(CancellationToken cancellationToken = default);

    /// <summary>Triggers one immediate rule-set check/update and hot switch on the runtime.</summary>
    Task<DesktopRuntimeOperationResult> RefreshRuleSetsAsync(CancellationToken cancellationToken = default);
}
