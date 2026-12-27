namespace TsubasaSharp.V1.Diagnostics;

/// <summary>The traffic class seen at an egress enforcement point.</summary>
public enum TrafficCategory
{
    Unknown = 0,
    General = 1,
    Dns = 2,
    Ipv6 = 3,
    WebRtc = 4,
    Stun = 5,
    ProtectedLocal = 6,
}

/// <summary>Where a packet or connection is about to leave the device.</summary>
public enum EgressPath
{
    Unknown = 0,
    Tunnel = 1,
    Direct = 2,
    ProtectedLocalBypass = 3,
}

/// <summary>User consent for the one explicit exception: direct keep-internet with an ongoing warning.</summary>
public sealed record DirectKeepInternetConsent(
    bool UserEnabled,
    bool WarningAcknowledged,
    bool WarningContinuouslyActive)
{
    public bool IsEffective => UserEnabled && WarningAcknowledged && WarningContinuouslyActive;
}

public sealed record LeakPreventionRequest
{
    public TrafficCategory Category { get; init; }
    public EgressPath Path { get; init; }
    public bool PolicySnapshotVerified { get; init; }
    public bool HasUnsupportedRuleFacts { get; init; }
    public DirectKeepInternetConsent? DirectKeepInternet { get; init; }
}

public enum LeakDecisionKind
{
    Blocked = 0,
    AllowedTunnel = 1,
    AllowedProtectedLocalBypass = 2,
    AllowedDirectKeepInternet = 3,
}

/// <summary>A pure allow/block decision with a bilingual reason key and optional warning/log keys.</summary>
public sealed record LeakPreventionDecision
{
    public required LeakDecisionKind Kind { get; init; }
    public required string ReasonKey { get; init; }
    public bool Allowed => Kind != LeakDecisionKind.Blocked;
    public bool IsFailClosed => Kind == LeakDecisionKind.Blocked;
    public bool RequiresOngoingWarning { get; init; }
    public string? LogKey { get; init; }
    public TrafficCategory Category { get; init; }
    public EgressPath Path { get; init; }
}

/// <summary>
/// A deterministic, fail-closed decision function for already-classified egress. This module is NOT a kernel
/// or OS enforcement point: it opens no sockets, changes no routes or firewall rules and does not verify the
/// policy snapshot. The platform egress adapter seam must call <see cref="Evaluate"/> before every egress
/// (including DNS, IPv6, WebRTC/STUN, fallback and direct paths) and must block when it cannot obtain or apply
/// an allow decision. <see cref="IsKernelEnforcement"/> is intentionally false.
/// </summary>
public static class StrictLeakPreventionPolicy
{
    public const bool IsKernelEnforcement = false;

    /// <summary>Name of the boundary where an OS-specific adapter must implement enforcement.</summary>
    public const string EnforcementSeam = "platform-egress-adapter";

    public static LeakPreventionDecision Evaluate(LeakPreventionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var category = request.Category;
        var path = request.Path;
        if (!Enum.IsDefined(category) || !Enum.IsDefined(path)
            || category == TrafficCategory.Unknown || path == EgressPath.Unknown)
        {
            return Blocked(request, "leak.block.unknown-input");
        }

        if (category == TrafficCategory.ProtectedLocal)
        {
            return path == EgressPath.ProtectedLocalBypass
                ? Allowed(request, LeakDecisionKind.AllowedProtectedLocalBypass, "leak.allow.protected-local")
                : Blocked(request, "leak.block.protected-local-mismatch");
        }

        if (path == EgressPath.ProtectedLocalBypass)
        {
            return Blocked(request, "leak.block.local-bypass-not-protected");
        }

        if (path == EgressPath.Tunnel)
        {
            if (!request.PolicySnapshotVerified || request.HasUnsupportedRuleFacts)
            {
                return Blocked(request, "leak.block.policy-unverified");
            }

            return Allowed(request, LeakDecisionKind.AllowedTunnel, "leak.allow.tunnel");
        }

        if (path == EgressPath.Direct)
        {
            if (category != TrafficCategory.General)
            {
                return Blocked(request, "leak.block.strict-category");
            }

            var consent = request.DirectKeepInternet;
            if (consent is null || !consent.UserEnabled)
            {
                return Blocked(request, "leak.block.direct-not-allowed");
            }

            if (!consent.WarningAcknowledged || !consent.WarningContinuouslyActive)
            {
                return Blocked(request, "leak.block.consent-incomplete");
            }

            return new LeakPreventionDecision
            {
                Kind = LeakDecisionKind.AllowedDirectKeepInternet,
                ReasonKey = "leak.allow.direct-keep-internet",
                RequiresOngoingWarning = true,
                LogKey = "leak.log.direct-keep-internet",
                Category = category,
                Path = path,
            };
        }

        return Blocked(request, "leak.block.unknown-input");
    }

    private static LeakPreventionDecision Blocked(LeakPreventionRequest request, string reasonKey)
    {
        return new LeakPreventionDecision
        {
            Kind = LeakDecisionKind.Blocked,
            ReasonKey = reasonKey,
            Category = request.Category,
            Path = request.Path,
        };
    }

    private static LeakPreventionDecision Allowed(LeakPreventionRequest request, LeakDecisionKind kind, string reasonKey)
    {
        return new LeakPreventionDecision
        {
            Kind = kind,
            ReasonKey = reasonKey,
            Category = request.Category,
            Path = request.Path,
        };
    }
}
