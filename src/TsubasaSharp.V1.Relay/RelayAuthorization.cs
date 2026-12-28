using TsubasaSharp.V1.Identity;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.Relay;

/// <summary>
/// An identity supplied only by a host-injected authenticator. This value is never populated from
/// RelayEnvelope bytes, route hops, request identifiers, or any other peer-controlled field.
/// </summary>
public readonly record struct RelayAuthenticatedPrincipal(IdentityId MemberId, MembershipId MembershipId)
{
    /// <summary>True when both identity fields are populated.</summary>
    public bool IsEmpty => MemberId.IsEmpty || MembershipId.IsEmpty;
}

/// <summary>The transport-authentication input available to an injected peer authenticator.</summary>
public sealed record RelayAuthenticationContext(RelayNodeId LocalNodeId, Ts1Session Session, Ts1Flow Flow);

/// <summary>The result of host transport authentication for one accepted inbound flow.</summary>
public sealed class RelayPeerAuthenticationResult
{
    private RelayPeerAuthenticationResult(RelayAuthenticatedPrincipal? principal, string? failureReason)
    {
        Principal = principal;
        FailureReason = failureReason;
    }

    /// <summary>True only when this result names a populated principal.</summary>
    public bool IsAuthenticated => Principal is { IsEmpty: false };

    /// <summary>The host-verified principal, or null when the flow is not authenticated.</summary>
    public RelayAuthenticatedPrincipal? Principal { get; }

    /// <summary>Optional diagnostic text; never used as proof of authentication.</summary>
    public string? FailureReason { get; }

    /// <summary>Accepts a host-verified authenticated principal.</summary>
    public static RelayPeerAuthenticationResult Authenticated(RelayAuthenticatedPrincipal principal)
    {
        if (principal.IsEmpty)
        {
            throw new ArgumentException("The authenticated principal must have both identifiers.", nameof(principal));
        }

        return new RelayPeerAuthenticationResult(principal, null);
    }

    /// <summary>Rejects authentication. Absence of a positive result is also treated as rejection.</summary>
    public static RelayPeerAuthenticationResult Rejected(string? reason = null) => new(null, reason);
}

/// <summary>
/// Host-supplied transport authentication. Implementations must derive the principal from trusted
/// session/carrier evidence, never from application payload or metadata. An exception is a rejection.
/// </summary>
public interface IRelayPeerAuthenticator
{
    /// <summary>Authenticates the accepted flow context or returns a rejection.</summary>
    ValueTask<RelayPeerAuthenticationResult> AuthenticateAsync(
        RelayAuthenticationContext context,
        CancellationToken cancellationToken);
}

/// <summary>Inputs to the local hop's authorization decision after envelope and topology validation.</summary>
public sealed record RelayAuthorizationContext(
    RelayNodeId LocalNodeId,
    RelayRoutePlan Plan,
    RelayEnvelope Envelope,
    RelayAuthenticatedPrincipal Principal);

/// <summary>A fail-closed per-hop authorization decision.</summary>
public sealed class RelayAuthorizationDecision
{
    private RelayAuthorizationDecision(bool isAllowed, string? reason, ShareAuthorizationStatus? shareStatus)
    {
        IsAllowed = isAllowed;
        Reason = reason;
        ShareStatus = shareStatus;
    }

    /// <summary>True only when this local hop explicitly permits the request.</summary>
    public bool IsAllowed { get; }

    /// <summary>Optional non-authoritative diagnostic text.</summary>
    public string? Reason { get; }

    /// <summary>Set by the ShareGrant adapter; null for custom authorizers.</summary>
    public ShareAuthorizationStatus? ShareStatus { get; }

    /// <summary>Permits the request.</summary>
    public static RelayAuthorizationDecision Permit() => new(true, null, null);

    /// <summary>Denies the request; no activity is permitted on a denied route.</summary>
    public static RelayAuthorizationDecision Deny(string? reason = null, ShareAuthorizationStatus? shareStatus = null)
        => new(false, reason, shareStatus);
}

/// <summary>
/// Host-supplied per-hop authorization. Implementations must consult their own trusted policy and
/// return a positive decision only when the authenticated principal is allowed to use this route.
/// Exceptions and absent decisions are failures and are never treated as permission.
/// </summary>
public interface IRelayHopAuthorizer
{
    /// <summary>Decides whether one authenticated request may proceed at this hop.</summary>
    ValueTask<RelayAuthorizationDecision> AuthorizeAsync(
        RelayAuthorizationContext context,
        CancellationToken cancellationToken);
}
