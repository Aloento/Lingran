using TsubasaSharp.Identity;

namespace TsubasaSharp.Relay;

/// <summary>
/// An identity supplied only by a host-injected authenticator. This value is never populated from
/// RelayEnvelope bytes, route hops, request identifiers, or any other peer-controlled field.
/// </summary>
public readonly record struct RelayAuthenticatedPrincipal(IdentityId MemberId, MembershipId MembershipId)
{
    /// <summary>True when both identity fields are populated.</summary>
    public bool IsEmpty => MemberId.IsEmpty || MembershipId.IsEmpty;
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
