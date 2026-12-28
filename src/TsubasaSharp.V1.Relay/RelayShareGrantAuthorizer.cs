using TsubasaSharp.V1.Identity;

namespace TsubasaSharp.V1.Relay;

/// <summary>
/// One local route's ShareGrant binding. The grant identifier is configured by the operator, not
/// selected by an inbound request. RequestedBytes is reserved once per admitted flow against the
/// grant's control-layer budget; it is not a data-plane byte meter.
/// </summary>
public sealed class RelayShareGrantBinding
{
    /// <summary>Validates and stores one explicit route-to-grant binding.</summary>
    public RelayShareGrantBinding(
        RelayRouteId routeId,
        RecordId grantId,
        SharePermissions permissions,
        long requestedBytes)
    {
        if (routeId.IsEmpty)
        {
            throw new ArgumentException("The route identifier must be non-empty.", nameof(routeId));
        }

        if (grantId.IsEmpty)
        {
            throw new ArgumentException("The grant identifier must be non-empty.", nameof(grantId));
        }

        if (permissions == SharePermissions.None || (permissions & ~(SharePermissions.Read | SharePermissions.Write)) != 0)
        {
            throw new ArgumentException("The requested share permissions must be a non-empty subset of Read and Write.", nameof(permissions));
        }

        if (requestedBytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(requestedBytes), "The byte reservation must not be negative.");
        }

        RouteId = routeId;
        GrantId = grantId;
        Permissions = permissions;
        RequestedBytes = requestedBytes;
    }

    /// <summary>The explicit local route this binding applies to.</summary>
    public RelayRouteId RouteId { get; }

    /// <summary>The signed ShareGrant identifier configured for this route.</summary>
    public RecordId GrantId { get; }

    /// <summary>The exact permissions requested from the ShareGrantLedger for each admission.</summary>
    public SharePermissions Permissions { get; }

    /// <summary>The control-layer quota reservation per authorized flow.</summary>
    public long RequestedBytes { get; }
}

/// <summary>
/// Reuses TsubasaSharp.V1.Identity's ShareGrantLedger for per-hop relay authorization. The host
/// supplies the authenticated principal and a freshly reduced membership state; the ledger checks
/// manager authority, grantee permission, expiry, revocation, request replay and quota atomically.
/// A missing binding, missing membership state, exception, or any ledger status other than Allowed
/// denies the request. There is no fallback policy.
/// </summary>
public sealed class RelayShareGrantAuthorizer : IRelayHopAuthorizer
{
    private readonly ShareGrantLedger _ledger;
    private readonly Dictionary<RelayRouteId, RelayShareGrantBinding> _bindings;
    private readonly Func<MembershipState?> _membershipState;

    /// <summary>
    /// Creates an authorizer. <paramref name="membershipState"/> must return a freshly reduced,
    /// signature-verified state for the authenticated principal's membership on every call; returning
    /// a stale snapshot defeats revocation checks. It may return null when no trusted state is available.
    /// </summary>
    public RelayShareGrantAuthorizer(
        ShareGrantLedger ledger,
        IEnumerable<RelayShareGrantBinding> bindings,
        Func<MembershipState?> membershipState)
    {
        ArgumentNullException.ThrowIfNull(ledger);
        ArgumentNullException.ThrowIfNull(bindings);
        ArgumentNullException.ThrowIfNull(membershipState);
        _ledger = ledger;
        _membershipState = membershipState;
        _bindings = new Dictionary<RelayRouteId, RelayShareGrantBinding>();
        foreach (RelayShareGrantBinding binding in bindings)
        {
            if (binding is null)
            {
                throw new ArgumentException("A share grant binding is null.", nameof(bindings));
            }

            if (!_bindings.TryAdd(binding.RouteId, binding))
            {
                throw new ArgumentException("A route has more than one share grant binding.", nameof(bindings));
            }
        }
    }

    /// <inheritdoc />
    public ValueTask<RelayAuthorizationDecision> AuthorizeAsync(
        RelayAuthorizationContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        if (!_bindings.TryGetValue(context.Plan.RouteId, out RelayShareGrantBinding? binding))
        {
            return ValueTask.FromResult(RelayAuthorizationDecision.Deny(
                "No share grant is bound to the configured route."));
        }

        MembershipState? membership;
        try
        {
            membership = _membershipState();
        }
        catch (Exception exception)
        {
            return ValueTask.FromResult(RelayAuthorizationDecision.Deny(
                $"Trusted membership state could not be obtained: {exception.Message}"));
        }

        if (membership is null)
        {
            return ValueTask.FromResult(RelayAuthorizationDecision.Deny("Trusted membership state is unavailable."));
        }

        RelayAuthenticatedPrincipal principal = context.Principal;
        if (principal.IsEmpty || membership.MembershipId != principal.MembershipId)
        {
            return ValueTask.FromResult(RelayAuthorizationDecision.Deny(
                "The authenticated principal does not belong to the supplied membership.",
                ShareAuthorizationStatus.MembershipMismatch));
        }

        var request = new ShareAccessRequest(
            binding.GrantId,
            binding.Permissions,
            binding.RequestedBytes,
            context.Envelope.RequestId);
        ShareAuthorizationResult result = _ledger.Authorize(request, principal.MemberId, membership);
        if (!result.IsAllowed)
        {
            return ValueTask.FromResult(RelayAuthorizationDecision.Deny(
                $"ShareGrant denied the request: {result.Status}.",
                result.Status));
        }

        return ValueTask.FromResult(RelayAuthorizationDecision.Permit());
    }
}
