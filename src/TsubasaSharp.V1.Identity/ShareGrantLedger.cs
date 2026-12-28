namespace TsubasaSharp.V1.Identity;

/// <summary>
/// In-process share authorization gate. It tracks signed grants, permanent revocations, successful authorization
/// count, reserved bytes and consumed request identifiers. Checks and the quota reservation are performed under
/// one lock, so concurrent attempts cannot both consume the last use or reserve beyond the byte budget. A
/// request identifier that was used by a successful authorization is rejected as replayed on that grant.
/// </summary>
/// <remarks>
/// <para>Trust boundary: the caller must supply a fresh <see cref="MembershipState"/> derived from signature-verified
/// membership records and an <c>authenticatedMember</c> identifier taken from an authenticated transport or operator
/// context. This type cannot authenticate a channel and never accepts an identity from an untrusted request field.
/// The host, not this library, resolves a <see cref="ShareResourceId"/> to storage and enforces data access.</para>
/// <para>The ledger is memory-only: counters, revocations and the replay set end with the instance. A host requiring
/// durable enforcement across restarts must journal and restore them and scope request identifiers accordingly.
/// Quota accounting reserves the requested byte count at authorization time; it is a control-layer budget, not
/// bandwidth metering or a data-plane rate limit. Revocations already accepted remain permanent.</para>
/// </remarks>
public sealed class ShareGrantLedger
{
    private readonly object _sync = new();
    private readonly Dictionary<RecordId, GrantEntry> _entries = [];
    private readonly TimeProvider _timeProvider;

    /// <summary>Creates an empty ledger.</summary>
    /// <param name="timeProvider">Clock used for validity checks; defaults to the system clock.</param>
    public ShareGrantLedger(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Verifies and registers a signed grant, after checking the grantor and grantee against the supplied membership state.</summary>
    /// <param name="grant">The signed grant.</param>
    /// <param name="membership">A fresh membership state for the grant's membership.</param>
    public ShareGrantRegistrationStatus Register(ShareGrant grant, MembershipState membership)
    {
        ArgumentNullException.ThrowIfNull(grant);
        ArgumentNullException.ThrowIfNull(membership);
        if (!grant.VerifySignature())
        {
            return ShareGrantRegistrationStatus.InvalidSignature;
        }

        if (grant.MembershipId != membership.MembershipId)
        {
            return ShareGrantRegistrationStatus.MembershipMismatch;
        }

        lock (_sync)
        {
            if (_entries.TryGetValue(grant.Id, out GrantEntry? existing))
            {
                return existing.Grant.Encode().AsSpan().SequenceEqual(grant.Encode())
                    ? ShareGrantRegistrationStatus.AlreadyRegistered
                    : ShareGrantRegistrationStatus.Conflict;
            }

            if (!HasManagerAuthority(membership, grant.GrantorId, grant.GrantorKey))
            {
                return ShareGrantRegistrationStatus.GrantorNotAuthorized;
            }

            if (!membership.HasPermission(grant.GranteeId, MembershipPermissions.UseSharedResources))
            {
                return ShareGrantRegistrationStatus.GranteeNotAuthorized;
            }

            if (_timeProvider.GetUtcNow() >= grant.ExpiresAt)
            {
                return ShareGrantRegistrationStatus.Expired;
            }

            _entries.Add(grant.Id, new GrantEntry(grant));
            return ShareGrantRegistrationStatus.Registered;
        }
    }

    /// <summary>Verifies and permanently revokes a registered grant. The first accepted revocation is retained.</summary>
    /// <param name="revocation">The signed revocation.</param>
    /// <param name="membership">A fresh membership state for the grant's membership.</param>
    public ShareGrantRevocationStatus Revoke(ShareGrantRevocation revocation, MembershipState membership)
    {
        ArgumentNullException.ThrowIfNull(revocation);
        ArgumentNullException.ThrowIfNull(membership);
        if (!revocation.VerifySignature())
        {
            return ShareGrantRevocationStatus.InvalidSignature;
        }

        if (revocation.MembershipId != membership.MembershipId)
        {
            return ShareGrantRevocationStatus.MembershipMismatch;
        }

        lock (_sync)
        {
            if (!_entries.TryGetValue(revocation.GrantId, out GrantEntry? entry))
            {
                return ShareGrantRevocationStatus.GrantNotFound;
            }

            if (entry.Revocation is not null)
            {
                return ShareGrantRevocationStatus.AlreadyRevoked;
            }

            if (!HasManagerAuthority(membership, revocation.IssuerId, revocation.IssuerKey))
            {
                return ShareGrantRevocationStatus.RevokerNotAuthorized;
            }

            entry.Revocation = revocation;
            return ShareGrantRevocationStatus.Revoked;
        }
    }

    /// <summary>
    /// Atomically validates a request, enforce membership authority, replay detection and quota, then reserves
    /// one authorization and <see cref="ShareAccessRequest.RequestedBytes"/> bytes if allowed. Rejected attempts
    /// and replayed requests do not consume quota.
    /// </summary>
    /// <param name="request">The request to authorize.</param>
    /// <param name="authenticatedMember">The caller identity established by the host's authenticated context; never a self-asserted field.</param>
    /// <param name="membership">A fresh membership state.</param>
    public ShareAuthorizationResult Authorize(ShareAccessRequest request, IdentityId authenticatedMember, MembershipState membership)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(membership);
        lock (_sync)
        {
            GrantEntry? entry = null;
            if (!request.GrantId.IsEmpty && _entries.TryGetValue(request.GrantId, out GrantEntry? found))
            {
                entry = found;
            }

            if (request.GrantId.IsEmpty || request.RequestId.IsEmpty || request.RequestedBytes < 0
                || !IsDefinedNonEmpty(request.Permissions))
            {
                return Result(entry, ShareAuthorizationStatus.InvalidRequest);
            }

            if (entry is null)
            {
                return Result(null, ShareAuthorizationStatus.GrantNotFound);
            }

            ShareGrant grant = entry.Grant;
            if (grant.MembershipId != membership.MembershipId)
            {
                return Result(entry, ShareAuthorizationStatus.MembershipMismatch);
            }

            if (authenticatedMember != grant.GranteeId
                || !membership.HasPermission(authenticatedMember, MembershipPermissions.UseSharedResources))
            {
                return Result(entry, ShareAuthorizationStatus.GranteeNotAuthorized);
            }

            if (!HasManagerAuthority(membership, grant.GrantorId, grant.GrantorKey))
            {
                return Result(entry, ShareAuthorizationStatus.GrantorNotAuthorized);
            }

            if (entry.Revocation is not null)
            {
                return Result(entry, ShareAuthorizationStatus.Revoked);
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            if (now < grant.IssuedAt)
            {
                return Result(entry, ShareAuthorizationStatus.NotYetValid);
            }

            if (now >= grant.ExpiresAt)
            {
                return Result(entry, ShareAuthorizationStatus.Expired);
            }

            if ((request.Permissions & ~grant.Permissions) != 0)
            {
                return Result(entry, ShareAuthorizationStatus.PermissionDenied);
            }

            if (entry.UsedRequests.Contains(request.RequestId))
            {
                return Result(entry, ShareAuthorizationStatus.Replayed);
            }

            if (entry.AuthorizationsUsed >= grant.Quota.MaxAuthorizations
                || request.RequestedBytes > grant.Quota.MaxBytes - entry.BytesUsed)
            {
                return Result(entry, ShareAuthorizationStatus.QuotaExhausted);
            }

            entry.AuthorizationsUsed++;
            entry.BytesUsed += request.RequestedBytes;
            entry.UsedRequests.Add(request.RequestId);
            return Result(entry, ShareAuthorizationStatus.Allowed);
        }
    }

    private static bool HasManagerAuthority(MembershipState membership, IdentityId memberId, IdentityPublicKey key)
    {
        MembershipMember? member = membership.FindMember(memberId);
        return member is not null
            && member.IsActive
            && member.PublicKey == key
            && member.HasPermission(MembershipPermissions.ManageShares);
    }

    private static bool IsDefinedNonEmpty(SharePermissions permissions)
        => permissions != SharePermissions.None && (permissions & ~(SharePermissions.Read | SharePermissions.Write)) == 0;

    private static ShareAuthorizationResult Result(GrantEntry? entry, ShareAuthorizationStatus status)
    {
        if (entry is null)
        {
            return new ShareAuthorizationResult(status, 0, 0);
        }

        long remainingAuthorizations = Math.Max(0, entry.Grant.Quota.MaxAuthorizations - entry.AuthorizationsUsed);
        long remainingBytes = Math.Max(0, entry.Grant.Quota.MaxBytes - entry.BytesUsed);
        return new ShareAuthorizationResult(status, remainingAuthorizations, remainingBytes);
    }

    private sealed class GrantEntry(ShareGrant grant)
    {
        public ShareGrant Grant { get; } = grant;

        public ShareGrantRevocation? Revocation { get; set; }

        public long AuthorizationsUsed { get; set; }

        public long BytesUsed { get; set; }

        public HashSet<ShareRequestId> UsedRequests { get; } = [];
    }
}
