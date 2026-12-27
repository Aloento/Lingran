using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

/// <summary>
/// Issues, lists, revokes and redeems opaque membership invitations. Tokens contain 256 random bits and
/// are rendered as 43-character unpadded base64url text; the store persists only their SHA-256 digest.
/// Expiry is exclusive, uses are capped, and revocation is permanent. Issuance and redemption consult a
/// caller-supplied <see cref="MembershipState"/> and therefore must be given a fresh snapshot. Redemption
/// only consumes the token: turning it into a signed Add membership record (and binding the invitee key) is
/// an integration step left to the caller. This library defines no account, registration, login or share URI.
/// </summary>
public sealed class InvitationService
{
    /// <summary>The number of random bytes in an invitation token.</summary>
    public const int TokenByteLength = 32;

    /// <summary>The default and safest number of permitted redemptions.</summary>
    public const int DefaultMaxUses = 1;

    /// <summary>The largest maximum-use count accepted on an invitation.</summary>
    public const int MaximumUses = 32;

    /// <summary>The longest lifetime accepted at issue time: 24 hours from the issue instant.</summary>
    public static readonly TimeSpan MaximumLifetime = TimeSpan.FromHours(24);

    private readonly IInvitationStore _store;
    private readonly TimeProvider _timeProvider;

    /// <summary>Creates a service over a store and a time source.</summary>
    /// <param name="store">The invitation persistence boundary.</param>
    /// <param name="timeProvider">The clock; defaults to the system clock.</param>
    public InvitationService(IInvitationStore store, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Issues a new invitation and returns its public record plus the one-time token wrapper.</summary>
    /// <param name="request">Identifiers, permissions, expiry and use limit.</param>
    /// <param name="membership">A fresh membership state; the issuer must be an active manager with ManageInvitations and all requested permissions.</param>
    /// <param name="cancellationToken">Cancellation for storage access.</param>
    /// <exception cref="IdentityValidationException">The membership, issuer or permission request is not authorized.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The expiry is not in the future, exceeds 24 hours, or MaxUses is outside 1..32.</exception>
    /// <exception cref="ArgumentException">The expiry is not expressed with a zero UTC offset.</exception>
    public async ValueTask<IssuedInvitation> IssueAsync(
        InvitationIssueRequest request,
        MembershipState membership,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(membership);
        if (request.MembershipId != membership.MembershipId)
        {
            throw new IdentityValidationException("The invitation request is for a different membership than the supplied state.");
        }

        MembershipMember? issuer = membership.FindMember(request.IssuerId);
        if (issuer is null || !issuer.IsActive || !issuer.HasPermission(MembershipPermissions.ManageInvitations))
        {
            throw new IdentityValidationException("Only an active member with ManageInvitations may issue invitations.");
        }

        MembershipPermissions permissions = MembershipPermissionRules.RequireDefined(request.Permissions);
        if (permissions == MembershipPermissions.None)
        {
            throw new IdentityValidationException("An invitation must grant at least one membership permission.");
        }

        if ((permissions & ~issuer.Permissions) != 0)
        {
            throw new IdentityValidationException("An invitation may not grant permissions the issuer does not hold.");
        }

        if (request.MaxUses < 1 || request.MaxUses > MaximumUses)
        {
            throw new ArgumentOutOfRangeException(nameof(request), "MaxUses must be between 1 and 32.");
        }

        if (request.ExpiresAt.Offset != TimeSpan.Zero)
        {
            throw new ArgumentException("Invitation expiry must be expressed in UTC with a zero offset.", nameof(request));
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        if (request.ExpiresAt <= now)
        {
            throw new ArgumentOutOfRangeException(nameof(request), "Invitation expiry must be in the future.");
        }

        if (request.ExpiresAt > now.Add(MaximumLifetime))
        {
            throw new ArgumentOutOfRangeException(nameof(request), "Invitation lifetime may not exceed 24 hours.");
        }

        byte[] tokenBytes = new byte[TokenByteLength];
        try
        {
            for (int attempt = 0; attempt < 8; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                RandomNumberGenerator.Fill(tokenBytes);
                string token = InvitationTokenCodec.Encode(tokenBytes);
                InvitationTokenDigest digest = InvitationTokenCodec.Digest(token);
                var record = new InvitationRecord(InvitationId.New(), digest, request.MembershipId, request.IssuerId, permissions,
                    now, request.ExpiresAt, request.MaxUses, uses: 0, revokedAt: null);
                if (await _store.TryAddAsync(record, cancellationToken).ConfigureAwait(false))
                {
                    return new IssuedInvitation(record, tokenBytes);
                }
            }

            throw new InvalidOperationException("Could not allocate an invitation identifier and token digest without a collision.");
        }
        catch
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
            throw;
        }
    }

    /// <summary>
    /// Validates a token against a fresh membership snapshot, rechecks the issuer current authority and asks
    /// the store to consume one use atomically. Success returns the updated record; without a fresh state a
    /// revoked or demoted issuer could be accepted.
    /// </summary>
    /// <param name="token">The opaque token presented by the invitee.</param>
    /// <param name="membership">A fresh membership state for the intended membership.</param>
    /// <param name="cancellationToken">Cancellation for storage access.</param>
    public async ValueTask<InvitationConsumption> RedeemAsync(
        string? token,
        MembershipState membership,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(membership);
        if (!InvitationTokenCodec.TryDecode(token, out byte[] tokenBytes))
        {
            return new InvitationConsumption(InvitationRedemptionStatus.MalformedToken, null);
        }

        try
        {
            InvitationTokenDigest digest = InvitationTokenCodec.Digest(token!);
            InvitationRecord? record = await _store.FindByTokenDigestAsync(digest, cancellationToken).ConfigureAwait(false);
            if (record is null || record.MembershipId != membership.MembershipId)
            {
                return new InvitationConsumption(InvitationRedemptionStatus.NotFound, null);
            }

            MembershipMember? issuer = membership.FindMember(record.IssuerId);
            if (issuer is null || !issuer.IsActive
                || !issuer.HasPermission(MembershipPermissions.ManageInvitations)
                || (record.Permissions & ~issuer.Permissions) != 0)
            {
                return new InvitationConsumption(InvitationRedemptionStatus.IssuerNotAuthorized, record);
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            return await _store.TryConsumeAsync(digest, now, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }
    }

    /// <summary>Revokes an invitation on behalf of an active member with ManageInvitations. Repeated revocation keeps the first time.</summary>
    /// <param name="id">The invitation identifier.</param>
    /// <param name="callerId">The identity of the authenticated caller; this is not a self-asserted wire field.</param>
    /// <param name="membership">A fresh membership state.</param>
    /// <param name="cancellationToken">Cancellation for storage access.</param>
    /// <returns>The updated record, or null when the invitation does not exist.</returns>
    /// <exception cref="UnauthorizedAccessException">The caller is not an active manager with ManageInvitations.</exception>
    /// <exception cref="IdentityValidationException">The invitation belongs to a different membership.</exception>
    public async ValueTask<InvitationRecord?> RevokeAsync(
        InvitationId id,
        IdentityId callerId,
        MembershipState membership,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(membership);
        if (id.IsEmpty)
        {
            throw new ArgumentException("An invitation identifier is required.", nameof(id));
        }

        InvitationRecord? record = await _store.FindAsync(id, cancellationToken).ConfigureAwait(false);
        if (record is null)
        {
            return null;
        }

        if (record.MembershipId != membership.MembershipId)
        {
            throw new IdentityValidationException("The invitation belongs to a different membership.");
        }

        RequireInvitationManager(callerId, membership);
        return await _store.RevokeAsync(id, _timeProvider.GetUtcNow(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Lists invitations for a membership, but only for an active caller with ManageInvitations.</summary>
    /// <param name="membershipId">The membership whose invitations are requested.</param>
    /// <param name="callerId">The identity of the authenticated caller.</param>
    /// <param name="membership">A fresh membership state.</param>
    /// <param name="cancellationToken">Cancellation for storage access.</param>
    /// <exception cref="UnauthorizedAccessException">The caller is not an active manager with ManageInvitations.</exception>
    /// <exception cref="IdentityValidationException">The requested membership differs from the supplied state.</exception>
    public async ValueTask<IReadOnlyList<InvitationRecord>> ListAsync(
        MembershipId membershipId,
        IdentityId callerId,
        MembershipState membership,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(membership);
        if (membershipId != membership.MembershipId)
        {
            throw new IdentityValidationException("The list request is for a different membership than the supplied state.");
        }

        RequireInvitationManager(callerId, membership);
        return await _store.ListAsync(membershipId, cancellationToken).ConfigureAwait(false);
    }

    private static void RequireInvitationManager(IdentityId callerId, MembershipState membership)
    {
        if (!membership.HasPermission(callerId, MembershipPermissions.ManageInvitations))
        {
            throw new UnauthorizedAccessException("Only an active member with ManageInvitations may manage invitations.");
        }
    }
}
