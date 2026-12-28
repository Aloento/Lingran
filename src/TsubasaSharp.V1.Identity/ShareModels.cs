using System.Security.Cryptography;

namespace TsubasaSharp.V1.Identity;

/// <summary>Permission bits of a share grant. These are control-layer permissions, not transport access.</summary>
[Flags]
public enum SharePermissions : uint
{
    /// <summary>No permission.</summary>
    None = 0,

    /// <summary>May read the shared resource.</summary>
    Read = 1 << 0,

    /// <summary>May write the shared resource.</summary>
    Write = 1 << 1,
}

/// <summary>A signed grant's control-layer budget: the maximum number of successful authorizations and total requested bytes.</summary>
public readonly record struct ShareQuota
{
    /// <summary>Creates a quota. Both values must be non-negative; the ledger enforces that when accepting a grant.</summary>
    /// <param name="maxAuthorizations">Maximum number of successful authorizations over the grant lifetime.</param>
    /// <param name="maxBytes">Maximum total bytes reserved by successful authorizations over the grant lifetime.</param>
    public ShareQuota(long maxAuthorizations, long maxBytes)
    {
        MaxAuthorizations = maxAuthorizations;
        MaxBytes = maxBytes;
    }

    /// <summary>Maximum number of successful authorizations over the grant lifetime.</summary>
    public long MaxAuthorizations { get; }

    /// <summary>Maximum total bytes reserved by successful authorizations over the grant lifetime.</summary>
    public long MaxBytes { get; }
}

/// <summary>
/// A signed, self-contained share grant from an active manager to one member. The grant binds a resource
/// identifier, grantee, permissions, quota and validity window. The identifier is the hash of the canonical
/// body, the signature is P-256 ECDSA/SHA-256 over that body, and no resource URI or transport detail is defined.
/// </summary>
public sealed class ShareGrant
{
    internal const string Domain = "TsubasaSharp.V1.Identity/share-grant/1";
    private const byte FormatVersion = 1;
    private const int MaximumEncodedLength = 4096;

    private readonly byte[] _body;
    private readonly byte[] _signature;

    private ShareGrant(
        MembershipId membershipId,
        ShareResourceId resourceId,
        IdentityId grantorId,
        IdentityPublicKey grantorKey,
        IdentityId granteeId,
        SharePermissions permissions,
        ShareQuota quota,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt,
        byte[] body,
        byte[] signature,
        RecordId id)
    {
        MembershipId = membershipId;
        ResourceId = resourceId;
        GrantorId = grantorId;
        GrantorKey = grantorKey;
        GranteeId = granteeId;
        Permissions = permissions;
        Quota = quota;
        IssuedAt = issuedAt;
        ExpiresAt = expiresAt;
        _body = body;
        _signature = signature;
        Id = id;
        EnsureValid();
    }

    /// <summary>The membership namespace the grant is scoped to.</summary>
    public MembershipId MembershipId { get; }

    /// <summary>The opaque resource identifier chosen by the caller; this library assigns no URI or format to it.</summary>
    public ShareResourceId ResourceId { get; }

    /// <summary>The identity identifier of the issuing manager.</summary>
    public IdentityId GrantorId { get; }

    /// <summary>The issuing manager's public key, embedded so the grant can be verified independently.</summary>
    public IdentityPublicKey GrantorKey { get; }

    /// <summary>The identity identifier of the member allowed to use this grant.</summary>
    public IdentityId GranteeId { get; }

    /// <summary>The permissions granted to the grantee.</summary>
    public SharePermissions Permissions { get; }

    /// <summary>The total authorization and byte budget of the grant.</summary>
    public ShareQuota Quota { get; }

    /// <summary>The UTC instant from which the grant is valid.</summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>The UTC exclusive expiry instant.</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>The content identifier: SHA-256 of the canonical signed body without the signature.</summary>
    public RecordId Id { get; }

    /// <summary>Creates and signs a grant. Times must be UTC, expiry must follow issuance, and quota values must be non-negative.</summary>
    /// <exception cref="IdentityValidationException">A field violates the grant invariants.</exception>
    public static ShareGrant Create(
        IdentityKeyPair grantor,
        MembershipId membershipId,
        ShareResourceId resourceId,
        IdentityId granteeId,
        SharePermissions permissions,
        ShareQuota quota,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt)
    {
        ArgumentNullException.ThrowIfNull(grantor);
        byte[] body = SerializeBody(membershipId, resourceId, grantor.Id, grantor.PublicKey, granteeId, permissions, quota, issuedAt, expiresAt);
        byte[] signature = grantor.Sign(body);
        RecordId id = RecordId.FromBytes(SHA256.HashData(body));
        return new ShareGrant(membershipId, resourceId, grantor.Id, grantor.PublicKey, granteeId, permissions, quota,
            issuedAt, expiresAt, body, signature, id);
    }

    /// <summary>Returns the canonical body followed by the 64-byte signature.</summary>
    public byte[] Encode()
    {
        byte[] encoded = new byte[_body.Length + _signature.Length];
        _body.CopyTo(encoded, 0);
        _signature.CopyTo(encoded, _body.Length);
        return encoded;
    }

    /// <summary>Verifies the embedded P-256 signature over the canonical body.</summary>
    public bool VerifySignature() => GrantorKey.Verify(_body, _signature);

    /// <summary>Decodes and structurally validates a canonical grant. The signature is checked separately by <see cref="VerifySignature"/>.</summary>
    /// <exception cref="IdentityFormatException">The input is not a canonical grant.</exception>
    public static ShareGrant Decode(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length < IdentityKeyPair.SignatureLength || encoded.Length > MaximumEncodedLength)
        {
            throw new IdentityFormatException("A share grant has an invalid encoded length.");
        }

        ReadOnlySpan<byte> body = encoded[..^IdentityKeyPair.SignatureLength];
        ReadOnlySpan<byte> signature = encoded[^IdentityKeyPair.SignatureLength..];
        try
        {
            var reader = new CanonicalReader(body);
            reader.ReadDomain(Domain);
            if (reader.ReadByte() != FormatVersion)
            {
                throw new IdentityFormatException("The share grant has an unsupported format version.");
            }

            MembershipId membershipId = MembershipId.FromBytes(reader.ReadFixed(MembershipId.ByteLength));
            ShareResourceId resourceId = ShareResourceId.FromBytes(reader.ReadFixed(ShareResourceId.ByteLength));
            IdentityId grantorId = IdentityId.FromBytes(reader.ReadFixed(IdentityId.ByteLength));
            IdentityPublicKey grantorKey = IdentityPublicKey.FromPoint(reader.ReadFixed(IdentityPublicKey.EncodedLength));
            IdentityId granteeId = IdentityId.FromBytes(reader.ReadFixed(IdentityId.ByteLength));
            SharePermissions permissions = (SharePermissions)reader.ReadUInt32();
            var quota = new ShareQuota(reader.ReadInt64(), reader.ReadInt64());
            DateTimeOffset issuedAt = IdentityText.ReadUtcDateTimeOffset(ref reader);
            DateTimeOffset expiresAt = IdentityText.ReadUtcDateTimeOffset(ref reader);
            reader.EnsureEnd();
            byte[] bodyBytes = body.ToArray();
            byte[] signatureBytes = signature.ToArray();
            RecordId id = RecordId.FromBytes(SHA256.HashData(body));
            return new ShareGrant(membershipId, resourceId, grantorId, grantorKey, granteeId, permissions, quota, issuedAt, expiresAt, bodyBytes, signatureBytes, id);
        }
        catch (ArgumentException exception)
        {
            throw new IdentityFormatException("The input is not a valid canonical share grant.", exception);
        }
    }

    private static byte[] SerializeBody(
        MembershipId membershipId,
        ShareResourceId resourceId,
        IdentityId grantorId,
        IdentityPublicKey grantorKey,
        IdentityId granteeId,
        SharePermissions permissions,
        ShareQuota quota,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt)
    {
        var writer = new CanonicalWriter();
        writer.WriteDomain(Domain);
        writer.WriteByte(FormatVersion);
        writer.WriteFixed(membershipId.CopyBytes());
        writer.WriteFixed(resourceId.CopyBytes());
        writer.WriteFixed(grantorId.CopyBytes());
        writer.WriteFixed(grantorKey.AsSpan());
        writer.WriteFixed(granteeId.CopyBytes());
        writer.WriteUInt32((uint)permissions);
        writer.WriteInt64(quota.MaxAuthorizations);
        writer.WriteInt64(quota.MaxBytes);
        writer.WriteInt64(issuedAt.UtcTicks);
        writer.WriteInt64(expiresAt.UtcTicks);
        return writer.ToArray();
    }

    private void EnsureValid()
    {
        if (MembershipId.IsEmpty || ResourceId.IsEmpty || GrantorId.IsEmpty || GranteeId.IsEmpty)
        {
            throw new IdentityValidationException("A share grant requires non-empty membership, resource, grantor and grantee identifiers.");
        }

        if (GrantorKey.IsEmpty || GrantorKey.Id != GrantorId)
        {
            throw new IdentityValidationException("The share grant grantor identifier does not match its public key.");
        }

        if ((Permissions & ~(SharePermissions.Read | SharePermissions.Write)) != 0 || Permissions == SharePermissions.None)
        {
            throw new IdentityValidationException("A share grant must contain a non-empty, defined permission set.");
        }

        if (Quota.MaxAuthorizations < 0 || Quota.MaxBytes < 0)
        {
            throw new IdentityValidationException("Share quota values must be non-negative.");
        }

        if (IssuedAt.Offset != TimeSpan.Zero || ExpiresAt.Offset != TimeSpan.Zero || ExpiresAt <= IssuedAt)
        {
            throw new IdentityValidationException("Share grant timestamps must be UTC and expiry must follow issuance.");
        }
    }
}

/// <summary>A signed permanent revocation of one share grant, issued by an active manager with ManageShares.</summary>
public sealed class ShareGrantRevocation
{
    internal const string Domain = "TsubasaSharp.V1.Identity/share-grant-revocation/1";
    private const byte FormatVersion = 1;
    private const int MaximumEncodedLength = 4096;

    private readonly byte[] _body;
    private readonly byte[] _signature;

    private ShareGrantRevocation(
        MembershipId membershipId,
        RecordId grantId,
        IdentityId issuerId,
        IdentityPublicKey issuerKey,
        DateTimeOffset revokedAt,
        byte[] body,
        byte[] signature,
        RecordId id)
    {
        MembershipId = membershipId;
        GrantId = grantId;
        IssuerId = issuerId;
        IssuerKey = issuerKey;
        RevokedAt = revokedAt;
        _body = body;
        _signature = signature;
        Id = id;
        EnsureValid();
    }

    /// <summary>The membership namespace of the revoked grant.</summary>
    public MembershipId MembershipId { get; }

    /// <summary>The identifier of the share grant being revoked.</summary>
    public RecordId GrantId { get; }

    /// <summary>The identity identifier of the revoking manager.</summary>
    public IdentityId IssuerId { get; }

    /// <summary>The revoking manager's public key.</summary>
    public IdentityPublicKey IssuerKey { get; }

    /// <summary>The UTC instant recorded for the revocation.</summary>
    public DateTimeOffset RevokedAt { get; }

    /// <summary>The content identifier: SHA-256 of the canonical signed body without the signature.</summary>
    public RecordId Id { get; }

    /// <summary>Creates and signs a permanent revocation for a grant identifier.</summary>
    /// <exception cref="IdentityValidationException">A field violates the revocation invariants.</exception>
    public static ShareGrantRevocation Create(
        IdentityKeyPair issuer,
        MembershipId membershipId,
        RecordId grantId,
        DateTimeOffset revokedAt)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        var writer = new CanonicalWriter();
        writer.WriteDomain(Domain);
        writer.WriteByte(FormatVersion);
        writer.WriteFixed(membershipId.CopyBytes());
        writer.WriteFixed(grantId.CopyBytes());
        writer.WriteFixed(issuer.Id.CopyBytes());
        writer.WriteFixed(issuer.PublicKey.AsSpan());
        writer.WriteInt64(revokedAt.UtcTicks);
        byte[] body = writer.ToArray();
        byte[] signature = issuer.Sign(body);
        RecordId id = RecordId.FromBytes(SHA256.HashData(body));
        return new ShareGrantRevocation(membershipId, grantId, issuer.Id, issuer.PublicKey, revokedAt, body, signature, id);
    }

    /// <summary>Returns the canonical body followed by the 64-byte signature.</summary>
    public byte[] Encode()
    {
        byte[] encoded = new byte[_body.Length + _signature.Length];
        _body.CopyTo(encoded, 0);
        _signature.CopyTo(encoded, _body.Length);
        return encoded;
    }

    /// <summary>Verifies the embedded P-256 signature over the canonical body.</summary>
    public bool VerifySignature() => IssuerKey.Verify(_body, _signature);

    /// <summary>Decodes and structurally validates a canonical revocation. The signature is checked separately by <see cref="VerifySignature"/>.</summary>
    /// <exception cref="IdentityFormatException">The input is not a canonical revocation.</exception>
    public static ShareGrantRevocation Decode(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length < IdentityKeyPair.SignatureLength || encoded.Length > MaximumEncodedLength)
        {
            throw new IdentityFormatException("A share grant revocation has an invalid encoded length.");
        }

        ReadOnlySpan<byte> body = encoded[..^IdentityKeyPair.SignatureLength];
        ReadOnlySpan<byte> signature = encoded[^IdentityKeyPair.SignatureLength..];
        try
        {
            var reader = new CanonicalReader(body);
            reader.ReadDomain(Domain);
            if (reader.ReadByte() != FormatVersion)
            {
                throw new IdentityFormatException("The share grant revocation has an unsupported format version.");
            }

            MembershipId membershipId = MembershipId.FromBytes(reader.ReadFixed(MembershipId.ByteLength));
            RecordId grantId = RecordId.FromBytes(reader.ReadFixed(RecordId.ByteLength));
            IdentityId issuerId = IdentityId.FromBytes(reader.ReadFixed(IdentityId.ByteLength));
            IdentityPublicKey issuerKey = IdentityPublicKey.FromPoint(reader.ReadFixed(IdentityPublicKey.EncodedLength));
            DateTimeOffset revokedAt = IdentityText.ReadUtcDateTimeOffset(ref reader);
            reader.EnsureEnd();
            byte[] bodyBytes = body.ToArray();
            byte[] signatureBytes = signature.ToArray();
            RecordId id = RecordId.FromBytes(SHA256.HashData(body));
            return new ShareGrantRevocation(membershipId, grantId, issuerId, issuerKey, revokedAt, bodyBytes, signatureBytes, id);
        }
        catch (ArgumentException exception)
        {
            throw new IdentityFormatException("The input is not a valid canonical share grant revocation.", exception);
        }
    }

    private void EnsureValid()
    {
        if (MembershipId.IsEmpty || GrantId.IsEmpty || IssuerId.IsEmpty)
        {
            throw new IdentityValidationException("A share grant revocation requires non-empty membership, grant and issuer identifiers.");
        }

        if (IssuerKey.IsEmpty || IssuerKey.Id != IssuerId)
        {
            throw new IdentityValidationException("The revocation issuer identifier does not match its public key.");
        }

        if (RevokedAt.Offset != TimeSpan.Zero)
        {
            throw new IdentityValidationException("A revocation timestamp must be expressed in UTC with a zero offset.");
        }
    }
}

/// <summary>The caller's request to exercise a share grant. The ledger validates every field before use.</summary>
public sealed class ShareAccessRequest
{
    /// <summary>Creates a request value. Validation is performed atomically by <see cref="ShareGrantLedger.Authorize"/>.</summary>
    /// <param name="grantId">The identifier of the grant to exercise.</param>
    /// <param name="permissions">The requested permission bits.</param>
    /// <param name="requestedBytes">The non-negative number of bytes to reserve against the grant quota.</param>
    /// <param name="requestId">A unique identifier chosen by the caller; reusing it on the same grant is detected.</param>
    public ShareAccessRequest(RecordId grantId, SharePermissions permissions, long requestedBytes, ShareRequestId requestId)
    {
        GrantId = grantId;
        Permissions = permissions;
        RequestedBytes = requestedBytes;
        RequestId = requestId;
    }

    /// <summary>The identifier of the grant to exercise.</summary>
    public RecordId GrantId { get; }

    /// <summary>The requested permission bits.</summary>
    public SharePermissions Permissions { get; }

    /// <summary>The requested byte reservation.</summary>
    public long RequestedBytes { get; }

    /// <summary>The caller-chosen replay-protection identifier.</summary>
    public ShareRequestId RequestId { get; }
}

/// <summary>The result of registering a signed grant.</summary>
public enum ShareGrantRegistrationStatus
{
    /// <summary>The grant was accepted and is now tracked.</summary>
    Registered,
    /// <summary>The identical grant is already registered.</summary>
    AlreadyRegistered,
    /// <summary>A different grant with the same identifier is already registered.</summary>
    Conflict,
    /// <summary>The grant signature did not verify.</summary>
    InvalidSignature,
    /// <summary>The grant belongs to a different membership than the supplied state.</summary>
    MembershipMismatch,
    /// <summary>The grantor is not an active member with ManageShares and the embedded public key.</summary>
    GrantorNotAuthorized,
    /// <summary>The grantee is not an active member with UseSharedResources.</summary>
    GranteeNotAuthorized,
    /// <summary>The grant is already expired and was not registered.</summary>
    Expired,
}

/// <summary>The result of attempting to revoke a share grant.</summary>
public enum ShareGrantRevocationStatus
{
    /// <summary>The grant is now permanently revoked.</summary>
    Revoked,
    /// <summary>The grant had already been revoked; the first revocation is retained.</summary>
    AlreadyRevoked,
    /// <summary>The referenced grant is not registered.</summary>
    GrantNotFound,
    /// <summary>The revocation signature did not verify.</summary>
    InvalidSignature,
    /// <summary>The revocation belongs to a different membership than the supplied state.</summary>
    MembershipMismatch,
    /// <summary>The revoker is not an active member with ManageShares and the embedded public key.</summary>
    RevokerNotAuthorized,
}

/// <summary>The result of an authorization attempt.</summary>
public enum ShareAuthorizationStatus
{
    /// <summary>The request was authorized, a use and bytes were reserved, and the request identifier was consumed.</summary>
    Allowed,
    /// <summary>The request has a missing identifier or an invalid permission, byte or grant field.</summary>
    InvalidRequest,
    /// <summary>No grant with the requested identifier is registered in this ledger.</summary>
    GrantNotFound,
    /// <summary>The grant belongs to a different membership than the supplied state.</summary>
    MembershipMismatch,
    /// <summary>The authenticated caller is not the grantee, is inactive, or lacks UseSharedResources.</summary>
    GranteeNotAuthorized,
    /// <summary>The grantor is not currently an active manager with ManageShares and its recorded key.</summary>
    GrantorNotAuthorized,
    /// <summary>The current time is before the grant's issued instant.</summary>
    NotYetValid,
    /// <summary>The grant has been revoked.</summary>
    Revoked,
    /// <summary>The current time is at or after the grant expiry.</summary>
    Expired,
    /// <summary>The request asks for a permission not granted.</summary>
    PermissionDenied,
    /// <summary>This request identifier already consumed quota on this grant.</summary>
    Replayed,
    /// <summary>The authorization count or requested bytes would exceed the grant quota.</summary>
    QuotaExhausted,
}

/// <summary>The authorization decision and the remaining grant budget after the operation.</summary>
public sealed class ShareAuthorizationResult
{
    internal ShareAuthorizationResult(ShareAuthorizationStatus status, long remainingAuthorizations, long remainingBytes)
    {
        Status = status;
        RemainingAuthorizations = remainingAuthorizations;
        RemainingBytes = remainingBytes;
    }

    /// <summary>The outcome of the authorization attempt.</summary>
    public ShareAuthorizationStatus Status { get; }

    /// <summary>True only when access was authorized and quota was reserved.</summary>
    public bool IsAllowed => Status == ShareAuthorizationStatus.Allowed;

    /// <summary>The authorizations still available in the grant at the time of the result; zero for unknown grants.</summary>
    public long RemainingAuthorizations { get; }

    /// <summary>The bytes still available in the grant at the time of the result; zero for unknown grants.</summary>
    public long RemainingBytes { get; }
}
