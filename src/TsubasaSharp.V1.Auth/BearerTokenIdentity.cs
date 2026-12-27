namespace TsubasaSharp.V1.Auth;

/// <summary>The authenticated identity derived from a valid bearer token. Contains no secret material.</summary>
/// <param name="TokenId">Identifier of the presented token.</param>
/// <param name="DeviceId">Stable identifier of the device.</param>
/// <param name="Label">Human-readable device label.</param>
/// <param name="IssuedAt">When the token was issued.</param>
/// <param name="ExpiresAt">When the token expires.</param>
public sealed record BearerTokenIdentity(
    Guid TokenId,
    Guid DeviceId,
    string Label,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt);

/// <summary>A token listing entry without digest material, suitable for a management UI.</summary>
/// <param name="TokenId">Identifier of this token issuance.</param>
/// <param name="DeviceId">Stable identifier of the device.</param>
/// <param name="Label">Human-readable device label.</param>
/// <param name="IssuedAt">When the token was issued.</param>
/// <param name="ExpiresAt">When the token expires.</param>
/// <param name="RevokedAt">When the token was revoked, if it was.</param>
/// <param name="ReplacedByTokenId">The successor token created by rotation, if any.</param>
public sealed record BearerTokenDescriptor(
    Guid TokenId,
    Guid DeviceId,
    string Label,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt,
    Guid? ReplacedByTokenId);

/// <summary>Internal classification of an authentication or rotation attempt.</summary>
/// <remarks>
/// In-process callers may use these values for administration. Remote responses MUST NOT vary with the
/// reason: every failed authentication must look the same to the client.
/// </remarks>
public enum BearerTokenFailureReason
{
    /// <summary>No failure.</summary>
    None = 0,

    /// <summary>No credential was presented.</summary>
    Missing,

    /// <summary>The credential is not in the canonical 256-bit Base64url format.</summary>
    Malformed,

    /// <summary>No stored record matches the presented credential, or the stored record is corrupt.</summary>
    NotFound,

    /// <summary>The token exists but has reached its exclusive expiry time.</summary>
    Expired,

    /// <summary>The token was explicitly revoked.</summary>
    Revoked,

    /// <summary>The token was revoked because it was rotated to a successor.</summary>
    Rotated,

    /// <summary>A concurrent change won the race, or the store rejected the conditional update.</summary>
    Conflict,
}

/// <summary>The outcome of <see cref="BearerTokenService.AuthenticateAsync"/>.</summary>
public readonly struct BearerTokenAuthenticationResult
{
    private BearerTokenAuthenticationResult(BearerTokenIdentity? identity, BearerTokenFailureReason failureReason)
    {
        Identity = identity;
        FailureReason = failureReason;
    }

    /// <summary>True when the credential is valid and <see cref="Identity"/> is available.</summary>
    public bool Succeeded => Identity is not null;

    /// <summary>The authenticated identity, or null on failure.</summary>
    public BearerTokenIdentity? Identity { get; }

    /// <summary>The internal failure classification; always <see cref="BearerTokenFailureReason.None"/> on success.</summary>
    public BearerTokenFailureReason FailureReason { get; }

    internal static BearerTokenAuthenticationResult Success(BearerTokenIdentity identity) => new(identity, BearerTokenFailureReason.None);

    internal static BearerTokenAuthenticationResult Failure(BearerTokenFailureReason reason) => new(null, reason);
}

/// <summary>The outcome of <see cref="BearerTokenService.RotateAsync"/>.</summary>
public sealed class BearerTokenRotationResult
{
    private BearerTokenRotationResult(IssuedBearerToken? issued, BearerTokenFailureReason failureReason)
    {
        Issued = issued;
        FailureReason = failureReason;
    }

    /// <summary>True when a successor token was issued and the previous token was revoked.</summary>
    public bool Succeeded => Issued is not null;

    /// <summary>The newly issued token on success; null otherwise. The caller owns and should dispose it.</summary>
    public IssuedBearerToken? Issued { get; }

    /// <summary>Why rotation failed, or <see cref="BearerTokenFailureReason.None"/> on success.</summary>
    public BearerTokenFailureReason FailureReason { get; }

    internal static BearerTokenRotationResult Success(IssuedBearerToken issued) => new(issued, BearerTokenFailureReason.None);

    internal static BearerTokenRotationResult Failure(BearerTokenFailureReason reason) => new(null, reason);
}
