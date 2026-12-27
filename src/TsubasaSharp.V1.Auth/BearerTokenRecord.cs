namespace TsubasaSharp.V1.Auth;

/// <summary>
/// The complete persistent state of one issued bearer token. It contains the SHA-256 digest of the token,
/// never the plaintext token. Stores must preserve every property and must treat instances as immutable.
/// </summary>
public sealed record BearerTokenRecord
{
    /// <summary>Unique identifier of this token issuance. A rotation creates a new identifier.</summary>
    public Guid TokenId { get; init; }

    /// <summary>Stable identifier of the device or client that owns the token. Rotation preserves it.</summary>
    public Guid DeviceId { get; init; }

    /// <summary>Human-readable device label, 1-128 non-control characters.</summary>
    public string Label { get; init; } = string.Empty;

    /// <summary>SHA-256 digest of the encoded token; the only persisted representation of the secret.</summary>
    public BearerTokenDigest Digest { get; init; }

    /// <summary>Time at which the token was issued (UTC instant).</summary>
    public DateTimeOffset IssuedAt { get; init; }

    /// <summary>Exclusive expiry time. The token is invalid when the current time is greater than or equal to this value.</summary>
    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary>When the token was revoked, or null while the record has never been revoked.</summary>
    public DateTimeOffset? RevokedAt { get; init; }

    /// <summary>The token that replaced this one during rotation, or null when there is no successor.</summary>
    public Guid? ReplacedByTokenId { get; init; }
}
