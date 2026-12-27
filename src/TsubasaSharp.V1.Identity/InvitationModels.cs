using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Identity;

/// <summary>The SHA-256 digest of an invitation token. Only this digest is persisted; the token is not recoverable from it.</summary>
public readonly record struct InvitationTokenDigest
{
    /// <summary>The number of raw bytes in a token digest.</summary>
    public const int ByteLength = 32;

    /// <summary>The number of lowercase hexadecimal characters in a token digest.</summary>
    public const int HexLength = ByteLength * 2;

    private readonly string? _value;

    private InvitationTokenDigest(string value) => _value = value;

    /// <summary>True for the default value, which contains no digest and must not be used.</summary>
    public bool IsEmpty => _value is null;

    /// <summary>The canonical lowercase hexadecimal digest, or the empty string for the default value.</summary>
    public string Value => _value ?? string.Empty;

    /// <summary>Creates a digest from exactly 32 bytes.</summary>
    public static InvitationTokenDigest FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException("An invitation token digest must be exactly 32 bytes.", nameof(bytes));
        }

        return new InvitationTokenDigest(HexText.FromBytes(bytes));
    }

    /// <summary>Parses exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static InvitationTokenDigest Parse(string value)
        => TryParse(value, out InvitationTokenDigest parsed)
            ? parsed
            : throw new IdentityFormatException("An invitation token digest must be exactly 64 lowercase hexadecimal characters.");

    /// <summary>Tries to parse exactly 64 canonical lowercase hexadecimal characters.</summary>
    public static bool TryParse(string? value, out InvitationTokenDigest result)
    {
        if (!HexText.IsCanonical(value, HexLength))
        {
            result = default;
            return false;
        }

        result = new InvitationTokenDigest(value!);
        return true;
    }

    /// <inheritdoc />
    public override string ToString() => Value;
}

/// <summary>The outcome of attempting to redeem an invitation token.</summary>
public enum InvitationRedemptionStatus
{
    /// <summary>The invitation was consumed by this call and the token is still valid for no further use.</summary>
    Redeemed,

    /// <summary>The supplied token is not a canonical 256-bit invitation token.</summary>
    MalformedToken,

    /// <summary>No invitation for the supplied digest exists in this membership, or the token is not valid for it.</summary>
    NotFound,

    /// <summary>The invitation reached its exclusive expiry instant without being redeemed.</summary>
    Expired,

    /// <summary>The invitation was explicitly revoked.</summary>
    Revoked,

    /// <summary>The invitation already reached its maximum number of uses.</summary>
    Exhausted,

    /// <summary>The issuer is no longer an active member with ManageInvitations and all invited permissions.</summary>
    IssuerNotAuthorized,
}

/// <summary>An immutable invitation record. The secret token is never present in this record, only its digest.</summary>
public sealed class InvitationRecord
{
    internal InvitationRecord(
        InvitationId id,
        InvitationTokenDigest tokenDigest,
        MembershipId membershipId,
        IdentityId issuerId,
        MembershipPermissions permissions,
        DateTimeOffset createdAt,
        DateTimeOffset expiresAt,
        int maxUses,
        int uses,
        DateTimeOffset? revokedAt)
    {
        Id = id;
        TokenDigest = tokenDigest;
        MembershipId = membershipId;
        IssuerId = issuerId;
        Permissions = permissions;
        CreatedAt = createdAt;
        ExpiresAt = expiresAt;
        MaxUses = maxUses;
        Uses = uses;
        RevokedAt = revokedAt;
        EnsureValid();
    }

    /// <summary>The public invitation identifier.</summary>
    public InvitationId Id { get; }

    /// <summary>The SHA-256 digest of the bearer token.</summary>
    public InvitationTokenDigest TokenDigest { get; }

    /// <summary>The membership the invitation may admit a member to.</summary>
    public MembershipId MembershipId { get; }

    /// <summary>The identity of the manager who issued the invitation.</summary>
    public IdentityId IssuerId { get; }

    /// <summary>The permission at most granted to a redeemer at the time of issue.</summary>
    public MembershipPermissions Permissions { get; }

    /// <summary>The UTC creation instant.</summary>
    public DateTimeOffset CreatedAt { get; }

    /// <summary>The UTC exclusive expiry instant. Redemption at this instant is denied.</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>The total number of successful redemptions allowed, from 1 to 32.</summary>
    public int MaxUses { get; }

    /// <summary>The number of successful redemptions already recorded.</summary>
    public int Uses { get; }

    /// <summary>The UTC instant of the first explicit revocation, or null when never revoked.</summary>
    public DateTimeOffset? RevokedAt { get; }

    /// <summary>True when this invitation was revoked.</summary>
    public bool IsRevoked => RevokedAt is not null;

    internal InvitationRecord WithUse()
        => new(Id, TokenDigest, MembershipId, IssuerId, Permissions, CreatedAt, ExpiresAt, MaxUses, checked(Uses + 1), RevokedAt);

    internal InvitationRecord WithRevocation(DateTimeOffset revokedAt)
        => RevokedAt is not null ? this : new(Id, TokenDigest, MembershipId, IssuerId, Permissions, CreatedAt, ExpiresAt, MaxUses, Uses, revokedAt);

    internal void EnsureValid()
    {
        if (Id.IsEmpty || TokenDigest.IsEmpty || MembershipId.IsEmpty || IssuerId.IsEmpty)
        {
            throw new IdentityValidationException("An invitation record requires non-empty identifiers and token digest.");
        }

        if (!MembershipPermissionRules.IsDefined(Permissions) || Permissions == MembershipPermissions.None)
        {
            throw new IdentityValidationException("An invitation must grant a non-empty, defined set of membership permissions.");
        }

        if (CreatedAt.Offset != TimeSpan.Zero || ExpiresAt.Offset != TimeSpan.Zero || (RevokedAt is { } revoked && revoked.Offset != TimeSpan.Zero))
        {
            throw new IdentityValidationException("Invitation timestamps must be expressed in UTC with a zero offset.");
        }

        if (ExpiresAt <= CreatedAt)
        {
            throw new IdentityValidationException("An invitation must expire after its creation instant.");
        }

        if (MaxUses < 1 || MaxUses > InvitationService.MaximumUses)
        {
            throw new IdentityValidationException("An invitation max-use count is outside the supported range.");
        }

        if (Uses < 0 || Uses > MaxUses)
        {
            throw new IdentityValidationException("An invitation use count is outside its permitted range.");
        }

        if (RevokedAt is { } revoke && revoke < CreatedAt)
        {
            throw new IdentityValidationException("An invitation cannot be revoked before it was created.");
        }
    }
}

/// <summary>The parameters for issuing an invitation. Expiry and use limits are validated by <see cref="InvitationService"/>.</summary>
public sealed record InvitationIssueRequest(
    MembershipId MembershipId,
    IdentityId IssuerId,
    MembershipPermissions Permissions,
    DateTimeOffset ExpiresAt,
    int MaxUses = InvitationService.DefaultMaxUses);

/// <summary>The result of looking up or consuming an invitation token.</summary>
public sealed class InvitationConsumption
{
    internal InvitationConsumption(InvitationRedemptionStatus status, InvitationRecord? invitation)
    {
        Status = status;
        Invitation = invitation;
    }

    /// <summary>The outcome of the redemption attempt.</summary>
    public InvitationRedemptionStatus Status { get; }

    /// <summary>The invitation record after the operation when one was found; otherwise null.</summary>
    public InvitationRecord? Invitation { get; }

    /// <summary>True only when the token was consumed by this call.</summary>
    public bool IsRedeemed => Status == InvitationRedemptionStatus.Redeemed;
}

/// <summary>
/// A one-time secret handed to a prospective member. It wraps a fresh copy of the token bytes and the public
/// invitation record. Dispose zeroes the byte copy. The token is never persisted by the identity library.
/// </summary>
public sealed class IssuedInvitation : IDisposable
{
    private byte[]? _tokenBytes;

    internal IssuedInvitation(InvitationRecord record, byte[] tokenBytes)
    {
        Record = record;
        _tokenBytes = tokenBytes;
    }

    /// <summary>The public invitation record, which contains only the token digest, never the token.</summary>
    public InvitationRecord Record { get; }

    /// <summary>The digest of the token, also present in <see cref="InvitationRecord.TokenDigest"/>.</summary>
    public InvitationTokenDigest TokenDigest => Record.TokenDigest;

    /// <summary>Renders the token for delivery to the invitee. The returned string cannot be erased by this object.</summary>
    /// <exception cref="ObjectDisposedException">The invitation secret was disposed.</exception>
    public string RevealToken()
    {
        byte[] tokenBytes = Volatile.Read(ref _tokenBytes) ?? throw new ObjectDisposedException(nameof(IssuedInvitation));
        return InvitationTokenCodec.Encode(tokenBytes);
    }

    /// <summary>Zeroes the local token bytes. Safe to call repeatedly. The public record remains available.</summary>
    public void Dispose()
    {
        byte[]? bytes = Interlocked.Exchange(ref _tokenBytes, null);
        if (bytes is not null)
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <inheritdoc />
    public override string ToString() => $"Invitation(redacted, id={Record.Id})";
}

internal static class InvitationTokenCodec
{
    public const int TokenByteLength = InvitationService.TokenByteLength;
    public const int EncodedTokenLength = 43;

    public static string Encode(ReadOnlySpan<byte> bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool TryDecode(string? token, out byte[] bytes)
    {
        bytes = [];
        if (token is null || token.Length != EncodedTokenLength)
        {
            return false;
        }

        foreach (char character in token)
        {
            bool isAlphabet = character is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
            if (!isAlphabet)
            {
                return false;
            }
        }

        string padded = token.Replace('-', '+').Replace('_', '/') + "=";
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            return false;
        }

        if (decoded.Length != TokenByteLength || !string.Equals(Encode(decoded), token, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(decoded);
            return false;
        }

        bytes = decoded;
        return true;
    }

    public static InvitationTokenDigest Digest(string token)
    {
        byte[] ascii = Encoding.ASCII.GetBytes(token);
        try
        {
            return InvitationTokenDigest.FromBytes(SHA256.HashData(ascii));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ascii);
        }
    }
}
