using System.Security.Cryptography;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// A freshly issued bearer token. The plaintext secret exists only in this disposable object and is never
/// included in <see cref="ToString"/>. Call <see cref="RevealSecret"/> once to hand it to the client and
/// dispose the object afterwards. Only a SHA-256 digest is given to the persistent store.
/// </summary>
public sealed class IssuedBearerToken : IDisposable
{
    private byte[]? _secret;

    internal IssuedBearerToken(byte[] secret, Guid tokenId, Guid deviceId, string label, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        ArgumentNullException.ThrowIfNull(secret);
        _secret = secret;
        TokenId = tokenId;
        DeviceId = deviceId;
        Label = label;
        IssuedAt = issuedAt;
        ExpiresAt = expiresAt;
    }

    /// <summary>Identifier of this token issuance.</summary>
    public Guid TokenId { get; }

    /// <summary>Stable identifier of the device; preserved across rotation.</summary>
    public Guid DeviceId { get; }

    /// <summary>Human-readable device label chosen by the operator.</summary>
    public string Label { get; }

    /// <summary>When the token was issued.</summary>
    public DateTimeOffset IssuedAt { get; }

    /// <summary>Exclusive expiry time.</summary>
    public DateTimeOffset ExpiresAt { get; }

    /// <summary>
    /// Returns the encoded bearer token secret (43 Base64url characters). The returned string cannot be zeroed;
    /// keep it in memory only long enough to deliver it to the client. Throws <see cref="ObjectDisposedException"/>
    /// after <see cref="Dispose"/>.
    /// </summary>
    public string RevealSecret()
    {
        byte[] secret = Volatile.Read(ref _secret) ?? throw new ObjectDisposedException(nameof(IssuedBearerToken));
        return BearerTokenFormat.Encode(secret);
    }

    /// <summary>Zeroes the in-memory secret bytes. Safe to call more than once.</summary>
    public void Dispose()
    {
        byte[]? secret = Interlocked.Exchange(ref _secret, null);
        if (secret is not null)
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>Returns a diagnostic string with the secret redacted.</summary>
    public override string ToString()
    {
        return $"IssuedBearerToken {{ TokenId = {TokenId:D}, DeviceId = {DeviceId:D}, Label = {Label}, IssuedAt = {IssuedAt:O}, ExpiresAt = {ExpiresAt:O}, Secret = [redacted] }}";
    }
}
