using System.Security.Cryptography;
using System.Text;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// Issues, authenticates, rotates and revokes opaque bearer tokens according to RFC 6750 semantics.
/// Secrets come from <see cref="RandomNumberGenerator.GetBytes(int)"/> (the operating system CSPRNG),
/// are handed out once, and are represented in storage only by their SHA-256 digest.
/// This type is stateless and safe for concurrent use; the configured store provides atomicity.
/// </summary>
public sealed class BearerTokenService
{
    private static readonly TimeSpan MaximumAllowedLifetime = TimeSpan.FromDays(3650);
    private readonly IBearerTokenStore _store;
    private readonly TimeProvider _timeProvider;
    private readonly BearerTokenServiceOptions _options;

    /// <summary>Creates a service over <paramref name="store"/>.</summary>
    /// <param name="store">Persistence boundary; must implement the atomicity contract of <see cref="IBearerTokenStore"/>.</param>
    /// <param name="timeProvider">Clock for expiry checks; defaults to <see cref="TimeProvider.System"/>.</param>
    /// <param name="options">Lifetime bounds; defaults to 30-day default and 90-day maximum lifetimes.</param>
    public BearerTokenService(IBearerTokenStore store, TimeProvider? timeProvider = null, BearerTokenServiceOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _options = options ?? new BearerTokenServiceOptions();
        ValidateOptions(_options);
    }

    /// <summary>
    /// Issues a new token for a new device. The caller receives the plaintext once through
    /// <see cref="IssuedBearerToken.RevealSecret"/>; only its digest is written to the store.
    /// </summary>
    /// <param name="label">Device label, 1-128 non-control characters and not blank.</param>
    /// <param name="lifetime">Lifetime; defaults to <see cref="BearerTokenServiceOptions.DefaultLifetime"/> and may not exceed the configured maximum.</param>
    /// <param name="cancellationToken">Cancels store access.</param>
    public async ValueTask<IssuedBearerToken> IssueAsync(string label, TimeSpan? lifetime = null, CancellationToken cancellationToken = default)
    {
        BearerTokenStoreRules.EnsureValidLabel(label, nameof(label));
        TimeSpan effectiveLifetime = ResolveLifetime(lifetime);
        DateTimeOffset now = _timeProvider.GetUtcNow();
        DateTimeOffset expiresAt = now + effectiveLifetime;

        for (int attempt = 0; attempt < 4; attempt++)
        {
            (IssuedBearerToken issued, BearerTokenRecord record) = CreateCredential(Guid.NewGuid(), Guid.NewGuid(), label, now, expiresAt);
            bool stored;
            try
            {
                stored = await _store.TryIssueAsync(record, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                issued.Dispose();
                throw;
            }

            if (stored)
            {
                return issued;
            }

            issued.Dispose();
        }

        throw new InvalidOperationException("The bearer token store rejected repeated issue attempts.");
    }

    /// <summary>
    /// Authenticates a presented token. All failure reasons are reported through
    /// <see cref="BearerTokenAuthenticationResult.FailureReason"/> for local diagnostics only; remote responses
    /// must not distinguish them. The presented token must be the canonical 256-bit Base64url format.
    /// Expiry is exclusive: a token is invalid at and after <see cref="BearerTokenRecord.ExpiresAt"/> (no clock skew).
    /// </summary>
    /// <param name="token">The raw bearer token (not the Authorization header).</param>
    /// <param name="cancellationToken">Cancels store access.</param>
    public async ValueTask<BearerTokenAuthenticationResult> AuthenticateAsync(string? token, CancellationToken cancellationToken = default)
    {
        if (token is null)
        {
            return BearerTokenAuthenticationResult.Failure(BearerTokenFailureReason.Missing);
        }

        if (token.Length != BearerTokenFormat.EncodedSecretLength)
        {
            return BearerTokenAuthenticationResult.Failure(BearerTokenFailureReason.Malformed);
        }

        if (!BearerTokenFormat.IsWellFormed(token.AsSpan()))
        {
            return BearerTokenAuthenticationResult.Failure(BearerTokenFailureReason.Malformed);
        }

        cancellationToken.ThrowIfCancellationRequested();
        BearerTokenDigest presented = ComputeDigest(token);
        IReadOnlyList<BearerTokenRecord> records = await LoadRecordsAsync(cancellationToken).ConfigureAwait(false);

        // Scan the complete snapshot without an early exit and compare every candidate in constant time.
        // The digest of the presented token is fixed before this loop; record order cannot short-circuit it.
        BearerTokenRecord? match = null;
        ReadOnlySpan<byte> presentedBytes = presented.AsSpan();
        foreach (BearerTokenRecord? candidate in records)
        {
            if (candidate is null || candidate.Digest.IsEmpty)
            {
                continue;
            }

            if (CryptographicOperations.FixedTimeEquals(candidate.Digest.AsSpan(), presentedBytes))
            {
                match = candidate;
            }
        }

        if (match is null || !BearerTokenStoreRules.IsValidRecord(match))
        {
            return BearerTokenAuthenticationResult.Failure(BearerTokenFailureReason.NotFound);
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        if (match.RevokedAt is not null)
        {
            return BearerTokenAuthenticationResult.Failure(match.ReplacedByTokenId is not null ? BearerTokenFailureReason.Rotated : BearerTokenFailureReason.Revoked);
        }

        if (now >= match.ExpiresAt)
        {
            return BearerTokenAuthenticationResult.Failure(BearerTokenFailureReason.Expired);
        }

        if (now < match.IssuedAt)
        {
            return BearerTokenAuthenticationResult.Failure(BearerTokenFailureReason.NotFound);
        }

        return BearerTokenAuthenticationResult.Success(new BearerTokenIdentity(match.TokenId, match.DeviceId, match.Label, match.IssuedAt, match.ExpiresAt));
    }

    /// <summary>
    /// Looks up the current validity of an already-authenticated token identifier without presenting its secret.
    /// Returns a metadata snapshot only while the record exists, is structurally valid, is not revoked or rotated, and
    /// the configured clock is within its inclusive issue/exclusive expiry window. Missing, revoked, expired and
    /// future-issued records all return null. Throws if the store fails; callers enforcing a lease must fail closed.
    /// </summary>
    /// <param name="tokenId">The non-secret token identifier from the authenticated principal.</param>
    /// <param name="cancellationToken">Cancels store access.</param>
    public async ValueTask<BearerTokenDescriptor?> GetActiveAsync(Guid tokenId, CancellationToken cancellationToken = default)
    {
        if (tokenId == Guid.Empty)
        {
            return null;
        }

        IReadOnlyList<BearerTokenRecord> records = await LoadRecordsAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = _timeProvider.GetUtcNow();
        foreach (BearerTokenRecord? record in records)
        {
            if (record is null || record.TokenId != tokenId)
            {
                continue;
            }

            if (!BearerTokenStoreRules.IsValidRecord(record)
                || record.RevokedAt is not null
                || now >= record.ExpiresAt
                || now < record.IssuedAt)
            {
                return null;
            }

            return new BearerTokenDescriptor(record.TokenId, record.DeviceId, record.Label, record.IssuedAt, record.ExpiresAt, null, null);
        }

        return null;
    }

    /// <summary>
    /// Atomically revokes an active token and issues its successor for the same device. The previous token is
    /// rejected immediately and cannot be rotated twice; a rotation that loses a concurrent race returns
    /// <see cref="BearerTokenFailureReason.Conflict"/>. Expired, revoked and rotated tokens cannot be rotated;
    /// issue a fresh token instead. The caller owns and should dispose the returned token.
    /// </summary>
    /// <param name="tokenId">Identifier of the token to rotate.</param>
    /// <param name="lifetime">Lifetime of the successor; defaults to the configured default and may not exceed the configured maximum.</param>
    /// <param name="cancellationToken">Cancels store access.</param>
    public async ValueTask<BearerTokenRotationResult> RotateAsync(Guid tokenId, TimeSpan? lifetime = null, CancellationToken cancellationToken = default)
    {
        TimeSpan effectiveLifetime = ResolveLifetime(lifetime);
        if (tokenId == Guid.Empty)
        {
            return BearerTokenRotationResult.Failure(BearerTokenFailureReason.NotFound);
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        IReadOnlyList<BearerTokenRecord> records = await LoadRecordsAsync(cancellationToken).ConfigureAwait(false);
        BearerTokenRecord? current = null;
        foreach (BearerTokenRecord? candidate in records)
        {
            if (candidate is not null && candidate.TokenId == tokenId)
            {
                current = candidate;
                break;
            }
        }

        if (current is null || !BearerTokenStoreRules.IsValidRecord(current))
        {
            return BearerTokenRotationResult.Failure(BearerTokenFailureReason.NotFound);
        }

        if (current.RevokedAt is not null)
        {
            return BearerTokenRotationResult.Failure(current.ReplacedByTokenId is not null ? BearerTokenFailureReason.Rotated : BearerTokenFailureReason.Revoked);
        }

        if (now >= current.ExpiresAt)
        {
            return BearerTokenRotationResult.Failure(BearerTokenFailureReason.Expired);
        }

        if (now < current.IssuedAt)
        {
            return BearerTokenRotationResult.Failure(BearerTokenFailureReason.NotFound);
        }

        (IssuedBearerToken issued, BearerTokenRecord replacement) = CreateCredential(Guid.NewGuid(), current.DeviceId, current.Label, now, now + effectiveLifetime);
        bool rotated;
        try
        {
            rotated = await _store.TryRotateAsync(tokenId, replacement, now, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            issued.Dispose();
            throw;
        }

        if (!rotated)
        {
            issued.Dispose();
            return BearerTokenRotationResult.Failure(BearerTokenFailureReason.Conflict);
        }

        return BearerTokenRotationResult.Success(issued);
    }

    /// <summary>Immediately revokes one token. Returns true only if this call changed an unrevoked record.</summary>
    public ValueTask<bool> RevokeAsync(Guid tokenId, CancellationToken cancellationToken = default)
    {
        if (tokenId == Guid.Empty)
        {
            return ValueTask.FromResult(false);
        }

        return _store.TryRevokeAsync(tokenId, _timeProvider.GetUtcNow(), cancellationToken);
    }

    /// <summary>Immediately revokes every unrevoked token for a device and returns how many records changed.</summary>
    public ValueTask<int> RevokeDeviceAsync(Guid deviceId, CancellationToken cancellationToken = default)
    {
        if (deviceId == Guid.Empty)
        {
            return ValueTask.FromResult(0);
        }

        return _store.TryRevokeDeviceAsync(deviceId, _timeProvider.GetUtcNow(), cancellationToken);
    }

    /// <summary>Lists token metadata for management purposes. Digests and secrets are never included in the result.</summary>
    public async ValueTask<IReadOnlyList<BearerTokenDescriptor>> ListAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<BearerTokenRecord> records = await LoadRecordsAsync(cancellationToken).ConfigureAwait(false);
        List<BearerTokenDescriptor> descriptors = new(records.Count);
        foreach (BearerTokenRecord? record in records)
        {
            if (!BearerTokenStoreRules.IsValidRecord(record))
            {
                continue;
            }

            descriptors.Add(new BearerTokenDescriptor(record.TokenId, record.DeviceId, record.Label, record.IssuedAt, record.ExpiresAt, record.RevokedAt, record.ReplacedByTokenId));
        }

        return descriptors;
    }

    private static void ValidateOptions(BearerTokenServiceOptions options)
    {
        if (options.MaximumLifetime <= TimeSpan.Zero || options.MaximumLifetime > MaximumAllowedLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(options), $"MaximumLifetime must be greater than zero and no longer than {MaximumAllowedLifetime}.");
        }

        if (options.DefaultLifetime <= TimeSpan.Zero || options.DefaultLifetime > options.MaximumLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "DefaultLifetime must be greater than zero and no longer than MaximumLifetime.");
        }
    }

    private TimeSpan ResolveLifetime(TimeSpan? lifetime)
    {
        TimeSpan value = lifetime ?? _options.DefaultLifetime;
        if (value <= TimeSpan.Zero || value > _options.MaximumLifetime)
        {
            throw new ArgumentOutOfRangeException(nameof(lifetime), $"The lifetime must be greater than zero and no longer than {_options.MaximumLifetime}.");
        }

        return value;
    }

    private async ValueTask<IReadOnlyList<BearerTokenRecord>> LoadRecordsAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<BearerTokenRecord>? records = await _store.ListAsync(cancellationToken).ConfigureAwait(false);
        return records ?? throw new InvalidOperationException("The bearer token store returned a null snapshot.");
    }

    private static (IssuedBearerToken Issued, BearerTokenRecord Record) CreateCredential(Guid tokenId, Guid deviceId, string label, DateTimeOffset issuedAt, DateTimeOffset expiresAt)
    {
        byte[] secret = RandomNumberGenerator.GetBytes(BearerTokenFormat.SecretByteLength);
        string encoded = BearerTokenFormat.Encode(secret);
        BearerTokenDigest digest = ComputeDigest(encoded);
        IssuedBearerToken issued = new(secret, tokenId, deviceId, label, issuedAt, expiresAt);
        BearerTokenRecord record = new()
        {
            TokenId = tokenId,
            DeviceId = deviceId,
            Label = label,
            Digest = digest,
            IssuedAt = issuedAt,
            ExpiresAt = expiresAt,
        };
        return (issued, record);
    }

    private static BearerTokenDigest ComputeDigest(string encodedToken)
    {
        byte[] tokenBytes = Encoding.UTF8.GetBytes(encodedToken);
        try
        {
            byte[] hash = SHA256.HashData(tokenBytes);
            try
            {
                return BearerTokenDigest.FromBytes(hash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hash);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }
    }
}
