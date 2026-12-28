using System.Security.Cryptography;

namespace TsubasaSharp.V1.Auth;

/// <summary>
/// Persistence boundary for bearer token records. A store MUST never receive or persist a plaintext token:
/// records contain only the SHA-256 digest. All methods MUST be safe for concurrent callers, and every
/// conditional mutation MUST be atomic. For durable stores, a successful return means the change was
/// persisted; a false return means no state changed.
/// </summary>
public interface IBearerTokenStore
{
    /// <summary>
    /// Returns a point-in-time snapshot of every record, including revoked and expired ones. The returned
    /// collection must not be a live view of store state. Authentication scans the whole snapshot and
    /// compares digests with <see cref="CryptographicOperations.FixedTimeEquals(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.
    /// </summary>
    ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically inserts a record if its token identifier and digest are both unused and it has no unrevoked
    /// record for the same device. Returns false without changing state when a conflict exists. Throws
    /// <see cref="ArgumentException"/> for a structurally invalid record.
    /// </summary>
    ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically sets <see cref="BearerTokenRecord.RevokedAt"/> on a record that exists and has not been
    /// revoked. Returns true if this call revoked it; false if it is unknown or already revoked. Existing
    /// revocation data and <see cref="BearerTokenRecord.ReplacedByTokenId"/> must be preserved.
    /// </summary>
    ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically revokes every unrevoked record whose device identifier matches <paramref name="deviceId"/>
    /// and returns the number of records revoked. Already revoked records must remain unchanged.
    /// </summary>
    ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically rotates <paramref name="tokenId"/> to <paramref name="replacement"/>. The operation succeeds
    /// only if the current record exists, has no revocation, is not expired at <paramref name="rotatedAt"/>,
    /// the replacement is structurally valid and unexpired at <paramref name="rotatedAt"/>, has a new token
    /// identifier, belongs to the same device, and has a digest unused by every existing record. On success
    /// the current record is revoked at <paramref name="rotatedAt"/> with its successor recorded and the
    /// replacement is inserted in one atomic step. Otherwise no state changes and false is returned.
    /// </summary>
    ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default);
}

/// <summary>Process-local, thread-safe reference store. It is not durable and is intended for tests, prototypes and single-process hosts.</summary>
public sealed class InMemoryBearerTokenStore : IBearerTokenStore, IBearerTokenInvalidationSource
{
    private readonly object _gate = new();
    private readonly Dictionary<Guid, BearerTokenRecord> _records = new();

    /// <inheritdoc />
    public event Action<BearerTokenInvalidation>? Invalidated;

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<BearerTokenRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            IReadOnlyList<BearerTokenRecord> snapshot = _records.Values.ToArray();
            return ValueTask.FromResult(snapshot);
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> TryIssueAsync(BearerTokenRecord record, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        BearerTokenStoreRules.EnsureValidRecord(record);
        lock (_gate)
        {
            if (_records.ContainsKey(record.TokenId))
            {
                return ValueTask.FromResult(false);
            }

            foreach (BearerTokenRecord existing in _records.Values)
            {
                if (existing.Digest.FixedTimeEquals(record.Digest))
                {
                    return ValueTask.FromResult(false);
                }

                if (existing.DeviceId == record.DeviceId && existing.RevokedAt is null)
                {
                    return ValueTask.FromResult(false);
                }
            }

            _records.Add(record.TokenId, record);
            return ValueTask.FromResult(true);
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> TryRevokeAsync(Guid tokenId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        BearerTokenInvalidation? invalidation = null;
        lock (_gate)
        {
            if (_records.TryGetValue(tokenId, out BearerTokenRecord? current) && current.RevokedAt is null)
            {
                _records[tokenId] = current with { RevokedAt = revokedAt };
                invalidation = new BearerTokenInvalidation(tokenId, current.DeviceId, BearerTokenInvalidationReason.Revoked, revokedAt);
            }
        }

        if (invalidation is not { } change)
        {
            return ValueTask.FromResult(false);
        }

        BearerTokenInvalidationPublisher.Publish(Invalidated, in change);
        return ValueTask.FromResult(true);
    }

    /// <inheritdoc />
    public ValueTask<int> TryRevokeDeviceAsync(Guid deviceId, DateTimeOffset revokedAt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        List<BearerTokenInvalidation> invalidations = [];
        lock (_gate)
        {
            List<Guid> pending = [];
            foreach (BearerTokenRecord existing in _records.Values)
            {
                if (existing.DeviceId == deviceId && existing.RevokedAt is null)
                {
                    pending.Add(existing.TokenId);
                }
            }

            foreach (Guid tokenId in pending)
            {
                _records[tokenId] = _records[tokenId] with { RevokedAt = revokedAt };
                invalidations.Add(new BearerTokenInvalidation(tokenId, deviceId, BearerTokenInvalidationReason.DeviceRevoked, revokedAt));
            }
        }

        BearerTokenInvalidationPublisher.Publish(Invalidated, invalidations);
        return ValueTask.FromResult(invalidations.Count);
    }

    /// <inheritdoc />
    public ValueTask<bool> TryRotateAsync(Guid tokenId, BearerTokenRecord replacement, DateTimeOffset rotatedAt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        BearerTokenStoreRules.EnsureValidRecord(replacement);
        BearerTokenInvalidation? invalidation = null;
        lock (_gate)
        {
            if (!_records.TryGetValue(tokenId, out BearerTokenRecord? current)
                || current.RevokedAt is not null
                || rotatedAt >= current.ExpiresAt
                || rotatedAt >= replacement.ExpiresAt
                || replacement.TokenId == tokenId
                || replacement.DeviceId != current.DeviceId
                || _records.ContainsKey(replacement.TokenId))
            {
                return ValueTask.FromResult(false);
            }

            foreach (BearerTokenRecord existing in _records.Values)
            {
                if (existing.Digest.FixedTimeEquals(replacement.Digest))
                {
                    return ValueTask.FromResult(false);
                }
            }

            _records[tokenId] = current with { RevokedAt = rotatedAt, ReplacedByTokenId = replacement.TokenId };
            _records.Add(replacement.TokenId, replacement);
            invalidation = new BearerTokenInvalidation(tokenId, current.DeviceId, BearerTokenInvalidationReason.Rotated, rotatedAt);
        }

        BearerTokenInvalidationPublisher.Publish(Invalidated, invalidation.Value);
        return ValueTask.FromResult(true);
    }
}
