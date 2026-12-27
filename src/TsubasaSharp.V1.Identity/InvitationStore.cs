using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Identity;

/// <summary>
/// Persistence boundary for invitation records and their atomic use counter. Implementations must be safe
/// for concurrent callers and must make <see cref="TryConsumeAsync"/> linearizable: at most MaxUses
/// successful outcomes may ever be returned for one record, including across separate instances sharing storage.
/// A store receives digests only, never the bearer token.
/// </summary>
public interface IInvitationStore
{
    /// <summary>Adds a new invitation atomically. Returns false if its identifier or token digest already exists.</summary>
    ValueTask<bool> TryAddAsync(InvitationRecord record, CancellationToken cancellationToken = default);

    /// <summary>Finds an invitation by identifier, or returns null.</summary>
    ValueTask<InvitationRecord?> FindAsync(InvitationId id, CancellationToken cancellationToken = default);

    /// <summary>Finds an invitation by token digest, or returns null.</summary>
    ValueTask<InvitationRecord?> FindByTokenDigestAsync(InvitationTokenDigest digest, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically checks revocation, expiry and the use limit, then increments Uses once. The increment must
    /// be durably committed before <see cref="InvitationRedemptionStatus.Redeemed"/> is returned. Failed attempts do not consume a use.
    /// </summary>
    /// <param name="digest">The digest of the presented token.</param>
    /// <param name="now">The current UTC instant.</param>
    /// <param name="cancellationToken">Cancellation for the operation.</param>
    ValueTask<InvitationConsumption> TryConsumeAsync(InvitationTokenDigest digest, DateTimeOffset now, CancellationToken cancellationToken = default);

    /// <summary>Revokes an invitation; the first revocation time is retained and repeated calls return the existing record. Returns null when unknown.</summary>
    ValueTask<InvitationRecord?> RevokeAsync(InvitationId id, DateTimeOffset now, CancellationToken cancellationToken = default);

    /// <summary>Lists the invitations of one membership in stable (creation time, identifier) order.</summary>
    ValueTask<IReadOnlyList<InvitationRecord>> ListAsync(MembershipId membershipId, CancellationToken cancellationToken = default);
}

internal static class InvitationStoreRules
{
    public static InvitationConsumption Consume(InvitationRecord current, DateTimeOffset now)
    {
        if (current.RevokedAt is not null)
        {
            return new InvitationConsumption(InvitationRedemptionStatus.Revoked, current);
        }

        if (now >= current.ExpiresAt)
        {
            return new InvitationConsumption(InvitationRedemptionStatus.Expired, current);
        }

        if (current.Uses >= current.MaxUses)
        {
            return new InvitationConsumption(InvitationRedemptionStatus.Exhausted, current);
        }

        return new InvitationConsumption(InvitationRedemptionStatus.Redeemed, current.WithUse());
    }

    public static InvitationRecord Revoke(InvitationRecord current, DateTimeOffset now)
    {
        if (current.RevokedAt is not null)
        {
            return current;
        }

        return current.WithRevocation(now.ToUniversalTime());
    }

    public static IReadOnlyList<InvitationRecord> StableOrder(IEnumerable<InvitationRecord> records)
        => records.OrderBy(record => record.CreatedAt)
            .ThenBy(record => record.Id.Value, StringComparer.Ordinal)
            .ToArray();
}

/// <summary>Process-local, lock-protected invitation store. Intended for tests and single-process hosts.</summary>
public sealed class InMemoryInvitationStore : IInvitationStore
{
    private readonly object _sync = new();
    private readonly Dictionary<InvitationId, InvitationRecord> _byId = [];
    private readonly Dictionary<InvitationTokenDigest, InvitationId> _byDigest = [];

    /// <summary>Creates an empty store.</summary>
    public InMemoryInvitationStore()
    {
    }

    /// <inheritdoc />
    public ValueTask<bool> TryAddAsync(InvitationRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        cancellationToken.ThrowIfCancellationRequested();
        record.EnsureValid();
        lock (_sync)
        {
            if (_byId.ContainsKey(record.Id) || _byDigest.ContainsKey(record.TokenDigest))
            {
                return ValueTask.FromResult(false);
            }

            _byId.Add(record.Id, record);
            _byDigest.Add(record.TokenDigest, record.Id);
            return ValueTask.FromResult(true);
        }
    }

    /// <inheritdoc />
    public ValueTask<InvitationRecord?> FindAsync(InvitationId id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return ValueTask.FromResult(_byId.GetValueOrDefault(id));
        }
    }

    /// <inheritdoc />
    public ValueTask<InvitationRecord?> FindByTokenDigestAsync(InvitationTokenDigest digest, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return ValueTask.FromResult(_byDigest.TryGetValue(digest, out InvitationId id) ? _byId[id] : null);
        }
    }

    /// <inheritdoc />
    public ValueTask<InvitationConsumption> TryConsumeAsync(InvitationTokenDigest digest, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            if (!_byDigest.TryGetValue(digest, out InvitationId id))
            {
                return ValueTask.FromResult(new InvitationConsumption(InvitationRedemptionStatus.NotFound, null));
            }

            InvitationConsumption result = InvitationStoreRules.Consume(_byId[id], now);
            if (result.IsRedeemed)
            {
                _byId[id] = result.Invitation!;
            }

            return ValueTask.FromResult(result);
        }
    }

    /// <inheritdoc />
    public ValueTask<InvitationRecord?> RevokeAsync(InvitationId id, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            if (!_byId.TryGetValue(id, out InvitationRecord? current))
            {
                return ValueTask.FromResult<InvitationRecord?>(null);
            }

            InvitationRecord updated = InvitationStoreRules.Revoke(current, now);
            _byId[id] = updated;
            return ValueTask.FromResult<InvitationRecord?>(updated);
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<InvitationRecord>> ListAsync(MembershipId membershipId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            IReadOnlyList<InvitationRecord> result = InvitationStoreRules.StableOrder(
                _byId.Values.Where(record => record.MembershipId == membershipId));
            return ValueTask.FromResult(result);
        }
    }
}

/// <summary>
/// Single-host durable invitation store. The complete snapshot is atomically replaced JSON inside a dedicated
/// owner-only directory (0700 on Unix; current user, Administrators and LocalSystem on Windows). Every
/// operation holds an in-process gate and an exclusive OS file lock, reloads the snapshot, and a successful
/// consumption flushes the incremented use counter to disk before reporting success. Only token digests are
/// persisted. Corrupt or unsupported snapshots throw <see cref="InvalidDataException"/> and are never repaired
/// or overwritten. A local filesystem on one host is assumed; shared filesystems and multi-host access are not supported.
/// </summary>
public sealed class FileInvitationStore : IInvitationStore
{
    /// <summary>Name of the JSON snapshot in the dedicated directory.</summary>
    public const string SnapshotFileName = "invitations.json";

    /// <summary>Name of the advisory lock file in the dedicated directory.</summary>
    public const string LockFileName = "invitations.lock";

    private const int SnapshotSchemaVersion = 1;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        WriteIndented = true,
    };

    private readonly OwnerOnlyDirectory _directory;
    private readonly string _snapshotPath;

    /// <summary>Creates a store in the dedicated directory, creating or tightening owner-only permissions. No snapshot is written until the first mutation.</summary>
    public FileInvitationStore(string directoryPath)
    {
        _directory = new OwnerOnlyDirectory(directoryPath, LockFileName);
        _snapshotPath = Path.Combine(_directory.DirectoryPath, SnapshotFileName);
        _directory.RestrictExistingFile(_snapshotPath);
    }

    /// <summary>The canonical absolute path of the dedicated store directory.</summary>
    public string DirectoryPath => _directory.DirectoryPath;

    /// <summary>The absolute path of the JSON snapshot.</summary>
    public string SnapshotPath => _snapshotPath;

    /// <inheritdoc />
    public async ValueTask<bool> TryAddAsync(InvitationRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        record.EnsureValid();
        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        List<InvitationRecord> records = LoadSnapshot();
        if (records.Any(existing => existing.Id == record.Id || existing.TokenDigest == record.TokenDigest))
        {
            return false;
        }

        records.Add(record);
        CommitSnapshot(records, cancellationToken);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<InvitationRecord?> FindAsync(InvitationId id, CancellationToken cancellationToken = default)
    {
        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        return LoadSnapshot().FirstOrDefault(record => record.Id == id);
    }

    /// <inheritdoc />
    public async ValueTask<InvitationRecord?> FindByTokenDigestAsync(InvitationTokenDigest digest, CancellationToken cancellationToken = default)
    {
        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        return LoadSnapshot().FirstOrDefault(record => record.TokenDigest == digest);
    }

    /// <inheritdoc />
    public async ValueTask<InvitationConsumption> TryConsumeAsync(InvitationTokenDigest digest, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        List<InvitationRecord> records = LoadSnapshot();
        int index = records.FindIndex(record => record.TokenDigest == digest);
        if (index < 0)
        {
            return new InvitationConsumption(InvitationRedemptionStatus.NotFound, null);
        }

        InvitationConsumption result = InvitationStoreRules.Consume(records[index], now);
        if (result.IsRedeemed)
        {
            records[index] = result.Invitation!;
            CommitSnapshot(records, cancellationToken);
        }

        return result;
    }

    /// <inheritdoc />
    public async ValueTask<InvitationRecord?> RevokeAsync(InvitationId id, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        List<InvitationRecord> records = LoadSnapshot();
        int index = records.FindIndex(record => record.Id == id);
        if (index < 0)
        {
            return null;
        }

        InvitationRecord updated = InvitationStoreRules.Revoke(records[index], now);
        if (!ReferenceEquals(updated, records[index]))
        {
            records[index] = updated;
            CommitSnapshot(records, cancellationToken);
        }

        return updated;
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<InvitationRecord>> ListAsync(MembershipId membershipId, CancellationToken cancellationToken = default)
    {
        using OwnerOnlyDirectory.Lease lease = await _directory.AcquireAsync(cancellationToken).ConfigureAwait(false);
        return InvitationStoreRules.StableOrder(LoadSnapshot().Where(record => record.MembershipId == membershipId));
    }

    private List<InvitationRecord> LoadSnapshot()
    {
        byte[] bytes = _directory.ReadOrEmpty(_snapshotPath);
        if (bytes.Length == 0)
        {
            return [];
        }

        SnapshotEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<SnapshotEnvelope>(bytes, SerializerOptions);
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("The invitation snapshot is not valid JSON for schema version 1.", exception);
        }

        if (envelope is null || envelope.Version != SnapshotSchemaVersion || envelope.Invitations is null)
        {
            throw new InvalidDataException("The invitation snapshot has a missing or unsupported schema version or no invitation list.");
        }

        var result = new List<InvitationRecord>(envelope.Invitations.Count);
        var ids = new HashSet<InvitationId>();
        var digests = new HashSet<InvitationTokenDigest>();
        foreach (InvitationDto? dto in envelope.Invitations)
        {
            if (dto is null)
            {
                throw new InvalidDataException("The invitation snapshot contains a null record.");
            }

            InvitationRecord record = FromDto(dto);
            if (!ids.Add(record.Id) || !digests.Add(record.TokenDigest))
            {
                throw new InvalidDataException("The invitation snapshot contains a duplicate identifier or token digest.");
            }

            result.Add(record);
        }

        return result;
    }

    private void CommitSnapshot(List<InvitationRecord> records, CancellationToken cancellationToken)
    {
        var envelope = new SnapshotEnvelope
        {
            Version = SnapshotSchemaVersion,
            Invitations = records.Select(record => (InvitationDto?)ToDto(record)).ToList(),
        };
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(envelope, SerializerOptions);
        _directory.WriteAtomic(_snapshotPath, json, cancellationToken);
    }

    private static InvitationRecord FromDto(InvitationDto dto)
    {
        if (dto.Id is null || dto.TokenDigest is null || dto.MembershipId is null || dto.IssuerId is null
            || dto.Permissions is null || dto.CreatedAt is null || dto.ExpiresAt is null || dto.MaxUses is null || dto.Uses is null)
        {
            throw new InvalidDataException("The invitation snapshot contains a record with a missing required field.");
        }

        if (!InvitationId.TryParse(dto.Id, out InvitationId id)
            || !InvitationTokenDigest.TryParse(dto.TokenDigest, out InvitationTokenDigest digest)
            || !MembershipId.TryParse(dto.MembershipId, out MembershipId membershipId)
            || !IdentityId.TryParse(dto.IssuerId, out IdentityId issuerId)
            || !MembershipPermissionRules.IsDefined((MembershipPermissions)dto.Permissions.Value))
        {
            throw new InvalidDataException("The invitation snapshot contains a record with an invalid identifier, digest or permission set.");
        }

        try
        {
            return new InvitationRecord(id, digest, membershipId, issuerId, (MembershipPermissions)dto.Permissions.Value,
                dto.CreatedAt.Value, dto.ExpiresAt.Value, dto.MaxUses.Value, dto.Uses.Value, dto.RevokedAt);
        }
        catch (IdentityValidationException exception)
        {
            throw new InvalidDataException("The invitation snapshot contains a record that violates invitation invariants.", exception);
        }
    }

    private static InvitationDto ToDto(InvitationRecord record) => new()
    {
        Id = record.Id.Value,
        TokenDigest = record.TokenDigest.Value,
        MembershipId = record.MembershipId.Value,
        IssuerId = record.IssuerId.Value,
        Permissions = (uint)record.Permissions,
        CreatedAt = record.CreatedAt,
        ExpiresAt = record.ExpiresAt,
        MaxUses = record.MaxUses,
        Uses = record.Uses,
        RevokedAt = record.RevokedAt,
    };

    private sealed class SnapshotEnvelope
    {
        public int Version { get; set; }

        public List<InvitationDto?>? Invitations { get; set; }
    }

    private sealed class InvitationDto
    {
        public string? Id { get; set; }

        public string? TokenDigest { get; set; }

        public string? MembershipId { get; set; }

        public string? IssuerId { get; set; }

        public uint? Permissions { get; set; }

        public DateTimeOffset? CreatedAt { get; set; }

        public DateTimeOffset? ExpiresAt { get; set; }

        public int? MaxUses { get; set; }

        public int? Uses { get; set; }

        public DateTimeOffset? RevokedAt { get; set; }
    }
}
