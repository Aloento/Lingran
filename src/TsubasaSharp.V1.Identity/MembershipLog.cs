using System.Collections.ObjectModel;

namespace TsubasaSharp.V1.Identity;

/// <summary>
/// An immutable, signature-verified record set for one membership. Adding and merging return new logs and
/// never mutate a snapshot. Records are ordered by Lamport clock and then by record identifier, so every
/// replica that holds the same set derives the same <see cref="State"/>. Signed records that are not
/// authorized remain in the log; the pure reducer ignores them. Logs with a different genesis never merge.
/// </summary>
public sealed class MembershipLog
{
    private readonly Dictionary<RecordId, MembershipRecord> _records;
    private readonly ReadOnlyCollection<MembershipRecord> _orderedRecords;
    private readonly Lazy<MembershipState> _state;

    private MembershipLog(
        MembershipId membershipId,
        RecordId genesisRecordId,
        Dictionary<RecordId, MembershipRecord> records,
        ulong maxLamport)
    {
        MembershipId = membershipId;
        GenesisRecordId = genesisRecordId;
        MaxLamport = maxLamport;
        _records = records;
        MembershipRecord[] ordered = records.Values
            .OrderBy(record => record.Lamport)
            .ThenBy(record => record.Id.Value, StringComparer.Ordinal)
            .ToArray();
        _orderedRecords = Array.AsReadOnly(ordered);
        _state = new Lazy<MembershipState>(
            () => MembershipReducer.Reduce(this),
            LazyThreadSafetyMode.ExecutionAndPublication);
    }

    /// <summary>The membership namespace of this log.</summary>
    public MembershipId MembershipId { get; }

    /// <summary>The content identifier of the unique genesis record.</summary>
    public RecordId GenesisRecordId { get; }

    /// <summary>The verified records in deterministic application order (Lamport clock, then record identifier).</summary>
    public IReadOnlyList<MembershipRecord> Records => _orderedRecords;

    /// <summary>The membership state derived by replaying every record deterministically.</summary>
    public MembershipState State => _state.Value;

    /// <summary>The greatest Lamport clock value observed in the log, including signed records the reducer ignored.</summary>
    public ulong MaxLamport { get; }

    /// <summary>The Lamport clock value to use for a new record appended to this log.</summary>
    /// <exception cref="OverflowException">The clock is exhausted.</exception>
    public ulong NextLamport => checked(MaxLamport + 1);

    /// <summary>Creates a single-record log from a verified, self-signed genesis record.</summary>
    /// <param name="genesis">The Lamport-zero Add record of the membership.</param>
    /// <exception cref="IdentityValidationException">The record is not a valid, correctly signed genesis.</exception>
    public static MembershipLog Create(MembershipRecord genesis)
    {
        ArgumentNullException.ThrowIfNull(genesis);
        if (!genesis.IsGenesis
            || genesis.Operation != MembershipOperation.Add
            || genesis.IssuerId != genesis.SubjectId
            || genesis.IssuerKey != genesis.SubjectKey
            || genesis.Permissions != MembershipPermissions.All
            || genesis.MembershipId.IsEmpty
            || !genesis.VerifySignature())
        {
            throw new IdentityValidationException("The membership genesis must be a valid, self-signed founding Add record at Lamport zero.");
        }

        var records = new Dictionary<RecordId, MembershipRecord> { [genesis.Id] = genesis };
        return new MembershipLog(genesis.MembershipId, genesis.Id, records, genesis.Lamport);
    }

    /// <summary>Adds a record after verifying its signature and membership. Adding an existing record is a no-op.</summary>
    /// <param name="record">The signed record to add.</param>
    /// <returns>This log for a duplicate, otherwise a new log containing the union.</returns>
    /// <exception cref="IdentityValidationException">The record is for another membership, attempts to replace the genesis, or has an invalid signature.</exception>
    public MembershipLog Add(MembershipRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (record.MembershipId != MembershipId)
        {
            throw new IdentityValidationException("The record belongs to a different membership.");
        }

        if (record.Lamport == 0 && record.Id != GenesisRecordId)
        {
            throw new IdentityValidationException("A Lamport-zero record other than the genesis may not be added.");
        }

        if (_records.ContainsKey(record.Id))
        {
            return this;
        }

        if (!record.VerifySignature())
        {
            throw new IdentityValidationException("The membership record signature is invalid.");
        }

        var records = new Dictionary<RecordId, MembershipRecord>(_records) { [record.Id] = record };
        return new MembershipLog(MembershipId, GenesisRecordId, records, Math.Max(MaxLamport, record.Lamport));
    }

    /// <summary>Computes the set union of two logs with the same membership identifier and genesis record.</summary>
    /// <param name="other">Another valid log for the same membership.</param>
    /// <returns>This log if the other adds nothing, otherwise a new log containing all records from both logs.</returns>
    /// <exception cref="IdentityValidationException">The logs have different memberships, genesis records or <paramref name="other"/> is null.</exception>
    public MembershipLog Merge(MembershipLog other)
    {
        ArgumentNullException.ThrowIfNull(other);
        if (other.MembershipId != MembershipId || other.GenesisRecordId != GenesisRecordId)
        {
            throw new IdentityValidationException("Membership logs can be merged only when their membership identifier and genesis record are identical.");
        }

        if (ReferenceEquals(this, other))
        {
            return this;
        }

        var union = new Dictionary<RecordId, MembershipRecord>(_records);
        foreach ((RecordId id, MembershipRecord record) in other._records)
        {
            union.TryAdd(id, record);
        }

        if (union.Count == _records.Count)
        {
            return this;
        }

        return new MembershipLog(MembershipId, GenesisRecordId, union, Math.Max(MaxLamport, other.MaxLamport));
    }

    /// <summary>Builds a log from an arbitrary record collection, requiring exactly one unique genesis record.</summary>
    /// <param name="records">All records believed to belong to the membership, in any order, with possible duplicates.</param>
    /// <exception cref="IdentityValidationException">There is no genesis, several conflicting genesis candidates, or an invalid record.</exception>
    public static MembershipLog FromRecords(IEnumerable<MembershipRecord> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        MembershipRecord? genesis = null;
        var list = new List<MembershipRecord>();
        foreach (MembershipRecord record in records)
        {
            ArgumentNullException.ThrowIfNull(record);
            if (record.IsGenesis)
            {
                if (genesis is not null && genesis.Id != record.Id)
                {
                    throw new IdentityValidationException("The record collection contains conflicting genesis records.");
                }

                genesis = record;
            }

            list.Add(record);
        }

        if (genesis is null)
        {
            throw new IdentityValidationException("A membership record collection requires a genesis record.");
        }

        MembershipLog log = Create(genesis);
        foreach (MembershipRecord record in list)
        {
            if (record.Id != genesis.Id)
            {
                log = log.Add(record);
            }
        }

        return log;
    }

    /// <summary>Returns the stored record with the given identifier, or null.</summary>
    /// <param name="id">The record identifier to look up.</param>
    public MembershipRecord? FindRecord(RecordId id)
        => _records.TryGetValue(id, out MembershipRecord? record) ? record : null;
}

/// <summary>An immutable view of one member in a <see cref="MembershipState"/>, including revoked members.</summary>
public sealed class MembershipMember
{
    internal MembershipMember(
        IdentityId id,
        IdentityPublicKey publicKey,
        string displayName,
        MembershipPermissions permissions,
        bool isRevoked)
    {
        Id = id;
        PublicKey = publicKey;
        DisplayName = displayName;
        Permissions = permissions;
        IsRevoked = isRevoked;
    }

    /// <summary>The member's identity identifier, equal to <see cref="PublicKey"/>.Id.</summary>
    public IdentityId Id { get; }

    /// <summary>The member's P-256 public key.</summary>
    public IdentityPublicKey PublicKey { get; }

    /// <summary>The last applied display name.</summary>
    public string DisplayName { get; }

    /// <summary>The current permission bits (None for a revoked member).</summary>
    public MembershipPermissions Permissions { get; }

    /// <summary>True when the member has been revoked. Revocation is permanent.</summary>
    public bool IsRevoked { get; }

    /// <summary>True when the member has not been revoked.</summary>
    public bool IsActive => !IsRevoked;

    /// <summary>Tests whether this member is active and holds every permission bit in <paramref name="permission"/>.</summary>
    /// <param name="permission">The required permission bits.</param>
    public bool HasPermission(MembershipPermissions permission)
        => !IsRevoked && (Permissions & permission) == permission;
}

/// <summary>An immutable membership snapshot produced by replaying a <see cref="MembershipLog"/>.</summary>
public sealed class MembershipState
{
    private readonly ReadOnlyCollection<MembershipMember> _members;
    private readonly Dictionary<IdentityId, MembershipMember> _byId;

    internal MembershipState(
        MembershipId membershipId,
        RecordId genesisRecordId,
        ulong maxLamport,
        MembershipMember[] members)
    {
        MembershipId = membershipId;
        GenesisRecordId = genesisRecordId;
        MaxLamport = maxLamport;
        _members = Array.AsReadOnly(members);
        _byId = members.ToDictionary(member => member.Id);
    }

    /// <summary>The membership namespace.</summary>
    public MembershipId MembershipId { get; }

    /// <summary>The content identifier of the genesis record that founded the membership.</summary>
    public RecordId GenesisRecordId { get; }

    /// <summary>The greatest Lamport clock value observed while deriving this state.</summary>
    public ulong MaxLamport { get; }

    /// <summary>All known members, active and revoked, ordered by identifier. The collection cannot be modified.</summary>
    public IReadOnlyList<MembershipMember> Members => _members;

    /// <summary>Finds a member by identifier, active or revoked; returns null when absent.</summary>
    /// <param name="id">The member identifier.</param>
    public MembershipMember? FindMember(IdentityId id)
        => _byId.TryGetValue(id, out MembershipMember? member) ? member : null;

    /// <summary>True when the member exists and has not been revoked.</summary>
    /// <param name="id">The member identifier.</param>
    public bool IsActive(IdentityId id) => FindMember(id) is { IsActive: true };

    /// <summary>True when the member is active and holds every permission bit in <paramref name="permission"/>.</summary>
    /// <param name="id">The member identifier.</param>
    /// <param name="permission">The required permission bits.</param>
    public bool HasPermission(IdentityId id, MembershipPermissions permission)
        => FindMember(id) is { } member && member.HasPermission(permission);
}

/// <summary>
/// Pure, deterministic reducer for membership logs. It never trusts a record merely because it is signed:
/// Add, Update and Revoke are accepted only when the issuer is an active member holding ManageMembers and
/// the operation preserves the invariant that at least one active manager remains. Records that fail these
/// conditions are ignored without throwing, so replicas holding the same record set always converge.
/// </summary>
public static class MembershipReducer
{
    /// <summary>Replays the ordered records of a log and returns an immutable membership snapshot.</summary>
    /// <param name="log">The signature-verified log to reduce.</param>
    /// <exception cref="IdentityValidationException">The log does not contain its matching genesis record.</exception>
    public static MembershipState Reduce(MembershipLog log)
    {
        ArgumentNullException.ThrowIfNull(log);
        MembershipRecord? genesis = null;
        foreach (MembershipRecord record in log.Records)
        {
            if (record.Id == log.GenesisRecordId)
            {
                genesis = record;
                break;
            }
        }

        if (genesis is null || !genesis.IsGenesis)
        {
            throw new IdentityValidationException("The membership log has no matching genesis record.");
        }

        var members = new Dictionary<IdentityId, MutableMember>
        {
            [genesis.SubjectId] = new MutableMember(
                genesis.SubjectId, genesis.SubjectKey, genesis.DisplayName, genesis.Permissions, isRevoked: false),
        };

        foreach (MembershipRecord record in log.Records)
        {
            if (record.Id == genesis.Id || !IsActiveManager(members, record.IssuerId))
            {
                continue;
            }

            if (record.Operation == MembershipOperation.Add)
            {
                if (members.ContainsKey(record.SubjectId))
                {
                    continue;
                }

                members.Add(record.SubjectId, new MutableMember(
                    record.SubjectId, record.SubjectKey, record.DisplayName, record.Permissions, isRevoked: false));
            }
            else if (record.Operation == MembershipOperation.Update)
            {
                if (!members.TryGetValue(record.SubjectId, out MutableMember? existing) || existing.IsRevoked)
                {
                    continue;
                }

                bool losesManager = HasManagerBit(existing.Permissions) && !HasManagerBit(record.Permissions);
                if (losesManager && !HasOtherActiveManager(members, existing.Id))
                {
                    continue;
                }

                existing.DisplayName = record.DisplayName;
                existing.Permissions = record.Permissions;
            }
            else
            {
                if (!members.TryGetValue(record.SubjectId, out MutableMember? existing) || existing.IsRevoked)
                {
                    continue;
                }

                if (HasManagerBit(existing.Permissions) && !HasOtherActiveManager(members, existing.Id))
                {
                    continue;
                }

                existing.IsRevoked = true;
                existing.Permissions = MembershipPermissions.None;
            }
        }

        MembershipMember[] snapshot = members.Values
            .OrderBy(member => member.Id.Value, StringComparer.Ordinal)
            .Select(member => new MembershipMember(
                member.Id, member.PublicKey, member.DisplayName, member.Permissions, member.IsRevoked))
            .ToArray();
        return new MembershipState(log.MembershipId, log.GenesisRecordId, log.MaxLamport, snapshot);
    }

    private static bool HasManagerBit(MembershipPermissions permissions)
        => (permissions & MembershipPermissions.ManageMembers) != 0;

    private static bool IsActiveManager(Dictionary<IdentityId, MutableMember> members, IdentityId id)
        => members.TryGetValue(id, out MutableMember? member)
            && !member.IsRevoked
            && HasManagerBit(member.Permissions);

    private static bool HasOtherActiveManager(Dictionary<IdentityId, MutableMember> members, IdentityId excluded)
    {
        foreach (MutableMember member in members.Values)
        {
            if (member.Id != excluded && !member.IsRevoked && HasManagerBit(member.Permissions))
            {
                return true;
            }
        }

        return false;
    }

    private sealed class MutableMember
    {
        public MutableMember(
            IdentityId id,
            IdentityPublicKey publicKey,
            string displayName,
            MembershipPermissions permissions,
            bool isRevoked)
        {
            Id = id;
            PublicKey = publicKey;
            DisplayName = displayName;
            Permissions = permissions;
            IsRevoked = isRevoked;
        }

        public IdentityId Id { get; }
        public IdentityPublicKey PublicKey { get; }
        public string DisplayName { get; set; }
        public MembershipPermissions Permissions { get; set; }
        public bool IsRevoked { get; set; }
    }
}
