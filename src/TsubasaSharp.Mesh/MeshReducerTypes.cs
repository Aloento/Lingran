namespace TsubasaSharp.Mesh;

/// <summary>One node that belongs to a mesh, with the effective values the reducer derived.</summary>
public sealed record MeshMember
{
    public NodeId NodeId { get; init; }
    public bool IsOwner { get; init; }
    /// <summary>True when this node belongs only through a certificate signed by an invitation.</summary>
    public bool IsInvitationDerived { get; init; }
    public NodeId? InvitationId { get; init; }
    public uint Rank { get; init; }
    /// <summary>Effective ordinary rights after attenuation by the signer's rights (never includes invitation/gone bits).</summary>
    public MeshRights Rights { get; init; }
    public byte[] Ed25519PublicKey { get; init; } = [];
    public byte[] X25519PublicKey { get; init; } = [];
    /// <summary>The name after duplicate-name suffixing (-2, -3, ...).</summary>
    public string Name { get; init; } = string.Empty;
    /// <summary>The name before duplicate-name suffixing.</summary>
    public string DeclaredName { get; init; } = string.Empty;
    public uint Serial { get; init; }
    /// <summary>The signer of the holding certificate (node ID, or zero for an owner-signed certificate).</summary>
    public NodeId HeldBy { get; init; }
    public MeshCertificate? HoldingCertificate { get; init; }
    /// <summary>A later self-signed certificate when only its name and reached list took effect.</summary>
    public MeshCertificate? SelfCertificate { get; init; }
    public IReadOnlyList<MeshBehindNetwork> Behind { get; init; } = [];
    public IReadOnlyList<MeshReachedAddress> Reached { get; init; } = [];
    public IReadOnlyList<MeshAllowedAccess> Allow { get; init; } = [];

    public override string ToString() => $"MeshMember({Name}, {NodeId}, rank={Rank}, rights={Rights})";
}

/// <summary>The reducer's view of one effective invitation certificate.</summary>
public sealed record MeshInvitationState
{
    public NodeId InvitationId { get; init; }
    public MeshCertificate Certificate { get; init; } = new();
    public uint Rank { get; init; }
    public uint Serial { get; init; }
    public MeshRights DeclaredRights { get; init; }
    /// <summary>Effective ordinary rights after attenuation by the signer (invitation bit omitted).</summary>
    public MeshRights Rights { get; init; }
    public bool Expired { get; init; }
    public bool Consumed { get; init; }
    public bool Revoked { get; init; }
    public bool IsActive => !Expired && !Consumed && !Revoked;
    /// <summary>The one node that joined through this invitation, when it won across all active invitations.</summary>
    public NodeId? JoinedNodeId { get; init; }
    public MeshCertificate? JoinCertificate { get; init; }

    public override string ToString() => $"MeshInvitationState({InvitationId}, rank={Rank}, active={IsActive})";
}

/// <summary>Deterministic output of <see cref="MeshReducer.Reduce"/> for one input set and time.</summary>
public sealed record MeshReducerResult
{
    public byte[] OwnerPublicKey { get; init; } = [];
    public long NowSeconds { get; init; }
    public IReadOnlyDictionary<NodeId, MeshMember> Members { get; init; } = new Dictionary<NodeId, MeshMember>();
    /// <summary>Members sorted by rank, then node ID.</summary>
    public IReadOnlyList<MeshMember> MemberList { get; init; } = [];
    public IReadOnlyList<MeshInvitationState> Invitations { get; init; } = [];
    /// <summary>The effective certificates the reducer keeps and passes on (holding, self and join certificates).</summary>
    public IReadOnlyList<MeshCertificate> KeptCertificates { get; init; } = [];
    public IReadOnlyList<MeshRecord> KeptRecords { get; init; } = [];
    /// <summary>Sorted 24-byte list entries for everything kept.</summary>
    public IReadOnlyList<MeshListEntry> HeldEntries { get; init; } = [];
    public byte[] HeldDigest { get; init; } = [];
    public MeshList HeldList { get; init; } = new();

    public bool TryGetMember(NodeId nodeId, out MeshMember? member) => Members.TryGetValue(nodeId, out member);
}

/// <summary>Helpers for the rule that a node given a later record of its own must make one with a higher version.</summary>
public static class MeshRecordVersion
{
    /// <summary>
    /// Returns <paramref name="lastMadeVersion"/> unless a record of <paramref name="self"/>
    /// with a higher version is among <paramref name="seenRecords"/>; then returns one above
    /// the highest version seen. Callers should pass signature-valid records. No secret or
    /// node key is needed: the node ID alone selects the records.
    /// </summary>
    public static uint NextIfStale(NodeId self, uint lastMadeVersion, IEnumerable<MeshRecord>? seenRecords)
    {
        uint highest = lastMadeVersion;
        if (seenRecords is not null)
        {
            foreach (var record in seenRecords)
            {
                if (record is not null && record.Node == self && record.Version > highest) highest = record.Version;
            }
        }
        if (highest == lastMadeVersion) return lastMadeVersion;
        if (highest == uint.MaxValue) throw new InvalidOperationException("no record version higher than uint.MaxValue exists");
        return highest + 1;
    }

    public static uint NextAfter(uint version)
    {
        if (version == uint.MaxValue) throw new InvalidOperationException("no record version higher than uint.MaxValue exists");
        return version + 1;
    }
}
