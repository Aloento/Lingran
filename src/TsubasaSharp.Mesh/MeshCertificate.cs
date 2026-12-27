namespace TsubasaSharp.Mesh;

/// <summary>
/// Domain model of a mesh membership certificate: rank, serial, rights, keys, signer,
/// display name and access lists.
/// TODO(v1): the legacy wire codec and signing helpers were removed in Phase 0; the
/// encoding, signature domain and check value must be redesigned for the TS1 control
/// plane before this model is built again.
/// </summary>
public sealed record MeshCertificate
{
    public uint Rank { get; init; }
    public uint Serial { get; init; }
    public MeshRights Rights { get; init; }
    public byte[] Ed25519PublicKey { get; init; } = [];
    public byte[] X25519PublicKey { get; init; } = [];
    public NodeId By { get; init; }
    public string Name { get; init; } = string.Empty;
    public IReadOnlyList<MeshBehindNetwork> Behind { get; init; } = [];
    public IReadOnlyList<MeshReachedAddress> Reached { get; init; } = [];
    public IReadOnlyList<MeshAllowedAccess> Allow { get; init; } = [];
    /// <summary>TODO(v1): extension bytes for the future TS1 certificate encoding; not yet specified.</summary>
    public byte[] Extensions { get; init; } = [];
    /// <summary>TODO(v1): signature under the future TS1 domain separation; empty until signed.</summary>
    public byte[] Signature { get; init; } = [];

    /// <summary>The node ID derived from <see cref="Ed25519PublicKey"/>.</summary>
    public NodeId Node => NodeId.FromEd25519PublicKey(Ed25519PublicKey);
    public bool IsInvitation => (Rights & MeshRights.Invitation) != 0;
    public bool IsGone => (Rights & MeshRights.Gone) != 0;
}
