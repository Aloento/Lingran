namespace TsubasaSharp.Mesh;

/// <summary>
/// Domain model of a mesh node record: version, endpoints, neighbors, wanted peers and
/// opaque runtime bytes.
/// TODO(v1): the legacy wire codec and signing helpers were removed in Phase 0; the
/// encoding, signature domain and check value must be redesigned for the TS1 control
/// plane before this model is built again.
/// </summary>
public sealed record MeshRecord
{
    public NodeId Node { get; init; }
    public uint Version { get; init; }
    public IReadOnlyList<MeshRecordEndpoint> Endpoints { get; init; } = [];
    public IReadOnlyList<MeshRecordNeighbor> Neighbors { get; init; } = [];
    /// <summary>Nodes it wants a direct way to.</summary>
    public IReadOnlyList<NodeId> Wanted { get; init; } = [];
    /// <summary>Opaque runtime program/version bytes.</summary>
    public byte[] Runs { get; init; } = [];
    public byte[] Extensions { get; init; } = [];
    public byte[] Signature { get; init; } = [];
}
