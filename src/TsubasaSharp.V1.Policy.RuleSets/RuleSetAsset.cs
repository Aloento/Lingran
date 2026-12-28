namespace TsubasaSharp.V1.Policy.RuleSets;

/// <summary>
/// One immutable compiled rule-set payload with the identity that a policy references. The version is
/// catalog metadata chosen by the asset producer; it is not read from the SRS payload.
/// </summary>
public sealed class RuleSetAsset
{
    private readonly byte[] _encoded;

    public RuleSetAsset(string id, string version, ReadOnlyMemory<byte> encoded)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);

        Id = id;
        Version = version;
        _encoded = encoded.ToArray();
    }

    public string Id { get; }
    public string Version { get; }

    /// <summary>Returns a defensive copy of the encoded SRS v5 payload so callers cannot mutate the asset.</summary>
    public ReadOnlyMemory<byte> Encoded => _encoded.ToArray();
}
