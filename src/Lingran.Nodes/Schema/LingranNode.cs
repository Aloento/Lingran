namespace Lingran.Nodes;

/// <summary>One validated, immutable Lingran node. It carries no secret; credentials are referenced by identifier.</summary>
public sealed class LingranNode : IEquatable<LingranNode>
{
    /// <summary>Creates a node from already materialized values and validates every field.</summary>
    public LingranNode(
        string id,
        string displayName,
        LingranEndpoint endpoint,
        string credentialId,
        string? region = null,
        IReadOnlyList<string>? carriers = null)
    {
        Id = LingranValidation.NormalizeId(id, "$.node.id");
        DisplayName = LingranValidation.NormalizeDisplayName(displayName, "$.node.displayName");
        Endpoint = endpoint ?? throw new ArgumentNullException(nameof(endpoint));
        CredentialId = LingranValidation.NormalizeId(credentialId, "$.node.credentialId");
        Region = region is null
            ? null
            : LingranValidation.NormalizeOptionalShortText(region, LingranLimits.MaxRegionLength, "$.node.region");
        Carriers = LingranValidation.NormalizeCarriers(carriers, "$.node.carriers");
    }

    /// <summary>Stable, lower-case identifier unique within a manifest.</summary>
    public string Id { get; }

    /// <summary>User-facing label for this node.</summary>
    public string DisplayName { get; }

    /// <summary>Optional region or group label used for stable grouping.</summary>
    public string? Region { get; }

    /// <summary>Identifier of the credential document entry required to use this node.</summary>
    public string CredentialId { get; }

    /// <summary>Network address of the node; contains no secret.</summary>
    public LingranEndpoint Endpoint { get; }

    /// <summary>Ordered carrier candidate names such as <c>quic</c> and <c>tls-tcp</c>; empty means unspecified.</summary>
    public IReadOnlyList<string> Carriers { get; }

    /// <summary>Value equality across every field, including carrier order.</summary>
    public bool Equals(LingranNode? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        if (!string.Equals(Id, other.Id, StringComparison.Ordinal)
            || !string.Equals(DisplayName, other.DisplayName, StringComparison.Ordinal)
            || !string.Equals(Region, other.Region, StringComparison.Ordinal)
            || !string.Equals(CredentialId, other.CredentialId, StringComparison.Ordinal)
            || !Equals(Endpoint, other.Endpoint)
            || Carriers.Count != other.Carriers.Count)
        {
            return false;
        }

        for (int index = 0; index < Carriers.Count; index++)
        {
            if (!string.Equals(Carriers[index], other.Carriers[index], StringComparison.Ordinal)) return false;
        }

        return true;
    }

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as LingranNode);

    /// <inheritdoc />
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Id, StringComparer.Ordinal);
        hash.Add(DisplayName, StringComparer.Ordinal);
        hash.Add(Region, StringComparer.Ordinal);
        hash.Add(CredentialId, StringComparer.Ordinal);
        hash.Add(Endpoint);
        foreach (string carrier in Carriers) hash.Add(carrier, StringComparer.Ordinal);
        return hash.ToHashCode();
    }

    /// <inheritdoc />
    public override string ToString() => $"LingranNode {{ Id = {Id}, DisplayName = {DisplayName} }}";
}
