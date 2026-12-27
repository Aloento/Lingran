namespace TsubasaSharp.V1.Nodes;

/// <summary>One validated, immutable TS1 node. It carries no secret; credentials are referenced by identifier.</summary>
public sealed class Ts1Node : IEquatable<Ts1Node>
{
    /// <summary>Creates a node from already materialized values and validates every field.</summary>
    public Ts1Node(
        string id,
        string displayName,
        Ts1Endpoint endpoint,
        string credentialId,
        string? region = null,
        IReadOnlyList<string>? carriers = null)
    {
        Id = Ts1Validation.NormalizeId(id, "$.node.id");
        DisplayName = Ts1Validation.NormalizeDisplayName(displayName, "$.node.displayName");
        Endpoint = endpoint ?? throw new ArgumentNullException(nameof(endpoint));
        CredentialId = Ts1Validation.NormalizeId(credentialId, "$.node.credentialId");
        Region = region is null
            ? null
            : Ts1Validation.NormalizeOptionalShortText(region, Ts1Limits.MaxRegionLength, "$.node.region");
        Carriers = Ts1Validation.NormalizeCarriers(carriers, "$.node.carriers");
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
    public Ts1Endpoint Endpoint { get; }

    /// <summary>Ordered carrier candidate names such as <c>quic</c> and <c>t1</c>; empty means unspecified.</summary>
    public IReadOnlyList<string> Carriers { get; }

    /// <summary>Value equality across every field, including carrier order.</summary>
    public bool Equals(Ts1Node? other)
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
    public override bool Equals(object? obj) => Equals(obj as Ts1Node);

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
    public override string ToString() => $"Ts1Node {{ Id = {Id}, DisplayName = {DisplayName} }}";
}
