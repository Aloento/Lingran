using System.Collections.Immutable;

namespace TsubasaSharp.Config;

/// <summary>One numeric exit destination rule: canonical CIDR prefix plus explicit allowed destination ports.</summary>
public sealed record ExitAllowRuleConfig
{
    public required string Cidr { get; init; }

    public ImmutableArray<int> Ports { get; init; } = [];

    public bool Equals(ExitAllowRuleConfig? other) =>
        other is not null
        && string.Equals(Cidr, other.Cidr, StringComparison.Ordinal)
        && ConfigModelEquality.SequenceEqual(Ports, other.Ports);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Cidr, StringComparer.Ordinal);
        hash.Add(ConfigModelEquality.SequenceHash(Ports));
        return hash.ToHashCode();
    }
}
