using System.Collections.Immutable;

namespace TsubasaSharp.V1.Config;

/// <summary>
/// Opt-in authenticated application lane configuration. Omitting this section from a
/// server document leaves the cover-only host unchanged. The destination allowlist is
/// always explicit and matched by numeric address prefix and port; there is no implicit
/// allow rule and no domain-name destination.
/// </summary>
public sealed record ServerHttpLaneConfig
{
    /// <summary>Absolute origin-form request path for the TS1 HTTP lane. Defaults to /api/stream when omitted.</summary>
    public string? Path { get; init; }

    /// <summary>Absolute path of the host-local bearer token store directory.</summary>
    public required string TokenStoreDirectory { get; init; }

    /// <summary>Destination CIDR and TCP port allow rules. An empty list is invalid.</summary>
    public ImmutableArray<HttpLaneAllowRuleConfig> Allow { get; init; } = [];

    /// <summary>
    /// Explicit UDP exit opt-in. Omitted (null) leaves the lane TCP-only; a configured value
    /// adds UDP with its own destination allowlist. TCP rules never authorize UDP.
    /// </summary>
    public HttpLaneUdpExitConfig? UdpExit { get; init; }

    public bool Equals(ServerHttpLaneConfig? other) =>
        other is not null
        && string.Equals(Path, other.Path, StringComparison.Ordinal)
        && string.Equals(TokenStoreDirectory, other.TokenStoreDirectory, StringComparison.Ordinal)
        && ConfigModelEquality.SequenceEqual(Allow, other.Allow)
        && Equals(UdpExit, other.UdpExit);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Path, StringComparer.Ordinal);
        hash.Add(TokenStoreDirectory, StringComparer.Ordinal);
        hash.Add(ConfigModelEquality.SequenceHash(Allow));
        hash.Add(UdpExit);
        return hash.ToHashCode();
    }
}

/// <summary>
/// Explicit UDP exit opt-in for an authenticated lane. Its numeric CIDR-and-port allowlist
/// is independent from the lane's TCP allowlist; UDP exit is disabled when this object is omitted.
/// </summary>
public sealed record HttpLaneUdpExitConfig
{
    /// <summary>Destination CIDR and UDP port allow rules. An empty list is invalid.</summary>
    public ImmutableArray<HttpLaneAllowRuleConfig> Allow { get; init; } = [];

    public bool Equals(HttpLaneUdpExitConfig? other) =>
        other is not null && ConfigModelEquality.SequenceEqual(Allow, other.Allow);

    public override int GetHashCode() => ConfigModelEquality.SequenceHash(Allow);
}

/// <summary>One TCP exit destination rule: numeric CIDR prefix plus allowed destination ports.</summary>
public sealed record HttpLaneAllowRuleConfig
{
    public required string Cidr { get; init; }

    public ImmutableArray<int> Ports { get; init; } = [];

    public bool Equals(HttpLaneAllowRuleConfig? other) =>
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
