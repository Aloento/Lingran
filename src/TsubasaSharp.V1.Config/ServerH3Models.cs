using System.Collections.Immutable;

namespace TsubasaSharp.V1.Config;

/// <summary>
/// Opt-in HTTP/3 TS1 composition. It reuses the existing TLS listener and certificate,
/// and carries an independent bearer store and TCP exit allowlist for the H3 lane.
/// </summary>
public sealed record ServerH3Config
{
    public required string EdgeExecutablePath { get; init; }

    public required string ListenerId { get; init; }

    /// <summary>Zero reuses the selected TCP listener's port number; otherwise an explicit UDP port.</summary>
    public int Port { get; init; }

    public required string TokenStoreDirectory { get; init; }

    public ImmutableArray<HttpLaneAllowRuleConfig> Allow { get; init; } = [];

    /// <summary>
    /// Explicit UDP exit opt-in. Omitted (null) leaves the H3 lane TCP-only; a configured value
    /// adds UDP with its own destination allowlist. TCP rules never authorize UDP.
    /// </summary>
    public HttpLaneUdpExitConfig? UdpExit { get; init; }

    public bool Equals(ServerH3Config? other) =>
        other is not null
        && string.Equals(EdgeExecutablePath, other.EdgeExecutablePath, StringComparison.Ordinal)
        && string.Equals(ListenerId, other.ListenerId, StringComparison.Ordinal)
        && Port == other.Port
        && string.Equals(TokenStoreDirectory, other.TokenStoreDirectory, StringComparison.Ordinal)
        && ConfigModelEquality.SequenceEqual(Allow, other.Allow)
        && Equals(UdpExit, other.UdpExit);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(EdgeExecutablePath, StringComparer.Ordinal);
        hash.Add(ListenerId, StringComparer.Ordinal);
        hash.Add(Port);
        hash.Add(TokenStoreDirectory, StringComparer.Ordinal);
        hash.Add(ConfigModelEquality.SequenceHash(Allow));
        hash.Add(UdpExit);
        return hash.ToHashCode();
    }
}
