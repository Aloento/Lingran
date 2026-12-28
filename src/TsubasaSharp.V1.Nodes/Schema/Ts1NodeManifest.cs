using System.Collections.ObjectModel;

namespace TsubasaSharp.V1.Nodes;

/// <summary>An immutable, ordered TS1 node manifest. It never contains access tokens.</summary>
public sealed class Ts1NodeManifest
{
    private readonly ReadOnlyCollection<Ts1Node> _nodes;

    private Ts1NodeManifest(ReadOnlyCollection<Ts1Node> nodes) => _nodes = nodes;

    /// <summary>An empty manifest.</summary>
    public static Ts1NodeManifest Empty { get; } = new(ReadOnlyCollection<Ts1Node>.Empty);

    /// <summary>Creates a manifest, removes exact duplicate nodes and rejects conflicting duplicate identifiers.</summary>
    public static Ts1NodeManifest Create(IEnumerable<Ts1Node> nodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        var result = new List<Ts1Node>();
        var byId = new Dictionary<string, Ts1Node>(StringComparer.Ordinal);
        int index = 0;
        foreach (Ts1Node? node in nodes)
        {
            if (node is null) throw new Ts1FormatException("null_item", $"$.nodes[{index}]");
            if (byId.TryGetValue(node.Id, out Ts1Node? existing))
            {
                if (!existing.Equals(node))
                {
                    throw new Ts1FormatException("duplicate_node_id", $"$.nodes[{index}].id");
                }

                index++;
                continue;
            }

            if (result.Count >= Ts1Limits.MaxNodes) throw new Ts1FormatException("too_many_nodes", "$.nodes");
            byId.Add(node.Id, node);
            result.Add(node);
            index++;
        }

        return result.Count == 0 ? Empty : new Ts1NodeManifest(Array.AsReadOnly(result.ToArray()));
    }

    /// <summary>Immutable nodes in manifest order.</summary>
    public IReadOnlyList<Ts1Node> Nodes => _nodes;

    /// <summary>Number of nodes in the manifest.</summary>
    public int Count => _nodes.Count;

    /// <summary>Finds a node by its exact identifier, or returns <see langword="null"/>.</summary>
    public Ts1Node? FindNode(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        foreach (Ts1Node node in _nodes)
        {
            if (string.Equals(node.Id, id, StringComparison.Ordinal)) return node;
        }

        return null;
    }

    /// <inheritdoc />
    public override string ToString() => $"Ts1NodeManifest {{ NodeCount = {Count} }}";
}
