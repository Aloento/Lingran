using System.Collections.ObjectModel;

namespace Lingran.Nodes;

/// <summary>An immutable, ordered Lingran node manifest. It never contains access tokens.</summary>
public sealed class LingranNodeManifest
{
    private readonly ReadOnlyCollection<LingranNode> _nodes;

    private LingranNodeManifest(ReadOnlyCollection<LingranNode> nodes) => _nodes = nodes;

    /// <summary>An empty manifest.</summary>
    public static LingranNodeManifest Empty { get; } = new(ReadOnlyCollection<LingranNode>.Empty);

    /// <summary>Creates a manifest, removes exact duplicate nodes and rejects conflicting duplicate identifiers.</summary>
    public static LingranNodeManifest Create(IEnumerable<LingranNode> nodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        var result = new List<LingranNode>();
        var byId = new Dictionary<string, LingranNode>(StringComparer.Ordinal);
        int index = 0;
        foreach (LingranNode? node in nodes)
        {
            if (node is null) throw new LingranFormatException("null_item", $"$.nodes[{index}]");
            if (byId.TryGetValue(node.Id, out LingranNode? existing))
            {
                if (!existing.Equals(node))
                {
                    throw new LingranFormatException("duplicate_node_id", $"$.nodes[{index}].id");
                }

                index++;
                continue;
            }

            if (result.Count >= LingranLimits.MaxNodes) throw new LingranFormatException("too_many_nodes", "$.nodes");
            byId.Add(node.Id, node);
            result.Add(node);
            index++;
        }

        return result.Count == 0 ? Empty : new LingranNodeManifest(Array.AsReadOnly(result.ToArray()));
    }

    /// <summary>Immutable nodes in manifest order.</summary>
    public IReadOnlyList<LingranNode> Nodes => _nodes;

    /// <summary>Number of nodes in the manifest.</summary>
    public int Count => _nodes.Count;

    /// <summary>Finds a node by its exact identifier, or returns <see langword="null"/>.</summary>
    public LingranNode? FindNode(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        foreach (LingranNode node in _nodes)
        {
            if (string.Equals(node.Id, id, StringComparison.Ordinal)) return node;
        }

        return null;
    }

    /// <inheritdoc />
    public override string ToString() => $"LingranNodeManifest {{ NodeCount = {Count} }}";
}
