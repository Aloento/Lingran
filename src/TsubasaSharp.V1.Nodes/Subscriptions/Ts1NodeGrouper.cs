using System.Collections.ObjectModel;

namespace TsubasaSharp.V1.Nodes;

/// <summary>A stable, immutable group of nodes that share a region label (or have none).</summary>
public sealed class Ts1NodeGroup
{
    internal Ts1NodeGroup(string? region, IReadOnlyList<Ts1Node> nodes)
    {
        Region = region;
        Nodes = nodes;
    }

    /// <summary>The original region label, or <see langword="null"/> for the ungrouped section.</summary>
    public string? Region { get; }

    /// <summary>Stable-sorted member nodes.</summary>
    public IReadOnlyList<Ts1Node> Nodes { get; }

    /// <inheritdoc />
    public override string ToString() => $"Ts1NodeGroup {{ Region = {Region ?? "(none)"}, NodeCount = {Nodes.Count} }}";
}

/// <summary>Deterministic region grouping for display. Ordering never depends on manifest input order.</summary>
public static class Ts1NodeGrouper
{
    /// <summary>
    /// Groups nodes by region (case-insensitive, ordinal ordering, ungrouped last) and orders nodes by
    /// display name (case-insensitive, ordinal tie-break) and then identifier. Input is not mutated and duplicates are retained.
    /// When a region is spelled with different casing, the ordinal-smallest spelling labels its group.
    /// </summary>
    public static IReadOnlyList<Ts1NodeGroup> Group(IEnumerable<Ts1Node> nodes)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        var buckets = new Dictionary<string, List<Ts1Node>>(StringComparer.OrdinalIgnoreCase);
        var displayRegion = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        List<Ts1Node>? ungrouped = null;

        foreach (Ts1Node? node in nodes)
        {
            if (node is null) throw new ArgumentException("Nodes must not contain null entries.", nameof(nodes));
            if (node.Region is null)
            {
                (ungrouped ??= new List<Ts1Node>()).Add(node);
                continue;
            }

            if (!buckets.TryGetValue(node.Region, out List<Ts1Node>? bucket))
            {
                bucket = new List<Ts1Node>();
                buckets.Add(node.Region, bucket);
                displayRegion.Add(node.Region, node.Region);
            }
            else if (StringComparer.Ordinal.Compare(node.Region, displayRegion[node.Region]) < 0)
            {
                // Spelling variants of one region share a bucket. Pick the ordinal-smallest
                // label so the displayed group label is independent of input order.
                displayRegion[node.Region] = node.Region;
            }

            bucket.Add(node);
        }

        static int CompareNodes(Ts1Node left, Ts1Node right)
        {
            int result = StringComparer.OrdinalIgnoreCase.Compare(left.DisplayName, right.DisplayName);
            if (result != 0) return result;
            result = StringComparer.Ordinal.Compare(left.DisplayName, right.DisplayName);
            if (result != 0) return result;
            return StringComparer.Ordinal.Compare(left.Id, right.Id);
        }

        var result = new List<Ts1NodeGroup>(buckets.Count + (ungrouped is null ? 0 : 1));
        List<string> regions = buckets.Keys.ToList();
        regions.Sort((left, right) =>
        {
            int result = StringComparer.OrdinalIgnoreCase.Compare(left, right);
            return result != 0 ? result : StringComparer.Ordinal.Compare(left, right);
        });
        foreach (string region in regions)
        {
            List<Ts1Node> bucket = buckets[region];
            bucket.Sort(CompareNodes);
            result.Add(new Ts1NodeGroup(displayRegion[region], Array.AsReadOnly(bucket.ToArray())));
        }

        if (ungrouped is not null)
        {
            ungrouped.Sort(CompareNodes);
            result.Add(new Ts1NodeGroup(null, Array.AsReadOnly(ungrouped.ToArray())));
        }

        return Array.AsReadOnly(result.ToArray());
    }
}
