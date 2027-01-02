namespace Lingran.Nodes;

/// <summary>A node whose definition changed between two snapshots, with the JSON field names that differ.</summary>
public sealed class LingranChangedNode
{
    internal LingranChangedNode(LingranNode before, LingranNode after, IReadOnlyList<string> changedFields)
    {
        Before = before;
        After = after;
        ChangedFields = changedFields;
    }

    /// <summary>The node identifier, equal in both versions.</summary>
    public string NodeId => Before.Id;
    /// <summary>The node as it was in the earlier snapshot.</summary>
    public LingranNode Before { get; }
    /// <summary>The node as it is in the later snapshot.</summary>
    public LingranNode After { get; }
    /// <summary>Changed schema field names in fixed order: displayName, region, credentialId, endpoint, carriers.</summary>
    public IReadOnlyList<string> ChangedFields { get; }
}

/// <summary>Immutable content comparison between two snapshots. Notes, timestamps and sequence numbers are not content.</summary>
public sealed class LingranSnapshotComparison
{
    private static readonly IReadOnlyList<LingranNode> NoNodes = Array.AsReadOnly(Array.Empty<LingranNode>());
    private static readonly IReadOnlyList<LingranChangedNode> NoChangedNodes = Array.AsReadOnly(Array.Empty<LingranChangedNode>());

    private LingranSnapshotComparison(
        LingranSnapshot? before,
        LingranSnapshot after,
        IReadOnlyList<LingranNode> addedNodes,
        IReadOnlyList<LingranNode> removedNodes,
        IReadOnlyList<LingranChangedNode> changedNodes,
        int unchangedNodeCount)
    {
        Before = before;
        After = after;
        AddedNodes = addedNodes;
        RemovedNodes = removedNodes;
        ChangedNodes = changedNodes;
        UnchangedNodeCount = unchangedNodeCount;
        PolicyBindingChanged = !Equals(before?.PolicyBinding, after.PolicyBinding);
        HasChanges = addedNodes.Count > 0 || removedNodes.Count > 0 || changedNodes.Count > 0 || PolicyBindingChanged;
    }

    /// <summary>The earlier snapshot, or <see langword="null"/> when comparing against an empty baseline.</summary>
    public LingranSnapshot? Before { get; }
    /// <summary>The later snapshot.</summary>
    public LingranSnapshot After { get; }
    /// <summary>Nodes present only in <see cref="After"/> in manifest order.</summary>
    public IReadOnlyList<LingranNode> AddedNodes { get; }
    /// <summary>Nodes present only in <see cref="Before"/> in manifest order.</summary>
    public IReadOnlyList<LingranNode> RemovedNodes { get; }
    /// <summary>Nodes present in both snapshots whose definitions differ, in earlier manifest order.</summary>
    public IReadOnlyList<LingranChangedNode> ChangedNodes { get; }
    /// <summary>Number of nodes whose complete definition is identical.</summary>
    public int UnchangedNodeCount { get; }
    /// <summary>Whether the optional policy binding differs (including its addition or removal).</summary>
    public bool PolicyBindingChanged { get; }
    /// <summary>Whether any node definition or policy binding differs.</summary>
    public bool HasChanges { get; }

    /// <summary>Computes a deterministic deep comparison. The same node identifier with different fields is a change, not a duplicate.</summary>
    public static LingranSnapshotComparison Compare(LingranSnapshot? before, LingranSnapshot after)
    {
        ArgumentNullException.ThrowIfNull(after);
        var earlier = new Dictionary<string, LingranNode>(StringComparer.Ordinal);
        var later = new Dictionary<string, LingranNode>(StringComparer.Ordinal);
        if (before is not null)
        {
            foreach (LingranNode node in before.Manifest.Nodes) earlier.Add(node.Id, node);
        }

        foreach (LingranNode node in after.Manifest.Nodes) later.Add(node.Id, node);

        var added = new List<LingranNode>();
        foreach (LingranNode node in after.Manifest.Nodes)
        {
            if (!earlier.ContainsKey(node.Id)) added.Add(node);
        }

        var removed = new List<LingranNode>();
        var changed = new List<LingranChangedNode>();
        int unchanged = 0;
        if (before is not null)
        {
            foreach (LingranNode oldNode in before.Manifest.Nodes)
            {
                if (!later.TryGetValue(oldNode.Id, out LingranNode? newNode))
                {
                    removed.Add(oldNode);
                    continue;
                }

                if (oldNode.Equals(newNode))
                {
                    unchanged++;
                    continue;
                }

                changed.Add(new LingranChangedNode(oldNode, newNode, ChangedFields(oldNode, newNode)));
            }
        }

        return new LingranSnapshotComparison(
            before,
            after,
            added.Count == 0 ? NoNodes : Array.AsReadOnly(added.ToArray()),
            removed.Count == 0 ? NoNodes : Array.AsReadOnly(removed.ToArray()),
            changed.Count == 0 ? NoChangedNodes : Array.AsReadOnly(changed.ToArray()),
            unchanged);
    }

    private static IReadOnlyList<string> ChangedFields(LingranNode before, LingranNode after)
    {
        var fields = new List<string>(5);
        if (!string.Equals(before.DisplayName, after.DisplayName, StringComparison.Ordinal)) fields.Add("displayName");
        if (!string.Equals(before.Region, after.Region, StringComparison.Ordinal)) fields.Add("region");
        if (!string.Equals(before.CredentialId, after.CredentialId, StringComparison.Ordinal)) fields.Add("credentialId");
        if (!Equals(before.Endpoint, after.Endpoint)) fields.Add("endpoint");
        bool carriersEqual = before.Carriers.Count == after.Carriers.Count;
        if (carriersEqual)
        {
            for (int index = 0; index < before.Carriers.Count; index++)
            {
                if (!string.Equals(before.Carriers[index], after.Carriers[index], StringComparison.Ordinal))
                {
                    carriersEqual = false;
                    break;
                }
            }
        }

        if (!carriersEqual) fields.Add("carriers");
        return Array.AsReadOnly(fields.ToArray());
    }
}

/// <summary>A non-persisted preview produced before a snapshot change is confirmed.</summary>
public sealed class LingranSnapshotPreview
{
    internal LingranSnapshotPreview(LingranSnapshot? baseSnapshot, LingranSnapshot candidate, Guid storeIdentity)
    {
        BaseSnapshot = baseSnapshot;
        Candidate = candidate;
        StoreIdentity = storeIdentity;
        Comparison = LingranSnapshotComparison.Compare(baseSnapshot, candidate);
    }

    /// <summary>The current snapshot when proposed, or <see langword="null"/> if the store was empty.</summary>
    public LingranSnapshot? BaseSnapshot { get; }
    /// <summary>The complete candidate snapshot that <see cref="LingranSnapshotStore.ConfirmAsync"/> will write.</summary>
    public LingranSnapshot Candidate { get; }
    /// <summary>The sequence of <see cref="BaseSnapshot"/> if one exists.</summary>
    public int? BaseSequence => BaseSnapshot?.Sequence;
    /// <summary>The sequence that will be assigned on confirmation.</summary>
    public int Sequence => Candidate.Sequence;
    /// <summary>Content changes from the captured base to the candidate.</summary>
    public LingranSnapshotComparison Comparison { get; }
    /// <summary>Whether the candidate changes any node definition or policy binding relative to the captured base.</summary>
    public bool HasChanges => Comparison.HasChanges;
    /// <summary>The older sequence restored by this candidate, or <see langword="null"/> for a normal proposal.</summary>
    public int? RollbackTarget => Candidate.RollbackTarget;
    /// <summary>Whether the candidate is a rollback copy.</summary>
    public bool IsRollback => Candidate.RollbackTarget is not null;
    internal Guid StoreIdentity { get; }

    /// <inheritdoc />
    public override string ToString() =>
        $"LingranSnapshotPreview {{ BaseSequence = {BaseSequence?.ToString() ?? "(none)"}, Sequence = {Sequence}, HasChanges = {HasChanges} }}";
}

/// <summary>Snapshot store operation failure with a fixed machine-readable code and no untrusted data in its message.</summary>
public sealed class LingranSnapshotException : Exception
{
    /// <summary>Creates an exception with a code such as <c>not_found</c>, <c>corrupt</c>, <c>sequence_conflict</c> or <c>preview_mismatch</c>.</summary>
    public LingranSnapshotException(string code, Exception? innerException = null)
        : base($"Lingran snapshot operation failed ({code}).", innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    /// <summary>Fixed machine-readable failure code.</summary>
    public string Code { get; }
}
