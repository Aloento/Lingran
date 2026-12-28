namespace TsubasaSharp.V1.Nodes;

/// <summary>A node whose definition changed between two snapshots, with the JSON field names that differ.</summary>
public sealed class Ts1ChangedNode
{
    internal Ts1ChangedNode(Ts1Node before, Ts1Node after, IReadOnlyList<string> changedFields)
    {
        Before = before;
        After = after;
        ChangedFields = changedFields;
    }

    /// <summary>The node identifier, equal in both versions.</summary>
    public string NodeId => Before.Id;
    /// <summary>The node as it was in the earlier snapshot.</summary>
    public Ts1Node Before { get; }
    /// <summary>The node as it is in the later snapshot.</summary>
    public Ts1Node After { get; }
    /// <summary>Changed schema field names in fixed order: displayName, region, credentialId, endpoint, carriers.</summary>
    public IReadOnlyList<string> ChangedFields { get; }
}

/// <summary>Immutable content comparison between two snapshots. Notes, timestamps and sequence numbers are not content.</summary>
public sealed class Ts1SnapshotComparison
{
    private static readonly IReadOnlyList<Ts1Node> NoNodes = Array.AsReadOnly(Array.Empty<Ts1Node>());
    private static readonly IReadOnlyList<Ts1ChangedNode> NoChangedNodes = Array.AsReadOnly(Array.Empty<Ts1ChangedNode>());

    private Ts1SnapshotComparison(
        Ts1Snapshot? before,
        Ts1Snapshot after,
        IReadOnlyList<Ts1Node> addedNodes,
        IReadOnlyList<Ts1Node> removedNodes,
        IReadOnlyList<Ts1ChangedNode> changedNodes,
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
    public Ts1Snapshot? Before { get; }
    /// <summary>The later snapshot.</summary>
    public Ts1Snapshot After { get; }
    /// <summary>Nodes present only in <see cref="After"/> in manifest order.</summary>
    public IReadOnlyList<Ts1Node> AddedNodes { get; }
    /// <summary>Nodes present only in <see cref="Before"/> in manifest order.</summary>
    public IReadOnlyList<Ts1Node> RemovedNodes { get; }
    /// <summary>Nodes present in both snapshots whose definitions differ, in earlier manifest order.</summary>
    public IReadOnlyList<Ts1ChangedNode> ChangedNodes { get; }
    /// <summary>Number of nodes whose complete definition is identical.</summary>
    public int UnchangedNodeCount { get; }
    /// <summary>Whether the optional policy binding differs (including its addition or removal).</summary>
    public bool PolicyBindingChanged { get; }
    /// <summary>Whether any node definition or policy binding differs.</summary>
    public bool HasChanges { get; }

    /// <summary>Computes a deterministic deep comparison. The same node identifier with different fields is a change, not a duplicate.</summary>
    public static Ts1SnapshotComparison Compare(Ts1Snapshot? before, Ts1Snapshot after)
    {
        ArgumentNullException.ThrowIfNull(after);
        var earlier = new Dictionary<string, Ts1Node>(StringComparer.Ordinal);
        var later = new Dictionary<string, Ts1Node>(StringComparer.Ordinal);
        if (before is not null)
        {
            foreach (Ts1Node node in before.Manifest.Nodes) earlier.Add(node.Id, node);
        }

        foreach (Ts1Node node in after.Manifest.Nodes) later.Add(node.Id, node);

        var added = new List<Ts1Node>();
        foreach (Ts1Node node in after.Manifest.Nodes)
        {
            if (!earlier.ContainsKey(node.Id)) added.Add(node);
        }

        var removed = new List<Ts1Node>();
        var changed = new List<Ts1ChangedNode>();
        int unchanged = 0;
        if (before is not null)
        {
            foreach (Ts1Node oldNode in before.Manifest.Nodes)
            {
                if (!later.TryGetValue(oldNode.Id, out Ts1Node? newNode))
                {
                    removed.Add(oldNode);
                    continue;
                }

                if (oldNode.Equals(newNode))
                {
                    unchanged++;
                    continue;
                }

                changed.Add(new Ts1ChangedNode(oldNode, newNode, ChangedFields(oldNode, newNode)));
            }
        }

        return new Ts1SnapshotComparison(
            before,
            after,
            added.Count == 0 ? NoNodes : Array.AsReadOnly(added.ToArray()),
            removed.Count == 0 ? NoNodes : Array.AsReadOnly(removed.ToArray()),
            changed.Count == 0 ? NoChangedNodes : Array.AsReadOnly(changed.ToArray()),
            unchanged);
    }

    private static IReadOnlyList<string> ChangedFields(Ts1Node before, Ts1Node after)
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
public sealed class Ts1SnapshotPreview
{
    internal Ts1SnapshotPreview(Ts1Snapshot? baseSnapshot, Ts1Snapshot candidate, Guid storeIdentity)
    {
        BaseSnapshot = baseSnapshot;
        Candidate = candidate;
        StoreIdentity = storeIdentity;
        Comparison = Ts1SnapshotComparison.Compare(baseSnapshot, candidate);
    }

    /// <summary>The current snapshot when proposed, or <see langword="null"/> if the store was empty.</summary>
    public Ts1Snapshot? BaseSnapshot { get; }
    /// <summary>The complete candidate snapshot that <see cref="Ts1SnapshotStore.ConfirmAsync"/> will write.</summary>
    public Ts1Snapshot Candidate { get; }
    /// <summary>The sequence of <see cref="BaseSnapshot"/> if one exists.</summary>
    public int? BaseSequence => BaseSnapshot?.Sequence;
    /// <summary>The sequence that will be assigned on confirmation.</summary>
    public int Sequence => Candidate.Sequence;
    /// <summary>Content changes from the captured base to the candidate.</summary>
    public Ts1SnapshotComparison Comparison { get; }
    /// <summary>Whether the candidate changes any node definition or policy binding relative to the captured base.</summary>
    public bool HasChanges => Comparison.HasChanges;
    /// <summary>The older sequence restored by this candidate, or <see langword="null"/> for a normal proposal.</summary>
    public int? RollbackTarget => Candidate.RollbackTarget;
    /// <summary>Whether the candidate is a rollback copy.</summary>
    public bool IsRollback => Candidate.RollbackTarget is not null;
    internal Guid StoreIdentity { get; }

    /// <inheritdoc />
    public override string ToString() =>
        $"Ts1SnapshotPreview {{ BaseSequence = {BaseSequence?.ToString() ?? "(none)"}, Sequence = {Sequence}, HasChanges = {HasChanges} }}";
}

/// <summary>Snapshot store operation failure with a fixed machine-readable code and no untrusted data in its message.</summary>
public sealed class Ts1SnapshotException : Exception
{
    /// <summary>Creates an exception with a code such as <c>not_found</c>, <c>corrupt</c>, <c>sequence_conflict</c> or <c>preview_mismatch</c>.</summary>
    public Ts1SnapshotException(string code, Exception? innerException = null)
        : base($"TS1 snapshot operation failed ({code}).", innerException)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        Code = code;
    }

    /// <summary>Fixed machine-readable failure code.</summary>
    public string Code { get; }
}
