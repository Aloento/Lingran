using System.Globalization;
using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Nodes;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>A node row that exposes only non-secret Lingran fields.</summary>
public sealed class NodeRowViewModel : ObservableObject
{
    private readonly AppLocalizer _text;
    private readonly LingranImportNode _node;

    /// <summary>Creates a row from a snapshot or manifest node.</summary>
    public NodeRowViewModel(LingranNode node, AppLocalizer text)
        : this(FromNode(node), text)
    {
    }

    /// <summary>Creates a row from an already converted preview node.</summary>
    public NodeRowViewModel(LingranImportNode node, AppLocalizer text)
    {
        _node = node ?? throw new ArgumentNullException(nameof(node));
        _text = text ?? throw new ArgumentNullException(nameof(text));
    }

    /// <summary>The non-secret display name.</summary>
    public string DisplayName => _node.DisplayName;

    /// <summary>The region, or the localized ungrouped label.</summary>
    public string RegionText => string.IsNullOrWhiteSpace(_node.Region)
        ? _text["nodes.region.ungrouped"]
        : _node.Region;

    /// <summary>Identifiers are shown as text and never interpreted.</summary>
    public string IdText => _text.Format("nodes.node.identifier", _node.Id);

    /// <summary>The declared endpoint.</summary>
    public string EndpointText => _text.Format("nodes.node.endpoint", _node.Host, _node.Port);

    /// <summary>The optional TLS server name.</summary>
    public string ServerNameText => _node.ServerName is null
        ? string.Empty
        : _text.Format("nodes.node.serverName", _node.ServerName);

    /// <summary>Whether the SNI line should be shown.</summary>
    public bool HasServerName => !string.IsNullOrEmpty(_node.ServerName);

    /// <summary>The transport carrier labels.</summary>
    public string CarriersText => _node.Carriers.Count == 0
        ? string.Empty
        : _text.Format("nodes.node.carriers", string.Join(", ", _node.Carriers));

    /// <summary>Whether the carriers line should be shown.</summary>
    public bool HasCarriers => _node.Carriers.Count > 0;

    /// <summary>The credential reference identifier (never a token).</summary>
    public string CredentialText => _text.Format("nodes.node.credential", _node.CredentialId);

    /// <summary>Refreshes all localized properties.</summary>
    public void NotifyLanguageChanged() => OnAllPropertiesChanged();

    private static LingranImportNode FromNode(LingranNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        return new LingranImportNode(
            node.Id,
            node.DisplayName,
            node.Region,
            node.Endpoint.Host,
            node.Endpoint.Port,
            node.Endpoint.ServerName,
            node.Carriers.ToArray(),
            node.CredentialId);
    }
}

/// <summary>A snapshot list row with localized headings; the immutable model stays untouched.</summary>
public sealed class SnapshotListItemViewModel : ObservableObject
{
    private readonly AppLocalizer _text;

    /// <summary>Wraps a snapshot for the local list.</summary>
    public SnapshotListItemViewModel(LingranSnapshot snapshot, AppLocalizer text)
    {
        Snapshot = snapshot ?? throw new ArgumentNullException(nameof(snapshot));
        _text = text ?? throw new ArgumentNullException(nameof(text));
    }

    /// <summary>The immutable snapshot behind this row.</summary>
    public LingranSnapshot Snapshot { get; }

    /// <summary>The snapshot sequence number.</summary>
    public int Sequence => Snapshot.Sequence;

    /// <summary>Localized row title.</summary>
    public string Title => _text.Format("nodes.snapshots.sequence", Snapshot.Sequence);

    /// <summary>Localized node and region-group summary.</summary>
    public string Summary => _text.Format("nodes.snapshots.summary", Snapshot.Manifest.Count,
        SnapshotDetailViewModel.CountRegionGroups(Snapshot.Manifest));

    /// <summary>Localized creation timestamp.</summary>
    public string CreatedText => _text.Format("nodes.snapshots.created",
        SnapshotDetailViewModel.FormatTimestamp(Snapshot.CreatedAtUtc));

    /// <summary>Refreshes all localized properties.</summary>
    public void NotifyLanguageChanged() => OnAllPropertiesChanged();
}

/// <summary>The selected snapshot's localized detail, including its non-secret node rows.</summary>
public sealed class SnapshotDetailViewModel : ObservableObject
{
    private readonly AppLocalizer _text;
    private readonly LingranSnapshot _snapshot;
    private readonly NodeRowViewModel[] _nodes;

    /// <summary>Builds the detail presentation.</summary>
    public SnapshotDetailViewModel(LingranSnapshot snapshot, AppLocalizer text)
    {
        _snapshot = snapshot ?? throw new ArgumentNullException(nameof(snapshot));
        _text = text ?? throw new ArgumentNullException(nameof(text));
        _nodes = snapshot.Manifest.Nodes.Select(node => new NodeRowViewModel(node, text)).ToArray();
    }

    /// <summary>Localized snapshot title.</summary>
    public string Title => _text.Format("nodes.snapshots.sequence", _snapshot.Sequence);

    /// <summary>Localized node and region-group summary.</summary>
    public string Summary => _text.Format("nodes.snapshots.summary", _snapshot.Manifest.Count, RegionGroupCount);

    /// <summary>Localized creation timestamp.</summary>
    public string CreatedText => _text.Format("nodes.snapshots.created", FormatTimestamp(_snapshot.CreatedAtUtc));

    /// <summary>Localized previous sequence marker.</summary>
    public string PreviousText => _text.Format("nodes.snapshots.previous",
        _snapshot.PreviousSequence is { } previous
            ? previous.ToString(CultureInfo.InvariantCulture)
            : _text["common.none"]);

    /// <summary>Note or the localized no-note placeholder.</summary>
    public string NoteText => _snapshot.Note is { Length: > 0 } note
        ? _text.Format("nodes.snapshots.noteLabel", note)
        : _text["nodes.snapshots.noNote"];

    /// <summary>Checksum text from the snapshot.</summary>
    public string ChecksumText => _text.Format("nodes.snapshots.checksum", _snapshot.ChecksumSha256);

    /// <summary>Rollback marker text.</summary>
    public string RollbackText => _snapshot.RollbackTarget is { } target
        ? _text.Format("nodes.snapshots.rollback", target)
        : _text["nodes.snapshots.noRollback"];

    /// <summary>Policy binding text, if this snapshot has one.</summary>
    public string PolicyText => _snapshot.PolicyBinding is { } binding
        ? _text.Format("nodes.snapshots.policy", binding.Revision, binding.Sha256)
        : _text["nodes.snapshots.noPolicy"];

    /// <summary>The non-secret node rows.</summary>
    public IReadOnlyList<NodeRowViewModel> Nodes => _nodes;

    /// <summary>The number of nodes in this snapshot.</summary>
    public int NodeCount => _snapshot.Manifest.Count;

    /// <summary>The number of distinct non-empty regions, with null/empty forming one ungrouped group.</summary>
    public int RegionGroupCount => CountRegionGroups(_snapshot.Manifest);

    /// <summary>Refreshes this detail and every node row after a language switch.</summary>
    public void NotifyLanguageChanged()
    {
        OnAllPropertiesChanged();
        foreach (NodeRowViewModel node in _nodes)
        {
            node.NotifyLanguageChanged();
        }
    }

    /// <summary>Formats a UTC timestamp without local timezone inference.</summary>
    public static string FormatTimestamp(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    /// <summary>Counts distinct region labels, treating absent and empty labels as one ungrouped group.</summary>
    public static int CountRegionGroups(LingranNodeManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        HashSet<string> regions = new(StringComparer.Ordinal);
        foreach (LingranNode node in manifest.Nodes)
        {
            regions.Add(string.IsNullOrEmpty(node.Region) ? string.Empty : node.Region);
        }

        return regions.Count;
    }
}
