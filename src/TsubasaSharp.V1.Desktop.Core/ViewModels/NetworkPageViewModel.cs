using TsubasaSharp.V1.Desktop.Core.Localization;
using TsubasaSharp.V1.Desktop.Core.Presentation;
using TsubasaSharp.V1.Desktop.Core.Services;
using TsubasaSharp.V1.Desktop.Core.State;

namespace TsubasaSharp.V1.Desktop.Core.ViewModels;

/// <summary>Network page: distinguishes configured intent from host runtime facts, of which there are none.</summary>
public sealed class NetworkPageViewModel : PageViewModel
{
    private readonly WorkspaceState _workspace;

    /// <summary>Creates the network page.</summary>
    public NetworkPageViewModel(AppLocalizer text, WorkspaceState workspace) : base(text)
    {
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
    }

    /// <summary>Runtime-listeners card heading.</summary>
    public string RuntimeTitle => Text["network.runtime.title"];

    /// <summary>Runtime-listeners card body.</summary>
    public string RuntimeBody => Text["network.runtime.body"];

    /// <summary>Badge that states no listener is active.</summary>
    public string RuntimeBadge => Text["network.runtime.badge"];

    /// <summary>Heading for configuration-derived values.</summary>
    public string ConfigTitle => Text["network.config.title"];

    /// <summary>Reminder that values are configuration intent only.</summary>
    public string ConfigNote => Text["network.config.note"];

    /// <summary>Whether a validated summary exists.</summary>
    public bool HasValidatedConfiguration => _workspace.HasValidatedConfiguration;

    /// <summary>Inverse empty-state flag.</summary>
    public bool HasNoValidatedConfiguration => !HasValidatedConfiguration;

    /// <summary>Shown before any configuration is validated.</summary>
    public string EmptyText => Text["network.empty"];

    /// <summary>Configuration-side network cards from the last validated summary.</summary>
    public IReadOnlyList<TextSection> ConfigSections => _workspace.ValidatedSummary is { } summary
        ? ConfigSummaryText.NetworkSections(Text, summary)
        : Array.Empty<TextSection>();

    /// <summary>Exit-pools heading.</summary>
    public string PoolsTitle => Text["network.pools.title"];

    /// <summary>Exit-pools disclaimer.</summary>
    public string PoolsNote => Text["network.pools.note"];

    /// <summary>Shown when there are no pools.</summary>
    public string PoolsEmpty => Text["network.pools.empty"];

    /// <summary>Whether the validated summary declares at least one pool.</summary>
    public bool HasPools => _workspace.ValidatedSummary is { Pools.Count: > 0 };

    /// <summary>Whether to show the no-pools empty state inside a validated summary.</summary>
    public bool HasNoPools => HasValidatedConfiguration && !HasPools;

    /// <summary>Configured pools rendered as cards.</summary>
    public IReadOnlyList<TextSection> Pools => _workspace.ValidatedSummary is { } summary
        ? ConfigSummaryText.PoolSections(Text, summary)
        : Array.Empty<TextSection>();

    /// <summary>Heading for the missing runtime facts.</summary>
    public string EvidenceTitle => Text["network.evidence.title"];

    /// <summary>Description of the real data needed for runtime state.</summary>
    public string EvidenceBody => Text["network.evidence.body"];
}
