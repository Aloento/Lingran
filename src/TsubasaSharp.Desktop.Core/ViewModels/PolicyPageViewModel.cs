using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Presentation;
using TsubasaSharp.Desktop.Core.State;

namespace TsubasaSharp.Desktop.Core.ViewModels;

/// <summary>Policy page: declared identifiers only, with no policy engine or decisions attached.</summary>
public sealed class PolicyPageViewModel : PageViewModel
{
    private readonly WorkspaceState _workspace;

    /// <summary>Creates the policy page.</summary>
    public PolicyPageViewModel(AppLocalizer text, WorkspaceState workspace) : base(text)
    {
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
    }

    /// <summary>Policy-engine heading.</summary>
    public string EngineTitle => Text["policy.engine.title"];

    /// <summary>Policy-engine absence text.</summary>
    public string EngineBody => Text["policy.engine.body"];

    /// <summary>Engine badge.</summary>
    public string EngineBadge => Text["policy.engine.badge"];

    /// <summary>Heading of declared policy inputs.</summary>
    public string ConfigTitle => Text["policy.config.title"];

    /// <summary>Whether a validated summary exists.</summary>
    public bool HasValidatedConfiguration => _workspace.HasValidatedConfiguration;

    /// <summary>Inverse empty-state flag.</summary>
    public bool HasNoValidatedConfiguration => !HasValidatedConfiguration;

    /// <summary>Empty-state text.</summary>
    public string ConfigEmpty => Text["policy.config.empty"];

    /// <summary>Reminder that identifiers were not loaded or evaluated.</summary>
    public string ConfigNote => Text["policy.config.note"];

    /// <summary>Default pool from the validated summary.</summary>
    public string DefaultPoolText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("policy.defaultPool", summary.DefaultPool)
        : string.Empty;

    /// <summary>Rule-set identifiers from the validated summary.</summary>
    public string RuleSetsText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("policy.ruleSets", EnumText.JoinOrDash(summary.RuleSetIds))
        : string.Empty;

    /// <summary>Heading for the missing policy view data.</summary>
    public string MissingTitle => Text["policy.missing.title"];

    /// <summary>Bulleted list of data sources still absent.</summary>
    public string MissingBody =>
        "\u2022 " + Text["policy.missing.item1"] + "\n" +
        "\u2022 " + Text["policy.missing.item2"] + "\n" +
        "\u2022 " + Text["policy.missing.item3"] + "\n" +
        "\u2022 " + Text["policy.missing.item4"];

    /// <summary>The same missing inputs as individual rows for the layout.</summary>
    public IReadOnlyList<string> MissingItems =>
    [
        Text["policy.missing.item1"],
        Text["policy.missing.item2"],
        Text["policy.missing.item3"],
        Text["policy.missing.item4"],
    ];
}
