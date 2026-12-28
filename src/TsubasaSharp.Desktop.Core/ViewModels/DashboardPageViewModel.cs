using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Presentation;
using TsubasaSharp.Desktop.Core.State;

namespace TsubasaSharp.Desktop.Core.ViewModels;

/// <summary>Overview page: honest runtime absence, blank live metrics and the last validated summary.</summary>
public sealed class DashboardPageViewModel : PageViewModel
{
    private readonly WorkspaceState _workspace;

    /// <summary>Creates the overview page.</summary>
    public DashboardPageViewModel(AppLocalizer text, WorkspaceState workspace, NavigationService navigation)
        : base(text)
    {
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        ArgumentNullException.ThrowIfNull(navigation);
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        OpenSettingsCommand = new RelayCommand(() => navigation.Navigate(AppSection.Settings));
    }

    /// <summary>Navigates to the settings module.</summary>
    public RelayCommand OpenSettingsCommand { get; }

    /// <summary>Small uppercase eyebrow above the first card.</summary>
    public string Eyebrow => Text["dashboard.eyebrow"];

    /// <summary>Connection card label.</summary>
    public string ConnectionEyebrow => Text["dashboard.connection.eyebrow"];

    /// <summary>The only honest connection state for this slice.</summary>
    public string ConnectionState => Text["dashboard.connection.state"];

    /// <summary>Explanation of why no connection exists here.</summary>
    public string ConnectionDetail => Text["dashboard.connection.detail"];

    /// <summary>Heading for the live metric tiles.</summary>
    public string MetricsTitle => Text["dashboard.metrics.title"];

    /// <summary>Note that keeps the metric tiles from implying live data.</summary>
    public string MetricsNote => Text["dashboard.metrics.note"];

    /// <summary>Four deliberately blank metric tiles; no source is attached.</summary>
    public IReadOnlyList<MetricItem> Metrics =>
    [
        new MetricItem(Text["dashboard.metrics.carrier"], Text["common.notMeasured"]),
        new MetricItem(Text["dashboard.metrics.health"], Text["common.notMeasured"]),
        new MetricItem(Text["dashboard.metrics.connections"], Text["common.notMeasured"]),
        new MetricItem(Text["dashboard.metrics.traffic"], Text["common.notMeasured"]),
    ];

    /// <summary>Heading for the last validated summary.</summary>
    public string ConfigTitle => Text["dashboard.config.title"];

    /// <summary>Whether a validated summary exists in this session.</summary>
    public bool HasValidatedConfiguration => _workspace.HasValidatedConfiguration;

    /// <summary>Inverse of <see cref="HasValidatedConfiguration"/> for the empty state.</summary>
    public bool HasNoValidatedConfiguration => !HasValidatedConfiguration;

    /// <summary>Text shown before any configuration has passed validation.</summary>
    public string ConfigEmpty => Text["dashboard.config.empty"];

    /// <summary>Counts and default pool from the last validated summary.</summary>
    public string ValidatedSummaryText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("dashboard.config.summary", summary.NodeCount, summary.PoolCount, summary.DefaultPool)
        : string.Empty;

    /// <summary>Configured local-proxy endpoint with its not-listening disclaimer.</summary>
    public string ValidatedLocalProxyText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("dashboard.config.localProxy", summary.LocalProxyBind, summary.LocalProxyPort)
        : string.Empty;

    /// <summary>Reminder that a validated summary is display-only.</summary>
    public string ConfigNote => Text["dashboard.config.note"];

    /// <summary>Localized button label for opening the settings module.</summary>
    public string OpenSettingsText => Text["common.openSettings"];

    /// <summary>Heading for the list of missing runtime capabilities.</summary>
    public string RequiredTitle => Text["dashboard.required.title"];

    /// <summary>Bulleted list of the real host pieces still missing.</summary>
    public string RequiredBody =>
        "\u2022 " + Text["dashboard.required.item1"] + "\n" +
        "\u2022 " + Text["dashboard.required.item2"] + "\n" +
        "\u2022 " + Text["dashboard.required.item3"] + "\n" +
        "\u2022 " + Text["dashboard.required.item4"];

    /// <summary>The same requirements as individual rows for the layout.</summary>
    public IReadOnlyList<string> RequiredItems =>
    [
        Text["dashboard.required.item1"],
        Text["dashboard.required.item2"],
        Text["dashboard.required.item3"],
        Text["dashboard.required.item4"],
    ];
}
