using System.ComponentModel;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>Insights page: measured TCP traffic and the measurement sources that are not collected yet.</summary>
public sealed class InsightsPageViewModel : PageViewModel
{
    private readonly RuntimeSessionViewModel? _runtime;
    private long _observedRevision;

    /// <summary>Creates the insights page, optionally bound to the shared live runtime session.</summary>
    public InsightsPageViewModel(AppLocalizer text, RuntimeSessionViewModel? runtime = null) : base(text)
    {
        _runtime = runtime;
        _observedRevision = runtime?.Snapshot.Revision ?? -1;
        if (_runtime is not null)
            _runtime.PropertyChanged += OnRuntimePropertyChanged;
    }

    /// <summary>Intro explaining the measured TCP traffic scope and the uncollected dimensions.</summary>
    public string Intro => Text["insights.intro"];

    /// <summary>Hero heading for the local traffic measurement overview.</summary>
    public string OverviewTitle => Text["insights.overview.title"];

    /// <summary>Short badge stating whether live traffic counters are being collected.</summary>
    public string AwaitingText => IsConnected ? Text["insights.liveBadge"] : Text["insights.awaiting"];

    /// <summary>Heading of the list of measurement sources that are not collected yet.</summary>
    public string SourcesTitle => Text["insights.sources.title"];

    /// <summary>Heading for the measured traffic card.</summary>
    public string MetricsTitle => Text["insights.traffic.title"];

    /// <summary>Measurement definition and refresh note for the traffic card.</summary>
    public string MetricsNote => Text["insights.traffic.note"];

    /// <summary>Four measured traffic tiles; each shows a real zero when connected without traffic.</summary>
    public IReadOnlyList<MetricItem> Metrics =>
    [
        new MetricItem(Text["dashboard.metrics.uploaded"], TrafficValue(traffic => TrafficPresentation.Bytes(traffic.UploadedBytes))),
        new MetricItem(Text["dashboard.metrics.downloaded"], TrafficValue(traffic => TrafficPresentation.Bytes(traffic.DownloadedBytes))),
        new MetricItem(Text["dashboard.metrics.speed"], TrafficValue(traffic => TrafficPresentation.Speed(Text, traffic.UploadBytesPerSecond, traffic.DownloadBytesPerSecond))),
        new MetricItem(Text["dashboard.metrics.activeFlows"], TrafficValue(traffic => traffic.ActiveFlows.ToString(System.Globalization.CultureInfo.InvariantCulture))),
    ];

    /// <summary>Total flows opened during the current connection, or the awaiting notice while disconnected.</summary>
    public string TotalConnectionsText => CurrentTraffic is { } traffic
        ? Text.Format("insights.connections.total", traffic.TotalConnections)
        : IsConnected ? Text["common.notMeasured"] : Text["runtime.awaitingConnection"];

    /// <summary>Heading for the per-node traffic distribution card.</summary>
    public string TrafficTitle => Text["traffic.nodes.title"];

    /// <summary>Measurement definition note for the per-node traffic distribution.</summary>
    public string TrafficNote => Text["traffic.nodes.note"];

    /// <summary>Column heading for the configured node identifier.</summary>
    public string TrafficNodeHeader => Text["traffic.nodes.node"];

    /// <summary>Column heading for cumulative upload and download totals.</summary>
    public string TrafficTotalsHeader => Text["traffic.nodes.totals"];

    /// <summary>Column heading for current windowed speeds.</summary>
    public string TrafficSpeedHeader => Text["traffic.nodes.speed"];

    /// <summary>Column heading for the active flow count.</summary>
    public string TrafficFlowsHeader => Text["traffic.nodes.flows"];

    /// <summary>Localized per-node traffic rows in configured node order.</summary>
    public IReadOnlyList<TrafficNodeItem> TrafficNodes => TrafficPresentation.Nodes(CurrentTraffic, Text);

    /// <summary>Whether at least one measured node row is available.</summary>
    public bool HasTrafficNodes => TrafficNodes.Count > 0;

    /// <summary>Whether the empty traffic text should be shown.</summary>
    public bool ShowTrafficEmpty => !HasTrafficNodes;

    /// <summary>Localized explanation shown before any node traffic is available.</summary>
    public string TrafficEmptyText => IsConnected ? Text["traffic.nodes.empty"] : Text["traffic.nodes.disconnected"];

    /// <summary>Each measurement source that is not collected yet, with its honest description.</summary>
    public IReadOnlyList<TextSection> Sources =>
    [
        new TextSection(Text["insights.live.title"], Text["insights.live.body"]),
        new TextSection(Text["insights.top.title"], Text["insights.top.body"]),
        new TextSection(Text["insights.latency.title"], Text["insights.latency.body"]),
        new TextSection(Text["insights.availability.title"], Text["insights.availability.body"]),
        new TextSection(Text["insights.logs.title"], Text["insights.logs.body"]),
    ];

    /// <summary>Local-first privacy reminder.</summary>
    public string Privacy => Text["insights.privacy"];

    /// <summary>Explicit statement that the page contains no simulated data.</summary>
    public string NoFake => Text["insights.noFake"];

    private void OnRuntimePropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (_runtime is null)
            return;
        long revision = _runtime.Snapshot.Revision;
        if (revision == _observedRevision)
            return;
        _observedRevision = revision;
        OnAllPropertiesChanged();
    }

    private bool IsConnected => _runtime?.IsConnected ?? false;

    private DesktopRuntimeTrafficSnapshot? CurrentTraffic => IsConnected ? _runtime?.Snapshot.Traffic : null;

    private string TrafficValue(Func<DesktopRuntimeTrafficSnapshot, string> format)
        => CurrentTraffic is { } traffic
            ? format(traffic)
            : IsConnected ? Text["common.notMeasured"] : Text["runtime.awaitingConnection"];
}
