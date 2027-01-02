using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

public sealed class TrafficMetricsPresentationTests
{
    [Fact]
    public void TrafficPresentation_FormatsBinaryBytesAndRates()
    {
        Assert.Equal("0 B", TrafficPresentation.Bytes(0));
        Assert.Equal("0 B", TrafficPresentation.Bytes(-5));
        Assert.Equal("1023 B", TrafficPresentation.Bytes(1023));
        Assert.Equal("1.0 KiB", TrafficPresentation.Bytes(1024));
        Assert.Equal("1.5 KiB", TrafficPresentation.Bytes(1536));
        Assert.Equal("1.0 MiB", TrafficPresentation.Bytes(1024 * 1024));
        Assert.Equal("0 B/s", TrafficPresentation.Rate(0));
        Assert.Equal("0 B/s", TrafficPresentation.Rate(double.NaN));
        Assert.Equal("500 B/s", TrafficPresentation.Rate(500));
        Assert.Equal("1.5 KiB/s", TrafficPresentation.Rate(1536));
        Assert.Equal("2.0 MiB/s", TrafficPresentation.Rate(2d * 1024 * 1024));
    }

    [Fact]
    public async Task Dashboard_and_insights_show_measured_totals_speed_flows_and_node_rows()
    {
        var service = new TrafficRuntimeService();
        ShellHarness shell = TrafficTestFixtures.CreateShellWithRuntime(service);
        AppLocalizer text = shell.Text;
        service.Publish(TrafficTestFixtures.ConnectedTrafficSnapshot(1));

        DashboardPageViewModel dashboard = shell.ViewModel.Dashboard;
        InsightsPageViewModel insights = shell.ViewModel.Insights;
        Assert.Equal(6, dashboard.Metrics.Count);
        Assert.Equal(text["dashboard.metrics.activeFlows"], dashboard.Metrics[2].Label);
        Assert.Equal("3", dashboard.Metrics[2].Value);
        Assert.Equal(text["dashboard.metrics.uploaded"], dashboard.Metrics[3].Label);
        Assert.Equal("1.5 MiB", dashboard.Metrics[3].Value);
        Assert.Equal(text["dashboard.metrics.downloaded"], dashboard.Metrics[4].Label);
        Assert.Equal("2.5 MiB", dashboard.Metrics[4].Value);
        Assert.Equal(text["dashboard.metrics.speed"], dashboard.Metrics[5].Label);
        Assert.Equal("↑ 1.5 KiB/s · ↓ 2.0 KiB/s", dashboard.Metrics[5].Value);
        Assert.True(dashboard.HasTrafficNodes);
        Assert.False(dashboard.ShowTrafficEmpty);
        Assert.Equal(2, dashboard.TrafficNodes.Count);
        TrafficNodeItem first = dashboard.TrafficNodes[0];
        Assert.Equal("edge-a", first.NodeId);
        Assert.Equal("↑ 1.0 MiB · ↓ 1.0 MiB", first.TotalsText);
        Assert.Equal("↑ 1.5 KiB/s · ↓ 1.0 KiB/s", first.SpeedText);
        Assert.Equal("2", first.ActiveFlowsText);
        TrafficNodeItem second = dashboard.TrafficNodes[1];
        Assert.Equal("edge-b", second.NodeId);
        Assert.Equal("↑ 512.0 KiB · ↓ 1.5 MiB", second.TotalsText);
        Assert.Equal("↑ 0 B/s · ↓ 1.0 KiB/s", second.SpeedText);
        Assert.Equal("1", second.ActiveFlowsText);

        Assert.Equal(text["insights.liveBadge"], insights.AwaitingText);
        Assert.Equal(text["insights.overview.title"], insights.OverviewTitle);
        Assert.Equal(4, insights.Metrics.Count);
        Assert.Equal("1.5 MiB", insights.Metrics[0].Value);
        Assert.Equal("2.5 MiB", insights.Metrics[1].Value);
        Assert.Equal("↑ 1.5 KiB/s · ↓ 2.0 KiB/s", insights.Metrics[2].Value);
        Assert.Equal("3", insights.Metrics[3].Value);
        Assert.Equal(text.Format("insights.connections.total", 9), insights.TotalConnectionsText);
        Assert.True(insights.HasTrafficNodes);
        Assert.False(insights.ShowTrafficEmpty);
        Assert.Equal(2, insights.TrafficNodes.Count);
        Assert.Equal("↑ 1.0 MiB · ↓ 1.0 MiB", insights.TrafficNodes[0].TotalsText);
        Assert.Equal("↑ 512.0 KiB · ↓ 1.5 MiB", insights.TrafficNodes[1].TotalsText);

        shell.ViewModel.ToggleLanguageCommand.Execute(null);
        Assert.Equal(AppLanguage.Chinese, text.Language);
        Assert.Equal(text["dashboard.metrics.uploaded"], dashboard.Metrics[3].Label);
        Assert.Equal("1.5 MiB", dashboard.Metrics[3].Value);
        Assert.Equal(text["traffic.nodes.title"], insights.TrafficTitle);
        Assert.Equal(text["insights.liveBadge"], insights.AwaitingText);
        Assert.Equal(text["dashboard.metrics.speed"], insights.Metrics[2].Label);
        await shell.ViewModel.Runtime.DisposeAsync();
    }

    [Fact]
    public async Task Connected_zero_traffic_is_shown_as_measured_zero_not_as_missing_data()
    {
        var service = new TrafficRuntimeService();
        ShellHarness shell = TrafficTestFixtures.CreateShellWithRuntime(service);
        AppLocalizer text = shell.Text;
        service.Publish(TrafficTestFixtures.ConnectedZeroTrafficSnapshot(1));

        DashboardPageViewModel dashboard = shell.ViewModel.Dashboard;
        InsightsPageViewModel insights = shell.ViewModel.Insights;
        Assert.Equal("0", dashboard.Metrics[2].Value);
        Assert.Equal("0 B", dashboard.Metrics[3].Value);
        Assert.Equal("0 B", dashboard.Metrics[4].Value);
        Assert.Equal("↑ 0 B/s · ↓ 0 B/s", dashboard.Metrics[5].Value);
        Assert.All(dashboard.Metrics, item => Assert.NotEqual(text["common.notMeasured"], item.Value));
        Assert.Equal("0 B", insights.Metrics[0].Value);
        Assert.Equal("0 B", insights.Metrics[1].Value);
        Assert.Equal("↑ 0 B/s · ↓ 0 B/s", insights.Metrics[2].Value);
        Assert.Equal("0", insights.Metrics[3].Value);
        Assert.Equal(text.Format("insights.connections.total", 0), insights.TotalConnectionsText);
        Assert.True(dashboard.HasTrafficNodes);
        Assert.False(dashboard.ShowTrafficEmpty);
        Assert.True(insights.HasTrafficNodes);
        Assert.Equal(2, insights.TrafficNodes.Count);
        Assert.All(insights.TrafficNodes, row =>
        {
            Assert.Equal("↑ 0 B · ↓ 0 B", row.TotalsText);
            Assert.Equal("↑ 0 B/s · ↓ 0 B/s", row.SpeedText);
            Assert.Equal("0", row.ActiveFlowsText);
        });
        await shell.ViewModel.Runtime.DisposeAsync();
    }

    [Fact]
    public async Task Disconnected_pages_await_connection_and_show_no_traffic_rows()
    {
        var service = new TrafficRuntimeService();
        ShellHarness shell = TrafficTestFixtures.CreateShellWithRuntime(service);
        AppLocalizer text = shell.Text;

        DashboardPageViewModel dashboard = shell.ViewModel.Dashboard;
        InsightsPageViewModel insights = shell.ViewModel.Insights;
        Assert.Equal(6, dashboard.Metrics.Count);
        Assert.All(dashboard.Metrics, item => Assert.Equal(text["runtime.awaitingConnection"], item.Value));
        Assert.Empty(dashboard.TrafficNodes);
        Assert.False(dashboard.HasTrafficNodes);
        Assert.True(dashboard.ShowTrafficEmpty);
        Assert.Equal(text["traffic.nodes.disconnected"], dashboard.TrafficEmptyText);
        Assert.Equal(text["insights.awaiting"], insights.AwaitingText);
        Assert.All(insights.Metrics, item => Assert.Equal(text["runtime.awaitingConnection"], item.Value));
        Assert.Equal(text["runtime.awaitingConnection"], insights.TotalConnectionsText);
        Assert.Empty(insights.TrafficNodes);
        Assert.False(insights.HasTrafficNodes);
        Assert.True(insights.ShowTrafficEmpty);
        Assert.Equal(text["traffic.nodes.disconnected"], insights.TrafficEmptyText);
        Assert.Equal(5, insights.Sources.Count);
        Assert.All(insights.Sources, source =>
        {
            Assert.False(string.IsNullOrWhiteSpace(source.Title));
            Assert.False(string.IsNullOrWhiteSpace(source.Body));
        });
        Assert.Equal(text["insights.noFake"], insights.NoFake);
        Assert.Equal(text["insights.privacy"], insights.Privacy);
        await shell.ViewModel.Runtime.DisposeAsync();
    }

    [Fact]
    public async Task Tick_refreshes_dashboard_and_insights_when_traffic_changes()
    {
        var service = new TrafficRuntimeService(TrafficTestFixtures.ConnectedZeroTrafficSnapshot(1));
        ShellHarness shell = TrafficTestFixtures.CreateShellWithRuntime(service);
        DashboardPageViewModel dashboard = shell.ViewModel.Dashboard;
        InsightsPageViewModel insights = shell.ViewModel.Insights;
        Assert.Equal("0 B", insights.Metrics[0].Value);
        int notifications = 0;
        insights.PropertyChanged += (_, _) => notifications++;

        shell.ViewModel.Runtime.Tick();
        Assert.Equal(1, service.RefreshCalls);
        Assert.Equal(0, notifications);

        service.NextSnapshot = TrafficTestFixtures.ConnectedTrafficSnapshot(2);
        shell.ViewModel.Runtime.Tick();

        Assert.Equal(2, service.RefreshCalls);
        Assert.True(notifications > 0);
        Assert.Equal("1.5 MiB", dashboard.Metrics[3].Value);
        Assert.Equal("2.5 MiB", insights.Metrics[1].Value);
        Assert.Equal("↑ 1.5 KiB/s · ↓ 2.0 KiB/s", insights.Metrics[2].Value);
        Assert.Equal("3", insights.Metrics[3].Value);

        service.Publish(TrafficTestFixtures.ConnectedZeroTrafficSnapshot(3));
        Assert.Equal("0 B", insights.Metrics[0].Value);
        Assert.Equal("0 B", dashboard.Metrics[4].Value);
        await shell.ViewModel.Runtime.DisposeAsync();
        Assert.True(service.Disposed);
    }
}

internal static class TrafficTestFixtures
{
    internal static DesktopRuntimeSnapshot ConnectedTrafficSnapshot(long revision = 1)
    {
        var carrier = new DesktopRuntimeCarrier { Name = "streamcore-v1", TlsVersion = "tls1.3" };
        return new DesktopRuntimeSnapshot
        {
            State = DesktopRuntimeState.Connected,
            Revision = revision,
            StateChangedAtUtc = DateTimeOffset.UnixEpoch,
            CapturedAtUtc = DateTimeOffset.UnixEpoch,
            ConnectedAtUtc = DateTimeOffset.UnixEpoch,
            Uptime = TimeSpan.FromSeconds(42),
            Carrier = carrier,
            LocalProxy = new DesktopRuntimeLocalProxy { Address = "127.0.0.1", Port = 7890 },
            LocalProxyActiveConnections = 4,
            Exits =
            [
                new DesktopRuntimeExitSnapshot
                {
                    NodeId = "edge-a",
                    State = DesktopRuntimeExitState.Connected,
                    Health = DesktopRuntimeValidationState.Healthy,
                    Carrier = carrier,
                },
                new DesktopRuntimeExitSnapshot
                {
                    NodeId = "edge-b",
                    State = DesktopRuntimeExitState.Connected,
                    Health = DesktopRuntimeValidationState.Healthy,
                    Carrier = carrier,
                },
            ],
            Traffic = new DesktopRuntimeTrafficSnapshot
            {
                UploadedBytes = 1_572_864,
                DownloadedBytes = 2_621_440,
                UploadBytesPerSecond = 1536,
                DownloadBytesPerSecond = 2048,
                ActiveFlows = 3,
                TotalConnections = 9,
                Window = TimeSpan.FromSeconds(3),
                Nodes =
                [
                    new DesktopRuntimeNodeTrafficSnapshot
                    {
                        NodeId = "edge-a",
                        UploadedBytes = 1_048_576,
                        DownloadedBytes = 1_048_576,
                        UploadBytesPerSecond = 1536,
                        DownloadBytesPerSecond = 1024,
                        ActiveFlows = 2,
                        TotalConnections = 4,
                    },
                    new DesktopRuntimeNodeTrafficSnapshot
                    {
                        NodeId = "edge-b",
                        UploadedBytes = 524_288,
                        DownloadedBytes = 1_572_864,
                        UploadBytesPerSecond = 0,
                        DownloadBytesPerSecond = 1024,
                        ActiveFlows = 1,
                        TotalConnections = 5,
                    },
                ],
            },
        };
    }

    internal static DesktopRuntimeSnapshot ConnectedZeroTrafficSnapshot(long revision = 1) =>
        ConnectedTrafficSnapshot(revision) with
        {
            Traffic = new DesktopRuntimeTrafficSnapshot
            {
                Window = TimeSpan.FromSeconds(3),
                Nodes =
                [
                    new DesktopRuntimeNodeTrafficSnapshot { NodeId = "edge-a" },
                    new DesktopRuntimeNodeTrafficSnapshot { NodeId = "edge-b" },
                ],
            },
        };

    internal static ShellHarness CreateShellWithRuntime(IClientRuntimeService service, AppLanguage language = AppLanguage.English)
    {
        AppLocalizer text = new(language);
        string missingDirectory = Path.Combine(Path.GetTempPath(), "lingran-desktop-traffic-" + Guid.NewGuid().ToString("N"));
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, missingDirectory, runtime: service);
        return new ShellHarness(services, new MainWindowViewModel(services), text);
    }
}

internal sealed class TrafficRuntimeService : IClientRuntimeService
{
    internal TrafficRuntimeService(DesktopRuntimeSnapshot? initial = null) =>
        Snapshot = initial ?? new DesktopRuntimeSnapshot();

    public event Action<DesktopRuntimeSnapshot>? Changed;

    public DesktopRuntimeSnapshot Snapshot { get; private set; }

    internal DesktopRuntimeSnapshot? NextSnapshot { get; set; }

    internal int RefreshCalls { get; private set; }

    internal bool Disposed { get; private set; }

    internal void Publish(DesktopRuntimeSnapshot snapshot)
    {
        Snapshot = snapshot;
        Changed?.Invoke(snapshot);
    }

    public Task<DesktopRuntimeOperationResult> LoadAsync(
        string configurationJson,
        DesktopRuntimeLoadOptions? options = null,
        CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });

    public Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });

    public Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });

    public void Refresh()
    {
        RefreshCalls++;
        if (NextSnapshot is not null)
            Snapshot = NextSnapshot;
    }

    public void RequestCancel()
    {
    }

    public DesktopRuntimeNodesSnapshot GetNodesSnapshot() => new()
    {
        CapturedAtUtc = DateTimeOffset.UnixEpoch,
        IsAvailable = false,
    };

    public Task<DesktopRuntimeRulesSnapshot> GetRulesSnapshotAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeRulesSnapshot
        {
            CapturedAtUtc = DateTimeOffset.UnixEpoch,
            IsAvailable = false,
            UnavailableReason = "No validated configuration is loaded.",
        });

    public Task<DesktopRuntimeDiagnosticsSnapshot> RunDiagnosticsAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new DesktopRuntimeDiagnosticsSnapshot
        {
            CapturedAtUtc = DateTimeOffset.UnixEpoch,
            IsAvailable = false,
            UnavailableReason = "No validated configuration is loaded.",
        });

    public ValueTask DisposeAsync()
    {
        Disposed = true;
        return ValueTask.CompletedTask;
    }
}
