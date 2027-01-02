using System.ComponentModel;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

/// <summary>Verifies the shared runtime session boundary without opening a real network connection.</summary>
public sealed class RuntimeSessionViewModelTests
{
    [Fact]
    public async Task Idle_session_requires_a_configuration_before_connecting()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(service, text);

        Assert.Equal(DesktopRuntimeState.Idle, session.State);
        Assert.Equal(text["runtime.state.idle"], session.StateText);
        Assert.Equal(text["runtime.detail.idle"], session.StateDetail);
        Assert.False(session.HasConfiguration);
        Assert.False(session.HasError);
        Assert.False(session.ConnectCommand.CanExecute(null));
        Assert.False(session.DisconnectCommand.CanExecute(null));
        Assert.False(session.CancelCommand.CanExecute(null));
        Assert.Equal("—", session.CarrierText);
        Assert.Equal("—", session.LocalProxyText);
        Assert.Equal("—", session.ActiveConnectionsText);
        Assert.Equal("—", session.UptimeText);
        Assert.Equal(text["common.notMeasured"], session.HealthText);

        service.Publish(ReadySnapshot(1));

        Assert.True(session.HasConfiguration);
        Assert.Equal(text["runtime.state.ready"], session.StateText);
        Assert.Equal(text["runtime.detail.ready"], session.StateDetail);
        Assert.Equal(text["runtime.action.connect"], session.ConnectText);
        Assert.True(session.ConnectCommand.CanExecute(null));
        Assert.False(session.DisconnectCommand.CanExecute(null));
        Assert.Equal("2 nodes · 1 exit pools · default primary", session.ConfigurationSummaryText);
        Assert.Equal(0, service.LoadCalls);
        Assert.Equal(0, service.ConnectCalls);
    }

    [Fact]
    public async Task Connect_disconnect_and_cancel_drive_the_shared_session()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(service, text);
        service.Publish(ReadySnapshot(1));
        service.OnConnect = () =>
        {
            service.Publish(ConnectedSnapshot(2));
            return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        };

        await session.ConnectCommand.ExecuteAsync();

        Assert.Equal(1, service.ConnectCalls);
        Assert.True(session.IsConnected);
        Assert.False(session.CanConnect);
        Assert.True(session.DisconnectCommand.CanExecute(null));
        Assert.Equal(text["runtime.state.connected"], session.StateText);
        Assert.Equal(text["runtime.detail.connected"], session.StateDetail);
        Assert.Equal("StreamCoreV1 · TLS 1.3", session.CarrierText);
        Assert.Equal("127.0.0.1:7890", session.LocalProxyText);
        Assert.Equal("3", session.ActiveConnectionsText);
        Assert.Equal("01:02:03", session.UptimeText);
        Assert.Equal(text["runtime.health.healthy"], session.HealthText);

        service.Publish(ConnectedSnapshot(3) with { State = DesktopRuntimeState.Loading, Uptime = null });
        Assert.True(session.CancelCommand.CanExecute(null));
        session.CancelCommand.Execute(null);
        Assert.Equal(1, service.CancelCalls);

        service.Publish(ConnectedSnapshot(4) with { State = DesktopRuntimeState.Connecting });
        Assert.True(session.CanDisconnect);
        Assert.False(session.ConnectCommand.CanExecute(null));
        service.OnDisconnect = () =>
        {
            service.Publish(ReadySnapshot(5) with { State = DesktopRuntimeState.Stopped });
            return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        };

        await session.DisconnectCommand.ExecuteAsync();

        Assert.Equal(1, service.DisconnectCalls);
        Assert.Equal(DesktopRuntimeState.Stopped, session.State);
        Assert.True(session.CanConnect);
        Assert.Equal(text["runtime.state.stopped"], session.StateText);
        Assert.Equal(text["runtime.detail.stopped"], session.StateDetail);
        Assert.Equal(text["runtime.action.connect"], session.ConnectText);
        Assert.False(session.HasError);
    }

    [Fact]
    public async Task Failed_state_is_localized_and_explains_retry_with_neutral_reference()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(service, text);
        service.Publish(new DesktopRuntimeSnapshot
        {
            State = DesktopRuntimeState.Failed,
            Revision = 1,
            Configuration = NewConfiguration(),
            Error = new DesktopRuntimeError
            {
                Kind = DesktopRuntimeErrorKind.Credential,
                Code = "desktop_runtime.secret_environment_missing",
                Message = "The environment credential reference is not set.",
                Path = "$.nodes[0].credential",
            },
        });

        Assert.True(session.HasError);
        Assert.Equal(text["runtime.error.title.credential"], session.ErrorTitle);
        Assert.Equal(text["desktop_runtime.secret_environment_missing"], session.ErrorDetail);
        Assert.Equal("desktop_runtime.secret_environment_missing · $.nodes[0].credential", session.ErrorReference);
        Assert.True(session.HasErrorReference);
        Assert.True(session.CanRetry);
        Assert.Equal(text["runtime.action.retry"], session.ConnectText);

        text.SetLanguage(AppLanguage.Chinese);

        Assert.Equal(text["runtime.error.title.credential"], session.ErrorTitle);
        Assert.Equal(text["desktop_runtime.secret_environment_missing"], session.ErrorDetail);
        Assert.Equal(text["runtime.state.failed"], session.StateText);
        Assert.Equal(text["runtime.action.retry"], session.ConnectText);
    }

    [Fact]
    public async Task Unknown_error_code_falls_back_to_the_sanitized_runtime_message()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(service, text);
        service.Publish(new DesktopRuntimeSnapshot
        {
            State = DesktopRuntimeState.Failed,
            Revision = 1,
            Error = new DesktopRuntimeError
            {
                Kind = DesktopRuntimeErrorKind.Unexpected,
                Code = "vendor.unknown_code",
                Message = "A sanitized message from the runtime.",
            },
        });

        Assert.Equal("A sanitized message from the runtime.", session.ErrorDetail);
        Assert.True(session.HasErrorReference);
        Assert.Equal("vendor.unknown_code", session.ErrorReference);
    }

    [Fact]
    public async Task Unexpected_host_failure_is_explained_and_cleared_by_the_next_snapshot()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(service, text);
        service.Publish(ReadySnapshot(1));
        service.OnConnect = () => throw new InvalidOperationException("Synthetic host failure.");

        await session.ConnectCommand.ExecuteAsync();

        Assert.True(session.HasError);
        Assert.Equal(text["runtime.error.title.unexpected"], session.ErrorTitle);
        Assert.Equal(text["runtime.error.detail.unexpected"], session.ErrorDetail);
        Assert.False(session.HasErrorReference);
        Assert.Equal(DesktopRuntimeState.Idle, session.State);

        service.Publish(ConnectedSnapshot(2));

        Assert.False(session.HasError);
        Assert.True(session.IsConnected);
    }

    [Fact]
    public void Runtime_notifications_use_the_injected_dispatcher_and_ignore_stale_revisions()
    {
        QueueDispatcher dispatcher = new();
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        RuntimeSessionViewModel session = new(service, text, dispatcher);

        service.Publish(ConnectedSnapshot(5));

        Assert.Equal(DesktopRuntimeState.Idle, session.State);
        Assert.Single(dispatcher.Pending);
        dispatcher.Drain();
        Assert.True(session.IsConnected);

        service.Publish(ReadySnapshot(4) with { State = DesktopRuntimeState.Failed });
        dispatcher.Drain();

        Assert.True(session.IsConnected);
        Assert.False(session.HasError);
        Assert.Equal(5, session.Snapshot.Revision);

        service.Publish(ConnectedSnapshot(6) with { State = DesktopRuntimeState.Loading });
        dispatcher.Drain();
        Assert.True(session.CancelCommand.CanExecute(null));
    }

    [Fact]
    public async Task Tick_refreshes_uptime_without_changing_revision_and_dispose_stops_notifications()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        RuntimeSessionViewModel session = new(service, text);
        service.Publish(ConnectedSnapshot(1));
        service.NextSnapshot = ConnectedSnapshot(1) with { Uptime = new TimeSpan(4, 5, 6) };

        session.Tick();

        Assert.Equal(1, service.RefreshCalls);
        Assert.Equal("04:05:06", session.UptimeText);
        Assert.Equal(1, session.Snapshot.Revision);

        await session.DisposeAsync();
        Assert.True(service.Disposed);
        service.Publish(ReadySnapshot(2));
        Assert.Equal(DesktopRuntimeState.Connected, session.State);
    }

    [Fact]
    public async Task Health_summary_is_not_healthy_when_any_exit_is_still_unknown()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        await using RuntimeSessionViewModel session = new(service, text);
        DesktopRuntimeSnapshot connected = ConnectedSnapshot(1);
        service.Publish(connected with
        {
            Exits =
            [
                connected.Exits[0],
                new DesktopRuntimeExitSnapshot
                {
                    NodeId = "edge-b",
                    State = DesktopRuntimeExitState.Connected,
                    Health = DesktopRuntimeValidationState.Unknown,
                },
            ],
        });

        Assert.Equal(text["common.notMeasured"], session.HealthText);
    }

    [Fact]
    public async Task Runtime_rejection_clears_the_schema_valid_claim()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(
            text,
            Path.Combine(Path.GetTempPath(), "lingran-desktop-runtime-test-" + Guid.NewGuid().ToString("N")),
            runtime: service);
        MainWindowViewModel shell = new(services);
        shell.Settings.EditorText = DesktopFixtures.ClientJson;
        shell.Settings.ValidateCommand.Execute(null);
        Assert.True(shell.Settings.IsValidResult);
        Assert.Equal(text["settings.result.validTitle"], shell.Settings.ResultTitle);

        service.OnLoad = () => Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = false });
        await shell.Settings.LoadIntoRuntimeCommand.ExecuteAsync();

        Assert.False(shell.Settings.IsValidResult);
        Assert.True(shell.Settings.IsInvalidResult);
        Assert.Equal(text["settings.result.runtimeRejectedTitle"], shell.Settings.ResultTitle);
        Assert.Equal(text["settings.result.runtimeRejectedBody"], shell.Settings.ResultBody);
        Assert.False(shell.Settings.CanLoadIntoRuntime);
        await shell.Runtime.DisposeAsync();
    }

    [Fact]
    public async Task Shell_status_and_page_actions_share_the_loaded_runtime_session()
    {
        FakeRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(
            text,
            Path.Combine(Path.GetTempPath(), "lingran-desktop-runtime-test-" + Guid.NewGuid().ToString("N")),
            runtime: service);
        MainWindowViewModel shell = new(services);

        Assert.Equal(text["runtime.state.idle"], shell.ConnectionStateText);
        Assert.Equal(text["runtime.detail.idle"], shell.Dashboard.ConnectionDetail);
        Assert.False(shell.Dashboard.ConnectCommand!.CanExecute(null));

        shell.Settings.EditorText = DesktopFixtures.ClientJson;
        shell.Settings.ValidateCommand.Execute(null);
        Assert.True(shell.Settings.CanLoadIntoRuntime);
        service.OnLoad = () =>
        {
            service.Publish(ReadySnapshot(1));
            return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        };
        await shell.Settings.LoadIntoRuntimeCommand.ExecuteAsync();

        Assert.Equal(1, service.LoadCalls);
        Assert.Equal(DesktopFixtures.ClientJson, service.LastConfigurationJson);
        Assert.Equal(text["runtime.state.ready"], shell.ConnectionStateText);
        Assert.Equal(text["runtime.state.ready"], shell.Dashboard.ConnectionState);
        Assert.True(shell.Dashboard.ConnectCommand.CanExecute(null));
        Assert.True(shell.Network.ConnectCommand!.CanExecute(null));
        Assert.Equal("2 nodes · 1 exit pools · default primary", shell.Dashboard.RuntimeConfigurationText);

        service.OnConnect = () =>
        {
            service.Publish(ConnectedSnapshot(2));
            return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        };
        await shell.Dashboard.ConnectCommand.ExecuteAsync();

        Assert.Equal(text["runtime.state.connected"], shell.ConnectionStateText);
        Assert.True(shell.Dashboard.IsConnectionConnected);
        Assert.True(shell.Network.IsRuntimeConnected);
        Assert.Equal("StreamCoreV1 · TLS 1.3", shell.Dashboard.Metrics[0].Value);
        Assert.Equal("127.0.0.1:7890", shell.Network.LocalProxyText);
        Assert.Equal("2", shell.Dashboard.Metrics[2].Value);
        Assert.Equal("2.0 KiB", shell.Dashboard.Metrics[3].Value);
        Assert.Equal("4.0 KiB", shell.Dashboard.Metrics[4].Value);
        Assert.Equal("↑ 512 B/s · ↓ 1.0 KiB/s", shell.Dashboard.Metrics[5].Value);
        Assert.Equal(text["runtime.health.healthy"], shell.Dashboard.Metrics[1].Value);

        await shell.Runtime.DisposeAsync();
        Assert.True(service.Disposed);
    }

    private static DesktopRuntimeConfigSummary NewConfiguration() => new()
    {
        NodeCount = 2,
        PoolCount = 1,
        DefaultPoolId = "primary",
        LocalProxyPort = 7890,
        UsesCustomDns = false,
        RuleSetIds = ["baseline"],
        Nodes = [new("edge-a", "Edge A"), new("edge-b", null)],
    };

    private static DesktopRuntimeSnapshot ReadySnapshot(long revision) => new()
    {
        State = DesktopRuntimeState.Idle,
        Revision = revision,
        Configuration = NewConfiguration(),
    };

    private static DesktopRuntimeSnapshot ConnectedSnapshot(long revision) => ReadySnapshot(revision) with
    {
        State = DesktopRuntimeState.Connected,
            Carrier = new DesktopRuntimeCarrier { Name = "streamcore-v1", TlsVersion = "tls1.3" },
        LocalProxy = new DesktopRuntimeLocalProxy { Address = "127.0.0.1", Port = 7890 },
        Uptime = new TimeSpan(1, 2, 3),
        LocalProxyActiveConnections = 3,
        Traffic = new DesktopRuntimeTrafficSnapshot
        {
            UploadedBytes = 2048,
            DownloadedBytes = 4096,
            UploadBytesPerSecond = 512,
            DownloadBytesPerSecond = 1024,
            ActiveFlows = 2,
            TotalConnections = 5,
            Window = TimeSpan.FromSeconds(3),
            Nodes =
            [
                new DesktopRuntimeNodeTrafficSnapshot
                {
                    NodeId = "edge-a",
                    UploadedBytes = 2048,
                    DownloadedBytes = 4096,
                    UploadBytesPerSecond = 512,
                    DownloadBytesPerSecond = 1024,
                    ActiveFlows = 2,
                    TotalConnections = 5,
                },
            ],
        },
        Exits =
        [
            new DesktopRuntimeExitSnapshot
            {
                NodeId = "edge-a",
                State = DesktopRuntimeExitState.Connected,
                Health = DesktopRuntimeValidationState.Healthy,
            },
        ],
    };

    private sealed class QueueDispatcher : IUiDispatcher
    {
        public Queue<Action> Pending { get; } = new();

        public void Post(Action action) => Pending.Enqueue(action);

        public void Drain()
        {
            while (Pending.TryDequeue(out Action? action))
            {
                action();
            }
        }
    }

    private sealed class FakeRuntimeService : IClientRuntimeService
    {
        public event Action<DesktopRuntimeSnapshot>? Changed;

        public DesktopRuntimeSnapshot Snapshot { get; private set; } = new();

        public DesktopRuntimeSnapshot? NextSnapshot { get; set; }

        public Func<Task<DesktopRuntimeOperationResult>>? OnLoad { get; set; }

        public Func<Task<DesktopRuntimeOperationResult>>? OnConnect { get; set; }

        public Func<Task<DesktopRuntimeOperationResult>>? OnDisconnect { get; set; }

        public int LoadCalls { get; private set; }

        public int ConnectCalls { get; private set; }

        public int DisconnectCalls { get; private set; }

        public int RefreshCalls { get; private set; }

        public int CancelCalls { get; private set; }

        public bool Disposed { get; private set; }

        public string? LastConfigurationJson { get; private set; }

        public DesktopRuntimeNodesSnapshot NodesSnapshot { get; set; } = new()
        {
            CapturedAtUtc = DateTimeOffset.UnixEpoch,
            IsAvailable = false,
        };

        public Func<CancellationToken, Task<DesktopRuntimeRulesSnapshot>>? OnRules { get; set; }

        public Func<CancellationToken, Task<DesktopRuntimeDiagnosticsSnapshot>>? OnDiagnostics { get; set; }

        public int NodesCalls { get; private set; }

        public int RulesCalls { get; private set; }

        public int DiagnosticsCalls { get; private set; }

        public void Publish(DesktopRuntimeSnapshot snapshot)
        {
            Snapshot = snapshot;
            Changed?.Invoke(snapshot);
        }

        public Task<DesktopRuntimeOperationResult> LoadAsync(
            string configurationJson,
            DesktopRuntimeLoadOptions? options = null,
            CancellationToken cancellationToken = default)
        {
            LoadCalls++;
            LastConfigurationJson = configurationJson;
            return OnLoad?.Invoke() ?? Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        }

        public Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default)
        {
            ConnectCalls++;
            return OnConnect?.Invoke() ?? Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        }

        public Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default)
        {
            DisconnectCalls++;
            return OnDisconnect?.Invoke() ?? Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
        }

        public void Refresh()
        {
            RefreshCalls++;
            if (NextSnapshot is not null)
            {
                Snapshot = NextSnapshot;
            }
        }

        public void RequestCancel() => CancelCalls++;

        public DesktopRuntimeNodesSnapshot GetNodesSnapshot()
        {
            NodesCalls++;
            return NodesSnapshot;
        }

        public Task<DesktopRuntimeRulesSnapshot> GetRulesSnapshotAsync(CancellationToken cancellationToken = default)
        {
            RulesCalls++;
            return OnRules is null
                ? Task.FromResult(new DesktopRuntimeRulesSnapshot
                {
                    CapturedAtUtc = DateTimeOffset.UnixEpoch,
                    IsAvailable = false,
                    UnavailableReason = "No validated configuration is loaded.",
                })
                : OnRules(cancellationToken);
        }

        public Task<DesktopRuntimeDiagnosticsSnapshot> RunDiagnosticsAsync(CancellationToken cancellationToken = default)
        {
            DiagnosticsCalls++;
            return OnDiagnostics is null
                ? Task.FromResult(new DesktopRuntimeDiagnosticsSnapshot
                {
                    CapturedAtUtc = DateTimeOffset.UnixEpoch,
                    IsAvailable = false,
                    UnavailableReason = "No validated configuration is loaded.",
                })
                : OnDiagnostics(cancellationToken);
        }

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }
}
