using System.Security.Cryptography;
using System.Text;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;
using Lingran.Nodes;

namespace Lingran.Desktop.Tests;

/// <summary>Deterministic runtime port used to verify options forwarding and snapshot-driven presentation.</summary>
internal sealed class VisibilityRuntimeService : IClientRuntimeService
{
    public event Action<DesktopRuntimeSnapshot>? Changed;

    public DesktopRuntimeSnapshot Snapshot { get; private set; } = new();

    public int LoadCalls { get; private set; }

    public string? LastConfigurationJson { get; private set; }

    public DesktopRuntimeLoadOptions? LastOptions { get; private set; }

    public int ConnectCalls { get; private set; }

    public int DisconnectCalls { get; private set; }

    public int RefreshCalls { get; private set; }

    public int CancelCalls { get; private set; }

    public bool Disposed { get; private set; }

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
        LastOptions = options;
        return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
    }

    public Task<DesktopRuntimeOperationResult> ConnectAsync(CancellationToken cancellationToken = default)
    {
        ConnectCalls++;
        return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
    }

    public Task<DesktopRuntimeOperationResult> DisconnectAsync(CancellationToken cancellationToken = default)
    {
        DisconnectCalls++;
        return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
    }

    public void Refresh() => RefreshCalls++;

    public void RequestCancel() => CancelCalls++;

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

public sealed class RuntimeVisibilityTests
{
    [Fact]
    public async Task Runtime_session_forwards_explicit_load_options_and_cancellation_to_the_service()
    {
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        RuntimeSessionViewModel session = new(service, text);
        var options = new DesktopRuntimeLoadOptions
        {
            TrustRootPath = "/example.test/trust-roots.pem",
            DnsTrustRootPath = "/example.test/dns-roots.pem",
            SecretFileRoot = "/example.test/secrets",
            RuleSetStorePath = "/example.test/rule-sets",
        };
        try
        {
            using CancellationTokenSource cancellation = new();
            DesktopRuntimeOperationResult result = await session.LoadConfigurationAsync("{}", options, cancellation.Token);

            Assert.True(result.Succeeded);
            Assert.Equal(1, service.LoadCalls);
            Assert.Equal("{}", service.LastConfigurationJson);
            Assert.Same(options, service.LastOptions);
            Assert.Equal("/example.test/trust-roots.pem", service.LastOptions?.TrustRootPath);
            Assert.Equal("/example.test/dns-roots.pem", service.LastOptions?.DnsTrustRootPath);
            Assert.Equal("/example.test/secrets", service.LastOptions?.SecretFileRoot);
            Assert.Equal("/example.test/rule-sets", service.LastOptions?.RuleSetStorePath);
        }
        finally
        {
            await session.DisposeAsync();
        }
    }

    [Fact]
    public async Task Settings_validates_runtime_option_paths_and_forwards_them_on_load()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            SettingsPageViewModel settings = shell.Settings;
            Assert.Equal(text["settings.options.title"], settings.OptionsTitle);
            Assert.Equal(text["settings.options.note"], settings.OptionsNote);
            Assert.False(settings.HasOptionsError);
            Assert.Equal(string.Empty, settings.OptionsErrorText);

            settings.EditorText = DesktopFixtures.ClientJson;
            settings.ValidateCommand.Execute(null);
            Assert.True(settings.IsValidResult);
            Assert.True(settings.CanLoadIntoRuntime);

            settings.TrustRootPath = "relative/trust-roots.pem";
            Assert.True(settings.HasOptionsError);
            Assert.Contains(settings.TrustRootLabel, settings.OptionsErrorText, StringComparison.Ordinal);
            Assert.False(settings.CanLoadIntoRuntime);
            Assert.Equal(settings.OptionsErrorText, settings.RuntimeLoadHint);

            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(0, service.LoadCalls);

            string trust = temp.Combine("trust-roots.pem");
            string dns = temp.Combine("dns-roots.pem");
            string secrets = temp.Combine("secrets");
            string rules = temp.Combine("rule-sets");
            settings.TrustRootPath = trust;
            settings.DnsTrustRootPath = dns;
            settings.SecretFileRoot = secrets;
            settings.RuleSetStorePath = rules;

            Assert.False(settings.HasOptionsError);
            Assert.True(settings.CanLoadIntoRuntime);
            Assert.Equal(text["settings.runtime.hint.valid"], settings.RuntimeLoadHint);

            await settings.LoadIntoRuntimeCommand.ExecuteAsync();

            Assert.Equal(1, service.LoadCalls);
            Assert.Equal(DesktopFixtures.ClientJson, service.LastConfigurationJson);
            Assert.NotNull(service.LastOptions);
            Assert.Equal(trust, service.LastOptions!.TrustRootPath);
            Assert.Equal(dns, service.LastOptions.DnsTrustRootPath);
            Assert.Equal(secrets, service.LastOptions.SecretFileRoot);
            Assert.Equal(rules, service.LastOptions.RuleSetStorePath);

            Assert.False(settings.CanLoadIntoRuntime);
            Assert.Equal(text["settings.runtime.loaded"], settings.RuntimeLoadHint);

            settings.RuleSetStorePath = temp.Combine("rule-sets-next");
            Assert.True(settings.CanLoadIntoRuntime);
            Assert.Equal(text["settings.runtime.hint.valid"], settings.RuntimeLoadHint);

            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(2, service.LoadCalls);
            Assert.Equal(temp.Combine("rule-sets-next"), service.LastOptions!.RuleSetStorePath);

            settings.TrustRootPath = string.Empty;
            settings.DnsTrustRootPath = string.Empty;
            settings.SecretFileRoot = string.Empty;
            settings.RuleSetStorePath = string.Empty;
            Assert.False(settings.HasOptionsError);
            Assert.True(settings.CanLoadIntoRuntime);

            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(3, service.LoadCalls);
            Assert.NotNull(service.LastOptions);
            Assert.Null(service.LastOptions!.TrustRootPath);
            Assert.Null(service.LastOptions.DnsTrustRootPath);
            Assert.Null(service.LastOptions.SecretFileRoot);
            Assert.Null(service.LastOptions.RuleSetStorePath);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public async Task Settings_reports_the_invalid_option_field_after_a_language_switch()
    {
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        RuntimeSessionViewModel session = new(service, text);
        SettingsPageViewModel settings = new(
            text,
            new ClientConfigValidationService(),
            new LocalConfigFileSource(),
            new WorkspaceState(),
            session);
        try
        {
            string relativeDirectory = "not-absolute/path";
            settings.SecretFileRoot = relativeDirectory;
            Assert.True(settings.HasOptionsError);
            string english = settings.OptionsErrorText;
            Assert.Contains(settings.SecretFileRootLabel, english, StringComparison.Ordinal);

            text.ToggleLanguage();

            Assert.Contains(settings.SecretFileRootLabel, settings.OptionsErrorText, StringComparison.Ordinal);
            Assert.NotEqual(english, settings.OptionsErrorText);
            Assert.Contains("绝对路径", settings.OptionsErrorText);
        }
        finally
        {
            await session.DisposeAsync();
        }
    }

    [Fact]
    public async Task Settings_forwards_runtime_options_to_the_real_runtime_and_recovers_after_clearing_them()
    {
        using TempDirectory temp = new();
        const string credentialHandle = "LINGRAN_UI_FLUENT_OPTIONS_TEST_TOKEN";
        string token = LingranTokenFormat.Encode(SHA256.HashData(Encoding.UTF8.GetBytes("lingran-ui-fluent-options-test-seed")));
        string? previous = Environment.GetEnvironmentVariable(credentialHandle);
        Environment.SetEnvironmentVariable(credentialHandle, token);
        AppLocalizer text = new(AppLanguage.English);
        var service = new DesktopClientRuntimeService();
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            SettingsPageViewModel settings = shell.Settings;
            settings.EditorText = BuildEnvironmentCredentialConfig(credentialHandle);
            settings.ValidateCommand.Execute(null);
            Assert.True(settings.IsValidResult);

            settings.RuleSetStorePath = temp.Combine("missing-rule-set-store");
            Assert.False(settings.HasOptionsError);
            Assert.True(settings.CanLoadIntoRuntime);

            await settings.LoadIntoRuntimeCommand.ExecuteAsync();

            Assert.True(settings.IsInvalidResult);
            Assert.Equal(text["settings.result.runtimeRejectedTitle"], settings.ResultTitle);
            Assert.True(shell.Runtime.HasError);
            Assert.Contains("desktop_runtime.policy_rule_set_store_invalid", shell.Runtime.ErrorReference);
            Assert.Equal("$.ruleSetStore", shell.Runtime.Snapshot.Error?.Path);
            Assert.DoesNotContain(temp.Path, shell.Runtime.ErrorDetail, StringComparison.Ordinal);

            settings.RuleSetStorePath = string.Empty;
            settings.ValidateCommand.Execute(null);
            Assert.True(settings.IsValidResult);
            Assert.True(settings.CanLoadIntoRuntime);

            await settings.LoadIntoRuntimeCommand.ExecuteAsync();

            Assert.True(settings.IsValidResult, shell.Runtime.ErrorReference);
            Assert.True(shell.Runtime.HasConfiguration);
            Assert.Equal(text["runtime.state.ready"], shell.Runtime.StateText);
            Assert.Equal("memory", shell.Runtime.Snapshot.ConfigSource?.Kind);
            Assert.Equal("Configuration validated and loaded.", Assert.Single(shell.Runtime.Snapshot.LogEntries, entry => entry.Code == "desktop_runtime.config_loaded").Message);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
            Environment.SetEnvironmentVariable(credentialHandle, previous);
        }
    }

    [Fact]
    public async Task Tools_page_exposes_real_runtime_snapshot_logs_diagnostics_and_capabilities()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            ToolsPageViewModel tools = shell.Tools;
            Assert.True(tools.HasRuntime);
            Assert.False(tools.ShowNotAttached);
            Assert.False(tools.HasRuntimeLogs);
            Assert.True(tools.HasNoRuntimeLogs);
            Assert.Empty(tools.RuntimeLogRows);
            Assert.Equal(text["tools.log.empty"], tools.RuntimeLogEmpty);
            Assert.False(tools.HasSnapshotDiagnostics);
            Assert.Empty(tools.RuntimeDiagnosticRows);
            Assert.Equal(text["tools.snapshot.sourceNone"], tools.SnapshotSourceText);
            Assert.Equal(VisibleCapabilities().Count, tools.CapabilityRows.Count);
            Assert.Equal(CountCapabilities(true), tools.CapabilityRows.Count(row => row.IsAvailable));
            Assert.Equal(CountCapabilities(false), tools.CapabilityRows.Count(row => row.IsUnavailable));
            Assert.Equal(
                text.Format("tools.capabilities.summary", CountCapabilities(true), CountCapabilities(false)),
                tools.CapabilitiesSummaryText);
            CarrierContractViewModel contract = tools.CarrierContract;
            Assert.Equal("StreamCore → FastTCP → TLS-TCP", contract.OrderValue);
            Assert.Equal(3, contract.Stages.Count);
            Assert.Equal(text["common.unknown"], contract.GlobalTun.Status);
            Assert.True(contract.GlobalTun.IsUnknown);

            DateTimeOffset stateChanged = new(2027, 1, 2, 3, 4, 5, TimeSpan.Zero);
            DateTimeOffset captured = new(2027, 1, 2, 3, 4, 6, TimeSpan.Zero);
            DesktopRuntimeDiagnostic warning = new("custom.unmapped", null, "Fixed detail.", DesktopRuntimeDiagnosticSeverity.Warning);
            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Failed,
                Revision = 3,
                StateChangedAtUtc = stateChanged,
                CapturedAtUtc = captured,
                ConfigSource = new DesktopRuntimeConfigSource { Kind = "file", Location = "/example.test/client.json" },
                LogEntries =
                [
                    new DesktopRuntimeLogEntry { Sequence = 1, TimestampUtc = stateChanged, Level = DesktopRuntimeLogLevel.Information, Code = "desktop_runtime.loading", Message = "Loading configuration." },
                    new DesktopRuntimeLogEntry { Sequence = 2, TimestampUtc = stateChanged.AddSeconds(1), Level = DesktopRuntimeLogLevel.Warning, Code = "desktop_runtime.cancelled", Message = "Configuration loading was cancelled." },
                    new DesktopRuntimeLogEntry { Sequence = 3, TimestampUtc = stateChanged.AddSeconds(2), Level = DesktopRuntimeLogLevel.Error, Code = "desktop_runtime.load_failed", Message = "Configuration loading failed." },
                ],
                Diagnostics =
                [
                    new DesktopRuntimeDiagnostic("config.invalid_json", "$.nodes", "The JSON document is malformed."),
                    warning,
                ],
            });

            Assert.True(tools.HasRuntimeLogs);
            Assert.False(tools.HasNoRuntimeLogs);
            Assert.Equal(3, tools.RuntimeLogRows.Count);
            Assert.Equal("desktop_runtime.load_failed", tools.RuntimeLogRows[0].Code);
            Assert.Equal("Configuration loading failed.", tools.RuntimeLogRows[0].Message);
            Assert.True(tools.RuntimeLogRows[0].IsError);
            Assert.False(tools.RuntimeLogRows[0].IsWarning);
            Assert.Equal(text["tools.log.level.error"], tools.RuntimeLogRows[0].LevelText);
            Assert.Equal("2027-01-02 03:04:07 UTC", tools.RuntimeLogRows[0].TimeText);
            Assert.Equal("desktop_runtime.cancelled", tools.RuntimeLogRows[1].Code);
            Assert.True(tools.RuntimeLogRows[1].IsWarning);
            Assert.Equal(text["tools.log.level.warning"], tools.RuntimeLogRows[1].LevelText);
            Assert.Equal("desktop_runtime.loading", tools.RuntimeLogRows[2].Code);
            Assert.True(tools.RuntimeLogRows[2].IsInformation);
            Assert.Equal(text["tools.log.level.information"], tools.RuntimeLogRows[2].LevelText);
            Assert.Equal(text.Format("tools.log.count", 3), tools.RuntimeLogCountText);

            Assert.Equal(text["runtime.state.failed"], tools.SnapshotStateText);
            Assert.Equal(text.Format("tools.snapshot.revision", 3), tools.SnapshotRevisionText);
            Assert.Equal(text.Format("tools.snapshot.stateChanged", "2027-01-02 03:04:05 UTC"), tools.SnapshotStateChangedText);
            Assert.Equal(text.Format("tools.snapshot.captured", "2027-01-02 03:04:06 UTC"), tools.SnapshotCapturedText);
            Assert.Equal(text.Format("tools.snapshot.source", "file · /example.test/client.json"), tools.SnapshotSourceText);

            Assert.True(tools.HasSnapshotDiagnostics);
            Assert.Equal(2, tools.RuntimeDiagnosticRows.Count);
            RuntimeDiagnosticRowViewModel first = tools.RuntimeDiagnosticRows[0];
            Assert.Equal("config.invalid_json", first.Code);
            Assert.Equal("$.nodes", first.PathText);
            Assert.Equal(text["config.invalid_json"], first.Message);
            Assert.True(first.IsError);
            Assert.Equal(text["tools.snapshotDiagnostics.severity.error"], first.SeverityText);
            RuntimeDiagnosticRowViewModel second = tools.RuntimeDiagnosticRows[1];
            Assert.Equal("custom.unmapped", second.Code);
            Assert.Equal("—", second.PathText);
            Assert.Equal("Fixed detail.", second.Message);
            Assert.True(second.IsWarning);
            Assert.Equal(text["tools.snapshotDiagnostics.severity.warning"], second.SeverityText);

            Assert.DoesNotContain(tools.CapabilityRows, feature => feature.Id == "http3");
            RuntimeFeatureRowViewModel systemProxy = Assert.Single(tools.CapabilityRows, feature => feature.Id == "system-proxy");
            Assert.True(systemProxy.IsUnavailable);
            Assert.Equal(text["tools.capabilities.unavailable"], systemProxy.AvailabilityText);

            shell.ToggleLanguageCommand.Execute(null);

            Assert.Equal(text["tools.log.level.error"], tools.RuntimeLogRows[0].LevelText);
            Assert.Equal(text["config.invalid_json"], tools.RuntimeDiagnosticRows[0].Message);
            Assert.Equal(text["tools.capabilities.unavailable"], tools.CapabilityRows.Single(feature => feature.Id == "system-proxy").AvailabilityText);
            Assert.Equal(text.Format("tools.snapshot.revision", 3), tools.SnapshotRevisionText);

            service.Publish(new DesktopRuntimeSnapshot { State = DesktopRuntimeState.Idle, Revision = 4 });

            Assert.False(tools.HasRuntimeLogs);
            Assert.True(tools.HasNoRuntimeLogs);
            Assert.Empty(tools.RuntimeLogRows);
            Assert.False(tools.HasSnapshotDiagnostics);
            Assert.True(tools.HasNoSnapshotDiagnostics);
            Assert.Empty(tools.RuntimeDiagnosticRows);
            Assert.Equal(text["tools.snapshot.sourceNone"], tools.SnapshotSourceText);
            Assert.Equal(text["runtime.state.idle"], tools.SnapshotStateText);
            Assert.Equal(text.Format("tools.snapshot.revision", 4), tools.SnapshotRevisionText);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public void Tools_page_without_a_runtime_still_exposes_the_compile_time_capability_boundary()
    {
        AppLocalizer text = new(AppLanguage.English);
        ToolsPageViewModel tools = new(
            text,
            new DiagnosticStatusService(Lingran.Diagnostics.DiagnosticRegistry.CreateDefault()),
            Lingran.Diagnostics.DiagnosticMessageCatalog.CreateDefault());
        Assert.False(tools.HasRuntime);
        Assert.True(tools.ShowNotAttached);
        Assert.Equal(text["tools.runtime.notAttached"], tools.NotAttachedText);
        Assert.Empty(tools.RuntimeLogRows);
        Assert.Empty(tools.RuntimeDiagnosticRows);
        Assert.Equal(VisibleCapabilities().Count, tools.CapabilityRows.Count);
        Assert.DoesNotContain(tools.CapabilityRows, row => row.Id == "http3");
        Assert.Contains(tools.CapabilityRows, row => row.Id == "transport.streamcore-tls13" && row.IsAvailable);
        Assert.Contains(tools.CapabilityRows, row => row.Id == "tun" && row.IsUnavailable);
    }

    [Fact]
    public async Task Shell_navigation_command_refresh_and_status_flags_follow_the_runtime_session()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            Assert.Equal(text["shell.commands"], shell.RuntimeCommandsLabel);
            Assert.Equal(text["shell.shortcuts"], shell.ShortcutsHint);
            Assert.True(shell.IsRuntimeIdle);
            Assert.False(shell.IsRuntimeBusy);
            Assert.False(shell.IsRuntimeConnected);
            Assert.False(shell.IsRuntimeFailed);
            Assert.True(shell.ShowShortcutsHint);
            Assert.False(shell.ReduceMotion);
            Assert.False(shell.ShowBusyAnimation);
            Assert.False(shell.ShowBusyStatic);
            Assert.False(shell.Dashboard.ShowConnectionProgress);
            Assert.False(shell.Dashboard.ShowStaticBusyNote);
            Assert.False(shell.Network.ShowRuntimeProgress);
            Assert.False(shell.Network.ShowStaticBusyNote);
            Assert.False(shell.Settings.ShowRuntimeProgress);
            Assert.False(shell.Settings.ShowStaticBusyNote);
            Assert.False(shell.Settings.ReduceMotion);
            Assert.Equal(text["shell.busyReduced"], shell.ReducedMotionNote);
            Assert.Equal(text["motion.progress.paused"], shell.Dashboard.MotionPausedText);
            Assert.Equal(text["motion.progress.paused"], shell.Network.MotionPausedText);
            Assert.Equal(text["motion.progress.paused"], shell.Settings.MotionPausedText);

            shell.UpdateWindowWidth(1360);
            Assert.True(shell.ShowShortcutsHint);
            shell.UpdateWindowWidth(980);
            Assert.False(shell.ShowShortcutsHint, "The command bar should hide its shortcut hint at compact widths.");
            shell.UpdateWindowWidth(1360);
            Assert.True(shell.ShowShortcutsHint);

            shell.NavigateCommand.Execute("Policy");
            Assert.Same(shell.Policy, shell.CurrentPage);
            Assert.Equal(AppSection.Policy, services.Navigation.CurrentSection);

            shell.NavigateCommand.Execute(AppSection.Nodes);
            Assert.Same(shell.Nodes, shell.CurrentPage);
            Assert.Equal(AppSection.Nodes, services.Navigation.CurrentSection);

            shell.NavigateCommand.Execute("not-a-section");
            Assert.Same(shell.Nodes, shell.CurrentPage);
            shell.NavigateCommand.Execute(null);
            Assert.Same(shell.Nodes, shell.CurrentPage);

            int refreshes = service.RefreshCalls;
            shell.RefreshRuntimeCommand.Execute(null);
            Assert.Equal(refreshes + 1, service.RefreshCalls);

            string englishHint = shell.ShortcutsHint;
            shell.ToggleLanguageCommand.Execute(null);
            Assert.NotEqual(englishHint, shell.ShortcutsHint);
            Assert.Equal(text["shell.shortcuts"], shell.ShortcutsHint);
            Assert.Contains("Ctrl+1–7", shell.ShortcutsHint);
            Assert.Equal(text["shell.busyReduced"], shell.ReducedMotionNote);
            Assert.Equal(text["motion.progress.paused"], shell.Dashboard.MotionPausedText);
            Assert.Equal(text["motion.progress.paused"], shell.Network.MotionPausedText);
            Assert.Equal(text["motion.progress.paused"], shell.Settings.MotionPausedText);

            service.Publish(new DesktopRuntimeSnapshot { State = DesktopRuntimeState.Connecting, Revision = 1 });
            Assert.True(shell.IsRuntimeBusy);
            Assert.False(shell.IsRuntimeIdle);
            Assert.False(shell.ShowShortcutsHint);
            Assert.Equal(text["runtime.state.connecting"], shell.ConnectionStateText);
            Assert.Equal(shell.ConnectionLabel + ": " + shell.ConnectionStateText, shell.ConnectionStatusAccessibleText);
            Assert.True(shell.ShowBusyAnimation);
            Assert.False(shell.ShowBusyStatic);
            Assert.True(shell.Dashboard.ShowConnectionProgress);
            Assert.True(shell.Network.ShowRuntimeProgress);
            Assert.True(shell.Settings.ShowRuntimeProgress);

            shell.Appearance.SetReduceMotion(true);
            Assert.True(shell.ReduceMotion);
            Assert.True(shell.Settings.ReduceMotion);
            Assert.False(shell.ShowBusyAnimation, "Reduced motion replaces the indeterminate bar with static status text.");
            Assert.True(shell.ShowBusyStatic);
            Assert.False(shell.Dashboard.ShowConnectionProgress);
            Assert.True(shell.Dashboard.ShowStaticBusyNote);
            Assert.False(shell.Network.ShowRuntimeProgress);
            Assert.True(shell.Network.ShowStaticBusyNote);
            Assert.False(shell.Settings.ShowRuntimeProgress);
            Assert.True(shell.Settings.ShowStaticBusyNote);

            shell.Settings.ReduceMotion = false;
            Assert.False(shell.ReduceMotion);
            Assert.True(shell.ShowBusyAnimation);
            Assert.False(shell.ShowBusyStatic);
            Assert.True(shell.Dashboard.ShowConnectionProgress);
            Assert.True(shell.Network.ShowRuntimeProgress);
            Assert.True(shell.Settings.ShowRuntimeProgress);
            Assert.False(shell.Dashboard.ShowStaticBusyNote);
            Assert.False(shell.Network.ShowStaticBusyNote);
            Assert.False(shell.Settings.ShowStaticBusyNote);

            shell.Appearance.SetReduceMotion(true);

            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Failed,
                Revision = 2,
                Error = new DesktopRuntimeError
                {
                    Kind = DesktopRuntimeErrorKind.Startup,
                    Code = "desktop_runtime.start_failed",
                    Message = "The carrier could not start.",
                },
            });
            Assert.True(shell.IsRuntimeFailed);
            Assert.False(shell.IsRuntimeIdle);
            Assert.False(shell.IsRuntimeBusy);
            Assert.True(shell.ShowShortcutsHint);
            Assert.False(shell.ShowBusyAnimation);
            Assert.False(shell.ShowBusyStatic);
            Assert.False(shell.Dashboard.ShowStaticBusyNote);
            Assert.False(shell.Network.ShowStaticBusyNote);
            Assert.False(shell.Settings.ShowStaticBusyNote);
            shell.Appearance.SetReduceMotion(false);

            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Connected,
                Revision = 3,
                Carrier = new DesktopRuntimeCarrier { Name = "streamcore", TlsVersion = "tls1.3" },
                LocalProxy = new DesktopRuntimeLocalProxy { Address = "127.0.0.1", Port = 7890 },
            });
            Assert.True(shell.IsRuntimeConnected);
            Assert.False(shell.IsRuntimeBusy);
            Assert.False(shell.IsRuntimeFailed);
            Assert.False(shell.IsRuntimeIdle);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public void Shell_copy_describes_the_v1_three_carrier_contract_and_unknown_global_tun()
    {
        foreach (AppLanguage language in Enum.GetValues<AppLanguage>())
        {
            AppLocalizer text = new(language);
            string banner = text["app.hostBanner"];
            Assert.Contains("StreamCore → FastTCP → TLS-TCP", banner);
            Assert.Contains("TCP", banner);
            Assert.Contains("UDP", banner);
            Assert.Contains("PING", banner);
            Assert.Contains(text["common.unknown"], banner);
            Assert.Contains(text["contract.tun.title"], banner);
            Assert.DoesNotContain("HTTP/3", banner, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("http3Exit", banner, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("u2Look", banner, StringComparison.OrdinalIgnoreCase);
            if (language == AppLanguage.English)
            {
                Assert.Contains("every client targets global TUN", banner);
                Assert.Contains("only what Desktop.Runtime actually exposes", banner);
            }
            else
            {
                Assert.Contains("所有客户端的目标均包含全局 TUN", banner);
                Assert.Contains("只展示 Desktop.Runtime 实际提供的内容", banner);
            }
        }
    }

    private static IReadOnlyList<DesktopRuntimeFeature> VisibleCapabilities() =>
        DesktopRuntimeCapabilities.All.Where(feature => !string.Equals(feature.Id, "http3", StringComparison.Ordinal)).ToArray();

    private static int CountCapabilities(bool available) =>
        VisibleCapabilities().Count(feature => feature.Available == available);

    private static string BuildEnvironmentCredentialConfig(string credentialHandle) =>
        "{\"version\":1,\"localProxy\":{\"bind\":\"127.0.0.1\",\"port\":7890}," +
        "\"nodes\":[{\"id\":\"edge-a\",\"name\":\"Edge A\",\"endpoint\":\"https://edge-a.example.com:8443/lingran\",\"serverName\":\"edge-a.example.com\"," +
        "\"credential\":{\"kind\":\"environment\",\"name\":\"" + credentialHandle + "\"}}]," +
        "\"pools\":[{\"id\":\"primary\",\"members\":[\"edge-a\"],\"selector\":\"auto\"}],\"policy\":{\"defaultPool\":\"primary\"}}";
}
