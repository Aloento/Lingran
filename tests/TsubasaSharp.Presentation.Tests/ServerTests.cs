using TsubasaSharp.Client.Core;
using TsubasaSharp.Presentation.Localization;
using Xunit;

namespace TsubasaSharp.Presentation.Tests;

public sealed class ServerTests : IDisposable
{
    private readonly FakeServerWorkspace _service = new();
    private readonly LocalizationService _loc = new();
    private readonly ServerViewModel _vm;

    public ServerTests()
    {
        _loc.SetLanguage(LocalizationService.English);
        _vm = new ServerViewModel(_service, _loc);
    }

    public void Dispose() => _vm.Dispose();

    [Fact]
    public void Constructor_LoadsSafeLocalDefaultsAndRequiresSave()
    {
        Assert.Equal("127.0.0.1", _vm.ListenHost);
        Assert.Equal("127.0.0.1", _vm.AdvertiseHost);
        Assert.True(_vm.UseSharedPassword);
        Assert.False(string.IsNullOrWhiteSpace(_vm.Password));
        Assert.Equal("udp", _vm.Transport);
        Assert.False(_vm.HasConfigPath);
        Assert.True(_vm.IsDirty);
        Assert.False(_vm.CanStart);
        Assert.False(_vm.StartCommand.CanExecute(null));
        Assert.Equal(_loc[LocKeys.ServerConfigUnnamed], _vm.ConfigPathDisplay);
        Assert.True(_vm.HasNoPeers);
        Assert.Equal("No named peers. A shared password is required.", _loc[LocKeys.ServerPeersEmpty]);
    }

    [Fact]
    public void Open_ValidConfig_ReplacesDraftClearsDirtyAndEnablesStart()
    {
        ServerConfigDraft draft = FakeServerWorkspace.MakeDraft();
        draft = draft with { Name = "opened", ListenPort = "16000", ListenPortEnd = "16003" };
        _service.Configs["valid.json"] = draft;

        Assert.True(_vm.Open("valid.json"));
        Assert.Equal("opened", _vm.Name);
        Assert.Equal("16000", _vm.ListenPort);
        Assert.Equal("16003", _vm.ListenPortEnd);
        Assert.Equal(_service.ResolvePath("valid.json"), _vm.ConfigPath);
        Assert.False(_vm.IsDirty);
        Assert.True(_vm.CanStart);
        Assert.True(_vm.StartCommand.CanExecute(null));
        Assert.False(_vm.HasErrorFeedback);
        Assert.True(_vm.HasSuccessFeedback);
    }

    [Fact]
    public void Open_InvalidConfig_KeepsPreviousDraftAndPathAndShowsError()
    {
        _service.Configs["valid.json"] = FakeServerWorkspace.MakeDraft() with { Name = "prior" };
        Assert.True(_vm.Open("valid.json"));
        string path = _vm.ConfigPath;

        Assert.False(_vm.Open("bad.json"));
        Assert.Equal("prior", _vm.Name);
        Assert.Equal(path, _vm.ConfigPath);
        Assert.False(_vm.IsDirty);
        Assert.True(_vm.HasErrorFeedback);
        Assert.Equal("server config invalid: bad.json", _vm.FeedbackText);
    }

    [Fact]
    public async Task Save_DelegatesDraftThenAllowsStart()
    {
        _vm.Name = "saved-server";
        _vm.ListenPortEnd = "15302";
        _vm.AllowedNetworksText = "0.0.0.0/0\n::/0";
        _vm.AddPeer();
        _vm.Peers[0].Name = "alice";
        _vm.Peers[0].Password = new string('p', 16);
        _vm.Peers[0].AllowedClientPrefixes = "10.111.222.128/25, fd74:7375:6261::/65";

        Assert.True(await _vm.SaveAsync("saved.json"));
        Assert.False(_vm.IsDirty);
        Assert.True(_vm.HasConfigPath);
        Assert.True(_vm.CanStart);
        Assert.Equal("saved-server", _service.LastSaved!.Name);
        Assert.Equal("15302", _service.LastSaved.ListenPortEnd);
        Assert.Single(_service.LastSaved.Peers);
        Assert.Equal(new[] { "10.111.222.128/25", "fd74:7375:6261::/65" }, _service.LastSaved.Peers[0].AllowedClientPrefixes);
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, _service.LastSaved.Gateway.AllowedNetworks);
    }

    [Fact]
    public async Task Save_InvalidDraft_KeepsUnsavedStateAndReportsError()
    {
        _vm.Name = string.Empty;
        Assert.False(await _vm.SaveAsync("invalid.json"));
        Assert.True(_vm.IsDirty);
        Assert.False(_vm.HasConfigPath);
        Assert.False(_vm.CanStart);
        Assert.True(_vm.HasErrorFeedback);
        Assert.Contains("name must not be empty", _vm.FeedbackText);
    }

    [Fact]
    public void Validate_ReportsSuccessAndFailure()
    {
        Assert.True(_vm.ValidateDraft());
        Assert.True(_vm.HasSuccessFeedback);
        Assert.Equal(_loc[LocKeys.ServerConfigValidationSuccess], _vm.FeedbackText);

        _vm.Name = "";
        Assert.False(_vm.ValidateDraft());
        Assert.True(_vm.HasErrorFeedback);
        Assert.False(_vm.HasSuccessFeedback);
    }

    [Fact]
    public async Task StartAndStop_TrackRealServiceStateAndLogs()
    {
        Assert.True(await _vm.SaveAsync("run.json"));
        await _vm.StartCommand.ExecuteAsync();

        Assert.Equal(ServerProcessState.Running, _vm.ProcessState);
        Assert.Equal(_loc[LocKeys.ServerStateRunning], _vm.ProcessStateText);
        Assert.True(_vm.IsRunning);
        Assert.True(_vm.CanStop);
        Assert.False(_vm.CanStart);
        Assert.Equal(1, _service.StartCalls);
        Assert.Contains("[stderr] gateway listening", _vm.LogText);
        Assert.Contains("[stdout] ready", _vm.LogText);

        await _vm.StopCommand.ExecuteAsync();
        Assert.Equal(ServerProcessState.Stopped, _vm.ProcessState);
        Assert.Equal(_loc[LocKeys.ServerStateStopped], _vm.ProcessStateText);
        Assert.True(_vm.IsStopped);
        Assert.True(_vm.CanStart);
        Assert.Equal(1, _service.StopCalls);
    }

    [Fact]
    public async Task Start_Failure_ShowsServiceMessageAndFailedState()
    {
        Assert.True(await _vm.SaveAsync("run.json"));
        _service.StartException = new InvalidOperationException("server did not become ready (exit code 2). address already in use");

        await _vm.StartAsync();
        Assert.Equal(ServerProcessState.Failed, _vm.ProcessState);
        Assert.Equal(_loc[LocKeys.ServerStateFailed], _vm.ProcessStateText);
        Assert.True(_vm.HasErrorFeedback);
        Assert.Contains("address already in use", _vm.FeedbackText);
        Assert.True(_vm.CanStart);
    }

    [Fact]
    public void EditingConfig_ReassertsUnsavedGuardForStart()
    {
        _service.Configs["valid.json"] = FakeServerWorkspace.MakeDraft();
        Assert.True(_vm.Open("valid.json"));
        Assert.True(_vm.CanStart);
        _vm.ListenPort = "15400";
        Assert.True(_vm.IsDirty);
        Assert.False(_vm.CanStart);
        Assert.False(_vm.StartCommand.CanExecute(null));
    }

    [Fact]
    public void RequestNew_DirtyDraft_AsksBeforeDiscardingAndCanBeCancelled()
    {
        _vm.Name = "unsaved-work";
        _vm.RequestNew();
        Assert.True(_vm.HasPendingDiscard);
        Assert.Equal("unsaved-work", _vm.Name);
        Assert.True(_vm.ConfirmDiscardCommand.CanExecute(null));

        _vm.CancelDiscard();
        Assert.False(_vm.HasPendingDiscard);
        Assert.Equal("unsaved-work", _vm.Name);
        Assert.True(_vm.IsDirty);

        _vm.RequestNew();
        _vm.ConfirmDiscard();
        Assert.False(_vm.HasPendingDiscard);
        Assert.Equal("default", _vm.Name);
        Assert.True(_vm.IsDirty);
        Assert.False(_vm.HasConfigPath);
    }

    [Fact]
    public void RequestOpen_DirtyDraft_OpensOnlyAfterConfirmation()
    {
        _service.Configs["valid.json"] = FakeServerWorkspace.MakeDraft() with { Name = "disk-copy" };
        _vm.Name = "unsaved-work";
        _vm.RequestOpen("valid.json");
        Assert.True(_vm.HasPendingDiscard);
        Assert.Equal("unsaved-work", _vm.Name);
        Assert.False(_vm.HasConfigPath);

        _vm.ConfirmDiscard();
        Assert.Equal("disk-copy", _vm.Name);
        Assert.True(_vm.HasConfigPath);
        Assert.False(_vm.IsDirty);
        Assert.False(_vm.HasPendingDiscard);
    }

    [Fact]
    public void RequestOpen_InvalidChosenFile_ShowsErrorAndKeepsCurrentDraft()
    {
        _service.Configs["valid.json"] = FakeServerWorkspace.MakeDraft() with { Name = "current" };
        Assert.True(_vm.Open("valid.json"));
        _vm.RequestOpen("bad.json");
        Assert.False(_vm.HasPendingDiscard);
        Assert.Equal("current", _vm.Name);
        Assert.True(_vm.HasErrorFeedback);
        Assert.True(_vm.CanStart);
    }

    [Fact]
    public async Task RunningServer_LocksConfigEditingButAllowsStop()
    {
        Assert.True(await _vm.SaveAsync("run.json"));
        await _vm.StartAsync();
        Assert.False(_vm.CanEditConfig);
        Assert.False(_vm.NewCommand.CanExecute(null));
        Assert.False(_vm.ValidateCommand.CanExecute(null));
        Assert.False(_vm.AddPeerCommand.CanExecute(null));
        Assert.False(await _vm.SaveAsync("other.json"));
        Assert.False(_vm.ValidateDraft());
        Assert.True(_vm.CanStop);

        await _vm.StopAsync();
        Assert.True(_vm.CanEditConfig);
        Assert.True(_vm.NewCommand.CanExecute(null));
        Assert.True(_vm.ValidateCommand.CanExecute(null));
        Assert.Equal(1, _service.StartCalls);
    }

    [Fact]
    public void Peers_AddEditRemove_MarkDirtyAndRoundTrip()
    {
        _service.Configs["valid.json"] = FakeServerWorkspace.MakeDraft();
        Assert.True(_vm.Open("valid.json"));
        _vm.AddPeer();
        Assert.True(_vm.HasPeers);
        Assert.False(_vm.HasNoPeers);
        Assert.True(_vm.IsDirty);
        _vm.Peers[0].Name = "peer-a";
        _vm.Peers[0].AllowedClientPrefixes = " 10.111.222.0/25 \n";
        Assert.True(_vm.ValidateDraft());
        Assert.Equal("peer-a", _service.LastValidated!.Peers[0].Name);
        Assert.Equal(new[] { "10.111.222.0/25" }, _service.LastValidated.Peers[0].AllowedClientPrefixes);

        _vm.Peers[0].RemoveCommand.Execute(null);
        Assert.Empty(_vm.Peers);
        Assert.True(_vm.HasNoPeers);
    }

    [Fact]
    public async Task ClearLogs_HidesExistingLinesButShowsLaterOnes()
    {
        Assert.True(await _vm.SaveAsync("run.json"));
        await _vm.StartAsync();
        Assert.True(_vm.HasLogs);
        _vm.ClearLogsCommand.Execute(null);
        Assert.False(_vm.HasLogs);
        Assert.True(_vm.HasNoLogs);
        Assert.Equal(string.Empty, _vm.LogText);

        _service.EmitLog("stderr", "later line");
        Assert.Equal("[stderr] later line", _vm.LogText);
    }

    [Fact]
    public void LanguageChange_RefreshesStateAndFeedbackLabels()
    {
        Assert.True(_vm.ValidateDraft());
        _loc.SetLanguage(LocalizationService.ChineseSimplified);
        Assert.Equal("配置有效。", _vm.FeedbackText);
        Assert.Equal("已停止", _vm.ProcessStateText);
        Assert.Equal("尚未选择文件 — 保存后才能启动", _vm.ConfigPathDisplay);
    }

    [Fact]
    public async Task GatewayModeAndKernel_LoadEditAndSaveRoundTrip()
    {
        ServerConfigDraft draft = FakeServerWorkspace.MakeDraft();
        draft = draft with
        {
            Gateway = draft.Gateway with
            {
                Mode = "auto",
                Kernel = new ServerGatewayKernelDraft
                {
                    InterfaceName = "kern0", RouteTable = "700", RulePriority = "1200",
                    JournalPath = "/tmp/kernel.journal.json", UdpFullCone = true,
                },
            },
        };
        _service.Configs["kernel.json"] = draft;
        Assert.True(_vm.Open("kernel.json"));
        Assert.Equal("auto", _vm.GatewayMode);
        Assert.Equal("kern0", _vm.KernelInterfaceName);
        Assert.Equal("700", _vm.KernelRouteTable);
        Assert.Equal("1200", _vm.KernelRulePriority);
        Assert.Equal("/tmp/kernel.journal.json", _vm.KernelJournalPath);
        Assert.True(_vm.KernelUdpFullCone);

        _vm.GatewayMode = "kernel";
        _vm.KernelInterfaceName = "tsubasa9";
        _vm.KernelJournalPath = "/var/lib/tsubasa-sharp/state.json";
        Assert.True(await _vm.SaveAsync("kernel-saved.json"));
        Assert.Equal("kernel", _service.LastSaved!.Gateway.Mode);
        Assert.Equal("tsubasa9", _service.LastSaved.Gateway.Kernel.InterfaceName);
        Assert.Equal("700", _service.LastSaved.Gateway.Kernel.RouteTable);
        Assert.Equal("1200", _service.LastSaved.Gateway.Kernel.RulePriority);
        Assert.Equal("/var/lib/tsubasa-sharp/state.json", _service.LastSaved.Gateway.Kernel.JournalPath);
        Assert.True(_service.LastSaved.Gateway.Kernel.UdpFullCone);
    }

    [Fact]
    public async Task RuntimeOverrides_AreForwardedToCheckAndStartWithoutDirtyingConfig()
    {
        Assert.True(await _vm.SaveAsync("run.json"));
        _service.CheckResult = new ServerReadinessResult(true, 0, "preflight: PASS\n[ok] config: valid");
        _vm.RunCongestionControl = "on";
        _vm.RunFirewall = "off";
        _vm.RunTailRepair = "on";
        _vm.RunGateway = "kernel";
        _vm.RunMaxRate = "20m";
        _vm.RunControl = "127.0.0.1:15400";
        Assert.False(_vm.IsDirty);
        Assert.True(_vm.CanCheckReadiness);
        Assert.Contains("kernel", _vm.EffectiveRunSummary);
        Assert.Contains("20m", _vm.EffectiveRunSummary);

        await _vm.CheckReadinessCommand.ExecuteAsync();
        Assert.NotNull(_service.LastCheckOverrides);
        Assert.True(_service.LastCheckOverrides.CongestionControl);
        Assert.False(_service.LastCheckOverrides.Firewall);
        Assert.True(_service.LastCheckOverrides.TailRepair);
        Assert.Equal(ServerGatewayModeOverride.Kernel, _service.LastCheckOverrides.GatewayMode);
        Assert.Equal("20m", _service.LastCheckOverrides.MaxRate);
        Assert.Equal("127.0.0.1:15400", _service.LastCheckOverrides.ControlAddress);
        Assert.True(_vm.HasCheckResult);
        Assert.True(_vm.HasCheckOutput);
        Assert.Contains("preflight: PASS", _vm.CheckOutput);
        Assert.Equal(_loc[LocKeys.ServerProcessCheckPassed], _vm.CheckResultText);
        Assert.Equal(0, _service.StartCalls);

        await _vm.StartAsync();
        Assert.NotNull(_service.LastStartOverrides);
        Assert.True(_service.LastStartOverrides.CongestionControl);
        Assert.False(_service.LastStartOverrides.Firewall);
        Assert.Equal(ServerGatewayModeOverride.Kernel, _service.LastStartOverrides.GatewayMode);
        Assert.Equal("20m", _service.LastStartOverrides.MaxRate);
        Assert.Equal("userspace", _service.LastSaved!.Gateway.Mode);
        Assert.False(_vm.IsDirty);

        _vm.RunMaxRate = "30m";
        Assert.False(_vm.HasCheckResult);
        Assert.False(_vm.HasCheckOutput);
        Assert.False(_vm.IsDirty);
    }

    [Fact]
    public async Task CheckReadiness_FailureShowsOutputWithoutStartingServer()
    {
        Assert.True(await _vm.SaveAsync("run.json"));
        _service.CheckResult = new ServerReadinessResult(false, 1, "preflight: FAIL\n[failed] bind: address in use");
        await _vm.CheckReadinessCommand.ExecuteAsync();
        Assert.True(_vm.HasCheckResult);
        Assert.Equal(_loc[LocKeys.ServerProcessCheckFailed], _vm.CheckResultText);
        Assert.Contains("address in use", _vm.CheckOutput);
        Assert.True(_vm.HasErrorFeedback);
        Assert.Equal(ServerProcessState.Stopped, _vm.ProcessState);
        Assert.Equal(0, _service.StartCalls);
        Assert.True(_vm.CanCheckReadiness);
    }

    [Fact]
    public async Task CheckReadiness_RequiresSavedCleanStoppedConfig()
    {
        Assert.False(_vm.CanCheckReadiness);
        Assert.False(_vm.CheckReadinessCommand.CanExecute(null));
        Assert.True(await _vm.SaveAsync("run.json"));
        Assert.True(_vm.CanCheckReadiness);
        _vm.Name = "edited";
        Assert.False(_vm.CanCheckReadiness);
        Assert.False(_vm.CheckReadinessCommand.CanExecute(null));
    }

    [Fact]
    public void Shell_WithServerServiceAddsSixthNavigationEntryAndRoutesToWorkspace()
    {
        using var dir = new TempDirectory();
        var catalog = new ClientProfileCatalog(Path.Combine(dir.Path, "profiles"));
        var prefs = new InMemoryPreferences { Value = new UiPreferences("en-US", ThemePreference.Dark) };
        _loc.SetLanguage(LocalizationService.English);
        using var shell = new ShellViewModel(_loc, new FakeSession(), new ProfileCatalogService(catalog), null, new FakeProxyService(), prefs, new AppInfo("0.1.0", ".NET 11", "Avalonia", "Test"), serverWorkspace: _service);

        Assert.Equal(6, shell.NavigationItems.Count);
        Assert.Equal(ShellPage.Server, shell.NavigationItems[^1].Page);
        Assert.Equal("Server", shell.NavigationItems[^1].Label);
        shell.Navigate(ShellPage.Server);
        Assert.Same(shell.Server, shell.CurrentPageViewModel);
        Assert.Equal(_loc[LocKeys.PageServerTitle], shell.PageTitle);
        Assert.Equal(_loc[LocKeys.PageServerSubtitle], shell.PageSubtitle);
    }
}

internal sealed class FakeServerWorkspace : IServerWorkspaceService
{
    private readonly List<ServerLogEntry> _logs = new();
    private long _sequence;
    private ServerWorkspaceSnapshot _snapshot = new() { State = ServerProcessState.Stopped, Logs = Array.Empty<ServerLogEntry>() };

    public Dictionary<string, ServerConfigDraft> Configs { get; } = new(StringComparer.Ordinal);
    public ServerConfigDraft? LastSaved { get; private set; }
    public ServerConfigDraft? LastValidated { get; private set; }
    public Exception? StartException { get; set; }
    public int StartCalls { get; private set; }
    public int StopCalls { get; private set; }
    public ServerRunOverrides? LastStartOverrides { get; private set; }
    public ServerRunOverrides? LastCheckOverrides { get; private set; }
    public ServerReadinessResult CheckResult { get; set; } = new(true, 0, "preflight: PASS");
    public ServerWorkspaceSnapshot Snapshot => _snapshot;
    public event EventHandler? Changed;

    public static ServerConfigDraft MakeDraft() => new()
    {
        Name = "default", UseSharedPassword = true, Password = new string('p', 16), AdvertiseHost = "127.0.0.1", AdvertisePort = "15300",
        ListenHost = "127.0.0.1", ListenPort = "15300", ListenPortEnd = "15300", Transport = "udp", Streams = true, FecGeneration = "16", FecRepairs = "2", Harq = true, Reorder = true,
        Peers = Array.Empty<ServerPeerDraft>(),
        Gateway = new ServerGatewayDraft
        {
            AllowedNetworks = ["0.0.0.0/0", "::/0"], ClientNetworks = ["10.111.222.0/24", "fd74:7375:6261::/64"],
            LocalAddresses = ["10.111.222.2", "fd74:7375:6261::2"], DnsUpstream = ["1.1.1.1", "9.9.9.9"],
            MaxPacketBytes = "65575", MaxSessions = "64", MaxDeclaredPrefixesPerClient = "8", EnableIpv6 = true, ClientToClient = false,
        },
    };

    public ServerConfigDraft CreateDefault() => MakeDraft();
    public string ResolvePath(string path) => Path.GetFullPath(path);

    public ServerConfigDraft Load(string path)
    {
        if (!Configs.TryGetValue(path, out ServerConfigDraft? draft))
            throw new InvalidOperationException("server config invalid: " + path);
        return draft;
    }

    public void Validate(ServerConfigDraft draft)
    {
        LastValidated = draft;
        if (string.IsNullOrWhiteSpace(draft.Name))
            throw new InvalidOperationException("server config invalid: name must not be empty.");
    }

    public void Save(string path, ServerConfigDraft draft, bool overwrite)
    {
        Validate(draft);
        LastSaved = draft;
        Configs[path] = draft;
    }

    public Task StartAsync(string configPath, CancellationToken cancellationToken = default) =>
        StartAsync(configPath, ServerRunOverrides.Default, cancellationToken);

    public Task StartAsync(string configPath, ServerRunOverrides overrides, CancellationToken cancellationToken = default)
    {
        StartCalls++;
        LastStartOverrides = overrides;
        SetState(ServerProcessState.Starting, configPath);
        if (StartException is not null)
        {
            SetState(ServerProcessState.Failed, configPath, StartException.Message);
            throw StartException;
        }
        EmitLog("stderr", "gateway listening");
        EmitLog("stdout", "ready");
        SetState(ServerProcessState.Running, configPath);
        return Task.CompletedTask;
    }

    public Task<ServerReadinessResult> CheckReadinessAsync(string configPath, ServerRunOverrides overrides, CancellationToken cancellationToken = default)
    {
        LastCheckOverrides = overrides;
        return Task.FromResult(CheckResult);
    }

    public Task StopAsync(CancellationToken cancellationToken = default)
    {
        StopCalls++;
        SetState(ServerProcessState.Stopped, _snapshot.ConfigPath);
        return Task.CompletedTask;
    }

    public void EmitLog(string source, string text)
    {
        _logs.Add(new ServerLogEntry(++_sequence, source, text));
        _snapshot = _snapshot with { Logs = _logs.ToArray() };
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private void SetState(ServerProcessState state, string? configPath, string? message = null)
    {
        _snapshot = _snapshot with { State = state, ConfigPath = configPath, Message = message };
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public void Dispose()
    {
    }
}
