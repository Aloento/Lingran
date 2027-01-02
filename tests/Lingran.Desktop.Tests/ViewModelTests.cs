using System.Globalization;
using System.Text.RegularExpressions;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Diagnostics;
using Lingran.Nodes;

namespace Lingran.Desktop.Tests;

public sealed class MainWindowViewModelTests
{
    private static readonly string[] ModuleRoots =
        ["dashboard", "network", "nodes", "policy", "insights", "tools", "settings"];

    [Fact]
    public void Shell_starts_on_dashboard_with_seven_ordered_localized_modules()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;
        AppLocalizer text = shell.Text;

        Assert.Equal(7, viewModel.NavigationItems.Count);
        Assert.Equal(AppSection.Dashboard, viewModel.SelectedItem?.Section);
        Assert.Same(viewModel.Dashboard, viewModel.CurrentPage);
        Assert.Equal(text["nav.dashboard.title"], viewModel.CurrentTitle);
        Assert.Equal(text["nav.dashboard.description"], viewModel.CurrentDescription);

        for (int index = 0; index < ModuleRoots.Length; index++)
        {
            NavigationItemViewModel item = viewModel.NavigationItems[index];
            Assert.Equal((index + 1).ToString("00", CultureInfo.InvariantCulture), item.Index);
            Assert.Equal((AppSection)index, item.Section);
            Assert.Equal(text["nav." + ModuleRoots[index] + ".title"], item.Title);
            Assert.Equal(text["nav." + ModuleRoots[index] + ".description"], item.Description);
            Assert.False(string.IsNullOrWhiteSpace(item.Title));
            Assert.False(string.IsNullOrWhiteSpace(item.Description));
        }

        Assert.Same(viewModel.Dashboard, viewModel.NavigationItems[0].Page);
        Assert.Same(viewModel.Network, viewModel.NavigationItems[1].Page);
        Assert.Same(viewModel.Nodes, viewModel.NavigationItems[2].Page);
        Assert.Same(viewModel.Policy, viewModel.NavigationItems[3].Page);
        Assert.Same(viewModel.Insights, viewModel.NavigationItems[4].Page);
        Assert.Same(viewModel.Tools, viewModel.NavigationItems[5].Page);
        Assert.Same(viewModel.Settings, viewModel.NavigationItems[6].Page);
    }

    [Fact]
    public void Shell_honesty_copy_scopes_the_local_proxy_runtime()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;

        Assert.Equal(shell.Text["app.hostBanner"], viewModel.HostBanner);
        Assert.Contains("v1 carrier contract: StreamCore → FastTCP → TLS-TCP", viewModel.HostBanner);
        Assert.Contains("every client targets global TUN", viewModel.HostBanner);
        Assert.Contains("Global TUN status is Unknown", viewModel.HostBanner);
        Assert.DoesNotContain("HTTP/3", viewModel.HostBanner, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("u2Look", viewModel.HostBanner, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("measured TCP traffic", viewModel.SliceNote);
        Assert.Equal("Not connected", viewModel.Dashboard.ConnectionState);
        Assert.Equal(shell.Text["runtime.detail.idle"], viewModel.Dashboard.ConnectionDetail);
        Assert.Equal(shell.Text["runtime.state.idle"], viewModel.ConnectionStateText);
        Assert.DoesNotContain("Connected", viewModel.Dashboard.ConnectionState.Replace("Not connected", string.Empty, StringComparison.Ordinal));
    }

    [Fact]
    public void Toggle_language_updates_navigation_and_page_strings_in_place()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;
        string englishTitle = viewModel.NavigationItems[0].Title;
        string englishBanner = viewModel.HostBanner;

        viewModel.ToggleLanguageCommand.Execute(null);

        Assert.Equal(AppLanguage.Chinese, shell.Text.Language);
        Assert.NotEqual(englishTitle, viewModel.NavigationItems[0].Title);
        Assert.NotEqual(englishBanner, viewModel.HostBanner);
        for (int index = 0; index < ModuleRoots.Length; index++)
        {
            Assert.Equal(shell.Text["nav." + ModuleRoots[index] + ".title"], viewModel.NavigationItems[index].Title);
        }

        Assert.Equal(shell.Text["nav.dashboard.title"], viewModel.CurrentTitle);
        Assert.Equal(shell.Text["app.hostBanner"], viewModel.HostBanner);
        Assert.Equal("English", viewModel.LanguageToggleText);
        Assert.Contains("v1 承载契约：StreamCore → FastTCP → TLS-TCP", viewModel.HostBanner);
        Assert.Contains("所有客户端的目标均包含全局 TUN", viewModel.HostBanner);
        Assert.Contains("全局 TUN 状态为“未知”", viewModel.HostBanner);
        Assert.DoesNotContain("HTTP/3", viewModel.HostBanner, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("未连接", viewModel.Dashboard.ConnectionState);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[0].Value);

        viewModel.ToggleLanguageCommand.Execute(null);

        Assert.Equal(AppLanguage.English, shell.Text.Language);
        Assert.Equal(englishTitle, viewModel.NavigationItems[0].Title);
        Assert.Equal("中文", viewModel.LanguageToggleText);
    }

    [Fact]
    public void Selecting_navigation_and_external_navigation_stay_synchronised()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;
        List<AppSection> changed = [];
        shell.Services.Navigation.CurrentSectionChanged += (_, _) => changed.Add(shell.Services.Navigation.CurrentSection);

        viewModel.SelectedItem = viewModel.NavigationItems[4];

        Assert.Same(viewModel.Insights, viewModel.CurrentPage);
        Assert.Equal(shell.Text["nav.insights.title"], viewModel.CurrentTitle);
        Assert.Equal(AppSection.Insights, shell.Services.Navigation.CurrentSection);
        Assert.Equal([AppSection.Insights], changed);

        shell.Services.Navigation.Navigate(AppSection.Nodes);

        Assert.Same(viewModel.Nodes, viewModel.SelectedItem?.Page);
        Assert.Same(viewModel.Nodes, viewModel.CurrentPage);
        Assert.Equal(shell.Text["nav.nodes.title"], viewModel.CurrentTitle);

        viewModel.Dashboard.OpenSettingsCommand.Execute(null);

        Assert.Same(viewModel.Settings, viewModel.SelectedItem?.Page);
        Assert.Same(viewModel.Settings, viewModel.CurrentPage);
        Assert.Equal(AppSection.Settings, shell.Services.Navigation.CurrentSection);
        Assert.Equal([AppSection.Insights, AppSection.Nodes, AppSection.Settings], changed);
    }

    [Fact]
    public async Task Initialize_loads_the_snapshot_source_at_most_once()
    {
        FakeSnapshotSource source = new FakeSnapshotSource().Enqueue(SnapshotLoadResult.Success(Array.Empty<LingranSnapshot>()));
        ShellHarness shell = DesktopFixtures.CreateShell(snapshots: source);

        Assert.True(shell.ViewModel.Nodes.ShowLoading);

        await shell.ViewModel.InitializeAsync();
        await shell.ViewModel.InitializeAsync();

        Assert.Equal(1, source.ReadCount);
        Assert.True(shell.ViewModel.Nodes.HasLoaded);
        Assert.True(shell.ViewModel.Nodes.ShowEmpty);
        Assert.False(shell.ViewModel.Nodes.ShowLoading);
    }

    [Fact]
    public void Validated_settings_summary_flows_to_dashboard_network_and_policy()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;

        Assert.False(viewModel.Dashboard.HasValidatedConfiguration);
        Assert.False(viewModel.Network.HasValidatedConfiguration);
        Assert.False(viewModel.Policy.HasValidatedConfiguration);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[0].Value);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[1].Value);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[2].Value);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[5].Value);
        Assert.Equal(6, viewModel.Dashboard.Metrics.Count);
        Assert.DoesNotContain(viewModel.Dashboard.Metrics, item => item.Value is "Not measured" or "未测量");

        viewModel.Settings.EditorText = DesktopFixtures.ClientJson;
        viewModel.Settings.ValidateCommand.Execute(null);

        Assert.True(shell.Services.Workspace.HasValidatedConfiguration);
        Assert.True(viewModel.Dashboard.HasValidatedConfiguration);
        Assert.False(viewModel.Dashboard.HasNoValidatedConfiguration);
        Assert.Equal(
            shell.Text.Format("dashboard.config.summary", 2, 1, "primary"),
            viewModel.Dashboard.ValidatedSummaryText);
        Assert.Contains("7890", viewModel.Dashboard.ValidatedLocalProxyText);
        Assert.True(viewModel.Network.HasValidatedConfiguration);
        Assert.NotEmpty(viewModel.Network.ConfigSections);
        Assert.True(viewModel.Network.HasPools);
        Assert.Single(viewModel.Network.Pools);
        Assert.True(viewModel.Policy.HasValidatedConfiguration);
        Assert.Contains("primary", viewModel.Policy.DefaultPoolText);
        Assert.Contains("baseline", viewModel.Policy.RuleSetsText);
        string rendered = viewModel.Dashboard.ValidatedSummaryText + viewModel.Policy.RuleSetsText +
            string.Join("\n", viewModel.Network.ConfigSections.Select(section => section.Title + section.Body));
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, rendered);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[0].Value);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[1].Value);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[2].Value);
        Assert.Equal(shell.Text["runtime.awaitingConnection"], viewModel.Dashboard.Metrics[5].Value);
        Assert.Equal(6, viewModel.Dashboard.Metrics.Count);
    }
}

public sealed class SettingsPageViewModelTests
{
    private static SettingsPageViewModel Create(out AppLocalizer text, out WorkspaceState workspace)
    {
        text = new AppLocalizer(AppLanguage.English);
        workspace = new WorkspaceState();
        return new SettingsPageViewModel(
            text, new ClientConfigValidationService(), new LocalConfigFileSource(), workspace);
    }

    [Fact]
    public void Initial_state_is_neutral_with_an_empty_workspace()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out WorkspaceState workspace);

        Assert.Equal(SettingsValidationState.NotValidated, viewModel.State);
        Assert.True(viewModel.IsNeutralResult);
        Assert.False(viewModel.IsValidResult);
        Assert.False(viewModel.IsInvalidResult);
        Assert.False(viewModel.HasDiagnostics);
        Assert.Empty(viewModel.DiagnosticRows);
        Assert.Equal(text["settings.result.emptyTitle"], viewModel.ResultTitle);
        Assert.False(workspace.HasValidatedConfiguration);
        Assert.False(viewModel.HasValidatedConfiguration);
        Assert.True(viewModel.HasNoValidatedConfiguration);
        Assert.False(viewModel.HasRedactedJson);
        Assert.Equal(string.Empty, viewModel.RedactedJson);
        Assert.Equal(string.Empty, viewModel.SummaryBody);
        Assert.False(viewModel.HasFileNotice);
        Assert.False(viewModel.HasFileError);
    }

    [Fact]
    public void Valid_document_updates_the_workspace_and_displays_only_redacted_output()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out WorkspaceState workspace);
        viewModel.EditorText = DesktopFixtures.ClientJson;

        viewModel.ValidateCommand.Execute(null);

        Assert.Equal(SettingsValidationState.Valid, viewModel.State);
        Assert.True(viewModel.IsValidResult);
        Assert.False(viewModel.IsInvalidResult);
        Assert.False(viewModel.HasDiagnostics);
        Assert.Empty(viewModel.DiagnosticRows);
        Assert.Equal(text["settings.result.validTitle"], viewModel.ResultTitle);
        Assert.True(workspace.HasValidatedConfiguration);
        Assert.NotNull(workspace.ValidatedSummary);
        Assert.Equal(2, workspace.ValidatedSummary?.NodeCount);
        Assert.Equal(viewModel.RedactedJson, workspace.RedactedJson);
        Assert.True(viewModel.HasRedactedJson);
        Assert.Contains("***", viewModel.RedactedJson);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, viewModel.RedactedJson);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, viewModel.SummaryBody);
        Assert.Contains("2", viewModel.SummaryBody);
        Assert.Contains("primary", viewModel.SummaryBody);
        Assert.Contains("127.0.0.1", viewModel.SummaryBody);
    }

    [Fact]
    public void Invalid_document_shows_fixed_diagnostics_and_preserves_last_valid_workspace()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out WorkspaceState workspace);
        viewModel.EditorText = DesktopFixtures.ClientJson;
        viewModel.ValidateCommand.Execute(null);
        ClientConfigSummary? previousSummary = workspace.ValidatedSummary;
        string? previousRedacted = workspace.RedactedJson;

        viewModel.EditorText = DesktopFixtures.InvalidJsonWithSecretEcho;
        viewModel.ValidateCommand.Execute(null);

        Assert.Equal(SettingsValidationState.Invalid, viewModel.State);
        Assert.True(viewModel.IsInvalidResult);
        Assert.True(viewModel.HasDiagnostics);
        Assert.NotEmpty(viewModel.DiagnosticRows);
        Assert.Equal(previousSummary, workspace.ValidatedSummary);
        Assert.Equal(previousRedacted, workspace.RedactedJson);
        Assert.True(viewModel.HasValidatedConfiguration);
        Assert.Equal(previousRedacted, viewModel.RedactedJson);
        string rendered = string.Join("\n", viewModel.DiagnosticRows.Select(row => row.Code + " " + row.Path + " " + row.Message));
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, rendered);
        Assert.All(viewModel.DiagnosticRows, row =>
        {
            Assert.False(string.IsNullOrWhiteSpace(row.Code));
            Assert.False(string.IsNullOrWhiteSpace(row.Path));
            Assert.False(string.IsNullOrWhiteSpace(row.Message));
        });
        Assert.Equal(
            text.Format("settings.result.invalidTitle", viewModel.Diagnostics.Count),
            viewModel.ResultTitle);
    }

    [Fact]
    public void Editing_after_a_valid_result_returns_to_neutral_but_keeps_the_shared_summary()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out WorkspaceState workspace);
        viewModel.EditorText = DesktopFixtures.ClientJson;
        viewModel.ValidateCommand.Execute(null);
        string redacted = viewModel.RedactedJson;

        viewModel.EditorText += "\n";

        Assert.Equal(SettingsValidationState.NotValidated, viewModel.State);
        Assert.True(viewModel.IsNeutralResult);
        Assert.False(viewModel.HasDiagnostics);
        Assert.Equal(text["settings.result.emptyTitle"], viewModel.ResultTitle);
        Assert.True(viewModel.HasValidatedConfiguration);
        Assert.True(viewModel.HasRedactedJson);
        Assert.Equal(redacted, viewModel.RedactedJson);
        Assert.True(workspace.HasValidatedConfiguration);
    }

    [Fact]
    public void Clear_empties_the_editor_and_visible_result_but_keeps_the_shared_summary()
    {
        SettingsPageViewModel viewModel = Create(out _, out WorkspaceState workspace);
        viewModel.EditorText = DesktopFixtures.ClientJson;
        viewModel.ValidateCommand.Execute(null);

        viewModel.ClearCommand.Execute(null);

        Assert.Equal(string.Empty, viewModel.EditorText);
        Assert.Equal(SettingsValidationState.NotValidated, viewModel.State);
        Assert.False(viewModel.HasDiagnostics);
        Assert.Empty(viewModel.DiagnosticRows);
        Assert.False(viewModel.HasFileNotice);
        Assert.False(viewModel.HasFileError);
        Assert.True(workspace.HasValidatedConfiguration);
        Assert.True(viewModel.HasValidatedConfiguration);
        Assert.True(viewModel.HasRedactedJson);
    }

    [Fact]
    public void Whitespace_validation_is_a_distinct_empty_attempt_without_diagnostics()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out WorkspaceState workspace);
        viewModel.EditorText = "   ";

        viewModel.ValidateCommand.Execute(null);

        Assert.Equal(SettingsValidationState.EmptyAttempt, viewModel.State);
        Assert.True(viewModel.IsNeutralResult);
        Assert.False(viewModel.HasDiagnostics);
        Assert.Equal(text["settings.result.emptyTitle"], viewModel.ResultTitle);
        Assert.False(workspace.HasValidatedConfiguration);
    }

    [Fact]
    public async Task Loading_a_real_file_populates_the_editor_and_can_then_be_validated()
    {
        using TempDirectory temp = new();
        string path = temp.Combine("client.json");
        await File.WriteAllTextAsync(path, DesktopFixtures.ClientJson);
        SettingsPageViewModel viewModel = Create(out _, out WorkspaceState workspace);

        await viewModel.LoadFromFileAsync(path);

        Assert.Equal(DesktopFixtures.ClientJson, viewModel.EditorText);
        Assert.True(viewModel.HasFileNotice);
        Assert.Contains("client.json", viewModel.FileNoticeText);
        Assert.False(viewModel.HasFileError);
        Assert.Equal(SettingsValidationState.NotValidated, viewModel.State);

        viewModel.ValidateCommand.Execute(null);

        Assert.True(viewModel.IsValidResult);
        Assert.True(workspace.HasValidatedConfiguration);
    }

    [Fact]
    public async Task Loading_a_missing_file_shows_a_localized_error_and_keeps_existing_editor_text()
    {
        using TempDirectory temp = new();
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);
        viewModel.EditorText = DesktopFixtures.ClientJson;

        await viewModel.LoadFromFileAsync(temp.Combine("absent.json"));

        Assert.True(viewModel.HasFileError);
        Assert.Equal(text["settings.file.error.not_found"], viewModel.FileErrorText);
        Assert.False(viewModel.HasFileNotice);
        Assert.Equal(DesktopFixtures.ClientJson, viewModel.EditorText);
        Assert.Equal(SettingsValidationState.NotValidated, viewModel.State);
    }

    [Fact]
    public void Unavailable_file_picker_is_reported_as_a_localized_file_error()
    {
        SettingsPageViewModel viewModel = Create(out AppLocalizer text, out _);

        viewModel.ReportFilePickerUnavailable();

        Assert.True(viewModel.HasFileError);
        Assert.Equal(text["settings.file.error.unavailable"], viewModel.FileErrorText);
        Assert.False(viewModel.HasFileNotice);
        Assert.Empty(viewModel.DiagnosticRows);
    }
}

public sealed class NodesPageViewModelTests
{
    private static NodesPageViewModel Create(IClientSnapshotSource source, out AppLocalizer text)
    {
        text = new AppLocalizer(AppLanguage.English);
        return new NodesPageViewModel(text, source, new LingranImportPreviewService());
    }

    [Fact]
    public async Task Missing_snapshot_directory_shows_empty_state_without_creating_it()
    {
        using TempDirectory temp = new();
        string directory = temp.Combine("absent");
        NodesPageViewModel viewModel = Create(new LocalSnapshotDirectorySource(directory), out AppLocalizer text);

        await viewModel.InitializeAsync();

        Assert.True(viewModel.HasLoaded);
        Assert.False(viewModel.IsLoading);
        Assert.False(viewModel.ShowLoading);
        Assert.True(viewModel.ShowEmpty);
        Assert.False(viewModel.HasLoadError);
        Assert.False(viewModel.HasSnapshots);
        Assert.Empty(viewModel.SnapshotItems);
        Assert.Null(viewModel.SelectedItem);
        Assert.Null(viewModel.SelectedDetail);
        Assert.False(viewModel.HasSelectedSnapshot);
        Assert.False(viewModel.ShowSelectHint);
        Assert.False(Directory.Exists(directory));
        Assert.Equal(string.Empty, viewModel.LoadErrorText);
        Assert.Equal(text["nodes.snapshots.empty"], viewModel.EmptyText);
        Assert.True(viewModel.SnapshotDirectoryText.Contains(Path.GetFullPath(directory), StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Real_snapshots_load_newest_first_and_selection_drives_the_detail()
    {
        using TempDirectory temp = new();
        string directory = DesktopFixtures.CreateTempSnapshotDirectory(temp, 2);
        NodesPageViewModel viewModel = Create(new LocalSnapshotDirectorySource(directory), out AppLocalizer text);

        await viewModel.InitializeAsync();

        Assert.True(viewModel.HasSnapshots);
        Assert.False(viewModel.ShowEmpty);
        Assert.False(viewModel.HasLoadError);
        Assert.Equal(new[] { 2, 1 }, viewModel.SnapshotItems.Select(item => item.Sequence).ToArray());
        Assert.Equal(2, viewModel.SelectedItem?.Sequence);
        Assert.True(viewModel.HasSelectedSnapshot);
        Assert.False(viewModel.ShowSelectHint);
        SnapshotDetailViewModel detail = Assert.IsType<SnapshotDetailViewModel>(viewModel.SelectedDetail);
        Assert.Equal(2, detail.NodeCount);
        Assert.Equal(2, detail.RegionGroupCount);
        Assert.Equal(2, detail.Nodes.Count);
        NodeRowViewModel firstNode = detail.Nodes[0];
        Assert.Equal("Frankfurt One", firstNode.DisplayName);
        Assert.Contains("node-a.example.test", firstNode.EndpointText);
        Assert.Contains("443", firstNode.EndpointText);
        Assert.True(firstNode.HasServerName);
        Assert.Contains("node-a.example.test", firstNode.ServerNameText);
        Assert.True(firstNode.HasCarriers);
        Assert.Contains("quic", firstNode.CarriersText);
        Assert.Contains("tls-tcp", firstNode.CarriersText);
        Assert.Contains("cred-main", firstNode.CredentialText);
        Assert.Contains("synthetic note 2", detail.NoteText);
        Assert.Contains("rev-1", detail.PolicyText);
        Assert.Contains("1", detail.PreviousText);
        Assert.Contains("2", detail.Summary);
        Assert.Contains(viewModel.SelectedItem!.Snapshot.ChecksumSha256, detail.ChecksumText);
        Assert.Contains("UTC", detail.CreatedText);
        Assert.Equal(text["nodes.snapshots.detailTitle"], viewModel.DetailTitle);

        viewModel.SelectedItem = viewModel.SnapshotItems[1];

        SnapshotDetailViewModel older = Assert.IsType<SnapshotDetailViewModel>(viewModel.SelectedDetail);
        Assert.Equal(1, older.NodeCount);
        Assert.Single(older.Nodes);
        Assert.Contains("synthetic note 1", older.NoteText);
        Assert.Contains(text["common.none"], older.PreviousText);
        Assert.DoesNotContain("rev-1", older.PolicyText);
    }

    [Fact]
    public async Task Refresh_preserves_the_selected_sequence_while_adding_newer_snapshots()
    {
        using TempDirectory temp = new();
        string directory = DesktopFixtures.CreateTempSnapshotDirectory(temp, 2);
        NodesPageViewModel viewModel = Create(new LocalSnapshotDirectorySource(directory), out _);
        await viewModel.InitializeAsync();
        viewModel.SelectedItem = viewModel.SnapshotItems[1];
        Assert.Equal(1, viewModel.SelectedItem?.Sequence);

        LingranSnapshotStore store = new(directory);
        LingranSnapshotPreview preview = await store.ProposeAsync(DesktopFixtures.SampleManifest());
        await store.ConfirmAsync(preview);
        await viewModel.RefreshCommand.ExecuteAsync();

        Assert.Equal(3, viewModel.SnapshotItems.Count);
        Assert.Equal(3, viewModel.SnapshotItems[0].Sequence);
        Assert.Equal(1, viewModel.SelectedItem?.Sequence);
        Assert.False(viewModel.HasLoadError);
    }

    [Fact]
    public async Task Source_failure_shows_error_then_a_later_refresh_can_recover()
    {
        FakeSnapshotSource source = new FakeSnapshotSource()
            .Enqueue(SnapshotLoadResult.Failure("corrupt"))
            .Enqueue(SnapshotLoadResult.Success(Array.Empty<LingranSnapshot>()));
        NodesPageViewModel viewModel = Create(source, out AppLocalizer text);

        await viewModel.InitializeAsync();

        Assert.True(viewModel.HasLoaded);
        Assert.True(viewModel.HasLoadError);
        Assert.False(viewModel.ShowEmpty);
        Assert.False(viewModel.HasSnapshots);
        Assert.Empty(viewModel.SnapshotItems);
        Assert.Null(viewModel.SelectedDetail);
        Assert.Equal(
            text.Format("nodes.snapshots.error", text["nodes.snapshots.reason.corrupt"]),
            viewModel.LoadErrorText);

        await viewModel.RefreshCommand.ExecuteAsync();

        Assert.Equal(2, source.ReadCount);
        Assert.False(viewModel.HasLoadError);
        Assert.Equal(string.Empty, viewModel.LoadErrorText);
        Assert.True(viewModel.ShowEmpty);
        Assert.True(viewModel.HasLoaded);
    }

    [Fact]
    public async Task Source_exception_is_mapped_to_unexpected_error_without_leaking_its_message()
    {
        FakeSnapshotSource source = new FakeSnapshotSource()
            .EnqueueThrow(new InvalidOperationException("sensitive-detail-do-not-show"));
        NodesPageViewModel viewModel = Create(source, out AppLocalizer text);

        await viewModel.InitializeAsync();

        Assert.True(viewModel.HasLoadError);
        Assert.Equal(
            text.Format("nodes.snapshots.error", text["nodes.snapshots.reason.unexpected"]),
            viewModel.LoadErrorText);
        Assert.DoesNotContain("sensitive-detail-do-not-show", viewModel.LoadErrorText);
        Assert.False(viewModel.HasSnapshots);
    }

    [Fact]
    public async Task Manifest_import_preview_shows_real_node_rows()
    {
        NodesPageViewModel viewModel = Create(new FakeSnapshotSource(), out AppLocalizer text);
        viewModel.ImportText = DesktopFixtures.SampleManifestJson();

        viewModel.PreviewCommand.Execute(null);

        Assert.True(viewModel.HasPreview);
        Assert.True(viewModel.PreviewSucceeded);
        Assert.False(viewModel.PreviewFailed);
        Assert.False(viewModel.HasImportNotice);
        Assert.False(viewModel.ShowPreviewCredentialsNote);
        Assert.True(viewModel.HasPreviewNodes);
        Assert.Equal(2, viewModel.PreviewNodes.Count);
        Assert.Equal("Frankfurt One", viewModel.PreviewNodes[0].DisplayName);
        Assert.Contains("eu-west", viewModel.PreviewNodes[0].RegionText);
        Assert.Contains(text["nodes.import.kind.manifest"], viewModel.PreviewSuccessText);
        Assert.Contains("2", viewModel.PreviewSuccessText);
        Assert.Equal(string.Empty, viewModel.PreviewErrorText);
        Assert.False(viewModel.HasLoadError);
    }

    [Fact]
    public void Config_import_preview_counts_hidden_credentials_and_never_shows_the_token()
    {
        NodesPageViewModel viewModel = Create(new FakeSnapshotSource(), out AppLocalizer text);
        string json = DesktopFixtures.SampleConfigJson(out string token);
        viewModel.ImportText = json;

        viewModel.PreviewCommand.Execute(null);

        Assert.True(viewModel.PreviewSucceeded);
        Assert.True(viewModel.ShowPreviewCredentialsNote);
        Assert.False(string.IsNullOrWhiteSpace(viewModel.PreviewCredentialsNote));
        Assert.True(viewModel.HasPreviewNodes);
        Assert.Equal(2, viewModel.PreviewNodes.Count);
        string rowText = string.Join("\n", viewModel.PreviewNodes.Select(node =>
            node.DisplayName + " " + node.RegionText + " " + node.IdText + " " + node.EndpointText + " " +
            node.ServerNameText + " " + node.CarriersText + " " + node.CredentialText));
        Assert.DoesNotContain(token, viewModel.PreviewSuccessText);
        Assert.DoesNotContain(token, viewModel.PreviewCredentialsNote);
        Assert.DoesNotContain(token, rowText);
        Assert.Contains(text["nodes.import.kind.config"], viewModel.PreviewSuccessText);
        Assert.Contains("1", viewModel.PreviewSuccessText);
        Assert.Equal(string.Empty, viewModel.PreviewErrorText);
    }

    [Fact]
    public void Empty_import_request_places_a_notice_and_editing_clears_it()
    {
        NodesPageViewModel viewModel = Create(new FakeSnapshotSource(), out AppLocalizer text);
        viewModel.ImportText = "   ";

        viewModel.PreviewCommand.Execute(null);

        Assert.True(viewModel.HasImportNotice);
        Assert.Equal(text["nodes.import.noInput"], viewModel.ImportNoticeText);
        Assert.False(viewModel.HasPreview);
        Assert.False(viewModel.PreviewSucceeded);
        Assert.False(viewModel.PreviewFailed);
        Assert.False(viewModel.HasPreviewNodes);
        Assert.Empty(viewModel.PreviewNodes);
        Assert.Equal(string.Empty, viewModel.PreviewErrorText);

        viewModel.ImportText = DesktopFixtures.SampleManifestJson();

        Assert.False(viewModel.HasImportNotice);
        Assert.Equal(string.Empty, viewModel.ImportNoticeText);
        Assert.False(viewModel.HasPreview);
    }

    [Fact]
    public void Invalid_import_preview_uses_code_and_path_without_echoing_the_input()
    {
        NodesPageViewModel viewModel = Create(new FakeSnapshotSource(), out AppLocalizer text);
        viewModel.ImportText = "{\"format\":\"" + DesktopFixtures.CredentialHandle + "\",\"version\":1}";

        viewModel.PreviewCommand.Execute(null);

        Assert.True(viewModel.HasPreview);
        Assert.False(viewModel.PreviewSucceeded);
        Assert.True(viewModel.PreviewFailed);
        Assert.False(viewModel.HasPreviewNodes);
        Assert.Empty(viewModel.PreviewNodes);
        Assert.False(viewModel.ShowPreviewCredentialsNote);
        Assert.Equal(
            text.Format("nodes.import.error", "$.format", "unsupported_format"),
            viewModel.PreviewErrorText);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, viewModel.PreviewErrorText);
        Assert.Equal(string.Empty, viewModel.PreviewSuccessText);

        viewModel.ImportText = DesktopFixtures.SampleManifestJson();

        Assert.False(viewModel.HasPreview);
        Assert.False(viewModel.PreviewFailed);
        Assert.Equal(string.Empty, viewModel.PreviewErrorText);
    }

    [Fact]
    public void Oversized_import_document_uses_the_too_large_localized_error()
    {
        NodesPageViewModel viewModel = Create(new FakeSnapshotSource(), out AppLocalizer text);
        viewModel.ImportText = new string('x', LingranLimits.MaxDocumentBytes + 1);

        viewModel.PreviewCommand.Execute(null);

        Assert.True(viewModel.PreviewFailed);
        Assert.Equal(text["nodes.import.error.tooLarge"], viewModel.PreviewErrorText);
        Assert.False(viewModel.HasPreviewNodes);
    }
}

public sealed class ToolsAndOtherPagesTests
{
    [Fact]
    public void Tools_lists_the_real_diagnostic_catalog_and_no_registered_probes()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        ShellHarness second = DesktopFixtures.CreateShell();
        ToolsPageViewModel tools = shell.ViewModel.Tools;
        ToolsPageViewModel again = second.ViewModel.Tools;
        IReadOnlyList<ToolGroupViewModel> groups = tools.Groups;

        Assert.Equal(2, groups.Count);
        Assert.Equal(11, groups[0].Checks.Count);
        Assert.Equal(14, groups[1].Checks.Count);
        Assert.All(groups.SelectMany(group => group.Checks), check => Assert.False(check.HasProbe));
        Assert.Equal(25, groups.SelectMany(group => group.Checks).Select(check => check.Id).Distinct().Count());
        Assert.Contains("25", tools.StatsDefinitionsText);
        Assert.Contains("0", tools.StatsProbesText);
        Assert.Equal(tools.StatsDefinitionsText, again.StatsDefinitionsText);
        Assert.Equal(tools.StatsProbesText, again.StatsProbesText);
        Assert.Equal(tools.StatsEngineText, again.StatsEngineText);

        IReadOnlySet<string> catalogIds = DiagnosticRegistry.CreateDefault().Definitions.Select(definition => definition.Id).ToHashSet();
        Assert.All(groups.SelectMany(group => group.Checks), check =>
        {
            Assert.Contains(check.Id, catalogIds);
            Assert.False(string.IsNullOrWhiteSpace(check.Title));
            Assert.False(string.IsNullOrWhiteSpace(check.Claim));
            Assert.False(string.IsNullOrWhiteSpace(check.ProbeText));
        });
        Assert.Contains("11", groups[0].CountText);
        Assert.Contains("14", groups[1].CountText);

        string englishTitle = groups[0].Checks[0].Title;
        string englishGroup = groups[0].Title;
        shell.ViewModel.ToggleLanguageCommand.Execute(null);
        IReadOnlyList<ToolGroupViewModel> chineseGroups = tools.Groups;
        Assert.Equal(2, chineseGroups.Count);
        Assert.Equal(25, chineseGroups.SelectMany(group => group.Checks).Count());
        Assert.NotEqual(englishTitle, chineseGroups[0].Checks[0].Title);
        Assert.NotEqual(englishGroup, chineseGroups[0].Title);
        Assert.All(chineseGroups.SelectMany(group => group.Checks), check => Assert.False(check.HasProbe));
    }

    [Fact]
    public void Policy_network_and_insights_empty_states_only_name_missing_sources()
    {
        ShellHarness shell = DesktopFixtures.CreateShell();
        MainWindowViewModel viewModel = shell.ViewModel;
        AppLocalizer text = shell.Text;

        Assert.True(viewModel.Network.HasNoValidatedConfiguration);
        Assert.Empty(viewModel.Network.ConfigSections);
        Assert.Empty(viewModel.Network.Pools);
        Assert.False(viewModel.Network.HasPools);
        Assert.False(viewModel.Network.HasNoPools);
        Assert.Equal(text["network.runtime.badge"], viewModel.Network.RuntimeBadge);
        Assert.False(string.IsNullOrWhiteSpace(viewModel.Network.RuntimeBody));
        Assert.True(viewModel.Policy.HasNoValidatedConfiguration);
        Assert.Equal(string.Empty, viewModel.Policy.DefaultPoolText);
        Assert.Equal(string.Empty, viewModel.Policy.RuleSetsText);
        Assert.Contains("4", viewModel.Policy.MissingBody.Split('\n').Length.ToString(CultureInfo.InvariantCulture));
        Assert.Equal(5, viewModel.Insights.Sources.Count);
        Assert.All(viewModel.Insights.Sources, source =>
        {
            Assert.False(string.IsNullOrWhiteSpace(source.Title));
            Assert.False(string.IsNullOrWhiteSpace(source.Body));
        });
        Assert.Equal(text["insights.noFake"], viewModel.Insights.NoFake);
        Assert.False(string.IsNullOrWhiteSpace(viewModel.Insights.Privacy));
        Assert.Contains("real ClientHost relay", viewModel.Insights.NoFake);
    }
}

public sealed class LocalizationCatalogTests
{
    [Fact]
    public void Every_catalog_entry_has_two_nonempty_languages_and_matching_placeholders()
    {
        Assert.NotEmpty(AppLocalizerCatalog.Texts);
        foreach (KeyValuePair<string, LocalizedText> pair in AppLocalizerCatalog.Texts)
        {
            Assert.False(string.IsNullOrWhiteSpace(pair.Key));
            Assert.False(string.IsNullOrWhiteSpace(pair.Value.English), pair.Key);
            Assert.False(string.IsNullOrWhiteSpace(pair.Value.Chinese), pair.Key);
            Assert.Equal(pair.Value.English, pair.Value.For(AppLanguage.English));
            Assert.Equal(pair.Value.Chinese, pair.Value.For(AppLanguage.Chinese));
            Assert.Equal(Placeholders(pair.Value.English), Placeholders(pair.Value.Chinese));
        }
    }

    [Fact]
    public void Unknown_keys_fall_back_to_the_key_and_language_can_be_toggled()
    {
        AppLocalizer text = new(AppLanguage.English);
        int changes = 0;
        text.LanguageChanged += (_, _) => changes++;

        Assert.Equal("missing.key", text["missing.key"]);
        Assert.Equal(AppLanguage.English, text.Language);
        text.SetLanguage(AppLanguage.English);
        Assert.Equal(0, changes);
        text.ToggleLanguage();

        Assert.Equal(AppLanguage.Chinese, text.Language);
        Assert.Equal(1, changes);
        Assert.Equal("missing.key", text["missing.key"]);
    }

    private static string[] Placeholders(string value) =>
        Regex.Matches(value, @"\{(\d+)(?::[^}]*)?\}")
            .Select(match => match.Groups[1].Value)
            .OrderBy(index => index, StringComparer.Ordinal)
            .ToArray();
}
