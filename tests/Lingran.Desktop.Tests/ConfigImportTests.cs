using Lingran.Config;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;

namespace Lingran.Desktop.Tests;

internal sealed class FakeConfigImportPlatform : IConfigImportPlatform
{
    public Func<string, string, ConfigImportDocument> PickHandler { get; set; } =
        (_, _) => ConfigImportDocument.Cancelled;

    public Func<ConfigImportDocument> ClipboardHandler { get; set; } =
        () => ConfigImportDocument.Fail(ConfigImportSourceError.EmptyClipboard);

    public int PickCalls { get; private set; }

    public int ClipboardCalls { get; private set; }

    public Task<ConfigImportDocument> PickJsonFileAsync(string dialogTitle, string filterName, CancellationToken cancellationToken = default)
    {
        PickCalls++;
        return Task.FromResult(PickHandler(dialogTitle, filterName));
    }

    public Task<ConfigImportDocument> ReadClipboardTextAsync(CancellationToken cancellationToken = default)
    {
        ClipboardCalls++;
        return Task.FromResult(ClipboardHandler());
    }
}

public sealed class ConfigImportTests
{
    private static SettingsPageViewModel Create(
        FakeConfigImportPlatform platform,
        out AppLocalizer text,
        out WorkspaceState workspace,
        RuntimeSessionViewModel? runtime = null)
    {
        text = new AppLocalizer(AppLanguage.English);
        workspace = new WorkspaceState();
        return new SettingsPageViewModel(
            text, new ClientConfigValidationService(), new LocalConfigFileSource(), workspace, runtime, null, platform);
    }

    [Fact]
    public void Import_text_enforces_strict_utf8_size_and_bom_normalization()
    {
        Assert.Equal(ConfigImportSourceError.EmptyInput, ConfigImportText.Prepare("  \n\t", out _));
        Assert.Equal(ConfigImportSourceError.TooLarge,
            ConfigImportText.Prepare(new string('a', ConfigLimits.MaxDocumentBytes + 1), out _));
        Assert.Equal(ConfigImportSourceError.NotUtf8,
            ConfigImportText.Prepare("{\"version\":1,\"note\":\"\uD800\"}", out _));
        Assert.Equal(ConfigImportSourceError.None, ConfigImportText.Prepare("\uFEFF{\"version\":1}", out string normalized));
        Assert.Equal("{\"version\":1}", normalized);
    }

    [Fact]
    public async Task File_import_previews_before_confirm_and_confirm_validates_without_touching_trust_roots()
    {
        var platform = new FakeConfigImportPlatform
        {
            PickHandler = (title, filter) =>
            {
                Assert.False(string.IsNullOrWhiteSpace(title));
                Assert.False(string.IsNullOrWhiteSpace(filter));
                return ConfigImportDocument.Ok(DesktopFixtures.ClientJson, "client.json");
            },
        };
        SettingsPageViewModel viewModel = Create(platform, out AppLocalizer text, out WorkspaceState workspace);
        viewModel.EditorText = "manual editor text";
        using TempDirectory temp = new();
        string trustRoot = temp.Combine("ca.pem");
        viewModel.TrustRootPath = trustRoot;
        viewModel.SecretFileRoot = temp.Combine("secrets");

        await viewModel.ImportFromFileCommand.ExecuteAsync();

        Assert.Equal(1, platform.PickCalls);
        Assert.Equal("manual editor text", viewModel.EditorText);
        Assert.False(workspace.HasValidatedConfiguration);
        Assert.True(viewModel.HasImportPreview);
        Assert.True(viewModel.ImportPreviewValid);
        Assert.False(viewModel.ImportPreviewInvalid);
        Assert.False(viewModel.HasImportDiagnostics);
        Assert.True(viewModel.CanConfirmImport);
        Assert.True(viewModel.ConfirmImportCommand.CanExecute(null));
        Assert.Equal(text["settings.import.previewTitle.valid"], viewModel.ImportPreviewTitle);
        Assert.Contains("client.json", viewModel.ImportPreviewSourceText);
        Assert.Contains("2", viewModel.ImportPreviewSummary);
        Assert.Contains("primary", viewModel.ImportPreviewSummary);
        Assert.DoesNotContain(DesktopFixtures.CredentialHandle, viewModel.ImportPreviewSummary);
        Assert.Equal(trustRoot, viewModel.TrustRootPath);
        Assert.Equal(text["settings.import.safety"], viewModel.ImportSafetyNote);

        viewModel.ConfirmImportCommand.Execute(null);

        Assert.Equal(DesktopFixtures.ClientJson, viewModel.EditorText);
        Assert.Equal(SettingsValidationState.Valid, viewModel.State);
        Assert.True(viewModel.IsValidResult);
        Assert.True(workspace.HasValidatedConfiguration);
        Assert.True(viewModel.HasValidatedConfiguration);
        Assert.False(viewModel.HasImportPreview);
        Assert.False(viewModel.CanConfirmImport);
        Assert.False(viewModel.ConfirmImportCommand.CanExecute(null));
        Assert.True(viewModel.HasImportNotice);
        Assert.Contains("client.json", viewModel.ImportNoticeText);
        Assert.Equal(trustRoot, viewModel.TrustRootPath);
        Assert.Equal(temp.Combine("secrets"), viewModel.SecretFileRoot);
        Assert.Equal(string.Empty, viewModel.DnsTrustRootPath);
        Assert.Equal(text.Format("settings.import.confirmed", "client.json"), viewModel.ImportNoticeText);
    }

    [Fact]
    public async Task Confirmed_import_auto_validates_and_enables_runtime_load_for_a_runtime_session()
    {
        var platform = new FakeConfigImportPlatform
        {
            ClipboardHandler = () => ConfigImportDocument.Ok(DesktopFixtures.ClientJson, null),
        };
        using TempDirectory temp = new();
        DesktopShellServices services = DesktopShellServices.CreateLocal(
            new AppLocalizer(AppLanguage.English), temp.Combine("missing"), importPlatform: platform);
        MainWindowViewModel shell = new(services);
        try
        {
            await shell.Settings.ImportFromClipboardCommand.ExecuteAsync();

            Assert.True(shell.Settings.ImportPreviewValid);
            Assert.Contains(services.Text["settings.import.source.clipboard"], shell.Settings.ImportPreviewSourceText);
            Assert.False(shell.Settings.CanLoadIntoRuntime);

            shell.Settings.ConfirmImportCommand.Execute(null);

            Assert.True(shell.Settings.IsValidResult);
            Assert.True(shell.Settings.CanLoadIntoRuntime);
            Assert.True(shell.Settings.LoadIntoRuntimeCommand.CanExecute(null));
            Assert.True(shell.Settings.HasImportNotice);
            Assert.Contains(services.Text["settings.import.source.clipboard"], shell.Settings.ImportNoticeText);

            shell.Settings.EditorText += "\n";
            Assert.Equal(SettingsValidationState.NotValidated, shell.Settings.State);
            Assert.True(shell.Settings.HasValidatedConfiguration);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public async Task Rejected_preview_is_non_secret_and_never_replaces_the_editor_or_workspace()
    {
        // privacy-scan: allow-next-line secret.assignment reason="Synthetic negative-test sentinel used only to prove config import rejects unknown fields and never echoes it"
        const string secretEcho = "preview-secret-token-value-must-not-echo";
        string candidate = "{\"version\":1,\"rawToken\":\"" + secretEcho + "\"}";
        var platform = new FakeConfigImportPlatform
        {
            PickHandler = (_, _) => ConfigImportDocument.Ok(candidate, "bad.json"),
        };
        SettingsPageViewModel viewModel = Create(platform, out AppLocalizer text, out WorkspaceState workspace);
        viewModel.EditorText = "existing manual configuration";

        await viewModel.ImportFromFileCommand.ExecuteAsync();

        Assert.Equal("existing manual configuration", viewModel.EditorText);
        Assert.False(workspace.HasValidatedConfiguration);
        Assert.True(viewModel.HasImportPreview);
        Assert.False(viewModel.ImportPreviewValid);
        Assert.True(viewModel.ImportPreviewInvalid);
        Assert.True(viewModel.HasImportDiagnostics);
        Assert.NotEmpty(viewModel.ImportDiagnosticRows);
        Assert.Equal(ConfigErrorCodes.UnknownField, viewModel.ImportDiagnosticRows[0].Code);
        Assert.False(viewModel.CanConfirmImport);
        Assert.False(viewModel.ConfirmImportCommand.CanExecute(null));
        string rendered = viewModel.ImportPreviewTitle + "\n" + string.Join("\n",
            viewModel.ImportDiagnosticRows.Select(row => row.Code + " " + row.Path + " " + row.Message + " " + row.CoreDetail));
        Assert.DoesNotContain(secretEcho, rendered);
        Assert.Contains(text["settings.import.previewTitle.invalid"].Split("{")[0], viewModel.ImportPreviewTitle);
        Assert.Equal(string.Empty, viewModel.ImportPreviewSummary);

        viewModel.ConfirmImportCommand.Execute(null);
        Assert.Equal("existing manual configuration", viewModel.EditorText);
        Assert.False(workspace.HasValidatedConfiguration);
    }

    [Fact]
    public async Task Clipboard_import_reports_empty_and_unavailable_sources_without_changing_the_editor()
    {
        var platform = new FakeConfigImportPlatform();
        SettingsPageViewModel viewModel = Create(platform, out AppLocalizer text, out _);
        viewModel.EditorText = "manual";

        await viewModel.ImportFromClipboardCommand.ExecuteAsync();

        Assert.Equal(1, platform.ClipboardCalls);
        Assert.True(viewModel.HasImportError);
        Assert.Equal(text["settings.import.error.emptyClipboard"], viewModel.ImportErrorText);
        Assert.False(viewModel.HasImportPreview);
        Assert.Equal("manual", viewModel.EditorText);

        platform.ClipboardHandler = () => ConfigImportDocument.Fail(ConfigImportSourceError.Unavailable);
        await viewModel.ImportFromClipboardCommand.ExecuteAsync();
        Assert.True(viewModel.HasImportError);
        Assert.Equal(text["settings.import.error.unavailable"], viewModel.ImportErrorText);
        Assert.Equal("manual", viewModel.EditorText);

        platform.ClipboardHandler = () => ConfigImportDocument.Ok(DesktopFixtures.ClientJson, null);
        await viewModel.ImportFromClipboardCommand.ExecuteAsync();
        Assert.False(viewModel.HasImportError);
        Assert.True(viewModel.ImportPreviewValid);
        Assert.Contains(text["settings.import.source.clipboard"], viewModel.ImportPreviewSourceText);
        Assert.Equal("manual", viewModel.EditorText);
    }

    [Fact]
    public async Task Cancelled_picker_keeps_the_current_preview_and_failures_clear_it()
    {
        var platform = new FakeConfigImportPlatform
        {
            PickHandler = (_, _) => ConfigImportDocument.Ok(DesktopFixtures.ClientJson, "client.json"),
        };
        SettingsPageViewModel viewModel = Create(platform, out AppLocalizer text, out _);
        viewModel.EditorText = "manual";
        await viewModel.ImportFromFileCommand.ExecuteAsync();
        Assert.True(viewModel.ImportPreviewValid);

        platform.PickHandler = (_, _) => ConfigImportDocument.Cancelled;
        await viewModel.ImportFromFileCommand.ExecuteAsync();
        Assert.True(viewModel.ImportPreviewValid);
        Assert.False(viewModel.HasImportError);
        Assert.Equal("manual", viewModel.EditorText);

        platform.PickHandler = (_, _) => ConfigImportDocument.Fail(ConfigImportSourceError.IoError);
        await viewModel.ImportFromFileCommand.ExecuteAsync();
        Assert.False(viewModel.HasImportPreview);
        Assert.True(viewModel.HasImportError);
        Assert.Equal(text["settings.file.error.io_error"], viewModel.ImportErrorText);
        Assert.Equal("manual", viewModel.EditorText);
    }

    [Fact]
    public void Oversized_and_non_utf8_inputs_are_rejected_before_validation_and_discard_clears_the_preview()
    {
        SettingsPageViewModel viewModel = Create(new FakeConfigImportPlatform(), out AppLocalizer text, out _);
        viewModel.EditorText = "manual";

        viewModel.PreviewImportText(new string('a', ConfigLimits.MaxDocumentBytes + 1));
        Assert.True(viewModel.HasImportError);
        Assert.Equal(text["settings.file.error.too_large"], viewModel.ImportErrorText);
        Assert.False(viewModel.HasImportPreview);

        viewModel.PreviewImportText("{\"version\":1,\"note\":\"\uD800\"}");
        Assert.Equal(text["settings.file.error.not_utf8"], viewModel.ImportErrorText);
        Assert.False(viewModel.HasImportPreview);

        viewModel.PreviewImportText("   ");
        Assert.Equal(text["settings.import.error.emptyInput"], viewModel.ImportErrorText);

        viewModel.PreviewImportText(DesktopFixtures.ClientJson, "client.json");
        Assert.True(viewModel.ImportPreviewValid);
        viewModel.DiscardImportCommand.Execute(null);
        Assert.False(viewModel.HasImportPreview);
        Assert.False(viewModel.HasImportError);
        Assert.Equal("manual", viewModel.EditorText);
        Assert.Equal(SettingsValidationState.NotValidated, viewModel.State);
    }

    [Fact]
    public void Import_copy_is_localized_in_both_languages()
    {
        SettingsPageViewModel viewModel = Create(new FakeConfigImportPlatform(), out AppLocalizer text, out _);
        viewModel.PreviewImportText(DesktopFixtures.ClientJson, "client.json");
        string englishTitle = viewModel.ImportTitle;
        string englishPreview = viewModel.ImportPreviewTitle;
        string englishSource = viewModel.ImportPreviewSourceText;

        text.ToggleLanguage();

        Assert.NotEqual(englishTitle, viewModel.ImportTitle);
        Assert.NotEqual(englishPreview, viewModel.ImportPreviewTitle);
        Assert.NotEqual(englishSource, viewModel.ImportPreviewSourceText);
        Assert.Contains("导入", viewModel.ImportTitle);
        Assert.Contains("client.json", viewModel.ImportPreviewSourceText);
    }
}
