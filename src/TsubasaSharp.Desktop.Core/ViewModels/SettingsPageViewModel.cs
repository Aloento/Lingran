using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Presentation;
using TsubasaSharp.Desktop.Core.Services;
using TsubasaSharp.Desktop.Core.State;
using TsubasaSharp.Config;

namespace TsubasaSharp.Desktop.Core.ViewModels;

/// <summary>The visible validation lifecycle of the settings editor.</summary>
public enum SettingsValidationState
{
    NotValidated,
    EmptyAttempt,
    Valid,
    Invalid,
}

/// <summary>A localized diagnostic line for binding, retaining the fixed core detail when it differs.</summary>
public sealed record SettingsDiagnosticRow(string Code, string Path, string Message, string? CoreDetail = null)
{
    /// <summary>Whether the original fixed-English core detail is shown separately.</summary>
    public bool HasCoreDetail => !string.IsNullOrEmpty(CoreDetail);
}

/// <summary>Settings page: strict local validation, file loading, the shared summary and redacted output.</summary>
public sealed class SettingsPageViewModel : PageViewModel
{
    private readonly IClientConfigValidationService _validation;
    private readonly IConfigFileSource _files;
    private readonly WorkspaceState _workspace;
    private string _editorText = string.Empty;
    private SettingsValidationState _state = SettingsValidationState.NotValidated;
    private IReadOnlyList<ConfigDiagnostic> _diagnostics = Array.Empty<ConfigDiagnostic>();
    private string? _loadedFileName;
    private ConfigFileError? _fileError;

    /// <summary>Creates the settings page.</summary>
    public SettingsPageViewModel(
        AppLocalizer text,
        IClientConfigValidationService validation,
        IConfigFileSource files,
        WorkspaceState workspace)
        : base(text)
    {
        _validation = validation ?? throw new ArgumentNullException(nameof(validation));
        _files = files ?? throw new ArgumentNullException(nameof(files));
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        ValidateCommand = new RelayCommand(Validate);
        ClearCommand = new RelayCommand(Clear);
    }

    /// <summary>Runs strict local validation of the editor text.</summary>
    public RelayCommand ValidateCommand { get; }

    /// <summary>Clears the editor and the current result; the last validated summary stays available to other pages.</summary>
    public RelayCommand ClearCommand { get; }

    /// <summary>Small uppercase eyebrow text.</summary>
    public string Eyebrow => Text["settings.eyebrow"];

    /// <summary>Editor card heading.</summary>
    public string EditorTitle => Text["settings.editor.title"];

    /// <summary>Editor field label.</summary>
    public string EditorLabel => Text["settings.editor.label"];

    /// <summary>Editor help text.</summary>
    public string EditorHelp => Text["settings.editor.help"];

    /// <summary>Editor placeholder.</summary>
    public string EditorWatermark => Text["settings.editor.watermark"];

    /// <summary>Validate button label.</summary>
    public string ValidateText => Text["settings.validate"];

    /// <summary>Clear button label.</summary>
    public string ClearText => Text["settings.clear"];

    /// <summary>Open-file button label.</summary>
    public string OpenFileText => Text["settings.openFile"];

    /// <summary>File-picker dialog title.</summary>
    public string FileDialogTitle => Text["settings.openFile"];

    /// <summary>Localized file-type filter shown by the file picker.</summary>
    public string FileFilterName => Text["settings.file.filterName"];

    /// <summary>Editor content, bound to the text box. Editing resets the visible validation state and file notices.</summary>
    public string EditorText
    {
        get => _editorText;
        set
        {
            string next = value ?? string.Empty;
            if (!SetProperty(ref _editorText, next))
            {
                return;
            }

            _loadedFileName = null;
            _fileError = null;
            _state = SettingsValidationState.NotValidated;
            _diagnostics = Array.Empty<ConfigDiagnostic>();
            OnAllPropertiesChanged();
        }
    }

    /// <summary>The loaded-file notice, if the last file load succeeded.</summary>
    public string FileNoticeText => _loadedFileName is null
        ? string.Empty
        : Text.Format("settings.file.loaded", _loadedFileName);

    /// <summary>Whether the loaded-file notice is visible.</summary>
    public bool HasFileNotice => _loadedFileName is not null;

    /// <summary>The localized file read error, if any.</summary>
    public string FileErrorText => _fileError is { } error
        ? ConfigFileErrorText.Describe(Text, error)
        : string.Empty;

    /// <summary>Whether a file error is visible.</summary>
    public bool HasFileError => _fileError is not null;

    /// <summary>The validation lifecycle state for tests and derived presentation.</summary>
    public SettingsValidationState State => _state;

    /// <summary>Raw diagnostics from the last validation attempt; empty after editing.</summary>
    public IReadOnlyList<ConfigDiagnostic> Diagnostics => _diagnostics;

    /// <summary>Whether the last validation succeeded.</summary>
    public bool IsValidResult => _state == SettingsValidationState.Valid;

    /// <summary>Whether the last validation was rejected.</summary>
    public bool IsInvalidResult => _state == SettingsValidationState.Invalid;

    /// <summary>Whether neither a valid nor rejected result is currently displayed.</summary>
    public bool IsNeutralResult => _state is SettingsValidationState.NotValidated or SettingsValidationState.EmptyAttempt;

    /// <summary>Whether the current result has diagnostics to show.</summary>
    public bool HasDiagnostics => _diagnostics.Count > 0;

    /// <summary>Localized headline for the current validation state.</summary>
    public string ResultTitle => _state switch
    {
        SettingsValidationState.Valid => Text["settings.result.validTitle"],
        SettingsValidationState.Invalid => Text.Format("settings.result.invalidTitle", _diagnostics.Count),
        _ => Text["settings.result.emptyTitle"],
    };

    /// <summary>Localized explanation for the current validation state.</summary>
    public string ResultBody => _state switch
    {
        SettingsValidationState.Valid => Text["settings.result.validBody"],
        SettingsValidationState.Invalid => Text["settings.result.invalidBody"],
        _ => Text["settings.result.emptyBody"],
    };

    /// <summary>Rows for the diagnostics list; known codes get localized copy, unknown codes keep the fixed core message.</summary>
    public IReadOnlyList<SettingsDiagnosticRow> DiagnosticRows => _diagnostics
        .Select(ToDiagnosticRow)
        .ToArray();

    private SettingsDiagnosticRow ToDiagnosticRow(ConfigDiagnostic diagnostic)
    {
        if (AppLocalizerCatalog.Texts.TryGetValue(diagnostic.Code, out LocalizedText? localized))
        {
            string shownMessage = localized.For(Text.Language);
            string? coreDetail = string.Equals(shownMessage, diagnostic.Message, StringComparison.Ordinal)
                ? null
                : Text.Format("settings.diagnostics.coreDetail", diagnostic.Message);
            return new SettingsDiagnosticRow(diagnostic.Code, diagnostic.Path, shownMessage, coreDetail);
        }

        return new SettingsDiagnosticRow(diagnostic.Code, diagnostic.Path, diagnostic.Message);
    }

    /// <summary>Diagnostics section heading.</summary>
    public string DiagnosticsTitle => Text["settings.diagnostics.title"];

    /// <summary>Code column label.</summary>
    public string CodeLabel => Text["settings.diagnostics.code"];

    /// <summary>Path column label.</summary>
    public string PathLabel => Text["settings.diagnostics.path"];

    /// <summary>Message column label.</summary>
    public string MessageLabel => Text["settings.diagnostics.message"];

    /// <summary>Empty diagnostics text.</summary>
    public string DiagnosticsEmpty => Text["settings.diagnostics.empty"];

    /// <summary>Whether a validated configuration summary exists in the shared workspace.</summary>
    public bool HasValidatedConfiguration => _workspace.HasValidatedConfiguration;

    /// <summary>Whether the shared summary is absent.</summary>
    public bool HasNoValidatedConfiguration => !HasValidatedConfiguration;

    /// <summary>Shared-summary heading.</summary>
    public string SummaryTitle => Text["settings.summary.title"];

    /// <summary>Shared-summary note.</summary>
    public string SummaryNote => Text["settings.summary.note"];

    /// <summary>Explains how to obtain a summary when no configuration has been validated.</summary>
    public string SummaryEmpty => Text["settings.summary.empty"];

    /// <summary>All safe summary lines for the last validated document.</summary>
    public string SummaryBody => _workspace.ValidatedSummary is { } summary
        ? ConfigSummaryText.SettingsSummaryBody(Text, summary)
        : string.Empty;

    /// <summary>Heading of the core-redacted document.</summary>
    public string RedactedTitle => Text["settings.redacted.title"];

    /// <summary>Redacted document note.</summary>
    public string RedactedNote => Text["settings.redacted.note"];

    /// <summary>The core-redacted document; safe for display and not re-importable.</summary>
    public string RedactedJson => _workspace.RedactedJson ?? string.Empty;

    /// <summary>Whether a redacted document is available.</summary>
    public bool HasRedactedJson => _workspace.RedactedJson is not null;

    /// <summary>Explains that the summary is shared with other pages.</summary>
    public string WorkspaceNote => Text["settings.workspaceNote"];

    /// <summary>Runs validation and updates shared state only when the document is valid.</summary>
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(_editorText))
        {
            _state = SettingsValidationState.EmptyAttempt;
            _diagnostics = Array.Empty<ConfigDiagnostic>();
            OnAllPropertiesChanged();
            return;
        }

        ClientConfigValidation result = _validation.Validate(_editorText);
        if (result.IsValid)
        {
            if (result.Summary is null || result.RedactedJson is null)
            {
                throw new InvalidOperationException("A valid validation result must carry a summary and redacted text.");
            }

            _state = SettingsValidationState.Valid;
            _diagnostics = result.Diagnostics.ToArray();
            _workspace.AcceptValidated(result.Summary, result.RedactedJson);
        }
        else
        {
            _state = SettingsValidationState.Invalid;
            _diagnostics = result.Diagnostics.ToArray();
        }

        OnAllPropertiesChanged();
    }

    /// <summary>Clears the editor and visible result without discarding the shared validated summary.</summary>
    public void Clear()
    {
        EditorText = string.Empty;
        _state = SettingsValidationState.NotValidated;
        _diagnostics = Array.Empty<ConfigDiagnostic>();
        _loadedFileName = null;
        _fileError = null;
        OnAllPropertiesChanged();
    }

    /// <summary>Reads a selected local file into the editor using the injected file port; it never applies the config.</summary>
    public async Task LoadFromFileAsync(string? path, CancellationToken cancellationToken = default)
    {
        ConfigFileReadResult result;
        try
        {
            result = await _files.ReadAsync(path, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            result = ConfigFileReadResult.Fail(ConfigFileError.IoError);
        }

        if (!result.IsSuccess)
        {
            _fileError = result.Error == ConfigFileError.None ? ConfigFileError.Generic : result.Error;
            _loadedFileName = null;
            OnAllPropertiesChanged();
            return;
        }

        _fileError = null;
        _loadedFileName = result.FileName;
        _state = SettingsValidationState.NotValidated;
        _diagnostics = Array.Empty<ConfigDiagnostic>();
        _editorText = result.Text ?? string.Empty;
        OnPropertyChanged(nameof(EditorText));
        OnAllPropertiesChanged();
    }

    /// <summary>Reports that a chosen storage item had no accessible local path.</summary>
    public void ReportFilePickerUnavailable()
    {
        _loadedFileName = null;
        _fileError = ConfigFileError.Unavailable;
        OnAllPropertiesChanged();
    }
}

internal static class ConfigFileErrorText
{
    public static string Describe(AppLocalizer text, ConfigFileError error) => error switch
    {
        ConfigFileError.EmptyPath => text["settings.file.error.empty_path"],
        ConfigFileError.InvalidPath => text["settings.file.error.invalid_path"],
        ConfigFileError.NotFound => text["settings.file.error.not_found"],
        ConfigFileError.AccessDenied => text["settings.file.error.access_denied"],
        ConfigFileError.IoError => text["settings.file.error.io_error"],
        ConfigFileError.TooLarge => text["settings.file.error.too_large"],
        ConfigFileError.NotUtf8 => text["settings.file.error.not_utf8"],
        ConfigFileError.Unavailable => text["settings.file.error.unavailable"],
        ConfigFileError.Generic => text.Format("settings.file.error.generic", text["settings.file.error.io_error"]),
        _ => string.Empty,
    };
}
