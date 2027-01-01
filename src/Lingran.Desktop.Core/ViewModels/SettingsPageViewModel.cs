using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Runtime;
using Lingran.Config;

namespace Lingran.Desktop.Core.ViewModels;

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
    private readonly RuntimeSessionViewModel? _runtime;
    private readonly AppearanceState _appearance;
    private string? _loadedFileName;
    private string? _loadedRuntimeText;
    private string? _loadedRuntimeOptionsKey;
    private bool _runtimeRejected;
    private ConfigFileError? _fileError;
    private string _trustRootPath = string.Empty;
    private string _dnsTrustRootPath = string.Empty;
    private string _secretFileRoot = string.Empty;
    private string _ruleSetStorePath = string.Empty;
    private string _invalidOptionsKey = string.Empty;

    /// <summary>Creates the settings page.</summary>
    public SettingsPageViewModel(
        AppLocalizer text,
        IClientConfigValidationService validation,
        IConfigFileSource files,
        WorkspaceState workspace,
        RuntimeSessionViewModel? runtime = null,
        AppearanceState? appearance = null)
        : base(text)
    {
        _validation = validation ?? throw new ArgumentNullException(nameof(validation));
        _files = files ?? throw new ArgumentNullException(nameof(files));
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        _runtime = runtime;
        _appearance = appearance ?? new AppearanceState();
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        _appearance.PropertyChanged += (_, args) =>
        {
            if (string.IsNullOrEmpty(args.PropertyName) || args.PropertyName == nameof(AppearanceState.ReduceMotion))
            {
                OnAllPropertiesChanged();
            }
        };
        ValidateCommand = new RelayCommand(Validate);
        ClearCommand = new RelayCommand(Clear);
        LoadIntoRuntimeCommand = new AsyncRelayCommand(LoadIntoRuntimeAsync, () => CanLoadIntoRuntime);
        if (_runtime is not null)
        {
            _runtime.PropertyChanged += (_, _) => OnRuntimeStateChanged();
        }
    }

    /// <summary>Runs strict local validation of the editor text.</summary>
    public RelayCommand ValidateCommand { get; }

    /// <summary>Clears the editor and the current result; the last validated summary stays available to other pages.</summary>
    public RelayCommand ClearCommand { get; }

    /// <summary>Loads the current validated document into the real desktop runtime.</summary>
    public AsyncRelayCommand LoadIntoRuntimeCommand { get; }

    /// <summary>Whether this view is connected to a shared runtime session.</summary>
    public bool HasRuntime => _runtime is not null;

    /// <summary>Whether the shared runtime is loading, connecting or disconnecting.</summary>
    public bool IsRuntimeBusy => _runtime?.IsBusy ?? false;

    /// <summary>Animated progress is hidden while reduced motion is enabled.</summary>
    public bool ShowRuntimeProgress => IsRuntimeBusy && !_appearance.ReduceMotion;

    /// <summary>Static progress explanation shown in place of animation under reduced motion.</summary>
    public bool ShowStaticBusyNote => IsRuntimeBusy && _appearance.ReduceMotion;

    /// <summary>Localized explanation for the reduced-motion busy state.</summary>
    public string MotionPausedText => Text["motion.progress.paused"];

    /// <summary>Session-scoped reduced-motion preference shared with the desktop shell.</summary>
    public bool ReduceMotion
    {
        get => _appearance.ReduceMotion;
        set => _appearance.SetReduceMotion(value);
    }

    /// <summary>Heading of the motion and accessibility card.</summary>
    public string AccessibilityTitle => Text["settings.accessibility.title"];

    /// <summary>Note describing the scope of the motion switch.</summary>
    public string AccessibilityNote => Text["settings.accessibility.note"];

    /// <summary>Label of the reduce-motion switch.</summary>
    public string ReduceMotionLabel => Text["settings.accessibility.reduceMotion.label"];

    /// <summary>Help text of the reduce-motion switch.</summary>
    public string ReduceMotionHelp => Text["settings.accessibility.reduceMotion.help"];

    /// <summary>On-state text of the reduce-motion switch.</summary>
    public string ReduceMotionOnText => Text["settings.accessibility.reduceMotion.on"];

    /// <summary>Off-state text of the reduce-motion switch.</summary>
    public string ReduceMotionOffText => Text["settings.accessibility.reduceMotion.off"];

    /// <summary>Heading of the runtime preparation card.</summary>
    public string RuntimeTitle => Text["settings.runtime.title"];

    /// <summary>Current runtime lifecycle label.</summary>
    public string RuntimeStateText => _runtime?.StateText ?? Text["runtime.state.idle"];

    /// <summary>Current runtime explanation.</summary>
    public string RuntimeStateDetail => _runtime?.StateDetail ?? Text["runtime.detail.idle"];

    /// <summary>Localized heading for the last runtime error.</summary>
    public string RuntimeErrorTitle => _runtime?.ErrorTitle ?? string.Empty;

    /// <summary>Localized explanation of the last runtime error.</summary>
    public string RuntimeErrorDetail => _runtime?.ErrorDetail ?? string.Empty;

    /// <summary>Neutral error code and JSON path reference.</summary>
    public string RuntimeErrorReference => _runtime?.ErrorReference ?? string.Empty;

    /// <summary>Whether a neutral error reference is available.</summary>
    public bool HasRuntimeErrorReference => _runtime?.HasErrorReference ?? false;

    /// <summary>Whether the runtime currently reports an error.</summary>
    public bool HasRuntimeError => _runtime?.HasError ?? false;

    /// <summary>Non-secret summary of the configuration loaded in the runtime.</summary>
    public string RuntimeConfigurationText => _runtime?.ConfigurationSummaryText ?? string.Empty;

    /// <summary>Whether the runtime has a configuration summary to show.</summary>
    public bool HasRuntimeConfigurationText => !string.IsNullOrEmpty(RuntimeConfigurationText);

    /// <summary>Label for the configuration held by the runtime.</summary>
    public string RuntimeConfigurationLabel => Text["runtime.config.label"];

    /// <summary>Label for the load-into-runtime action.</summary>
    public string RuntimeLoadText => Text["settings.runtime.load"];

    /// <summary>Whether the current validated document and options can be loaded into the runtime now.</summary>
    public bool CanLoadIntoRuntime => _runtime is not null && IsValidResult && !IsCurrentDocumentLoaded && !HasOptionsError && _runtime.CanLoadConfiguration;

    /// <summary>Explains the next runtime step or why loading is unavailable.</summary>
    public string RuntimeLoadHint
    {
        get
        {
            if (_runtime is null)
            {
                return string.Empty;
            }

            if (_runtime.IsConnected)
            {
                return Text["settings.runtime.hint.connected"];
            }

            if (_runtime.IsBusy)
            {
                return Text["settings.runtime.hint.busy"];
            }

            if (HasOptionsError)
            {
                return OptionsErrorText;
            }

            if (IsCurrentDocumentLoaded)
            {
                return Text["settings.runtime.loaded"];
            }

            if (IsValidResult)
            {
                return Text["settings.runtime.hint.valid"];
            }

            if (IsInvalidResult)
            {
                return Text["settings.runtime.hint.invalid"];
            }

            return Text["settings.runtime.hint.notValidated"];
        }
    }

    private bool IsCurrentDocumentLoaded => _loadedRuntimeText is not null
        && string.Equals(_loadedRuntimeText, _editorText, StringComparison.Ordinal)
        && string.Equals(_loadedRuntimeOptionsKey, CurrentOptionsKey(), StringComparison.Ordinal);

    /// <summary>Heading of the runtime loading options card.</summary>
    public string OptionsTitle => Text["settings.options.title"];

    /// <summary>Explains that option paths correspond to client CLI flags.</summary>
    public string OptionsNote => Text["settings.options.note"];

    /// <summary>Explains that options do not rewrite or persist the document.</summary>
    public string OptionsBoundary => Text["settings.options.boundary"];

    /// <summary>Explains process-environment credential resolution and secret-file roots.</summary>
    public string OptionsEnvironmentNote => Text["settings.options.environment"];

    /// <summary>Label for the QUIC trust root PEM path.</summary>
    public string TrustRootLabel => Text["settings.options.trustRoot.label"];

    /// <summary>Help text for the QUIC trust root PEM path.</summary>
    public string TrustRootHelp => Text["settings.options.trustRoot.help"];

    /// <summary>Label for the encrypted-DNS trust root PEM path.</summary>
    public string DnsTrustRootLabel => Text["settings.options.dnsTrustRoot.label"];

    /// <summary>Help text for the encrypted-DNS trust root PEM path.</summary>
    public string DnsTrustRootHelp => Text["settings.options.dnsTrustRoot.help"];

    /// <summary>Label for the secret file root directory.</summary>
    public string SecretFileRootLabel => Text["settings.options.secretFileRoot.label"];

    /// <summary>Help text for the secret file root directory.</summary>
    public string SecretFileRootHelp => Text["settings.options.secretFileRoot.help"];

    /// <summary>Label for the rule-set store directory.</summary>
    public string RuleSetStoreLabel => Text["settings.options.ruleSetStore.label"];

    /// <summary>Help text for the rule-set store directory.</summary>
    public string RuleSetStoreHelp => Text["settings.options.ruleSetStore.help"];

    /// <summary>Preferred QUIC trust root PEM path; blank means no explicit trust option.</summary>
    public string TrustRootPath
    {
        get => _trustRootPath;
        set => SetOptionPath(ref _trustRootPath, value, nameof(TrustRootPath));
    }

    /// <summary>Preferred encrypted DNS trust root PEM path; blank means no explicit DNS trust option.</summary>
    public string DnsTrustRootPath
    {
        get => _dnsTrustRootPath;
        set => SetOptionPath(ref _dnsTrustRootPath, value, nameof(DnsTrustRootPath));
    }

    /// <summary>Preferred secret file root directory; blank means file credentials are not resolvable.</summary>
    public string SecretFileRoot
    {
        get => _secretFileRoot;
        set => SetOptionPath(ref _secretFileRoot, value, nameof(SecretFileRoot));
    }

    /// <summary>Preferred rule-set store directory; blank uses the built-in rule-set catalog.</summary>
    public string RuleSetStorePath
    {
        get => _ruleSetStorePath;
        set => SetOptionPath(ref _ruleSetStorePath, value, nameof(RuleSetStorePath));
    }

    /// <summary>Whether one or more runtime option paths are not absolute.</summary>
    public bool HasOptionsError => _invalidOptionsKey.Length > 0;

    /// <summary>Localized explanation naming the first invalid runtime option field.</summary>
    public string OptionsErrorText => HasOptionsError
        ? Text.Format("settings.options.error.absolute", Text[OptionLabelKey(_invalidOptionsKey)])
        : string.Empty;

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
            NotifyValidationStateChanged();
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
        SettingsValidationState.Invalid when _runtimeRejected => Text["settings.result.runtimeRejectedTitle"],
        SettingsValidationState.Invalid => Text.Format("settings.result.invalidTitle", _diagnostics.Count),
        _ => Text["settings.result.emptyTitle"],
    };

    /// <summary>Localized explanation for the current validation state.</summary>
    public string ResultBody => _state switch
    {
        SettingsValidationState.Valid => Text["settings.result.validBody"],
        SettingsValidationState.Invalid when _runtimeRejected => Text["settings.result.runtimeRejectedBody"],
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
        _runtimeRejected = false;
        if (string.IsNullOrWhiteSpace(_editorText))
        {
            _state = SettingsValidationState.EmptyAttempt;
            _diagnostics = Array.Empty<ConfigDiagnostic>();
            NotifyValidationStateChanged();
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

        NotifyValidationStateChanged();
    }

    /// <summary>Clears the editor and visible result without discarding the shared validated summary.</summary>
    public void Clear()
    {
        EditorText = string.Empty;
        _state = SettingsValidationState.NotValidated;
        _diagnostics = Array.Empty<ConfigDiagnostic>();
        _loadedFileName = null;
        _fileError = null;
        NotifyValidationStateChanged();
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
            NotifyValidationStateChanged();
            return;
        }

        _fileError = null;
        _loadedFileName = result.FileName;
        _state = SettingsValidationState.NotValidated;
        _diagnostics = Array.Empty<ConfigDiagnostic>();
        _editorText = result.Text ?? string.Empty;
        OnPropertyChanged(nameof(EditorText));
        NotifyValidationStateChanged();
    }

    /// <summary>Reports that a chosen storage item had no accessible local path.</summary>
    public void ReportFilePickerUnavailable()
    {
        _loadedFileName = null;
        _fileError = ConfigFileError.Unavailable;
        NotifyValidationStateChanged();
    }

    private async Task LoadIntoRuntimeAsync()
    {
        if (_runtime is null || !CanLoadIntoRuntime || HasOptionsError)
        {
            return;
        }

        string candidate = _editorText;
        DesktopRuntimeLoadOptions options = BuildRuntimeLoadOptions();
        string optionsKey = CurrentOptionsKey();
        DesktopRuntimeOperationResult result = await _runtime.LoadConfigurationAsync(candidate, options);
        if (result.Succeeded)
        {
            _loadedRuntimeText = candidate;
            _loadedRuntimeOptionsKey = optionsKey;
            _runtimeRejected = false;
        }
        else
        {
            _loadedRuntimeText = null;
            _loadedRuntimeOptionsKey = null;
            _state = SettingsValidationState.Invalid;
            _diagnostics = Array.Empty<ConfigDiagnostic>();
            _runtimeRejected = true;
        }
        NotifyValidationStateChanged();
    }

    private void NotifyValidationStateChanged()
    {
        OnAllPropertiesChanged();
        LoadIntoRuntimeCommand.RaiseCanExecuteChanged();
    }

    private void OnRuntimeStateChanged()
    {
        OnAllPropertiesChanged();
        LoadIntoRuntimeCommand.RaiseCanExecuteChanged();
    }

    private void SetOptionPath(ref string field, string? value, string propertyName)
    {
        if (!SetProperty(ref field, value ?? string.Empty, propertyName))
        {
            return;
        }

        string invalid = FindInvalidOptionsKey();
        _invalidOptionsKey = invalid;
        OnAllPropertiesChanged();
        LoadIntoRuntimeCommand.RaiseCanExecuteChanged();
    }

    private string FindInvalidOptionsKey()
    {
        string invalid = InvalidOptionKey("trustRoot", _trustRootPath);
        if (invalid.Length == 0) invalid = InvalidOptionKey("dnsTrustRoot", _dnsTrustRootPath);
        if (invalid.Length == 0) invalid = InvalidOptionKey("secretFileRoot", _secretFileRoot);
        if (invalid.Length == 0) invalid = InvalidOptionKey("ruleSetStore", _ruleSetStorePath);
        return invalid;
    }

    private static string InvalidOptionKey(string fieldKey, string value)
    {
        string candidate = value.Trim();
        if (candidate.Length == 0)
        {
            return string.Empty;
        }

        try
        {
            return Path.IsPathFullyQualified(candidate) && Path.GetFullPath(candidate) is { Length: > 0 }
                ? string.Empty
                : fieldKey;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return fieldKey;
        }
    }

    private static string OptionLabelKey(string fieldKey) => fieldKey switch
    {
        "trustRoot" => "settings.options.trustRoot.label",
        "dnsTrustRoot" => "settings.options.dnsTrustRoot.label",
        "secretFileRoot" => "settings.options.secretFileRoot.label",
        "ruleSetStore" => "settings.options.ruleSetStore.label",
        _ => "settings.options.title",
    };

    private DesktopRuntimeLoadOptions BuildRuntimeLoadOptions() => new()
    {
        TrustRootPath = NullIfBlank(_trustRootPath),
        DnsTrustRootPath = NullIfBlank(_dnsTrustRootPath),
        SecretFileRoot = NullIfBlank(_secretFileRoot),
        RuleSetStorePath = NullIfBlank(_ruleSetStorePath),
    };

    private string CurrentOptionsKey() => string.Join(
        "\u001f",
        _trustRootPath.Trim(),
        _dnsTrustRootPath.Trim(),
        _secretFileRoot.Trim(),
        _ruleSetStorePath.Trim());

    private static string? NullIfBlank(string value)
    {
        string trimmed = value.Trim();
        return trimmed.Length == 0 ? null : trimmed;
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
