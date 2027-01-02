using System.ComponentModel;
using System.Runtime.CompilerServices;
using Lingran.Config;

namespace Lingran.Mobile.Core.Import;

/// <summary>Platform-neutral state for the mobile import card; the Android and iOS shells bind to it and supply localized text.</summary>
public sealed class MobileImportViewModel : INotifyPropertyChanged
{
    private readonly MobileConfigImportStore? _store;
    private readonly Func<string, string> _getText;
    private readonly Func<string, object?[], string> _format;
    private readonly Action? _onConfigurationSaved;
    private string _importText = string.Empty;
    private MobileConfigPreview? _configPreview;
    private MobileTrustRootPreview? _trustPreview;
    private byte[]? _pendingTrustRoots;
    private string? _statusKey;
    private object?[] _statusArgs = Array.Empty<object?>();
    private IReadOnlyList<MobileImportDiagnostic> _statusDiagnostics = Array.Empty<MobileImportDiagnostic>();
    private bool _statusIsError;

    /// <summary>Creates the view model over an optional platform store and localization delegates.</summary>
    public MobileImportViewModel(
        MobileConfigImportStore? store,
        Func<string, string> getText,
        Func<string, object?[], string> format,
        Action? onConfigurationSaved = null)
    {
        _store = store;
        _getText = getText ?? throw new ArgumentNullException(nameof(getText));
        _format = format ?? throw new ArgumentNullException(nameof(format));
        _onConfigurationSaved = onConfigurationSaved;
    }

    /// <inheritdoc />
    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Import card heading.</summary>
    public string ImportTitle => _getText("mobile.import.title");

    /// <summary>Import card explanation.</summary>
    public string Note => _getText("mobile.import.note");

    /// <summary>Configuration JSON section heading.</summary>
    public string ConfigHeading => _getText("mobile.import.configHeading");

    /// <summary>Configuration text box label.</summary>
    public string InputLabel => _getText("mobile.import.inputLabel");

    /// <summary>Configuration text box placeholder.</summary>
    public string Placeholder => _getText("mobile.import.placeholder");

    /// <summary>System file picker label.</summary>
    public string PickFileText => _getText("mobile.import.pickFile");

    /// <summary>Clipboard paste label.</summary>
    public string PasteText => _getText("mobile.import.pasteClipboard");

    /// <summary>Confirmation button label.</summary>
    public string ConfirmText => _getText("mobile.import.confirm");

    /// <summary>Configuration destination displayed to the operator, or an unavailable notice.</summary>
    public string DestinationText => _store is null
        ? _getText("mobile.import.destination.unavailable")
        : _format("mobile.import.destination.label", new object?[] { _store.ConfigPath });

    /// <summary>Optional trust-root section heading.</summary>
    public string TrustTitle => _getText("mobile.import.trust.title");

    /// <summary>Trust-root section explanation.</summary>
    public string TrustNote => _getText("mobile.import.trust.note");

    /// <summary>Trust-root picker label.</summary>
    public string TrustPickText => _getText("mobile.import.trust.pick");

    /// <summary>Trust-root confirmation label.</summary>
    public string TrustConfirmText => _getText("mobile.import.trust.confirm");

    /// <summary>Trust-root destination displayed to the operator, or an unavailable notice.</summary>
    public string TrustDestinationText => _store is null
        ? _getText("mobile.import.destination.unavailable")
        : _format("mobile.import.destination.trustLabel", new object?[] { _store.TrustRootPath });

    /// <summary>Configuration draft edited or pasted by the operator; every change re-runs strict local validation.</summary>
    public string ImportText
    {
        get => _importText;
        set
        {
            _importText = value ?? string.Empty;
            ClearStatus();
            _configPreview = string.IsNullOrWhiteSpace(_importText)
                ? null
                : MobileConfigImporter.PreviewConfig(_importText);
            OnAllPropertiesChanged();
        }
    }

    /// <summary>Whether a configuration preview (valid or rejected) is displayed.</summary>
    public bool HasConfigPreview => _configPreview is not null;

    /// <summary>Whether the configuration draft passed mobile validation.</summary>
    public bool ConfigPreviewValid => _configPreview is { IsValid: true };

    /// <summary>Whether the configuration draft was rejected.</summary>
    public bool ConfigPreviewInvalid => _configPreview is { IsValid: false };

    /// <summary>Localized configuration preview headline.</summary>
    public string ConfigPreviewTitle => _configPreview switch
    {
        { IsValid: true, Summary: { } summary } => _format("mobile.import.preview.valid", new object?[]
        {
            summary.NodeCount, summary.PoolCount, summary.PrimaryNodeId, summary.EndpointHost, summary.Port,
        }),
        { } preview => _format("mobile.import.preview.invalid", new object?[] { preview.Diagnostics.Count }),
        _ => string.Empty,
    };

    /// <summary>Localized diagnostic lines for a rejected configuration draft.</summary>
    public IReadOnlyList<string> ConfigDiagnosticLines => _configPreview is null
        ? Array.Empty<string>()
        : _configPreview.Diagnostics.Select(FormatDiagnostic).ToArray();

    /// <summary>Whether the confirmed configuration may be written; valid preview and a resolved destination are required.</summary>
    public bool ConfirmEnabled => _store is not null && _configPreview is { IsValid: true };

    /// <summary>Whether a trust-root preview is displayed.</summary>
    public bool HasTrustPreview => _trustPreview is not null;

    /// <summary>Whether the trust-root candidate passed validation.</summary>
    public bool TrustPreviewValid => _trustPreview is { IsValid: true };

    /// <summary>Whether the trust-root candidate was rejected.</summary>
    public bool TrustPreviewInvalid => _trustPreview is { IsValid: false };

    /// <summary>Localized trust-root preview headline.</summary>
    public string TrustPreviewTitle => _trustPreview switch
    {
        { IsValid: true } preview => _format("mobile.import.trust.valid", new object?[] { preview.CertificateCount }),
        { } => _getText("mobile.import.trust.invalid"),
        _ => string.Empty,
    };

    /// <summary>Localized diagnostic lines for a rejected trust-root candidate.</summary>
    public IReadOnlyList<string> TrustDiagnosticLines => _trustPreview is null
        ? Array.Empty<string>()
        : _trustPreview.Diagnostics.Select(FormatDiagnostic).ToArray();

    /// <summary>Whether the validated trust-root bytes may be written.</summary>
    public bool CanConfirmTrustRoots => _store is not null && _trustPreview is { IsValid: true } && _pendingTrustRoots is not null;

    /// <summary>Whether an operation status banner is visible.</summary>
    public bool HasStatus => _statusKey is not null;

    /// <summary>Whether the visible status is an error.</summary>
    public bool HasErrorStatus => HasStatus && _statusIsError;

    /// <summary>Whether the visible status reports success.</summary>
    public bool HasSuccessStatus => HasStatus && !_statusIsError;

    /// <summary>Localized operation status with any fixed diagnostic lines.</summary>
    public string StatusText
    {
        get
        {
            if (_statusKey is null)
            {
                return string.Empty;
            }

            string text = _format(_statusKey, _statusArgs);
            return _statusDiagnostics.Count == 0
                ? text
                : text + "\n" + string.Join("\n", _statusDiagnostics.Select(FormatDiagnostic));
        }
    }

    /// <summary>Loads strict UTF-8 bytes from a file picker into the draft and preview; invalid bytes never replace the draft.</summary>
    public void LoadConfigFromBytes(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        bool decoded = MobileConfigImporter.TryDecodeUtf8(bytes, out string? text);
        ClearStatus();
        _importText = decoded ? text ?? string.Empty : string.Empty;
        _configPreview = MobileConfigImporter.PreviewConfig(bytes);
        if (!decoded)
        {
            SetStatus(bytes.Length > ConfigLimits.MaxDocumentBytes
                ? "mobile.import.error.too_large"
                : "mobile.import.error.not_utf8", Array.Empty<object?>(), isError: true);
        }

        OnAllPropertiesChanged();
    }

    /// <summary>Applies clipboard text to the draft and validates it; empty clipboard text only reports a status.</summary>
    public void ApplyClipboardText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            ClearStatus();
            SetStatus("mobile.import.error.clipboard_empty", Array.Empty<object?>(), isError: true);
            OnAllPropertiesChanged();
            return;
        }

        ImportText = text;
    }

    /// <summary>Reports that the picker, clipboard or configuration directory is unavailable.</summary>
    public void ReportUnavailable()
    {
        ClearStatus();
        SetStatus("mobile.import.error.unavailable", Array.Empty<object?>(), isError: true);
        OnAllPropertiesChanged();
    }

    /// <summary>Reports a bounded file read failure using its stable error key.</summary>
    public void ReportReadError(string? errorCode)
    {
        ClearStatus();
        string key = errorCode == "mobile.import.error.too_large"
            ? "mobile.import.error.too_large"
            : "mobile.import.error.read";
        SetStatus(key, Array.Empty<object?>(), isError: true);
        OnAllPropertiesChanged();
    }

    /// <summary>Validates trust-root bytes for preview; only a valid bundle becomes writable.</summary>
    public void PreviewTrustRoots(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        _trustPreview = MobileConfigImporter.PreviewTrustRoots(bytes);
        _pendingTrustRoots = _trustPreview.IsValid ? bytes : null;
        ClearStatus();
        OnAllPropertiesChanged();
    }

    /// <summary>Re-validates and atomically writes the configuration draft; returns true only when written.</summary>
    public async Task<bool> ConfirmConfigAsync(CancellationToken cancellationToken = default)
    {
        if (!ConfirmEnabled || _store is null)
        {
            return false;
        }

        try
        {
            MobileImportWriteResult result = await _store.ImportConfigAsync(_importText, cancellationToken).ConfigureAwait(true);
            if (result.IsSuccess)
            {
                ClearStatus();
                SetStatus("mobile.import.confirmed", new object?[] { _store.ConfigPath }, isError: false);
                OnAllPropertiesChanged();
                NotifyConfigurationSaved();
                return true;
            }

            ApplyWriteFailure(result.Diagnostics, "mobile.import.write_failed", "mobile.import.writeFailed");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            ClearStatus();
            SetStatus("mobile.import.writeFailed", Array.Empty<object?>(), isError: true);
            OnAllPropertiesChanged();
        }

        return false;
    }

    /// <summary>Validates and atomically writes the pending trust-root bundle; returns true only when written.</summary>
    public async Task<bool> ConfirmTrustRootsAsync(CancellationToken cancellationToken = default)
    {
        if (!CanConfirmTrustRoots || _store is null || _pendingTrustRoots is null)
        {
            return false;
        }

        try
        {
            MobileImportWriteResult result = await _store.ImportTrustRootsAsync(_pendingTrustRoots, cancellationToken).ConfigureAwait(true);
            if (result.IsSuccess)
            {
                ClearStatus();
                SetStatus("mobile.import.trust.confirmed", new object?[] { _store.TrustRootPath }, isError: false);
                OnAllPropertiesChanged();
                return true;
            }

            ApplyWriteFailure(result.Diagnostics, "mobile.import.trust_write_failed", "mobile.import.trust.writeFailed");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            ClearStatus();
            SetStatus("mobile.import.trust.writeFailed", Array.Empty<object?>(), isError: true);
            OnAllPropertiesChanged();
        }

        return false;
    }

    /// <summary>Refreshes every localized property after a language switch.</summary>
    public void RefreshText() => OnAllPropertiesChanged();

    private void ApplyWriteFailure(IReadOnlyList<MobileImportDiagnostic> diagnostics, string writeCode, string writeTextKey)
    {
        ClearStatus();
        if (diagnostics.Count > 0 && string.Equals(diagnostics[0].Code, writeCode, StringComparison.Ordinal))
        {
            SetStatus(writeTextKey, Array.Empty<object?>(), isError: true);
        }
        else
        {
            SetStatus("mobile.import.error.unexpected", Array.Empty<object?>(), isError: true, diagnostics);
        }

        OnAllPropertiesChanged();
    }

    private string FormatDiagnostic(MobileImportDiagnostic diagnostic) =>
        _format("mobile.import.diagnostic", new object?[] { diagnostic.Code, diagnostic.Path, diagnostic.Message });

    private void NotifyConfigurationSaved()
    {
        if (_onConfigurationSaved is null)
        {
            return;
        }

        try
        {
            _onConfigurationSaved();
        }
        catch (Exception)
        {
        }
    }

    private void ClearStatus()
    {
        _statusKey = null;
        _statusArgs = Array.Empty<object?>();
        _statusDiagnostics = Array.Empty<MobileImportDiagnostic>();
        _statusIsError = false;
    }

    private void SetStatus(string key, object?[] args, bool isError, IReadOnlyList<MobileImportDiagnostic>? diagnostics = null)
    {
        _statusKey = key;
        _statusArgs = args;
        _statusIsError = isError;
        _statusDiagnostics = diagnostics ?? Array.Empty<MobileImportDiagnostic>();
    }

    private void OnAllPropertiesChanged() =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
}
