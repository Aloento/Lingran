using System.Globalization;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Presentation.Localization;
using TsubasaSharp.Presentation.Settings;

namespace TsubasaSharp.Presentation;

/// <summary>One editable descriptor from <see cref="SettingsCatalog"/>; no bound or default is restated here.</summary>
public sealed class TuningFieldViewModel : ObservableObject
{
    private readonly LocalizationService _loc;
    private readonly Action _edited;
    private string _text = string.Empty;
    private bool _boolValue;
    private string _selectedChoice = string.Empty;
    private string? _errorText;

    internal TuningFieldViewModel(SettingDescriptor descriptor, LocalizationService loc, Action edited)
    {
        Descriptor = descriptor ?? throw new ArgumentNullException(nameof(descriptor));
        _loc = loc ?? throw new ArgumentNullException(nameof(loc));
        _edited = edited ?? throw new ArgumentNullException(nameof(edited));
    }

    public SettingDescriptor Descriptor { get; }
    public string PropertyName => Descriptor.PropertyName;
    public bool IsBoolean => Descriptor.Kind == SettingValueKind.Boolean;
    public bool IsChoice => Descriptor.Kind == SettingValueKind.Enumeration;
    public bool IsOptionalBoolean => Descriptor.Kind == SettingValueKind.OptionalBoolean;
    public bool IsText => !IsBoolean && !IsChoice;
    public string Label => _loc[Descriptor.LabelKey];
    public string Hint => _loc[Descriptor.HintKey];
    public string Constraints => SettingsCatalog.DescribeConstraints(Descriptor);
    public IReadOnlyList<string> Choices => Descriptor.Choices;

    public string Text
    {
        get => _text;
        set
        {
            if (!SetProperty(ref _text, value ?? string.Empty)) return;
            ClearError();
            _edited();
        }
    }

    public bool BoolValue
    {
        get => _boolValue;
        set
        {
            if (!SetProperty(ref _boolValue, value)) return;
            ClearError();
            _edited();
        }
    }

    public string SelectedChoice
    {
        get => _selectedChoice;
        set
        {
            string next = value ?? string.Empty;
            if (!SetProperty(ref _selectedChoice, next)) return;
            ClearError();
            _edited();
        }
    }

    public bool HasError => _errorText is not null;
    public string ErrorText => _errorText ?? string.Empty;

    /// <summary>Loads an existing/default value without raising the user-edit callback.</summary>
    public void LoadValue(object? value)
    {
        ClearError();
        switch (Descriptor.Kind)
        {
            case SettingValueKind.Boolean:
                _boolValue = value is bool flag && flag;
                RaisePropertyChanged(nameof(BoolValue));
                break;
            case SettingValueKind.Enumeration:
                _selectedChoice = value as string ?? string.Empty;
                RaisePropertyChanged(nameof(SelectedChoice));
                break;
            case SettingValueKind.OptionalInteger:
            case SettingValueKind.OptionalLong:
                _text = value is null ? string.Empty : Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;
                RaisePropertyChanged(nameof(Text));
                break;
            case SettingValueKind.OptionalBoolean:
                _text = value switch { true => "true", false => "false", _ => string.Empty };
                RaisePropertyChanged(nameof(Text));
                break;
            default:
                _text = value is null ? string.Empty : Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;
                RaisePropertyChanged(nameof(Text));
                break;
        }
    }

    internal void SetError(string text)
    {
        _errorText = string.IsNullOrWhiteSpace(text) ? null : text;
        RaisePropertyChanged(nameof(HasError));
        RaisePropertyChanged(nameof(ErrorText));
    }

    internal void ClearError() => SetError(string.Empty);

    internal void RefreshLocalization()
    {
        RaisePropertyChanged(nameof(Label));
        RaisePropertyChanged(nameof(Hint));
        RaisePropertyChanged(nameof(Constraints));
    }
}

/// <summary>
/// Reusable editor for every catalog tuning field. It parses invariant numbers, treats blank optional
/// values as null and delegates semantic/cross-field validation to <see cref="TuningOptions.Validate"/>.
/// Labels, hints, defaults, choices and CLI equivalents come from the shared catalog.
/// </summary>
public sealed class TuningEditorViewModel : ObservableObject, IDisposable
{
    private readonly LocalizationService _loc;
    private readonly Dictionary<string, TuningFieldViewModel> _byProperty;
    private string _errorText = string.Empty;
    private bool _disposed;

    public TuningEditorViewModel(LocalizationService loc)
    {
        _loc = loc ?? throw new ArgumentNullException(nameof(loc));
        Fields = SettingsCatalog.Tuning
            .Select(descriptor => new TuningFieldViewModel(descriptor, loc, OnFieldEdited))
            .ToArray();
        _byProperty = Fields.ToDictionary(field => field.PropertyName, StringComparer.OrdinalIgnoreCase);
        _loc.LanguageChanged += OnLanguageChanged;
        Load(null);
    }

    public IReadOnlyList<TuningFieldViewModel> Fields { get; }
    public TuningFieldViewModel this[string propertyName] => _byProperty[propertyName];
    public string ErrorText { get => _errorText; private set { if (SetProperty(ref _errorText, value ?? string.Empty)) RaisePropertyChanged(nameof(HasError)); } }
    public bool HasError => ErrorText.Length > 0;
    public event EventHandler? Changed;

    /// <summary>Replaces every field without firing <see cref="Changed"/>; null means legacy defaults.</summary>
    public void Load(TuningOptions? tuning = null)
    {
        TuningOptions value = tuning ?? new TuningOptions();
        ClearErrors();
        Set(nameof(TuningOptions.FecMinRepairs), value.FecMinRepairs);
        Set(nameof(TuningOptions.FecResidualTarget), value.FecResidualTarget);
        Set(nameof(TuningOptions.FecFlushMs), value.FecFlushMs);
        Set(nameof(TuningOptions.ReorderHoldMs), value.ReorderHoldMs);
        Set(nameof(TuningOptions.ReorderDepth), value.ReorderDepth);
        Set(nameof(TuningOptions.KeepaliveMs), value.KeepaliveMs);
        Set(nameof(TuningOptions.ConnectTimeoutMs), value.ConnectTimeoutMs);
        Set(nameof(TuningOptions.SessionIdleTimeoutMs), value.SessionIdleTimeoutMs);
        Set(nameof(TuningOptions.RestRetentionSeconds), value.RestRetentionSeconds);
        Set(nameof(TuningOptions.RestOnCarrierLoss), value.RestOnCarrierLoss);
        Set(nameof(TuningOptions.MaxRetainedSessions), value.MaxRetainedSessions);
        Set(nameof(TuningOptions.PathMtuCalibrationEnabled), value.PathMtuCalibrationEnabled);
        Set(nameof(TuningOptions.PathMtuDiscoveryEnabled), value.PathMtuDiscoveryEnabled);
        Set(nameof(TuningOptions.SizingPolicy), value.SizingPolicy);
        Set(nameof(TuningOptions.MaxWireDatagram), value.MaxWireDatagram);
        Set(nameof(TuningOptions.PathMtuWindowLow), value.PathMtuWindowLow);
        Set(nameof(TuningOptions.PathMtuWindowHigh), value.PathMtuWindowHigh);
        Set(nameof(TuningOptions.ConnectionWindowBytes), value.ConnectionWindowBytes);
        Set(nameof(TuningOptions.StreamWindowBytes), value.StreamWindowBytes);
        Set(nameof(TuningOptions.MaxRateBitsPerSecond), value.MaxRateBitsPerSecond);
        Set(nameof(TuningOptions.TailRepairEnabled), value.TailRepairEnabled);
    }

    /// <summary>Parses and validates the current fields; opaque text is never saved.</summary>
    public bool TryBuild(out TuningOptions? tuning, out string? error)
    {
        tuning = null;
        error = null;
        ClearErrors();
        if (!TryInt(nameof(TuningOptions.FecMinRepairs), out int fecMin, out error)
            || !TryDouble(nameof(TuningOptions.FecResidualTarget), out double fecTarget, out error)
            || !TryInt(nameof(TuningOptions.FecFlushMs), out int fecFlush, out error)
            || !TryInt(nameof(TuningOptions.ReorderHoldMs), out int reorderHold, out error)
            || !TryInt(nameof(TuningOptions.ReorderDepth), out int reorderDepth, out error)
            || !TryInt(nameof(TuningOptions.KeepaliveMs), out int keepalive, out error)
            || !TryInt(nameof(TuningOptions.ConnectTimeoutMs), out int connectTimeout, out error)
            || !TryInt(nameof(TuningOptions.SessionIdleTimeoutMs), out int idleTimeout, out error)
            || !TryInt(nameof(TuningOptions.RestRetentionSeconds), out int restRetention, out error)
            || !TryInt(nameof(TuningOptions.MaxRetainedSessions), out int maxRetained, out error)
            || !TryEnum(nameof(TuningOptions.SizingPolicy), out string sizingPolicy, out error)
            || !TryInt(nameof(TuningOptions.MaxWireDatagram), out int maxWire, out error)
            || !TryOptionalInt(nameof(TuningOptions.PathMtuWindowLow), out int? windowLow, out error)
            || !TryOptionalInt(nameof(TuningOptions.PathMtuWindowHigh), out int? windowHigh, out error)
            || !TryLong(nameof(TuningOptions.ConnectionWindowBytes), out long connectionWindow, out error)
            || !TryLong(nameof(TuningOptions.StreamWindowBytes), out long streamWindow, out error)
            || !TryOptionalLong(nameof(TuningOptions.MaxRateBitsPerSecond), out long? maxRate, out error)
            || !TryOptionalBool(nameof(TuningOptions.TailRepairEnabled), out bool? tailRepair, out error))
            return false;

        var candidate = new TuningOptions
        {
            FecMinRepairs = fecMin,
            FecResidualTarget = fecTarget,
            FecFlushMs = fecFlush,
            ReorderHoldMs = reorderHold,
            ReorderDepth = reorderDepth,
            KeepaliveMs = keepalive,
            ConnectTimeoutMs = connectTimeout,
            SessionIdleTimeoutMs = idleTimeout,
            RestRetentionSeconds = restRetention,
            RestOnCarrierLoss = this[nameof(TuningOptions.RestOnCarrierLoss)].BoolValue,
            MaxRetainedSessions = maxRetained,
            PathMtuCalibrationEnabled = this[nameof(TuningOptions.PathMtuCalibrationEnabled)].BoolValue,
            PathMtuDiscoveryEnabled = this[nameof(TuningOptions.PathMtuDiscoveryEnabled)].BoolValue,
            SizingPolicy = sizingPolicy,
            MaxWireDatagram = maxWire,
            PathMtuWindowLow = windowLow,
            PathMtuWindowHigh = windowHigh,
            ConnectionWindowBytes = connectionWindow,
            StreamWindowBytes = streamWindow,
            MaxRateBitsPerSecond = maxRate,
            TailRepairEnabled = tailRepair,
        };
        try
        {
            candidate.Validate();
        }
        catch (ClientProfileValidationException ex)
        {
            error = ex.Message;
            ErrorText = error;
            if (_byProperty.TryGetValue(ex.Field, out TuningFieldViewModel? field))
                field.SetError(error);
            return false;
        }

        tuning = candidate;
        return true;
    }

    private void Set(string propertyName, object? value) => _byProperty[propertyName].LoadValue(value);

    private bool TryInt(string propertyName, out int value, out string? error)
        => TryIntegerCore(propertyName, out value, out error, (string text, out int parsed) => int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed));

    private bool TryOptionalInt(string propertyName, out int? value, out string? error)
    {
        TuningFieldViewModel field = this[propertyName];
        if (string.IsNullOrWhiteSpace(field.Text))
        {
            value = null; error = null; return true;
        }
        bool ok = TryIntegerCore(propertyName, out int parsed, out error, (string text, out int result) => int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out result));
        value = ok ? parsed : null;
        return ok;
    }

    private bool TryIntegerCore(string propertyName, out int value, out string? error, IntegerParser parser)
    {
        TuningFieldViewModel field = this[propertyName];
        if (parser(field.Text.Trim(), out value)) { error = null; return true; }
        value = 0;
        error = $"{field.Label}: enter an integer. {field.Constraints}";
        Fail(field, error);
        return false;
    }

    private delegate bool IntegerParser(string text, out int value);

    private bool TryOptionalLong(string propertyName, out long? value, out string? error)
    {
        TuningFieldViewModel field = this[propertyName];
        if (string.IsNullOrWhiteSpace(field.Text))
        {
            value = null; error = null; return true;
        }
        if (long.TryParse(field.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed))
        {
            value = parsed; error = null; return true;
        }
        value = null;
        error = $"{field.Label}: enter an integer number of bits per second, or leave blank. {field.Constraints}";
        Fail(field, error);
        return false;
    }

    private bool TryOptionalBool(string propertyName, out bool? value, out string? error)
    {
        TuningFieldViewModel field = this[propertyName];
        string text = field.Text.Trim();
        if (text.Length == 0)
        {
            value = null; error = null; return true;
        }
        bool? parsed = text.ToLowerInvariant() switch
        {
            "true" or "on" => true,
            "false" or "off" => false,
            _ => null,
        };
        if (parsed is not null)
        {
            value = parsed; error = null; return true;
        }
        value = null;
        error = $"{field.Label}: enter on or off (true or false), or leave blank. {field.Constraints}";
        Fail(field, error);
        return false;
    }

    private bool TryLong(string propertyName, out long value, out string? error)
    {
        TuningFieldViewModel field = this[propertyName];
        if (long.TryParse(field.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out value)) { error = null; return true; }
        value = 0;
        error = $"{field.Label}: enter an integer number of bytes. {field.Constraints}";
        Fail(field, error);
        return false;
    }

    private bool TryDouble(string propertyName, out double value, out string? error)
    {
        TuningFieldViewModel field = this[propertyName];
        if (double.TryParse(field.Text.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out value) && double.IsFinite(value))
        {
            error = null; return true;
        }
        value = 0;
        error = $"{field.Label}: enter a decimal fraction. {field.Constraints}";
        Fail(field, error);
        return false;
    }

    private bool TryEnum(string propertyName, out string value, out string? error)
    {
        TuningFieldViewModel field = this[propertyName];
        if (field.Choices.Contains(field.SelectedChoice, StringComparer.Ordinal))
        {
            value = field.SelectedChoice; error = null; return true;
        }
        value = string.Empty;
        error = $"{field.Label}: choose one of {string.Join(", ", field.Choices)}.";
        Fail(field, error);
        return false;
    }

    private void Fail(TuningFieldViewModel field, string error)
    {
        ErrorText = error;
        field.SetError(error);
    }

    private void OnFieldEdited()
    {
        ClearErrors();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    private void ClearErrors()
    {
        ErrorText = string.Empty;
        foreach (TuningFieldViewModel field in Fields) field.ClearError();
    }

    private void OnLanguageChanged(object? sender, EventArgs e)
    {
        foreach (TuningFieldViewModel field in Fields) field.RefreshLocalization();
        RaisePropertyChanged(string.Empty);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _loc.LanguageChanged -= OnLanguageChanged;
    }
}
