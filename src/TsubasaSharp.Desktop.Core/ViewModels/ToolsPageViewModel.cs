using System.ComponentModel;
using System.Globalization;
using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Services;
using TsubasaSharp.Desktop.Runtime;
using TsubasaSharp.Diagnostics;

namespace TsubasaSharp.Desktop.Core.ViewModels;

/// <summary>One diagnostic definition with its probe-registration indicator and localized text.</summary>
public sealed record ToolCheckViewModel(string Id, string Title, string Claim, string ProbeText, bool HasProbe);

/// <summary>A configuration or network group from the real diagnostic catalog.</summary>
public sealed record ToolGroupViewModel(string Title, string CountText, IReadOnlyList<ToolCheckViewModel> Checks);

/// <summary>One real diagnostic result with its localized state, conclusion and rationale (never a pass label).</summary>
public sealed record DiagnosticResultRowViewModel(
    string CheckId,
    string Title,
    string StateText,
    string ConclusionText,
    string RationaleText)
{
    public bool HasRationale => !string.IsNullOrWhiteSpace(RationaleText);
}

/// <summary>Inspection page: the real catalog plus explicitly requested, config-derived diagnostic results.</summary>
public sealed class ToolsPageViewModel : PageViewModel
{
    private readonly DiagnosticStatusSnapshot _status;
    private readonly DiagnosticMessageCatalog _messages;
    private readonly RuntimeSessionViewModel? _runtime;
    private readonly IUiDispatcher _dispatcher;
    private DesktopRuntimeDiagnosticsSnapshot? _diagnostics;
    private bool _isRunning;
    private bool _hasRun;
    private bool _configurationChanged;
    private string? _runError;
    private long _configurationVersion;
    private long _generation;
    private CancellationTokenSource? _cancellation;
    private bool _disposed;

    /// <summary>Creates the tools page from a status snapshot, the message catalog and the shared runtime session.</summary>
    public ToolsPageViewModel(
        AppLocalizer text,
        IDiagnosticStatusService statusService,
        DiagnosticMessageCatalog messages,
        RuntimeSessionViewModel? runtime = null,
        IUiDispatcher? dispatcher = null)
        : base(text)
    {
        ArgumentNullException.ThrowIfNull(statusService);
        _messages = messages ?? throw new ArgumentNullException(nameof(messages));
        _status = statusService.GetStatus();
        _runtime = runtime;
        _dispatcher = dispatcher ?? new ImmediateUiDispatcher();
        RunDiagnosticsCommand = new AsyncRelayCommand(() => RunDiagnosticsAsync());
        if (_runtime is not null)
        {
            _configurationVersion = _runtime.ConfigurationVersion;
            _runtime.PropertyChanged += OnRuntimePropertyChanged;
        }
    }

    /// <summary>Explicitly runs the focused config-derived diagnostic checks through the shared runtime.</summary>
    public AsyncRelayCommand RunDiagnosticsCommand { get; }

    /// <summary>Heading of the config-derived diagnostics card.</summary>
    public string DiagnosticsTitle => Text["tools.runtime.title"];

    /// <summary>Explains what is measured and what is deliberately not measured.</summary>
    public string DiagnosticsNote => Text["tools.runtime.note"];

    /// <summary>Always-visible boundary: these checks do not probe the network or inspect OS enforcement.</summary>
    public string DiagnosticsBoundaryText => Text["tools.runtime.boundary"];

    /// <summary>Button label for an explicit diagnostic run.</summary>
    public string RunDiagnosticsText => Text["tools.runtime.run"];

    /// <summary>Whether a diagnostic run is in flight.</summary>
    public bool IsDiagnosticsRunning => _isRunning;

    /// <summary>Loading text while the diagnostic engine runs.</summary>
    public string DiagnosticsRunningText => Text["tools.runtime.loading"];

    /// <summary>Whether a completed run produced a diagnostic report.</summary>
    public bool HasDiagnostics => _diagnostics is { IsAvailable: true, Report: not null };

    /// <summary>Whether the page should offer an explicit first run.</summary>
    public bool ShowDiagnosticsIdle => !_hasRun && !_isRunning && !_configurationChanged;

    /// <summary>Idle guidance before a diagnostic run.</summary>
    public string DiagnosticsIdleText => Text["tools.runtime.idle"];

    /// <summary>Whether a previous run was invalidated by a configuration change.</summary>
    public bool ShowConfigurationChanged => _configurationChanged && !_isRunning;

    /// <summary>Notice explaining that prior results cannot describe the current configuration.</summary>
    public string ConfigurationChangedText => Text["tools.runtime.configurationChanged"];

    /// <summary>Whether a run finished without an available report.</summary>
    public bool ShowDiagnosticsUnavailable => !_isRunning && (_runError is not null || (_hasRun && !HasDiagnostics));

    /// <summary>Truthful unavailability reason for the latest run.</summary>
    public string DiagnosticsUnavailableText
    {
        get
        {
            if (_runError is not null)
            {
                return _runError;
            }
            if (_runtime is null)
            {
                return Text["tools.runtime.notAttached"];
            }
            if (!_runtime.HasConfiguration)
            {
                return Text["tools.runtime.notLoaded"];
            }
            return _diagnostics?.UnavailableReason is { Length: > 0 } reason
                ? Text.Format("tools.runtime.unavailableWithReason", reason)
                : Text["tools.runtime.unavailable"];
        }
    }

    /// <summary>Summary counts from the actual report: total, measured, unavailable and indeterminate.</summary>
    public string DiagnosticsSummaryText
    {
        get
        {
            if (_diagnostics is not { IsAvailable: true, Report: { } report })
            {
                return string.Empty;
            }
            int measured = report.Results.Count(static result => result.State is MeasurementState.Measured or MeasurementState.Cached);
            int unavailable = report.Results.Count(static result => result.State is MeasurementState.Unavailable or MeasurementState.Unsupported);
            int indeterminate = report.Results.Count(static result => result.Conclusion == EvidenceConclusion.Indeterminate);
            return Text.Format("tools.runtime.summary", report.Results.Count, measured, unavailable, indeterminate);
        }
    }

    /// <summary>Real per-check rows in the order returned by the diagnostic engine.</summary>
    public IReadOnlyList<DiagnosticResultRowViewModel> DiagnosticsResults
    {
        get
        {
            if (_diagnostics is not { IsAvailable: true, Report: { } report })
            {
                return Array.Empty<DiagnosticResultRowViewModel>();
            }
            return report.Results.Select(result => new DiagnosticResultRowViewModel(
                result.CheckId,
                _messages.Get(Locale, result.TitleKey),
                StateText(result.State),
                ConclusionText(result.Conclusion),
                RationaleText(result))).ToArray();
        }
    }

    /// <summary>Heading for the result rows.</summary>
    public string DiagnosticsResultsTitle => Text["tools.runtime.resultsTitle"];

    /// <summary>Catalog card heading.</summary>
    public string CatalogTitle => Text["tools.catalog.title"];

    /// <summary>Catalog card note.</summary>
    public string CatalogNote => Text["tools.catalog.note"];

    /// <summary>Localized definition count.</summary>
    public string StatsDefinitionsText => Text.Format("tools.stats.definitions", _status.DefinitionCount);

    /// <summary>Localized probe-registration count.</summary>
    public string StatsProbesText => Text.Format("tools.stats.probes", _status.ProbeCount);

    /// <summary>The engine availability disclaimer.</summary>
    public string StatsEngineText => Text["tools.stats.engine"];

    /// <summary>Legend heading.</summary>
    public string LegendTitle => Text["tools.legend.title"];

    /// <summary>Legend body explaining that unknown is not a pass.</summary>
    public string LegendBody => Text["tools.legend.body"];

    /// <summary>Two groups — configuration and network — from the real catalog.</summary>
    public IReadOnlyList<ToolGroupViewModel> Groups =>
    [
        BuildGroup("tools.group.configuration", DiagnosticCheckGroup.Configuration),
        BuildGroup("tools.group.network", DiagnosticCheckGroup.Network),
    ];

    /// <summary>Runs the focused diagnostic engine and applies only results for the still-current configuration.</summary>
    public async Task RunDiagnosticsAsync(CancellationToken cancellationToken = default)
    {
        if (_runtime is null || _disposed || _runtime.IsDisposed)
        {
            return;
        }

        long generation = Interlocked.Increment(ref _generation);
        _cancellation?.Cancel();
        _cancellation?.Dispose();
        var cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _cancellation = cancellation;
        long version = _runtime.ConfigurationVersion;
        _configurationVersion = version;
        _isRunning = true;
        _hasRun = false;
        _configurationChanged = false;
        _runError = null;
        _diagnostics = null;
        OnAllPropertiesChanged();
        RunDiagnosticsCommand.RaiseCanExecuteChanged();

        DesktopRuntimeDiagnosticsSnapshot? snapshot = null;
        string? failure = null;
        try
        {
            snapshot = await _runtime.RunDiagnosticsAsync(cancellation.Token).ConfigureAwait(true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            failure = Text["tools.runtime.cancelled"];
        }
        catch (Exception)
        {
            failure = Text["tools.runtime.error"];
        }

        if (_disposed || _runtime.IsDisposed || generation != Interlocked.Read(ref _generation) || version != _runtime.ConfigurationVersion)
        {
            return;
        }

        _dispatcher.Post(() =>
        {
            if (_disposed || _runtime.IsDisposed || generation != Interlocked.Read(ref _generation) || version != _runtime.ConfigurationVersion)
            {
                return;
            }
            _diagnostics = snapshot;
            _runError = failure;
            _hasRun = true;
            _isRunning = false;
            OnAllPropertiesChanged();
            RunDiagnosticsCommand.RaiseCanExecuteChanged();
        });
    }

    private void OnRuntimePropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (_runtime is null)
        {
            return;
        }
        if (args.PropertyName == nameof(RuntimeSessionViewModel.IsDisposed))
        {
            if (_runtime.IsDisposed)
            {
                _disposed = true;
                _cancellation?.Cancel();
            }
            return;
        }
        if (!string.IsNullOrEmpty(args.PropertyName) && args.PropertyName != nameof(RuntimeSessionViewModel.ConfigurationVersion))
        {
            return;
        }
        long version = _runtime.ConfigurationVersion;
        if (version == _configurationVersion)
        {
            return;
        }
        _configurationVersion = version;
        if (_runtime.IsDisposed)
        {
            _disposed = true;
            _cancellation?.Cancel();
            return;
        }
        bool hadResult = _hasRun || _isRunning;
        Interlocked.Increment(ref _generation);
        _cancellation?.Cancel();
        _isRunning = false;
        _hasRun = false;
        _diagnostics = null;
        _runError = null;
        _configurationChanged = hadResult;
        OnAllPropertiesChanged();
        RunDiagnosticsCommand.RaiseCanExecuteChanged();
    }

    private string RationaleText(DiagnosticCheckResult result)
    {
        var parts = new List<string>();
        foreach (DiagnosticLimitation limitation in result.Limitations)
        {
            if (_messages.Contains(limitation.Key))
            {
                parts.Add(_messages.Get(Locale, limitation.Key));
            }
            else if (!string.IsNullOrWhiteSpace(limitation.Detail))
            {
                parts.Add(limitation.Detail);
            }
            else
            {
                parts.Add(limitation.Key);
            }
        }
        if (parts.Count == 0)
        {
            return result.State is MeasurementState.Unavailable or MeasurementState.Unsupported
                ? _messages.Get(Locale, "diagnostic.probe-unavailable")
                : Text["tools.runtime.noLimitation"];
        }
        // Chinese sentences already end with a full-width stop; joining without an ASCII space
        // keeps the localized rationale consistent with the rest of the Chinese copy.
        return string.Join(Locale == "zh-CN" ? string.Empty : " ", parts);
    }

    private string StateText(MeasurementState state) => state switch
    {
        MeasurementState.Measured => _messages.Get(Locale, "state.measured"),
        MeasurementState.Cached => _messages.Get(Locale, "state.cached"),
        MeasurementState.Unavailable => _messages.Get(Locale, "state.unavailable"),
        MeasurementState.Unsupported => _messages.Get(Locale, "state.unsupported"),
        _ => _messages.Get(Locale, "state.unavailable"),
    };

    private string ConclusionText(EvidenceConclusion conclusion) => conclusion switch
    {
        EvidenceConclusion.Supported => _messages.Get(Locale, "conclusion.supported"),
        EvidenceConclusion.NotSupported => _messages.Get(Locale, "conclusion.not-supported"),
        _ => _messages.Get(Locale, "conclusion.indeterminate"),
    };

    private ToolGroupViewModel BuildGroup(string titleKey, DiagnosticCheckGroup group)
    {
        ToolCheckViewModel[] checks = _status.Checks
            .Where(check => check.Group == group)
            .Select(check => new ToolCheckViewModel(
                check.Id,
                LocalizeDefinitionText(check.TitleKey),
                LocalizeDefinitionText(check.ClaimKey),
                Text[check.HasProbe ? "tools.probe.present" : "tools.probe.none"],
                check.HasProbe))
            .ToArray();
        return new ToolGroupViewModel(Text[titleKey], Text.Format("tools.group.count", checks.Length), checks);
    }

    private string LocalizeDefinitionText(string key) => _messages.Get(Locale, key);

    private string Locale => Text.Language == AppLanguage.Chinese ? "zh-CN" : "en";
}
