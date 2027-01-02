using System.ComponentModel;
using System.Globalization;
using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Runtime;
using Lingran.Diagnostics;

namespace Lingran.Desktop.Core.ViewModels;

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

/// <summary>One sanitized lifecycle log entry from the shared runtime snapshot.</summary>
public sealed record RuntimeLogRowViewModel(
    string TimeText,
    string LevelText,
    string Code,
    string Message,
    bool IsInformation,
    bool IsWarning,
    bool IsError);

/// <summary>One diagnostic attached to the current runtime snapshot.</summary>
public sealed record RuntimeDiagnosticRowViewModel(
    string Code,
    string PathText,
    string SeverityText,
    string Message,
    bool IsInformation,
    bool IsWarning,
    bool IsError);

/// <summary>One compile-time capability of the desktop runtime with its availability and detail.</summary>
public sealed record RuntimeFeatureRowViewModel(
    string Id,
    string Name,
    string AvailabilityText,
    string Detail,
    bool IsAvailable)
{
    public bool IsUnavailable => !IsAvailable;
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
    private long _observedRevision = -1;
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
            _observedRevision = _runtime.Snapshot.Revision;
            _runtime.PropertyChanged += OnRuntimePropertyChanged;
        }
    }

    /// <summary>Explicitly runs the focused config-derived diagnostic checks through the shared runtime.</summary>
    public AsyncRelayCommand RunDiagnosticsCommand { get; }

    /// <summary>Heading of the config-derived diagnostics card.</summary>
    public string DiagnosticsTitle => Text["tools.runtime.title"];

    /// <summary>Whether a shared runtime session is attached.</summary>
    public bool HasRuntime => _runtime is not null;

    /// <summary>Whether no shared runtime session is attached.</summary>
    public bool ShowNotAttached => !HasRuntime;

    /// <summary>Shown when no shared runtime session is attached.</summary>
    public string NotAttachedText => Text["tools.runtime.notAttached"];

    /// <summary>Heading of the runtime snapshot card.</summary>
    public string SnapshotTitle => Text["tools.snapshot.title"];

    /// <summary>Explains where the snapshot values come from.</summary>
    public string SnapshotNote => Text["tools.snapshot.note"];

    /// <summary>Label for the current runtime state.</summary>
    public string SnapshotStateLabel => Text["tools.snapshot.state"];

    /// <summary>Current runtime lifecycle label from the shared session.</summary>
    public string SnapshotStateText => _runtime?.StateText ?? Text["tools.snapshot.notAttached"];

    /// <summary>Monotonic snapshot revision reported by the runtime.</summary>
    public string SnapshotRevisionText => _runtime is null
        ? string.Empty
        : Text.Format("tools.snapshot.revision", _runtime.Snapshot.Revision);

    /// <summary>UTC timestamp of the last state change.</summary>
    public string SnapshotStateChangedText => _runtime is null
        ? string.Empty
        : Text.Format("tools.snapshot.stateChanged", FormatUtc(_runtime.Snapshot.StateChangedAtUtc));

    /// <summary>UTC timestamp when the snapshot was captured.</summary>
    public string SnapshotCapturedText => _runtime is null
        ? string.Empty
        : Text.Format("tools.snapshot.captured", FormatUtc(_runtime.Snapshot.CapturedAtUtc));

    /// <summary>Configuration source kind and location, or the explicit no-configuration state.</summary>
    public string SnapshotSourceText
    {
        get
        {
            if (_runtime?.Snapshot.ConfigSource is not { } source)
            {
                return Text["tools.snapshot.sourceNone"];
            }

            string value = string.IsNullOrWhiteSpace(source.Location) ? source.Kind : source.Kind + " · " + source.Location;
            return Text.Format("tools.snapshot.source", value);
        }
    }

    /// <summary>Label for the configured carrier plan attached to the snapshot.</summary>
    public string SnapshotCarrierLabel => Text["carrier.plan.configuredLabel"];

    /// <summary>All configured carrier plan lines from the loaded runtime configuration, or the no-configuration state.</summary>
    public string SnapshotCarrierPlanText => _runtime is null
        ? Text["tools.snapshot.notAttached"]
        : string.IsNullOrEmpty(_runtime.CarrierPlanText) ? Text["tools.snapshot.sourceNone"] : _runtime.CarrierPlanText;

    /// <summary>Label for the carrier currently reported by the runtime.</summary>
    public string SnapshotActiveCarrierLabel => Text["dashboard.metrics.carrier"];

    /// <summary>Active carrier formatted from the runtime snapshot, or a neutral dash.</summary>
    public string SnapshotActiveCarrierText => _runtime?.CarrierText ?? "—";

    /// <summary>Label for the primary-versus-fallback tier state.</summary>
    public string SnapshotFallbackLabel => Text["carrier.fallback.stateLabel"];

    /// <summary>Whether the connected carrier is the primary path, a fallback tier or unverified.</summary>
    public string SnapshotFallbackStateText => _runtime?.FallbackStateText ?? Text["carrier.active.awaiting"];

    /// <summary>Heading for the routing and protection rows in the runtime snapshot card.</summary>
    public string SnapshotProtectionTitle => Text["tools.snapshot.protection.title"];

    /// <summary>Label for the TUN row.</summary>
    public string SnapshotTunLabel => Text["shell.signal.tun.label"];

    /// <summary>Live TUN state from the shared session.</summary>
    public string SnapshotTunText => _runtime?.TunSignalText ?? Text["shell.signal.notLoaded"];

    /// <summary>Label for the DNS row.</summary>
    public string SnapshotDnsLabel => Text["shell.signal.dns.label"];

    /// <summary>Live DNS mode and Fake-IP state from the shared session.</summary>
    public string SnapshotDnsText => _runtime?.DnsSignalText ?? Text["shell.signal.notLoaded"];

    /// <summary>Label for the rule-set row.</summary>
    public string SnapshotRulesLabel => Text["shell.signal.rules.label"];

    /// <summary>Live rule-set bundle and update state from the shared session.</summary>
    public string SnapshotRulesText => _runtime?.RuleSetSignalText ?? Text["shell.signal.notLoaded"];

    /// <summary>Heading of the runtime activity log card.</summary>
    public string RuntimeLogTitle => Text["tools.log.title"];

    /// <summary>Explains the bounded, sanitized nature of the runtime log.</summary>
    public string RuntimeLogNote => Text["tools.log.note"];

    /// <summary>Empty-state text before the runtime has recorded any activity.</summary>
    public string RuntimeLogEmpty => Text["tools.log.empty"];

    /// <summary>Whether the current snapshot carries runtime log entries.</summary>
    public bool HasRuntimeLogs => _runtime is { Snapshot.LogEntries.Count: > 0 };

    /// <summary>Inverse of <see cref="HasRuntimeLogs"/> for the empty state.</summary>
    public bool HasNoRuntimeLogs => !HasRuntimeLogs;

    /// <summary>Number of bounded log entries with ordering note.</summary>
    public string RuntimeLogCountText => _runtime is { } runtime
        ? Text.Format("tools.log.count", runtime.Snapshot.LogEntries.Count)
        : string.Empty;

    /// <summary>Real runtime log entries, newest first, with localized level labels.</summary>
    public IReadOnlyList<RuntimeLogRowViewModel> RuntimeLogRows => _runtime is { Snapshot.LogEntries: { Count: > 0 } entries }
        ? entries.Reverse().Select(entry => new RuntimeLogRowViewModel(
            FormatUtc(entry.TimestampUtc),
            LogLevelText(entry.Level),
            entry.Code,
            entry.Message,
            entry.Level == DesktopRuntimeLogLevel.Information,
            entry.Level == DesktopRuntimeLogLevel.Warning,
            entry.Level == DesktopRuntimeLogLevel.Error)).ToArray()
        : Array.Empty<RuntimeLogRowViewModel>();

    /// <summary>Heading of the snapshot diagnostics card.</summary>
    public string RuntimeDiagnosticsTitle => Text["tools.snapshotDiagnostics.title"];

    /// <summary>Explains which diagnostics are shown and how they are localized.</summary>
    public string RuntimeDiagnosticsNote => Text["tools.snapshotDiagnostics.note"];

    /// <summary>Empty-state text when the snapshot carries no diagnostics.</summary>
    public string RuntimeDiagnosticsEmpty => Text["tools.snapshotDiagnostics.empty"];

    /// <summary>Whether the current runtime snapshot carries diagnostics.</summary>
    public bool HasSnapshotDiagnostics => _runtime is { Snapshot.Diagnostics.Count: > 0 };

    /// <summary>Inverse of <see cref="HasSnapshotDiagnostics"/> for the empty state.</summary>
    public bool HasNoSnapshotDiagnostics => !HasSnapshotDiagnostics;

    /// <summary>Diagnostics attached to the current runtime snapshot, with severity and localized text.</summary>
    public IReadOnlyList<RuntimeDiagnosticRowViewModel> RuntimeDiagnosticRows => _runtime is { Snapshot.Diagnostics: { Count: > 0 } diagnostics }
        ? diagnostics.Select(diagnostic => new RuntimeDiagnosticRowViewModel(
            diagnostic.Code,
            string.IsNullOrWhiteSpace(diagnostic.Path) ? "—" : diagnostic.Path,
            DiagnosticSeverityText(diagnostic.Severity),
            AppLocalizerCatalog.Texts.ContainsKey(diagnostic.Code) ? Text[diagnostic.Code] : diagnostic.Message,
            diagnostic.Severity == DesktopRuntimeDiagnosticSeverity.Information,
            diagnostic.Severity == DesktopRuntimeDiagnosticSeverity.Warning,
            diagnostic.Severity == DesktopRuntimeDiagnosticSeverity.Error)).ToArray()
        : Array.Empty<RuntimeDiagnosticRowViewModel>();

    /// <summary>Heading of the compile-time capability boundary card.</summary>
    public string CapabilitiesTitle => Text["tools.capabilities.title"];

    /// <summary>Explains that available features are compile-time product boundaries, not connection results.</summary>
    public string CapabilitiesNote => Text["tools.capabilities.note"];

    /// <summary>Available and unavailable capability counts.</summary>
    public string CapabilitiesSummaryText
    {
        get
        {
            IReadOnlyList<RuntimeFeatureRowViewModel> rows = CapabilityRows;
            int available = rows.Count(static row => row.IsAvailable);
            return Text.Format("tools.capabilities.summary", available, rows.Count - available);
        }
    }

    /// <summary>Capabilities reported by the shared runtime, or the compile-time boundary before a session is attached.</summary>
    public IReadOnlyList<RuntimeFeatureRowViewModel> CapabilityRows
    {
        get
        {
            IReadOnlyList<DesktopRuntimeFeature> features = _runtime?.Snapshot.Features ?? DesktopRuntimeCapabilities.All;
            return features.Select(feature => new RuntimeFeatureRowViewModel(
                feature.Id,
                feature.Name,
                Text[feature.Available ? "tools.capabilities.available" : "tools.capabilities.unavailable"],
                feature.Detail,
                feature.Available)).ToArray();
        }
    }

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
        if (string.IsNullOrEmpty(args.PropertyName) || args.PropertyName == nameof(RuntimeSessionViewModel.Snapshot))
        {
            long revision = _runtime.Snapshot.Revision;
            if (revision != _observedRevision)
            {
                _observedRevision = revision;
                OnAllPropertiesChanged();
            }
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

    private string LogLevelText(DesktopRuntimeLogLevel level) => level switch
    {
        DesktopRuntimeLogLevel.Warning => Text["tools.log.level.warning"],
        DesktopRuntimeLogLevel.Error => Text["tools.log.level.error"],
        _ => Text["tools.log.level.information"],
    };

    private string DiagnosticSeverityText(DesktopRuntimeDiagnosticSeverity severity) => severity switch
    {
        DesktopRuntimeDiagnosticSeverity.Warning => Text["tools.snapshotDiagnostics.severity.warning"],
        DesktopRuntimeDiagnosticSeverity.Information => Text["tools.snapshotDiagnostics.severity.info"],
        _ => Text["tools.snapshotDiagnostics.severity.error"],
    };

    private static string FormatUtc(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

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
