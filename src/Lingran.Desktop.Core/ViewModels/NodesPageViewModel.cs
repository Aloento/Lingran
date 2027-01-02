using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Runtime;
using Lingran.Nodes;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>Read-only local snapshot browser plus strict, non-secret TS1 import preview.</summary>
public sealed class NodesPageViewModel : PageViewModel
{
    private readonly IClientSnapshotSource _source;
    private readonly ITs1ImportPreviewService _previewService;
    private readonly RuntimeSessionViewModel? _runtime;
    private IReadOnlyList<Ts1Snapshot> _snapshots = Array.Empty<Ts1Snapshot>();
    private bool _isLoading;
    private bool _hasLoaded;
    private string? _loadErrorCode;
    private SnapshotListItemViewModel? _selectedItem;
    private SnapshotDetailViewModel? _selectedDetail;
    private string _importText = string.Empty;
    private Ts1ImportPreview? _preview;
    private IReadOnlyList<NodeRowViewModel> _previewNodes = Array.Empty<NodeRowViewModel>();
    private bool _previewNoInput;
    private Task? _initialLoad;

    /// <summary>Creates the nodes page and its commands.</summary>
    public NodesPageViewModel(
        AppLocalizer text,
        IClientSnapshotSource source,
        ITs1ImportPreviewService previewService,
        RuntimeSessionViewModel? runtime = null,
        IUiDispatcher? dispatcher = null)
        : base(text)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _previewService = previewService ?? throw new ArgumentNullException(nameof(previewService));
        _runtime = runtime;
        SnapshotItems = new ObservableCollection<SnapshotListItemViewModel>();
        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        PreviewCommand = new RelayCommand(PreviewImport);
        if (_runtime is not null)
        {
            _runtime.PropertyChanged += OnRuntimePropertyChanged;
        }
    }

    /// <summary>Configured TS1 exits joined with real runtime observations; unmeasured values stay explicitly Unknown.</summary>
    public IReadOnlyList<RuntimeNodeRowViewModel> RuntimeNodes
    {
        get
        {
            if (_runtime is null)
            {
                return Array.Empty<RuntimeNodeRowViewModel>();
            }

            DesktopRuntimeNodesSnapshot snapshot = _runtime.GetNodesSnapshot();
            if (!snapshot.IsAvailable)
            {
                return Array.Empty<RuntimeNodeRowViewModel>();
            }

            bool connected = _runtime.IsConnected;
            return snapshot.Nodes.Select(node => new RuntimeNodeRowViewModel(
                node.NodeId,
                string.IsNullOrWhiteSpace(node.Name) ? node.NodeId : node.Name!,
                connected ? ExitStateText(node.State) : Text["nodes.runtime.state.unknown"],
                connected ? HealthStateText(node.Health) : Text["nodes.runtime.health.unknown"],
                connected && node.Carrier is { } carrier ? FormatCarrier(carrier.Name) + " · " + FormatTls(carrier.TlsVersion) : "—",
                connected && node.ObservedAtUtc is { } observed
                    ? observed.UtcDateTime.ToString("u", CultureInfo.InvariantCulture)
                    : "—",
                Text["nodes.runtime.stateCaption"],
                Text["nodes.runtime.healthCaption"],
                Text["nodes.runtime.carrierCaption"],
                Text["nodes.runtime.observedCaption"])).ToArray();
        }
    }

    /// <summary>Heading for runtime-configured TS1 exits.</summary>
    public string RuntimeTitle => Text["nodes.runtime.title"];

    /// <summary>Explanation that module health and state come from the real session, not from local snapshots.</summary>
    public string RuntimeNote => Text["nodes.runtime.note"];

    /// <summary>Refresh button label for the runtime exit queries.</summary>
    public string RuntimeRefreshText => Text["nodes.runtime.refresh"];

    /// <summary>Whether the runtime reports at least one configured exit row.</summary>
    public bool HasRuntimeNodes => RuntimeNodes.Count > 0;

    /// <summary>Whether a validated configuration exists but has no configured exits.</summary>
    public bool ShowRuntimeEmpty => _runtime is not null && _runtime.GetNodesSnapshot() is { IsAvailable: true, Nodes.Count: 0 };

    /// <summary>Whether the runtime cannot currently provide configured exits.</summary>
    public bool ShowRuntimeUnavailable => _runtime is null || !_runtime.GetNodesSnapshot().IsAvailable;

    /// <summary>Localized, truthful reason when runtime node data is unavailable.</summary>
    public string RuntimeUnavailableText
    {
        get
        {
            if (_runtime is null)
            {
                return Text["nodes.runtime.notAttached"];
            }

            DesktopRuntimeNodesSnapshot snapshot = _runtime.GetNodesSnapshot();
            if (snapshot.IsAvailable)
            {
                return string.Empty;
            }

            if (!_runtime.HasConfiguration)
            {
                return Text["nodes.runtime.notLoaded"];
            }

            return string.IsNullOrWhiteSpace(snapshot.UnavailableReason)
                ? Text["nodes.runtime.unavailable"]
                : Text.Format("nodes.runtime.unavailableWithReason", snapshot.UnavailableReason);
        }
    }

    /// <summary>Overall runtime health from verified observations, never healthy before a connection.</summary>
    public string RuntimeHealthText => Text.Format(
        "nodes.runtime.healthSummary", _runtime?.HealthText ?? Text["common.notMeasured"]);

    /// <summary>Empty-state text when a loaded configuration has no exits.</summary>
    public string RuntimeEmptyText => Text["nodes.runtime.empty"];

    /// <summary>Caption explaining node-state provenance.</summary>
    public string RuntimeStateCaption => Text["nodes.runtime.stateCaption"];

    /// <summary>Caption explaining health provenance.</summary>
    public string RuntimeHealthCaption => Text["nodes.runtime.healthCaption"];

    /// <summary>Caption explaining carrier provenance.</summary>
    public string RuntimeCarrierCaption => Text["nodes.runtime.carrierCaption"];

    /// <summary>Caption explaining observation time provenance.</summary>
    public string RuntimeObservedCaption => Text["nodes.runtime.observedCaption"];

    /// <summary>The snapshot rows, newest first.</summary>
    public ObservableCollection<SnapshotListItemViewModel> SnapshotItems { get; }

    /// <summary>Reloads the read-only snapshot source.</summary>
    public AsyncRelayCommand RefreshCommand { get; }

    /// <summary>Parses the TS1 import editor without retaining credential material.</summary>
    public RelayCommand PreviewCommand { get; }

    /// <summary>Heading for the local snapshot card.</summary>
    public string SnapshotsTitle => Text["nodes.snapshots.title"];

    /// <summary>Read-only snapshot note.</summary>
    public string SnapshotsNote => Text["nodes.snapshots.note"];

    /// <summary>Refresh button label.</summary>
    public string RefreshText => Text["nodes.snapshots.refresh"];

    /// <summary>Loading indicator text.</summary>
    public string LoadingText => Text["nodes.snapshots.loading"];

    /// <summary>Empty-state text.</summary>
    public string EmptyText => Text["nodes.snapshots.empty"];

    /// <summary>The footer explaining which snapshot operations are intentionally absent.</summary>
    public string NotWiredText => Text["nodes.snapshots.notWired"];

    /// <summary>The directory the real read-only source reads.</summary>
    public string SnapshotDirectoryText => Text.Format("nodes.snapshots.directory", _source.DirectoryPath);

    /// <summary>List heading.</summary>
    public string ListTitle => Text["nodes.snapshots.listTitle"];

    /// <summary>Detail heading.</summary>
    public string DetailTitle => Text["nodes.snapshots.detailTitle"];

    /// <summary>Selection hint shown when snapshots exist but none is selected.</summary>
    public string SelectHint => Text["nodes.snapshots.select"];

    /// <summary>Whether a load is active.</summary>
    public bool IsLoading => _isLoading;

    /// <summary>Whether any load has completed (successfully or not).</summary>
    public bool HasLoaded => _hasLoaded;

    /// <summary>Whether the first load has not yet completed; mirrors the loading indicator.</summary>
    public bool ShowLoading => _isLoading || !_hasLoaded;

    /// <summary>Whether loading succeeded with no snapshots.</summary>
    public bool ShowEmpty => _hasLoaded && !_isLoading && _loadErrorCode is null && _snapshots.Count == 0;

    /// <summary>Whether the last source read failed.</summary>
    public bool HasLoadError => _loadErrorCode is not null;

    /// <summary>Localized snapshot-read error.</summary>
    public string LoadErrorText => _loadErrorCode is null
        ? string.Empty
        : Text.Format("nodes.snapshots.error", SnapshotErrorText.Describe(Text, _loadErrorCode));

    /// <summary>Whether at least one snapshot is available.</summary>
    public bool HasSnapshots => _snapshots.Count > 0;

    /// <summary>Whether a snapshot detail is selected.</summary>
    public bool HasSelectedSnapshot => _selectedDetail is not null;

    /// <summary>Whether the selection hint should be shown instead of a detail.</summary>
    public bool ShowSelectHint => HasSnapshots && _selectedDetail is null;

    /// <summary>The currently selected snapshot row; selection drives the detail presentation.</summary>
    public SnapshotListItemViewModel? SelectedItem
    {
        get => _selectedItem;
        set
        {
            if (ReferenceEquals(_selectedItem, value))
            {
                return;
            }

            _selectedItem = value;
            OnPropertyChanged();
            _selectedDetail = value is null ? null : new SnapshotDetailViewModel(value.Snapshot, Text);
            OnPropertyChanged(nameof(SelectedDetail));
            OnPropertyChanged(nameof(HasSelectedSnapshot));
            OnPropertyChanged(nameof(ShowSelectHint));
        }
    }

    /// <summary>The localized detail for the selected snapshot, or null.</summary>
    public SnapshotDetailViewModel? SelectedDetail => _selectedDetail;

    /// <summary>Starts the first snapshot load at most once; subsequent refreshes use the command.</summary>
    public Task InitializeAsync() => _initialLoad ??= RefreshAsync();

    /// <summary>Re-reads the runtime nodes snapshot, then the local snapshot store, preserving existing behavior.</summary>
    public async Task RefreshAsync()
    {
        _runtime?.GetNodesSnapshot();
        OnAllPropertiesChanged();
        await LoadSnapshotsAsync().ConfigureAwait(true);
    }

    /// <summary>Reads snapshots through the injected port, preserving the prior selection when possible.</summary>
    public async Task LoadSnapshotsAsync(CancellationToken cancellationToken = default)
    {
        if (_isLoading)
        {
            return;
        }

        int? priorSequence = _selectedItem?.Sequence;
        _isLoading = true;
        _loadErrorCode = null;
        OnAllPropertiesChanged();

        SnapshotLoadResult result;
        try
        {
            result = await _source.ReadAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            _isLoading = false;
            _hasLoaded = true;
            OnAllPropertiesChanged();
            throw;
        }
        catch (Exception)
        {
            result = SnapshotLoadResult.Failure("unexpected");
        }

        _isLoading = false;
        _hasLoaded = true;
        _loadErrorCode = result.IsSuccess
            ? null
            : string.IsNullOrWhiteSpace(result.ErrorCode) ? "unexpected" : result.ErrorCode;
        _snapshots = result.IsSuccess ? result.Snapshots : Array.Empty<Ts1Snapshot>();

        SnapshotItems.Clear();
        foreach (Ts1Snapshot snapshot in _snapshots.OrderByDescending(static item => item.Sequence))
        {
            SnapshotItems.Add(new SnapshotListItemViewModel(snapshot, Text));
        }

        SelectedItem = null;
        if (SnapshotItems.Count > 0)
        {
            SnapshotListItemViewModel chosen = priorSequence is { } sequence
                ? SnapshotItems.FirstOrDefault(item => item.Sequence == sequence) ?? SnapshotItems[0]
                : SnapshotItems[0];
            SelectedItem = chosen;
        }

        OnAllPropertiesChanged();
    }

    /// <summary>Heading of the TS1 import-preview card.</summary>
    public string ImportTitle => Text["nodes.import.title"];

    /// <summary>Read-only, non-secret import-preview note.</summary>
    public string ImportNote => Text["nodes.import.note"];

    /// <summary>Import editor placeholder.</summary>
    public string ImportPlaceholder => Text["nodes.import.placeholder"];

    /// <summary>Import preview button label.</summary>
    public string ImportButtonText => Text["nodes.import.button"];

    /// <summary>Import editor label.</summary>
    public string ImportInputLabel => Text["nodes.import.inputLabel"];

    /// <summary>Import editor content. Editing discards any preview made from different text.</summary>
    public string ImportText
    {
        get => _importText;
        set
        {
            string next = value ?? string.Empty;
            if (!SetProperty(ref _importText, next))
            {
                return;
            }

            _preview = null;
            _previewNodes = Array.Empty<NodeRowViewModel>();
            _previewNoInput = false;
            OnAllPropertiesChanged();
        }
    }

    /// <summary>The placed notice when an empty preview was requested.</summary>
    public bool HasImportNotice => _previewNoInput;

    /// <summary>The no-input notice text.</summary>
    public string ImportNoticeText => _previewNoInput ? Text["nodes.import.noInput"] : string.Empty;

    /// <summary>Whether a preview result (success or rejection) is present.</summary>
    public bool HasPreview => _preview is not null;

    /// <summary>Whether the preview succeeded.</summary>
    public bool PreviewSucceeded => _preview is { IsSuccess: true };

    /// <summary>Whether the preview was rejected.</summary>
    public bool PreviewFailed => _preview is { IsSuccess: false };

    /// <summary>Localized success summary with counts; empty otherwise.</summary>
    public string PreviewSuccessText => _preview is { IsSuccess: true } preview
        ? Text.Format("nodes.import.success", KindText(preview.Kind), preview.NodeCount,
            preview.RegionGroupCount, preview.HiddenCredentialCount)
        : string.Empty;

    /// <summary>Localized rejection text built from only the code and path.</summary>
    public string PreviewErrorText => _preview is { IsSuccess: false } preview
        ? DescribePreviewError(preview.ErrorCode, preview.ErrorPath)
        : string.Empty;

    /// <summary>Whether the config-preview credential-disposal note is relevant.</summary>
    public bool ShowPreviewCredentialsNote => _preview is
        { IsSuccess: true, Kind: Ts1ImportKind.Config, HiddenCredentialCount: > 0 };

    /// <summary>The credential-disposal note, when applicable.</summary>
    public string PreviewCredentialsNote => ShowPreviewCredentialsNote ? Text["nodes.import.credentialsNote"] : string.Empty;

    /// <summary>Preview-only reminder text.</summary>
    public string PreviewOnlyText => Text["nodes.import.previewOnly"];

    /// <summary>Whether there are non-secret preview node rows.</summary>
    public bool HasPreviewNodes => _previewNodes.Count > 0;

    /// <summary>Non-secret node rows from the current successful preview.</summary>
    public IReadOnlyList<NodeRowViewModel> PreviewNodes => _previewNodes;

    /// <summary>Runs the strict preview service over the editor content.</summary>
    public void PreviewImport()
    {
        if (string.IsNullOrWhiteSpace(_importText))
        {
            _preview = null;
            _previewNodes = Array.Empty<NodeRowViewModel>();
            _previewNoInput = true;
            OnAllPropertiesChanged();
            return;
        }

        Ts1ImportPreview preview;
        try
        {
            preview = _previewService.Preview(_importText);
        }
        catch (Exception)
        {
            preview = Ts1ImportPreview.Failure("unexpected", null);
        }

        _previewNoInput = false;
        _preview = preview;
        _previewNodes = preview.IsSuccess
            ? preview.Nodes.Select(node => new NodeRowViewModel(node, Text)).ToArray()
            : Array.Empty<NodeRowViewModel>();
        OnAllPropertiesChanged();
    }

    /// <inheritdoc />
    protected override void OnLanguageChangedCore()
    {
        foreach (SnapshotListItemViewModel item in SnapshotItems)
        {
            item.NotifyLanguageChanged();
        }

        _selectedDetail?.NotifyLanguageChanged();
        foreach (NodeRowViewModel node in _previewNodes)
        {
            node.NotifyLanguageChanged();
        }
    }

    private string KindText(Ts1ImportKind? kind) => kind == Ts1ImportKind.Config
        ? Text["nodes.import.kind.config"]
        : Text["nodes.import.kind.manifest"];

    private string DescribePreviewError(string? code, string? path) => code switch
    {
        "empty_input" => Text["nodes.import.error.emptyInput"],
        "too_large" => Text["nodes.import.error.tooLarge"],
        "unexpected" or null => Text["nodes.import.error.unexpected"],
        _ => Text.Format("nodes.import.error", path ?? "$", code),
    };

    private void OnRuntimePropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (string.IsNullOrEmpty(args.PropertyName)
            || args.PropertyName == nameof(RuntimeSessionViewModel.Snapshot)
            || args.PropertyName == nameof(RuntimeSessionViewModel.ConfigurationVersion)
            || args.PropertyName == nameof(RuntimeSessionViewModel.HealthText))
        {
            OnAllPropertiesChanged();
        }
    }

    private string ExitStateText(DesktopRuntimeExitState state) => state switch
    {
        DesktopRuntimeExitState.Idle => Text["nodes.runtime.exit.idle"],
        DesktopRuntimeExitState.Connecting => Text["nodes.runtime.exit.connecting"],
        DesktopRuntimeExitState.Connected => Text["nodes.runtime.exit.connected"],
        DesktopRuntimeExitState.Reconnecting => Text["nodes.runtime.exit.reconnecting"],
        DesktopRuntimeExitState.Unavailable => Text["nodes.runtime.exit.unavailable"],
        DesktopRuntimeExitState.Faulted => Text["nodes.runtime.exit.faulted"],
        DesktopRuntimeExitState.Closed => Text["nodes.runtime.exit.closed"],
        _ => Text["nodes.runtime.state.unknown"],
    };

    private string HealthStateText(DesktopRuntimeValidationState health) => health switch
    {
        DesktopRuntimeValidationState.Healthy => Text["nodes.runtime.health.healthy"],
        DesktopRuntimeValidationState.Degraded => Text["nodes.runtime.health.degraded"],
        DesktopRuntimeValidationState.Unhealthy => Text["nodes.runtime.health.unhealthy"],
        _ => Text["nodes.runtime.health.unknown"],
    };

    private static string FormatCarrier(string name) => name switch
    {
        "streamcore-v1" => "StreamCoreV1",
        "fasttcp-raw" => "FastTCP raw",
        "tls-tcp-t1" => "T1/TLS-TCP",
        "http3-exit" => "HTTP/3 exit (cover)",
        _ => name,
    };

    private static string FormatTls(string version) => version.Equals("tls1.3", StringComparison.OrdinalIgnoreCase) ? "TLS 1.3" : version;
}

/// <summary>One configured TS1 exit with localized, provenance-explicit runtime values.</summary>
public sealed record RuntimeNodeRowViewModel(
    string NodeId,
    string Name,
    string StateText,
    string HealthText,
    string CarrierText,
    string ObservedText,
    string StateCaption,
    string HealthCaption,
    string CarrierCaption,
    string ObservedCaption);

internal static class SnapshotErrorText
{
    public static string Describe(AppLocalizer text, string code) => code switch
    {
        "corrupt" => text["nodes.snapshots.reason.corrupt"],
        "io_error" => text["nodes.snapshots.reason.read"],
        "unexpected" => text["nodes.snapshots.reason.unexpected"],
        _ => text.Format("nodes.snapshots.reason.other", code),
    };
}
