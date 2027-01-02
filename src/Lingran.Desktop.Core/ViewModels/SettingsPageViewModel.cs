using System.Globalization;
using System.Text.Json.Nodes;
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
    private readonly IConfigImportPlatform _importPlatform;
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
    private ClientConfigValidation? _importPreview;
    private string? _importCandidate;
    private string? _importFileName;
    private bool _importFromClipboard;
    private ConfigImportSourceError? _importSourceError;
    private (string? Name, bool IsClipboard)? _importNotice;
    private string _trustRootPath = string.Empty;
    private string _dnsTrustRootPath = string.Empty;
    private string _secretFileRoot = string.Empty;
    private string _ruleSetStorePath = string.Empty;
    private bool _systemDnsEnabled;
    private string _systemDnsStateDirectory = string.Empty;
    private string _systemDnsInterface = string.Empty;
    private string _systemDnsService = string.Empty;
    private string _tunStateDirectory = string.Empty;
    private string _tunInterface = string.Empty;
    private string _invalidOptionsKey = string.Empty;
    private CarrierDocumentState? _carrierState;
    private CarrierDocumentError _carrierError = CarrierDocumentError.Empty;
    private IReadOnlyList<CarrierOption> _carrierProfileOptions = Array.Empty<CarrierOption>();
    private IReadOnlyList<CarrierOption> _carrierTlsBackendOptions = Array.Empty<CarrierOption>();
    private IReadOnlyList<CarrierOption> _carrierTcpFallbackOptions = Array.Empty<CarrierOption>();
    private IReadOnlyList<CarrierOption> _carrierFastTcpModeOptions = Array.Empty<CarrierOption>();
    private IReadOnlyList<CarrierOption> _carrierRawProtocolOptions = Array.Empty<CarrierOption>();
    private TunDocumentState? _tunState;
    private TunDocumentError _tunError = TunDocumentError.Empty;
    private IReadOnlyList<CarrierOption> _tunModeOptions = Array.Empty<CarrierOption>();
    private string _tunRoutesText = string.Empty;
    private DnsDocumentState? _dnsState;
    private DnsDocumentError _dnsError = DnsDocumentError.Empty;
    private IReadOnlyList<CarrierOption> _dnsModeOptions = Array.Empty<CarrierOption>();
    private IReadOnlyList<CarrierOption> _dnsDefaultPoolOptions = Array.Empty<CarrierOption>();
    private string _dnsFakeIpPrefixesText = string.Empty;

    /// <summary>Creates the settings page.</summary>
    public SettingsPageViewModel(
        AppLocalizer text,
        IClientConfigValidationService validation,
        IConfigFileSource files,
        WorkspaceState workspace,
        RuntimeSessionViewModel? runtime = null,
        AppearanceState? appearance = null,
        IConfigImportPlatform? importPlatform = null)
        : base(text)
    {
        _validation = validation ?? throw new ArgumentNullException(nameof(validation));
        _files = files ?? throw new ArgumentNullException(nameof(files));
        _importPlatform = importPlatform ?? UnavailableConfigImportPlatform.Instance;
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
        RemoveFastTcpRawCommand = new RelayCommand(() => IsFastTcpRawConfigured = false);
        ApplyTunRoutesCommand = new RelayCommand(ApplyTunRoutes);
        ApplyDnsFakeIpPrefixesCommand = new RelayCommand(ApplyDnsFakeIpPrefixes);
        LoadIntoRuntimeCommand = new AsyncRelayCommand(LoadIntoRuntimeAsync, () => CanLoadIntoRuntime);
        ImportFromFileCommand = new AsyncRelayCommand(() => ImportFromFileAsync());
        ImportFromClipboardCommand = new AsyncRelayCommand(() => ImportFromClipboardAsync());
        ConfirmImportCommand = new RelayCommand(ConfirmImport, () => CanConfirmImport);
        DiscardImportCommand = new RelayCommand(DiscardImport);
        RebuildCarrierOptions();
        RefreshCarrierEditor();
        RebuildTunOptions();
        RefreshTunEditor();
        RebuildDnsOptions();
        RefreshDnsEditor();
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

    /// <summary>Chooses one local JSON file, reads it with strict limits and shows a validation preview.</summary>
    public AsyncRelayCommand ImportFromFileCommand { get; }

    /// <summary>Reads clipboard text, validates it and shows an import preview without touching the editor.</summary>
    public AsyncRelayCommand ImportFromClipboardCommand { get; }

    /// <summary>Replaces the editor with the valid preview, validates it and keeps the manual editor available.</summary>
    public RelayCommand ConfirmImportCommand { get; }

    /// <summary>Discards the pending import preview and any import error.</summary>
    public RelayCommand DiscardImportCommand { get; }

    /// <summary>Removes the raw FastTCP block and any fastTcpFallback value from the document.</summary>
    public RelayCommand RemoveFastTcpRawCommand { get; }

    /// <summary>Applies the edited split routes to the tun section of the JSON document.</summary>
    public RelayCommand ApplyTunRoutesCommand { get; }

    /// <summary>Writes the Fake-IP prefix draft into the dns.fakeIp section.</summary>
    public RelayCommand ApplyDnsFakeIpPrefixesCommand { get; }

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

    /// <summary>Full configured carrier plan loaded in the runtime, when available.</summary>
    public string RuntimeCarrierPlanText => _runtime?.CarrierPlanText ?? string.Empty;

    /// <summary>Whether the runtime exposes a configured carrier plan.</summary>
    public bool HasRuntimeCarrierPlan => _runtime?.HasConfiguredCarrier ?? false;

    /// <summary>Label for the configured carrier plan.</summary>
    public string RuntimeCarrierLabel => Text["carrier.plan.configuredLabel"];

    /// <summary>Label for the carrier observed by the runtime.</summary>
    public string RuntimeCarrierActiveLabel => Text["dashboard.metrics.carrier"];

    /// <summary>Active carrier from the runtime snapshot, or a neutral dash.</summary>
    public string RuntimeCarrierActiveText => _runtime?.CarrierText ?? "—";

    /// <summary>Label for the primary-versus-fallback tier state.</summary>
    public string RuntimeCarrierFallbackLabel => Text["carrier.fallback.stateLabel"];

    /// <summary>Whether the connected carrier is the primary path, a fallback tier or unverified.</summary>
    public string RuntimeCarrierFallbackText => _runtime?.FallbackStateText ?? Text["carrier.active.awaiting"];

    // ---- Structured carrier editor (document-bound, non-secret) ----

    /// <summary>Whether the editor text parses far enough to show the structured quicStream editor.</summary>
    public bool HasCarrierEditor => _carrierState is not null;

    /// <summary>Whether the structured editor is replaced by a syntax or shape hint.</summary>
    public bool ShowCarrierEditorUnavailable => !HasCarrierEditor;

    /// <summary>Localized explanation for why the structured editor is unavailable.</summary>
    public string CarrierEditorUnavailableText => _carrierError switch
    {
        CarrierDocumentError.Empty => Text["settings.carrier.unavailable.empty"],
        CarrierDocumentError.InvalidJson => Text["settings.carrier.unavailable.json"],
        CarrierDocumentError.NotObject or CarrierDocumentError.InvalidShape => Text["settings.carrier.unavailable.shape"],
        _ => string.Empty,
    };

    /// <summary>Heading of the carrier editor card.</summary>
    public string CarrierTitle => Text["settings.carrier.title"];

    /// <summary>Explains that structured edits rewrite only quicStream inside the JSON editor text.</summary>
    public string CarrierNote => Text["settings.carrier.note"];

    /// <summary>States the opt-in and default boundaries of the carrier editor.</summary>
    public string CarrierBoundary => Text["settings.carrier.boundary"];

    /// <summary>Heading of the profile and TLS section.</summary>
    public string CarrierBasicsTitle => Text["settings.carrier.section.basics"];

    /// <summary>Heading of the fallback and FastTCP section.</summary>
    public string CarrierFallbackTitle => Text["settings.carrier.section.fallback"];

    /// <summary>Heading of the raw FastTCP settings section.</summary>
    public string CarrierRawTitle => Text["settings.carrier.section.raw"];

    /// <summary>Label of the carrier profile selector.</summary>
    public string CarrierProfileLabel => Text["settings.carrier.profile.label"];

    /// <summary>Help text of the carrier profile selector.</summary>
    public string CarrierProfileHelp => Text["settings.carrier.profile.help"];

    /// <summary>Label of the StreamCore TLS backend selector.</summary>
    public string CarrierTlsBackendLabel => Text["settings.carrier.tlsBackend.label"];

    /// <summary>Help text of the TLS backend selector.</summary>
    public string CarrierTlsBackendHelp => Text["settings.carrier.tlsBackend.help"];

    /// <summary>Label of the TLS-TCP flow window field.</summary>
    public string CarrierWindowLabel => Text["settings.carrier.window.label"];

    /// <summary>Help text of the TLS-TCP flow window field.</summary>
    public string CarrierWindowHelp => Text["settings.carrier.window.help"];

    /// <summary>Label of the tcpFallback selector.</summary>
    public string CarrierTcpFallbackLabel => Text["settings.carrier.tcpFallback.label"];

    /// <summary>Help text of the tcpFallback selector.</summary>
    public string CarrierTcpFallbackHelp => Text["settings.carrier.tcpFallback.help"];

    /// <summary>Label of the raw FastTCP enable switch.</summary>
    public string CarrierRawEnableLabel => Text["settings.carrier.rawEnable.label"];

    /// <summary>Help text of the raw FastTCP enable switch.</summary>
    public string CarrierRawEnableHelp => Text["settings.carrier.rawEnable.help"];

    /// <summary>On-state text of the raw FastTCP enable switch.</summary>
    public string CarrierRawOnText => Text["common.enabled"];

    /// <summary>Off-state text of the raw FastTCP enable switch.</summary>
    public string CarrierRawOffText => Text["common.disabled"];

    /// <summary>Label of the FastTCP mode selector.</summary>
    public string CarrierFastTcpModeLabel => Text["settings.carrier.fastTcpMode.label"];

    /// <summary>Help text of the FastTCP mode selector.</summary>
    public string CarrierFastTcpModeHelp => Text["settings.carrier.fastTcpMode.help"];

    /// <summary>Label of the admission-key environment variable name field.</summary>
    public string CarrierAdmissionLabel => Text["settings.carrier.admission.label"];

    /// <summary>Help text of the admission-key environment variable name field.</summary>
    public string CarrierAdmissionHelp => Text["settings.carrier.admission.help"];

    /// <summary>Always-visible note about admission key handling.</summary>
    public string CarrierAdmissionNote => Text["settings.carrier.admissionNote"];

    /// <summary>Label of the raw protocol profile selector.</summary>
    public string CarrierRawProtocolLabel => Text["settings.carrier.raw.protocol.label"];

    /// <summary>Help text of the raw protocol profile selector.</summary>
    public string CarrierRawProtocolHelp => Text["settings.carrier.raw.protocol.help"];

    /// <summary>Label of the cover base URI field.</summary>
    public string CarrierCoverBaseUriLabel => Text["settings.carrier.raw.coverBaseUri.label"];

    /// <summary>Help text of the cover base URI field.</summary>
    public string CarrierCoverBaseUriHelp => Text["settings.carrier.raw.coverBaseUri.help"];

    /// <summary>Label of the local address field.</summary>
    public string CarrierLocalAddressLabel => Text["settings.carrier.raw.localAddress.label"];

    /// <summary>Help text of the local address field.</summary>
    public string CarrierLocalAddressHelp => Text["settings.carrier.raw.localAddress.help"];

    /// <summary>Label of the server address field.</summary>
    public string CarrierServerAddressLabel => Text["settings.carrier.raw.serverAddress.label"];

    /// <summary>Help text of the server address field.</summary>
    public string CarrierServerAddressHelp => Text["settings.carrier.raw.serverAddress.help"];

    /// <summary>Label of the raw server port field.</summary>
    public string CarrierServerPortLabel => Text["settings.carrier.raw.serverPort.label"];

    /// <summary>Help text of the raw server port field.</summary>
    public string CarrierServerPortHelp => Text["settings.carrier.raw.serverPort.help"];

    /// <summary>Label of the bootstrap path field.</summary>
    public string CarrierBootstrapPathLabel => Text["settings.carrier.raw.bootstrapPath.label"];

    /// <summary>Help text of the bootstrap path field.</summary>
    public string CarrierBootstrapPathHelp => Text["settings.carrier.raw.bootstrapPath.help"];

    /// <summary>Label of the Linux TUN interface field.</summary>
    public string CarrierLinuxTunLabel => Text["settings.carrier.raw.linuxTunInterface.label"];

    /// <summary>Help text of the Linux TUN interface field.</summary>
    public string CarrierLinuxTunHelp => Text["settings.carrier.raw.linuxTunInterface.help"];

    /// <summary>Label of the WinDivert DLL path field.</summary>
    public string CarrierWinDivertDllLabel => Text["settings.carrier.raw.winDivertDllPath.label"];

    /// <summary>Help text of the WinDivert DLL path field.</summary>
    public string CarrierWinDivertDllHelp => Text["settings.carrier.raw.winDivertDllPath.help"];

    /// <summary>Label of the WinDivert filter field.</summary>
    public string CarrierWinDivertFilterLabel => Text["settings.carrier.raw.winDivertFilter.label"];

    /// <summary>Help text of the WinDivert filter field.</summary>
    public string CarrierWinDivertFilterHelp => Text["settings.carrier.raw.winDivertFilter.help"];

    /// <summary>Label of the official WinDivert supply validation switch.</summary>
    public string CarrierValidateSupplyLabel => Text["settings.carrier.raw.validateOfficialWinDivertSupply.label"];

    /// <summary>Help text of the official WinDivert supply validation switch.</summary>
    public string CarrierValidateSupplyHelp => Text["settings.carrier.raw.validateOfficialWinDivertSupply.help"];

    /// <summary>Label of the WinDivert queue capacity field.</summary>
    public string CarrierQueueLabel => Text["settings.carrier.raw.winDivertQueueCapacity.label"];

    /// <summary>Help text of the WinDivert queue capacity field.</summary>
    public string CarrierQueueHelp => Text["settings.carrier.raw.winDivertQueueCapacity.help"];

    /// <summary>Label of the receive batch size field.</summary>
    public string CarrierBatchLabel => Text["settings.carrier.raw.receiveBatchSize.label"];

    /// <summary>Help text of the receive batch size field.</summary>
    public string CarrierBatchHelp => Text["settings.carrier.raw.receiveBatchSize.help"];

    /// <summary>Label of the poll milliseconds field.</summary>
    public string CarrierPollLabel => Text["settings.carrier.raw.pollMilliseconds.label"];

    /// <summary>Help text of the poll milliseconds field.</summary>
    public string CarrierPollHelp => Text["settings.carrier.raw.pollMilliseconds.help"];

    /// <summary>Label of the MTU field.</summary>
    public string CarrierMtuLabel => Text["settings.carrier.raw.mtuBytes.label"];

    /// <summary>Help text of the MTU field.</summary>
    public string CarrierMtuHelp => Text["settings.carrier.raw.mtuBytes.help"];

    /// <summary>Label of the TCP timestamps switch.</summary>
    public string CarrierTimestampsLabel => Text["settings.carrier.raw.enableTcpTimestamps.label"];

    /// <summary>Help text of the TCP timestamps switch.</summary>
    public string CarrierTimestampsHelp => Text["settings.carrier.raw.enableTcpTimestamps.help"];

    /// <summary>Label of the remove-raw-block button.</summary>
    public string CarrierRemoveRawText => Text["settings.carrier.raw.remove"];

    /// <summary>Live hint for combinations the validator will reject; empty when the projection is consistent.</summary>
    public string CarrierValidationHint
    {
        get
        {
            if (_carrierState is not { } state)
            {
                return string.Empty;
            }

            if (state.FastTcpRawConfigured && state.Profile != QuicStreamProfile.StreamCore)
            {
                return Text["settings.carrier.hint.rawProfile"];
            }

            if (!state.FastTcpRawConfigured && state.HasFastTcpFallbackField)
            {
                return Text["settings.carrier.hint.strayFastTcpFallback"];
            }

            if (state.Profile == QuicStreamProfile.StreamCore)
            {
                if (state.FastTcpRawConfigured && state.FastTcpFallback == true && !state.TcpFallbackEnabled)
                {
                    return Text["settings.carrier.hint.threeTierFallback"];
                }

                if (state.FastTcpRawConfigured && state.FastTcpFallback is null && state.TcpFallback != false)
                {
                    return Text["settings.carrier.hint.rawOnlyFallback"];
                }
            }
            else if (state.TlsBackend != QuicStreamTlsBackend.Auto)
            {
                return Text["settings.carrier.hint.tlsBackendProfile"];
            }

            if (state.TlsTcpFlowWindowBytes != ConfigDefaults.TlsTcpFlowWindowBytes
                && state.Profile == QuicStreamProfile.StreamCore && !state.TcpFallbackEnabled)
            {
                return Text["settings.carrier.hint.windowProfile"];
            }

            return string.Empty;
        }
    }

    /// <summary>Whether a live carrier combination hint is visible.</summary>
    public bool HasCarrierValidationHint => CarrierValidationHint.Length > 0;

    /// <summary>Localized options for the carrier profile selector.</summary>
    public IReadOnlyList<CarrierOption> CarrierProfileOptions => _carrierProfileOptions;

    /// <summary>Localized options for the StreamCore TLS backend selector.</summary>
    public IReadOnlyList<CarrierOption> CarrierTlsBackendOptions => _carrierTlsBackendOptions;


    /// <summary>Localized options for the tcpFallback selector.</summary>
    public IReadOnlyList<CarrierOption> CarrierTcpFallbackOptions => _carrierTcpFallbackOptions;

    /// <summary>Localized options for the FastTCP mode selector.</summary>
    public IReadOnlyList<CarrierOption> CarrierFastTcpModeOptions => _carrierFastTcpModeOptions;

    /// <summary>Localized options for the raw FastTCP protocol profile selector.</summary>
    public IReadOnlyList<CarrierOption> CarrierRawProtocolOptions => _carrierRawProtocolOptions;

    /// <summary>Currently selected carrier profile option.</summary>
    public CarrierOption? SelectedCarrierProfile
    {
        get => FindOption(_carrierProfileOptions, _carrierState is { } s ? ProfileKey(s.Profile) : null);
        set
        {
            if (_carrierState is not { } state || value is null || ProfileKey(state.Profile) == value.Key)
                return;
            ChangeProfile(value.Key);
        }
    }

    /// <summary>Currently selected TLS backend option.</summary>
    public CarrierOption? SelectedCarrierTlsBackend
    {
        get => FindOption(_carrierTlsBackendOptions, _carrierState is { } s ? TlsBackendKey(s.TlsBackend) : null);
        set
        {
            if (_carrierState is not { } state || value is null || TlsBackendKey(state.TlsBackend) == value.Key)
                return;
            ChangeTlsBackend(value.Key);
        }
    }

    /// <summary>Currently selected tcpFallback option.</summary>
    public CarrierOption? SelectedCarrierTcpFallback
    {
        get => FindOption(_carrierTcpFallbackOptions, _carrierState is { } s ? TcpFallbackKey(s.TcpFallback) : null);
        set
        {
            if (_carrierState is not { } state || value is null || TcpFallbackKey(state.TcpFallback) == value.Key)
                return;
            ChangeTcpFallback(value.Key);
        }
    }

    /// <summary>Currently selected FastTCP raw mode option; null for absent or inconsistent raw blocks.</summary>
    public CarrierOption? SelectedCarrierFastTcpMode
    {
        get => FindOption(_carrierFastTcpModeOptions, _carrierState is { } s ? FastTcpModeKey(s.FastTcpMode) : null);
        set
        {
            if (_carrierState is not { } state || value is null || FastTcpModeKey(state.FastTcpMode) == value.Key)
                return;
            ChangeFastTcpMode(value.Key);
        }
    }

    /// <summary>Currently selected raw FastTCP protocol profile option.</summary>
    public CarrierOption? SelectedCarrierRawProtocol
    {
        get => FindOption(_carrierRawProtocolOptions, _carrierState is { } s ? ProtocolKey(s.ProtocolProfile) : null);
        set
        {
            if (_carrierState is not { } state || value is null || ProtocolKey(state.ProtocolProfile) == value.Key)
                return;
            ApplyCarrierEdit(quic =>
            {
                if (quic["fastTcpRaw"] is JsonObject raw)
                    raw["protocolProfile"] = value.Key;
            });
        }
    }

    /// <summary>Whether the TLS backend selector accepts edits for the current profile.</summary>
    public bool IsCarrierTlsBackendEnabled => _carrierState is { Profile: QuicStreamProfile.StreamCore };

    /// <summary>Whether the tcpFallback selector accepts edits for the current profile.</summary>
    public bool IsCarrierTcpFallbackEnabled => _carrierState is { Profile: QuicStreamProfile.StreamCore };

    /// <summary>Whether the TLS-TCP flow window applies to the current profile and fallback selection.</summary>
    public bool IsCarrierWindowEnabled => _carrierState is { } state
        && (state.Profile == QuicStreamProfile.TlsTcp || state.TcpFallbackEnabled);

    /// <summary>Whether the FastTCP mode selector accepts edits (raw block present on streamCore).</summary>
    public bool IsCarrierFastTcpModeEnabled => _carrierState is
        { FastTcpRawConfigured: true, Profile: QuicStreamProfile.StreamCore };

    /// <summary>Whether the document currently includes a fastTcpRaw block. Toggling creates or removes it only on explicit user action.</summary>
    public bool IsFastTcpRawConfigured
    {
        get => _carrierState?.FastTcpRawConfigured ?? false;
        set
        {
            if (_carrierState is not { } state || state.FastTcpRawConfigured == value)
                return;
            if (value)
            {
                ApplyCarrierEdit(quic =>
                {
                    if (quic["fastTcpRaw"] is not JsonObject)
                        quic["fastTcpRaw"] = new JsonObject();
                    quic["tcpFallback"] = false;
                    quic.Remove("fastTcpFallback");
                });
            }
            else
            {
                ApplyCarrierEdit(quic =>
                {
                    quic.Remove("fastTcpRaw");
                    quic.Remove("fastTcpFallback");
                });
            }
        }
    }

    /// <summary>Editable tcpFlow window text; invalid text leaves the document unchanged.</summary>
    public string CarrierWindowText
    {
        get => (_carrierState?.TlsTcpFlowWindowBytes ?? ConfigDefaults.TlsTcpFlowWindowBytes)
            .ToString(CultureInfo.InvariantCulture);
        set
        {
            if (_carrierState is not { } state || !IsCarrierWindowEnabled)
                return;
            if (!int.TryParse((value ?? string.Empty).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
                || parsed == state.TlsTcpFlowWindowBytes)
                return;
            ApplyCarrierEdit(quic =>
            {
                if (parsed == ConfigDefaults.TlsTcpFlowWindowBytes)
                    quic.Remove("tlsTcpFlowWindowBytes");
                else
                    quic["tlsTcpFlowWindowBytes"] = parsed;
            });
        }
    }

    /// <summary>Cover base URI for the raw FastTCP bootstrap.</summary>
    public string CarrierCoverBaseUri
    {
        get => RawText(static s => s.CoverBaseUri);
        set => SetRawRequiredString("coverBaseUri", value, static s => s.CoverBaseUri);
    }

    /// <summary>Local IP address literal for raw FastTCP packets.</summary>
    public string CarrierLocalAddress
    {
        get => RawText(static s => s.LocalAddress);
        set => SetRawRequiredString("localAddress", value, static s => s.LocalAddress);
    }

    /// <summary>Server IP address literal for raw FastTCP packets.</summary>
    public string CarrierServerAddress
    {
        get => RawText(static s => s.ServerAddress);
        set => SetRawRequiredString("serverAddress", value, static s => s.ServerAddress);
    }

    /// <summary>Optional raw FastTCP destination port; required for three-tier fallback.</summary>
    public string CarrierServerPort
    {
        get => RawText(static s => s.ServerPort);
        set => SetRawInt("serverPort", value, static s => s.ServerPort);
    }

    /// <summary>Environment variable name holding the admission key; the key value is never shown or edited.</summary>
    public string CarrierAdmissionKeyEnv
    {
        get => RawText(static s => s.AdmissionKeyEnv);
        set => SetRawRequiredString("admissionKeyEnv", value, static s => s.AdmissionKeyEnv);
    }

    /// <summary>Absolute bootstrap route on the cover front door.</summary>
    public string CarrierBootstrapPath
    {
        get => RawText(static s => s.BootstrapPath);
        set => SetRawRequiredString("bootstrapPath", value, static s => s.BootstrapPath);
    }

    /// <summary>Linux TUN interface name used by raw FastTCP.</summary>
    public string CarrierLinuxTunInterface
    {
        get => RawText(static s => s.LinuxTunInterface);
        set => SetRawOptionalString("linuxTunInterface", value, static s => s.LinuxTunInterface);
    }

    /// <summary>Optional WinDivert DLL path or directory; Windows otherwise uses the bundled supply.</summary>
    public string CarrierWinDivertDllPath
    {
        get => RawText(static s => s.WinDivertDllPath);
        set => SetRawOptionalString("winDivertDllPath", value, static s => s.WinDivertDllPath);
    }

    /// <summary>Explicit WinDivert network-layer filter.</summary>
    public string CarrierWinDivertFilter
    {
        get => RawText(static s => s.WinDivertFilter);
        set => SetRawOptionalString("winDivertFilter", value, static s => s.WinDivertFilter);
    }

    /// <summary>Whether official WinDivert supply validation is enabled; defaults on.</summary>
    public bool CarrierValidateSupply
    {
        get => _carrierState?.ValidateOfficialWinDivertSupply ?? true;
        set => SetRawBool("validateOfficialWinDivertSupply", value, static s => s.ValidateOfficialWinDivertSupply);
    }

    /// <summary>WinDivert receive queue capacity (1..65536, default 1024).</summary>
    public string CarrierQueueCapacity
    {
        get => RawText(static s => s.WinDivertQueueCapacity);
        set => SetRawInt("winDivertQueueCapacity", value, static s => s.WinDivertQueueCapacity);
    }

    /// <summary>Native provider receive batch size (1..4096, default 32).</summary>
    public string CarrierReceiveBatchSize
    {
        get => RawText(static s => s.ReceiveBatchSize);
        set => SetRawInt("receiveBatchSize", value, static s => s.ReceiveBatchSize);
    }

    /// <summary>Native provider poll interval in milliseconds (1..60000, default 50).</summary>
    public string CarrierPollMilliseconds
    {
        get => RawText(static s => s.PollMilliseconds);
        set => SetRawInt("pollMilliseconds", value, static s => s.PollMilliseconds);
    }

    /// <summary>Path MTU for raw FastTCP (576..65535, default 1500).</summary>
    public string CarrierMtuBytes
    {
        get => RawText(static s => s.MtuBytes);
        set => SetRawInt("mtuBytes", value, static s => s.MtuBytes);
    }

    /// <summary>Whether raw FastTCP offers TCP timestamps; defaults off.</summary>
    public bool CarrierEnableTcpTimestamps
    {
        get => _carrierState?.EnableTcpTimestamps ?? false;
        set => SetRawBool("enableTcpTimestamps", value, static s => s.EnableTcpTimestamps);
    }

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

    /// <summary>Heading of the TUN capture card.</summary>
    public string TunTitle => Text["settings.tun.title"];

    /// <summary>Explains that structured edits change only tun inside the editor document.</summary>
    public string TunNote => Text["settings.tun.note"];

    /// <summary>Explains full versus split capture and that system DNS takeover cannot be combined with TUN.</summary>
    public string TunBoundary => Text["settings.tun.boundary"];

    /// <summary>Label for the TUN mode selector.</summary>
    public string TunModeLabel => Text["settings.tun.mode.label"];

    /// <summary>Help text for the TUN mode selector.</summary>
    public string TunModeHelp => Text["settings.tun.mode.help"];

    /// <summary>Label for the IPv6 capture switch.</summary>
    public string TunIncludeIpv6Label => Text["settings.tun.ipv6.label"];

    /// <summary>Help text for the IPv6 capture switch.</summary>
    public string TunIncludeIpv6Help => Text["settings.tun.ipv6.help"];

    /// <summary>Enabled text of the IPv6 capture switch.</summary>
    public string TunOnText => Text["common.enabled"];

    /// <summary>Disabled text of the IPv6 capture switch.</summary>
    public string TunOffText => Text["common.disabled"];

    /// <summary>Label for the split-route text box.</summary>
    public string TunRoutesLabel => Text["settings.tun.routes.label"];

    /// <summary>Help text for the split-route text box.</summary>
    public string TunRoutesHelp => Text["settings.tun.routes.help"];

    /// <summary>Label of the apply-routes button.</summary>
    public string TunApplyRoutesText => Text["settings.tun.routes.apply"];

    /// <summary>Heading of the live TUN status block.</summary>
    public string TunStatusTitle => Text["settings.tun.status.title"];

    /// <summary>Whether the document can be projected into the structured TUN editor.</summary>
    public bool HasTunEditor => _tunState is not null;

    /// <summary>Whether the unavailable-editor notice is shown.</summary>
    public bool ShowTunEditorUnavailable => !HasTunEditor;

    /// <summary>Explains why the structured TUN editor is unavailable.</summary>
    public string TunEditorUnavailableText => _tunError switch
    {
        TunDocumentError.Empty => Text["settings.tun.unavailable.empty"],
        TunDocumentError.InvalidJson => Text["settings.tun.unavailable.json"],
        _ => Text["settings.tun.unavailable.shape"],
    };

    /// <summary>Localized TUN mode choices.</summary>
    public IReadOnlyList<CarrierOption> TunModeOptions => _tunModeOptions;

    /// <summary>Currently selected TUN mode option.</summary>
    public CarrierOption? SelectedTunMode
    {
        get => FindOption(_tunModeOptions, _tunState is { } state ? TunModeKey(state.Mode) : null);
        set
        {
            if (_tunState is not { } state || value is null || TunModeKey(state.Mode) == value.Key)
            {
                return;
            }
            ChangeTunMode(value.Key);
        }
    }

    /// <summary>Whether the IPv6 switch applies for the current TUN mode.</summary>
    public bool IsTunIncludeIpv6Enabled => _tunState is { Mode: TunMode.Split or TunMode.Full };

    /// <summary>Whether the split routes text box applies for the current TUN mode.</summary>
    public bool IsTunRoutesEnabled => _tunState is { Mode: TunMode.Split };

    /// <summary>Whether IPv6 capture is enabled in the edited tun section.</summary>
    public bool TunIncludeIpv6
    {
        get => _tunState?.IncludeIpv6 ?? false;
        set
        {
            if (_tunState is not { } state || state.Mode == TunMode.Disabled || state.IncludeIpv6 == value)
            {
                return;
            }
            ApplyTunEdit(tun =>
            {
                tun["mode"] = TunModeKey(state.Mode);
                if (value)
                {
                    tun["includeIpv6"] = true;
                }
                else
                {
                    tun.Remove("includeIpv6");
                }
            });
        }
    }

    /// <summary>Editable split route draft, one CIDR prefix per line or comma-separated; applied with the apply command.</summary>
    public string TunRoutesText
    {
        get => _tunRoutesText;
        set
        {
            if (SetProperty(ref _tunRoutesText, value ?? string.Empty))
            {
                ApplyTunRoutesCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>Writes the draft routes into the tun section as the split route list.</summary>
    public void ApplyTunRoutes()
    {
        if (_tunState is not { Mode: TunMode.Split })
        {
            return;
        }
        ApplyTunEdit(tun =>
        {
            tun["mode"] = "split";
            JsonArray routes = [];
            foreach (string route in ParseTunRoutes(_tunRoutesText))
            {
                routes.Add(route);
            }
            tun["routes"] = routes;
        });
        ApplyTunRoutesCommand.RaiseCanExecuteChanged();
    }

    /// <summary>Live TUN status from the shared runtime, or a description of the next connection's behavior.</summary>
    public string TunStatusText
    {
        get
        {
            if (_runtime is null)
            {
                return Text["settings.tun.status.noRuntime"];
            }
            DesktopRuntimeSnapshot snapshot = _runtime.Snapshot;
            DesktopRuntimeTun? tun = snapshot.Tun;
            if (tun is null)
            {
                if (snapshot.State == DesktopRuntimeState.Connected)
                {
                    return Text["settings.tun.status.notEnabled"];
                }
                return snapshot.Configuration is { TunMode: not TunMode.Disabled }
                    ? Text["settings.tun.status.configured"]
                    : Text["settings.tun.status.notConnected"];
            }
            if (!tun.Enabled)
            {
                return Text["settings.tun.status.notEnabled"];
            }
            if (tun.Active)
            {
                return tun.InterfaceName is { Length: > 0 } name
                    ? Text.Format("settings.tun.status.runningOn", tun.Mode == "full" ? Text["enum.tun.full"] : Text["enum.tun.split"], name)
                    : Text["settings.tun.status.running"];
            }
            return Text["settings.tun.status.notRunning"];
        }
    }

    /// <summary>Current or configured TUN mode, address families and the three carried protocols.</summary>
    public string TunStatusModeText
    {
        get
        {
            DesktopRuntimeTun? live = _runtime?.Snapshot.Tun is { Enabled: true } value ? value : null;
            DesktopRuntimeConfigSummary? configured = _runtime?.Snapshot.Configuration;
            TunMode mode = live is not null
                ? live.Mode == "full" ? TunMode.Full : TunMode.Split
                : _tunState?.Mode ?? configured?.TunMode ?? TunMode.Disabled;
            if (mode == TunMode.Disabled)
            {
                return Text.Format("settings.tun.status.modeDisabled", EnumText.ForTunMode(Text, TunMode.Disabled));
            }
            bool ipv6 = live?.IncludeIpv6 ?? _tunState?.IncludeIpv6 ?? configured?.TunIncludeIpv6 ?? false;
            string families = ipv6 ? "IPv4 + IPv6" : "IPv4";
            return Text.Format("settings.tun.status.mode", EnumText.ForTunMode(Text, mode), families, "TCP + UDP + ICMP");
        }
    }

    /// <summary>Runtime-reported MTU, LAN bypass and route plan, or the loaded configuration plan when not connected.</summary>
    public string TunLivePlanText
    {
        get
        {
            if (_runtime?.Snapshot.Tun is { Enabled: true } tun)
            {
                string bypass = tun.BypassLan ? Text["common.enabled"] : Text["common.disabled"];
                string routes = tun.CaptureRoutes.Count == 0
                    ? Text["settings.tun.status.routesDefault"]
                    : string.Join(", ", tun.CaptureRoutes);
                string bypassRoutes = tun.BypassRoutes.Count == 0
                    ? Text["settings.tun.status.bypassRoutesNone"]
                    : Text.Format("settings.tun.status.bypassRoutes", tun.BypassRoutes.Count);
                return Text.Format("settings.tun.status.planLive", tun.Mtu, bypass, routes, bypassRoutes);
            }
            if (_runtime?.Snapshot.Configuration is { TunMode: not TunMode.Disabled } configuration)
            {
                string bypass = configuration.TunBypassLan ? Text["common.enabled"] : Text["common.disabled"];
                string routes = configuration.TunRoutes.Count == 0
                    ? Text["settings.tun.status.routesDefault"]
                    : string.Join(", ", configuration.TunRoutes);
                return Text.Format("settings.tun.status.planConfigured", configuration.TunMtu, bypass, routes);
            }
            return string.Empty;
        }
    }

    /// <summary>Whether a runtime or loaded-configuration TUN plan line is available.</summary>
    public bool HasTunLivePlan => TunLivePlanText.Length > 0;

    /// <summary>Runtime-reported TUN error or stop reason, localized when a catalog entry exists; empty when none is reported.</summary>
    public string TunRuntimeDetailText
    {
        get
        {
            if (_runtime?.Snapshot.Tun is not { Enabled: true } tun || string.IsNullOrWhiteSpace(tun.Message))
            {
                return string.Empty;
            }
            return tun.ErrorCode is { Length: > 0 } code && AppLocalizerCatalog.Texts.ContainsKey(code)
                ? Text[code]
                : tun.Message;
        }
    }

    /// <summary>Whether a runtime-reported TUN detail is visible.</summary>
    public bool HasTunRuntimeDetail => TunRuntimeDetailText.Length > 0;

    /// <summary>Whether the runtime currently reports TUN as active.</summary>
    public bool IsTunRuntimeActive => _runtime?.Snapshot.Tun is { Active: true };

    /// <summary>Label for the LAN/private-range bypass switch.</summary>
    public string TunBypassLanLabel => Text["settings.tun.bypassLan.label"];

    /// <summary>Help text for the LAN bypass switch, including the ranges it excludes.</summary>
    public string TunBypassLanHelp => Text["settings.tun.bypassLan.help"];

    /// <summary>Whether the LAN bypass switch applies for the current TUN mode.</summary>
    public bool IsTunBypassLanEnabled => _tunState is { Mode: TunMode.Split or TunMode.Full };

    /// <summary>Whether private/LAN destinations bypass TUN capture; defaults to true when omitted.</summary>
    public bool TunBypassLan
    {
        get => _tunState?.BypassLan ?? TunFeatureContract.DefaultBypassLan;
        set
        {
            if (_tunState is not { } state || state.Mode == TunMode.Disabled || state.BypassLan == value)
            {
                return;
            }
            ApplyTunEdit(tun => tun[TunFeatureContract.BypassLanField] = value);
        }
    }

    /// <summary>Label for the TUN interface MTU field.</summary>
    public string TunMtuLabel => Text["settings.tun.mtu.label"];

    /// <summary>Help text for the TUN interface MTU field.</summary>
    public string TunMtuHelp => Text["settings.tun.mtu.help"];

    /// <summary>Whether the MTU field applies for the current TUN mode.</summary>
    public bool IsTunMtuEnabled => _tunState is { Mode: TunMode.Split or TunMode.Full };

    /// <summary>Interface MTU shown by the numeric field; out-of-range values are rejected before they reach the document.</summary>
    public decimal? TunMtuValue
    {
        get => _tunState?.Mtu ?? TunFeatureContract.DefaultMtu;
        set
        {
            if (_tunState is not { } state || state.Mode == TunMode.Disabled || value is null)
            {
                OnPropertyChanged(nameof(TunMtuValue));
                return;
            }
            int mtu = (int)decimal.Round(value.Value, MidpointRounding.AwayFromZero);
            if (!TunFeatureContract.IsValidMtu(mtu) || mtu == state.Mtu)
            {
                OnPropertyChanged(nameof(TunMtuValue));
                return;
            }
            ApplyTunEdit(tun => tun[TunFeatureContract.MtuField] = mtu);
        }
    }

    /// <summary>Capture route summary for the next connection from the edited document.</summary>
    public string TunRouteSummaryText
    {
        get
        {
            if (_tunState is not { } state || state.Mode == TunMode.Disabled)
            {
                return Text["settings.tun.routes.summary.disabled"];
            }
            if (state.Mode == TunMode.Full)
            {
                string routes = state.IncludeIpv6 ? "0.0.0.0/0, ::/0" : "0.0.0.0/0";
                return Text.Format("settings.tun.routes.summary.full", routes);
            }
            return state.Routes.Count == 0
                ? Text["settings.tun.routes.summary.splitEmpty"]
                : Text.Format("settings.tun.routes.summary.split", string.Join(", ", state.Routes));
        }
    }

    /// <summary>Whether the next connection keeps LAN/private destinations out of TUN capture.</summary>
    public bool IsTunBypassEffective => (_tunState?.Mode ?? TunMode.Disabled) is TunMode.Split or TunMode.Full
        && (_tunState?.BypassLan ?? TunFeatureContract.DefaultBypassLan);

    /// <summary>Plain-language LAN bypass summary for the capture plan preview.</summary>
    public string TunBypassSummaryText
    {
        get
        {
            if (_tunState is not { } state || state.Mode == TunMode.Disabled)
            {
                return Text["settings.tun.bypass.summary.disabled"];
            }
            return state.BypassLan
                ? Text["settings.tun.bypass.summary.on"]
                : Text["settings.tun.bypass.summary.off"];
        }
    }

    /// <summary>Platform privilege and device requirements for TUN capture.</summary>
    public string TunPlatformHint => Text["settings.tun.platform.hint"];

    /// <summary>Heading of the TUN capture plan preview.</summary>
    public string TunPlanTitle => Text["settings.tun.plan.title"];

    /// <summary>Heading of the DNS resolver card.</summary>
    public string DnsTitle => Text["settings.dns.title"];

    /// <summary>Explains that structured DNS edits change only dns inside the editor document.</summary>
    public string DnsNote => Text["settings.dns.note"];

    /// <summary>Boundary text covering system/custom DNS, Fake-IP, TUN interaction and fail-closed validation.</summary>
    public string DnsBoundary => Text["settings.dns.boundary"];

    /// <summary>Whether the document can be projected into the structured DNS editor.</summary>
    public bool HasDnsEditor => _dnsState is not null;

    /// <summary>Whether the DNS editor-unavailable notice is shown.</summary>
    public bool ShowDnsEditorUnavailable => !HasDnsEditor;

    /// <summary>Explains why the structured DNS editor is unavailable.</summary>
    public string DnsEditorUnavailableText => _dnsError switch
    {
        DnsDocumentError.Empty => Text["settings.dns.unavailable.empty"],
        DnsDocumentError.InvalidJson => Text["settings.dns.unavailable.json"],
        _ => Text["settings.dns.unavailable.shape"],
    };

    /// <summary>Label for the DNS mode selector.</summary>
    public string DnsModeLabel => Text["settings.dns.mode.label"];

    /// <summary>Help text for the DNS mode selector.</summary>
    public string DnsModeHelp => Text["settings.dns.mode.help"];

    /// <summary>Localized DNS mode choices.</summary>
    public IReadOnlyList<CarrierOption> DnsModeOptions => _dnsModeOptions;

    /// <summary>Currently selected DNS mode option.</summary>
    public CarrierOption? SelectedDnsMode
    {
        get => FindOption(_dnsModeOptions, _dnsState is { } state ? DnsModeKey(state.Mode) : null);
        set
        {
            if (_dnsState is not { } state || value is null || DnsModeKey(state.Mode) == value.Key)
            {
                return;
            }
            ChangeDnsMode(value.Key);
        }
    }

    /// <summary>Whether custom DNS pools, default pool and Fake-IP settings apply.</summary>
    public bool IsDnsCustomMode => _dnsState is { Mode: DnsMode.Custom };

    /// <summary>Label for the default DNS pool selector.</summary>
    public string DnsDefaultPoolLabel => Text["settings.dns.defaultPool.label"];

    /// <summary>Help text for the default DNS pool selector.</summary>
    public string DnsDefaultPoolHelp => Text["settings.dns.defaultPool.help"];

    /// <summary>Default-pool choices; the first entry clears the selection.</summary>
    public IReadOnlyList<CarrierOption> DnsDefaultPoolOptions => _dnsDefaultPoolOptions;

    /// <summary>Currently selected default DNS pool, or the unset entry.</summary>
    public CarrierOption? SelectedDnsDefaultPool
    {
        get => _dnsDefaultPoolOptions.FirstOrDefault(option => option.Key == (_dnsState?.DefaultPool ?? string.Empty));
        set
        {
            if (_dnsState is not { Mode: DnsMode.Custom } state || value is null
                || string.Equals(state.DefaultPool ?? string.Empty, value.Key, StringComparison.Ordinal))
            {
                return;
            }
            ApplyDnsEdit(dns =>
            {
                if (value.Key.Length == 0)
                {
                    dns.Remove("defaultPool");
                }
                else
                {
                    dns["defaultPool"] = value.Key;
                }
            });
        }
    }

    /// <summary>Heading for configured DNS pools.</summary>
    public string DnsPoolsTitle => Text["settings.dns.pools.title"];

    /// <summary>Whether the document contains any DNS pools.</summary>
    public bool HasDnsPools => _dnsState is { Pools.Count: > 0 };

    /// <summary>Whether custom mode has no pool yet.</summary>
    public bool ShowDnsPoolsEmpty => _dnsState is { Mode: DnsMode.Custom, Pools.Count: 0 };

    /// <summary>Actionable guidance when custom mode has no pool.</summary>
    public string DnsPoolsEmptyText => Text["settings.dns.pools.empty"];

    /// <summary>Whether custom mode is still missing a valid default pool reference.</summary>
    public bool ShowDnsDefaultPoolMissing => _dnsState is { Mode: DnsMode.Custom } state
        && (state.Pools.Count == 0 || string.IsNullOrEmpty(state.DefaultPool)
            || !state.Pools.Any(pool => string.Equals(pool.Id, state.DefaultPool, StringComparison.Ordinal)));

    /// <summary>Actionable guidance for the missing default pool.</summary>
    public string DnsDefaultPoolMissingText => Text["settings.dns.defaultPool.missing"];

    /// <summary>Rows describing each DNS pool and its upstreams.</summary>
    public IReadOnlyList<DnsPoolRowViewModel> DnsPools => _dnsState is { } state
        ? state.Pools.Select(pool => new DnsPoolRowViewModel(
            pool.Id,
            FormatDnsUpstreams(pool.Upstreams),
            string.Equals(pool.Id, state.DefaultPool, StringComparison.Ordinal) ? Text["settings.dns.pool.default"] : string.Empty)).ToArray()
        : Array.Empty<DnsPoolRowViewModel>();

    /// <summary>Label for the Fake-IP switch.</summary>
    public string DnsFakeIpLabel => Text["settings.dns.fakeIp.label"];

    /// <summary>Help text for the Fake-IP switch.</summary>
    public string DnsFakeIpHelp => Text["settings.dns.fakeIp.help"];

    /// <summary>Whether Fake-IP applies in the current DNS mode.</summary>
    public bool IsDnsFakeIpEditable => _dnsState is { Mode: DnsMode.Custom };

    /// <summary>Whether Fake-IP synthesis is enabled in the edited dns section.</summary>
    public bool DnsFakeIpEnabled
    {
        get => _dnsState is { Mode: DnsMode.Custom, FakeIpEnabled: true };
        set
        {
            if (_dnsState is not { Mode: DnsMode.Custom } state || state.FakeIpEnabled == value)
            {
                return;
            }
            ApplyDnsEdit(dns =>
            {
                JsonObject fakeIp = dns["fakeIp"] as JsonObject ?? new JsonObject();
                fakeIp["enabled"] = value;
                if (value)
                {
                    if (fakeIp["prefixes"] is not JsonArray)
                    {
                        fakeIp["prefixes"] = new JsonArray();
                    }
                }
                else
                {
                    fakeIp.Remove("prefixes");
                }
                dns["fakeIp"] = fakeIp;
            });
        }
    }

    /// <summary>Help text for the Fake-IP prefixes field.</summary>
    public string DnsFakeIpPrefixesLabel => Text["settings.dns.fakeIp.prefixes.label"];

    /// <summary>Help text for the Fake-IP prefixes field.</summary>
    public string DnsFakeIpPrefixesHelp => Text["settings.dns.fakeIp.prefixes.help"];

    /// <summary>Label for the apply-prefixes action.</summary>
    public string DnsApplyFakeIpPrefixesText => Text["settings.dns.fakeIp.prefixes.apply"];

    /// <summary>Whether the Fake-IP prefix draft can be applied.</summary>
    public bool IsDnsFakeIpPrefixesEnabled => _dnsState is { Mode: DnsMode.Custom, FakeIpEnabled: true };

    /// <summary>Editable Fake-IP prefix draft, one CIDR prefix per line or comma-separated.</summary>
    public string DnsFakeIpPrefixesText
    {
        get => _dnsFakeIpPrefixesText;
        set
        {
            if (SetProperty(ref _dnsFakeIpPrefixesText, value ?? string.Empty))
            {
                ApplyDnsFakeIpPrefixesCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>Whether Fake-IP is enabled without any configured prefix.</summary>
    public bool ShowDnsFakeIpPrefixesError => _dnsState is { Mode: DnsMode.Custom, FakeIpEnabled: true, FakeIpPrefixes.Count: 0 };

    /// <summary>Actionable guidance when Fake-IP has no prefix.</summary>
    public string DnsFakeIpPrefixesErrorText => Text["settings.dns.fakeIp.prefixes.required"];

    /// <summary>Compact summary of the configured DNS plan for the next connection.</summary>
    public string DnsPlanSummaryText
    {
        get
        {
            if (_dnsState is not { } state)
            {
                return string.Empty;
            }
            string mode = EnumText.ForDnsMode(Text, state.Mode);
            if (state.Mode == DnsMode.System)
            {
                return Text.Format("settings.dns.plan.system", mode);
            }
            string pool = string.IsNullOrEmpty(state.DefaultPool) ? Text["common.notSet"] : state.DefaultPool;
            string fakeIp = state.FakeIpEnabled
                ? Text.Format("settings.dns.plan.fakeIpOn", state.FakeIpPrefixes.Count == 0 ? "—" : string.Join(", ", state.FakeIpPrefixes))
                : Text["settings.dns.plan.fakeIpOff"];
            return Text.Format("settings.dns.plan.custom", mode, pool, state.Pools.Count, fakeIp);
        }
    }

    /// <summary>Heading of the DNS status and anti-leak block.</summary>
    public string DnsStatusTitle => Text["settings.dns.status.title"];

    /// <summary>Runtime or configured DNS status line.</summary>
    public string DnsStatusText
    {
        get
        {
            if (_runtime is null)
            {
                return Text["settings.dns.status.noRuntime"];
            }
            DesktopRuntimeSnapshot snapshot = _runtime.Snapshot;
            if (snapshot.State == DesktopRuntimeState.Connected)
            {
                string mode = snapshot.Configuration?.UsesCustomDns == true
                    ? Text["enum.dns.custom"]
                    : Text["enum.dns.system"];
                return Text.Format("settings.dns.status.connected", mode);
            }
            if (snapshot.HasConfiguration)
            {
                return snapshot.Configuration is { UsesCustomDns: true }
                    ? Text["settings.dns.status.configuredCustom"]
                    : Text["settings.dns.status.configuredSystem"];
            }
            return DnsPlanSummaryText;
        }
    }

    /// <summary>System DNS takeover status for this connection.</summary>
    public string DnsTakeoverStatusText
    {
        get
        {
            if (_runtime?.Snapshot.SystemDns is { Enabled: true } status)
            {
                return status.Active
                    ? Text.Format("settings.dns.takeover.active", status.Target ?? "—")
                    : Text["settings.dns.takeover.failed"];
            }
            return _systemDnsEnabled
                ? Text["settings.dns.takeover.pending"]
                : Text["settings.dns.takeover.off"];
        }
    }

    /// <summary>Runtime-provided takeover explanation or warning; empty when none is available.</summary>
    public string DnsTakeoverDetailText => _runtime?.SystemDnsDetailText ?? string.Empty;

    /// <summary>Whether a runtime takeover detail is visible.</summary>
    public bool HasDnsTakeoverDetail => DnsTakeoverDetailText.Length > 0;

    /// <summary>Plain-language DNS leak posture for the current document and takeover switch.</summary>
    public string DnsPostureText
    {
        get
        {
            bool custom = _dnsState?.Mode == DnsMode.Custom;
            if (!custom)
            {
                return _systemDnsEnabled
                    ? Text["settings.dns.posture.systemTakeoverInvalid"]
                    : Text["settings.dns.posture.systemNoTakeover"];
            }
            return _systemDnsEnabled
                ? Text["settings.dns.posture.customTakeover"]
                : Text["settings.dns.posture.customNoTakeover"];
        }
    }

    /// <summary>Whether the DNS posture is protected (system takeover with custom DNS).</summary>
    public bool IsDnsPostureProtected => _dnsState?.Mode == DnsMode.Custom && _systemDnsEnabled;

    /// <summary>Whether the DNS posture needs attention.</summary>
    public bool IsDnsPostureWarning => !IsDnsPostureProtected;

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

    /// <summary>Label for the optional system DNS takeover switch.</summary>
    public string SystemDnsLabel => Text["settings.options.systemDns.label"];

    /// <summary>Help text explaining that system DNS takeover is off by default and changes OS DNS settings.</summary>
    public string SystemDnsHelp => Text["settings.options.systemDns.help"];

    /// <summary>On-state text for the system DNS switch.</summary>
    public string SystemDnsOnText => Text["common.enabled"];

    /// <summary>Off-state text for the system DNS switch.</summary>
    public string SystemDnsOffText => Text["common.disabled"];

    /// <summary>Whether to request system DNS takeover when the next connection starts. Off by default.</summary>
    public bool SystemDnsEnabled
    {
        get => _systemDnsEnabled;
        set
        {
            if (!SetProperty(ref _systemDnsEnabled, value)) return;
            OnAllPropertiesChanged();
            LoadIntoRuntimeCommand.RaiseCanExecuteChanged();
        }
    }

    /// <summary>Label for the system DNS state directory.</summary>
    public string SystemDnsStateDirectoryLabel => Text["settings.options.systemDns.stateDir.label"];

    /// <summary>Help text for the system DNS state directory.</summary>
    public string SystemDnsStateDirectoryHelp => Text["settings.options.systemDns.stateDir.help"];

    /// <summary>Optional directory for the system DNS lock and recovery journal; blank uses the application-data default.</summary>
    public string SystemDnsStateDirectory
    {
        get => _systemDnsStateDirectory;
        set => SetOptionPath(ref _systemDnsStateDirectory, value, nameof(SystemDnsStateDirectory));
    }

    /// <summary>Label for the optional Windows network-interface name.</summary>
    public string SystemDnsInterfaceLabel => Text["settings.options.systemDns.interface.label"];

    /// <summary>Help text for the Windows network-interface name.</summary>
    public string SystemDnsInterfaceHelp => Text["settings.options.systemDns.interface.help"];

    /// <summary>Optional Windows interface name; blank selects the active default-route interface.</summary>
    public string SystemDnsInterface
    {
        get => _systemDnsInterface;
        set => SetOptionText(ref _systemDnsInterface, value, nameof(SystemDnsInterface));
    }

    /// <summary>Label for the required macOS network-service name.</summary>
    public string SystemDnsServiceLabel => Text["settings.options.systemDns.service.label"];

    /// <summary>Help text for the macOS network-service name.</summary>
    public string SystemDnsServiceHelp => Text["settings.options.systemDns.service.help"];

    /// <summary>macOS enabled network-service name; required for system DNS takeover on macOS.</summary>
    public string SystemDnsService
    {
        get => _systemDnsService;
        set => SetOptionText(ref _systemDnsService, value, nameof(SystemDnsService));
    }

    /// <summary>Label for the optional TUN interface name.</summary>
    public string TunInterfaceLabel => Text["settings.options.tun.interface.label"];

    /// <summary>Help text for the optional TUN interface name.</summary>
    public string TunInterfaceHelp => Text["settings.options.tun.interface.help"];

    /// <summary>Optional TUN interface name; blank selects the platform default (Lingran on Windows).</summary>
    public string TunInterface
    {
        get => _tunInterface;
        set => SetOptionText(ref _tunInterface, value, nameof(TunInterface));
    }

    /// <summary>Label for the TUN route journal directory.</summary>
    public string TunStateDirectoryLabel => Text["settings.options.tun.stateDir.label"];

    /// <summary>Help text for the TUN route journal directory.</summary>
    public string TunStateDirectoryHelp => Text["settings.options.tun.stateDir.help"];

    /// <summary>Optional directory for the durable TUN route journal; blank uses LocalApplicationData/Lingran/tun.</summary>
    public string TunStateDirectory
    {
        get => _tunStateDirectory;
        set => SetOptionPath(ref _tunStateDirectory, value, nameof(TunStateDirectory));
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
            RefreshCarrierEditor();
            RefreshTunEditor();
            RefreshDnsEditor();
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

    /// <summary>Heading of the configuration import card.</summary>
    public string ImportTitle => Text["settings.import.title"];

    /// <summary>Import card explanation covering local validation, size, UTF-8 and credential boundaries.</summary>
    public string ImportNote => Text["settings.import.note"];

    /// <summary>Label of the system file picker import action.</summary>
    public string ImportPickFileText => Text["settings.import.pickFile"];

    /// <summary>Label of the clipboard import action.</summary>
    public string ImportPasteClipboardText => Text["settings.import.pasteClipboard"];

    /// <summary>Localized title passed to the system file picker dialog.</summary>
    public string ImportDialogTitle => Text["settings.import.pickFile"];

    /// <summary>Localized JSON filter name passed to the system file picker.</summary>
    public string ImportFileFilterName => Text["settings.file.filterName"];

    /// <summary>Whether a candidate document has a validation preview.</summary>
    public bool HasImportPreview => _importPreview is not null;

    /// <summary>Whether the preview passed strict schema validation.</summary>
    public bool ImportPreviewValid => _importPreview is { IsValid: true };

    /// <summary>Whether the preview was rejected by strict schema validation.</summary>
    public bool ImportPreviewInvalid => _importPreview is { IsValid: false };

    /// <summary>Localized preview headline for the current candidate.</summary>
    public string ImportPreviewTitle => _importPreview switch
    {
        { IsValid: true } => Text["settings.import.previewTitle.valid"],
        { } preview => Text.Format("settings.import.previewTitle.invalid", preview.Diagnostics.Count),
        _ => string.Empty,
    };

    /// <summary>Non-secret preview of the candidate document's validated summary.</summary>
    public string ImportPreviewSummary => _importPreview is { IsValid: true, Summary: { } summary }
        ? ConfigSummaryText.SettingsSummaryBody(Text, summary)
        : string.Empty;

    /// <summary>Source label for the current candidate (file name or clipboard).</summary>
    public string ImportPreviewSourceText => _importPreview is null
        ? string.Empty
        : Text.Format("settings.import.source", CurrentImportSourceName);

    /// <summary>Localized rows for the rejected candidate's fixed diagnostics.</summary>
    public IReadOnlyList<SettingsDiagnosticRow> ImportDiagnosticRows => _importPreview is { IsValid: false } preview
        ? preview.Diagnostics.Select(ToDiagnosticRow).ToArray()
        : Array.Empty<SettingsDiagnosticRow>();

    /// <summary>Whether the rejected candidate has diagnostics to show.</summary>
    public bool HasImportDiagnostics => _importPreview is { IsValid: false, Diagnostics.Count: > 0 };

    /// <summary>Scope and credential-boundary note shown beside the import actions.</summary>
    public string ImportSafetyNote => Text["settings.import.safety"];

    /// <summary>Confirmation button label; only enabled for a valid preview.</summary>
    public string ImportConfirmText => Text["settings.import.confirm"];

    /// <summary>Label of the discard-preview action.</summary>
    public string ImportDiscardText => Text["settings.import.discard"];

    /// <summary>Whether the confirmed import will replace the editor with the validated candidate.</summary>
    public bool CanConfirmImport => ImportPreviewValid && _importCandidate is not null;

    /// <summary>Whether an import read or input error is visible.</summary>
    public bool HasImportError => _importSourceError is not null;

    /// <summary>Localized import read or input error.</summary>
    public string ImportErrorText => _importSourceError is { } error
        ? ConfigImportErrorText.Describe(Text, error)
        : string.Empty;

    /// <summary>Whether the last confirmed import notice is visible.</summary>
    public bool HasImportNotice => _importNotice is not null;

    /// <summary>Localized notice shown after the editor was replaced by a confirmed import.</summary>
    public string ImportNoticeText => _importNotice is { } notice
        ? Text.Format("settings.import.confirmed", notice.IsClipboard ? Text["settings.import.source.clipboard"] : notice.Name ?? string.Empty)
        : string.Empty;

    private string CurrentImportSourceName => _importFromClipboard
        ? Text["settings.import.source.clipboard"]
        : _importFileName ?? string.Empty;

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
        ResetImportState();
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
        RefreshCarrierEditor();
        RefreshTunEditor();
        RefreshDnsEditor();
        NotifyValidationStateChanged();
    }

    /// <summary>Reports that a chosen storage item had no accessible local path.</summary>
    public void ReportFilePickerUnavailable()
    {
        _loadedFileName = null;
        _fileError = ConfigFileError.Unavailable;
        NotifyValidationStateChanged();
    }

    /// <summary>Opens the platform JSON picker and shows its validation preview without touching the editor.</summary>
    public async Task ImportFromFileAsync(CancellationToken cancellationToken = default)
    {
        ConfigImportDocument result;
        try
        {
            result = await _importPlatform.PickJsonFileAsync(ImportDialogTitle, ImportFileFilterName, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            result = ConfigImportDocument.Fail(ConfigImportSourceError.Generic);
        }

        HandleImportDocument(result, fromClipboard: false);
    }

    /// <summary>Reads clipboard text through the platform port and shows its validation preview.</summary>
    public async Task ImportFromClipboardAsync(CancellationToken cancellationToken = default)
    {
        ConfigImportDocument result;
        try
        {
            result = await _importPlatform.ReadClipboardTextAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            result = ConfigImportDocument.Fail(ConfigImportSourceError.Generic);
        }

        HandleImportDocument(result, fromClipboard: true);
    }

    /// <summary>Validates candidate text with the existing strict codec and replaces the preview only; the editor stays untouched.</summary>
    public void PreviewImportText(string? text, string? fileName = null, bool fromClipboard = false)
    {
        ConfigImportSourceError error = ConfigImportText.Prepare(text, out string normalized);
        _importNotice = null;
        _importFileName = fromClipboard ? null : fileName;
        _importFromClipboard = fromClipboard;
        if (error != ConfigImportSourceError.None)
        {
            _importSourceError = error;
            _importPreview = null;
            _importCandidate = null;
            NotifyImportStateChanged();
            return;
        }

        ClientConfigValidation preview;
        try
        {
            preview = _validation.Validate(normalized);
        }
        catch (Exception)
        {
            _importSourceError = ConfigImportSourceError.Generic;
            _importPreview = null;
            _importCandidate = null;
            NotifyImportStateChanged();
            return;
        }

        _importSourceError = null;
        _importPreview = preview;
        _importCandidate = preview.IsValid ? normalized : null;
        NotifyImportStateChanged();
    }

    /// <summary>Replaces the editor with the valid preview and validates it so the runtime load action can proceed.</summary>
    public void ConfirmImport()
    {
        if (!CanConfirmImport || _importCandidate is null)
        {
            return;
        }

        string candidate = _importCandidate;
        (string? Name, bool IsClipboard) notice = (_importFileName, _importFromClipboard);
        ResetImportState();
        _fileError = null;
        EditorText = candidate;
        Validate();
        _importNotice = notice;
        NotifyImportStateChanged();
    }

    /// <summary>Discards the pending preview without changing the editor content.</summary>
    public void DiscardImport()
    {
        ResetImportState();
        NotifyImportStateChanged();
    }

    private void HandleImportDocument(ConfigImportDocument result, bool fromClipboard)
    {
        if (!result.IsSuccess)
        {
            if (result.Error == ConfigImportSourceError.Cancelled)
            {
                return;
            }

            _importSourceError = result.Error == ConfigImportSourceError.None ? ConfigImportSourceError.Generic : result.Error;
            _importPreview = null;
            _importCandidate = null;
            _importNotice = null;
            _importFileName = null;
            _importFromClipboard = fromClipboard;
            NotifyImportStateChanged();
            return;
        }

        PreviewImportText(result.Text, result.FileName, fromClipboard);
    }

    private void ResetImportState()
    {
        _importPreview = null;
        _importCandidate = null;
        _importFileName = null;
        _importFromClipboard = false;
        _importSourceError = null;
        _importNotice = null;
    }

    private void NotifyImportStateChanged()
    {
        OnAllPropertiesChanged();
        ConfirmImportCommand.RaiseCanExecuteChanged();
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
        ConfirmImportCommand.RaiseCanExecuteChanged();
    }

    private void OnRuntimeStateChanged()
    {
        OnAllPropertiesChanged();
        LoadIntoRuntimeCommand.RaiseCanExecuteChanged();
    }

    private void SetOptionPath(ref string field, string? value, string propertyName)
    {
        if (!SetProperty(ref field, value ?? string.Empty, propertyName)) return;
        string invalid = FindInvalidOptionsKey();
        _invalidOptionsKey = invalid;
        OnAllPropertiesChanged();
        LoadIntoRuntimeCommand.RaiseCanExecuteChanged();
    }

    private void SetOptionText(ref string field, string? value, string propertyName)
    {
        if (!SetProperty(ref field, value ?? string.Empty, propertyName)) return;
        _invalidOptionsKey = FindInvalidOptionsKey();
        OnAllPropertiesChanged();
        LoadIntoRuntimeCommand.RaiseCanExecuteChanged();
    }

    private string FindInvalidOptionsKey()
    {
        string invalid = InvalidOptionKey("trustRoot", _trustRootPath);
        if (invalid.Length == 0) invalid = InvalidOptionKey("dnsTrustRoot", _dnsTrustRootPath);
        if (invalid.Length == 0) invalid = InvalidOptionKey("secretFileRoot", _secretFileRoot);
        if (invalid.Length == 0) invalid = InvalidOptionKey("ruleSetStore", _ruleSetStorePath);
        if (invalid.Length == 0) invalid = InvalidOptionKey("systemDnsStateDir", _systemDnsStateDirectory);
        if (invalid.Length == 0) invalid = InvalidOptionKey("tunStateDir", _tunStateDirectory);
        if (invalid.Length == 0) invalid = InvalidInterfaceKey(_tunInterface);
        return invalid;
    }

    private static string InvalidInterfaceKey(string value)
    {
        string candidate = value.Trim();
        if (candidate.Length == 0)
        {
            return string.Empty;
        }
        if (candidate.Length > 127)
        {
            return "tunInterface";
        }
        foreach (char item in candidate)
        {
            if (char.IsWhiteSpace(item) || char.IsControl(item) || item is '|' or '/')
            {
                return "tunInterface";
            }
        }
        return string.Empty;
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
        "systemDnsStateDir" => "settings.options.systemDns.stateDir.label",
        "tunStateDir" => "settings.options.tun.stateDir.label",
        "tunInterface" => "settings.options.tun.interface.label",
        _ => "settings.options.title",
    };

    private DesktopRuntimeLoadOptions BuildRuntimeLoadOptions() => new()
    {
        TrustRootPath = NullIfBlank(_trustRootPath),
        DnsTrustRootPath = NullIfBlank(_dnsTrustRootPath),
        SecretFileRoot = NullIfBlank(_secretFileRoot),
        RuleSetStorePath = NullIfBlank(_ruleSetStorePath),
        EnableSystemDns = _systemDnsEnabled,
        SystemDnsStateDirectory = NullIfBlank(_systemDnsStateDirectory),
        SystemDnsInterface = NullIfBlank(_systemDnsInterface),
        SystemDnsService = NullIfBlank(_systemDnsService),
        TunInterface = NullIfBlank(_tunInterface),
        TunStateDirectory = NullIfBlank(_tunStateDirectory),
    };

    private string CurrentOptionsKey() => string.Join(
        "\u001f",
        _trustRootPath.Trim(),
        _dnsTrustRootPath.Trim(),
        _secretFileRoot.Trim(),
        _ruleSetStorePath.Trim(),
        _systemDnsEnabled ? "1" : "0",
        _systemDnsStateDirectory.Trim(),
        _systemDnsInterface.Trim(),
        _systemDnsService.Trim(),
        _tunInterface.Trim(),
        _tunStateDirectory.Trim());

    private static string? NullIfBlank(string value)
    {
        string trimmed = value.Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }

    /// <inheritdoc />
    protected override void OnLanguageChangedCore()
    {
        RebuildCarrierOptions();
        RebuildTunOptions();
        RebuildDnsOptions();
        OnAllPropertiesChanged();
        base.OnLanguageChangedCore();
    }

    private void RebuildTunOptions()
    {
        _tunModeOptions =
        [
            new("disabled", Text["enum.tun.disabled"]),
            new("split", Text["enum.tun.split"]),
            new("full", Text["enum.tun.full"]),
        ];
    }

    private static string TunModeKey(TunMode mode) => mode switch
    {
        TunMode.Full => "full",
        TunMode.Split => "split",
        _ => "disabled",
    };

    private void RefreshTunEditor()
    {
        if (TunSettingsDocument.TryRead(_editorText, out TunDocumentState? state, out TunDocumentError error))
        {
            _tunState = state;
            _tunError = TunDocumentError.None;
            _tunRoutesText = state is null ? string.Empty : string.Join("\n", state.Routes);
        }
        else
        {
            _tunState = null;
            _tunError = error;
            _tunRoutesText = string.Empty;
        }
        ApplyTunRoutesCommand.RaiseCanExecuteChanged();
    }

    private static IEnumerable<string> ParseTunRoutes(string text)
        => ParseList(text);

    private static IEnumerable<string> ParseList(string? text)
    {
        string[] parts = (text ?? string.Empty).Split([',', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string part in parts)
        {
            if (part.Length > 0)
            {
                yield return part;
            }
        }
    }

    private void ChangeTunMode(string key)
    {
        if (_tunState is not { } state)
        {
            return;
        }
        bool ipv6 = state.IncludeIpv6;
        ApplyTunEdit(tun =>
        {
            if (key == "disabled")
            {
                tun["mode"] = "disabled";
                tun.Remove("includeIpv6");
                tun.Remove("routes");
                tun.Remove(TunFeatureContract.BypassLanField);
                tun.Remove(TunFeatureContract.MtuField);
                return;
            }
            if (key == "full")
            {
                tun["mode"] = "full";
                tun.Remove("routes");
            }
            else
            {
                tun["mode"] = "split";
                JsonArray routes = [];
                foreach (string route in ParseTunRoutes(_tunRoutesText))
                {
                    routes.Add(route);
                }
                tun["routes"] = routes;
            }
            if (ipv6)
            {
                tun["includeIpv6"] = true;
            }
            else
            {
                tun.Remove("includeIpv6");
            }
        });
    }

    private void ApplyTunEdit(Action<JsonObject> edit)
    {
        if (!TunSettingsDocument.TryEdit(_editorText, edit, out string updated))
        {
            return;
        }
        if (string.Equals(updated, _editorText, StringComparison.Ordinal))
        {
            RefreshTunEditor();
            OnAllPropertiesChanged();
            return;
        }
        EditorText = updated;
    }

    private void RebuildDnsOptions()
    {
        _dnsModeOptions =
        [
            new("system", Text["enum.dns.system"]),
            new("custom", Text["enum.dns.custom"]),
        ];
        RebuildDnsDefaultPoolOptions();
    }

    private void RebuildDnsDefaultPoolOptions()
    {
        var options = new List<CarrierOption>
        {
            new(string.Empty, Text["settings.dns.defaultPool.none"]),
        };
        if (_dnsState is { } state)
        {
            foreach (DnsDocumentPool pool in state.Pools)
            {
                options.Add(new CarrierOption(pool.Id, pool.Id));
            }
        }
        _dnsDefaultPoolOptions = options;
    }

    private static string DnsModeKey(DnsMode mode) => mode == DnsMode.Custom ? "custom" : "system";

    private void RefreshDnsEditor()
    {
        if (DnsSettingsDocument.TryRead(_editorText, out DnsDocumentState? state, out DnsDocumentError error))
        {
            _dnsState = state;
            _dnsError = DnsDocumentError.None;
            _dnsFakeIpPrefixesText = state is null ? string.Empty : string.Join("\n", state.FakeIpPrefixes);
        }
        else
        {
            _dnsState = null;
            _dnsError = error;
            _dnsFakeIpPrefixesText = string.Empty;
        }
        RebuildDnsDefaultPoolOptions();
        ApplyDnsFakeIpPrefixesCommand.RaiseCanExecuteChanged();
    }

    private void ChangeDnsMode(string key)
    {
        if (_dnsState is null)
        {
            return;
        }
        ApplyDnsEdit(dns =>
        {
            if (key == "system")
            {
                dns["mode"] = "system";
                dns.Remove("pools");
                dns.Remove("defaultPool");
                dns.Remove("fakeIp");
            }
            else
            {
                dns["mode"] = "custom";
            }
        });
    }

    /// <summary>Writes the Fake-IP prefix draft into the dns.fakeIp section.</summary>
    public void ApplyDnsFakeIpPrefixes()
    {
        if (_dnsState is not { Mode: DnsMode.Custom, FakeIpEnabled: true })
        {
            return;
        }
        ApplyDnsEdit(dns =>
        {
            JsonObject fakeIp = dns["fakeIp"] as JsonObject ?? new JsonObject();
            fakeIp["enabled"] = true;
            JsonArray prefixes = [];
            foreach (string prefix in ParseList(_dnsFakeIpPrefixesText))
            {
                prefixes.Add(prefix);
            }
            fakeIp["prefixes"] = prefixes;
            dns["fakeIp"] = fakeIp;
        });
        ApplyDnsFakeIpPrefixesCommand.RaiseCanExecuteChanged();
    }

    private void ApplyDnsEdit(Action<JsonObject> edit)
    {
        if (!DnsSettingsDocument.TryEdit(_editorText, edit, out string updated))
        {
            return;
        }
        if (string.Equals(updated, _editorText, StringComparison.Ordinal))
        {
            RefreshDnsEditor();
            OnAllPropertiesChanged();
            return;
        }
        EditorText = updated;
    }

    private string FormatDnsUpstreams(IReadOnlyList<DnsDocumentUpstream> upstreams)
    {
        if (upstreams.Count == 0)
        {
            return Text["settings.dns.pool.noUpstreams"];
        }
        var lines = new List<string>(upstreams.Count);
        foreach (DnsDocumentUpstream upstream in upstreams)
        {
            string endpoint = upstream.Kind switch
            {
                DnsUpstreamKind.Doh => upstream.Target,
                DnsUpstreamKind.Dot => upstream.Target + ":" + (upstream.Port ?? 853),
                _ => upstream.Target + ":" + (upstream.Port ?? 53),
            };
            string kind = upstream.Kind switch
            {
                DnsUpstreamKind.Doh => "DoH",
                DnsUpstreamKind.Dot => "DoT",
                DnsUpstreamKind.Udp => "UDP",
                _ => "TCP",
            };
            lines.Add(kind + " · " + endpoint);
        }
        return string.Join("\n", lines);
    }

    private void RebuildCarrierOptions()
    {
        _carrierProfileOptions =
        [
            new("streamCore", Text["enum.carrier.profile.streamCore"]),
            new("tlsTcp", Text["enum.carrier.profile.tlsTcp"]),
        ];
        _carrierTlsBackendOptions =
        [
            new("auto", Text["enum.carrier.tlsBackend.auto"]),
            new("platform", Text["enum.carrier.tlsBackend.platform"]),
            new("portable", Text["enum.carrier.tlsBackend.portable"]),
        ];
        _carrierTcpFallbackOptions =
        [
            new("default", Text["enum.tcpFallback.default"]),
            new("enabled", Text["enum.tcpFallback.enabled"]),
            new("disabled", Text["enum.tcpFallback.disabled"]),
        ];
        _carrierFastTcpModeOptions =
        [
            new("rawOnly", Text["enum.fastTcp.mode.rawOnly"]),
            new("threeTier", Text["enum.fastTcp.mode.threeTier"]),
            new("killSwitch", Text["enum.fastTcp.mode.killSwitch"]),
        ];
        _carrierRawProtocolOptions =
        [
            new("default", Text["enum.fastTcp.protocolProfile.default"]),
            new("lossyWan", Text["enum.fastTcp.protocolProfile.lossyWan"]),
        ];
    }

    private static CarrierOption? FindOption(IReadOnlyList<CarrierOption> options, string? key) =>
        key is null ? null : options.FirstOrDefault(option => option.Key == key);

    private static string ProfileKey(QuicStreamProfile profile) => profile switch
    {
        QuicStreamProfile.TlsTcp => "tlsTcp",
        _ => "streamCore",
    };

    private static string TlsBackendKey(QuicStreamTlsBackend backend) => backend switch
    {
        QuicStreamTlsBackend.Platform => "platform",
        QuicStreamTlsBackend.Portable => "portable",
        _ => "auto",
    };

    private static string TcpFallbackKey(bool? value) => value switch
    {
        true => "enabled",
        false => "disabled",
        _ => "default",
    };

    private static string FastTcpModeKey(FastTcpMode mode) => mode switch
    {
        FastTcpMode.RawOnly => "rawOnly",
        FastTcpMode.ThreeTier => "threeTier",
        FastTcpMode.KillSwitch => "killSwitch",
        _ => string.Empty,
    };

    private static string ProtocolKey(FastTcpRawProtocolProfile profile) =>
        profile == FastTcpRawProtocolProfile.LossyWan ? "lossyWan" : "default";

    private void RefreshCarrierEditor()
    {
        if (CarrierSettingsDocument.TryRead(_editorText, out CarrierDocumentState? state, out CarrierDocumentError error))
        {
            _carrierState = state;
            _carrierError = CarrierDocumentError.None;
        }
        else
        {
            _carrierState = null;
            _carrierError = error;
        }
    }

    private void ApplyCarrierEdit(Action<JsonObject> edit)
    {
        if (!CarrierSettingsDocument.TryEdit(_editorText, edit, out string updated))
        {
            return;
        }

        if (string.Equals(updated, _editorText, StringComparison.Ordinal))
        {
            RefreshCarrierEditor();
            OnAllPropertiesChanged();
            return;
        }

        EditorText = updated;
    }

    private void ChangeProfile(string key)
    {
        ApplyCarrierEdit(quic =>
        {
            quic["profile"] = key;

            if (key == "streamCore")
            {
                return;
            }

            quic.Remove("tlsBackend");
            quic.Remove("tcpFallback");
            quic.Remove("fastTcpFallback");
        });
    }

    private void ChangeTlsBackend(string key)
    {
        if (_carrierState is not { Profile: QuicStreamProfile.StreamCore })
        {
            return;
        }

        ApplyCarrierEdit(quic =>
        {
            if (key == "auto")
            {
                quic.Remove("tlsBackend");
            }
            else
            {
                quic["tlsBackend"] = key;
            }
        });
    }

    private void ChangeTcpFallback(string key)
    {
        if (_carrierState is not { Profile: QuicStreamProfile.StreamCore })
        {
            return;
        }

        ApplyCarrierEdit(quic =>
        {
            switch (key)
            {
                case "default":
                    quic.Remove("tcpFallback");
                    break;
                case "enabled":
                    quic["tcpFallback"] = true;
                    break;
                case "disabled":
                    quic["tcpFallback"] = false;
                    quic.Remove("tlsTcpFlowWindowBytes");
                    break;
            }
        });
    }

    private void ChangeFastTcpMode(string key)
    {
        if (_carrierState is not { FastTcpRawConfigured: true, Profile: QuicStreamProfile.StreamCore })
        {
            return;
        }

        ApplyCarrierEdit(quic =>
        {
            if (quic["fastTcpRaw"] is not JsonObject)
            {
                return;
            }

            switch (key)
            {
                case "rawOnly":
                    quic.Remove("fastTcpFallback");
                    quic["tcpFallback"] = false;
                    break;
                case "threeTier":
                    quic["fastTcpFallback"] = true;
                    quic["tcpFallback"] = true;
                    break;
                case "killSwitch":
                    quic["fastTcpFallback"] = false;
                    break;
            }
        });
    }

    private string RawText(Func<CarrierDocumentState, string> selector) =>
        _carrierState is { } state ? selector(state) : string.Empty;

    private void SetRawRequiredString(string name, string? value, Func<CarrierDocumentState, string> selector)
    {
        if (_carrierState is null)
        {
            return;
        }

        string trimmed = (value ?? string.Empty).Trim();
        if (string.Equals(selector(_carrierState), trimmed, StringComparison.Ordinal))
        {
            return;
        }

        ApplyCarrierEdit(quic =>
        {
            if (quic["fastTcpRaw"] is JsonObject raw)
            {
                raw[name] = trimmed;
            }
        });
    }

    private void SetRawOptionalString(string name, string? value, Func<CarrierDocumentState, string> selector)
    {
        if (_carrierState is null)
        {
            return;
        }

        string trimmed = (value ?? string.Empty).Trim();
        if (string.Equals(selector(_carrierState), trimmed, StringComparison.Ordinal))
        {
            return;
        }

        ApplyCarrierEdit(quic =>
        {
            if (quic["fastTcpRaw"] is not JsonObject raw)
            {
                return;
            }

            if (trimmed.Length == 0)
            {
                raw.Remove(name);
            }
            else
            {
                raw[name] = trimmed;
            }
        });
    }

    private void SetRawInt(string name, string? value, Func<CarrierDocumentState, string> selector)
    {
        if (_carrierState is null)
        {
            return;
        }

        string trimmed = (value ?? string.Empty).Trim();
        if (trimmed.Length == 0)
        {
            if (selector(_carrierState).Length == 0)
            {
                return;
            }

            ApplyCarrierEdit(quic =>
            {
                if (quic["fastTcpRaw"] is JsonObject raw)
                {
                    raw.Remove(name);
                }
            });
            return;
        }

        if (!int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
        {
            return;
        }

        if (string.Equals(selector(_carrierState), trimmed, StringComparison.Ordinal))
        {
            return;
        }

        ApplyCarrierEdit(quic =>
        {
            if (quic["fastTcpRaw"] is JsonObject raw)
            {
                raw[name] = parsed;
            }
        });
    }

    private void SetRawBool(string name, bool value, Func<CarrierDocumentState, bool> selector)
    {
        if (_carrierState is null || selector(_carrierState) == value)
        {
            return;
        }

        ApplyCarrierEdit(quic =>
        {
            if (quic["fastTcpRaw"] is JsonObject raw)
            {
                raw[name] = value;
            }
        });
    }

}

/// <summary>One configured DNS pool row with its default marker and formatted upstreams.</summary>
public sealed record DnsPoolRowViewModel(string Id, string UpstreamsText, string DefaultText)
{
    /// <summary>Whether this pool is the default resolver pool.</summary>
    public bool IsDefault => !string.IsNullOrEmpty(DefaultText);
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

internal static class ConfigImportErrorText
{
    public static string Describe(AppLocalizer text, ConfigImportSourceError error) => error switch
    {
        ConfigImportSourceError.EmptyClipboard => text["settings.import.error.emptyClipboard"],
        ConfigImportSourceError.EmptyInput => text["settings.import.error.emptyInput"],
        ConfigImportSourceError.TooLarge => text["settings.file.error.too_large"],
        ConfigImportSourceError.NotUtf8 => text["settings.file.error.not_utf8"],
        ConfigImportSourceError.NotFound => text["settings.file.error.not_found"],
        ConfigImportSourceError.AccessDenied => text["settings.file.error.access_denied"],
        ConfigImportSourceError.IoError => text["settings.file.error.io_error"],
        ConfigImportSourceError.Unavailable => text["settings.import.error.unavailable"],
        ConfigImportSourceError.Generic => text["settings.import.error.generic"],
        _ => string.Empty,
    };
}
