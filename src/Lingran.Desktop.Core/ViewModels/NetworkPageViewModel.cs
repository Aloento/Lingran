using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>Network page: the live runtime listener card beside the configured network intent.</summary>
public sealed class NetworkPageViewModel : PageViewModel
{
    private readonly WorkspaceState _workspace;
    private readonly RuntimeSessionViewModel? _runtime;
    private readonly AppearanceState _appearance;

    /// <summary>Creates the network page.</summary>
    public NetworkPageViewModel(
        AppLocalizer text,
        WorkspaceState workspace,
        NavigationService? navigation = null,
        RuntimeSessionViewModel? runtime = null,
        AppearanceState? appearance = null)
        : base(text)
    {
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        _runtime = runtime;
        _appearance = appearance ?? new AppearanceState();
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        _appearance.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        if (_runtime is not null)
        {
            _runtime.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        }
        OpenSettingsCommand = navigation is null
            ? null
            : new RelayCommand(() => navigation.Navigate(AppSection.Settings));
    }

    /// <summary>Navigates to settings to validate a configuration, when navigation is available.</summary>
    public RelayCommand? OpenSettingsCommand { get; }

    /// <summary>Whether the settings shortcut is available for this page instance.</summary>
    public bool CanOpenSettings => OpenSettingsCommand is not null;

    /// <summary>Label for the settings shortcut.</summary>
    public string OpenSettingsText => Text["common.openSettings"];

    /// <summary>Starts the real carrier for the loaded configuration.</summary>
    public AsyncRelayCommand? ConnectCommand => _runtime?.ConnectCommand;

    /// <summary>Stops the connected runtime.</summary>
    public AsyncRelayCommand? DisconnectCommand => _runtime?.DisconnectCommand;

    /// <summary>Cancels an in-flight load or connect operation.</summary>
    public RelayCommand? CancelCommand => _runtime?.CancelCommand;

    /// <summary>Whether a connection can be started now.</summary>
    public bool CanConnect => _runtime?.CanConnect ?? false;

    /// <summary>Whether the connected runtime can be stopped now.</summary>
    public bool CanDisconnect => _runtime?.CanDisconnect ?? false;

    /// <summary>Whether an operation can be cancelled now.</summary>
    public bool CanCancel => _runtime?.CanCancel ?? false;

    /// <summary>Whether any connection action is currently available.</summary>
    public bool HasConnectionActions => CanConnect || CanDisconnect || CanCancel;

    /// <summary>Localized label for the primary connection action.</summary>
    public string ConnectText => _runtime?.ConnectText ?? Text["runtime.action.connect"];

    /// <summary>Localized label for stopping the connected runtime.</summary>
    public string DisconnectText => _runtime?.DisconnectText ?? Text["runtime.action.disconnect"];

    /// <summary>Localized label for cancelling an in-flight operation.</summary>
    public string CancelText => _runtime?.CancelText ?? Text["runtime.action.cancel"];

    /// <summary>Runtime-listeners card heading.</summary>
    public string RuntimeTitle => Text["network.runtime.title"];

    /// <summary>Runtime-listeners card body: live detail from the runtime when it is attached.</summary>
    public string RuntimeBody => _runtime?.StateDetail ?? Text["network.runtime.body"];

    /// <summary>Badge that states the live listener state.</summary>
    public string RuntimeBadge => _runtime switch
    {
        { IsConnected: true } => Text["network.runtime.badge.listening"],
        { IsBusy: true } => Text["network.runtime.badge.starting"],
        _ => Text["network.runtime.badge"],
    };

    /// <summary>Whether the runtime reports a live listener.</summary>
    public bool IsRuntimeConnected => _runtime?.IsConnected ?? false;

    /// <summary>Whether the runtime is loading, connecting or disconnecting.</summary>
    public bool IsRuntimeBusy => _runtime?.IsBusy ?? false;

    /// <summary>Animated progress is hidden while reduced motion is enabled.</summary>
    public bool ShowRuntimeProgress => IsRuntimeBusy && !_appearance.ReduceMotion;

    /// <summary>Static progress explanation shown in place of animation under reduced motion.</summary>
    public bool ShowStaticBusyNote => IsRuntimeBusy && _appearance.ReduceMotion;

    /// <summary>Localized explanation for the reduced-motion busy state.</summary>
    public string MotionPausedText => Text["motion.progress.paused"];

    /// <summary>Inverse of <see cref="IsRuntimeConnected"/> for the not-listening badge.</summary>
    public bool IsRuntimeNotConnected => !IsRuntimeConnected;

    /// <summary>Whether a runtime error needs an explanation on this page.</summary>
    public bool HasRuntimeError => _runtime?.HasError ?? false;

    /// <summary>Localized heading for the runtime error.</summary>
    public string RuntimeErrorTitle => _runtime?.ErrorTitle ?? string.Empty;

    /// <summary>Localized explanation of the runtime error.</summary>
    public string RuntimeErrorDetail => _runtime?.ErrorDetail ?? string.Empty;

    /// <summary>Neutral error code and JSON path reference.</summary>
    public string RuntimeErrorReference => _runtime?.ErrorReference ?? string.Empty;

    /// <summary>Whether a neutral error reference is available.</summary>
    public bool HasRuntimeErrorReference => _runtime?.HasErrorReference ?? false;

    /// <summary>Heading for the live listener detail grid.</summary>
    public string LiveTitle => Text["network.runtime.live.title"];

    /// <summary>Explains which values are live and where they come from.</summary>
    public string LiveNote => Text["network.runtime.live.note"];

    /// <summary>Carrier label for the live detail grid.</summary>
    public string CarrierLabel => Text["dashboard.metrics.carrier"];

    /// <summary>Active carrier as reported by the runtime, or a neutral dash.</summary>
    public string CarrierText => _runtime?.CarrierText ?? "—";

    /// <summary>Fallback state label for the live detail grid.</summary>
    public string FallbackLabel => Text["carrier.fallback.stateLabel"];

    /// <summary>Whether the connected carrier is the primary path, a fallback tier or unverified.</summary>
    public string FallbackStateText => _runtime?.FallbackStateText ?? Text["carrier.active.awaiting"];

    /// <summary>Configured carrier plan loaded in the runtime.</summary>
    public string RuntimeCarrierPlanText => _runtime?.CarrierPlanText ?? string.Empty;

    /// <summary>Whether the runtime has a configured carrier plan to show.</summary>
    public bool HasRuntimeCarrierPlan => _runtime?.HasConfiguredCarrier ?? false;

    /// <summary>Label for the configured carrier plan loaded in the runtime.</summary>
    public string RuntimeCarrierLabel => Text["carrier.plan.configuredLabel"];

    /// <summary>v1 carrier contract projection from the loaded runtime plan and reported active carrier.</summary>
    public CarrierContractViewModel CarrierContract =>
        CarrierContractPresentation.Build(Text, _runtime?.Snapshot.Configuration?.Carrier, _runtime?.Snapshot.Carrier);

    /// <summary>Local proxy label for the live detail grid.</summary>
    public string LocalProxyLabel => Text["network.localProxy.title"];

    /// <summary>The real bound loopback entry endpoint, or a neutral dash.</summary>
    public string LocalProxyText => _runtime?.LocalProxyText ?? "—";

    /// <summary>System DNS label for the live detail grid.</summary>
    public string SystemDnsLabel => Text["network.systemDns.title"];

    /// <summary>Whether the current connection has a system DNS takeover status.</summary>
    public bool HasSystemDnsStatus => _runtime?.HasSystemDnsStatus ?? false;

    /// <summary>System DNS takeover status reported by the runtime.</summary>
    public string SystemDnsStatusText => _runtime?.SystemDnsStatusText ?? string.Empty;

    /// <summary>System DNS takeover warning or explanation reported by the runtime.</summary>
    public string SystemDnsDetailText => _runtime?.SystemDnsDetailText ?? string.Empty;

    /// <summary>Whether a system DNS warning or explanation is available to display.</summary>
    public bool HasSystemDnsDetail => _runtime?.HasSystemDnsDetail ?? false;

    /// <summary>Local entry connection label for the live detail grid.</summary>
    public string ConnectionsLabel => Text["dashboard.metrics.connections"];

    /// <summary>The runtime-reported local entry connection count, or a neutral dash.</summary>
    public string ActiveConnectionsText => _runtime?.ActiveConnectionsText ?? "—";

    /// <summary>Connected time label for the live detail grid.</summary>
    public string UptimeLabel => Text["network.runtime.uptime"];

    /// <summary>Elapsed connected time from the runtime, or a neutral dash.</summary>
    public string UptimeText => _runtime?.UptimeText ?? "—";

    /// <summary>Summary of the configuration loaded in the runtime.</summary>
    public string RuntimeConfigurationText => _runtime?.ConfigurationSummaryText ?? string.Empty;

    /// <summary>Whether a runtime configuration summary exists to display.</summary>
    public bool HasRuntimeConfigurationText => !string.IsNullOrEmpty(RuntimeConfigurationText);

    /// <summary>Heading for configuration-derived values.</summary>
    public string ConfigTitle => Text["network.config.title"];

    /// <summary>Reminder that values are configuration intent, distinct from live runtime state.</summary>
    public string ConfigNote => Text["network.config.note"];

    /// <summary>Whether a validated summary exists.</summary>
    public bool HasValidatedConfiguration => _workspace.HasValidatedConfiguration;

    /// <summary>Inverse empty-state flag.</summary>
    public bool HasNoValidatedConfiguration => !HasValidatedConfiguration;

    /// <summary>Shown before any configuration is validated.</summary>
    public string EmptyText => Text["network.empty"];

    /// <summary>Configuration-side network cards from the last validated summary.</summary>
    public IReadOnlyList<TextSection> ConfigSections => _workspace.ValidatedSummary is { } summary
        ? ConfigSummaryText.NetworkSections(Text, summary)
        : Array.Empty<TextSection>();

    /// <summary>Exit-pools heading.</summary>
    public string PoolsTitle => Text["network.pools.title"];

    /// <summary>Exit-pools note.</summary>
    public string PoolsNote => Text["network.pools.note"];

    /// <summary>Shown when there are no pools.</summary>
    public string PoolsEmpty => Text["network.pools.empty"];

    /// <summary>Whether the validated summary declares at least one pool.</summary>
    public bool HasPools => _workspace.ValidatedSummary is { Pools.Count: > 0 };

    /// <summary>Whether to show the no-pools empty state inside a validated summary.</summary>
    public bool HasNoPools => HasValidatedConfiguration && !HasPools;

    /// <summary>Configured pools rendered as cards.</summary>
    public IReadOnlyList<TextSection> Pools => _workspace.ValidatedSummary is { } summary
        ? ConfigSummaryText.PoolSections(Text, summary)
        : Array.Empty<TextSection>();

    /// <summary>Heading for the runtime scope fact card.</summary>
    public string EvidenceTitle => Text["network.evidence.title"];

    /// <summary>Description of what the runtime does and does not open.</summary>
    public string EvidenceBody => Text["network.evidence.body"];
}
