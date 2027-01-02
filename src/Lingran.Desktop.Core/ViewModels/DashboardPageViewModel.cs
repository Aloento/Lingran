using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>Overview page: live runtime connection state, runtime metrics and the last validated summary.</summary>
public sealed class DashboardPageViewModel : PageViewModel
{
    private readonly WorkspaceState _workspace;
    private readonly RuntimeSessionViewModel? _runtime;
    private readonly AppearanceState _appearance;

    /// <summary>Creates the overview page.</summary>
    public DashboardPageViewModel(
        AppLocalizer text,
        WorkspaceState workspace,
        NavigationService navigation,
        RuntimeSessionViewModel? runtime = null,
        AppearanceState? appearance = null)
        : base(text)
    {
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        ArgumentNullException.ThrowIfNull(navigation);
        _runtime = runtime;
        _appearance = appearance ?? new AppearanceState();
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        _appearance.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        if (_runtime is not null)
        {
            _runtime.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        }
        OpenSettingsCommand = new RelayCommand(() => navigation.Navigate(AppSection.Settings));
        OpenPolicyCommand = new RelayCommand(() => navigation.Navigate(AppSection.Policy));
    }

    /// <summary>Navigates to the settings module.</summary>
    public RelayCommand OpenSettingsCommand { get; }

    /// <summary>Navigates to the policy module for rule hits and manual rule-set updates.</summary>
    public RelayCommand OpenPolicyCommand { get; }

    /// <summary>Heading for the live routing and protection summary.</summary>
    public string ProtectionTitle => Text["dashboard.protection.title"];

    /// <summary>Short explanation of what the protection rows report.</summary>
    public string ProtectionNote => Text["dashboard.protection.note"];

    /// <summary>Row label for global TUN capture.</summary>
    public string ProtectionTunLabel => Text["dashboard.protection.tun"];

    /// <summary>Row hint for TUN capture and LAN bypass.</summary>
    public string ProtectionTunHint => Text["dashboard.protection.tun.hint"];

    /// <summary>Live TUN state text, shared with the shell signal strip.</summary>
    public string ProtectionTunText => _runtime?.TunSignalText ?? Text["shell.signal.notLoaded"];

    /// <summary>Whether TUN is currently active.</summary>
    public bool IsProtectionTunActive => _runtime?.IsTunSignalActive ?? false;

    /// <summary>Whether TUN is configured but not active.</summary>
    public bool IsProtectionTunWarning => _runtime?.IsTunSignalWarning ?? false;

    /// <summary>Neutral TUN dot.</summary>
    public bool IsProtectionTunNeutral => !IsProtectionTunActive && !IsProtectionTunWarning;

    /// <summary>Row label for DNS resolution and takeover.</summary>
    public string ProtectionDnsLabel => Text["dashboard.protection.dns"];

    /// <summary>Row hint for DNS mode and Fake-IP.</summary>
    public string ProtectionDnsHint => Text["dashboard.protection.dns.hint"];

    /// <summary>Live DNS state text, shared with the shell signal strip.</summary>
    public string ProtectionDnsText => _runtime?.DnsSignalText ?? Text["shell.signal.notLoaded"];

    /// <summary>Whether DNS protection is verified active.</summary>
    public bool IsProtectionDnsProtected => _runtime?.IsDnsSignalProtected ?? false;

    /// <summary>Whether DNS reports a fault or inactive takeover.</summary>
    public bool IsProtectionDnsWarning => _runtime?.IsDnsSignalWarning ?? false;

    /// <summary>Neutral DNS dot.</summary>
    public bool IsProtectionDnsNeutral => !IsProtectionDnsProtected && !IsProtectionDnsWarning;

    /// <summary>Row label for rule-set bundles and updates.</summary>
    public string ProtectionRulesLabel => Text["dashboard.protection.rules"];

    /// <summary>Row hint for rule-set updates and hits.</summary>
    public string ProtectionRulesHint => Text["dashboard.protection.rules.hint"];

    /// <summary>Live rule-set state text, shared with the shell signal strip.</summary>
    public string ProtectionRulesText => _runtime?.RuleSetSignalText ?? Text["shell.signal.notLoaded"];

    /// <summary>Whether a current rule-set bundle is active without errors.</summary>
    public bool IsProtectionRulesActive => _runtime?.IsRuleSetSignalActive ?? false;

    /// <summary>Whether the last rule-set update or switch failed.</summary>
    public bool IsProtectionRulesWarning => _runtime?.IsRuleSetSignalWarning ?? false;

    /// <summary>Neutral rule-set dot.</summary>
    public bool IsProtectionRulesNeutral => !IsProtectionRulesActive && !IsProtectionRulesWarning;

    /// <summary>Button label for opening the policy page.</summary>
    public string OpenPolicyText => Text["dashboard.protection.openPolicy"];

    /// <summary>Starts the real carrier for the loaded configuration when the runtime is available.</summary>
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

    /// <summary>Whether the runtime holds a validated configuration.</summary>
    public bool HasRuntimeConfiguration => _runtime?.HasConfiguration ?? false;

    /// <summary>Localized label for the primary connection action.</summary>
    public string ConnectText => _runtime?.ConnectText ?? Text["runtime.action.connect"];

    /// <summary>Localized label for stopping the connected runtime.</summary>
    public string DisconnectText => _runtime?.DisconnectText ?? Text["runtime.action.disconnect"];

    /// <summary>Localized label for cancelling an in-flight operation.</summary>
    public string CancelText => _runtime?.CancelText ?? Text["runtime.action.cancel"];

    /// <summary>Small uppercase eyebrow above the first card.</summary>
    public string Eyebrow => Text["dashboard.eyebrow"];

    /// <summary>Connection card label.</summary>
    public string ConnectionEyebrow => Text["dashboard.connection.eyebrow"];

    /// <summary>The runtime state, or an explicit unavailable fallback outside the composed shell.</summary>
    public string ConnectionState => _runtime?.StateText ?? Text["dashboard.connection.state"];

    /// <summary>Explanation of the current connection state and next step.</summary>
    public string ConnectionDetail => _runtime?.StateDetail ?? Text["dashboard.connection.detail"];

    /// <summary>Whether the runtime currently has the carrier and loopback entry open.</summary>
    public bool IsConnectionConnected => _runtime?.IsConnected ?? false;

    /// <summary>Whether an operation is in progress.</summary>
    public bool IsConnectionBusy => _runtime?.IsBusy ?? false;

    /// <summary>Animated progress is hidden while reduced motion is enabled.</summary>
    public bool ShowConnectionProgress => IsConnectionBusy && !_appearance.ReduceMotion;

    /// <summary>Static progress explanation shown in place of animation under reduced motion.</summary>
    public bool ShowStaticBusyNote => IsConnectionBusy && _appearance.ReduceMotion;

    /// <summary>Localized explanation for the reduced-motion busy state.</summary>
    public string MotionPausedText => Text["motion.progress.paused"];

    /// <summary>Whether the current operation ended with an error.</summary>
    public bool IsConnectionFailed => _runtime?.HasError ?? false;

    /// <summary>Whether the connection is neither connected, busy nor failed.</summary>
    public bool IsConnectionIdle => !IsConnectionConnected && !IsConnectionBusy && !IsConnectionFailed;

    /// <summary>Whether a runtime error needs a visible explanation.</summary>
    public bool HasRuntimeError => _runtime?.HasError ?? false;

    /// <summary>Localized heading for the runtime error.</summary>
    public string RuntimeErrorTitle => _runtime?.ErrorTitle ?? string.Empty;

    /// <summary>Localized explanation of the runtime error.</summary>
    public string RuntimeErrorDetail => _runtime?.ErrorDetail ?? string.Empty;

    /// <summary>Neutral error code and JSON path reference.</summary>
    public string RuntimeErrorReference => _runtime?.ErrorReference ?? string.Empty;

    /// <summary>Whether a neutral error reference is available.</summary>
    public bool HasRuntimeErrorReference => _runtime?.HasErrorReference ?? false;

    /// <summary>Summary of the configuration currently loaded in the runtime.</summary>
    public string RuntimeConfigurationText => _runtime?.ConfigurationSummaryText ?? string.Empty;

    /// <summary>Whether the runtime currently holds a configuration summary.</summary>
    public bool HasRuntimeConfigurationText => !string.IsNullOrEmpty(RuntimeConfigurationText);

    /// <summary>Label for the configuration currently loaded in the runtime.</summary>
    public string RuntimeConfigurationLabel => Text["runtime.config.label"];

    /// <summary>Label for the configured carrier plan loaded in the runtime.</summary>
    public string ConfiguredCarrierLabel => Text["carrier.plan.configuredLabel"];

    /// <summary>Configured carrier plan compact line from the loaded runtime configuration.</summary>
    public string ConfiguredCarrierText => _runtime?.ConfiguredCarrierText ?? string.Empty;

    /// <summary>Whether the runtime currently exposes a configured carrier plan.</summary>
    public bool HasConfiguredCarrierText => !string.IsNullOrEmpty(ConfiguredCarrierText);

    /// <summary>Label for the primary-versus-fallback tier state.</summary>
    public string FallbackStateLabel => Text["carrier.fallback.stateLabel"];

    /// <summary>Whether the connected carrier is the primary path, a fallback tier or unverified.</summary>
    public string FallbackStateText => _runtime?.FallbackStateText ?? Text["carrier.active.awaiting"];

    /// <summary>Heading for the live metric tiles.</summary>
    public string MetricsTitle => Text["dashboard.metrics.title"];

    /// <summary>Note that keeps the metric tiles from implying unmeasured data.</summary>
    public string MetricsNote => Text["dashboard.metrics.note"];

    /// <summary>Six runtime metric tiles backed by the live runtime projection and measured TCP traffic.</summary>
    public IReadOnlyList<MetricItem> Metrics =>
    [
        new MetricItem(
            Text["dashboard.metrics.carrier"],
            IsConnectionConnected ? _runtime?.CarrierText ?? Text["common.notMeasured"] : Text["runtime.awaitingConnection"]),
        new MetricItem(
            Text["dashboard.metrics.health"],
            IsConnectionConnected ? _runtime?.HealthText ?? Text["common.notMeasured"] : Text["runtime.awaitingConnection"]),
        new MetricItem(Text["dashboard.metrics.activeFlows"], TrafficValue(traffic => traffic.ActiveFlows.ToString(System.Globalization.CultureInfo.InvariantCulture))),
        new MetricItem(Text["dashboard.metrics.uploaded"], TrafficValue(traffic => TrafficPresentation.Bytes(traffic.UploadedBytes))),
        new MetricItem(Text["dashboard.metrics.downloaded"], TrafficValue(traffic => TrafficPresentation.Bytes(traffic.DownloadedBytes))),
        new MetricItem(Text["dashboard.metrics.speed"], TrafficValue(traffic => TrafficPresentation.Speed(Text, traffic.UploadBytesPerSecond, traffic.DownloadBytesPerSecond))),
    ];

    /// <summary>Heading for the per-node traffic distribution card.</summary>
    public string TrafficTitle => Text["traffic.nodes.title"];

    /// <summary>Measurement definition note for the per-node traffic distribution.</summary>
    public string TrafficNote => Text["traffic.nodes.note"];

    /// <summary>Column heading for the configured node identifier.</summary>
    public string TrafficNodeHeader => Text["traffic.nodes.node"];

    /// <summary>Column heading for cumulative upload and download totals.</summary>
    public string TrafficTotalsHeader => Text["traffic.nodes.totals"];

    /// <summary>Column heading for current windowed speeds.</summary>
    public string TrafficSpeedHeader => Text["traffic.nodes.speed"];

    /// <summary>Column heading for the active flow count.</summary>
    public string TrafficFlowsHeader => Text["traffic.nodes.flows"];

    /// <summary>Localized per-node traffic rows in configured node order.</summary>
    public IReadOnlyList<TrafficNodeItem> TrafficNodes => TrafficPresentation.Nodes(CurrentTraffic, Text);

    /// <summary>Whether at least one measured node row is available.</summary>
    public bool HasTrafficNodes => TrafficNodes.Count > 0;

    /// <summary>Whether the empty traffic text should be shown.</summary>
    public bool ShowTrafficEmpty => !HasTrafficNodes;

    /// <summary>Localized explanation shown before any node traffic is available.</summary>
    public string TrafficEmptyText => IsConnectionConnected ? Text["traffic.nodes.empty"] : Text["traffic.nodes.disconnected"];

    private DesktopRuntimeTrafficSnapshot? CurrentTraffic => IsConnectionConnected ? _runtime?.Snapshot.Traffic : null;

    private string TrafficValue(Func<DesktopRuntimeTrafficSnapshot, string> format)
        => CurrentTraffic is { } traffic
            ? format(traffic)
            : IsConnectionConnected ? Text["common.notMeasured"] : Text["runtime.awaitingConnection"];

    /// <summary>Heading for the last validated summary.</summary>
    public string ConfigTitle => Text["dashboard.config.title"];

    /// <summary>Whether a validated summary exists in this session.</summary>
    public bool HasValidatedConfiguration => _workspace.HasValidatedConfiguration;

    /// <summary>Inverse of <see cref="HasValidatedConfiguration"/> for the empty state.</summary>
    public bool HasNoValidatedConfiguration => !HasValidatedConfiguration;

    /// <summary>Text shown before any configuration has passed validation.</summary>
    public string ConfigEmpty => Text["dashboard.config.empty"];

    /// <summary>Counts and default pool from the last validated summary.</summary>
    public string ValidatedSummaryText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("dashboard.config.summary", summary.NodeCount, summary.PoolCount, summary.DefaultPool)
        : string.Empty;

    /// <summary>Configured local-proxy endpoint, with live state reported separately by the runtime.</summary>
    public string ValidatedLocalProxyText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("dashboard.config.localProxy", summary.LocalProxyBind, summary.LocalProxyPort)
        : string.Empty;

    /// <summary>Configured carrier plan from the last validated summary, with the current defaults when quicStream is omitted.</summary>
    public string ValidatedCarrierText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("dashboard.config.carrier", CarrierPresentation.Compact(Text, summary.Carrier))
        : string.Empty;

    /// <summary>Reminder that a validated summary is distinct from runtime state.</summary>
    public string ConfigNote => Text["dashboard.config.note"];

    /// <summary>Localized button label for opening the settings module.</summary>
    public string OpenSettingsText => Text["common.openSettings"];

    /// <summary>Heading for the list of runtime scope facts.</summary>
    public string RequiredTitle => Text["dashboard.required.title"];

    /// <summary>Scope facts as a single bulleted block, retained for text-focused consumers.</summary>
    public string RequiredBody =>
        "\u2022 " + Text["dashboard.required.item1"] + "\n" +
        "\u2022 " + Text["dashboard.required.item2"] + "\n" +
        "\u2022 " + Text["dashboard.required.item3"] + "\n" +
        "\u2022 " + Text["dashboard.required.item4"];

    /// <summary>The same runtime scope facts as individual rows for the layout.</summary>
    public IReadOnlyList<string> RequiredItems =>
    [
        Text["dashboard.required.item1"],
        Text["dashboard.required.item2"],
        Text["dashboard.required.item3"],
        Text["dashboard.required.item4"],
    ];
}
