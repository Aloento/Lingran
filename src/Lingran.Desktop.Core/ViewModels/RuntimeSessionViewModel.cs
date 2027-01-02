using System.Globalization;
using Lingran.Config;
using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>Presents the real desktop runtime lifecycle and exposes its connect, disconnect and cancel commands.</summary>
public sealed class RuntimeSessionViewModel : ObservableObject, IAsyncDisposable
{
    private readonly IClientRuntimeService _service;
    private readonly AppLocalizer _text;
    private readonly IUiDispatcher _dispatcher;
    private readonly IDesktopPrivilegeService _privilege;
    private readonly IRuntimeFeatureService? _features;
    private DesktopRuntimeSnapshot _snapshot;
    private long _configurationVersion;
    private bool _unexpectedFailure;
    private string? _lastConfigurationJson;
    private DesktopRuntimeLoadOptions? _lastLoadOptions;
    private string? _privilegeFailureKind;
    private string? _privilegeFailureReasons;
    private string? _privilegeFailureDetail;
    private bool _suppressRelaunch;
    private int _disposed;

    /// <summary>Creates the shared runtime session around an injected runtime port.</summary>
    public RuntimeSessionViewModel(
        IClientRuntimeService service,
        AppLocalizer text,
        IUiDispatcher? dispatcher = null,
        IDesktopPrivilegeService? privilege = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _text = text ?? throw new ArgumentNullException(nameof(text));
        _dispatcher = dispatcher ?? new ImmediateUiDispatcher();
        _privilege = privilege ?? NoDesktopPrivilegeService.Instance;
        _features = service as IRuntimeFeatureService;
        _snapshot = _service.Snapshot;
        ConnectCommand = new AsyncRelayCommand(ConnectAsync, () => CanConnect);
        DisconnectCommand = new AsyncRelayCommand(DisconnectAsync, () => CanDisconnect);
        CancelCommand = new RelayCommand(() => _service.RequestCancel(), () => CanCancel);
        _service.Changed += OnRuntimeChanged;
        _text.LanguageChanged += OnLanguageChanged;
    }

    /// <summary>Raised after a UAC-restarted instance has been launched; the original window should close.</summary>
    public event EventHandler? ElevationStarted;

    /// <summary>Starts the real carrier for the loaded configuration.</summary>
    public AsyncRelayCommand ConnectCommand { get; }

    /// <summary>Stops the connected runtime and releases its resources.</summary>
    public AsyncRelayCommand DisconnectCommand { get; }

    /// <summary>Requests cancellation of the current load or connect operation.</summary>
    public RelayCommand CancelCommand { get; }

    /// <summary>The latest immutable runtime projection.</summary>
    public DesktopRuntimeSnapshot Snapshot => _snapshot;

    /// <summary>Increases whenever the loaded configuration projection changes; pages use it to discard stale queries.</summary>
    public long ConfigurationVersion => _configurationVersion;

    /// <summary>Whether the session has been disposed; late query results must not be presented as current.</summary>
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>Joins configured nodes with the latest real runtime observations; unmeasured values stay Unknown.</summary>
    public DesktopRuntimeNodesSnapshot GetNodesSnapshot() => _service.GetNodesSnapshot();

    /// <summary>Reads the compiled rule and pool metadata for the loaded configuration, or an unavailable snapshot.</summary>
    public Task<DesktopRuntimeRulesSnapshot> GetRulesSnapshotAsync(CancellationToken cancellationToken = default) =>
        _service.GetRulesSnapshotAsync(cancellationToken);

    /// <summary>Runs the focused config-derived diagnostic probes through the shared runtime boundary.</summary>
    public Task<DesktopRuntimeDiagnosticsSnapshot> RunDiagnosticsAsync(CancellationToken cancellationToken = default) =>
        _service.RunDiagnosticsAsync(cancellationToken);

    /// <summary>Whether the underlying runtime exposes rule-set status and policy hit data.</summary>
    public bool HasRuleSetFeature => _features is not null;

    /// <summary>Live DNS engine status, or null when the runtime does not report one.</summary>
    public RuntimeDnsStatus? DnsStatus => _features?.CurrentDns;

    /// <summary>Rule-set store and update status, or null when the runtime does not report one.</summary>
    public RuntimeRuleSetStatus? RuleSetStatus => _features?.CurrentRuleSets;

    /// <summary>Real recent policy hits recorded by the runtime; empty when none are reported.</summary>
    public IReadOnlyList<RuntimePolicyHit> RecentHits => _features?.CurrentHits ?? Array.Empty<RuntimePolicyHit>();

    /// <summary>Reads the latest rule-set status once through the optional runtime capability.</summary>
    public async Task<RuntimeRuleSetStatus?> GetRuleSetStatusAsync(CancellationToken cancellationToken = default)
    {
        if (_features is null || Volatile.Read(ref _disposed) != 0)
        {
            return null;
        }
        try
        {
            return await _features.GetRuleSetStatusAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return null;
        }
    }

    /// <summary>Triggers one immediate rule-set check/update on the runtime; fails closed when unsupported.</summary>
    public async Task<DesktopRuntimeOperationResult> RefreshRuleSetsAsync(CancellationToken cancellationToken = default)
    {
        if (_features is null || Volatile.Read(ref _disposed) != 0)
        {
            return new DesktopRuntimeOperationResult { Succeeded = false };
        }
        try
        {
            DesktopRuntimeOperationResult result = await _features.RefreshRuleSetsAsync(cancellationToken).ConfigureAwait(true);
            ApplySnapshot(_service.Snapshot);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return new DesktopRuntimeOperationResult { Succeeded = false };
        }
    }

    /// <summary>The current runtime lifecycle state.</summary>
    public DesktopRuntimeState State => _snapshot.State;

    /// <summary>Whether the runtime holds a validated configuration.</summary>
    public bool HasConfiguration => _snapshot.HasConfiguration;

    /// <summary>Whether the runtime can accept another configuration right now.</summary>
    public bool CanLoadConfiguration => State is DesktopRuntimeState.Idle or DesktopRuntimeState.Failed or DesktopRuntimeState.Stopped;

    /// <summary>Whether a connection may be attempted now.</summary>
    public bool CanConnect =>
        HasConfiguration && State is DesktopRuntimeState.Idle or DesktopRuntimeState.Failed or DesktopRuntimeState.Stopped;

    /// <summary>Whether the connected (or connecting) runtime can be stopped now.</summary>
    public bool CanDisconnect => State is DesktopRuntimeState.Connected or DesktopRuntimeState.Connecting;

    /// <summary>Whether an in-flight load or connect operation can be cancelled.</summary>
    public bool CanCancel => State is DesktopRuntimeState.Loading or DesktopRuntimeState.Connecting;

    /// <summary>Whether the runtime is loading, connecting or disconnecting.</summary>
    public bool IsBusy => State is DesktopRuntimeState.Loading or DesktopRuntimeState.Connecting or DesktopRuntimeState.Disconnecting;

    /// <summary>Whether the runtime is connected.</summary>
    public bool IsConnected => State == DesktopRuntimeState.Connected;

    /// <summary>Whether the runtime is connecting.</summary>
    public bool IsConnecting => State == DesktopRuntimeState.Connecting;

    /// <summary>Whether a connect attempt failed while a loaded configuration is still available.</summary>
    public bool CanRetry => State == DesktopRuntimeState.Failed && HasConfiguration;

    /// <summary>Whether the latest snapshot, or a recovered host failure, needs explaining.</summary>
    public bool HasError => _snapshot.Error is not null || _unexpectedFailure || _privilegeFailureKind is not null;

    /// <summary>Whether the current state should be presented as a failure.</summary>
    public bool IsFailed => HasError;

    /// <summary>Whether the runtime is neither busy, connected nor reporting an error.</summary>
    public bool IsIdle => !IsConnected && !IsBusy && !HasError;

    /// <summary>The localized connection state label shared across the shell.</summary>
    public string StateText => State switch
    {
        DesktopRuntimeState.Loading => _text["runtime.state.loading"],
        DesktopRuntimeState.Connecting => _text["runtime.state.connecting"],
        DesktopRuntimeState.Connected => _text["runtime.state.connected"],
        DesktopRuntimeState.Disconnecting => _text["runtime.state.disconnecting"],
        DesktopRuntimeState.Failed => _text["runtime.state.failed"],
        DesktopRuntimeState.Stopped => _text["runtime.state.stopped"],
        _ => HasConfiguration ? _text["runtime.state.ready"] : _text["runtime.state.idle"],
    };

    /// <summary>The contextual explanation for the current connection state.</summary>
    public string StateDetail => State switch
    {
        DesktopRuntimeState.Loading => _text["runtime.detail.loading"],
        DesktopRuntimeState.Connecting => _text["runtime.detail.connecting"],
        DesktopRuntimeState.Connected => _text["runtime.detail.connected"],
        DesktopRuntimeState.Disconnecting => _text["runtime.detail.disconnecting"],
        DesktopRuntimeState.Failed => _text["runtime.detail.failed"],
        DesktopRuntimeState.Stopped => _text["runtime.detail.stopped"],
        _ => HasConfiguration ? _text["runtime.detail.ready"] : _text["runtime.detail.idle"],
    };

    /// <summary>The primary action label for the current state.</summary>
    public string ConnectText => _text[CanRetry ? "runtime.action.retry" : "runtime.action.connect"];

    /// <summary>Text for the disconnect action.</summary>
    public string DisconnectText => _text["runtime.action.disconnect"];

    /// <summary>Text for the cancel action.</summary>
    public string CancelText => _text["runtime.action.cancel"];

    /// <summary>Localized heading for the current runtime error.</summary>
    public string ErrorTitle
    {
        get
        {
            if (_privilegeFailureKind is not null)
            {
                return _text["runtime.error.title.privilege"];
            }

            if (_snapshot.Error is { } error)
            {
                return _text["runtime.error.title." + ErrorKindName(error.Kind)];
            }

            return _unexpectedFailure ? _text["runtime.error.title.unexpected"] : string.Empty;
        }
    }

    /// <summary>Localized explanation of the current runtime error, using the catalog code when available.</summary>
    public string ErrorDetail
    {
        get
        {
            if (_privilegeFailureKind is not null)
            {
                return PrivilegeErrorDetail;
            }

            if (_snapshot.Error is { } error)
            {
                return AppLocalizerCatalog.Texts.ContainsKey(error.Code) ? _text[error.Code] : error.Message;
            }

            return _unexpectedFailure ? _text["runtime.error.detail.unexpected"] : string.Empty;
        }
    }

    /// <summary>Neutral reference details for support and configuration edits.</summary>
    public string ErrorReference
    {
        get
        {
            if (_privilegeFailureKind is not null)
            {
                return "desktop_runtime.privilege_required";
            }

            if (_snapshot.Error is not { } error)
            {
                return string.Empty;
            }

            return string.IsNullOrWhiteSpace(error.Path) ? error.Code : error.Code + " · " + error.Path;
        }
    }

    /// <summary>Whether a neutral reference is available for the current error.</summary>
    public bool HasErrorReference => !string.IsNullOrEmpty(ErrorReference);

    /// <summary>Active carrier label, or a neutral dash before a connection starts.</summary>
    public string CarrierText => CarrierPresentation.FormatActive(_snapshot.Carrier);

    /// <summary>Configured carrier mode and TLS/look caveat from the loaded configuration plan, or empty before a load.</summary>
    public string ConfiguredCarrierText => _snapshot.Configuration?.Carrier is { } plan
        ? CarrierPresentation.Compact(_text, plan)
        : string.Empty;

    /// <summary>All configured carrier plan lines for detail cards, or empty before a load.</summary>
    public string CarrierPlanText => _snapshot.Configuration?.Carrier is { } plan
        ? CarrierPresentation.PlanText(_text, plan)
        : string.Empty;

    /// <summary>Whether the loaded configuration carries a carrier plan projection.</summary>
    public bool HasConfiguredCarrier => _snapshot.Configuration?.Carrier is not null;

    /// <summary>Whether the connected carrier is the configured primary path, a fallback tier or unverified.</summary>
    public string FallbackStateText =>
        CarrierPresentation.ObservedTier(_text, _snapshot.Configuration?.Carrier, _snapshot.Carrier);

    /// <summary>The real loopback entry endpoint, or a neutral dash while it is not listening.</summary>
    public string LocalProxyText => _snapshot.LocalProxy?.Authority ?? "—";

    /// <summary>The runtime-reported active connection count for the loopback entry, or a dash.</summary>
    public string ActiveConnectionsText => _snapshot.LocalProxyActiveConnections is { } count
        ? count.ToString(CultureInfo.InvariantCulture)
        : "—";

    /// <summary>Whether this connection has a system DNS takeover status to display.</summary>
    public bool HasSystemDnsStatus => _snapshot.SystemDns is { Enabled: true };

    /// <summary>Active or inactive system DNS takeover status for this connection.</summary>
    public string SystemDnsStatusText => _snapshot.SystemDns is { Enabled: true } status
        ? status.Active
            ? _text.Format("runtime.systemDns.active", status.Target ?? "—")
            : _text["runtime.systemDns.inactive"]
        : string.Empty;

    /// <summary>Runtime-provided explanation or warning for the system DNS takeover attempt.</summary>
    public string SystemDnsDetailText => _snapshot.SystemDns is { Enabled: true, Message: { Length: > 0 } message } ? message : string.Empty;

    /// <summary>Whether the runtime provided a system DNS warning or explanation to display.</summary>
    public bool HasSystemDnsDetail => !string.IsNullOrEmpty(SystemDnsDetailText);

    /// <summary>Compact TUN state for the shell signal strip and dashboard.</summary>
    public string TunSignalText
    {
        get
        {
            if (_snapshot.Tun is { } tun)
            {
                if (!tun.Enabled)
                {
                    return _text["shell.signal.tun.off"];
                }
                if (tun.Active)
                {
                    string mode = _text[tun.Mode == "full" ? "enum.tun.full" : "enum.tun.split"];
                    return tun.InterfaceName is { Length: > 0 } name
                        ? mode + " · " + name
                        : mode;
                }
                return _text["shell.signal.tun.notRunning"];
            }
            return _snapshot.Configuration is { TunMode: not TunMode.Disabled }
                ? _text["shell.signal.tun.configured"]
                : _text["shell.signal.tun.off"];
        }
    }

    /// <summary>Whether TUN is active on this connection.</summary>
    public bool IsTunSignalActive => _snapshot.Tun is { Active: true };

    /// <summary>Whether TUN is expected but not running (configured, pending or faulted).</summary>
    public bool IsTunSignalWarning => _snapshot.Tun is { Enabled: true, Active: false }
        || (_snapshot.Tun is null && _snapshot.Configuration is { TunMode: not TunMode.Disabled });

    /// <summary>Compact DNS mode/Fake-IP state for the shell signal strip and dashboard.</summary>
    public string DnsSignalText
    {
        get
        {
            if (DnsStatus is { } dns)
            {
                string mode = dns.Mode == "custom" ? _text["enum.dns.custom"] : _text["enum.dns.system"];
                return dns.FakeIpEnabled
                    ? _text.Format("shell.signal.dns.fakeIp", mode)
                    : mode;
            }
            if (_snapshot.Configuration is { } configuration)
            {
                return configuration.UsesCustomDns ? _text["enum.dns.custom"] : _text["enum.dns.system"];
            }
            return _text["shell.signal.notLoaded"];
        }
    }

    /// <summary>Whether DNS protection (resolver active or takeover applied) is verified.</summary>
    public bool IsDnsSignalProtected => DnsStatus is { State: "active" } || _snapshot.SystemDns is { Active: true };

    /// <summary>Whether DNS status reports a fault or a requested takeover that is not active.</summary>
    public bool IsDnsSignalWarning => DnsStatus is { State: "faulted" }
        || _snapshot.SystemDns is { Enabled: true, Active: false };

    /// <summary>Compact rule-set bundle/update state for the shell signal strip and dashboard.</summary>
    public string RuleSetSignalText
    {
        get
        {
            if (RuleSetStatus is { } status)
            {
                if (!status.StoreConfigured)
                {
                    return _text["shell.signal.rules.builtin"];
                }
                if (!string.IsNullOrWhiteSpace(status.LastErrorMessage))
                {
                    return _text["shell.signal.rules.error"];
                }
                if (status.ActiveBundleId is { Length: > 0 } bundle)
                {
                    return status.BundleVersion is { } version
                        ? _text.Format("shell.signal.rules.bundleWithVersion", bundle, version)
                        : bundle;
                }
                return _text["shell.signal.rules.store"];
            }
            if (_snapshot.Configuration is { RuleSetIds.Count: > 0 } configuration)
            {
                return _text.Format("shell.signal.rules.referenced", configuration.RuleSetIds.Count);
            }
            return _snapshot.HasConfiguration ? _text["shell.signal.rules.builtin"] : _text["shell.signal.notLoaded"];
        }
    }

    /// <summary>Whether an active rule-set bundle is loaded from the configured store without a reported error.</summary>
    public bool IsRuleSetSignalActive => RuleSetStatus is { StoreConfigured: true, ActiveBundleId.Length: > 0 } status
        && string.IsNullOrWhiteSpace(status.LastErrorMessage);

    /// <summary>Whether the last rule-set update or hot switch reported an error.</summary>
    public bool IsRuleSetSignalWarning => RuleSetStatus is { } status
        && (!string.IsNullOrWhiteSpace(status.LastErrorMessage) || status.HotSwitchState == "failed");

    /// <summary>Elapsed connected time; the window's one-second tick refreshes this without polling the network.</summary>
    public string UptimeText => _snapshot.Uptime is { } uptime
        ? string.Format(CultureInfo.InvariantCulture, "{0:00}:{1:00}:{2:00}", (long)uptime.TotalHours, uptime.Minutes, uptime.Seconds)
        : "—";

    /// <summary>A compact, non-secret summary of the configuration currently loaded in the runtime.</summary>
    public string ConfigurationSummaryText
    {
        get
        {
            if (_snapshot.Configuration is not { } configuration)
            {
                return string.Empty;
            }

            return string.IsNullOrWhiteSpace(configuration.DefaultPoolId)
                ? _text.Format("runtime.config.summary", configuration.NodeCount, configuration.PoolCount)
                : _text.Format("runtime.config.summaryWithDefault", configuration.NodeCount, configuration.PoolCount, configuration.DefaultPoolId);
        }
    }

    /// <summary>Exit-health summary from real runtime observations; unmeasured values stay explicitly unknown.</summary>
    public string HealthText
    {
        get
        {
            if (!IsConnected || _snapshot.Exits.Count == 0)
            {
                return _text["common.notMeasured"];
            }

            if (_snapshot.Exits.Any(exit => exit.Health == DesktopRuntimeValidationState.Unhealthy))
            {
                return _text["runtime.health.unhealthy"];
            }

            if (_snapshot.Exits.Any(exit => exit.Health == DesktopRuntimeValidationState.Degraded))
            {
                return _text["runtime.health.degraded"];
            }

            return _snapshot.Exits.Count > 0 && _snapshot.Exits.All(exit => exit.Health == DesktopRuntimeValidationState.Healthy)
                ? _text["runtime.health.healthy"]
                : _text["common.notMeasured"];
        }
    }

    /// <summary>Loads a validated document and explicit runtime options into the real runtime and applies the resulting snapshot.</summary>
    public async Task<DesktopRuntimeOperationResult> LoadConfigurationAsync(
        string configurationJson,
        DesktopRuntimeLoadOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configurationJson);
        _unexpectedFailure = false;
        ClearPrivilegeFailure();
        DesktopRuntimeOperationResult result;
        try
        {
            result = await _service.LoadAsync(configurationJson, options, cancellationToken).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            _unexpectedFailure = true;
            result = new DesktopRuntimeOperationResult { Succeeded = false };
        }

        if (result.Succeeded)
        {
            _lastConfigurationJson = configurationJson;
            _lastLoadOptions = options;
        }
        ApplySnapshot(_service.Snapshot);
        return result;
    }

    /// <summary>Loads and connects the configuration passed by an elevated relaunch before the window is shown.</summary>
    public async Task<bool> RestoreElevatedSessionAsync(
        string configurationJson,
        DesktopRuntimeLoadOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configurationJson);
        _suppressRelaunch = true;
        try
        {
            DesktopRuntimeOperationResult loaded = await LoadConfigurationAsync(configurationJson, options, cancellationToken).ConfigureAwait(true);
            if (!loaded.Succeeded)
            {
                return false;
            }
            await ConnectAsync().ConfigureAwait(true);
            return IsConnected;
        }
        finally
        {
            _suppressRelaunch = false;
        }
    }

    private async Task ConnectAsync()
    {
        if (!CanConnect)
        {
            return;
        }

        _unexpectedFailure = false;
        ClearPrivilegeFailure();
        bool privilegeBlocked = false;
        try
        {
            DesktopRuntimePrivilegeRequirement requirement = await GetPrivilegeRequirementAsync().ConfigureAwait(true);
            if (requirement.Required && !requirement.SatisfiedByCurrentProcess)
            {
                await HandlePrivilegeRequirementAsync(requirement).ConfigureAwait(true);
                if (_privilegeFailureKind is not null || !IsConnected)
                {
                    privilegeBlocked = true;
                }
            }
            if (!privilegeBlocked && !IsConnected)
            {
                await _service.ConnectAsync().ConfigureAwait(true);
            }
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            _unexpectedFailure = true;
        }

        ApplySnapshot(_service.Snapshot);
    }

    private async Task<DesktopRuntimePrivilegeRequirement> GetPrivilegeRequirementAsync()
    {
        try
        {
            return await _service.GetPrivilegeRequirementAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return DesktopRuntimePrivilegeRequirement.NotRequired;
        }
    }

    private async Task HandlePrivilegeRequirementAsync(DesktopRuntimePrivilegeRequirement requirement)
    {
        string reasons = string.Join(",", requirement.Reasons);
        ClearPrivilegeFailure();
        if (_suppressRelaunch)
        {
            SetPrivilegeFailure("restartNotElevated", reasons, null);
            return;
        }
        if (!_privilege.CanAutoElevate || _lastConfigurationJson is null)
        {
            SetPrivilegeFailure("manual", reasons, _privilege.ManualLaunchCommand);
            return;
        }
        DesktopPrivilegeRelaunchResult result;
        try
        {
            result = await _privilege.RelaunchElevatedAsync(_lastConfigurationJson, _lastLoadOptions).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            result = new DesktopPrivilegeRelaunchResult(false, false, exception.Message);
        }
        if (result.Started)
        {
            ClearPrivilegeFailure();
            NotifyAll();
            ElevationStarted?.Invoke(this, EventArgs.Empty);
            return;
        }
        if (result.Cancelled)
        {
            SetPrivilegeFailure("cancelled", reasons, null);
        }
        else
        {
            SetPrivilegeFailure("startFailed", reasons, result.Error ?? _privilege.ManualLaunchCommand);
        }
    }

    private string FormatPrivilegeReasons(string rawReasons)
    {
        string[] reasons = rawReasons.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (reasons.Length == 0)
            return _text["runtime.privilege.reason.unknown"];
        var parts = new List<string>(reasons.Length);
        foreach (string reason in reasons)
        {
            parts.Add(reason switch
            {
                "tun" => _text["runtime.privilege.reason.tun"],
                "system-dns" => _text["runtime.privilege.reason.systemDns"],
                "fast-tcp-raw" => _text["runtime.privilege.reason.fastTcpRaw"],
                "fast-tcp-raw-only" => _text["runtime.privilege.reason.fastTcpRawOnly"],
                _ => reason,
            });
        }
        return string.Join(", ", parts);
    }

    private void SetPrivilegeFailure(string kind, string reasons, string? detail)
    {
        _privilegeFailureKind = kind;
        _privilegeFailureReasons = reasons;
        _privilegeFailureDetail = detail;
        NotifyAll();
    }

    private void ClearPrivilegeFailure()
    {
        _privilegeFailureKind = null;
        _privilegeFailureReasons = null;
        _privilegeFailureDetail = null;
    }

    private string PrivilegeErrorDetail
    {
        get
        {
            string prefix = _text.Format("runtime.privilege.required", FormatPrivilegeReasons(_privilegeFailureReasons ?? string.Empty));
            return _privilegeFailureKind switch
            {
                "cancelled" => prefix + " " + _text["runtime.privilege.uacCancelled"],
                "startFailed" => prefix + " " + _text.Format("runtime.privilege.startFailed", _privilegeFailureDetail ?? string.Empty),
                "restartNotElevated" => prefix + " " + _text["runtime.privilege.restartNotElevated"],
                _ => prefix + " " + _text.Format("runtime.privilege.manual", _privilegeFailureDetail ?? string.Empty),
            };
        }
    }

    private async Task DisconnectAsync()
    {
        if (!CanDisconnect)
        {
            return;
        }

        _unexpectedFailure = false;
        try
        {
            await _service.DisconnectAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            _unexpectedFailure = true;
        }

        ApplySnapshot(_service.Snapshot);
    }

    /// <summary>Reads the host status once and refreshes uptime without a network poll.</summary>
    public void Tick()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _service.Refresh();
        DesktopRuntimeSnapshot latest = _service.Snapshot;
        if (latest.Revision != _snapshot.Revision)
        {
            ApplySnapshot(latest);
            return;
        }

        _snapshot = latest;
        OnPropertyChanged(nameof(Snapshot));
        OnPropertyChanged(nameof(UptimeText));
        OnPropertyChanged(nameof(ActiveConnectionsText));
        OnPropertyChanged(nameof(HealthText));
    }

    private void OnRuntimeChanged(DesktopRuntimeSnapshot snapshot)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _dispatcher.Post(() =>
        {
            if (Volatile.Read(ref _disposed) == 0)
            {
                ApplySnapshot(snapshot);
            }
        });
    }

    private void ApplySnapshot(DesktopRuntimeSnapshot snapshot)
    {
        if (snapshot.Revision < _snapshot.Revision)
        {
            return;
        }

        if (snapshot.Revision != _snapshot.Revision)
        {
            _unexpectedFailure = false;
            ClearPrivilegeFailure();
        }

        if (!ReferenceEquals(_snapshot.Configuration, snapshot.Configuration))
        {
            _configurationVersion++;
        }

        _snapshot = snapshot;
        NotifyAll();
    }

    private void NotifyAll()
    {
        OnAllPropertiesChanged();
        ConnectCommand.RaiseCanExecuteChanged();
        DisconnectCommand.RaiseCanExecuteChanged();
        CancelCommand.RaiseCanExecuteChanged();
    }

    private void OnLanguageChanged(object? sender, EventArgs e) => OnAllPropertiesChanged();

    private static string ErrorKindName(DesktopRuntimeErrorKind kind) => kind switch
    {
        DesktopRuntimeErrorKind.UnsupportedCapability => "unsupported",
        DesktopRuntimeErrorKind.Credential => "credential",
        DesktopRuntimeErrorKind.TrustRoot => "trustRoot",
        DesktopRuntimeErrorKind.Dns => "dns",
        DesktopRuntimeErrorKind.Policy => "policy",
        DesktopRuntimeErrorKind.RuleSet => "ruleSet",
        DesktopRuntimeErrorKind.Cancelled => "cancelled",
        DesktopRuntimeErrorKind.InvalidState => "invalidState",
        DesktopRuntimeErrorKind.Disposed => "disposed",
        DesktopRuntimeErrorKind.Startup => "startup",
        DesktopRuntimeErrorKind.Cleanup => "cleanup",
        DesktopRuntimeErrorKind.Unexpected => "unexpected",
        _ => "validation",
    };

    /// <summary>Unsubscribes and releases the owned runtime host.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _service.Changed -= OnRuntimeChanged;
        _text.LanguageChanged -= OnLanguageChanged;
        OnPropertyChanged(nameof(IsDisposed));
        await _service.DisposeAsync().ConfigureAwait(false);
    }
}
