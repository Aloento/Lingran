using System.ComponentModel;
using System.Globalization;
using Lingran.Desktop.Core.Infrastructure;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Runtime;
using Lingran.Policy;

namespace Lingran.Desktop.Core.ViewModels;

/// <summary>Policy page: declared inputs plus the exact compiled rules and pools currently loaded in the real runtime.</summary>
public sealed class PolicyPageViewModel : PageViewModel
{
    private readonly WorkspaceState _workspace;
    private readonly RuntimeSessionViewModel? _runtime;
    private readonly IUiDispatcher _dispatcher;
    private DesktopRuntimeRulesSnapshot? _rules;
    private bool _isLoadingRules;
    private bool _hasLoadedRules;
    private string? _loadFailure;
    private long _rulesVersion = -1;
    private long _configurationVersion;
    private long _generation;
    private CancellationTokenSource? _queryCancellation;
    private bool _disposed;
    private RuntimeRuleSetStatus? _ruleSetStatus;
    private IReadOnlyList<RuntimePolicyHit> _hits = Array.Empty<RuntimePolicyHit>();
    private bool _hasLoadedRuleSetStatus;
    private bool _isRefreshingRuleSets;
    private string? _ruleSetRefreshMessage;
    private bool _ruleSetRefreshFailed;

    /// <summary>Creates the policy page.</summary>
    public PolicyPageViewModel(
        AppLocalizer text,
        WorkspaceState workspace,
        RuntimeSessionViewModel? runtime = null,
        IUiDispatcher? dispatcher = null) : base(text)
    {
        _workspace = workspace ?? throw new ArgumentNullException(nameof(workspace));
        _runtime = runtime;
        _dispatcher = dispatcher ?? new ImmediateUiDispatcher();
        _workspace.PropertyChanged += (_, _) => OnAllPropertiesChanged();
        if (_runtime is not null)
        {
            _configurationVersion = _runtime.ConfigurationVersion;
            _runtime.PropertyChanged += OnRuntimePropertyChanged;
        }
        RefreshCommand = new AsyncRelayCommand(() => RefreshAsync());
        RefreshRuleSetsCommand = new AsyncRelayCommand(RefreshRuleSetsAsync, () => CanRefreshRuleSets);
    }

    /// <summary>Re-reads the compiled policy snapshot through the shared runtime session.</summary>
    public AsyncRelayCommand RefreshCommand { get; }

    /// <summary>Triggers one immediate rule-set check/update and hot switch on the runtime.</summary>
    public AsyncRelayCommand RefreshRuleSetsCommand { get; }

    /// <summary>Heading for the compiled runtime policy card.</summary>
    public string RuntimeTitle => Text["policy.runtime.title"];

    /// <summary>Explains that the card shows the compiled snapshot for the loaded configuration only.</summary>
    public string RuntimeNote => Text["policy.runtime.note"];

    /// <summary>Refresh label for the compiled policy query.</summary>
    public string RuntimeRefreshText => Text["common.refresh"];

    /// <summary>Whether the compiled policy query is running.</summary>
    public bool IsRulesLoading => _isLoadingRules;

    /// <summary>Whether a compiled policy snapshot is available.</summary>
    public bool HasCompiledPolicy => _rules is { IsAvailable: true };

    /// <summary>Whether a completed query reported that no compiled policy is available.</summary>
    public bool ShowRulesUnavailable => _hasLoadedRules && !_isLoadingRules && !HasCompiledPolicy;

    /// <summary>Whether no runtime query has been attempted yet.</summary>
    public bool ShowRulesIdle => !_hasLoadedRules && !_isLoadingRules;

    /// <summary>Loading text for the compiled policy query.</summary>
    public string RulesLoadingText => Text["policy.runtime.loading"];

    /// <summary>Idle text before the first runtime query.</summary>
    public string RulesIdleText => Text["policy.runtime.idle"];

    /// <summary>Truthful reason when no compiled policy is available; never an inferred policy.</summary>
    public string RulesUnavailableText
    {
        get
        {
            if (_loadFailure is not null)
            {
                return _loadFailure;
            }
            if (_runtime is null)
            {
                return Text["policy.runtime.notAttached"];
            }
            if (_rules is { IsAvailable: false } unavailable)
            {
                if (!_runtime.HasConfiguration)
                {
                    return Text["policy.runtime.notLoaded"];
                }
                return string.IsNullOrWhiteSpace(unavailable.UnavailableReason)
                    ? Text["policy.runtime.unavailable"]
                    : Text.Format("policy.runtime.unavailableWithReason", unavailable.UnavailableReason);
            }
            return Text["policy.runtime.unavailable"];
        }
    }

    /// <summary>Compiled policy name, or its id when no name was supplied.</summary>
    public string RuntimePolicyName => _rules is { IsAvailable: true } snapshot
        ? string.IsNullOrWhiteSpace(snapshot.PolicyName) ? snapshot.PolicyId ?? "—" : snapshot.PolicyName
        : string.Empty;

    /// <summary>Policy identifier.</summary>
    public string RuntimePolicyIdText => _rules is { IsAvailable: true } snapshot
        ? Text.Format("policy.runtime.policyId", snapshot.PolicyId ?? "—") : string.Empty;

    /// <summary>Localized compiled policy mode.</summary>
    public string RuntimePolicyModeText => _rules is { IsAvailable: true } snapshot
        ? Text.Format("policy.runtime.mode", ModeText(snapshot.Mode)) : string.Empty;

    /// <summary>Fingerprint of the compiled policy snapshot.</summary>
    public string RuntimePolicyFingerprintText => _rules is { IsAvailable: true } snapshot
        ? Text.Format("policy.runtime.fingerprint", snapshot.Fingerprint ?? "—") : string.Empty;

    /// <summary>Source version reported by the compiler.</summary>
    public string RuntimePolicySourceText => _rules is { IsAvailable: true } snapshot
        ? Text.Format("policy.runtime.sourceVersion", snapshot.SourceVersion ?? "—") : string.Empty;

    /// <summary>Compiled rule count.</summary>
    public string RuntimeRuleCountText => _rules is { IsAvailable: true } snapshot
        ? Text.Format("policy.runtime.ruleCount", snapshot.RuleCount) : string.Empty;

    /// <summary>Pools from the loaded configuration plan with selector and membership metadata.</summary>
    public IReadOnlyList<PolicyPoolRowViewModel> RuntimePools => _rules is { IsAvailable: true } snapshot
        ? snapshot.Pools.Select(pool => new PolicyPoolRowViewModel(
            pool.Id,
            Text.Format("policy.runtime.pool.detail", EnumText.ForSelector(Text, pool.Selector), EnumText.JoinOrDash(pool.Members), pool.ManualNodeId ?? "—"),
            pool.IsDefault ? Text["policy.runtime.pool.default"] : string.Empty)).ToArray()
        : Array.Empty<PolicyPoolRowViewModel>();

    /// <summary>Compiled rules in evaluation order with compiler-provided matcher summaries.</summary>
    public IReadOnlyList<PolicyRuleRowViewModel> RuntimeRules => _rules is { IsAvailable: true } snapshot
        ? snapshot.Rules.Select(rule => new PolicyRuleRowViewModel(
            rule.Index.ToString(CultureInfo.InvariantCulture),
            rule.Id,
            Text.Format("policy.runtime.rule.action", ActionText(rule.ActionKind), rule.TargetId ?? "—"),
            rule.MatcherSummary,
            rule.Description ?? string.Empty,
            rule.IsTerminalMatchAll ? Text["policy.runtime.rule.terminal"] : string.Empty)).ToArray()
        : Array.Empty<PolicyRuleRowViewModel>();

    /// <summary>Whether the compiled snapshot has any explicit rules.</summary>
    public bool HasRuntimeRules => RuntimeRules.Count > 0;

    /// <summary>Whether to show the empty-rule set note for a default-routing compiled policy.</summary>
    public bool ShowRuntimeRulesEmpty => HasCompiledPolicy && !HasRuntimeRules;

    /// <summary>Empty rule-set text for a compiled default-routing policy.</summary>
    public string RuntimeRulesEmptyText => Text["policy.runtime.rulesEmpty"];

    /// <summary>Whether the loaded plan declares pools.</summary>
    public bool HasRuntimePools => RuntimePools.Count > 0;

    /// <summary>Rule-set ids from the loaded plan.</summary>
    public string RuntimeRuleSetsText => _rules is { IsAvailable: true } snapshot
        ? Text.Format("policy.runtime.ruleSets", EnumText.JoinOrDash(snapshot.RuleSetIds)) : string.Empty;

    /// <summary>Compiler and bridge diagnostics for the loaded policy, if any.</summary>
    public IReadOnlyList<string> RuntimeDiagnostics => _rules is { IsAvailable: true } snapshot
        ? snapshot.Diagnostics.Select(diagnostic => diagnostic.Message).ToArray()
        : Array.Empty<string>();

    /// <summary>Whether the compiled snapshot carries diagnostics.</summary>
    public bool HasRuntimeDiagnostics => RuntimeDiagnostics.Count > 0;

    /// <summary>Heading for compiled pool metadata.</summary>
    public string RuntimePoolsTitle => Text["policy.runtime.poolsTitle"];

    /// <summary>Heading for compiled rule metadata.</summary>
    public string RuntimeRulesTitle => Text["policy.runtime.rulesTitle"];

    /// <summary>Heading for compiler diagnostics.</summary>
    public string RuntimeDiagnosticsTitle => Text["policy.runtime.diagnosticsTitle"];
    /// <summary>Heading of the rule-set store and update card.</summary>
    public string RuleSetTitle => Text["policy.rules.title"];
    /// <summary>Explains the difference between the built-in catalog and a configured update store.</summary>
    public string RuleSetNote => Text["policy.rules.note"];
    /// <summary>Label of the immediate check/update action.</summary>
    public string RuleSetRefreshText => Text["policy.rules.refresh"];
    /// <summary>Whether a rule-set check/update is in progress.</summary>
    public bool IsRuleSetRefreshing => _isRefreshingRuleSets;
    /// <summary>Whether the runtime reported rule-set status (feature supported).</summary>
    public bool HasRuleSetStatus => _ruleSetStatus is not null;
    /// <summary>Whether a completed status read found no rule-set feature.</summary>
    public bool ShowRuleSetUnavailable => _hasLoadedRuleSetStatus && _ruleSetStatus is null;
    /// <summary>Truthful reason when rule-set status is unavailable.</summary>
    public string RuleSetUnavailableText
    {
        get
        {
            if (_runtime is null)
            {
                return Text["policy.rules.notAttached"];
            }
            if (!_runtime.HasRuleSetFeature)
            {
                return Text["policy.rules.unsupported"];
            }
            return Text["policy.rules.unavailable"];
        }
    }
    /// <summary>Whether the runtime has no rule-set store configured and uses the built-in catalog.</summary>
    public bool ShowRuleSetStoreMissing => _ruleSetStatus is { StoreConfigured: false };
    /// <summary>Guidance for enabling an update store from Settings.</summary>
    public string RuleSetStoreMissingText => Text["policy.rules.storeMissing"];
    /// <summary>Whether an update store is configured.</summary>
    public bool RuleSetStoreConfigured => _ruleSetStatus is { StoreConfigured: true };
    /// <summary>Compact summary of the active bundle, or the built-in catalog.</summary>
    public string RuleSetSummaryText => _ruleSetStatus is { } status
        ? status.StoreConfigured
            ? Text.Format("policy.rules.summary", status.ActiveBundleId ?? "—",
                status.BundleVersion?.ToString(CultureInfo.InvariantCulture) ?? "—", status.SetCount)
            : Text["policy.rules.builtin"]
        : string.Empty;
    /// <summary>Whether the last rule-set operation reported an error.</summary>
    public bool HasRuleSetError => _ruleSetStatus is { } status
        && (!string.IsNullOrWhiteSpace(status.LastErrorMessage) || !string.IsNullOrWhiteSpace(status.LastErrorCode));
    /// <summary>Last rule-set error message or code.</summary>
    public string RuleSetErrorText => _ruleSetStatus is { } status
        ? Text.Format("policy.rules.errorDetail",
            string.IsNullOrWhiteSpace(status.LastErrorMessage) ? status.LastErrorCode ?? "—" : status.LastErrorMessage)
        : string.Empty;
    /// <summary>Reminder that a failed update keeps the previous active bundle.</summary>
    public string RuleSetErrorRetainedText => Text["policy.rules.errorRetained"];
    /// <summary>Fact rows for the active bundle, timestamps and hot-switch state.</summary>
    public IReadOnlyList<PolicyFactRowViewModel> RuleSetDetailRows
    {
        get
        {
            if (_ruleSetStatus is not { StoreConfigured: true } status)
            {
                return Array.Empty<PolicyFactRowViewModel>();
            }
            return
            [
                new(Text["policy.rules.field.bundle"], status.ActiveBundleId ?? "—"),
                new(Text["policy.rules.field.version"], status.BundleVersion?.ToString(CultureInfo.InvariantCulture) ?? "—"),
                new(Text["policy.rules.field.sets"], status.SetCount.ToString(CultureInfo.InvariantCulture)),
                new(Text["policy.rules.field.updated"], FormatStatusTime(status.UpdatedAtUtc)),
                new(Text["policy.rules.field.activated"], FormatStatusTime(status.ActivatedAtUtc)),
                new(Text["policy.rules.field.lastChecked"], FormatStatusTime(status.LastCheckedAtUtc)),
                new(Text["policy.rules.field.nextCheck"], status.NextCheckAtUtc is { } next ? FormatStatusTime(next) : Text["policy.rules.notScheduled"]),
                new(Text["policy.rules.field.hotSwitch"], HotSwitchText(status.HotSwitchState)),
                new(Text["policy.rules.field.fingerprint"], status.PolicyFingerprint ?? "—"),
                new(Text["policy.rules.field.generation"], status.Generation.ToString(CultureInfo.InvariantCulture)),
            ];
        }
    }
    /// <summary>Label of the refresh-status button.</summary>
    public string RuleSetReloadText => Text["common.refresh"];
    /// <summary>Whether the update action can run now.</summary>
    public bool CanRefreshRuleSets => _runtime is not null && !_runtime.IsDisposed && !_runtime.IsBusy
        && _runtime.HasConfiguration && _ruleSetStatus is { StoreConfigured: true } && !_isRefreshingRuleSets;
    /// <summary>Whether the last manual update produced a message.</summary>
    public bool HasRuleSetRefreshMessage => _ruleSetRefreshMessage is not null;
    /// <summary>Result message of the last manual rule-set update.</summary>
    public string RuleSetRefreshMessageText => _ruleSetRefreshMessage ?? string.Empty;
    /// <summary>Whether the last manual update failed.</summary>
    public bool IsRuleSetRefreshError => _ruleSetRefreshFailed;
    /// <summary>Whether the last manual update succeeded.</summary>
    public bool IsRuleSetRefreshSuccess => _ruleSetRefreshMessage is not null && !_ruleSetRefreshFailed;
    /// <summary>Heading of real recent policy hits.</summary>
    public string HitsTitle => Text["policy.hits.title"];
    /// <summary>Explains that hits come from real runtime evaluation and are bounded.</summary>
    public string HitsNote => Text["policy.hits.note"];
    /// <summary>Real recent hits, newest first.</summary>
    public IReadOnlyList<PolicyHitRowViewModel> RecentHits => _hits
        .OrderByDescending(hit => hit.Sequence)
        .Select(ToHitRow)
        .ToArray();
    /// <summary>Whether any real hit has been recorded.</summary>
    public bool HasRecentHits => _hits.Count > 0;
    /// <summary>Whether a loaded runtime exposes the hit feature but no decision has been recorded yet.</summary>
    public bool ShowHitsEmpty => !HasRecentHits && _runtime is not null && _runtime.HasConfiguration && _runtime.HasRuleSetFeature;
    /// <summary>Whether hit data cannot be shown for a structural reason.</summary>
    public bool ShowHitsUnavailable => !HasRecentHits && !ShowHitsEmpty;
    /// <summary>Truthful reason why hit data is unavailable.</summary>
    public string HitsUnavailableText
    {
        get
        {
            if (_runtime is null)
            {
                return Text["policy.hits.notAttached"];
            }
            if (!_runtime.HasConfiguration)
            {
                return Text["policy.hits.noConfig"];
            }
            if (!_runtime.HasRuleSetFeature)
            {
                return Text["policy.hits.unsupported"];
            }
            return Text["policy.hits.unavailable"];
        }
    }
    /// <summary>Empty-state guidance for a loaded runtime with no recorded decisions.</summary>
    public string HitsEmptyText => Text["policy.hits.empty"];
    /// <summary>Count line for recorded hits.</summary>
    public string HitsCountText => Text.Format("policy.hits.count", _hits.Count);
    /// <summary>Heading of the field guide for reading a hit.</summary>
    public string HitGuideTitle => Text["policy.hits.guide.title"];
    /// <summary>Field guide lines for a hit explanation.</summary>
    public IReadOnlyList<string> HitGuideItems =>
    [
        Text["policy.hits.guide.item1"],
        Text["policy.hits.guide.item2"],
        Text["policy.hits.guide.item3"],
        Text["policy.hits.guide.item4"],
    ];

    /// <summary>Policy-engine heading.</summary>
    public string EngineTitle => Text["policy.engine.title"];

    /// <summary>Policy-engine description.</summary>
    public string EngineBody => Text["policy.engine.body"];

    /// <summary>Engine badge.</summary>
    public string EngineBadge => Text["policy.engine.badge"];

    /// <summary>Heading of declared policy inputs.</summary>
    public string ConfigTitle => Text["policy.config.title"];

    /// <summary>Whether a validated summary exists.</summary>
    public bool HasValidatedConfiguration => _workspace.HasValidatedConfiguration;

    /// <summary>Inverse empty-state flag.</summary>
    public bool HasNoValidatedConfiguration => !HasValidatedConfiguration;

    /// <summary>Empty-state text.</summary>
    public string ConfigEmpty => Text["policy.config.empty"];

    /// <summary>Reminder that the declared inputs come from the validated summary.</summary>
    public string ConfigNote => Text["policy.config.note"];

    /// <summary>Default pool from the validated summary.</summary>
    public string DefaultPoolText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("policy.defaultPool", summary.DefaultPool)
        : string.Empty;

    /// <summary>Rule-set identifiers from the validated summary.</summary>
    public string RuleSetsText => _workspace.ValidatedSummary is { } summary
        ? Text.Format("policy.ruleSets", EnumText.JoinOrDash(summary.RuleSetIds))
        : string.Empty;

    /// <summary>Heading for the missing policy view data.</summary>
    public string MissingTitle => Text["policy.missing.title"];

    /// <summary>Bulleted list of data sources still absent.</summary>
    public string MissingBody =>
        "\u2022 " + Text["policy.missing.item1"] + "\n" +
        "\u2022 " + Text["policy.missing.item2"] + "\n" +
        "\u2022 " + Text["policy.missing.item3"] + "\n" +
        "\u2022 " + Text["policy.missing.item4"];

    /// <summary>The same missing inputs as individual rows for the layout.</summary>
    public IReadOnlyList<string> MissingItems =>
    [
        Text["policy.missing.item1"],
        Text["policy.missing.item2"],
        Text["policy.missing.item3"],
        Text["policy.missing.item4"],
    ];

    /// <summary>Starts the first compiled policy read; runtime configuration changes trigger later reads automatically.</summary>
    public Task InitializeAsync() => _runtime is null ? Completed() : RefreshAsync();

    /// <summary>Reads the compiled policy snapshot, discarding results from superseded configurations or requests.</summary>
    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        if (_runtime is null || _disposed || _runtime.IsDisposed)
        {
            return;
        }

        long version = _runtime.ConfigurationVersion;
        long generation = Interlocked.Increment(ref _generation);
        _queryCancellation?.Cancel();
        _queryCancellation?.Dispose();
        var cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _queryCancellation = cancellation;
        _isLoadingRules = true;
        if (_rulesVersion != version)
        {
            _rules = null;
            _loadFailure = null;
            _hasLoadedRules = false;
        }
        OnAllPropertiesChanged();

        DesktopRuntimeRulesSnapshot? snapshot = null;
        RuntimeRuleSetStatus? status = _ruleSetStatus;
        string? failure = null;
        try
        {
            snapshot = await _runtime.GetRulesSnapshotAsync(cancellation.Token).ConfigureAwait(true);
            if (_runtime.HasRuleSetFeature)
            {
                status = await _runtime.GetRuleSetStatusAsync(cancellation.Token).ConfigureAwait(true) ?? _runtime.RuleSetStatus;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            failure = Text["policy.runtime.cancelled"];
        }
        catch (Exception)
        {
            failure = Text["policy.runtime.error"];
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
            _rules = snapshot;
            _rulesVersion = version;
            _loadFailure = failure;
            _hasLoadedRules = true;
            _isLoadingRules = false;
            _ruleSetStatus = status;
            _hits = _runtime.RecentHits;
            _hasLoadedRuleSetStatus = true;
            RefreshRuleSetsCommand.RaiseCanExecuteChanged();
            OnAllPropertiesChanged();
        });
    }

    private Task Completed()
    {
        _hasLoadedRules = true;
        _hasLoadedRuleSetStatus = true;
        OnAllPropertiesChanged();
        return Task.CompletedTask;
    }

    /// <summary>Triggers one immediate rule-set check/update, reports the result and reloads compiled policy metadata.</summary>
    public async Task RefreshRuleSetsAsync()
    {
        if (_runtime is null || _disposed || _runtime.IsDisposed || !CanRefreshRuleSets)
        {
            return;
        }

        _isRefreshingRuleSets = true;
        _ruleSetRefreshMessage = null;
        _ruleSetRefreshFailed = false;
        OnAllPropertiesChanged();
        RefreshRuleSetsCommand.RaiseCanExecuteChanged();

        DesktopRuntimeOperationResult result;
        try
        {
            result = await _runtime.RefreshRuleSetsAsync().ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            result = new DesktopRuntimeOperationResult { Succeeded = false };
        }

        if (_disposed || _runtime.IsDisposed)
        {
            return;
        }

        _ruleSetStatus = await _runtime.GetRuleSetStatusAsync().ConfigureAwait(true) ?? _runtime.RuleSetStatus;
        _hits = _runtime.RecentHits;
        _hasLoadedRuleSetStatus = true;
        _isRefreshingRuleSets = false;
        _ruleSetRefreshFailed = !result.Succeeded;
        _ruleSetRefreshMessage = result.Succeeded
            ? Text["policy.rules.refreshSuccess"]
            : DescribeRuntimeFailure(result.Error);
        RefreshRuleSetsCommand.RaiseCanExecuteChanged();
        OnAllPropertiesChanged();
        await RefreshAsync().ConfigureAwait(true);
    }

    private string DescribeRuntimeFailure(DesktopRuntimeError? error)
    {
        if (error is null)
        {
            return Text["policy.rules.refreshFailed"];
        }
        if (!string.IsNullOrEmpty(error.Code) && AppLocalizerCatalog.Texts.ContainsKey(error.Code))
        {
            return Text[error.Code];
        }
        return string.IsNullOrWhiteSpace(error.Message) ? Text["policy.rules.refreshFailed"] : error.Message;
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
                _queryCancellation?.Cancel();
            }
            return;
        }
        if (string.IsNullOrEmpty(args.PropertyName)
            || args.PropertyName is nameof(RuntimeSessionViewModel.RuleSetStatus) or nameof(RuntimeSessionViewModel.RecentHits))
        {
            _ruleSetStatus = _runtime.RuleSetStatus;
            _hits = _runtime.RecentHits;
            if (_runtime.HasRuleSetFeature)
            {
                _hasLoadedRuleSetStatus = true;
            }
            RefreshRuleSetsCommand.RaiseCanExecuteChanged();
            OnAllPropertiesChanged();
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
            _queryCancellation?.Cancel();
            return;
        }
        _ = RefreshAsync();
    }

    private PolicyHitRowViewModel ToHitRow(RuntimePolicyHit hit)
    {
        string? address = string.IsNullOrWhiteSpace(hit.DestinationAddress) ? null : hit.DestinationAddress;
        string? target = !string.IsNullOrWhiteSpace(hit.Domain) ? hit.Domain : address;
        if (target is not null && hit.DestinationPort is { } port && address is not null && string.Equals(target, address, StringComparison.Ordinal))
        {
            target = target.Contains(':', StringComparison.Ordinal) && !target.StartsWith('[', StringComparison.Ordinal)
                ? "[" + target + "]:" + port.ToString(CultureInfo.InvariantCulture)
                : target + ":" + port.ToString(CultureInfo.InvariantCulture);
        }
        string action = hit.Action switch
        {
            "route" => Text["policy.hits.action.route"],
            "direct" => Text["policy.hits.action.direct"],
            "block" => Text["policy.hits.action.block"],
            "reject" => Text["policy.hits.action.reject"],
            "dns" => Text["policy.hits.action.dns"],
            _ => hit.Action,
        };
        string source = hit.Source switch
        {
            "tun" => Text["policy.hits.source.tun"],
            "entry" => Text["policy.hits.source.entry"],
            _ => hit.Source,
        };
        return new PolicyHitRowViewModel(
            hit.Sequence.ToString(CultureInfo.InvariantCulture),
            hit.TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture),
            source,
            hit.Protocol.ToUpperInvariant(),
            target ?? Text["policy.hits.noTarget"],
            action,
            string.IsNullOrWhiteSpace(hit.RuleId) ? Text["policy.hits.defaultRule"] : hit.RuleId!,
            string.IsNullOrWhiteSpace(hit.RuleSet) ? Text["policy.hits.noRuleSet"] : hit.RuleSet!,
            string.IsNullOrWhiteSpace(hit.Pool) ? Text["policy.hits.noPool"] : hit.Pool!,
            string.IsNullOrWhiteSpace(hit.Reason) ? Text["policy.hits.noReason"] : hit.Reason!,
            hit.Action is "block" or "reject",
            hit.Action == "route");
    }

    private string HotSwitchText(string state) => state switch
    {
        "active" => Text["policy.rules.hotSwitch.active"],
        "updated" => Text["policy.rules.hotSwitch.updated"],
        "scheduled" => Text["policy.rules.hotSwitch.scheduled"],
        "failed" => Text["policy.rules.hotSwitch.failed"],
        _ => Text["policy.rules.hotSwitch.notConfigured"],
    };

    private static string FormatStatusTime(DateTimeOffset? value) => value is { } time
        ? time.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
        : "—";

    private string ModeText(PolicyMode mode) => mode switch
    {
        PolicyMode.GlobalProxy => Text["policy.runtime.mode.globalProxy"],
        PolicyMode.ExplicitDirect => Text["policy.runtime.mode.explicitDirect"],
        _ => Text["policy.runtime.mode.ruleBased"],
    };

    private string ActionText(PolicyActionKind action) => action switch
    {
        PolicyActionKind.Block => Text["policy.runtime.action.block"],
        PolicyActionKind.Reject => Text["policy.runtime.action.reject"],
        PolicyActionKind.Dns => Text["policy.runtime.action.dns"],
        PolicyActionKind.Route => Text["policy.runtime.action.route"],
        _ => Text["policy.runtime.action.direct"],
    };
}

/// <summary>One compiled exit pool row with its selector, membership and default marker.</summary>
public sealed record PolicyPoolRowViewModel(string Id, string Detail, string DefaultText)
{
    public bool IsDefault => !string.IsNullOrEmpty(DefaultText);
}

/// <summary>One compiled rule row exactly as reported by the policy compiler.</summary>
public sealed record PolicyRuleRowViewModel(
    string Index,
    string Id,
    string ActionText,
    string MatcherText,
    string DescriptionText,
    string TerminalText)
{
    public bool HasDescription => !string.IsNullOrWhiteSpace(DescriptionText);
    public bool IsTerminal => !string.IsNullOrEmpty(TerminalText);
}

/// <summary>One label/value pair shown in the rule-set status card.</summary>
public sealed record PolicyFactRowViewModel(string Label, string Value);

/// <summary>One real policy decision recorded by the runtime, projected for display.</summary>
public sealed record PolicyHitRowViewModel(
    string Sequence,
    string TimeText,
    string SourceText,
    string ProtocolText,
    string TargetText,
    string ActionText,
    string RuleText,
    string RuleSetText,
    string PoolText,
    string ReasonText,
    bool IsBlocked,
    bool IsRouted)
{
    public string SummaryText => $"{ProtocolText} · {TargetText}";

    public string RuleLine => $"{RuleText}  ·  {RuleSetText}";

    public string OutcomeLine => PoolText;

    public bool IsPlain => !IsBlocked && !IsRouted;
}
