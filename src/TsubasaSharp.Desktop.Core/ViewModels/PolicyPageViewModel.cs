using System.ComponentModel;
using System.Globalization;
using TsubasaSharp.Desktop.Core.Infrastructure;
using TsubasaSharp.Desktop.Core.Localization;
using TsubasaSharp.Desktop.Core.Presentation;
using TsubasaSharp.Desktop.Core.State;
using TsubasaSharp.Desktop.Runtime;
using TsubasaSharp.Policy;

namespace TsubasaSharp.Desktop.Core.ViewModels;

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
    }

    /// <summary>Re-reads the compiled policy snapshot through the shared runtime session.</summary>
    public AsyncRelayCommand RefreshCommand { get; }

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
        string? failure = null;
        try
        {
            snapshot = await _runtime.GetRulesSnapshotAsync(cancellation.Token).ConfigureAwait(true);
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
            OnAllPropertiesChanged();
        });
    }

    private Task Completed()
    {
        _hasLoadedRules = true;
        OnAllPropertiesChanged();
        return Task.CompletedTask;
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
