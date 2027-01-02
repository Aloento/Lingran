using System.Globalization;
using System.Xml.Linq;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

/// <summary>Deterministic optional-feature runtime port used to verify rule-set status and real hit presentation.</summary>
internal sealed class PolicyFeatureRuntimeService : VisibilityRuntimeService, IRuntimeFeatureService
{
    private readonly List<RuntimePolicyHit> _hits = [];

    public RuntimeDnsStatus? CurrentDnsValue { get; set; }

    public RuntimeRuleSetStatus? CurrentRuleSetsValue { get; set; }

    public RuntimeDnsStatus? CurrentDns => CurrentDnsValue;

    public RuntimeRuleSetStatus? CurrentRuleSets => CurrentRuleSetsValue;

    public IReadOnlyList<RuntimePolicyHit> CurrentHits => _hits;

    public int RuleSetRefreshCalls { get; private set; }

    public Func<Task<DesktopRuntimeOperationResult>>? OnRefreshRuleSets { get; set; }

    public void SetHits(params RuntimePolicyHit[] hits)
    {
        _hits.Clear();
        _hits.AddRange(hits);
    }

    public Task<RuntimeRuleSetStatus> GetRuleSetStatusAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(CurrentRuleSetsValue ?? NotConfigured);

    public async Task<DesktopRuntimeOperationResult> RefreshRuleSetsAsync(CancellationToken cancellationToken = default)
    {
        RuleSetRefreshCalls++;
        return OnRefreshRuleSets is null
            ? new DesktopRuntimeOperationResult { Succeeded = true }
            : await OnRefreshRuleSets();
    }

    public static RuntimeRuleSetStatus NotConfigured => new(
        false, null, null, 0, null, null, null, null, null, null, "not-configured", null, 0);
}

public sealed class PolicyFeatureUiTests
{
    private static DesktopRuntimeSnapshot ConnectedSnapshot() => new()
    {
        State = DesktopRuntimeState.Connected,
        Revision = 1,
        Configuration = new DesktopRuntimeConfigSummary
        {
            NodeCount = 2,
            PoolCount = 1,
            LocalProxyPort = 1080,
            UsesCustomDns = false,
        },
    };

    private static (DesktopShellServices Services, MainWindowViewModel Shell) CreateShell(AppLocalizer text, PolicyFeatureRuntimeService service, TempDirectory temp)
    {
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        return (services, new MainWindowViewModel(services));
    }

    [Fact]
    public async Task Policy_page_reports_store_missing_and_last_error_truthfully()
    {
        using TempDirectory temp = new();
        PolicyFeatureRuntimeService service = new() { CurrentRuleSetsValue = PolicyFeatureRuntimeService.NotConfigured };
        AppLocalizer text = new(AppLanguage.English);
        MainWindowViewModel shell = CreateShell(text, service, temp).Shell;
        try
        {
            PolicyPageViewModel policy = shell.Policy;
            await policy.InitializeAsync();

            Assert.True(policy.HasRuleSetStatus);
            Assert.True(policy.ShowRuleSetStoreMissing);
            Assert.False(policy.RuleSetStoreConfigured);
            Assert.False(policy.ShowRuleSetUnavailable);
            Assert.Equal(text["policy.rules.builtin"], policy.RuleSetSummaryText);
            Assert.Empty(policy.RuleSetDetailRows);
            Assert.False(policy.HasRuleSetError);
            Assert.False(policy.CanRefreshRuleSets);
            Assert.False(policy.RefreshRuleSetsCommand.CanExecute(null));
            Assert.Equal(text["policy.rules.storeMissing"], policy.RuleSetStoreMissingText);

            // No loaded configuration: hits are structurally unavailable, not an empty success state.
            Assert.True(policy.ShowHitsUnavailable);
            Assert.False(policy.ShowHitsEmpty);
            Assert.False(policy.HasRecentHits);
            Assert.Equal(text["policy.hits.noConfig"], policy.HitsUnavailableText);

            service.Publish(ConnectedSnapshot());
            await policy.RefreshAsync();

            // Loaded runtime with the feature but no decisions yet: explicit empty state, no invented hits.
            Assert.False(policy.ShowHitsUnavailable);
            Assert.True(policy.ShowHitsEmpty);
            Assert.False(policy.HasRecentHits);
            Assert.Empty(policy.RecentHits);
            Assert.Equal(text["policy.hits.empty"], policy.HitsEmptyText);
            Assert.False(policy.CanRefreshRuleSets);
            Assert.False(policy.RefreshRuleSetsCommand.CanExecute(null));

            service.CurrentRuleSetsValue = new RuntimeRuleSetStatus(
                true, "bundle-a", 3, 2, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
                null, "ruleSet.feedUnavailable", "Feed returned HTTP 503.", "failed", "fp-1", 4);
            await policy.RefreshAsync();

            Assert.False(policy.ShowRuleSetStoreMissing);
            Assert.True(policy.RuleSetStoreConfigured);
            Assert.Contains("bundle-a", policy.RuleSetSummaryText);
            Assert.Contains("3", policy.RuleSetSummaryText);
            Assert.True(policy.HasRuleSetError);
            Assert.Equal(text.Format("policy.rules.errorDetail", "Feed returned HTTP 503."), policy.RuleSetErrorText);
            Assert.Equal(text["policy.rules.errorRetained"], policy.RuleSetErrorRetainedText);
            Assert.True(policy.CanRefreshRuleSets);
            Assert.True(policy.RefreshRuleSetsCommand.CanExecute(null));
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.hotSwitch"]
                && row.Value == text["policy.rules.hotSwitch.failed"]);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public async Task Policy_page_degrades_cleanly_when_runtime_lacks_feature_or_session()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService plain = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: plain);
        MainWindowViewModel shell = new(services);
        try
        {
            plain.Publish(ConnectedSnapshot());
            await shell.Policy.RefreshAsync();

            Assert.False(shell.Policy.HasRuleSetStatus);
            Assert.True(shell.Policy.ShowRuleSetUnavailable);
            Assert.Equal(text["policy.rules.unsupported"], shell.Policy.RuleSetUnavailableText);
            Assert.True(shell.Policy.ShowHitsUnavailable);
            Assert.Equal(text["policy.hits.unsupported"], shell.Policy.HitsUnavailableText);
            Assert.False(shell.Policy.CanRefreshRuleSets);
            Assert.False(shell.Policy.RefreshRuleSetsCommand.CanExecute(null));
            Assert.Empty(shell.Policy.RuleSetDetailRows);
            Assert.Empty(shell.Policy.RecentHits);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }

        PolicyPageViewModel detached = new(text, new WorkspaceState());
        await detached.InitializeAsync();
        Assert.True(detached.ShowRuleSetUnavailable);
        Assert.Equal(text["policy.rules.notAttached"], detached.RuleSetUnavailableText);
        Assert.True(detached.ShowHitsUnavailable);
        Assert.Equal(text["policy.hits.notAttached"], detached.HitsUnavailableText);
        Assert.False(detached.RefreshRuleSetsCommand.CanExecute(null));
    }

    [Fact]
    public async Task Policy_page_maps_real_hits_newest_first_and_reports_refresh_outcomes()
    {
        using TempDirectory temp = new();
        DateTimeOffset next = new(2027, 1, 2, 12, 30, 0, TimeSpan.Zero);
        RuntimeRuleSetStatus initial = new(
            true, "bundle-a", 3, 2, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
            next, null, null, "active", "fp-1", 7);
        PolicyFeatureRuntimeService service = new() { CurrentRuleSetsValue = initial };
        service.SetHits(
            new RuntimePolicyHit(1, DateTimeOffset.UnixEpoch, "baseline", "builtin", "example.test", "203.0.113.9", 443,
                "tcp", "route", "primary", "baseline match", "tun"),
            new RuntimePolicyHit(2, DateTimeOffset.UnixEpoch, null, null, null, "2001:db8::1", 53,
                "udp", "block", null, "blocked", "entry"));
        AppLocalizer text = new(AppLanguage.English);
        MainWindowViewModel shell = CreateShell(text, service, temp).Shell;
        try
        {
            PolicyPageViewModel policy = shell.Policy;
            service.Publish(ConnectedSnapshot());
            await policy.RefreshAsync();

            Assert.True(policy.HasRecentHits);
            Assert.False(policy.ShowHitsEmpty);
            Assert.False(policy.ShowHitsUnavailable);
            Assert.Equal(text.Format("policy.hits.count", 2), policy.HitsCountText);
            IReadOnlyList<PolicyHitRowViewModel> rows = policy.RecentHits;
            Assert.Equal(2, rows.Count);
            Assert.Equal("2", rows[0].Sequence);
            Assert.Equal("1", rows[1].Sequence);

            Assert.Equal("UDP", rows[0].ProtocolText);
            Assert.Equal("[2001:db8::1]:53", rows[0].TargetText);
            Assert.Equal(text["policy.hits.action.block"], rows[0].ActionText);
            Assert.True(rows[0].IsBlocked);
            Assert.False(rows[0].IsRouted);
            Assert.False(rows[0].IsPlain);
            Assert.Equal(text["policy.hits.defaultRule"], rows[0].RuleText);
            Assert.Equal(text["policy.hits.noRuleSet"], rows[0].RuleSetText);
            Assert.Equal(text["policy.hits.noPool"], rows[0].PoolText);
            Assert.Equal("blocked", rows[0].ReasonText);
            Assert.Equal(text["policy.hits.source.entry"], rows[0].SourceText);

            Assert.Equal("TCP", rows[1].ProtocolText);
            Assert.Equal("example.test", rows[1].TargetText);
            Assert.Equal(text["policy.hits.action.route"], rows[1].ActionText);
            Assert.False(rows[1].IsBlocked);
            Assert.True(rows[1].IsRouted);
            Assert.False(rows[1].IsPlain);
            Assert.Equal("baseline", rows[1].RuleText);
            Assert.Equal("builtin", rows[1].RuleSetText);
            Assert.Contains("baseline", rows[1].RuleLine);
            Assert.Contains("builtin", rows[1].RuleLine);
            Assert.Equal("primary", rows[1].PoolText);
            Assert.Equal("primary", rows[1].OutcomeLine);
            Assert.Equal("baseline match", rows[1].ReasonText);
            Assert.Equal(text["policy.hits.source.tun"], rows[1].SourceText);
            Assert.Equal(DateTimeOffset.UnixEpoch.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture), rows[1].TimeText);

            // Status facts: active bundle, next check in local time and hot-switch wording.
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.bundle"] && row.Value == "bundle-a");
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.version"] && row.Value == "3");
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.hotSwitch"]
                && row.Value == text["policy.rules.hotSwitch.active"]);
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.nextCheck"]
                && row.Value == next.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.generation"] && row.Value == "7");

            // Successful manual update: fake activates a new bundle and reports hot switch; the page reloads metadata.
            DateTimeOffset now = DateTimeOffset.UtcNow;
            service.OnRefreshRuleSets = () =>
            {
                service.CurrentRuleSetsValue = initial with
                {
                    BundleVersion = 4,
                    UpdatedAtUtc = now,
                    LastCheckedAtUtc = now,
                    Generation = 8,
                    HotSwitchState = "updated",
                };
                return Task.FromResult(new DesktopRuntimeOperationResult { Succeeded = true });
            };
            await policy.RefreshRuleSetsAsync();

            Assert.Equal(1, service.RuleSetRefreshCalls);
            Assert.True(policy.IsRuleSetRefreshSuccess);
            Assert.False(policy.IsRuleSetRefreshError);
            Assert.True(policy.HasRuleSetRefreshMessage);
            Assert.Equal(text["policy.rules.refreshSuccess"], policy.RuleSetRefreshMessageText);
            Assert.Contains("version 4", policy.RuleSetSummaryText);
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.hotSwitch"]
                && row.Value == text["policy.rules.hotSwitch.updated"]);
            Assert.True(policy.HasRecentHits);
            Assert.Equal(2, policy.RecentHits.Count);

            // Failed update: localized error, previous bundle still shown, failed hot-switch marker and no lost hits.
            service.OnRefreshRuleSets = () =>
            {
                service.CurrentRuleSetsValue = service.CurrentRuleSetsValue! with
                {
                    LastErrorCode = "ruleSet.feedUnavailable",
                    LastErrorMessage = "Feed returned HTTP 503.",
                    HotSwitchState = "failed",
                };
                return Task.FromResult(new DesktopRuntimeOperationResult
                {
                    Succeeded = false,
                    Error = new DesktopRuntimeError
                    {
                        Kind = DesktopRuntimeErrorKind.RuleSet,
                        Code = "policy.rules.refreshFailed",
                        Message = "raw runtime detail",
                    },
                });
            };
            await policy.RefreshRuleSetsAsync();

            Assert.Equal(2, service.RuleSetRefreshCalls);
            Assert.True(policy.IsRuleSetRefreshError);
            Assert.False(policy.IsRuleSetRefreshSuccess);
            Assert.Equal(text["policy.rules.refreshFailed"], policy.RuleSetRefreshMessageText);
            Assert.True(policy.HasRuleSetError);
            Assert.Equal(text.Format("policy.rules.errorDetail", "Feed returned HTTP 503."), policy.RuleSetErrorText);
            Assert.Contains("version 4", policy.RuleSetSummaryText);
            Assert.Contains("bundle-a", policy.RuleSetSummaryText);
            Assert.Contains(policy.RuleSetDetailRows, row => row.Label == text["policy.rules.field.hotSwitch"]
                && row.Value == text["policy.rules.hotSwitch.failed"]);
            Assert.Equal(2, policy.RecentHits.Count);

            // Unknown error codes surface the sanitized runtime message rather than a catalog key.
            service.OnRefreshRuleSets = () => Task.FromResult(new DesktopRuntimeOperationResult
            {
                Succeeded = false,
                Error = new DesktopRuntimeError
                {
                    Kind = DesktopRuntimeErrorKind.RuleSet,
                    Code = "ruleSet.unknownForUiTest",
                    Message = "Timed out contacting the update feed.",
                },
            });
            await policy.RefreshRuleSetsAsync();
            Assert.Equal("Timed out contacting the update feed.", policy.RuleSetRefreshMessageText);
            Assert.True(policy.IsRuleSetRefreshError);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public void Policy_rules_and_hits_controls_are_bound_and_localized()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "UiSource", "Views", "PolicyView.axaml");
        XDocument document = XDocument.Load(path);
        List<XElement> all = document.Descendants().ToList();
        XElement ById(string id) => all.Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == id);

        List<string> ids = all.Select(element => (string?)element.Attribute("AutomationProperties.AutomationId"))
            .Where(id => !string.IsNullOrEmpty(id)).Select(id => id!).ToList();
        Assert.Equal(ids.Count, ids.Distinct(StringComparer.Ordinal).Count());

        XElement refresh = ById("policy.rules.refresh");
        Assert.Equal("Button", refresh.Name.LocalName);
        Assert.Equal("{Binding RefreshRuleSetsCommand}", (string?)refresh.Attribute("Command"));
        XElement reload = ById("policy.rules.reload");
        Assert.Equal("{Binding RefreshCommand}", (string?)reload.Attribute("Command"));
        Assert.Equal("{Binding RuleSetDetailRows}", (string?)ById("policy.rules.details").Attribute("ItemsSource"));
        Assert.Equal("{Binding HasRuleSetError}", (string?)ById("policy.rules.error").Attribute("IsVisible"));
        Assert.Equal("{Binding ShowRuleSetStoreMissing}", (string?)ById("policy.rules.storeMissing").Attribute("IsVisible"));
        Assert.Equal("{Binding ShowRuleSetUnavailable}", (string?)ById("policy.rules.unavailable").Attribute("IsVisible"));

        XElement list = ById("policy.hits.list");
        Assert.Equal("ItemsControl", list.Name.LocalName);
        Assert.Equal("{Binding RecentHits}", (string?)list.Attribute("ItemsSource"));
        Assert.Equal("{Binding HasRecentHits}", (string?)list.Attribute("IsVisible"));
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        XElement template = list.Descendants().First(e => e.Name.LocalName == "DataTemplate");
        Assert.Equal("vm:PolicyHitRowViewModel", (string?)template.Attribute(x + "DataType"));
        Assert.Equal("{Binding ShowHitsEmpty}", (string?)ById("policy.hits.empty").Attribute("IsVisible"));
        Assert.Equal("{Binding ShowHitsUnavailable}", (string?)ById("policy.hits.unavailable").Attribute("IsVisible"));

        AppLocalizer english = new(AppLanguage.English);
        AppLocalizer chinese = new(AppLanguage.Chinese);
        List<string> keys = AppLocalizerCatalog.Texts.Keys
            .Where(key => key.StartsWith("policy.rules.", StringComparison.Ordinal) || key.StartsWith("policy.hits.", StringComparison.Ordinal))
            .ToList();
        Assert.NotEmpty(keys);
        foreach (string key in keys)
        {
            Assert.NotEqual(key, english[key]);
            Assert.NotEqual(key, chinese[key]);
            Assert.False(string.IsNullOrWhiteSpace(english[key]));
            Assert.False(string.IsNullOrWhiteSpace(chinese[key]));
        }
    }

    [Fact]
    public async Task Dashboard_protection_card_and_settings_hint_reflect_live_tun_dns_rules_state()
    {
        using TempDirectory temp = new();
        DateTimeOffset nextCheck = DateTimeOffset.UtcNow.AddHours(1);
        RuntimeRuleSetStatus active = new(
            true, "bundle-eu", 5, 3, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
            nextCheck, null, null, "active", "fp-2", 9);
        PolicyFeatureRuntimeService service = new()
        {
            CurrentDnsValue = new RuntimeDnsStatus("system", "active", true, true, true, 2, null),
            CurrentRuleSetsValue = active,
        };
        AppLocalizer text = new(AppLanguage.English);
        MainWindowViewModel shell = CreateShell(text, service, temp).Shell;
        try
        {
            service.Publish(ConnectedSnapshot() with
            {
                Revision = 2,
                Tun = new DesktopRuntimeTun { Enabled = true, Active = true, Mode = "full", InterfaceName = "Lingran0" },
            });

            DashboardPageViewModel dashboard = shell.Dashboard;
            Assert.Equal(text["dashboard.protection.title"], dashboard.ProtectionTitle);
            Assert.Contains("Full", dashboard.ProtectionTunText);
            Assert.Contains("Lingran0", dashboard.ProtectionTunText);
            Assert.True(dashboard.IsProtectionTunActive);
            Assert.False(dashboard.IsProtectionTunWarning);
            Assert.False(dashboard.IsProtectionTunNeutral);
            Assert.Contains("Fake-IP", dashboard.ProtectionDnsText);
            Assert.True(dashboard.IsProtectionDnsProtected);
            Assert.False(dashboard.IsProtectionDnsWarning);
            Assert.Contains("bundle-eu", dashboard.ProtectionRulesText);
            Assert.Contains("5", dashboard.ProtectionRulesText);
            Assert.True(dashboard.IsProtectionRulesActive);
            Assert.False(dashboard.IsProtectionRulesWarning);
            Assert.False(dashboard.IsProtectionRulesNeutral);

            // The Settings store field repeats the live runtime rule-set state in compact form.
            Assert.True(shell.Settings.HasRuleSetStoreLiveText);
            string expectedActive = text.Format("settings.options.ruleSetStore.live",
                text.Format("shell.signal.rules.bundleWithVersion", "bundle-eu", 5));
            Assert.Equal(expectedActive, shell.Settings.RuleSetStoreLiveText);
            Assert.False(shell.Settings.IsRuleSetStoreLiveError);

            // Navigation wiring: the card buttons select the Policy and Settings modules.
            shell.SelectedItem = shell.NavigationItems.Single(item => item.Section == AppSection.Dashboard);
            dashboard.OpenPolicyCommand.Execute(null);
            Assert.Equal(AppSection.Policy, shell.SelectedItem!.Section);
            shell.SelectedItem = shell.NavigationItems.Single(item => item.Section == AppSection.Dashboard);
            dashboard.OpenSettingsCommand.Execute(null);
            Assert.Equal(AppSection.Settings, shell.SelectedItem!.Section);

            // Failed update: rule-set rows flip to warning and keep the last error visible without invented hits.
            service.CurrentRuleSetsValue = active with
            {
                LastErrorCode = "ruleSet.feedUnavailable",
                LastErrorMessage = "Feed returned HTTP 503.",
                HotSwitchState = "failed",
            };
            service.Publish(ConnectedSnapshot() with { Revision = 3 });
            Assert.Equal(text["shell.signal.rules.error"], dashboard.ProtectionRulesText);
            Assert.True(dashboard.IsProtectionRulesWarning);
            Assert.False(dashboard.IsProtectionRulesActive);
            Assert.True(shell.Settings.IsRuleSetStoreLiveError);
            Assert.Equal(text.Format("settings.options.ruleSetStore.live", text["shell.signal.rules.error"]),
                shell.Settings.RuleSetStoreLiveText);

            // Configured but inactive TUN is a warning, not an active capture.
            service.Publish(ConnectedSnapshot() with
            {
                Revision = 4,
                Tun = new DesktopRuntimeTun { Enabled = true, Active = false, Mode = "split" },
            });
            Assert.True(dashboard.IsProtectionTunWarning);
            Assert.False(dashboard.IsProtectionTunActive);
            Assert.Equal(text["shell.signal.tun.notRunning"], dashboard.ProtectionTunText);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }

        NavigationService navigation = new();
        DashboardPageViewModel detached = new(text, new WorkspaceState(), navigation);
        Assert.Equal(text["shell.signal.notLoaded"], detached.ProtectionTunText);
        Assert.Equal(text["shell.signal.notLoaded"], detached.ProtectionDnsText);
        Assert.Equal(text["shell.signal.notLoaded"], detached.ProtectionRulesText);
        Assert.True(detached.IsProtectionTunNeutral);
        Assert.True(detached.IsProtectionDnsNeutral);
        Assert.True(detached.IsProtectionRulesNeutral);
        detached.OpenPolicyCommand.Execute(null);
        Assert.Equal(AppSection.Policy, navigation.CurrentSection);
    }

    [Fact]
    public void Dashboard_protection_card_and_settings_live_hint_are_bound_and_localized()
    {
        string dashboardPath = Path.Combine(AppContext.BaseDirectory, "UiSource", "Views", "DashboardView.axaml");
        XDocument dashboard = XDocument.Load(dashboardPath);
        List<XElement> all = dashboard.Descendants().ToList();
        XElement ById(string id) => all.Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == id);

        foreach (string key in new[] { "tun", "dns", "rules" })
        {
            XElement row = ById("dashboard.protection." + key);
            Assert.Equal("Border", row.Name.LocalName);
        }
        Assert.Equal("{Binding OpenPolicyCommand}", (string?)ById("dashboard.protection.openPolicy").Attribute("Command"));
        Assert.Equal("{Binding OpenSettingsCommand}", (string?)ById("dashboard.protection.openSettings").Attribute("Command"));
        XDocument settings = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "UiSource", "Views", "SettingsView.axaml"));
        XElement live = settings.Descendants().Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == "settings.options.ruleSetStore.live");
        Assert.Equal("{Binding RuleSetStoreLiveText}", (string?)live.Attribute("Text"));
        Assert.Equal("{Binding HasRuleSetStoreLiveText}", (string?)live.Attribute("IsVisible"));

        AppLocalizer english = new(AppLanguage.English);
        AppLocalizer chinese = new(AppLanguage.Chinese);
        List<string> keys = AppLocalizerCatalog.Texts.Keys
            .Where(key => key.StartsWith("dashboard.protection.", StringComparison.Ordinal)
                || key == "settings.options.ruleSetStore.live")
            .ToList();
        Assert.Equal(10, keys.Count);
        foreach (string key in keys)
        {
            Assert.NotEqual(key, english[key]);
            Assert.NotEqual(key, chinese[key]);
            Assert.False(string.IsNullOrWhiteSpace(english[key]));
            Assert.False(string.IsNullOrWhiteSpace(chinese[key]));
            Assert.NotEqual(english[key], chinese[key]);
        }
        Assert.NotEqual(english.Format("settings.options.ruleSetStore.live", "x"), chinese.Format("settings.options.ruleSetStore.live", "x"));
    }

    [Fact]
    public async Task Tools_snapshot_protection_rows_follow_the_shared_session()
    {
        using TempDirectory temp = new();
        RuntimeRuleSetStatus status = new(
            true, "bundle-ap", 2, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch,
            null, null, null, "active", "fp-3", 4);
        PolicyFeatureRuntimeService service = new()
        {
            CurrentDnsValue = new RuntimeDnsStatus("custom", "active", false, false, false, 0, null),
            CurrentRuleSetsValue = status,
        };
        AppLocalizer text = new(AppLanguage.English);
        MainWindowViewModel shell = CreateShell(text, service, temp).Shell;
        try
        {
            service.Publish(ConnectedSnapshot() with
            {
                Revision = 2,
                Tun = new DesktopRuntimeTun { Enabled = true, Active = true, Mode = "split", InterfaceName = "Lingran1" },
            });
            ToolsPageViewModel tools = shell.Tools;
            Assert.Equal(shell.Runtime.TunSignalText, tools.SnapshotTunText);
            Assert.Equal(shell.Runtime.DnsSignalText, tools.SnapshotDnsText);
            Assert.Equal(shell.Runtime.RuleSetSignalText, tools.SnapshotRulesText);
            Assert.Contains("Lingran1", tools.SnapshotTunText);
            Assert.Contains("Custom", tools.SnapshotDnsText);
            Assert.Contains("bundle-ap", tools.SnapshotRulesText);
            Assert.Equal(text["shell.signal.tun.label"], tools.SnapshotTunLabel);
            Assert.Equal(text["shell.signal.dns.label"], tools.SnapshotDnsLabel);
            Assert.Equal(text["shell.signal.rules.label"], tools.SnapshotRulesLabel);
            Assert.Equal(text["tools.snapshot.protection.title"], tools.SnapshotProtectionTitle);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
        XDocument view = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "UiSource", "Views", "ToolsView.axaml"));
        XElement protection = view.Descendants().Single(e => (string?)e.Attribute("AutomationProperties.AutomationId") == "tools.snapshot.protection");
        Assert.Contains(protection.Descendants(), e => (string?)e.Attribute("Text") == "{Binding SnapshotTunText}");
        Assert.Contains(protection.Descendants(), e => (string?)e.Attribute("Text") == "{Binding SnapshotDnsText}");
        Assert.Contains(protection.Descendants(), e => (string?)e.Attribute("Text") == "{Binding SnapshotRulesText}");
        AppLocalizer chinese = new(AppLanguage.Chinese);
        Assert.NotEqual(text["tools.snapshot.protection.title"], chinese["tools.snapshot.protection.title"]);
    }
};
