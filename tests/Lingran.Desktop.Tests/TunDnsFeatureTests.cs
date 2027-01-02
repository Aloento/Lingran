using System.Text.Json.Nodes;
using System.Xml.Linq;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Presentation;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

public sealed class TunDnsFeatureTests
{
    private static SettingsPageViewModel Reopened(AppLocalizer text) =>
        new(text, new ClientConfigValidationService(), new LocalConfigFileSource(), new WorkspaceState());

    private static string WithDns(string dnsJson)
    {
        JsonNode root = JsonNode.Parse(DesktopFixtures.ClientJson)!;
        root["dns"] = JsonNode.Parse(dnsJson);
        return root.ToJsonString();
    }

    private static string WithTun(string tunJson)
    {
        JsonNode root = JsonNode.Parse(DesktopFixtures.ClientJson)!;
        root["tun"] = JsonNode.Parse(tunJson);
        return root.ToJsonString();
    }

    [Fact]
    public void Tun_document_defaults_and_edits_bypass_lan_and_mtu_without_touching_other_sections()
    {
        AppLocalizer text = new(AppLanguage.English);
        SettingsPageViewModel settings = Reopened(text);
        settings.EditorText = WithTun("{\"mode\":\"split\",\"routes\":[\"203.0.113.0/24\"]}");
        Assert.True(settings.HasTunEditor);
        Assert.True(settings.IsTunBypassLanEnabled);
        Assert.True(settings.TunBypassLan);
        Assert.Equal(1400m, settings.TunMtuValue);
        Assert.True(settings.IsTunMtuEnabled);
        Assert.Contains("203.0.113.0/24", settings.TunRouteSummaryText);
        Assert.Equal(text["settings.tun.bypass.summary.on"], settings.TunBypassSummaryText);
        Assert.NotEmpty(settings.TunPlatformHint);

        settings.TunBypassLan = false;
        JsonNode tun = JsonNode.Parse(settings.EditorText)!["tun"]!;
        Assert.False(tun["bypassLan"]!.GetValue<bool>());
        Assert.Equal("split", tun["mode"]!.GetValue<string>());
        Assert.True(JsonNode.Parse(settings.EditorText)!["nodes"] is JsonArray);
        Assert.Equal(text["settings.tun.bypass.summary.off"], settings.TunBypassSummaryText);
        Assert.False(settings.IsTunBypassEffective);

        settings.TunMtuValue = 1460m;
        Assert.Equal(1460, JsonNode.Parse(settings.EditorText)!["tun"]!["mtu"]!.GetValue<int>());
        Assert.Equal(1460m, settings.TunMtuValue);
        settings.ValidateCommand.Execute(null);
        Assert.True(settings.IsValidResult);
        Assert.Empty(settings.DiagnosticRows);

        // Out-of-range values never reach the document and the bound field snaps back.
        settings.TunMtuValue = 1600m;
        Assert.Equal(1460, JsonNode.Parse(settings.EditorText)!["tun"]!["mtu"]!.GetValue<int>());
        Assert.Equal(1460m, settings.TunMtuValue);

        settings.SelectedTunMode = settings.TunModeOptions.Single(option => option.Key == "disabled");
        tun = JsonNode.Parse(settings.EditorText)!["tun"]!;
        Assert.Equal("disabled", tun["mode"]!.GetValue<string>());
        Assert.Null(tun["bypassLan"]);
        Assert.Null(tun["mtu"]);
        Assert.Null(tun["routes"]);
        Assert.Equal(text["settings.tun.routes.summary.disabled"], settings.TunRouteSummaryText);
        Assert.Equal(text["settings.tun.bypass.summary.disabled"], settings.TunBypassSummaryText);
    }

    [Fact]
    public void Tun_document_rejects_malformed_bypass_and_mtu_shapes()
    {
        AppLocalizer text = new(AppLanguage.English);
        SettingsPageViewModel settings = Reopened(text);
        settings.EditorText = "{\"tun\":{\"mode\":\"full\",\"bypassLan\":\"yes\"}}";
        Assert.False(settings.HasTunEditor);
        Assert.Equal(text["settings.tun.unavailable.shape"], settings.TunEditorUnavailableText);

        settings.EditorText = "{\"tun\":{\"mode\":\"full\",\"mtu\":\"1400\"}}";
        Assert.False(settings.HasTunEditor);

        settings.EditorText = "{\"tun\":{\"mode\":\"full\",\"mtu\":1400,\"bypassLan\":false}}";
        Assert.True(settings.HasTunEditor);
        Assert.False(settings.TunBypassLan);
        Assert.Equal(1400m, settings.TunMtuValue);
        Assert.Contains("0.0.0.0/0", settings.TunRouteSummaryText);
    }

    [Fact]
    public void Dns_editor_projects_pools_fakeip_and_edits_mode_default_pool_and_prefixes()
    {
        AppLocalizer text = new(AppLanguage.English);
        SettingsPageViewModel settings = Reopened(text);
        settings.EditorText = DesktopFixtures.ClientJson;
        Assert.True(settings.HasDnsEditor);
        Assert.False(settings.IsDnsCustomMode);
        Assert.Equal("system", settings.SelectedDnsMode?.Key);
        Assert.False(settings.HasDnsPools);
        Assert.False(settings.ShowDnsPoolsEmpty);
        Assert.False(settings.DnsFakeIpEnabled);
        Assert.False(settings.IsDnsFakeIpEditable);
        Assert.Equal(text["settings.dns.plan.system"].Replace("{0}", text["enum.dns.system"]), settings.DnsPlanSummaryText);

        settings.SelectedDnsMode = settings.DnsModeOptions.Single(option => option.Key == "custom");
        Assert.Equal("custom", JsonNode.Parse(settings.EditorText)!["dns"]!["mode"]!.GetValue<string>());
        Assert.True(settings.IsDnsCustomMode);
        Assert.True(settings.ShowDnsPoolsEmpty);
        Assert.True(settings.ShowDnsDefaultPoolMissing);
        Assert.Equal(text["settings.dns.pools.empty"], settings.DnsPoolsEmptyText);
        settings.ValidateCommand.Execute(null);
        Assert.True(settings.IsInvalidResult);
        Assert.Contains(settings.DiagnosticRows, row => row.Path == "$.dns.pools");
        Assert.Contains(settings.DiagnosticRows, row => row.Path == "$.dns.defaultPool");

        settings.EditorText = WithDns("{\"mode\":\"custom\",\"pools\":[{\"id\":\"main\",\"upstreams\":[{\"type\":\"doh\",\"url\":\"https://dns.example/dns-query\"},{\"type\":\"udp\",\"address\":\"203.0.113.53\",\"port\":5353}]},{\"id\":\"backup\",\"upstreams\":[{\"type\":\"dot\",\"host\":\"dns2.example\",\"port\":853}]}],\"defaultPool\":\"main\",\"fakeIp\":{\"enabled\":true,\"prefixes\":[\"198.18.0.0/15\"]}}");
        Assert.True(settings.HasDnsPools);
        Assert.False(settings.ShowDnsPoolsEmpty);
        Assert.False(settings.ShowDnsDefaultPoolMissing);
        Assert.Equal(2, settings.DnsPools.Count);
        Assert.True(settings.DnsPools[0].IsDefault);
        Assert.Contains("DoH · https://dns.example/dns-query", settings.DnsPools[0].UpstreamsText);
        Assert.Contains("UDP · 203.0.113.53:5353", settings.DnsPools[0].UpstreamsText);
        Assert.Contains("DoT · dns2.example:853", settings.DnsPools[1].UpstreamsText);
        Assert.Equal("main", settings.SelectedDnsDefaultPool?.Key);
        Assert.True(settings.DnsFakeIpEnabled);
        Assert.True(settings.IsDnsFakeIpEditable);
        Assert.Equal("198.18.0.0/15", settings.DnsFakeIpPrefixesText);
        Assert.False(settings.ShowDnsFakeIpPrefixesError);
        settings.ValidateCommand.Execute(null);
        Assert.True(settings.IsValidResult);

        settings.SelectedDnsDefaultPool = settings.DnsDefaultPoolOptions.Single(option => option.Key == "backup");
        Assert.Equal("backup", JsonNode.Parse(settings.EditorText)!["dns"]!["defaultPool"]!.GetValue<string>());
        Assert.Equal("backup", settings.DnsPools.Single(pool => pool.IsDefault).Id);
        settings.SelectedDnsDefaultPool = settings.DnsDefaultPoolOptions.Single(option => option.Key.Length == 0);
        Assert.Null(JsonNode.Parse(settings.EditorText)!["dns"]!.AsObject()["defaultPool"]);
        Assert.True(settings.ShowDnsDefaultPoolMissing);

        settings.DnsFakeIpEnabled = false;
        JsonNode fakeIp = JsonNode.Parse(settings.EditorText)!["dns"]!["fakeIp"]!;
        Assert.False(fakeIp["enabled"]!.GetValue<bool>());
        Assert.Null(fakeIp.AsObject()["prefixes"]);
        Assert.False(settings.IsDnsFakeIpPrefixesEnabled);
        settings.DnsFakeIpEnabled = true;
        Assert.True(settings.ShowDnsFakeIpPrefixesError);
        Assert.Equal(text["settings.dns.fakeIp.prefixes.required"], settings.DnsFakeIpPrefixesErrorText);
        settings.DnsFakeIpPrefixesText = "198.18.0.0/15, fd00:198::/48";
        settings.ApplyDnsFakeIpPrefixesCommand.Execute(null);
        JsonArray prefixes = JsonNode.Parse(settings.EditorText)!["dns"]!["fakeIp"]!["prefixes"]!.AsArray();
        Assert.Equal(["198.18.0.0/15", "fd00:198::/48"], prefixes.Select(node => node!.GetValue<string>()).ToArray());
        Assert.False(settings.ShowDnsFakeIpPrefixesError);

        settings.SelectedDnsMode = settings.DnsModeOptions.Single(option => option.Key == "system");
        JsonObject dns = JsonNode.Parse(settings.EditorText)!["dns"]!.AsObject();
        Assert.Equal("system", dns["mode"]!.GetValue<string>());
        Assert.Null(dns["pools"]);
        Assert.Null(dns["defaultPool"]);
        Assert.Null(dns["fakeIp"]);
        Assert.False(settings.HasDnsPools);
        Assert.False(settings.DnsFakeIpEnabled);
        settings.ValidateCommand.Execute(null);
        Assert.True(settings.IsValidResult);
    }

    [Fact]
    public void Dns_editor_reports_unreadable_documents_without_losing_the_rest_of_the_editor()
    {
        AppLocalizer text = new(AppLanguage.English);
        SettingsPageViewModel settings = Reopened(text);
        settings.EditorText = "{";
        Assert.False(settings.HasDnsEditor);
        Assert.True(settings.ShowDnsEditorUnavailable);
        Assert.Equal(text["settings.dns.unavailable.json"], settings.DnsEditorUnavailableText);

        settings.EditorText = "[]";
        Assert.False(settings.HasDnsEditor);
        Assert.Equal(text["settings.dns.unavailable.shape"], settings.DnsEditorUnavailableText);

        settings.EditorText = "{\"dns\":{\"mode\":\"custom\",\"pools\":\"not-an-array\"}}";
        Assert.False(settings.HasDnsEditor);
        Assert.Equal(text["settings.dns.unavailable.shape"], settings.DnsEditorUnavailableText);

        settings.EditorText = "{\"dns\":{\"mode\":\"custom\",\"pools\":[{\"id\":\"main\",\"upstreams\":[{\"type\":\"doh\"}]}]}}";
        Assert.False(settings.HasDnsEditor);

        settings.EditorText = "{\"nodes\":[{\"id\":\"a\"}]}";
        Assert.True(settings.HasDnsEditor);
        Assert.Equal("system", settings.SelectedDnsMode?.Key);
        Assert.True(JsonNode.Parse(settings.EditorText)!["nodes"] is JsonArray);
    }

    [Fact]
    public async Task Dns_posture_and_takeover_status_report_system_custom_and_runtime_states()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            SettingsPageViewModel settings = shell.Settings;
            settings.EditorText = DesktopFixtures.ClientJson;
            Assert.Equal(text["settings.dns.posture.systemNoTakeover"], settings.DnsPostureText);
            Assert.True(settings.IsDnsPostureWarning);
            Assert.False(settings.IsDnsPostureProtected);
            Assert.Equal(text["settings.dns.takeover.off"], settings.DnsTakeoverStatusText);

            settings.SystemDnsEnabled = true;
            Assert.Equal(text["settings.dns.posture.systemTakeoverInvalid"], settings.DnsPostureText);
            Assert.True(settings.IsDnsPostureWarning);
            Assert.Equal(text["settings.dns.takeover.pending"], settings.DnsTakeoverStatusText);

            settings.EditorText = WithDns("{\"mode\":\"custom\",\"pools\":[{\"id\":\"main\",\"upstreams\":[{\"type\":\"doh\",\"url\":\"https://dns.example/dns-query\"}]}],\"defaultPool\":\"main\"}");
            Assert.Equal(text["settings.dns.posture.customTakeover"], settings.DnsPostureText);
            Assert.True(settings.IsDnsPostureProtected);
            Assert.False(settings.IsDnsPostureWarning);

            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Connected,
                SystemDns = new DesktopRuntimeSystemDns
                {
                    Enabled = true, Active = true, Target = "Ethernet", Message = "DNS listeners active.",
                },
                Configuration = new DesktopRuntimeConfigSummary
                {
                    NodeCount = 2, PoolCount = 1, LocalProxyPort = 1080, UsesCustomDns = true,
                },
            });
            Assert.Contains("Ethernet", settings.DnsTakeoverStatusText);
            Assert.Equal("DNS listeners active.", settings.DnsTakeoverDetailText);
            Assert.True(settings.HasDnsTakeoverDetail);
            Assert.Contains(text["enum.dns.custom"], settings.DnsStatusText);

            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Connected,
                SystemDns = new DesktopRuntimeSystemDns { Enabled = true, Active = false, Message = "Access denied." },
                Configuration = new DesktopRuntimeConfigSummary
                {
                    NodeCount = 2, PoolCount = 1, LocalProxyPort = 1080, UsesCustomDns = false,
                },
            });
            Assert.Equal(text["settings.dns.takeover.failed"], settings.DnsTakeoverStatusText);
            Assert.Equal("Access denied.", settings.DnsTakeoverDetailText);
            Assert.Contains(text["enum.dns.system"], settings.DnsStatusText);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

[Fact]
    public async Task Tun_live_plan_reports_runtime_mtu_bypass_and_routes()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            shell.Settings.EditorText = WithTun("{\"mode\":\"split\",\"includeIpv6\":true,\"routes\":[\"203.0.113.0/24\"],\"bypassLan\":false,\"mtu\":1460}");
            shell.Settings.ValidateCommand.Execute(null);
            Assert.True(shell.Settings.IsValidResult);

            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Connected,
                Configuration = new DesktopRuntimeConfigSummary
                {
                    NodeCount = 2, PoolCount = 1, LocalProxyPort = 1080, UsesCustomDns = false,
                    TunMode = Lingran.Config.TunMode.Split, TunIncludeIpv6 = true,
                    TunRoutes = ["203.0.113.0/24"], TunBypassLan = false, TunMtu = 1460,
                },
                Tun = new DesktopRuntimeTun
                {
                    Enabled = true, Active = true, Mode = "split", IncludeIpv6 = true,
                    Tcp = true, Udp = true, Icmp = true, InterfaceName = "Lingran",
                    State = "running", Mtu = 1460, BypassLan = false,
                    CaptureRoutes = ["203.0.113.0/24"], BypassRoutes = ["192.168.0.0/16"], DnsInterceptActive = true,
                },
            });
            Assert.True(shell.Settings.IsTunRuntimeActive);
            Assert.Contains("IPv4 + IPv6", shell.Settings.TunStatusModeText);
            Assert.Contains("1460", shell.Settings.TunLivePlanText);
            Assert.Contains(text["common.disabled"], shell.Settings.TunLivePlanText);
            Assert.Contains("203.0.113.0/24", shell.Settings.TunLivePlanText);
            Assert.Contains("1", shell.Settings.TunLivePlanText);
            Assert.True(shell.Settings.HasTunLivePlan);
            Assert.Contains("split", shell.TunSignalText, StringComparison.OrdinalIgnoreCase);
            Assert.True(shell.IsTunSignalActive);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public void Tun_and_dns_controls_are_bound_accessibly_in_the_settings_view()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "UiSource", "Views", "SettingsView.axaml");
        XDocument document = XDocument.Load(path);
        XNamespace x = "http://schemas.microsoft.com/winfx/2006/xaml";
        List<XElement> all = document.Descendants().ToList();
        XElement ById(string id) => all.Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == id);

        XElement bypass = ById("settings.tun.bypassLan");
        Assert.Equal("ToggleSwitch", bypass.Name.LocalName);
        Assert.Equal("{Binding TunBypassLan, Mode=TwoWay}", (string?)bypass.Attribute("IsChecked"));
        Assert.Equal("{Binding IsTunBypassLanEnabled}", (string?)bypass.Attribute("IsEnabled"));
        Assert.Equal("{Binding #TunBypassLanLabel}", (string?)bypass.Attribute("AutomationProperties.LabeledBy"));

        XElement mtu = ById("settings.tun.mtu");
        Assert.Equal("NumericUpDown", mtu.Name.LocalName);
        Assert.Equal("{Binding TunMtuValue, Mode=TwoWay}", (string?)mtu.Attribute("Value"));
        Assert.Equal("1280", (string?)mtu.Attribute("Minimum"));
        Assert.Equal("1500", (string?)mtu.Attribute("Maximum"));

        XElement mode = ById("settings.dns.mode");
        Assert.Equal("ComboBox", mode.Name.LocalName);
        Assert.Equal("{Binding DnsModeOptions}", (string?)mode.Attribute("ItemsSource"));
        Assert.Equal("{Binding SelectedDnsMode, Mode=TwoWay}", (string?)mode.Attribute("SelectedItem"));

        XElement fakeIp = ById("settings.dns.fakeIp.enabled");
        Assert.Equal("ToggleSwitch", fakeIp.Name.LocalName);
        Assert.Equal("{Binding DnsFakeIpEnabled, Mode=TwoWay}", (string?)fakeIp.Attribute("IsChecked"));
        Assert.Equal("{Binding IsDnsFakeIpEditable}", (string?)fakeIp.Attribute("IsEnabled"));

        XElement prefixes = ById("settings.dns.fakeIp.prefixes");
        Assert.Equal("TextBox", prefixes.Name.LocalName);
        Assert.Equal("{Binding DnsFakeIpPrefixesText, Mode=TwoWay}", (string?)prefixes.Attribute("Text"));
        Assert.NotNull(ById("settings.dns.posture.safe"));
        Assert.NotNull(ById("settings.dns.posture.warn"));
        Assert.NotNull(ById("settings.tun.plan"));
        Assert.NotNull(ById("settings.dns.status"));
    }

    [Fact]
    public void New_tun_and_dns_localized_keys_have_both_languages()
    {
        string[] prefixes =
        [
            "settings.tun.bypassLan.", "settings.tun.mtu.", "settings.tun.routes.summary.",
            "settings.tun.bypass.summary.", "settings.tun.plan.", "settings.dns.",
        ];
        KeyValuePair<string, LocalizedText>[] keys = AppLocalizerCatalog.Texts
            .Where(pair => prefixes.Any(prefix => pair.Key.StartsWith(prefix, StringComparison.Ordinal)))
            .ToArray();
        Assert.NotEmpty(keys);
        Assert.All(keys, pair =>
        {
            Assert.False(string.IsNullOrWhiteSpace(pair.Value.English));
            Assert.False(string.IsNullOrWhiteSpace(pair.Value.Chinese));
            Assert.NotEqual(pair.Value.English, pair.Value.Chinese);
        });
        var chinese = new AppLocalizer(AppLanguage.Chinese);
        Assert.NotEqual("settings.dns.title", chinese["settings.dns.title"]);
        Assert.NotEqual("settings.tun.bypassLan.label", chinese["settings.tun.bypassLan.label"]);
    }
}
