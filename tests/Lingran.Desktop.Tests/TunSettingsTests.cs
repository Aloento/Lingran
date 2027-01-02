using System.Text.Json.Nodes;
using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.Services;
using Lingran.Desktop.Core.State;
using Lingran.Desktop.Core.ViewModels;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Tests;

public sealed class TunSettingsTests
{
    private static SettingsPageViewModel Reopened(AppLocalizer text) =>
        new(text, new ClientConfigValidationService(), new LocalConfigFileSource(), new WorkspaceState());

    [Fact]
    public async Task Tun_settings_edit_mode_ipv6_and_routes_round_trip_through_the_document_and_file()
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
            Assert.True(settings.HasTunEditor);
            Assert.False(settings.ShowTunEditorUnavailable);
            Assert.Equal(["disabled", "split", "full"], settings.TunModeOptions.Select(option => option.Key).ToArray());
            Assert.Equal("disabled", settings.SelectedTunMode?.Key);
            Assert.False(settings.IsTunIncludeIpv6Enabled);
            Assert.False(settings.IsTunRoutesEnabled);
            Assert.False(settings.IsTunRuntimeActive);
            Assert.Equal(text["settings.tun.status.notConnected"], settings.TunStatusText);
            Assert.NotEmpty(settings.TunBoundary);

            settings.SelectedTunMode = settings.TunModeOptions.Single(option => option.Key == "full");
            JsonNode full = JsonNode.Parse(settings.EditorText)!["tun"]!;
            Assert.Equal("full", full["mode"]!.GetValue<string>());
            Assert.True(settings.IsTunIncludeIpv6Enabled);
            Assert.False(settings.IsTunRoutesEnabled);

            settings.TunIncludeIpv6 = true;
            Assert.True(JsonNode.Parse(settings.EditorText)!["tun"]!["includeIpv6"]!.GetValue<bool>());

            settings.SelectedTunMode = settings.TunModeOptions.Single(option => option.Key == "split");
            Assert.True(settings.IsTunRoutesEnabled);
            settings.TunRoutesText = "10.0.0.0/8, 192.168.0.0/16\n2001:db8::/32";
            settings.ApplyTunRoutesCommand.Execute(null);
            JsonNode split = JsonNode.Parse(settings.EditorText)!["tun"]!;
            Assert.Equal("split", split["mode"]!.GetValue<string>());
            Assert.Equal(
                ["10.0.0.0/8", "192.168.0.0/16", "2001:db8::/32"],
                split["routes"]!.AsArray().Select(node => node!.GetValue<string>()).ToArray());
            Assert.Contains("IPv4 + IPv6", settings.TunStatusModeText);
            Assert.Contains("TCP + UDP + ICMP", settings.TunStatusModeText);

            string path = temp.Combine("client-tun.json");
            await File.WriteAllTextAsync(path, settings.EditorText);
            SettingsPageViewModel reopened = Reopened(text);
            await reopened.LoadFromFileAsync(path);
            Assert.Equal("split", reopened.SelectedTunMode?.Key);
            Assert.True(reopened.TunIncludeIpv6);
            Assert.True(reopened.IsTunRoutesEnabled);
            Assert.Equal("10.0.0.0/8\n192.168.0.0/16\n2001:db8::/32", reopened.TunRoutesText);
            Assert.Equal(text["settings.tun.status.noRuntime"], reopened.TunStatusText);

            reopened.ValidateCommand.Execute(null);
            Assert.True(reopened.IsValidResult);
            settings.EditorText = reopened.EditorText;
            settings.ValidateCommand.Execute(null);
            Assert.True(settings.CanLoadIntoRuntime);
            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(1, service.LoadCalls);
            Assert.Contains("\"tun\"", service.LastConfigurationJson!, StringComparison.Ordinal);
            Assert.Contains("2001:db8::/32", service.LastConfigurationJson!, StringComparison.Ordinal);

            settings.SelectedTunMode = settings.TunModeOptions.Single(option => option.Key == "disabled");
            JsonNode disabled = JsonNode.Parse(settings.EditorText)!["tun"]!;
            Assert.Equal("disabled", disabled["mode"]!.GetValue<string>());
            Assert.Null(disabled["includeIpv6"]);
            Assert.Null(disabled["routes"]);
            Assert.False(settings.IsTunIncludeIpv6Enabled);
            Assert.False(settings.IsTunRoutesEnabled);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public void Tun_editor_reports_unreadable_documents_without_losing_the_rest_of_the_editor()
    {
        AppLocalizer text = new(AppLanguage.English);
        SettingsPageViewModel settings = Reopened(text);
        settings.EditorText = "{";
        Assert.False(settings.HasTunEditor);
        Assert.True(settings.ShowTunEditorUnavailable);
        Assert.Equal(text["settings.tun.unavailable.json"], settings.TunEditorUnavailableText);

        settings.EditorText = "[]";
        Assert.False(settings.HasTunEditor);
        Assert.Equal(text["settings.tun.unavailable.shape"], settings.TunEditorUnavailableText);

        settings.EditorText = "{\"tun\":{\"mode\":\"split\",\"routes\":\"not-an-array\"}}";
        Assert.False(settings.HasTunEditor);
        Assert.Equal(text["settings.tun.unavailable.shape"], settings.TunEditorUnavailableText);

        settings.EditorText = "{}";
        Assert.True(settings.HasTunEditor);
        Assert.Equal("disabled", settings.SelectedTunMode?.Key);
        Assert.False(settings.IsTunIncludeIpv6Enabled);
    }

    [Fact]
    public async Task Tun_runtime_options_validate_interface_and_state_directory_and_forward_to_runtime()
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
            settings.TunInterface = "LingranTun2";
            string state = temp.Combine("tun-state");
            settings.TunStateDirectory = state;
            settings.ValidateCommand.Execute(null);
            Assert.False(settings.HasOptionsError);
            Assert.True(settings.CanLoadIntoRuntime);
            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(1, service.LoadCalls);
            Assert.Equal("LingranTun2", service.LastOptions?.TunInterface);
            Assert.Equal(state, service.LastOptions?.TunStateDirectory);

            settings.TunInterface = "bad name";
            Assert.True(settings.HasOptionsError);
            Assert.Contains(settings.TunInterfaceLabel, settings.OptionsErrorText, StringComparison.Ordinal);
            Assert.False(settings.CanLoadIntoRuntime);

            settings.TunInterface = "LingranTun2";
            settings.TunStateDirectory = "relative/tun-state";
            Assert.True(settings.HasOptionsError);
            Assert.Contains(settings.TunStateDirectoryLabel, settings.OptionsErrorText, StringComparison.Ordinal);
            Assert.False(settings.CanLoadIntoRuntime);

            settings.TunStateDirectory = string.Empty;
            Assert.False(settings.HasOptionsError);
            Assert.True(settings.CanLoadIntoRuntime);
            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(2, service.LoadCalls);
            Assert.Null(service.LastOptions?.TunStateDirectory);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }

    [Fact]
    public async Task Tun_status_card_projects_live_mode_families_protocols_and_errors()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            SettingsPageViewModel settings = shell.Settings;
            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Connected,
                Tun = new DesktopRuntimeTun
                {
                    Enabled = true, Active = true, Mode = "split", IncludeIpv6 = true,
                    Tcp = true, Udp = true, Icmp = true, InterfaceName = "Lingran", State = "running",
                },
            });
            Assert.True(settings.IsTunRuntimeActive);
            Assert.Equal(text.Format("settings.tun.status.runningOn", text["enum.tun.split"], "Lingran"), settings.TunStatusText);
            Assert.Contains("IPv4 + IPv6", settings.TunStatusModeText);
            Assert.Contains("TCP + UDP + ICMP", settings.TunStatusModeText);
            Assert.False(settings.HasTunRuntimeDetail);

            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Connected,
                Tun = new DesktopRuntimeTun
                {
                    Enabled = true, Active = false, Mode = "full", IncludeIpv6 = true,
                    Tcp = true, Udp = true, Icmp = true, State = "blocked",
                    ErrorCode = "desktop_runtime.tun_relay_unavailable",
                    Message = "raw runtime message",
                },
            });
            Assert.False(settings.IsTunRuntimeActive);
            Assert.Equal(text["settings.tun.status.notRunning"], settings.TunStatusText);
            Assert.Contains("IPv4 + IPv6", settings.TunStatusModeText);
            Assert.Contains("TCP + UDP + ICMP", settings.TunStatusModeText);
            Assert.True(settings.HasTunRuntimeDetail);
            Assert.Equal(text["desktop_runtime.tun_relay_unavailable"], settings.TunRuntimeDetailText);
            Assert.NotEqual("raw runtime message", settings.TunRuntimeDetailText);

            service.Publish(new DesktopRuntimeSnapshot
            {
                State = DesktopRuntimeState.Connected,
                Tun = new DesktopRuntimeTun
                {
                    Enabled = true, Active = false, Mode = "full", IncludeIpv6 = false,
                    Tcp = true, Udp = true, Icmp = true, State = "faulted",
                    ErrorCode = "tun.unknown_backend_code",
                    Message = "Unlisted runtime error",
                },
            });
            Assert.Equal("Unlisted runtime error", settings.TunRuntimeDetailText);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }
}
