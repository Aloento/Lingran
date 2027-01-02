using Lingran.Desktop.Core.Composition;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Core.ViewModels;

namespace Lingran.Desktop.Tests;

public sealed class SystemDnsSettingsTests
{
    [Fact]
    public async Task Settings_system_dns_defaults_off_validates_state_directory_and_forwards_enabled_options()
    {
        using TempDirectory temp = new();
        VisibilityRuntimeService service = new();
        AppLocalizer text = new(AppLanguage.English);
        DesktopShellServices services = DesktopShellServices.CreateLocal(text, temp.Combine("absent"), runtime: service);
        MainWindowViewModel shell = new(services);
        try
        {
            SettingsPageViewModel settings = shell.Settings;
            Assert.False(settings.SystemDnsEnabled);
            Assert.Equal(text["settings.options.systemDns.label"], settings.SystemDnsLabel);
            Assert.Equal(text["settings.options.systemDns.stateDir.label"], settings.SystemDnsStateDirectoryLabel);
            Assert.NotEmpty(settings.SystemDnsHelp);
            AppLocalizer chinese = new(AppLanguage.Chinese);
            Assert.NotEqual(settings.SystemDnsLabel, chinese["settings.options.systemDns.label"]);
            Assert.NotEqual(settings.SystemDnsHelp, chinese["settings.options.systemDns.help"]);

            settings.EditorText = DesktopFixtures.ClientJson;
            settings.ValidateCommand.Execute(null);
            Assert.True(settings.CanLoadIntoRuntime);
            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(1, service.LoadCalls);
            Assert.NotNull(service.LastOptions);
            Assert.False(service.LastOptions!.EnableSystemDns);
            Assert.Null(service.LastOptions.SystemDnsStateDirectory);
            Assert.Null(service.LastOptions.SystemDnsInterface);
            Assert.Null(service.LastOptions.SystemDnsService);
            Assert.False(settings.CanLoadIntoRuntime);

            settings.SystemDnsStateDirectory = "relative/dns-state";
            Assert.True(settings.HasOptionsError);
            Assert.Contains(settings.SystemDnsStateDirectoryLabel, settings.OptionsErrorText, StringComparison.Ordinal);
            Assert.False(settings.CanLoadIntoRuntime);

            string state = temp.Combine("dns-state");
            settings.SystemDnsStateDirectory = state;
            settings.SystemDnsEnabled = true;
            settings.SystemDnsInterface = "Ethernet";
            settings.SystemDnsService = "Wi-Fi";
            Assert.False(settings.HasOptionsError);
            Assert.Equal(string.Empty, settings.OptionsErrorText);
            Assert.True(settings.CanLoadIntoRuntime);
            await settings.LoadIntoRuntimeCommand.ExecuteAsync();

            Assert.Equal(2, service.LoadCalls);
            Assert.NotNull(service.LastOptions);
            Assert.True(service.LastOptions!.EnableSystemDns);
            Assert.Equal(state, service.LastOptions.SystemDnsStateDirectory);
            Assert.Equal("Ethernet", service.LastOptions.SystemDnsInterface);
            Assert.Equal("Wi-Fi", service.LastOptions.SystemDnsService);
            Assert.False(settings.CanLoadIntoRuntime);

            settings.SystemDnsEnabled = false;
            Assert.True(settings.CanLoadIntoRuntime);
            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(3, service.LoadCalls);
            Assert.False(service.LastOptions!.EnableSystemDns);
            Assert.Equal(state, service.LastOptions.SystemDnsStateDirectory);
            Assert.Equal("Ethernet", service.LastOptions.SystemDnsInterface);
            Assert.Equal("Wi-Fi", service.LastOptions.SystemDnsService);

            settings.SystemDnsStateDirectory = string.Empty;
            settings.SystemDnsInterface = string.Empty;
            settings.SystemDnsService = string.Empty;
            Assert.False(settings.HasOptionsError);
            Assert.True(settings.CanLoadIntoRuntime);
            await settings.LoadIntoRuntimeCommand.ExecuteAsync();
            Assert.Equal(4, service.LoadCalls);
            Assert.Null(service.LastOptions!.SystemDnsStateDirectory);
            Assert.Null(service.LastOptions.SystemDnsInterface);
            Assert.Null(service.LastOptions.SystemDnsService);
        }
        finally
        {
            await shell.Runtime.DisposeAsync();
        }
    }
}
