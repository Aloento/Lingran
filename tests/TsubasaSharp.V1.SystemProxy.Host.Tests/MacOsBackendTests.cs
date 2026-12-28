using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.SystemProxy.Host.Tests;

public sealed class MacOsBackendTests
{
    private const string Service = "USB LAN";
    private static readonly SystemProxyEndpoint Endpoint = new("127.0.0.1", 7890);

    [Theory]
    [InlineData("")]
    [InlineData(" Wi-Fi")]
    [InlineData("Wi-Fi ")]
    [InlineData("-setwebproxy")]
    [InlineData("Wi-Fi\nEthernet")]
    public void Service_names_that_could_be_options_or_split_arguments_are_rejected(string service)
    {
        var executor = new DelegateProcessExecutor();
        Assert.Throws<ArgumentException>(() => new MacOsProxyBackend(executor, service));
        Assert.Empty(executor.Commands);
    }

    [Fact]
    public void Service_name_length_is_bounded_and_valid_service_is_kept_as_one_argument()
    {
        var executor = new DelegateProcessExecutor();
        Assert.Throws<ArgumentException>(() => new MacOsProxyBackend(executor, new string('s', 256)));
        var backend = new MacOsProxyBackend(executor, "USB LAN");
        Assert.Equal(SystemProxyPlatform.MacOs, backend.Platform);
        Assert.Equal("macos.networksetup:USB LAN", backend.BackendId);
        Assert.Empty(executor.Commands);
    }

    [Fact]
    public async Task Apply_restore_uses_only_validated_networksetup_arguments_and_restores_every_original()
    {
        using var temp = new TempRoot();
        var fake = new FakeNetworksetup();
        var executor = new DelegateProcessExecutor { Handler = fake.Execute };
        var manager = new SystemProxyTransactionManager(new MacOsProxyBackend(executor, Service), temp.Root);
        SystemProxyPlan plan = SystemProxyPlanner.MacOs(Endpoint, Service);

        SystemProxyOperationResult applied = await manager.ApplyAsync(plan);

        Assert.Equal(SystemProxyOutcome.Applied, applied.Outcome);
        Assert.True(fake.WebEnabled);
        Assert.True(fake.SecureEnabled);
        Assert.True(fake.SocksEnabled);
        Assert.Equal("127.0.0.1", fake.WebServer);
        Assert.Equal("127.0.0.1", fake.SecureServer);
        Assert.Equal("127.0.0.1", fake.SocksServer);
        Assert.Equal(7890, fake.WebPort);
        Assert.Equal(7890, fake.SecurePort);
        Assert.Equal(7890, fake.SocksPort);
        Assert.Equal(["localhost", "127.0.0.1", "::1"], fake.Bypass);
        Assert.All(executor.Commands, command => Assert.Equal("networksetup", command.FileName));
        Assert.Equal(7, fake.SetCommands.Count);
        string[][] expectedApply =
        [
            ["-setwebproxy", Service, "127.0.0.1", "7890"],
            ["-setsecurewebproxy", Service, "127.0.0.1", "7890"],
            ["-setsocksfirewallproxy", Service, "127.0.0.1", "7890"],
            ["-setproxybypassdomains", Service, "localhost", "127.0.0.1", "::1"],
            ["-setwebproxystate", Service, "on"],
            ["-setsecurewebproxystate", Service, "on"],
            ["-setsocksfirewallproxystate", Service, "on"],
        ];
        for (int index = 0; index < expectedApply.Length; index++)
            Assert.Equal(expectedApply[index], fake.SetCommands[index]);

        SystemProxyOperationResult restored = await manager.RestoreAsync();

        Assert.Equal(SystemProxyOutcome.Restored, restored.Outcome);
        Assert.Equal(SystemProxySettingsState.Original, restored.ResultingState);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.False(fake.WebEnabled);
        Assert.False(fake.SecureEnabled);
        Assert.False(fake.SocksEnabled);
        Assert.Equal("old.invalid", fake.WebServer);
        Assert.Equal("old.invalid", fake.SecureServer);
        Assert.Equal("old.invalid", fake.SocksServer);
        Assert.Equal(1, fake.WebPort);
        Assert.Equal(1, fake.SecurePort);
        Assert.Equal(1, fake.SocksPort);
        Assert.Equal(["old.invalid"], fake.Bypass);
        Assert.Equal(14, fake.SetCommands.Count);
        string[][] expectedRestore =
        [
            ["-setsocksfirewallproxystate", Service, "off"],
            ["-setsecurewebproxystate", Service, "off"],
            ["-setwebproxystate", Service, "off"],
            ["-setproxybypassdomains", Service, "old.invalid"],
            ["-setsocksfirewallproxy", Service, "old.invalid", "1"],
            ["-setsecurewebproxy", Service, "old.invalid", "1"],
            ["-setwebproxy", Service, "old.invalid", "1"],
        ];
        for (int index = 0; index < expectedRestore.Length; index++)
            Assert.Equal(expectedRestore[index], fake.SetCommands[7 + index]);

        int commandsAfterRestore = executor.Commands.Count;
        Assert.Equal(SystemProxyOutcome.AlreadyRestored, (await manager.RestoreAsync()).Outcome);
        Assert.Equal(commandsAfterRestore, executor.Commands.Count);
    }

    [Fact]
    public async Task Mac_read_parses_networksetup_descriptions_and_missing_bypass_marker()
    {
        var executor = new DelegateProcessExecutor();
        executor.Handler = command => command.Arguments[0] switch
        {
            "-getwebproxy" => new SystemProxyProcessResult(0, "Enabled: Yes\nServer: 192.0.2.10\nPort: 8080\nAuthenticated Proxy Enabled: No\n", ""),
            "-getproxybypassdomains" => new SystemProxyProcessResult(0, "There aren't any bypass domains set on Wi-Fi.\n", ""),
            _ => new SystemProxyProcessResult(1, "", "unexpected"),
        };
        var backend = new MacOsProxyBackend(executor, "Wi-Fi");
        var web = new SystemProxyFieldKey("networksetup:Wi-Fi", "web.endpoint");
        var webEnabled = new SystemProxyFieldKey("networksetup:Wi-Fi", "web.enabled");
        var bypass = new SystemProxyFieldKey("networksetup:Wi-Fi", "bypass.domains");

        SystemProxySettingValue? endpointValue = await backend.ReadAsync(web);
        SystemProxySettingValue? enabledValue = await backend.ReadAsync(webEnabled);
        SystemProxySettingValue? bypassValue = await backend.ReadAsync(bypass);

        Assert.Equal("{\"Host\":\"192.0.2.10\",\"Port\":8080}", endpointValue!.StringValue);
        Assert.Equal("on", enabledValue!.StringValue);
        Assert.Equal("[]", bypassValue!.StringValue);
        Assert.Equal(["-getwebproxy", "Wi-Fi"], executor.Commands[0].Arguments.ToArray());
        Assert.Equal(["-getwebproxy", "Wi-Fi"], executor.Commands[1].Arguments.ToArray());
        Assert.Equal(["-getproxybypassdomains", "Wi-Fi"], executor.Commands[2].Arguments.ToArray());
        Assert.All(executor.Commands, command => Assert.Equal("networksetup", command.FileName));
    }

    [Fact]
    public async Task Mac_write_uses_validated_argument_vectors_and_empty_bypass_marker()
    {
        var executor = new DelegateProcessExecutor { Handler = _ => new SystemProxyProcessResult(0, "", "") };
        var backend = new MacOsProxyBackend(executor, "Wi-Fi");
        var web = new SystemProxyFieldKey("networksetup:Wi-Fi", "web.endpoint");
        var webEnabled = new SystemProxyFieldKey("networksetup:Wi-Fi", "web.enabled");
        var bypass = new SystemProxyFieldKey("networksetup:Wi-Fi", "bypass.domains");

        await backend.WriteAsync(bypass, SystemProxySettingValue.FromString("[]"));
        await backend.WriteAsync(web, SystemProxySettingValue.FromString("{\"Host\":\"127.0.0.1\",\"Port\":7890}"));
        await backend.WriteAsync(webEnabled, SystemProxySettingValue.FromString("on"));
        SystemProxyBackendException invalidEnabled = await Assert.ThrowsAsync<SystemProxyBackendException>(
            () => backend.WriteAsync(webEnabled, SystemProxySettingValue.FromString("maybe")).AsTask());
        SystemProxyBackendException invalidEndpoint = await Assert.ThrowsAsync<SystemProxyBackendException>(
            () => backend.WriteAsync(web, SystemProxySettingValue.FromString("127.0.0.1:7890")).AsTask());

        Assert.Equal(SystemProxyBackendError.InvalidState, invalidEnabled.Error);
        Assert.Equal(SystemProxyBackendError.InvalidState, invalidEndpoint.Error);
        Assert.Equal(3, executor.Commands.Count);
        Assert.Equal(["-setproxybypassdomains", "Wi-Fi", "Empty"], executor.Commands[0].Arguments.ToArray());
        Assert.Equal(["-setwebproxy", "Wi-Fi", "127.0.0.1", "7890"], executor.Commands[1].Arguments.ToArray());
        Assert.Equal(["-setwebproxystate", "Wi-Fi", "on"], executor.Commands[2].Arguments.ToArray());
    }

    [Fact]
    public async Task Mac_malformed_output_and_failed_commands_are_typed_backend_errors()
    {
        var executor = new DelegateProcessExecutor { Handler = _ => new SystemProxyProcessResult(0, "Enabled: Maybe\n", "") };
        var backend = new MacOsProxyBackend(executor, "Wi-Fi");
        var web = new SystemProxyFieldKey("networksetup:Wi-Fi", "web.endpoint");

        SystemProxyBackendException malformed = await Assert.ThrowsAsync<SystemProxyBackendException>(() => backend.ReadAsync(web).AsTask());
        Assert.Equal(SystemProxyBackendError.MalformedOutput, malformed.Error);

        executor.Handler = _ => new SystemProxyProcessResult(9, "", "injected");
        SystemProxyBackendException failed = await Assert.ThrowsAsync<SystemProxyBackendException>(
            () => backend.WriteAsync(web, SystemProxySettingValue.FromString("{\"Host\":\"127.0.0.1\",\"Port\":7890}")).AsTask());
        Assert.Equal(SystemProxyBackendError.CommandFailed, failed.Error);
    }

    [Fact]
    public async Task Plan_for_a_different_network_service_is_refused_before_any_command_or_journal()
    {
        using var temp = new TempRoot();
        var executor = new DelegateProcessExecutor { Handler = _ => new SystemProxyProcessResult(0, "", "") };
        var manager = new SystemProxyTransactionManager(new MacOsProxyBackend(executor, "Other LAN"), temp.Root);

        SystemProxyOperationResult result = await manager.ApplyAsync(SystemProxyPlanner.MacOs(Endpoint, "USB LAN"));

        Assert.Equal(SystemProxyOutcome.Failed, result.Outcome);
        Assert.False(result.Succeeded);
        Assert.Empty(executor.Commands);
        Assert.False(Directory.Exists(manager.JournalDirectory));
    }

    private sealed class FakeNetworksetup
    {
        public bool WebEnabled { get; set; }
        public bool SecureEnabled { get; set; }
        public bool SocksEnabled { get; set; }
        public string WebServer { get; set; } = "old.invalid";
        public string SecureServer { get; set; } = "old.invalid";
        public string SocksServer { get; set; } = "old.invalid";
        public int WebPort { get; set; } = 1;
        public int SecurePort { get; set; } = 1;
        public int SocksPort { get; set; } = 1;
        public string[] Bypass { get; set; } = ["old.invalid"];
        public List<string[]> SetCommands { get; } = [];

        public SystemProxyProcessResult Execute(SystemProxyCommand command)
        {
            if (command.FileName != "networksetup")
                return new SystemProxyProcessResult(127, "", "unexpected executable");
            string[] args = command.Arguments.ToArray();
            if (args.Length < 2 || args[1] != Service)
                return new SystemProxyProcessResult(4, "", "unexpected service");
            switch (args[0])
            {
                case "-getwebproxy":
                    return ProxyOutput(WebEnabled, WebServer, WebPort);
                case "-getsecurewebproxy":
                    return ProxyOutput(SecureEnabled, SecureServer, SecurePort);
                case "-getsocksfirewallproxy":
                    return ProxyOutput(SocksEnabled, SocksServer, SocksPort);
                case "-getproxybypassdomains":
                    return new SystemProxyProcessResult(0, Bypass.Length == 0
                        ? "There aren't any bypass domains set on " + Service + ".\n"
                        : string.Join("\n", Bypass) + "\n", "");
                case "-setwebproxy":
                    if (!TryEndpoint(args, out string webHost, out int webPort)) return Bad();
                    SetCommands.Add(args); WebServer = webHost; WebPort = webPort; return Ok();
                case "-setsecurewebproxy":
                    if (!TryEndpoint(args, out string secureHost, out int securePort)) return Bad();
                    SetCommands.Add(args); SecureServer = secureHost; SecurePort = securePort; return Ok();
                case "-setsocksfirewallproxy":
                    if (!TryEndpoint(args, out string socksHost, out int socksPort)) return Bad();
                    SetCommands.Add(args); SocksServer = socksHost; SocksPort = socksPort; return Ok();
                case "-setwebproxystate":
                    return SetState(args, value => WebEnabled = value);
                case "-setsecurewebproxystate":
                    return SetState(args, value => SecureEnabled = value);
                case "-setsocksfirewallproxystate":
                    return SetState(args, value => SocksEnabled = value);
                case "-setproxybypassdomains":
                    if (args.Length < 3) return Bad();
                    SetCommands.Add(args);
                    Bypass = args[2] == "Empty" && args.Length == 3 ? [] : args[2..];
                    return Ok();
                default:
                    return new SystemProxyProcessResult(3, "", "unexpected networksetup verb");
            }
        }

        private SystemProxyProcessResult SetState(string[] args, Action<bool> set)
        {
            if (args.Length != 3 || args[2] is not ("on" or "off")) return Bad();
            SetCommands.Add(args);
            set(args[2] == "on");
            return Ok();
        }

        private static bool TryEndpoint(string[] args, out string host, out int port)
        {
            host = args.Length == 4 ? args[2] : "";
            port = 0;
            return args.Length == 4 && !string.IsNullOrEmpty(host) && int.TryParse(args[3], out port);
        }

        private static SystemProxyProcessResult ProxyOutput(bool enabled, string server, int port) =>
            new(0, "Enabled: " + (enabled ? "Yes" : "No")
                + "\nServer: " + server
                + "\nPort: " + port.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + "\nAuthenticated Proxy Enabled: No\n", "");

        private static SystemProxyProcessResult Ok() => new(0, "", "");
        private static SystemProxyProcessResult Bad() => new(3, "", "bad synthetic networksetup arguments");
    }
}
