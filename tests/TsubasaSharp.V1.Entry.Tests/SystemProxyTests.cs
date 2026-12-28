using System.Net;
using TsubasaSharp.V1.Entry.SystemProxy;

namespace TsubasaSharp.V1.Entry.Tests;

public sealed class SystemProxyTests
{
    [Fact]
    public void Endpoint_defaults_to_loopback_7890_and_builds_mixed_urls()
    {
        SystemProxyEndpoint endpoint = SystemProxyEndpoint.Default;
        Assert.Equal(IPAddress.Loopback, endpoint.Address);
        Assert.Equal("127.0.0.1", endpoint.Host);
        Assert.Equal(7890, endpoint.Port);
        Assert.Equal("127.0.0.1:7890", endpoint.HostPort);
        Assert.Equal("http://127.0.0.1:7890", endpoint.HttpProxyUrl);
        Assert.Equal("socks5h://127.0.0.1:7890", endpoint.Socks5ProxyUrl);

        var ipv6 = new SystemProxyEndpoint(IPAddress.IPv6Loopback, 7891);
        Assert.Equal("::1", ipv6.Host);
        Assert.Equal("[::1]:7891", ipv6.HostPort);
        Assert.Equal("http://[::1]:7891", ipv6.HttpProxyUrl);
        Assert.Equal("socks5h://[::1]:7891", ipv6.Socks5ProxyUrl);

        var parsed = new SystemProxyEndpoint("::ffff:127.0.0.1", 1080);
        Assert.Equal("127.0.0.1", parsed.Host);
        Assert.Equal(1080, parsed.Port);
    }

    [Fact]
    public void Endpoint_rejects_non_loopback_hosts_and_invalid_ports()
    {
        Assert.Throws<ArgumentException>(() => new SystemProxyEndpoint("192.0.2.1", 7890));
        Assert.Throws<ArgumentException>(() => new SystemProxyEndpoint("example.test", 7890));
        Assert.Throws<ArgumentException>(() => new SystemProxyEndpoint("::1%1", 7890));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SystemProxyEndpoint(IPAddress.Loopback, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SystemProxyEndpoint(IPAddress.Loopback, 65536));
    }

    [Fact]
    public void Windows_plan_contains_only_current_user_registry_values()
    {
        SystemProxyEndpoint endpoint = SystemProxyEndpoint.Default;
        SystemProxyPlan plan = SystemProxyPlanner.Windows(endpoint);

        Assert.Equal(SystemProxyPlatform.Windows, plan.Platform);
        Assert.Same(endpoint, plan.Endpoint);
        Assert.Empty(plan.Commands);
        Assert.NotEmpty(plan.Notes);
        Assert.Equal(3, plan.Steps.Count);
        const string settingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        var proxyServer = Assert.IsType<SystemProxyRegistrySet>(plan.Steps[0]);
        Assert.Equal(SystemProxyRegistrySet.CurrentUserHive, proxyServer.Hive);
        Assert.Equal("HKEY_CURRENT_USER", proxyServer.Hive);
        Assert.Equal(settingsKey, proxyServer.SubKey);
        Assert.Equal("ProxyServer", proxyServer.Name);
        Assert.Equal(SystemProxyRegistryValueKind.String, proxyServer.Kind);
        Assert.Equal("http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7890", proxyServer.StringValue);
        Assert.Null(proxyServer.DWordValue);

        var bypass = Assert.IsType<SystemProxyRegistrySet>(plan.Steps[1]);
        Assert.Equal("ProxyOverride", bypass.Name);
        Assert.Equal("<local>;localhost;127.0.0.1;::1", bypass.StringValue);

        var enable = Assert.IsType<SystemProxyRegistrySet>(plan.Steps[2]);
        Assert.Equal("ProxyEnable", enable.Name);
        Assert.Equal(SystemProxyRegistryValueKind.DWord, enable.Kind);
        Assert.Equal(1, enable.DWordValue);
        Assert.Null(enable.StringValue);
        Assert.Equal(settingsKey, enable.SubKey);
    }

    [Fact]
    public void Linux_environment_plan_sets_proxy_variables_without_mutating_the_process()
    {
        string? before = Environment.GetEnvironmentVariable("http_proxy");
        SystemProxyPlan plan = SystemProxyPlanner.LinuxEnvironment(SystemProxyEndpoint.Default);

        Assert.Equal(SystemProxyPlatform.LinuxEnvironment, plan.Platform);
        Assert.Empty(plan.Commands);
        Assert.NotEmpty(plan.Notes);
        Assert.Equal(4, plan.Steps.Count);
        string[][] expected =
        [
            ["http_proxy", "http://127.0.0.1:7890"],
            ["https_proxy", "http://127.0.0.1:7890"],
            ["all_proxy", "socks5h://127.0.0.1:7890"],
            ["no_proxy", "localhost,127.0.0.1,::1"],
        ];
        for (int i = 0; i < expected.Length; i++)
        {
            var assignment = Assert.IsType<SystemProxyEnvironmentSet>(plan.Steps[i]);
            Assert.Equal(expected[i][0], assignment.Name);
            Assert.Equal(expected[i][1], assignment.Value);
        }

        Assert.Equal(before, Environment.GetEnvironmentVariable("http_proxy"));
    }

    [Fact]
    public void Linux_gnome_plan_uses_gsettings_argument_vectors()
    {
        SystemProxyPlan plan = SystemProxyPlanner.LinuxGnome(SystemProxyEndpoint.Default);

        Assert.Equal(SystemProxyPlatform.LinuxGnome, plan.Platform);
        Assert.Equal(9, plan.Steps.Count);
        Assert.Equal(9, plan.Commands.Count);
        Assert.All(plan.Steps, step => Assert.Equal("gsettings", Assert.IsType<SystemProxyCommand>(step).FileName));
        string[][] expected =
        [
            ["set", "org.gnome.system.proxy", "use-same-proxy", "false"],
            ["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"],
            ["set", "org.gnome.system.proxy.http", "port", "7890"],
            ["set", "org.gnome.system.proxy.https", "host", "127.0.0.1"],
            ["set", "org.gnome.system.proxy.https", "port", "7890"],
            ["set", "org.gnome.system.proxy.socks", "host", "127.0.0.1"],
            ["set", "org.gnome.system.proxy.socks", "port", "7890"],
            ["set", "org.gnome.system.proxy", "ignore-hosts", "['localhost', '127.0.0.0/8', '::1']"],
            ["set", "org.gnome.system.proxy", "mode", "manual"],
        ];
        for (int i = 0; i < expected.Length; i++)
        {
            var command = Assert.IsType<SystemProxyCommand>(plan.Steps[i]);
            Assert.Equal(expected[i], command.Arguments);
            Assert.Same(command, plan.Commands[i]);
        }
    }

    [Fact]
    public void Macos_plan_passes_the_network_service_as_one_verbatim_argument()
    {
        const string service = "Wi-Fi (office)";
        SystemProxyPlan plan = SystemProxyPlanner.MacOs(SystemProxyEndpoint.Default, service);

        Assert.Equal(SystemProxyPlatform.MacOs, plan.Platform);
        Assert.Equal(7, plan.Steps.Count);
        Assert.Equal(7, plan.Commands.Count);
        Assert.All(plan.Steps, step => Assert.Equal("networksetup", Assert.IsType<SystemProxyCommand>(step).FileName));
        string[][] expected =
        [
            ["-setwebproxy", service, "127.0.0.1", "7890"],
            ["-setsecurewebproxy", service, "127.0.0.1", "7890"],
            ["-setsocksfirewallproxy", service, "127.0.0.1", "7890"],
            ["-setproxybypassdomains", service, "localhost", "127.0.0.1", "::1"],
            ["-setwebproxystate", service, "on"],
            ["-setsecurewebproxystate", service, "on"],
            ["-setsocksfirewallproxystate", service, "on"],
        ];
        for (int i = 0; i < expected.Length; i++)
            Assert.Equal(expected[i], plan.Commands[i].Arguments);

        Assert.Throws<ArgumentException>(() => SystemProxyPlanner.MacOs(SystemProxyEndpoint.Default, "  "));
        Assert.Throws<ArgumentException>(() => SystemProxyPlanner.MacOs(SystemProxyEndpoint.Default, "Wi-Fi\nInjected"));
    }

    [Fact]
    public void Execution_plans_use_the_unbracketed_ipv6_host_and_keep_ports_as_arguments()
    {
        var endpoint = new SystemProxyEndpoint(IPAddress.IPv6Loopback, 1080);
        SystemProxyPlan gnome = SystemProxyPlanner.LinuxGnome(endpoint);
        Assert.Equal("::1", Assert.IsType<SystemProxyCommand>(gnome.Steps[1]).Arguments[3]);
        Assert.Equal("1080", Assert.IsType<SystemProxyCommand>(gnome.Steps[2]).Arguments[3]);
        Assert.Equal("socks5h://[::1]:1080", Assert.IsType<SystemProxyEnvironmentSet>(SystemProxyPlanner.LinuxEnvironment(endpoint).Steps[2]).Value);
        SystemProxyPlan mac = SystemProxyPlanner.MacOs(endpoint, "Thunderbolt Bridge");
        Assert.Equal("::1", mac.Commands[0].Arguments[2]);
        Assert.Equal("1080", mac.Commands[0].Arguments[3]);
        Assert.Equal("http=[::1]:1080;https=[::1]:1080;socks=[::1]:1080", Assert.IsType<SystemProxyRegistrySet>(SystemProxyPlanner.Windows(endpoint).Steps[0]).StringValue);
    }

    [Fact]
    public async Task Command_runner_executes_only_command_steps_in_order()
    {
        SystemProxyPlan plan = SystemProxyPlanner.LinuxGnome(SystemProxyEndpoint.Default);
        var executor = new RecordingExecutor();
        SystemProxyCommandRunResult result = await SystemProxyCommandRunner.ExecuteAsync(plan, executor);

        Assert.True(result.Succeeded);
        Assert.Equal(9, result.ExecutedCommands);
        Assert.Equal(0, result.NonCommandSteps);
        Assert.Null(result.FailedCommand);
        Assert.Equal(0, result.FailedExitCode);
        Assert.Equal(plan.Commands, executor.Executed);

        var windows = new RecordingExecutor();
        SystemProxyCommandRunResult windowsResult = await SystemProxyCommandRunner.ExecuteAsync(SystemProxyPlanner.Windows(SystemProxyEndpoint.Default), windows);
        Assert.True(windowsResult.Succeeded);
        Assert.Equal(0, windowsResult.ExecutedCommands);
        Assert.Equal(3, windowsResult.NonCommandSteps);
        Assert.Empty(windows.Executed);

        var environment = new RecordingExecutor();
        SystemProxyCommandRunResult environmentResult = await SystemProxyCommandRunner.ExecuteAsync(SystemProxyPlanner.LinuxEnvironment(SystemProxyEndpoint.Default), environment);
        Assert.True(environmentResult.Succeeded);
        Assert.Equal(0, environmentResult.ExecutedCommands);
        Assert.Equal(4, environmentResult.NonCommandSteps);
        Assert.Empty(environment.Executed);
    }

    [Fact]
    public async Task Command_runner_counts_non_command_steps_without_applying_them()
    {
        var commands = new SystemProxyPlanStep[]
        {
            new SystemProxyEnvironmentSet("EXAMPLE_PROXY_PLAN_VALUE", "loopback-only"),
            new SystemProxyCommand("example-tool", ["first"]),
            SystemProxyRegistrySet.ForDWordValue("Software\\Example\\Proxy", "ExampleValue", 1),
            new SystemProxyCommand("example-tool", ["second"]),
        };
        var plan = new SystemProxyPlan(SystemProxyPlatform.LinuxGnome, SystemProxyEndpoint.Default, commands);
        var executor = new RecordingExecutor();

        SystemProxyCommandRunResult result = await SystemProxyCommandRunner.ExecuteAsync(plan, executor);

        Assert.True(result.Succeeded);
        Assert.Equal(2, result.ExecutedCommands);
        Assert.Equal(2, result.NonCommandSteps);
        Assert.Equal(["first", "second"], executor.Executed.Select(command => command.Arguments[0]));
    }

    [Fact]
    public async Task Command_runner_stops_at_the_first_nonzero_exit_and_reports_it()
    {
        SystemProxyPlan plan = SystemProxyPlanner.LinuxGnome(SystemProxyEndpoint.Default);
        var executor = new RecordingExecutor(0, 7, 0);

        SystemProxyCommandRunResult result = await SystemProxyCommandRunner.ExecuteAsync(plan, executor);

        Assert.False(result.Succeeded);
        Assert.Equal(2, result.ExecutedCommands);
        Assert.Equal(0, result.NonCommandSteps);
        Assert.Same(plan.Commands[1], result.FailedCommand);
        Assert.Equal(7, result.FailedExitCode);
        Assert.Equal(2, executor.Executed.Count);
        Assert.Same(plan.Commands[1], executor.Executed[1]);
    }

    [Fact]
    public async Task Command_runner_honors_a_pre_canceled_token_without_executing()
    {
        var executor = new RecordingExecutor();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            SystemProxyCommandRunner.ExecuteAsync(SystemProxyPlanner.LinuxGnome(SystemProxyEndpoint.Default), executor, cancellation.Token).AsTask());
        Assert.Empty(executor.Executed);
    }

    [Fact]
    public void Plan_steps_and_commands_are_immutable_after_creation()
    {
        string[] arguments = ["first", "second"];
        var command = new SystemProxyCommand("example-tool", arguments);
        arguments[0] = "changed";
        Assert.Equal(["first", "second"], command.Arguments);
        Assert.Throws<NotSupportedException>(() => ((IList<string>)command.Arguments)[0] = "changed");

        SystemProxyPlan plan = SystemProxyPlanner.LinuxGnome(SystemProxyEndpoint.Default);
        Assert.Throws<NotSupportedException>(() => ((IList<SystemProxyPlanStep>)plan.Steps)[0] = new SystemProxyCommand("x", []));
        Assert.Throws<ArgumentException>(() => new SystemProxyCommand(" ", []));
        Assert.Throws<ArgumentNullException>(() => new SystemProxyCommand("x", ["a", null!]));
    }

    private sealed class RecordingExecutor(params int[] exitCodes) : ISystemProxyCommandExecutor
    {
        public List<SystemProxyCommand> Executed { get; } = [];

        public ValueTask<int> ExecuteAsync(SystemProxyCommand command, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Executed.Add(command);
            int index = Executed.Count - 1;
            int exitCode = index < exitCodes.Length ? exitCodes[index] : 0;
            return ValueTask.FromResult(exitCode);
        }
    }
}