using System.Diagnostics;
using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.SystemProxy.Host.Tests;

public sealed class LinuxEnvironmentTests
{
    private static readonly string[] EnvNames = ["http_proxy", "https_proxy", "all_proxy", "no_proxy"];

    [Fact]
    public void Overlay_returns_exactly_four_child_assignments_and_never_mutates_the_current_process()
    {
        string[] names = ["http_proxy", "https_proxy", "all_proxy", "no_proxy", "KEEP_ME", "HTTP_PROXY"];
        var parentBefore = names.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        SystemProxyPlan plan = SystemProxyPlanner.LinuxEnvironment(new SystemProxyEndpoint("127.0.0.1", 7890));

        IReadOnlyDictionary<string, string> environment = LinuxEnvironmentProxyOverlay.CreateChildEnvironment(plan);

        Assert.Equal(4, environment.Count);
        Assert.Equal("http://127.0.0.1:7890", environment["http_proxy"]);
        Assert.Equal("http://127.0.0.1:7890", environment["https_proxy"]);
        Assert.Equal("socks5h://127.0.0.1:7890", environment["all_proxy"]);
        Assert.Equal("localhost,127.0.0.1,::1", environment["no_proxy"]);
        Assert.Throws<NotSupportedException>(() => ((IDictionary<string, string>)environment)["http_proxy"] = "changed");
        foreach (string name in names)
            Assert.Equal(parentBefore[name], Environment.GetEnvironmentVariable(name));
    }

    [Fact]
    public void Overlay_formats_ipv6_loopback_as_bracketed_urls()
    {
        SystemProxyPlan plan = SystemProxyPlanner.LinuxEnvironment(new SystemProxyEndpoint("::1", 1080));

        IReadOnlyDictionary<string, string> environment = LinuxEnvironmentProxyOverlay.CreateChildEnvironment(plan);

        Assert.Equal("http://[::1]:1080", environment["http_proxy"]);
        Assert.Equal("http://[::1]:1080", environment["https_proxy"]);
        Assert.Equal("socks5h://[::1]:1080", environment["all_proxy"]);
        Assert.Equal("localhost,127.0.0.1,::1", environment["no_proxy"]);
    }

    [Fact]
    public void Child_start_info_receives_only_the_proxy_variables_and_keeps_unrelated_entries()
    {
        var parentBefore = EnvNames.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        SystemProxyPlan plan = SystemProxyPlanner.LinuxEnvironment(new SystemProxyEndpoint("127.0.0.1", 7890));
        var startInfo = new ProcessStartInfo("synthetic-child.exe");
        startInfo.Environment["KEEP_ME"] = "untouched";
        startInfo.Environment["http_proxy"] = "http://old.invalid:1";
        startInfo.Environment["PATH"] = "synthetic-path";

        LinuxEnvironmentProxyOverlay.ApplyToChildStartInfo(startInfo, plan);

        Assert.Equal("http://127.0.0.1:7890", startInfo.Environment["http_proxy"]);
        Assert.Equal("http://127.0.0.1:7890", startInfo.Environment["https_proxy"]);
        Assert.Equal("socks5h://127.0.0.1:7890", startInfo.Environment["all_proxy"]);
        Assert.Equal("localhost,127.0.0.1,::1", startInfo.Environment["no_proxy"]);
        Assert.Equal("untouched", startInfo.Environment["KEEP_ME"]);
        Assert.Equal("synthetic-path", startInfo.Environment["PATH"]);
        foreach (string name in EnvNames)
            Assert.Equal(parentBefore[name], Environment.GetEnvironmentVariable(name));
    }

    [Fact]
    public void Invalid_environment_plan_is_rejected_before_any_child_start_info_is_changed()
    {
        SystemProxyEndpoint endpoint = new("127.0.0.1", 7890);
        SystemProxyPlan valid = SystemProxyPlanner.LinuxEnvironment(endpoint);
        SystemProxyPlanStep[] steps = valid.Steps.ToArray();
        steps[0] = new SystemProxyEnvironmentSet("http_proxy", "http://192.0.2.10:7890");
        var invalid = new SystemProxyPlan(valid.Platform, valid.Endpoint, steps, valid.Notes);

        SystemProxyPlanRejectedException error = Assert.Throws<SystemProxyPlanRejectedException>(
            () => LinuxEnvironmentProxyOverlay.CreateChildEnvironment(invalid));
        Assert.False(error.Validation.IsValid);

        var startInfo = new ProcessStartInfo("synthetic-child.exe");
        startInfo.Environment["http_proxy"] = "sentinel";
        Assert.Throws<SystemProxyPlanRejectedException>(
            () => LinuxEnvironmentProxyOverlay.ApplyToChildStartInfo(startInfo, invalid));
        Assert.Equal("sentinel", startInfo.Environment["http_proxy"]);
    }

    [Fact]
    public async Task Transaction_manager_refuses_environment_plans_and_creates_no_journal_directory()
    {
        using var temp = new TempRoot();
        var parentBefore = EnvNames.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        var manager = new SystemProxyTransactionManager(new LinuxEnvironmentProxyBackend(), temp.Root);

        SystemProxyOperationResult applied = await manager.ApplyAsync(
            SystemProxyPlanner.LinuxEnvironment(new SystemProxyEndpoint("127.0.0.1", 7890)));

        Assert.Equal(SystemProxyOutcome.Unsupported, applied.Outcome);
        Assert.False(Directory.Exists(manager.JournalDirectory));
        SystemProxyOperationResult restored = await manager.RestoreAsync();
        Assert.Equal(SystemProxyOutcome.AlreadyRestored, restored.Outcome);
        Assert.False(File.Exists(manager.JournalFilePath));
        foreach (string name in EnvNames)
            Assert.Equal(parentBefore[name], Environment.GetEnvironmentVariable(name));
    }

    [Fact]
    public async Task Environment_backend_read_and_write_are_typed_unsupported()
    {
        var backend = new LinuxEnvironmentProxyBackend();
        var key = new SystemProxyFieldKey("environment", "http_proxy");

        SystemProxyBackendException read = await Assert.ThrowsAsync<SystemProxyBackendException>(() => backend.ReadAsync(key).AsTask());
        SystemProxyBackendException write = await Assert.ThrowsAsync<SystemProxyBackendException>(
            () => backend.WriteAsync(key, SystemProxySettingValue.FromString("http://127.0.0.1:7890")).AsTask());

        Assert.Equal(SystemProxyBackendError.Unsupported, read.Error);
        Assert.Equal(SystemProxyBackendError.Unsupported, write.Error);
    }
}
