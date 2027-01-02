using System.Collections.Immutable;
using System.Net;
using System.Text.Json.Nodes;
using Lingran.ClientHost;
using Lingran.ClientHost.Tests;
using Lingran.Config;
using Lingran.SystemDns.Host;

namespace Lingran.Cli.Tests;

internal sealed class CliDnsMemoryBackend : ISystemDnsBackend
{
    public SystemDnsPlatform Platform => SystemDnsPlatform.Linux;
    public string BackendId => "tests.cli.memory.dns";
    public string TargetDescription => "memory test target";
    public string Original { get; } = "198.51.100.53";
    public string Desired { get; } = "127.0.0.1";
    public string Current { get; set; } = "198.51.100.53";
    public bool FailApplyWithPermission { get; set; }
    public bool FailRestore { get; set; }
    public int ApplyCalls { get; private set; }
    public int RestoreCalls { get; private set; }

    public ValueTask<SystemDnsCapturedState> CaptureAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new SystemDnsCapturedState(BackendId, Platform, Current, Current == Desired));
    }

    public ValueTask ApplyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ApplyCalls++;
        if (FailApplyWithPermission)
            throw new SystemDnsBackendException(SystemDnsBackendError.PermissionDenied, "Synthetic permission failure.");
        Current = Desired;
        return ValueTask.CompletedTask;
    }

    public ValueTask RestoreAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        RestoreCalls++;
        if (FailRestore)
            throw new SystemDnsBackendException(SystemDnsBackendError.PermissionDenied, "Synthetic restore failure.");
        Current = Original;
        return ValueTask.CompletedTask;
    }

    public ValueTask<SystemDnsStateMatch> ClassifyAsync(SystemDnsCapturedState original, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Current == Original ? SystemDnsStateMatch.Original
            : Current == Desired ? SystemDnsStateMatch.Desired : SystemDnsStateMatch.Foreign);
    }
}

public sealed class CliSystemDnsTests
{
    private static CliSystemDnsRuntime Runtime(CliDnsMemoryBackend backend, int port = 53, List<CliOptions>? seen = null) =>
        new(options =>
        {
            seen?.Add(options);
            return new SystemDnsBackendSelection(backend, null);
        }, port);

    private static DnsConfig LoopbackConfig() => new()
    {
        Mode = DnsMode.Custom,
        Pools = [new DnsPoolConfig
        {
            Id = "pool",
            Upstreams = ImmutableArray.Create(new DnsUpstreamConfig { Type = DnsUpstreamKind.Udp, Address = "127.0.0.1", Port = 5353 }),
        }],
        DefaultPool = "pool",
    };

    [Fact]
    public async Task Check_config_reports_configured_direct_system_dns_without_changing_os_state()
    {
        using var directory = new CliTempDirectory();
        string configPath = directory.WriteConfig(CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 5353));
        var backend = new CliDnsMemoryBackend();
        var seen = new List<CliOptions>();

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", configPath, "--system-dns", "--system-dns-state-dir", directory.Root],
            systemDnsRuntime: Runtime(backend, seen: seen));

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Contains("system-dns: configured target=memory test target listeners=127.0.0.1:53,[::1]:53 udp,tcp upstream=direct", result.StandardOutput);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Equal(0, backend.ApplyCalls);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(Path.Combine(directory.Root, "journal.json")));
        CliOptions options = Assert.Single(seen);
        Assert.True(options.SystemDns);
        Assert.Equal(directory.Root, options.SystemDnsStateDirectory);
    }

    [Fact]
    public async Task Check_config_rejects_invalid_dns_policy_with_typed_codes()
    {
        using var directory = new CliTempDirectory();
        string stateDirectory = directory.FilePath("state");
        Directory.CreateDirectory(stateDirectory);
        var backend = new CliDnsMemoryBackend();
        var seen = new List<CliOptions>();
        CliSystemDnsRuntime runtime = Runtime(backend, seen: seen);

        JsonObject plainDocument = CliTestConfig.SingleNode();
        JsonObject fakeIpDocument = CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 5353, fakeIp: true);
        JsonObject remoteDocument = CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 53);
        remoteDocument["dns"]!["pools"]![0]!["upstreams"]![0]!["address"] = "8.8.8.8";
        JsonObject dohDocument = CliTestConfig.WithCustomDnsUpstreams(CliTestConfig.SingleNode(), "[{\"type\":\"doh\",\"url\":\"https://1.1.1.1/dns-query\"}]");

        string plainPath = directory.WriteText("plain.json", plainDocument.ToJsonString());
        string fakeIpPath = directory.WriteText("fakeip.json", fakeIpDocument.ToJsonString());
        string remotePath = directory.WriteText("remote.json", remoteDocument.ToJsonString());
        string dohPath = directory.WriteText("doh.json", dohDocument.ToJsonString());

        CliHarnessResult plain = await CliHarness.RunAsync(["check-config", "--config", plainPath, "--system-dns", "--system-dns-state-dir", stateDirectory], systemDnsRuntime: runtime);
        Assert.Equal(1, plain.ExitCode);
        Assert.Contains("error: system_dns.custom_dns_required [$.dns.mode]", plain.StandardError);

        CliHarnessResult fakeIp = await CliHarness.RunAsync(["check-config", "--config", fakeIpPath, "--system-dns", "--system-dns-state-dir", stateDirectory], systemDnsRuntime: runtime);
        Assert.Equal(1, fakeIp.ExitCode);
        Assert.Contains("fakeip", fakeIp.StandardError, StringComparison.OrdinalIgnoreCase);

        CliHarnessResult remote = await CliHarness.RunAsync(["check-config", "--config", remotePath, "--system-dns", "--system-dns-state-dir", stateDirectory], systemDnsRuntime: runtime);
        Assert.Equal(1, remote.ExitCode);
        Assert.Contains("error: system_dns.encrypted_or_loopback_upstream_required [$.dns.pools[0].upstreams[0]]", remote.StandardError);

        CliHarnessResult doh = await CliHarness.RunAsync(["check-config", "--config", dohPath, "--system-dns", "--system-dns-state-dir", stateDirectory], systemDnsRuntime: runtime);
        Assert.Equal(1, doh.ExitCode);
        Assert.Contains("trust_root_required", doh.StandardError);
        Assert.All(new[] { plain, fakeIp, remote, doh }, item => Assert.DoesNotContain("system-dns: configured", item.StandardOutput));
        Assert.Empty(seen);
        Assert.Equal(0, backend.ApplyCalls);
        Assert.Equal("", string.Join("", new[] { plain.StandardOutput, fakeIp.StandardOutput, remote.StandardOutput, doh.StandardOutput }));
    }

    [Fact]
    public async Task System_dns_flags_require_state_directory_and_conflict_with_l3()
    {
        using var directory = new CliTempDirectory();
        string configPath = directory.WriteConfig(CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 5353));
        string stateDirectory = directory.FilePath("state");
        Directory.CreateDirectory(stateDirectory);
        var backend = new CliDnsMemoryBackend();
        CliSystemDnsRuntime runtime = Runtime(backend);

        CliHarnessResult missingState = await CliHarness.RunAsync(["check-config", "--config", configPath, "--system-dns"], systemDnsRuntime: runtime);
        Assert.Equal(2, missingState.ExitCode);
        Assert.Contains("--system-dns requires --system-dns-state-dir", missingState.StandardError);

        CliHarnessResult orphanState = await CliHarness.RunAsync(["check-config", "--config", configPath, "--system-dns-state-dir", stateDirectory], systemDnsRuntime: runtime);
        Assert.Equal(2, orphanState.ExitCode);
        Assert.Contains("--system-dns-state-dir requires --system-dns", orphanState.StandardError);

        CliHarnessResult orphanInterface = await CliHarness.RunAsync(["check-config", "--config", configPath, "--system-dns-interface", "Ethernet"], systemDnsRuntime: runtime);
        Assert.Equal(2, orphanInterface.ExitCode);
        Assert.Contains("--system-dns-interface requires --system-dns", orphanInterface.StandardError);

        CliHarnessResult conflict = await CliHarness.RunAsync(["run", "--config", configPath, "--system-dns", "--system-dns-state-dir", stateDirectory, "--l3", "--l3-state-dir", stateDirectory], systemDnsRuntime: runtime);
        Assert.Equal(2, conflict.ExitCode);
        Assert.Contains("--system-dns cannot be combined with --l3 or --tun-* options.", conflict.StandardError);

        CliHarnessResult missingMaintenanceState = await CliHarness.RunAsync(["system-dns-restore"], systemDnsRuntime: runtime);
        Assert.Equal(2, missingMaintenanceState.ExitCode);
        Assert.Contains("system-dns restore/recover requires --system-dns-state-dir", missingMaintenanceState.StandardError);
        Assert.Equal(0, backend.ApplyCalls);
    }

    [Fact]
    public async Task Maintenance_restore_and_recover_report_truthfully_and_use_the_explicit_backend()
    {
        using var directory = new CliTempDirectory();
        var backend = new CliDnsMemoryBackend();
        var seen = new List<CliOptions>();
        CliSystemDnsRuntime runtime = Runtime(backend, seen: seen);

        CliHarnessResult restoreEmpty = await CliHarness.RunAsync(
            ["system-dns-restore", "--system-dns-state-dir", directory.Root, "--system-dns-interface", "Ethernet"], systemDnsRuntime: runtime);
        Assert.Equal(0, restoreEmpty.ExitCode);
        Assert.Contains("system-dns: restore outcome=AlreadyRestored", restoreEmpty.StandardOutput);
        Assert.Contains("system-dns-restore: completed", restoreEmpty.StandardOutput);
        Assert.Equal("", restoreEmpty.StandardError);
        CliOptions seenOptions = Assert.Single(seen);
        Assert.Equal("Ethernet", seenOptions.SystemDnsInterface);

        CliHarnessResult recoverEmpty = await CliHarness.RunAsync(
            ["system-dns-recover", "--system-dns-state-dir", directory.Root], systemDnsRuntime: runtime);
        Assert.Equal(0, recoverEmpty.ExitCode);
        Assert.Contains("system-dns: recover outcome=RecoveryNotNeeded", recoverEmpty.StandardOutput);
        Assert.Contains("system-dns-recover: completed", recoverEmpty.StandardOutput);

        var manager = new SystemDnsTransactionManager(backend, directory.Root);
        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(backend.Desired, backend.Current);

        CliHarnessResult recovered = await CliHarness.RunAsync(
            ["system-dns-recover", "--system-dns-state-dir", directory.Root], systemDnsRuntime: runtime);
        Assert.Equal(0, recovered.ExitCode);
        Assert.Contains("system-dns: recover outcome=Recovered", recovered.StandardOutput);
        Assert.Contains("system-dns-recover: completed", recovered.StandardOutput);
        Assert.Equal("", recovered.StandardError);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));

        backend.FailRestore = true;
        Assert.True((await manager.ApplyAsync()).Succeeded);
        CliHarnessResult failed = await CliHarness.RunAsync(
            ["system-dns-restore", "--system-dns-state-dir", directory.Root], systemDnsRuntime: runtime);
        Assert.Equal(1, failed.ExitCode);
        Assert.Contains("error: cli.system_dns_restore_failed [$]", failed.StandardError);
        Assert.Contains("system-dns-restore: failed", failed.StandardError);
        Assert.Contains("outcome=PermissionDenied", failed.StandardError);
        Assert.DoesNotContain("system-dns-restore: completed", failed.StandardOutput);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(backend.Desired, backend.Current);
    }

    [Fact]
    public async Task Host_serve_starts_dns_before_apply_and_restores_it_before_reporting_stop()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var directory = new CliTempDirectory();
        var backend = new CliDnsMemoryBackend();
        var manager = new SystemDnsTransactionManager(backend, directory.Root);
        var session = new SystemDnsSession(LoopbackConfig(), manager, trustRoots: null, port: 0);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var output = new SynchronizedStringWriter();
        using var error = new SynchronizedStringWriter();

        Task<int> serve = CliCommandLine.ServeHostAsync(build.Host, output, error, null, timeout.Token, null, session);
        bool applied = await ClientHostTestData.WaitUntilAsync(
            () => output.ToString().Contains("system-dns: apply outcome=Applied", StringComparison.Ordinal), TimeSpan.FromSeconds(15));
        Assert.True(applied, "Apply did not finish. stdout: " + output + " stderr: " + error);
        Assert.False(serve.IsCompleted);
        Assert.Equal(backend.Desired, backend.Current);
        Assert.True(File.Exists(manager.JournalFilePath));
        timeout.Cancel();
        int exitCode = await serve.WaitAsync(TimeSpan.FromSeconds(20));

        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Equal(0, exitCode);
        Assert.Equal("", stderr);
        Assert.Contains("system-dns: apply outcome=Applied", stdout);
        Assert.Contains("system-dns: restore outcome=Restored", stdout);
        Assert.Contains("run: stopped", stdout);
        Assert.True(stdout.IndexOf("run: listening on", StringComparison.Ordinal) < stdout.IndexOf("system-dns: apply", StringComparison.Ordinal));
        Assert.True(stdout.IndexOf("system-dns: restore", StringComparison.Ordinal) < stdout.IndexOf("run: stopped", StringComparison.Ordinal));
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.False(session.IsRunning);
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
    }

    [Fact]
    public async Task Host_serve_apply_failure_is_nonzero_leaves_dns_unchanged_and_stops_the_host()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var directory = new CliTempDirectory();
        var backend = new CliDnsMemoryBackend { FailApplyWithPermission = true };
        var manager = new SystemDnsTransactionManager(backend, directory.Root);
        var session = new SystemDnsSession(LoopbackConfig(), manager, trustRoots: null, port: 0);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var output = new SynchronizedStringWriter();
        using var error = new SynchronizedStringWriter();

        int exitCode = await CliCommandLine.ServeHostAsync(build.Host, output, error, null, timeout.Token, null, session)
            .WaitAsync(TimeSpan.FromSeconds(20));

        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Equal(1, exitCode);
        Assert.Contains("error: cli.system_dns_apply_failed [$]", stderr);
        Assert.Contains("System DNS takeover was not applied", stderr);
        Assert.Contains("Synthetic permission failure", stderr);
        Assert.DoesNotContain("system-dns: apply", stdout);
        Assert.DoesNotContain("system-dns: restore", stdout);
        Assert.Contains("run: stopped", stdout);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.False(session.IsRunning);
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
    }

    [Fact]
    public async Task Host_serve_restore_failure_is_nonzero_retains_the_journal_and_stops_the_host()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var directory = new CliTempDirectory();
        var backend = new CliDnsMemoryBackend();
        var manager = new SystemDnsTransactionManager(backend, directory.Root);
        var session = new SystemDnsSession(LoopbackConfig(), manager, trustRoots: null, port: 0);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var output = new SynchronizedStringWriter();
        using var error = new SynchronizedStringWriter();

        Task<int> serve = CliCommandLine.ServeHostAsync(build.Host, output, error, null, timeout.Token, null, session);
        bool applied = await ClientHostTestData.WaitUntilAsync(
            () => output.ToString().Contains("system-dns: apply outcome=Applied", StringComparison.Ordinal), TimeSpan.FromSeconds(15));
        Assert.True(applied, "Apply did not finish. stdout: " + output + " stderr: " + error);
        backend.FailRestore = true;
        timeout.Cancel();
        int exitCode = await serve.WaitAsync(TimeSpan.FromSeconds(20));

        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Equal(1, exitCode);
        Assert.Contains("system-dns: restore outcome=PermissionDenied", stdout);
        Assert.Contains("error: cli.system_dns_restore_failed [$]", stderr);
        Assert.Contains("system-dns-recover", stderr);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(backend.Desired, backend.Current);
        Assert.False(session.IsRunning);
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);

        backend.FailRestore = false;
        SystemDnsOperationResult recovered = await manager.RecoverAsync();
        Assert.True(recovered.Succeeded, recovered.Message);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
    }
}
