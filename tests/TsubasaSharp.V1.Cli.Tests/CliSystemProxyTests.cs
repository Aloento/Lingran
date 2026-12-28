using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.ClientHost.Tests;
using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.Cli.Tests;

internal sealed record FakeSystemProxyWrite(SystemProxyFieldKey Key, SystemProxySettingValue? Value, bool IsDesired);

/// <summary>
/// An in-memory backend with the same read/write contract as a live backend. It contains no
/// registry, gsettings or networksetup access; every value is a synthetic sentinel.
/// </summary>
internal sealed class FakeSystemProxyBackend : ISystemProxyBackend
{
    internal static readonly SystemProxyFieldKey EnableKey = new("cli-tests", "Enable");
    internal static readonly SystemProxyFieldKey ServerKey = new("cli-tests", "Server");
    internal static readonly SystemProxySettingValue OriginalEnable = SystemProxySettingValue.FromDWord(0);
    internal static readonly SystemProxySettingValue OriginalServer =
        SystemProxySettingValue.FromString("http=198.51.100.20:9");

    private readonly object _gate = new();
    private readonly Dictionary<SystemProxyFieldKey, SystemProxySettingValue?> _values = new()
    {
        [EnableKey] = OriginalEnable,
        [ServerKey] = OriginalServer,
    };
    private readonly Dictionary<SystemProxyFieldKey, SystemProxySettingValue> _desired = new();
    private readonly List<string> _events = [];

    public SystemProxyPlatform Platform => SystemProxyPlatform.Windows;
    public string BackendId => "cli-tests-memory-windows";

    internal Func<FakeSystemProxyWrite, Exception?>? FailWrite { get; set; }
    internal Action<FakeSystemProxyWrite>? Writing { get; set; }

    internal string[] Events
    {
        get { lock (_gate) return _events.ToArray(); }
    }

    internal SystemProxySettingValue? Value(SystemProxyFieldKey key)
    {
        lock (_gate) return _values[key];
    }

    internal void SetValue(SystemProxyFieldKey key, SystemProxySettingValue? value)
    {
        lock (_gate) _values[key] = value;
    }

    public SystemProxyChangeSet CreateChangeSet(SystemProxyPlan plan)
    {
        SystemProxyPlanValidation validation = SystemProxyPlanValidator.Validate(plan);
        if (!validation.IsValid || plan.Platform != Platform || validation.Intent != SystemProxyPlanIntent.Enable)
            throw new SystemProxyPlanRejectedException(validation);
        SystemProxyFieldMutation[] mutations =
        [
            new(EnableKey, SystemProxySettingValue.FromDWord(1)),
            new(ServerKey, SystemProxySettingValue.FromString(plan.Endpoint.HttpProxyUrl)),
        ];
        lock (_gate)
        {
            _desired.Clear();
            foreach (SystemProxyFieldMutation mutation in mutations) _desired[mutation.Key] = mutation.DesiredValue;
            _events.Add("changeset:" + plan.Endpoint.HostPort);
        }
        return new SystemProxyChangeSet(Platform, BackendId, SystemProxyPlanIntent.Enable,
            plan.Endpoint, plan.Notes, mutations);
    }

    public ValueTask<SystemProxySettingValue?> ReadAsync(SystemProxyFieldKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            _events.Add("read:" + key.Name);
            _values.TryGetValue(key, out SystemProxySettingValue? value);
            return ValueTask.FromResult(value);
        }
    }

    public ValueTask WriteAsync(SystemProxyFieldKey key, SystemProxySettingValue? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        FakeSystemProxyWrite write;
        lock (_gate)
        {
            bool isDesired = _desired.TryGetValue(key, out SystemProxySettingValue? desired) && Equals(desired, value);
            write = new FakeSystemProxyWrite(key, value, isDesired);
            _events.Add("write:" + key.Name + (isDesired ? ":desired" : ":original"));
        }
        Writing?.Invoke(write);
        Exception? failure = FailWrite?.Invoke(write);
        if (failure is not null) throw failure;
        lock (_gate) _values[key] = value;
        return ValueTask.CompletedTask;
    }
}

/// <summary>Lets the test poll stdout without racing the host's writes.</summary>
internal sealed class SynchronizedStringWriter : StringWriter
{
    private readonly object _gate = new();

    internal SynchronizedStringWriter() : base(CultureInfo.InvariantCulture) { }
    public override void Write(char value) { lock (_gate) base.Write(value); }
    public override void Write(string? value) { lock (_gate) base.Write(value); }
    public override void Write(ReadOnlySpan<char> buffer) { lock (_gate) base.Write(buffer); }
    public override void Write(char[] buffer, int index, int count) { lock (_gate) base.Write(buffer, index, count); }
    public override string ToString() { lock (_gate) return base.ToString(); }
}

public sealed class CliSystemProxyTests
{
    private static JsonObject EnabledConfig(int port)
    {
        JsonObject document = CliTestConfig.SingleNode(port: port);
        document["systemProxy"] = new JsonObject { ["enabled"] = true };
        return document;
    }

    private static CliSystemProxyRuntime Runtime(FakeSystemProxyBackend backend) =>
        new((_, _) => new CliSystemProxyBackendSelection(backend, null));

    private static string[] RunWithProxy(string configPath, string appData) =>
    [
        "run", "--config", configPath,
        "--system-proxy-consent", "windows", "--system-proxy-app-data", appData,
    ];

    private static string[] RecoverArgs(string appData) =>
    [
        "system-proxy-recover", "--system-proxy-consent", "windows", "--system-proxy-app-data", appData,
    ];

    private static CliSystemProxySession SessionFor(HostBuild build, SystemProxyTransactionManager manager)
    {
        IPEndPoint endpoint = build.Plan.LocalProxyEndPoint;
        return new(
            SystemProxyPlanner.Windows(new SystemProxyEndpoint(endpoint.Address, endpoint.Port)),
            manager,
            CliSystemProxyConsent.Windows);
    }

    [Fact]
    public async Task Enabled_system_proxy_requires_explicit_consent_and_never_listens_without_it()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        string path = directory.WriteConfig(EnabledConfig(port));

        CliHarnessResult check = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, check.ExitCode);
        Assert.Equal("", check.StandardOutput);
        Assert.Contains("error: cli.system_proxy_consent_required [$.systemProxy.enabled]", check.StandardError);
        Assert.Contains("check-config: rejected", check.StandardError);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CliHarnessResult run = await CliHarness.RunAsync(["run", "--config", path], timeout.Token);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal("", run.StandardOutput);
        Assert.Contains("error: cli.system_proxy_consent_required [$.systemProxy.enabled]", run.StandardError);
        Assert.Contains("--system-proxy-consent", run.StandardError);
        Assert.Contains("run: rejected", run.StandardError);
        Assert.DoesNotContain("run: starting", run.AllOutput);
        ClientHostTestData.AssertLoopbackPortAvailable(port);

        string plainPath = directory.WriteText("plain.json", CliTestConfig.SingleNode(port: port).ToJsonString());
        CliHarnessResult unexpected = await CliHarness.RunAsync(
            ["run", "--config", plainPath, "--system-proxy-consent", "windows",
             "--system-proxy-app-data", directory.Root], timeout.Token);
        Assert.Equal(1, unexpected.ExitCode);
        Assert.Contains("error: cli.system_proxy_consent_unexpected [$.systemProxy.enabled]", unexpected.StandardError);
        Assert.DoesNotContain("run: starting", unexpected.AllOutput);
        ClientHostTestData.AssertLoopbackPortAvailable(port);

        CliHarnessResult unpaired = await CliHarness.RunAsync(
            ["run", "--config", plainPath, "--system-proxy-consent", "windows"]);
        Assert.Equal(2, unpaired.ExitCode);
        Assert.Contains("--system-proxy-app-data", unpaired.StandardError);
    }

    [Fact]
    public async Task Consent_for_an_unsupported_platform_fails_closed_before_listening()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        string path = directory.WriteConfig(EnabledConfig(port));
        var backend = new FakeSystemProxyBackend();
        var runtime = new CliSystemProxyRuntime((_, _) => new CliSystemProxyBackendSelection(
            null,
            new CliDiagnostic("cli.system_proxy_platform_unsupported", "$.systemProxy",
                "Synthetic platform unsupported sentinel; no setting was changed.")));

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CliHarnessResult run = await CliHarness.RunAsync(
            RunWithProxy(path, directory.Root), timeout.Token, runtime);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal("", run.StandardOutput);
        Assert.Contains("error: cli.system_proxy_platform_unsupported [$.systemProxy]", run.StandardError);
        Assert.Contains("Synthetic platform unsupported sentinel", run.StandardError);
        Assert.Contains("run: rejected", run.StandardError);
        Assert.DoesNotContain("run: starting", run.AllOutput);
        Assert.Empty(backend.Events);
        ClientHostTestData.AssertLoopbackPortAvailable(port);

        string unavailableConsent = OperatingSystem.IsWindows() ? "linux-gnome" : "windows";
        Assert.True(CliSystemProxy.TryParseConsent(unavailableConsent, out CliSystemProxyConsent parsed));
        CliSystemProxyBackendSelection liveSelection = CliSystemProxyRuntime.Live.CreateBackend(parsed, null);
        Assert.Null(liveSelection.Backend);
        Assert.Equal("cli.system_proxy_platform_unsupported", liveSelection.Diagnostic?.Code);
    }

    [Fact]
    public async Task Check_config_accepts_explicit_consent_without_touching_proxy_or_journal()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        string path = directory.WriteConfig(EnabledConfig(port));
        var backend = new FakeSystemProxyBackend();

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--system-proxy-consent", "windows",
             "--system-proxy-app-data", directory.Root],
            CancellationToken.None, Runtime(backend));

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains("system-proxy: configured consent=windows", result.StandardOutput);
        Assert.Empty(backend.Events);
        Assert.False(Directory.Exists(Path.Combine(directory.Root, "system-proxy")));
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }

    [Fact]
    public async Task Relative_app_data_is_rejected_before_a_backend_is_constructed()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        string path = directory.WriteConfig(EnabledConfig(port));
        bool constructed = false;
        var runtime = new CliSystemProxyRuntime((_, _) =>
        {
            constructed = true;
            return new CliSystemProxyBackendSelection(new FakeSystemProxyBackend(), null);
        });

        CliHarnessResult result = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--system-proxy-consent", "windows",
             "--system-proxy-app-data", "relative-system-proxy-data"],
            CancellationToken.None, runtime);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.system_proxy_app_data_invalid [$.systemProxy.appData]", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
        Assert.False(constructed);
    }

    [Fact]
    public async Task Apply_follows_listener_start_and_restore_precedes_listener_stop_and_repeated_stop_is_idempotent()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var directory = new CliTempDirectory();
        var backend = new FakeSystemProxyBackend();
        var writes = new List<FakeSystemProxyWrite>();
        var states = new List<ClientHostState>();
        backend.Writing = write =>
        {
            lock (writes)
            {
                writes.Add(write);
                states.Add(build.Host.Status.State);
            }
        };
        var manager = new SystemProxyTransactionManager(backend, directory.Root);
        CliSystemProxySession session = SessionFor(build, manager);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var output = new SynchronizedStringWriter();
        using var error = new SynchronizedStringWriter();

        Task<int> serve = CliCommandLine.ServeHostAsync(build.Host, output, error, session, timeout.Token);
        bool applied = await ClientHostTestData.WaitUntilAsync(
            () => output.ToString().Contains("system-proxy: apply", StringComparison.Ordinal),
            TimeSpan.FromSeconds(15));
        Assert.True(applied, "Apply did not finish. stdout: " + output + " stderr: " + error);
        Assert.False(serve.IsCompleted);
        timeout.Cancel();
        int exitCode = await serve.WaitAsync(TimeSpan.FromSeconds(20));

        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Equal(0, exitCode);
        Assert.Equal("", stderr);
        Assert.Contains("system-proxy: apply outcome=Applied state=Applied", stdout);
        Assert.Contains("system-proxy: restore outcome=Restored state=Original", stdout);
        Assert.Contains("run: stopped", stdout);
        Assert.True(stdout.IndexOf("run: listening on", StringComparison.Ordinal)
            < stdout.IndexOf("system-proxy: apply", StringComparison.Ordinal));
        Assert.True(stdout.IndexOf("system-proxy: restore", StringComparison.Ordinal)
            < stdout.IndexOf("run: stopped", StringComparison.Ordinal));
        Assert.Equal(4, writes.Count);
        Assert.True(writes[0].IsDesired && writes[1].IsDesired);
        Assert.False(writes[2].IsDesired || writes[3].IsDesired);
        Assert.All(states, state => Assert.Equal(ClientHostState.Running, state));
        Assert.Equal(FakeSystemProxyBackend.OriginalServer, backend.Value(FakeSystemProxyBackend.ServerKey));
        Assert.Equal(FakeSystemProxyBackend.OriginalEnable, backend.Value(FakeSystemProxyBackend.EnableKey));
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
        Assert.Equal(0, build.Secrets.Count);
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);

        await build.Host.StopAsync();
        await build.Host.StopAsync();
        Assert.Equal(4, writes.Count);
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
    }

    [Fact]
    public async Task Apply_failure_is_nonzero_truthful_and_stops_the_listener_without_claiming_restore()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var directory = new CliTempDirectory();
        var backend = new FakeSystemProxyBackend();
        backend.FailWrite = write => write.IsDesired && write.Key == FakeSystemProxyBackend.ServerKey
            ? new InvalidOperationException("synthetic-apply-failure-sentinel")
            : null;
        var manager = new SystemProxyTransactionManager(backend, directory.Root);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var output = new SynchronizedStringWriter();
        using var error = new SynchronizedStringWriter();

        int exitCode = await CliCommandLine.ServeHostAsync(
            build.Host, output, error, SessionFor(build, manager), timeout.Token)
            .WaitAsync(TimeSpan.FromSeconds(20));

        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Equal(1, exitCode);
        Assert.Contains("system-proxy: apply outcome=Failed state=Original", stdout);
        Assert.DoesNotContain("system-proxy: restore", stdout);
        Assert.Contains("error: cli.system_proxy_apply_failed [$]", stderr);
        Assert.Contains("outcome=Failed state=Original", stderr);
        Assert.Contains("run: stopped", stdout);
        Assert.DoesNotContain("synthetic-apply-failure-sentinel", stdout + stderr);
        Assert.DoesNotContain("198.51.100.20", stdout + stderr);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(FakeSystemProxyBackend.OriginalEnable, backend.Value(FakeSystemProxyBackend.EnableKey));
        Assert.Equal(FakeSystemProxyBackend.OriginalServer, backend.Value(FakeSystemProxyBackend.ServerKey));
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
    }

    [Fact]
    public async Task Restore_failure_is_nonzero_retains_the_journal_and_explicit_recovery_completes()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        using var directory = new CliTempDirectory();
        var backend = new FakeSystemProxyBackend();
        var manager = new SystemProxyTransactionManager(backend, directory.Root);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var output = new SynchronizedStringWriter();
        using var error = new SynchronizedStringWriter();

        Task<int> serve = CliCommandLine.ServeHostAsync(
            build.Host, output, error, SessionFor(build, manager), timeout.Token);
        bool applied = await ClientHostTestData.WaitUntilAsync(
            () => output.ToString().Contains("system-proxy: apply", StringComparison.Ordinal),
            TimeSpan.FromSeconds(15));
        Assert.True(applied, "Apply did not finish. stdout: " + output + " stderr: " + error);
        backend.FailWrite = write => !write.IsDesired
            ? new InvalidOperationException("synthetic-restore-failure-sentinel")
            : null;
        timeout.Cancel();
        int exitCode = await serve.WaitAsync(TimeSpan.FromSeconds(20));

        string stdout = output.ToString();
        string stderr = error.ToString();
        Assert.Equal(1, exitCode);
        Assert.Contains("system-proxy: restore outcome=Failed state=Applied", stdout);
        Assert.DoesNotContain("system-proxy: restore outcome=Restored", stdout);
        Assert.Contains("error: cli.system_proxy_restore_failed [$]", stderr);
        Assert.Contains("Previous operating-system proxy values were not verified as restored", stderr);
        Assert.DoesNotContain("synthetic-restore-failure-sentinel", stdout + stderr);
        Assert.DoesNotContain("198.51.100.20", stdout + stderr);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
        Assert.Equal(0, build.Secrets.Count);
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);

        backend.FailWrite = null;
        CliHarnessResult recovered = await CliHarness.RunAsync(
            RecoverArgs(directory.Root), CancellationToken.None, Runtime(backend));
        Assert.Equal(0, recovered.ExitCode);
        Assert.Equal("", recovered.StandardError);
        Assert.Contains("system-proxy: recover outcome=RecoveryCompleted state=Original", recovered.StandardOutput);
        Assert.Contains("system-proxy-recover: completed", recovered.StandardOutput);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(FakeSystemProxyBackend.OriginalEnable, backend.Value(FakeSystemProxyBackend.EnableKey));
        Assert.Equal(FakeSystemProxyBackend.OriginalServer, backend.Value(FakeSystemProxyBackend.ServerKey));
    }

    [Fact]
    public async Task Pending_journal_blocks_start_until_same_consent_explicit_recovery_succeeds()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        string path = directory.WriteConfig(EnabledConfig(port));
        var backend = new FakeSystemProxyBackend();
        var manager = new SystemProxyTransactionManager(backend, directory.Root);
        SystemProxyPlan plan = SystemProxyPlanner.Windows(
            new SystemProxyEndpoint(IPAddress.Loopback, port));
        SystemProxyOperationResult applied = await manager.ApplyAsync(plan);
        Assert.True(applied.Succeeded, applied.Message);
        string[] writesBefore = backend.Events;

        CliHarnessResult check = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--system-proxy-consent", "windows",
             "--system-proxy-app-data", directory.Root],
            CancellationToken.None, Runtime(backend));
        Assert.Equal(1, check.ExitCode);
        Assert.Equal("", check.StandardOutput);
        Assert.Contains("error: cli.system_proxy_recovery_required [$.systemProxy.journal]", check.StandardError);
        Assert.Contains("check-config: rejected", check.StandardError);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CliHarnessResult run = await CliHarness.RunAsync(
            RunWithProxy(path, directory.Root), timeout.Token, Runtime(backend));
        Assert.Equal(1, run.ExitCode);
        Assert.Equal("", run.StandardOutput);
        Assert.Contains("error: cli.system_proxy_recovery_required [$.systemProxy.journal]", run.StandardError);
        Assert.DoesNotContain("run: starting", run.AllOutput);
        Assert.Equal(writesBefore, backend.Events);
        Assert.Equal(SystemProxySettingValue.FromDWord(1), backend.Value(FakeSystemProxyBackend.EnableKey));
        Assert.True(File.Exists(manager.JournalFilePath));
        ClientHostTestData.AssertLoopbackPortAvailable(port);

        CliHarnessResult recovered = await CliHarness.RunAsync(
            RecoverArgs(directory.Root), CancellationToken.None, Runtime(backend));
        Assert.Equal(0, recovered.ExitCode);
        Assert.Equal("", recovered.StandardError);
        Assert.Contains("system-proxy: recover outcome=RecoveryCompleted state=Original", recovered.StandardOutput);
        Assert.Contains("system-proxy-recover: completed", recovered.StandardOutput);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(FakeSystemProxyBackend.OriginalEnable, backend.Value(FakeSystemProxyBackend.EnableKey));
        Assert.Equal(FakeSystemProxyBackend.OriginalServer, backend.Value(FakeSystemProxyBackend.ServerKey));

        CliHarnessResult again = await CliHarness.RunAsync(
            RecoverArgs(directory.Root), CancellationToken.None, Runtime(backend));
        Assert.Equal(0, again.ExitCode);
        Assert.Contains("system-proxy: recover outcome=RecoveryNotNeeded state=Original", again.StandardOutput);
    }

    [Fact]
    public async Task Recovery_refuses_a_foreign_change_and_retains_the_journal_without_overwriting_it()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        var backend = new FakeSystemProxyBackend();
        var manager = new SystemProxyTransactionManager(backend, directory.Root);
        SystemProxyPlan plan = SystemProxyPlanner.Windows(
            new SystemProxyEndpoint(IPAddress.Loopback, port));
        Assert.True((await manager.ApplyAsync(plan)).Succeeded);
        var foreign = SystemProxySettingValue.FromString("http=203.0.113.77:9");
        backend.SetValue(FakeSystemProxyBackend.ServerKey, foreign);
        string[] eventsBefore = backend.Events;

        CliHarnessResult recover = await CliHarness.RunAsync(
            RecoverArgs(directory.Root), CancellationToken.None, Runtime(backend));

        Assert.Equal(1, recover.ExitCode);
        Assert.Contains("system-proxy: recover outcome=Conflict state=Unknown", recover.StandardOutput);
        Assert.Contains("error: cli.system_proxy_recover_failed [$]", recover.StandardError);
        Assert.DoesNotContain("system-proxy-recover: completed", recover.StandardOutput);
        Assert.Equal(eventsBefore, backend.Events.Take(eventsBefore.Length).ToArray());
        Assert.DoesNotContain(backend.Events.Skip(eventsBefore.Length), entry => entry.StartsWith("write:", StringComparison.Ordinal));
        Assert.Equal(foreign, backend.Value(FakeSystemProxyBackend.ServerKey));
        Assert.True(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Corrupt_journal_is_reported_as_failure_not_restored_or_an_unhandled_exception()
    {
        using var directory = new CliTempDirectory();
        var backend = new FakeSystemProxyBackend();
        string journalDirectory = Path.Combine(directory.Root, "system-proxy");
        Directory.CreateDirectory(journalDirectory);
        File.WriteAllText(Path.Combine(journalDirectory, "journal.json"), "{\"corrupt\":true}");

        CliHarnessResult recover = await CliHarness.RunAsync(
            RecoverArgs(directory.Root), CancellationToken.None, Runtime(backend));

        Assert.Equal(1, recover.ExitCode);
        Assert.Contains("system-proxy: recover outcome=CorruptJournal", recover.StandardOutput);
        Assert.Contains("error: cli.system_proxy_recover_failed [$]", recover.StandardError);
        Assert.Contains("system-proxy-recover: failed", recover.StandardError);
        Assert.DoesNotContain("system-proxy-recover: completed", recover.StandardOutput);
        Assert.DoesNotContain(string.Concat("cli.", "internal"), recover.AllOutput);
        Assert.True(File.Exists(Path.Combine(journalDirectory, "journal.json")));
        Assert.DoesNotContain(backend.Events, entry => entry.StartsWith("write:", StringComparison.Ordinal));
    }
}
