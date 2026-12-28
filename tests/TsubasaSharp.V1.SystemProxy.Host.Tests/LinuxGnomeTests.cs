using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.SystemProxy.Host.Tests;

public sealed class LinuxGnomeTests
{
    private static readonly SystemProxyEndpoint Endpoint = new("127.0.0.1", 7890);

    [Fact]
    public async Task Apply_restore_reads_every_field_before_writing_and_restores_gsettings_values()
    {
        using var temp = new TempRoot();
        var fake = new FakeGsettingsExecutor();
        foreach (KeyValuePair<(string Schema, string Key), string> pair in FakeGsettingsExecutor.OriginalValues())
            fake.Values.Add(pair.Key, pair.Value);
        var before = new Dictionary<(string Schema, string Key), string>(fake.Values);
        var manager = new SystemProxyTransactionManager(new LinuxGnomeProxyBackend(fake), temp.Root);

        SystemProxyOperationResult applied = await manager.ApplyAsync(SystemProxyPlanner.LinuxGnome(Endpoint));

        Assert.Equal(SystemProxyOutcome.Applied, applied.Outcome);
        Assert.Equal("false", fake.Values[("org.gnome.system.proxy", "use-same-proxy")]);
        Assert.Equal("127.0.0.1", fake.Values[("org.gnome.system.proxy.http", "host")]);
        Assert.Equal("7890", fake.Values[("org.gnome.system.proxy.http", "port")]);
        Assert.Equal("127.0.0.1", fake.Values[("org.gnome.system.proxy.https", "host")]);
        Assert.Equal("7890", fake.Values[("org.gnome.system.proxy.https", "port")]);
        Assert.Equal("127.0.0.1", fake.Values[("org.gnome.system.proxy.socks", "host")]);
        Assert.Equal("7890", fake.Values[("org.gnome.system.proxy.socks", "port")]);
        Assert.Equal("['localhost', '127.0.0.0/8', '::1']", fake.Values[("org.gnome.system.proxy", "ignore-hosts")]);
        Assert.Equal("manual", fake.Values[("org.gnome.system.proxy", "mode")]);

        Assert.All(fake.Commands, command => Assert.Equal("gsettings", command.FileName));
        int firstSet = fake.Commands.FindIndex(command => command.Arguments[0] == "set");
        Assert.Equal(18, firstSet);
        Assert.All(fake.Commands.Take(firstSet), command => Assert.Equal("get", command.Arguments[0]));
        Assert.Equal(9, fake.Commands.Count(command => command.Arguments[0] == "set"));
        string[][] expectedSets =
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
        for (int index = 0; index < expectedSets.Length; index++)
            Assert.Equal(expectedSets[index], fake.Commands[firstSet + index].Arguments.ToArray());

        SystemProxyOperationResult restored = await manager.RestoreAsync();

        Assert.Equal(SystemProxyOutcome.Restored, restored.Outcome);
        Assert.Equal(SystemProxySettingsState.Original, restored.ResultingState);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(before.Count, fake.Values.Count);
        foreach (KeyValuePair<(string Schema, string Key), string> pair in before)
            Assert.Equal(pair.Value, fake.Values[pair.Key]);

        int commandsAfterRestore = fake.Commands.Count;
        SystemProxyOperationResult restoredAgain = await manager.RestoreAsync();
        Assert.Equal(SystemProxyOutcome.AlreadyRestored, restoredAgain.Outcome);
        Assert.Equal(commandsAfterRestore, fake.Commands.Count);
    }

    [Fact]
    public async Task Apply_again_with_the_same_plan_is_already_applied_and_changes_no_gsettings_value()
    {
        using var temp = new TempRoot();
        var fake = new FakeGsettingsExecutor();
        foreach (KeyValuePair<(string Schema, string Key), string> pair in FakeGsettingsExecutor.OriginalValues())
            fake.Values.Add(pair.Key, pair.Value);
        var manager = new SystemProxyTransactionManager(new LinuxGnomeProxyBackend(fake), temp.Root);
        SystemProxyPlan plan = SystemProxyPlanner.LinuxGnome(Endpoint);
        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(plan)).Outcome);
        var valuesAfterApply = new Dictionary<(string Schema, string Key), string>(fake.Values);
        int setsAfterApply = fake.Commands.Count(command => command.Arguments[0] == "set");

        SystemProxyOperationResult again = await manager.ApplyAsync(plan);

        Assert.Equal(SystemProxyOutcome.AlreadyApplied, again.Outcome);
        Assert.Equal(setsAfterApply, fake.Commands.Count(command => command.Arguments[0] == "set"));
        Assert.Equal(valuesAfterApply.Count, fake.Values.Count);
        foreach (KeyValuePair<(string Schema, string Key), string> pair in valuesAfterApply)
            Assert.Equal(pair.Value, fake.Values[pair.Key]);
    }

    [Fact]
    public async Task Failed_gsettings_set_rolls_back_earlier_fields_to_their_original_values()
    {
        using var temp = new TempRoot();
        var fake = new FakeGsettingsExecutor();
        foreach (KeyValuePair<(string Schema, string Key), string> pair in FakeGsettingsExecutor.OriginalValues())
            fake.Values.Add(pair.Key, pair.Value);
        var before = new Dictionary<(string Schema, string Key), string>(fake.Values);
        fake.FailWithExitCode = command => command.Arguments.Count == 4
            && command.Arguments[0] == "set"
            && command.Arguments[1] == "org.gnome.system.proxy.http"
            && command.Arguments[2] == "port" ? 5 : null;
        var manager = new SystemProxyTransactionManager(new LinuxGnomeProxyBackend(fake), temp.Root);

        SystemProxyOperationResult failed = await manager.ApplyAsync(SystemProxyPlanner.LinuxGnome(Endpoint));

        Assert.Equal(SystemProxyOutcome.Failed, failed.Outcome);
        Assert.False(failed.Succeeded);
        Assert.Equal(SystemProxySettingsState.Original, failed.ResultingState);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(before.Count, fake.Values.Count);
        foreach (KeyValuePair<(string Schema, string Key), string> pair in before)
            Assert.Equal(pair.Value, fake.Values[pair.Key]);
        Assert.Contains(fake.Commands, command => command.Arguments.Count == 4
            && command.Arguments[0] == "set"
            && command.Arguments[1] == "org.gnome.system.proxy.http"
            && command.Arguments[2] == "host"
            && command.Arguments[3] == "old.invalid");
    }

    [Fact]
    public async Task Invalid_gsettings_arguments_are_rejected_before_the_executor_runs()
    {
        using var temp = new TempRoot();
        var fake = new FakeGsettingsExecutor();
        foreach (KeyValuePair<(string Schema, string Key), string> pair in FakeGsettingsExecutor.OriginalValues())
            fake.Values.Add(pair.Key, pair.Value);
        SystemProxyPlan valid = SystemProxyPlanner.LinuxGnome(Endpoint);
        SystemProxyPlanStep[] steps = valid.Steps.ToArray();
        steps[^1] = new SystemProxyCommand("gsettings", ["set", "org.gnome.system.proxy", "mode", "manual; id"]);
        var forged = new SystemProxyPlan(valid.Platform, valid.Endpoint, steps, valid.Notes);
        var manager = new SystemProxyTransactionManager(new LinuxGnomeProxyBackend(fake), temp.Root);

        SystemProxyOperationResult result = await manager.ApplyAsync(forged);

        Assert.Equal(SystemProxyOutcome.Rejected, result.Outcome);
        Assert.False(result.Succeeded);
        Assert.NotNull(result.Validation);
        Assert.False(result.Validation!.IsValid);
        Assert.Contains(result.Validation.Issues, issue => issue.Code is SystemProxyPlanIssueCode.EndpointMismatch or SystemProxyPlanIssueCode.UnsafeArgument or SystemProxyPlanIssueCode.InvalidSettingValue);
        Assert.Empty(fake.Commands);
        Assert.False(Directory.Exists(manager.JournalDirectory));
    }

    [Fact]
    public async Task Gnome_write_validates_argv_tokens_and_never_calls_executor_for_invalid_values()
    {
        var fake = new FakeGsettingsExecutor();
        var backend = new LinuxGnomeProxyBackend(fake);
        var portKey = new SystemProxyFieldKey("org.gnome.system.proxy.http", "port");

        SystemProxyBackendException invalidPort = await Assert.ThrowsAsync<SystemProxyBackendException>(
            () => backend.WriteAsync(portKey, SystemProxySettingValue.FromString("7890; id")).AsTask());
        SystemProxyBackendException invalidKey = await Assert.ThrowsAsync<SystemProxyBackendException>(
            () => backend.WriteAsync(new SystemProxyFieldKey("org.gnome.system.proxy", "not-a-field"), SystemProxySettingValue.FromString("x")).AsTask());

        Assert.Equal(SystemProxyBackendError.InvalidState, invalidPort.Error);
        Assert.Equal(SystemProxyBackendError.InvalidState, invalidKey.Error);
        Assert.Empty(fake.Commands);
    }

    [Fact]
    public async Task Gnome_read_reports_failed_commands_and_malformed_stdout_as_typed_errors()
    {
        var fake = new FakeGsettingsExecutor();
        fake.Values[("org.gnome.system.proxy.http", "port")] = "not-a-port";
        var backend = new LinuxGnomeProxyBackend(fake);
        var key = new SystemProxyFieldKey("org.gnome.system.proxy.http", "port");

        SystemProxyBackendException malformed = await Assert.ThrowsAsync<SystemProxyBackendException>(() => backend.ReadAsync(key).AsTask());
        Assert.Equal(SystemProxyBackendError.MalformedOutput, malformed.Error);

        fake.FailWithExitCode = _ => 3;
        SystemProxyBackendException failed = await Assert.ThrowsAsync<SystemProxyBackendException>(() => backend.ReadAsync(key).AsTask());
        Assert.Equal(SystemProxyBackendError.CommandFailed, failed.Error);
    }
}
