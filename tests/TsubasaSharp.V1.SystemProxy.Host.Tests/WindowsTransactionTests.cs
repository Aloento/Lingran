using System.Security.AccessControl;
using System.Security.Principal;
using TsubasaSharp.V1.Entry.SystemProxy;
using TsubasaSharp.V1.SystemProxy.Host;

namespace TsubasaSharp.V1.SystemProxy.Host.Tests;

public sealed class WindowsTransactionTests
{
    private const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string DesiredOverride = "<local>;localhost;127.0.0.1;::1";
    private static readonly SystemProxyEndpoint Endpoint = new("127.0.0.1", 7890);
    private static readonly string DesiredServer = "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7890";

    [Fact]
    public async Task Apply_restore_roundtrip_preserves_exact_original_values_and_is_idempotent()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        RxValue originalServer = store.Values[K("ProxyServer")];
        RxValue originalOverride = store.Values[K("ProxyOverride")];
        RxValue originalEnable = store.Values[K("ProxyEnable")];
        Assert.False(Directory.Exists(manager.JournalDirectory));

        SystemProxyOperationResult applied = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));
        Assert.Equal(SystemProxyOutcome.Applied, applied.Outcome);
        Assert.True(applied.Succeeded);
        Assert.Equal(SystemProxySettingsState.Applied, applied.ResultingState);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(DesiredServer, store.Values[K("ProxyServer")].StringValue);
        Assert.Equal(DesiredOverride, store.Values[K("ProxyOverride")].StringValue);
        Assert.Equal(1, store.Values[K("ProxyEnable")].DWordValue);

        int writesAfterApply = store.Writes.Count;
        SystemProxyOperationResult again = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));
        Assert.Equal(SystemProxyOutcome.AlreadyApplied, again.Outcome);
        Assert.Equal(writesAfterApply, store.Writes.Count);

        SystemProxyOperationResult restored = await manager.RestoreAsync();
        Assert.Equal(SystemProxyOutcome.Restored, restored.Outcome);
        Assert.Equal(SystemProxySettingsState.Original, restored.ResultingState);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(originalServer, store.Values[K("ProxyServer")]);
        Assert.Equal(originalOverride, store.Values[K("ProxyOverride")]);
        Assert.Equal(originalEnable, store.Values[K("ProxyEnable")]);

        int writesAfterRestore = store.Writes.Count;
        SystemProxyOperationResult restoreAgain = await manager.RestoreAsync();
        Assert.Equal(SystemProxyOutcome.AlreadyRestored, restoreAgain.Outcome);
        Assert.Equal(SystemProxySettingsState.Original, restoreAgain.ResultingState);
        Assert.True(restoreAgain.Succeeded);
        Assert.Equal(writesAfterRestore, store.Writes.Count);
    }

    [Fact]
    public async Task Windows_registry_values_with_quotes_backslashes_and_unicode_roundtrip_exactly()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        const string tricky = "<local>;quoted \"value\";path\\entry;exämple.invalid; trailing ";
        RxValueKey overrideKey = K("ProxyOverride");
        store.Set(overrideKey, RxValue.FromString(tricky));
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);

        SystemProxyOperationResult applied = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));
        Assert.Equal(SystemProxyOutcome.Applied, applied.Outcome);
        Assert.Equal(DesiredOverride, store.Values[overrideKey].StringValue);

        SystemProxyOperationResult restored = await manager.RestoreAsync();
        Assert.Equal(SystemProxyOutcome.Restored, restored.Outcome);
        Assert.Equal(tricky, store.Values[overrideKey].StringValue);
    }

    [Fact]
    public async Task Windows_ipv6_endpoint_is_written_with_brackets_and_restored()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        var endpoint = new SystemProxyEndpoint("::1", 1080);

        SystemProxyOperationResult applied = await manager.ApplyAsync(SystemProxyPlanner.Windows(endpoint));

        Assert.Equal(SystemProxyOutcome.Applied, applied.Outcome);
        Assert.Equal("http=[::1]:1080;https=[::1]:1080;socks=[::1]:1080", store.Values[K("ProxyServer")].StringValue);
        Assert.Equal(SystemProxyOutcome.Restored, (await manager.RestoreAsync()).Outcome);
    }

    [Fact]
    public async Task Partial_write_failure_rolls_back_every_field()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        RxValue originalServer = store.Values[K("ProxyServer")];
        RxValue originalOverride = store.Values[K("ProxyOverride")];
        RxValue originalEnable = store.Values[K("ProxyEnable")];
        store.FailWrite = (key, _) => key.Name == "ProxyEnable";
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);

        SystemProxyOperationResult failed = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));

        Assert.Equal(SystemProxyOutcome.Failed, failed.Outcome);
        Assert.False(failed.Succeeded);
        Assert.Equal(SystemProxySettingsState.Original, failed.ResultingState);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(originalServer, store.Values[K("ProxyServer")]);
        Assert.Equal(originalOverride, store.Values[K("ProxyOverride")]);
        Assert.Equal(originalEnable, store.Values[K("ProxyEnable")]);

        store.FailWrite = null;
        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint))).Outcome);
    }

    [Fact]
    public async Task Incomplete_rollback_is_reported_honestly_and_explicit_recovery_finishes_it()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        RxValue originalServer = store.Values[K("ProxyServer")];
        RxValue originalOverride = store.Values[K("ProxyOverride")];
        RxValue originalEnable = store.Values[K("ProxyEnable")];
        int writeAttempts = 0;
        store.FailWrite = (_, _) => ++writeAttempts is 2 or 3;
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);

        SystemProxyOperationResult failed = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));

        Assert.Equal(SystemProxyOutcome.Failed, failed.Outcome);
        Assert.Equal(SystemProxySettingsState.Mixed, failed.ResultingState);
        Assert.Contains("journal", failed.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(DesiredServer, store.Values[K("ProxyServer")].StringValue);
        Assert.Equal(originalOverride, store.Values[K("ProxyOverride")]);
        Assert.Equal(originalEnable, store.Values[K("ProxyEnable")]);

        store.FailWrite = null;
        SystemProxyOperationResult recovered = await manager.RecoverAsync();

        Assert.Equal(SystemProxyOutcome.RecoveryCompleted, recovered.Outcome);
        Assert.Equal(SystemProxySettingsState.Original, recovered.ResultingState);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(originalServer, store.Values[K("ProxyServer")]);
        Assert.Equal(originalOverride, store.Values[K("ProxyOverride")]);
        Assert.Equal(originalEnable, store.Values[K("ProxyEnable")]);

        SystemProxyOperationResult again = await manager.RecoverAsync();
        Assert.Equal(SystemProxyOutcome.RecoveryNotNeeded, again.Outcome);
        Assert.True(again.Succeeded);
    }

    [Fact]
    public async Task Recovery_of_a_crash_journal_in_applying_phase_restores_only_matching_fields()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var backend = new WindowsProxyBackend(store);
        var manager = new SystemProxyTransactionManager(backend, temp.Root);
        RxValue originalServer = store.Values[K("ProxyServer")];
        RxValue originalOverride = store.Values[K("ProxyOverride")];
        RxValue originalEnable = store.Values[K("ProxyEnable")];

        var journal = new SystemProxyJournal
        {
            FormatVersion = 1,
            BackendId = backend.BackendId,
            Platform = SystemProxyPlatform.Windows,
            EndpointHost = Endpoint.Host,
            EndpointPort = Endpoint.Port,
            Phase = SystemProxyJournalPhase.Applying,
            TransactionId = "crash-test",
            CreatedAtUtc = DateTimeOffset.UtcNow,
            Entries =
            [
                new() { Area = KeyPath, Name = "ProxyServer", Original = ToJournal(originalServer), Desired = StringJournal(DesiredServer) },
                new() { Area = KeyPath, Name = "ProxyOverride", Original = ToJournal(originalOverride), Desired = StringJournal(DesiredOverride) },
                new() { Area = KeyPath, Name = "ProxyEnable", Original = ToJournal(originalEnable), Desired = new() { Kind = SystemProxyValueKind.DWord, DWordValue = 1 } },
            ],
        };
        Directory.CreateDirectory(manager.JournalDirectory);
        SystemProxyJournalFile.Write(manager.JournalFilePath, journal);
        store.Values[K("ProxyServer")] = RxValue.FromString(DesiredServer); // crash after the first field write.

        SystemProxyOperationResult recovered = await manager.RecoverAsync();

        Assert.Equal(SystemProxyOutcome.RecoveryCompleted, recovered.Outcome);
        Assert.Equal(SystemProxySettingsState.Original, recovered.ResultingState);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.Equal(originalServer, store.Values[K("ProxyServer")]);
        Assert.Equal(originalOverride, store.Values[K("ProxyOverride")]);
        Assert.Equal(originalEnable, store.Values[K("ProxyEnable")]);
    }

    [Fact]
    public async Task Foreign_modification_yields_conflict_and_is_never_overwritten()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        RxValue originalOverride = store.Values[K("ProxyOverride")];
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint))).Outcome);
        store.Set(K("ProxyOverride"), RxValue.FromString("<local>;foreign.invalid"));
        int writes = store.Writes.Count;

        SystemProxyOperationResult restore = await manager.RestoreAsync();

        Assert.Equal(SystemProxyOutcome.Conflict, restore.Outcome);
        Assert.Equal(SystemProxySettingsState.Unknown, restore.ResultingState);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(writes, store.Writes.Count);
        Assert.Equal("<local>;foreign.invalid", store.Values[K("ProxyOverride")].StringValue);

        SystemProxyOperationResult recover = await manager.RecoverAsync();
        Assert.Equal(SystemProxyOutcome.Conflict, recover.Outcome);
        Assert.Equal(writes, store.Writes.Count);
        Assert.True(File.Exists(manager.JournalFilePath));

        store.Set(K("ProxyOverride"), RxValue.FromString(DesiredOverride));
        SystemProxyOperationResult restored = await manager.RestoreAsync();
        Assert.Equal(SystemProxyOutcome.Restored, restored.Outcome);
        Assert.Equal(originalOverride, store.Values[K("ProxyOverride")]);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Tampered_checksum_or_malformed_journal_is_corrupt_and_changes_nothing()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint))).Outcome);
        int writes = store.Writes.Count;
        string text = File.ReadAllText(manager.JournalFilePath);
        int index = text.IndexOf("\"Sha256\":\"", StringComparison.Ordinal);
        Assert.True(index >= 0);
        int hashStart = index + "\"Sha256\":\"".Length;
        char replacement = text[hashStart] == '0' ? '1' : '0';
        File.WriteAllText(manager.JournalFilePath, text[..hashStart] + replacement + text[(hashStart + 1)..]);

        SystemProxyOperationResult corrupt = await manager.RestoreAsync();

        Assert.Equal(SystemProxyOutcome.CorruptJournal, corrupt.Outcome);
        Assert.False(corrupt.Succeeded);
        Assert.Equal(writes, store.Writes.Count);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal(SystemProxyOutcome.CorruptJournal, (await manager.RecoverAsync()).Outcome);

        File.WriteAllText(manager.JournalFilePath, "{ not a journal");
        Assert.Equal(SystemProxyOutcome.CorruptJournal, (await manager.RestoreAsync()).Outcome);
        Assert.Equal(writes, store.Writes.Count);
    }

    [Fact]
    public async Task Stale_temporary_journal_is_never_read_and_is_cleaned_under_the_lock()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Directory.CreateDirectory(manager.JournalDirectory);
        string stale = Path.Combine(manager.JournalDirectory, "journal.deadbeef.tmp");
        string unrelated = Path.Combine(manager.JournalDirectory, "unrelated.note");
        File.WriteAllText(stale, "not a journal");
        File.WriteAllText(unrelated, "leave me");

        SystemProxyOperationResult applied = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));

        Assert.Equal(SystemProxyOutcome.Applied, applied.Outcome);
        Assert.False(File.Exists(stale));
        Assert.True(File.Exists(unrelated));
    }

    [Fact]
    public async Task AppData_path_that_is_a_file_fails_without_touching_settings()
    {
        using var temp = new TempRoot();
        string blocked = Path.Combine(temp.Root, "blocked-app-data");
        File.WriteAllText(blocked, "not a directory");
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), blocked);

        SystemProxyOperationResult result = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));

        Assert.Equal(SystemProxyOutcome.Failed, result.Outcome);
        Assert.False(result.Succeeded);
        Assert.Empty(store.Reads);
        Assert.Empty(store.Writes);
    }

    [Fact]
    public async Task Read_only_journal_blocks_restore_before_writing_any_field()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint))).Outcome);
        int writes = store.Writes.Count;
        File.SetAttributes(manager.JournalFilePath, FileAttributes.ReadOnly);
        try
        {
            SystemProxyOperationResult failed = await manager.RestoreAsync();

            Assert.Equal(SystemProxyOutcome.Failed, failed.Outcome);
            Assert.True(File.Exists(manager.JournalFilePath));
            Assert.Equal(writes, store.Writes.Count);
            Assert.Equal(DesiredServer, store.Values[K("ProxyServer")].StringValue);
        }
        finally
        {
            File.SetAttributes(manager.JournalFilePath, FileAttributes.Normal);
        }

        Assert.Equal(SystemProxyOutcome.Restored, (await manager.RestoreAsync()).Outcome);
    }

    [Fact]
    public async Task Unreadable_journal_path_is_not_mistaken_for_no_journal()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Directory.CreateDirectory(manager.JournalDirectory);
        Directory.CreateDirectory(manager.JournalFilePath);

        SystemProxyOperationResult result = await manager.RestoreAsync();

        Assert.Equal(SystemProxyOutcome.Failed, result.Outcome);
        Assert.False(result.Succeeded);
        Assert.Empty(store.Reads);
        Assert.Empty(store.Writes);
        Assert.True(Directory.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Single_writer_lock_returns_busy_without_reads_writes_or_journal()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Directory.CreateDirectory(manager.JournalDirectory);
        using (var held = new FileStream(manager.LockFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            SystemProxyOperationResult busy = await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint));
            Assert.Equal(SystemProxyOutcome.Busy, busy.Outcome);
            Assert.False(busy.Succeeded);
            Assert.Empty(store.Reads);
            Assert.Empty(store.Writes);
            Assert.False(File.Exists(manager.JournalFilePath));
        }

        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint))).Outcome);
    }

    [Fact]
    public async Task Invalid_plan_is_rejected_without_io_lock_or_directory()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        var steps = SystemProxyPlanner.Windows(Endpoint).Steps.ToArray();
        steps[2] = SystemProxyRegistrySet.ForDWordValue(KeyPath, "ProxyEnable", 0);
        var invalid = new SystemProxyPlan(SystemProxyPlatform.Windows, Endpoint, steps, SystemProxyPlanner.Windows(Endpoint).Notes);

        SystemProxyOperationResult result = await manager.ApplyAsync(invalid);

        Assert.Equal(SystemProxyOutcome.Rejected, result.Outcome);
        Assert.NotNull(result.Validation);
        Assert.False(result.Validation!.IsValid);
        Assert.Empty(store.Reads);
        Assert.Empty(store.Writes);
        Assert.False(Directory.Exists(manager.JournalDirectory));
    }

    [Fact]
    public async Task Journal_from_another_backend_conflicts_without_touching_its_fields()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint))).Outcome);
        var gnomeExecutor = new FakeGsettingsExecutor();
        gnomeExecutor.Values.Clear();
        var other = new SystemProxyTransactionManager(new LinuxGnomeProxyBackend(gnomeExecutor), temp.Root);

        SystemProxyOperationResult result = await other.RestoreAsync();

        Assert.Equal(SystemProxyOutcome.Conflict, result.Outcome);
        Assert.Empty(gnomeExecutor.Commands);
        Assert.True(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Journal_file_is_owner_only()
    {
        using var temp = new TempRoot();
        FakeRxStore store = SeededStore();
        var manager = new SystemProxyTransactionManager(new WindowsProxyBackend(store), temp.Root);
        Assert.Equal(SystemProxyOutcome.Applied, (await manager.ApplyAsync(SystemProxyPlanner.Windows(Endpoint))).Outcome);

        if (OperatingSystem.IsWindows())
        {
            FileSecurity security = new FileInfo(manager.JournalFilePath).GetAccessControl();
            Assert.True(security.AreAccessRulesProtected);
            var rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToArray();
            Assert.NotEmpty(rules);
            SecurityIdentifier? currentUser = WindowsIdentity.GetCurrent().User;
            Assert.NotNull(currentUser);
            foreach (FileSystemAccessRule rule in rules)
            {
                Assert.Equal(currentUser, rule.IdentityReference);
            }
        }
        else
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(manager.JournalFilePath));
        }
    }

    private static RxValueKey K(string name) => new(KeyPath, name);

    private static FakeRxStore SeededStore()
    {
        var store = new FakeRxStore();
        store.Values[K("ProxyEnable")] = RxValue.FromDWord(0);
        store.Values[K("ProxyServer")] = RxValue.FromString("http=127.0.0.1:9;https=127.0.0.1:9;socks=127.0.0.1:9");
        store.Values[K("ProxyOverride")] = RxValue.FromString("<local>;a\"b\\c;exämple.invalid");
        return store;
    }

    private static SystemProxyJournalValue? ToJournal(RxValue? value) => value is null ? null
        : value.Kind == RxValueKind.String
            ? new() { Kind = SystemProxyValueKind.String, StringValue = value.StringValue }
            : new() { Kind = SystemProxyValueKind.DWord, DWordValue = value.DWordValue };

    private static SystemProxyJournalValue StringJournal(string value) =>
        new() { Kind = SystemProxyValueKind.String, StringValue = value };
}
