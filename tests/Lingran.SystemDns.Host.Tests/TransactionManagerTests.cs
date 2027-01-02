namespace Lingran.SystemDns.Host.Tests;

public sealed class TransactionManagerTests
{
    [Fact]
    public async Task Apply_records_original_and_restore_puts_it_back()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult applied = await manager.ApplyAsync();
        Assert.True(applied.Succeeded, applied.Message);
        Assert.Equal(SystemDnsOutcome.Applied, applied.Outcome);
        Assert.Equal("127.0.0.1", backend.Current);
        Assert.True(File.Exists(manager.JournalFilePath));
        using var envelope = System.Text.Json.JsonDocument.Parse(File.ReadAllText(manager.JournalFilePath));
        Assert.Equal(1, envelope.RootElement.GetProperty("Format").GetInt32());
        Assert.Equal(64, envelope.RootElement.GetProperty("Sha256").GetString()!.Length);
        using var payload = System.Text.Json.JsonDocument.Parse(envelope.RootElement.GetProperty("Payload").GetString()!);
        Assert.Equal(1, payload.RootElement.GetProperty("FormatVersion").GetInt32());
        Assert.Equal(2, payload.RootElement.GetProperty("Phase").GetInt32());
        Assert.Equal(backend.BackendId, payload.RootElement.GetProperty("BackendId").GetString());
        Assert.Contains("memory test target", payload.RootElement.GetProperty("TargetDescription").GetString());

        SystemDnsOperationResult restored = await manager.RestoreAsync();
        Assert.True(restored.Succeeded, restored.Message);
        Assert.Equal(SystemDnsOutcome.Restored, restored.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.True(File.Exists(manager.LockFilePath));
    }

    [Fact]
    public async Task Already_desired_settings_are_not_changed_and_no_journal_is_written()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend { Current = "127.0.0.1" };
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult result = await manager.ApplyAsync();

        Assert.True(result.Succeeded, result.Message);
        Assert.Equal(SystemDnsOutcome.AlreadyApplied, result.Outcome);
        Assert.Equal(0, backend.ApplyCalls);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Restore_without_a_journal_is_idempotent_and_recover_reports_not_needed()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult restore = await manager.RestoreAsync();
        Assert.True(restore.Succeeded);
        Assert.Equal(SystemDnsOutcome.AlreadyRestored, restore.Outcome);
        SystemDnsOperationResult recover = await manager.RecoverAsync();
        Assert.True(recover.Succeeded);
        Assert.Equal(SystemDnsOutcome.RecoveryNotNeeded, recover.Outcome);
        Assert.Equal(0, backend.ApplyCalls);
        Assert.Equal(0, backend.RestoreCalls);
    }

    [Fact]
    public async Task Permission_failure_during_apply_is_rolled_back_and_reported_as_permission_denied()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend { FailApplyWithPermission = true };
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult result = await manager.ApplyAsync();

        Assert.False(result.Succeeded);
        Assert.Equal(SystemDnsOutcome.PermissionDenied, result.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Rollback_failure_retains_the_journal_and_explicit_recovery_completes()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend { FailRestore = true, ApplyThenThrow = true };
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult result = await manager.ApplyAsync();
        Assert.False(result.Succeeded);
        Assert.Equal(SystemDnsOutcome.Failed, result.Outcome);
        Assert.Contains("retained", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(manager.JournalFilePath));
        Assert.Equal("127.0.0.1", backend.Current);

        SystemDnsOperationResult restore = await manager.RestoreAsync();
        Assert.False(restore.Succeeded);
        Assert.Equal(SystemDnsOutcome.PermissionDenied, restore.Outcome);
        Assert.Contains("retained", restore.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(manager.JournalFilePath));

        backend.FailRestore = false;
        SystemDnsOperationResult recovered = await manager.RecoverAsync();
        Assert.True(recovered.Succeeded, recovered.Message);
        Assert.Equal(SystemDnsOutcome.Recovered, recovered.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Pending_journal_is_never_overwritten_and_requires_explicit_recovery()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend { FailRestore = true, ApplyThenThrow = true };
        var first = new SystemDnsTransactionManager(backend, state.Path);
        SystemDnsOperationResult failedApply = await first.ApplyAsync();
        Assert.False(failedApply.Succeeded);
        Assert.True(File.Exists(first.JournalFilePath));
        string pending = File.ReadAllText(first.JournalFilePath);
        using (var pendingEnvelope = System.Text.Json.JsonDocument.Parse(pending))
        using (var pendingPayload = System.Text.Json.JsonDocument.Parse(pendingEnvelope.RootElement.GetProperty("Payload").GetString()!))
            Assert.Equal(1, pendingPayload.RootElement.GetProperty("Phase").GetInt32());

        var second = new SystemDnsTransactionManager(backend, state.Path);
        backend.FailRestore = false;
        backend.ApplyThenThrow = false;
        SystemDnsOperationResult refused = await second.ApplyAsync();
        Assert.False(refused.Succeeded);
        Assert.Equal(SystemDnsOutcome.Conflict, refused.Outcome);
        Assert.Contains("unfinished", refused.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(pending, File.ReadAllText(second.JournalFilePath));
        Assert.Equal("127.0.0.1", backend.Current);
        Assert.Equal(1, backend.ApplyCalls);

        SystemDnsOperationResult recovered = await second.RecoverAsync();
        Assert.True(recovered.Succeeded, recovered.Message);
        Assert.Equal(SystemDnsOutcome.Recovered, recovered.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(second.JournalFilePath));
    }

    [Fact]
    public async Task Applied_journal_with_desired_settings_returns_already_applied_and_recover_restores_originals()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var first = new SystemDnsTransactionManager(backend, state.Path);
        Assert.Equal(SystemDnsOutcome.Applied, (await first.ApplyAsync()).Outcome);

        var second = new SystemDnsTransactionManager(backend, state.Path);
        SystemDnsOperationResult again = await second.ApplyAsync();
        Assert.True(again.Succeeded, again.Message);
        Assert.Equal(SystemDnsOutcome.AlreadyApplied, again.Outcome);
        Assert.Equal(1, backend.ApplyCalls);
        Assert.True(File.Exists(second.JournalFilePath));

        SystemDnsOperationResult recovered = await second.RecoverAsync();
        Assert.True(recovered.Succeeded, recovered.Message);
        Assert.Equal(SystemDnsOutcome.Recovered, recovered.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(second.JournalFilePath));
    }

    [Fact]
    public async Task Applied_journal_with_original_settings_returns_conflict_until_recovered()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var first = new SystemDnsTransactionManager(backend, state.Path);
        Assert.Equal(SystemDnsOutcome.Applied, (await first.ApplyAsync()).Outcome);
        backend.Current = backend.Original;

        var second = new SystemDnsTransactionManager(backend, state.Path);
        SystemDnsOperationResult refused = await second.ApplyAsync();
        Assert.False(refused.Succeeded);
        Assert.Equal(SystemDnsOutcome.Conflict, refused.Outcome);
        Assert.True(File.Exists(second.JournalFilePath));

        SystemDnsOperationResult recovered = await second.RecoverAsync();
        Assert.True(recovered.Succeeded, recovered.Message);
        Assert.Equal(SystemDnsOutcome.Recovered, recovered.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(second.JournalFilePath));
    }

    [Fact]
    public async Task Foreign_values_are_never_overwritten_by_restore_or_recover()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);
        Assert.True((await manager.ApplyAsync()).Succeeded);
        backend.Current = "203.0.113.99";

        SystemDnsOperationResult restore = await manager.RestoreAsync();
        Assert.False(restore.Succeeded);
        Assert.Equal(SystemDnsOutcome.Conflict, restore.Outcome);
        Assert.Equal("203.0.113.99", backend.Current);
        Assert.True(File.Exists(manager.JournalFilePath));

        SystemDnsOperationResult recover = await manager.RecoverAsync();
        Assert.False(recover.Succeeded);
        Assert.Equal(SystemDnsOutcome.Conflict, recover.Outcome);
        Assert.Equal("203.0.113.99", backend.Current);
        Assert.True(File.Exists(manager.JournalFilePath));

        backend.Current = backend.Desired;
        SystemDnsOperationResult completed = await manager.RecoverAsync();
        Assert.True(completed.Succeeded, completed.Message);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Tampered_journal_fails_validation_without_touching_the_backend()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);
        Assert.True((await manager.ApplyAsync()).Succeeded);
        string text = File.ReadAllText(manager.JournalFilePath);
        string tampered = text.Replace("198.51.100.53", "198.51.100.54", StringComparison.Ordinal);
        Assert.NotEqual(text, tampered);
        File.WriteAllText(manager.JournalFilePath, tampered);
        int restoreCallsBefore = backend.RestoreCalls;

        SystemDnsOperationResult restore = await manager.RestoreAsync();
        Assert.False(restore.Succeeded);
        Assert.Equal(SystemDnsOutcome.Failed, restore.Outcome);
        Assert.Contains("checksum", restore.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("127.0.0.1", backend.Current);
        Assert.Equal(restoreCallsBefore, backend.RestoreCalls);
        Assert.True(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Journal_from_another_target_is_rejected_without_modification()
    {
        using var state = new TempDirectory();
        var first = new MemoryDnsBackend();
        Assert.True((await new SystemDnsTransactionManager(first, state.Path).ApplyAsync()).Succeeded);
        var other = new MemoryDnsBackend { BackendId = "tests.memory.other" };
        var otherManager = new SystemDnsTransactionManager(other, state.Path);

        SystemDnsOperationResult recovered = await otherManager.RecoverAsync();
        Assert.False(recovered.Succeeded);
        Assert.Equal(SystemDnsOutcome.Conflict, recovered.Outcome);
        Assert.Equal(other.Original, other.Current);
        Assert.True(File.Exists(otherManager.JournalFilePath));
        SystemDnsOperationResult applied = await otherManager.ApplyAsync();
        Assert.False(applied.Succeeded);
        Assert.Equal(SystemDnsOutcome.Conflict, applied.Outcome);
        Assert.Equal(0, other.ApplyCalls);
    }

    [Fact]
    public async Task Change_between_capture_and_apply_is_detected_and_not_overwritten()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        backend.OnCapture = count =>
        {
            if (count == 1) backend.Current = "203.0.113.42";
        };
        var manager = new SystemDnsTransactionManager(backend, state.Path);

        SystemDnsOperationResult result = await manager.ApplyAsync();

        Assert.False(result.Succeeded);
        Assert.Equal(SystemDnsOutcome.Conflict, result.Outcome);
        Assert.Equal("203.0.113.42", backend.Current);
        Assert.Equal(0, backend.ApplyCalls);
        Assert.False(File.Exists(manager.JournalFilePath));
    }
}
