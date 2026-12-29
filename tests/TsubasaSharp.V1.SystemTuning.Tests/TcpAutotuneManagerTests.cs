namespace TsubasaSharp.V1.SystemTuning.Tests;

public sealed class TcpAutotuneManagerTests
{
    [Fact]
    public void Preview_reads_current_values_and_plans_only_the_maximum_raise_without_any_write()
    {
        var env = new TestEnvironment();

        TcpAutotuneInspection inspection = env.Manager.Inspect();

        Assert.False(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.Ready, inspection.Code);
        Assert.True(inspection.ChangeRequired);
        Assert.False(inspection.Managed);
        Assert.Equal(new TcpAutotuneVector(4096, 16384, 4194304), inspection.CurrentWmem);
        Assert.Equal(new TcpAutotuneVector(4096, 131072, 6291456), inspection.CurrentRmem);
        Assert.Equal(new TcpAutotuneVector(4096, 16384, 33554432), inspection.TargetWmem);
        Assert.Equal(new TcpAutotuneVector(4096, 131072, 33554432), inspection.TargetRmem);
        Assert.Equal(0, env.FileSystem.TotalMutations);
        Assert.Equal(0, env.FileSystem.Creates);
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
    }

    [Fact]
    public void Consent_linux_and_administrator_are_independent_library_gates()
    {
        var env = new TestEnvironment();

        TcpAutotuneOperationResult noConsent = env.Manager.Apply(consent: false);
        TcpAutotuneOperationResult noConsentRestore = env.Manager.Restore(consent: false);
        Assert.False(noConsent.Succeeded);
        Assert.Equal(TcpAutotuneCodes.ConsentRequired, noConsent.Code);
        Assert.False(noConsentRestore.Succeeded);
        Assert.Equal(TcpAutotuneCodes.ConsentRequired, noConsentRestore.Code);
        Assert.Equal(0, env.FileSystem.TotalMutations);

        var nonLinuxManager = new TcpAutotuneManager(env.Environment with { IsLinux = false });
        Assert.Equal(TcpAutotuneCodes.UnsupportedPlatform, nonLinuxManager.Inspect().Code);
        Assert.Equal(TcpAutotuneCodes.UnsupportedPlatform, nonLinuxManager.Apply(true).Code);
        Assert.Equal(TcpAutotuneCodes.UnsupportedPlatform, nonLinuxManager.Restore(true).Code);
        Assert.Equal(0, env.FileSystem.TotalMutations);

        var nonAdminManager = new TcpAutotuneManager(env.Environment with { IsAdministrator = false });
        Assert.Equal(TcpAutotuneCodes.AdministratorRequired, nonAdminManager.Apply(true).Code);
        Assert.Equal(TcpAutotuneCodes.AdministratorRequired, nonAdminManager.Restore(true).Code);
        Assert.Equal(0, env.FileSystem.TotalMutations);
    }

    [Fact]
    public void Apply_runtime_only_verifies_idempotence_and_restore_returns_the_exact_baseline()
    {
        var env = new TestEnvironment();
        TcpAutotuneOperationResult first = env.Manager.Apply(consent: true);

        Assert.True(first.Succeeded);
        Assert.True(first.Changed);
        Assert.False(first.Persisted);
        Assert.Equal(TcpAutotuneCodes.Applied, first.Code);
        Assert.Equal(TestEnvironment.DesiredWmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.DesiredRmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        TcpAutotuneInspection active = env.Manager.Inspect();
        Assert.False(active.IsError);
        Assert.Equal(TcpAutotuneCodes.Applied, active.Code);
        Assert.True(active.Managed);
        Assert.False(active.DropInPresent);
        Assert.NotNull(active.Journal);

        int writesAfterApply = env.FileSystem.TotalMutations;
        TcpAutotuneOperationResult second = env.Manager.Apply(consent: true);
        Assert.True(second.Succeeded);
        Assert.False(second.Changed);
        Assert.Equal(TcpAutotuneCodes.AlreadyApplied, second.Code);
        Assert.Equal(writesAfterApply, env.FileSystem.TotalMutations);

        // After a reboot a runtime-only apply is inactive. The journal baseline is still owned.
        env.FileSystem.ForeignWrite(env.Paths.WmemFile, TestEnvironment.Wmem + "\n");
        env.FileSystem.ForeignWrite(env.Paths.RmemFile, TestEnvironment.Rmem + "\n");
        TcpAutotuneInspection inactive = env.Manager.Inspect();
        Assert.False(inactive.IsError);
        Assert.Equal(TcpAutotuneCodes.AppliedInactive, inactive.Code);
        Assert.True(inactive.ChangeRequired);
        TcpAutotuneOperationResult reactivated = env.Manager.Apply(consent: true);
        Assert.True(reactivated.Succeeded);
        Assert.True(reactivated.Changed);
        Assert.Equal(TcpAutotuneCodes.Applied, reactivated.Code);

        TcpAutotuneOperationResult restored = env.Manager.Restore(consent: true);
        Assert.True(restored.Succeeded);
        Assert.True(restored.Changed);
        Assert.False(restored.RolledBack);
        Assert.Equal(TcpAutotuneCodes.Restored, restored.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
        Assert.Equal(TcpAutotuneCodes.Ready, env.Manager.Inspect().Code);

        TcpAutotuneOperationResult secondRestore = env.Manager.Restore(consent: true);
        Assert.True(secondRestore.Succeeded);
        Assert.False(secondRestore.Changed);
        Assert.Equal(TcpAutotuneCodes.NothingToRestore, secondRestore.Code);
    }

    [Fact]
    public void Apply_persist_installs_only_the_owned_two_line_dropin_and_restore_removes_it()
    {
        var env = new TestEnvironment();
        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true);

        Assert.True(result.Succeeded);
        Assert.True(result.Persisted);
        Assert.Equal(TcpAutotuneCodes.Applied, result.Code);
        TcpAutotuneInspection active = env.Manager.Inspect();
        Assert.False(active.IsError);
        Assert.Equal(TcpAutotuneCodes.Applied, active.Code);
        Assert.True(active.Managed);
        Assert.True(active.DropInPresent);
        Assert.True(active.DropInOwned);
        Assert.NotNull(active.Journal);
        Assert.Equal("2026-12-29T04:00:00.0000000+00:00", active.Journal!.CreatedAtUtc.ToString("O"));

        string dropIn = env.FileSystem.Text(env.Paths.DropInFile)!;
        Assert.StartsWith("# TsubasaSharp tcp-autotune drop-in (managed; do not edit)\n", dropIn);
        Assert.Contains("# owner-id: " + active.Journal.OwnerId + "\n", dropIn);
        Assert.Contains("restore --consent", dropIn);
        Assert.DoesNotContain("net.core", dropIn);
        string[] sysctls = dropIn.Split('\n').Where(line => line.StartsWith("net.", StringComparison.Ordinal)).ToArray();
        Assert.Equal(new[]
        {
            "net.ipv4.tcp_wmem = " + TestEnvironment.DesiredWmem,
            "net.ipv4.tcp_rmem = " + TestEnvironment.DesiredRmem,
        }, sysctls);

        int mutations = env.FileSystem.TotalMutations;
        TcpAutotuneOperationResult repeat = env.Manager.Apply(consent: true, persist: true);
        Assert.True(repeat.Succeeded);
        Assert.False(repeat.Changed);
        Assert.Equal(TcpAutotuneCodes.AlreadyApplied, repeat.Code);
        Assert.Equal(mutations, env.FileSystem.TotalMutations);

        TcpAutotuneOperationResult restored = env.Manager.Restore(consent: true);
        Assert.True(restored.Succeeded);
        Assert.Equal(TcpAutotuneCodes.Restored, restored.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
        Assert.Equal(TcpAutotuneCodes.Ready, env.Manager.Inspect().Code);
    }

    [Fact]
    public void Persistence_flag_must_match_an_existing_journal_and_conflicts_fail_closed()
    {
        var env = new TestEnvironment();
        Assert.True(env.Manager.Apply(consent: true).Succeeded);
        int mutations = env.FileSystem.TotalMutations;

        TcpAutotuneOperationResult switched = env.Manager.Apply(consent: true, persist: true);

        Assert.False(switched.Succeeded);
        Assert.Equal(TcpAutotuneCodes.JournalConflict, switched.Code);
        Assert.Equal(mutations, env.FileSystem.TotalMutations);
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));

        var persisted = new TestEnvironment();
        Assert.True(persisted.Manager.Apply(consent: true, persist: true).Succeeded);
        int persistedMutations = persisted.FileSystem.TotalMutations;
        TcpAutotuneOperationResult switchedBack = persisted.Manager.Apply(consent: true);
        Assert.False(switchedBack.Succeeded);
        Assert.Equal(TcpAutotuneCodes.JournalConflict, switchedBack.Code);
        Assert.Equal(persistedMutations, persisted.FileSystem.TotalMutations);
    }

    [Fact]
    public void Existing_larger_maximum_is_never_lowered_and_already_at_target_is_a_noop()
    {
        var env = new TestEnvironment();
        env.FileSystem.ForeignWrite(env.Paths.WmemFile, "4096 16384 67108864\n");

        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.False(inspection.IsError);
        Assert.Equal(new TcpAutotuneVector(4096, 16384, 67108864), inspection.TargetWmem);
        Assert.Equal(new TcpAutotuneVector(4096, 131072, 33554432), inspection.TargetRmem);

        TcpAutotuneOperationResult applied = env.Manager.Apply(consent: true);
        Assert.True(applied.Succeeded);
        Assert.Equal("4096 16384 67108864", env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.DesiredRmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());

        TcpAutotuneOperationResult restored = env.Manager.Restore(consent: true);
        Assert.True(restored.Succeeded);
        Assert.Equal(TcpAutotuneCodes.Restored, restored.Code);
        Assert.Equal("4096 16384 67108864", env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
    }

    [Fact]
    public void Already_at_target_apply_is_noop_and_never_creates_a_journal()
    {
        var env = new TestEnvironment();
        env.FileSystem.ForeignWrite(env.Paths.WmemFile, TestEnvironment.DesiredWmem + "\n");
        env.FileSystem.ForeignWrite(env.Paths.RmemFile, TestEnvironment.DesiredRmem + "\n");

        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.False(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.AlreadyAtTarget, inspection.Code);
        Assert.False(inspection.ChangeRequired);
        Assert.Equal(0, env.FileSystem.TotalMutations);

        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true);
        Assert.True(result.Succeeded);
        Assert.False(result.Changed);
        Assert.Equal(TcpAutotuneCodes.AlreadyAtTarget, result.Code);
        Assert.Equal(0, env.FileSystem.TotalMutations);
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
    }

    [Fact]
    public void Invalid_current_values_are_rejected_before_any_write()
    {
        var env = new TestEnvironment();
        env.FileSystem.ForeignWrite(env.Paths.WmemFile, "garbage\n");

        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.True(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.InvalidCurrentValue, inspection.Code);
        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true);
        Assert.False(result.Succeeded);
        Assert.Equal(TcpAutotuneCodes.InvalidCurrentValue, result.Code);
        Assert.Equal(0, env.FileSystem.TotalMutations);
    }

    [Fact]
    public void Apply_read_only_filesystem_fails_before_mutating_sysctls()
    {
        var env = new TestEnvironment();
        env.FileSystem.ReadOnly = true;

        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true);

        Assert.False(result.Succeeded);
        Assert.Equal(TcpAutotuneCodes.ReadOnlyFileSystem, result.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
    }

    [Fact]
    public void Partial_apply_failure_rolls_back_sysctls_dropin_and_journal()
    {
        var env = new TestEnvironment();
        bool firstFailure = true;
        env.FileSystem.WriteInPlaceBehavior = path =>
            firstFailure && path == env.Paths.RmemFile ? FailOnce() : null;

        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true);

        Assert.False(result.Succeeded);
        Assert.True(result.RolledBack);
        Assert.False(result.Changed);
        Assert.Equal(TcpAutotuneCodes.ReadOnlyFileSystem, result.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
        Assert.Equal(TcpAutotuneCodes.Ready, env.Manager.Inspect().Code);
        return;

        TcpAutotuneIoStatus FailOnce()
        {
            firstFailure = false;
            return TcpAutotuneIoStatus.ReadOnly;
        }
    }

    [Fact]
    public void Partial_readback_mismatch_rolls_back_and_a_later_retry_succeeds()
    {
        var env = new TestEnvironment();
        bool corrupted = false;
        env.FileSystem.AfterWrite = path =>
        {
            if (!corrupted && path == env.Paths.RmemFile)
            {
                corrupted = true;
                env.FileSystem.ForeignWrite(path, "4096 131072 16777216\n");
            }
        };

        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true);

        Assert.False(result.Succeeded);
        Assert.True(result.RolledBack);
        Assert.Equal(TcpAutotuneCodes.ReadbackMismatch, result.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));

        env.FileSystem.AfterWrite = null;
        TcpAutotuneOperationResult retry = env.Manager.Apply(consent: true, persist: true);
        Assert.True(retry.Succeeded);
        Assert.True(retry.Changed);
        Assert.Equal(TcpAutotuneCodes.Applied, retry.Code);
    }

    [Fact]
    public void Cancellation_during_apply_rolls_back_to_the_exact_baseline()
    {
        var env = new TestEnvironment();
        using var cancellation = new CancellationTokenSource();
        bool cancelled = false;
        env.FileSystem.AfterWrite = path =>
        {
            if (!cancelled && path == env.Paths.WmemFile)
            {
                cancelled = true;
                cancellation.Cancel();
            }
        };

        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true, cancellation.Token);

        Assert.False(result.Succeeded);
        Assert.True(result.RolledBack);
        Assert.Equal(TcpAutotuneCodes.Cancelled, result.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
    }

    [Fact]
    public void Cancellation_during_restore_retains_a_resumable_journal()
    {
        var env = new TestEnvironment();
        Assert.True(env.Manager.Apply(consent: true, persist: true).Succeeded);
        using var cancellation = new CancellationTokenSource();
        bool cancelled = false;
        env.FileSystem.AfterWrite = path =>
        {
            if (!cancelled && path == env.Paths.WmemFile)
            {
                cancelled = true;
                cancellation.Cancel();
            }
        };

        TcpAutotuneOperationResult interrupted = env.Manager.Restore(consent: true, cancellation.Token);

        Assert.False(interrupted.Succeeded);
        Assert.Equal(TcpAutotuneCodes.Cancelled, interrupted.Code);
        Assert.NotNull(env.FileSystem.Text(env.Paths.JournalFile));
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.DesiredRmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.True(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.RestoreInterrupted, inspection.Code);
        Assert.False(inspection.DropInPresent);

        env.FileSystem.AfterWrite = null;
        TcpAutotuneOperationResult resumed = env.Manager.Restore(consent: true);
        Assert.True(resumed.Succeeded);
        Assert.Equal(TcpAutotuneCodes.Restored, resumed.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
    }

    [Fact]
    public void Restore_failure_retains_journal_and_retry_completes_the_exact_baseline()
    {
        var env = new TestEnvironment();
        Assert.True(env.Manager.Apply(consent: true, persist: true).Succeeded);
        bool failed = false;
        env.FileSystem.WriteInPlaceBehavior = path =>
        {
            if (!failed && path == env.Paths.WmemFile)
            {
                failed = true;
                return TcpAutotuneIoStatus.IoFailure;
            }
            return null;
        };

        TcpAutotuneOperationResult failedRestore = env.Manager.Restore(consent: true);

        Assert.False(failedRestore.Succeeded);
        Assert.Equal(TcpAutotuneCodes.IoFailure, failedRestore.Code);
        Assert.NotNull(env.FileSystem.Text(env.Paths.JournalFile));
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Equal(TestEnvironment.DesiredWmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TcpAutotuneCodes.RestoreInterrupted, env.Manager.Inspect().Code);

        env.FileSystem.WriteInPlaceBehavior = null;
        TcpAutotuneOperationResult resumed = env.Manager.Restore(consent: true);
        Assert.True(resumed.Succeeded);
        Assert.Equal(TcpAutotuneCodes.Restored, resumed.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
    }

    [Fact]
    public void Failed_rollback_keeps_the_journal_for_restore_recovery()
    {
        var env = new TestEnvironment();
        bool rmemFailed = false;
        env.FileSystem.WriteInPlaceBehavior = path =>
        {
            if (!rmemFailed && path == env.Paths.RmemFile)
            {
                rmemFailed = true;
                return TcpAutotuneIoStatus.ReadOnly;
            }
            if (rmemFailed && path == env.Paths.WmemFile)
                return TcpAutotuneIoStatus.IoFailure;
            return null;
        };

        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true);

        Assert.False(result.Succeeded);
        Assert.False(result.RolledBack);
        Assert.Equal(TcpAutotuneCodes.RollbackFailed, result.Code);
        Assert.NotNull(env.FileSystem.Text(env.Paths.JournalFile));
        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.True(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.ApplyInterrupted, inspection.Code);

        env.FileSystem.WriteInPlaceBehavior = null;
        TcpAutotuneOperationResult recovered = env.Manager.Restore(consent: true);
        Assert.True(recovered.Succeeded);
        Assert.Equal(TcpAutotuneCodes.Restored, recovered.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
    }

    [Fact]
    public void Failed_final_journal_verification_rolls_back_to_a_resumable_applying_state()
    {
        var env = new TestEnvironment();
        bool injectFinalVerificationFailure = true;
        env.FileSystem.AfterWrite = path =>
        {
            if (path != env.Paths.JournalFile || !injectFinalVerificationFailure)
                return;
            string? journalText = env.FileSystem.Text(path);
            if (journalText is null || !journalText.Contains("\"applied\"", StringComparison.Ordinal))
                return;
            injectFinalVerificationFailure = false;
            env.FileSystem.DeleteBehavior = candidate => candidate == env.Paths.JournalFile
                ? TcpAutotuneIoStatus.IoFailure
                : null;
            throw new InvalidOperationException("Simulated read-back failure after writing the Applied journal.");
        };

        TcpAutotuneOperationResult result = env.Manager.Apply(consent: true, persist: true);

        Assert.False(result.Succeeded);
        Assert.Equal(TcpAutotuneCodes.RollbackFailed, result.Code);
        string retainedJournal = env.FileSystem.Text(env.Paths.JournalFile)!;
        Assert.Contains("\"applying\"", retainedJournal, StringComparison.Ordinal);
        Assert.Null(env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Equal(TcpAutotuneCodes.ApplyInterrupted, env.Manager.Inspect().Code);

        env.FileSystem.DeleteBehavior = null;
        TcpAutotuneOperationResult restored = env.Manager.Restore(consent: true);

        Assert.True(restored.Succeeded, restored.Code + ": " + restored.Message);
        Assert.Equal(TcpAutotuneCodes.Restored, restored.Code);
        Assert.Equal(TestEnvironment.Wmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
        Assert.Equal(TestEnvironment.Rmem, env.FileSystem.Text(env.Paths.RmemFile)!.TrimEnd());
        Assert.Null(env.FileSystem.Text(env.Paths.JournalFile));
    }

    [Fact]
    public void Foreign_dropin_without_ownership_is_never_adopted_modified_or_deleted()
    {
        var env = new TestEnvironment();
        const string foreign = "net.ipv4.tcp_wmem = 1 2 3\n";
        env.FileSystem.Seed(env.Paths.DropInFile, foreign);

        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.True(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.DropInConflict, inspection.Code);
        Assert.True(inspection.DropInPresent);
        Assert.False(inspection.DropInOwned);

        TcpAutotuneOperationResult apply = env.Manager.Apply(consent: true);
        TcpAutotuneOperationResult restore = env.Manager.Restore(consent: true);
        Assert.False(apply.Succeeded);
        Assert.Equal(TcpAutotuneCodes.DropInConflict, apply.Code);
        Assert.False(restore.Succeeded);
        Assert.Equal(TcpAutotuneCodes.DropInConflict, restore.Code);
        Assert.Equal(foreign, env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Equal(0, env.FileSystem.TotalMutations);
    }

    [Fact]
    public void Tampered_journal_checksum_fails_closed_without_mutation()
    {
        var env = new TestEnvironment();
        Assert.True(env.Manager.Apply(consent: true, persist: true).Succeeded);
        string original = env.FileSystem.Text(env.Paths.JournalFile)!;
        string tampered = original.Replace("\"applied\"", "\"applying\"", StringComparison.Ordinal);
        Assert.NotEqual(original, tampered);
        env.FileSystem.ForeignWrite(env.Paths.JournalFile, tampered);
        int mutations = env.FileSystem.TotalMutations;

        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.True(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.JournalCorrupt, inspection.Code);
        TcpAutotuneOperationResult apply = env.Manager.Apply(consent: true, persist: true);
        TcpAutotuneOperationResult restore = env.Manager.Restore(consent: true);
        Assert.Equal(TcpAutotuneCodes.JournalCorrupt, apply.Code);
        Assert.Equal(TcpAutotuneCodes.JournalCorrupt, restore.Code);
        Assert.False(apply.Succeeded);
        Assert.False(restore.Succeeded);
        Assert.Equal(mutations, env.FileSystem.TotalMutations);
        Assert.Equal(tampered, env.FileSystem.Text(env.Paths.JournalFile));
    }

    [Fact]
    public void Modified_dropin_is_refused_by_inspect_apply_and_restore()
    {
        var env = new TestEnvironment();
        Assert.True(env.Manager.Apply(consent: true, persist: true).Succeeded);
        string original = env.FileSystem.Text(env.Paths.DropInFile)!;
        string tampered = original + "# foreign edit\n";
        env.FileSystem.ForeignWrite(env.Paths.DropInFile, tampered);
        int mutations = env.FileSystem.TotalMutations;

        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.True(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.DropInTampered, inspection.Code);
        TcpAutotuneOperationResult apply = env.Manager.Apply(consent: true, persist: true);
        TcpAutotuneOperationResult restore = env.Manager.Restore(consent: true);
        Assert.Equal(TcpAutotuneCodes.DropInTampered, apply.Code);
        Assert.Equal(TcpAutotuneCodes.DropInTampered, restore.Code);
        Assert.False(apply.Succeeded);
        Assert.False(restore.Succeeded);
        Assert.Equal(mutations, env.FileSystem.TotalMutations);
        Assert.Equal(tampered, env.FileSystem.Text(env.Paths.DropInFile));
        Assert.Equal(TestEnvironment.DesiredWmem, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
    }

    [Fact]
    public void Foreign_sysctl_value_is_a_conflict_and_is_never_overwritten()
    {
        var env = new TestEnvironment();
        Assert.True(env.Manager.Apply(consent: true, persist: true).Succeeded);
        const string foreign = "4096 16384 8388608";
        env.FileSystem.ForeignWrite(env.Paths.WmemFile, foreign + "\n");
        int mutations = env.FileSystem.TotalMutations;

        TcpAutotuneInspection inspection = env.Manager.Inspect();
        Assert.True(inspection.IsError);
        Assert.Equal(TcpAutotuneCodes.JournalConflict, inspection.Code);
        TcpAutotuneOperationResult apply = env.Manager.Apply(consent: true, persist: true);
        TcpAutotuneOperationResult restore = env.Manager.Restore(consent: true);
        Assert.Equal(TcpAutotuneCodes.JournalConflict, apply.Code);
        Assert.Equal(TcpAutotuneCodes.JournalConflict, restore.Code);
        Assert.False(apply.Succeeded);
        Assert.False(restore.Succeeded);
        Assert.Equal(mutations, env.FileSystem.TotalMutations);
        Assert.Equal(foreign, env.FileSystem.Text(env.Paths.WmemFile)!.TrimEnd());
    }

    [Fact]
    public void Missing_dropin_after_an_applied_persistent_transaction_is_tamper()
    {
        var env = new TestEnvironment();
        Assert.True(env.Manager.Apply(consent: true, persist: true).Succeeded);
        env.FileSystem.Delete(env.Paths.DropInFile);
        int mutations = env.FileSystem.TotalMutations;

        Assert.Equal(TcpAutotuneCodes.DropInTampered, env.Manager.Inspect().Code);
        TcpAutotuneOperationResult restore = env.Manager.Restore(consent: true);
        Assert.False(restore.Succeeded);
        Assert.Equal(TcpAutotuneCodes.DropInTampered, restore.Code);
        Assert.Equal(mutations, env.FileSystem.TotalMutations);
    }
}
