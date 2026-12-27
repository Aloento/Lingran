using System.Collections.Immutable;
using TsubasaSharp.V1.SplitTun.Platform;
using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Tests;

public sealed class PlatformTransactionTests
{
    private sealed class Harness
    {
        public required SimulatedPlatformBackend Backend { get; init; }
        public required SimulatedJournalStore Store { get; init; }
        public required PlatformTunTransactionManager Manager { get; init; }
        public required PlatformTunPlan Plan { get; init; }
        public required PlatformResourceKey R1 { get; init; }
        public required PlatformResourceKey R2 { get; init; }
        public required PlatformResourceKey R3 { get; init; }
    }

    private static Harness CreateHarness()
    {
        SimulatedPlatformBackend backend = new();
        SimulatedJournalStore store = new();
        PlatformResourceKey r1 = new("route", "capture");
        PlatformResourceKey r2 = new("dns", "servers");
        PlatformResourceKey r3 = new("address", "tun");
        backend.Seed(r1, "original-route");
        backend.Seed(r2, "original-dns");
        backend.PreparedChangeSet = new PlatformChangeSet
        {
            Description = "simulated TUN setup",
            Changes =
            [
                new PlatformResourceChange { Key = r1, Value = "transaction-route" },
                new PlatformResourceChange { Key = r2, Value = "transaction-dns" },
                new PlatformResourceChange { Key = r3, Value = "transaction-address" },
            ],
        };
        PlatformTunPlan plan = PlatformTunPlan.Create(
            CapturePlan.Create(CaptureConfiguration.Default),
            new TunInterfaceRequest("tun-sim"));
        return new Harness
        {
            Backend = backend,
            Store = store,
            Manager = new PlatformTunTransactionManager(backend, store),
            Plan = plan,
            R1 = r1,
            R2 = r2,
            R3 = r3,
        };
    }

    private static PlatformTransactionJournal SetStatus(PlatformTransactionJournal journal, PlatformTransactionStatus status) =>
        journal with { Status = status };

    private static PlatformTransactionJournal ManualJournal(Harness h, string transactionId, PlatformTransactionStatus status) => new()
    {
        TransactionId = transactionId,
        PlatformId = "sim-platform",
        Description = "simulated interrupted transaction",
        Status = status,
        Entries =
        [
            new PlatformJournalEntry { Key = h.R1, OriginalValue = "original-route", NewValue = "transaction-route" },
            new PlatformJournalEntry { Key = h.R2, OriginalValue = "original-dns", NewValue = "transaction-dns" },
            new PlatformJournalEntry { Key = h.R3, OriginalValue = null, NewValue = "transaction-address" },
        ],
    };

    [Fact]
    public async Task Prepare_journals_original_values_without_writing_platform_state()
    {
        Harness h = CreateHarness();

        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);
        PlatformTransactionJournal journal = transaction.Journal;

        Assert.Equal(PlatformTransactionStatus.Prepared, journal.Status);
        Assert.Equal("sim-platform", journal.PlatformId);
        Assert.StartsWith("sim-platform:", journal.TransactionId, StringComparison.Ordinal);
        Assert.Equal("simulated TUN setup", journal.Description);
        Assert.Equal(transaction.TransactionId, journal.TransactionId);
        Assert.True(journal.NeedsRecovery);
        Assert.False(journal.IsTerminal);
        Assert.Same(h.Plan, h.Backend.LastPlan);
        Assert.Equal(1, h.Backend.PrepareCalls);
        Assert.Empty(h.Backend.WriteAttempts);
        Assert.Equal(new[] { h.R1, h.R2, h.R3 }, h.Backend.Reads.ToArray());
        Assert.Equal(new[] { "original-route", "original-dns", null }, journal.Entries.Select(entry => entry.OriginalValue).ToArray());
        Assert.Equal(new[] { "transaction-route", "transaction-dns", "transaction-address" }, journal.Entries.Select(entry => entry.NewValue).ToArray());
        Assert.Equal(new[] { h.R1, h.R2, h.R3 }, journal.Entries.Select(entry => entry.Key).ToArray());
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Same(journal, h.Store.TryGet(transaction.TransactionId));
        Assert.Equal(new[] { PlatformTransactionStatus.Prepared }, h.Store.SaveAttempts.Select(saved => saved.Status).ToArray());
    }

    [Fact]
    public async Task Apply_writes_in_order_journals_applied_and_rejects_replaying_the_stale_transaction()
    {
        Harness h = CreateHarness();
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);

        PlatformTransactionJournal applied = await h.Manager.ApplyAsync(transaction);

        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.True(applied.IsTerminal);
        Assert.False(applied.NeedsRecovery);
        Assert.Equal(transaction.TransactionId, applied.TransactionId);
        Assert.Equal(new[] { h.R1, h.R2, h.R3 }, h.Backend.WriteAttempts.Select(attempt => attempt.Key).ToArray());
        Assert.Equal(new[] { "transaction-route", "transaction-dns", "transaction-address" }, h.Backend.WriteAttempts.Select(attempt => attempt.Value).ToArray());
        Assert.Equal("transaction-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("transaction-dns", h.Backend.CurrentValue(h.R2));
        Assert.Equal("transaction-address", h.Backend.CurrentValue(h.R3));
        Assert.Same(applied, h.Store.TryGet(transaction.TransactionId));
        Assert.Equal(
            new[] { PlatformTransactionStatus.Prepared, PlatformTransactionStatus.Applying, PlatformTransactionStatus.Applied },
            h.Store.SaveAttempts.Select(saved => saved.Status).ToArray());

        int writeCount = h.Backend.WriteAttempts.Count;
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await h.Manager.ApplyAsync(transaction));

        Assert.Equal(writeCount, h.Backend.WriteAttempts.Count);
        Assert.Same(applied, h.Store.TryGet(transaction.TransactionId));
        Assert.Equal("transaction-route", h.Backend.CurrentValue(h.R1));
    }

    [Fact]
    public async Task Apply_failure_mid_write_rolls_back_in_reverse_order_and_rethrows_the_original_error()
    {
        Harness h = CreateHarness();
        h.Backend.MutateBeforeFailingWrite = true;
        h.Backend.FailWrite = (key, value, _) => key == h.R3 && value == "transaction-address";
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);

        SimulatedWriteException error = await Assert.ThrowsAsync<SimulatedWriteException>(async () => await h.Manager.ApplyAsync(transaction));

        Assert.Contains("attempt 1", error.Message, StringComparison.Ordinal);
        Assert.Equal(
            new[] { h.R1, h.R2, h.R3, h.R3, h.R2, h.R1 },
            h.Backend.WriteAttempts.Select(attempt => attempt.Key).ToArray());
        Assert.Equal(
            new[] { "transaction-route", "transaction-dns", "transaction-address", null, "original-dns", "original-route" },
            h.Backend.WriteAttempts.Select(attempt => attempt.Value).ToArray());
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        PlatformTransactionJournal journal = h.Store.TryGet(transaction.TransactionId)!;
        Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status);
        Assert.True(journal.IsTerminal);
        Assert.Equal(
            new[]
            {
                PlatformTransactionStatus.Prepared, PlatformTransactionStatus.Applying,
                PlatformTransactionStatus.RollingBack, PlatformTransactionStatus.RolledBack,
            },
            h.Store.SaveAttempts.Select(saved => saved.Status).ToArray());
    }

    [Fact]
    public async Task Apply_failure_acknowledging_the_applied_journal_rolls_back_written_values()
    {
        Harness h = CreateHarness();
        h.Store.FailSave = journal => journal.Status == PlatformTransactionStatus.Applied
            ? new InvalidOperationException("store lost the applied acknowledgement")
            : null;
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);

        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(async () => await h.Manager.ApplyAsync(transaction));

        Assert.Contains("acknowledgement", error.Message, StringComparison.Ordinal);
        Assert.Equal(
            new[] { "transaction-route", "transaction-dns", "transaction-address", null, "original-dns", "original-route" },
            h.Backend.WriteAttempts.Select(attempt => attempt.Value).ToArray());
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Equal(PlatformTransactionStatus.RolledBack, h.Store.TryGet(transaction.TransactionId)!.Status);
        Assert.Equal(
            new[]
            {
                PlatformTransactionStatus.Prepared, PlatformTransactionStatus.Applying, PlatformTransactionStatus.Applied,
                PlatformTransactionStatus.RollingBack, PlatformTransactionStatus.RolledBack,
            },
            h.Store.SaveAttempts.Select(saved => saved.Status).ToArray());
    }

    [Fact]
    public async Task Apply_failure_persisting_applying_never_writes_platform_state()
    {
        Harness h = CreateHarness();
        h.Store.FailSave = journal => journal.Status == PlatformTransactionStatus.Applying
            ? new IOException("journal store unavailable")
            : null;
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);

        IOException error = await Assert.ThrowsAsync<IOException>(async () => await h.Manager.ApplyAsync(transaction));

        Assert.Contains("unavailable", error.Message, StringComparison.Ordinal);
        Assert.Empty(h.Backend.WriteAttempts);
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Equal(PlatformTransactionStatus.Prepared, h.Store.TryGet(transaction.TransactionId)!.Status);
        Assert.Equal(
            new[] { PlatformTransactionStatus.Prepared, PlatformTransactionStatus.Applying },
            h.Store.SaveAttempts.Select(saved => saved.Status).ToArray());
    }

    [Fact]
    public async Task Rollback_after_apply_restores_reverse_order_and_repeated_or_prepared_rollback_is_rejected()
    {
        Harness h = CreateHarness();
        PlatformTunTransaction prepared = await h.Manager.PrepareAsync(h.Plan);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await h.Manager.RollbackAsync(prepared.Journal));
        Assert.Empty(h.Backend.WriteAttempts);
        Assert.Equal(PlatformTransactionStatus.Prepared, h.Store.TryGet(prepared.TransactionId)!.Status);

        PlatformTransactionJournal applied = await h.Manager.ApplyAsync(prepared);
        h.Backend.WriteAttempts.Clear();
        PlatformTransactionJournal rolledBack = await h.Manager.RollbackAsync(applied);

        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        Assert.True(rolledBack.IsTerminal);
        Assert.Equal(new[] { h.R3, h.R2, h.R1 }, h.Backend.WriteAttempts.Select(attempt => attempt.Key).ToArray());
        Assert.Equal(new[] { null, "original-dns", "original-route" }, h.Backend.WriteAttempts.Select(attempt => attempt.Value).ToArray());
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Same(rolledBack, h.Store.TryGet(prepared.TransactionId));
        Assert.Equal(
            new[]
            {
                PlatformTransactionStatus.Prepared, PlatformTransactionStatus.Applying, PlatformTransactionStatus.Applied,
                PlatformTransactionStatus.RollingBack, PlatformTransactionStatus.RolledBack,
            },
            h.Store.SaveAttempts.Select(saved => saved.Status).ToArray());

        int writeCount = h.Backend.WriteAttempts.Count;
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await h.Manager.RollbackAsync(applied));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await h.Manager.RollbackAsync(prepared.Journal));
        Assert.Equal(writeCount, h.Backend.WriteAttempts.Count);
        Assert.Same(rolledBack, h.Store.TryGet(prepared.TransactionId));
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
    }

    [Fact]
    public async Task Failed_rollback_is_reported_retained_for_recovery_and_later_retried()
    {
        Harness h = CreateHarness();
        h.Backend.MutateBeforeFailingWrite = true;
        h.Backend.FailWrite = (key, value, _) =>
            (key == h.R3 && value == "transaction-address") || (key == h.R2 && value == "original-dns");
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);

        PlatformTransactionRollbackException rollbackError = await Assert.ThrowsAsync<PlatformTransactionRollbackException>(
            async () => await h.Manager.ApplyAsync(transaction));

        Assert.Equal(transaction.TransactionId, rollbackError.TransactionId);
        Assert.Contains("rollback also failed", rollbackError.Message, StringComparison.Ordinal);
        AggregateException aggregate = Assert.IsType<AggregateException>(rollbackError.InnerException);
        Assert.Equal(2, aggregate.InnerExceptions.Count);
        SimulatedWriteException applyFailure = Assert.IsType<SimulatedWriteException>(aggregate.InnerExceptions[0]);
        Assert.Contains("attempt 1", applyFailure.Message, StringComparison.Ordinal);
        PlatformTransactionRollbackException compensationFailure = Assert.IsType<PlatformTransactionRollbackException>(aggregate.InnerExceptions[1]);
        Assert.Equal(transaction.TransactionId, compensationFailure.TransactionId);
        SimulatedWriteException compensationWriteFailure = Assert.IsType<SimulatedWriteException>(compensationFailure.InnerException);
        Assert.Contains("attempt 2", compensationWriteFailure.Message, StringComparison.Ordinal);
        Assert.Equal(
            new[] { h.R1, h.R2, h.R3, h.R3, h.R2 },
            h.Backend.WriteAttempts.Select(attempt => attempt.Key).ToArray());
        Assert.Equal("transaction-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Equal(PlatformTransactionStatus.RollbackFailed, h.Store.TryGet(transaction.TransactionId)!.Status);
        Assert.Equal(
            new[]
            {
                PlatformTransactionStatus.Prepared, PlatformTransactionStatus.Applying,
                PlatformTransactionStatus.RollingBack, PlatformTransactionStatus.RollbackFailed,
            },
            h.Store.SaveAttempts.Select(saved => saved.Status).ToArray());

        h.Backend.FailWrite = null;
        h.Backend.WriteAttempts.Clear();
        PlatformRecoveryReport report = await h.Manager.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Equal(new[] { transaction.TransactionId }, report.RecoveredTransactionIds.ToArray());
        Assert.Empty(report.UnresolvedTransactionIds);
        Assert.Empty(report.Failures);
        Assert.Equal(new[] { h.R3, h.R2, h.R1 }, h.Backend.WriteAttempts.Select(attempt => attempt.Key).ToArray());
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Equal(PlatformTransactionStatus.RolledBack, h.Store.TryGet(transaction.TransactionId)!.Status);

        int writeCount = h.Backend.WriteAttempts.Count;
        PlatformRecoveryReport secondPass = await h.Manager.RecoverAsync();
        Assert.True(secondPass.IsComplete);
        Assert.Empty(secondPass.RecoveredTransactionIds);
        Assert.Empty(secondPass.UnresolvedTransactionIds);
        Assert.Equal(writeCount, h.Backend.WriteAttempts.Count);
        Assert.Equal(PlatformTransactionStatus.RolledBack, h.Store.TryGet(transaction.TransactionId)!.Status);
    }

    [Theory]
    [InlineData(PlatformTransactionStatus.Prepared)]
    [InlineData(PlatformTransactionStatus.Applying)]
    [InlineData(PlatformTransactionStatus.RollingBack)]
    [InlineData(PlatformTransactionStatus.RollbackFailed)]
    public async Task Recovery_restores_an_interrupted_nonterminal_journal(PlatformTransactionStatus crashedStatus)
    {
        Harness h = CreateHarness();
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);
        h.Store.Seed(SetStatus(transaction.Journal, crashedStatus));
        h.Backend.ApplySimulatedWrite(h.R1, "transaction-route");
        h.Backend.ApplySimulatedWrite(h.R2, "transaction-dns");
        h.Backend.ApplySimulatedWrite(h.R3, "transaction-address");
        h.Backend.WriteAttempts.Clear();

        PlatformRecoveryReport report = await h.Manager.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Equal(new[] { transaction.TransactionId }, report.RecoveredTransactionIds.ToArray());
        Assert.Empty(report.UnresolvedTransactionIds);
        Assert.Empty(report.Failures);
        Assert.Equal(new[] { h.R3, h.R2, h.R1 }, h.Backend.WriteAttempts.Select(attempt => attempt.Key).ToArray());
        Assert.Equal(new[] { null, "original-dns", "original-route" }, h.Backend.WriteAttempts.Select(attempt => attempt.Value).ToArray());
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Equal(PlatformTransactionStatus.RolledBack, h.Store.TryGet(transaction.TransactionId)!.Status);
    }

    [Fact]
    public async Task Recovery_leaves_an_active_applied_transaction_and_its_resources_untouched()
    {
        Harness h = CreateHarness();
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);
        PlatformTransactionJournal applied = await h.Manager.ApplyAsync(transaction);
        int writeCount = h.Backend.WriteAttempts.Count;

        PlatformRecoveryReport report = await h.Manager.RecoverAsync();

        Assert.True(report.IsComplete);
        Assert.Empty(report.RecoveredTransactionIds);
        Assert.Empty(report.UnresolvedTransactionIds);
        Assert.Equal(writeCount, h.Backend.WriteAttempts.Count);
        Assert.Same(applied, h.Store.TryGet(transaction.TransactionId));
        Assert.Equal("transaction-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("transaction-dns", h.Backend.CurrentValue(h.R2));
        Assert.Equal("transaction-address", h.Backend.CurrentValue(h.R3));
    }

    [Fact]
    public async Task Recovery_reports_unresolved_journal_continues_with_others_and_ignores_other_platforms()
    {
        Harness h = CreateHarness();
        PlatformResourceKey foreignKey = new("foreign", "route");
        h.Backend.Seed(foreignKey, "foreign-new");
        h.Backend.ApplySimulatedWrite(h.R1, "transaction-route");
        h.Backend.ApplySimulatedWrite(h.R2, "transaction-dns");
        h.Backend.ApplySimulatedWrite(h.R3, "transaction-address");

        PlatformTransactionJournal failing = ManualJournal(h, "sim-platform:00-fail", PlatformTransactionStatus.Applying);
        PlatformTransactionJournal succeeding = ManualJournal(h, "sim-platform:01-succeed", PlatformTransactionStatus.Applying);
        PlatformTransactionJournal foreign = new()
        {
            TransactionId = "other-platform:00-foreign",
            PlatformId = "other-platform",
            Description = "foreign platform journal",
            Status = PlatformTransactionStatus.Applying,
            Entries =
            [
                new PlatformJournalEntry { Key = foreignKey, OriginalValue = "foreign-original", NewValue = "foreign-new" },
            ],
        };
        h.Store.Seed(succeeding);
        h.Store.Seed(failing);
        h.Store.Seed(foreign);
        h.Backend.WriteAttempts.Clear();
        h.Backend.FailWrite = (key, value, attempt) => key == h.R1 && value == "original-route" && attempt == 1;

        PlatformRecoveryReport firstPass = await h.Manager.RecoverAsync();

        Assert.False(firstPass.IsComplete);
        Assert.Equal(new[] { "sim-platform:01-succeed" }, firstPass.RecoveredTransactionIds.ToArray());
        Assert.Equal(new[] { "sim-platform:00-fail" }, firstPass.UnresolvedTransactionIds.ToArray());
        PlatformRecoveryFailure failure = Assert.Single(firstPass.Failures);
        Assert.Equal("sim-platform:00-fail", failure.TransactionId);
        Assert.Contains("retained for recovery", failure.Message, StringComparison.Ordinal);
        Assert.Equal(PlatformTransactionStatus.RollbackFailed, h.Store.TryGet("sim-platform:00-fail")!.Status);
        Assert.Equal(PlatformTransactionStatus.RolledBack, h.Store.TryGet("sim-platform:01-succeed")!.Status);
        Assert.Equal(PlatformTransactionStatus.Applying, h.Store.TryGet("other-platform:00-foreign")!.Status);
        Assert.Equal("foreign-new", h.Backend.CurrentValue(foreignKey));
        Assert.DoesNotContain(h.Backend.WriteAttempts, attempt => attempt.Key == foreignKey);

        h.Backend.FailWrite = null;
        h.Backend.WriteAttempts.Clear();
        PlatformRecoveryReport secondPass = await h.Manager.RecoverAsync();

        Assert.True(secondPass.IsComplete);
        Assert.Equal(new[] { "sim-platform:00-fail" }, secondPass.RecoveredTransactionIds.ToArray());
        Assert.Empty(secondPass.UnresolvedTransactionIds);
        Assert.Empty(secondPass.Failures);
        Assert.Equal(new[] { h.R3, h.R2, h.R1 }, h.Backend.WriteAttempts.Select(attempt => attempt.Key).ToArray());
        Assert.Equal("original-route", h.Backend.CurrentValue(h.R1));
        Assert.Equal("original-dns", h.Backend.CurrentValue(h.R2));
        Assert.Null(h.Backend.CurrentValue(h.R3));
        Assert.Equal(PlatformTransactionStatus.RolledBack, h.Store.TryGet("sim-platform:00-fail")!.Status);
        Assert.Equal(PlatformTransactionStatus.Applying, h.Store.TryGet("other-platform:00-foreign")!.Status);
        Assert.Equal("foreign-new", h.Backend.CurrentValue(foreignKey));
    }

    [Fact]
    public async Task Prepare_rejects_malformed_adapter_change_sets_before_journaling_or_writing()
    {
        Harness nullSet = CreateHarness();
        nullSet.Backend.PreparedChangeSet = null;
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await nullSet.Manager.PrepareAsync(nullSet.Plan));
        Assert.Empty(nullSet.Backend.WriteAttempts);
        Assert.Empty(nullSet.Store.SaveAttempts);

        Harness defaultArray = CreateHarness();
        defaultArray.Backend.PreparedChangeSet = new PlatformChangeSet { Description = "bad", Changes = default };
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await defaultArray.Manager.PrepareAsync(defaultArray.Plan));
        Assert.Empty(defaultArray.Backend.Reads);
        Assert.Empty(defaultArray.Store.SaveAttempts);

        Harness duplicate = CreateHarness();
        duplicate.Backend.PreparedChangeSet = new PlatformChangeSet
        {
            Description = "duplicate key",
            Changes =
            [
                new PlatformResourceChange { Key = duplicate.R1, Value = "first" },
                new PlatformResourceChange { Key = duplicate.R1, Value = "second" },
            ],
        };
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await duplicate.Manager.PrepareAsync(duplicate.Plan));
        Assert.Empty(duplicate.Backend.WriteAttempts);
        Assert.Empty(duplicate.Store.SaveAttempts);

        Harness nullElement = CreateHarness();
        nullElement.Backend.PreparedChangeSet = new PlatformChangeSet
        {
            Description = "null element",
            Changes = ImmutableArray<PlatformResourceChange>.Empty.Insert(0, null!),
        };
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await nullElement.Manager.PrepareAsync(nullElement.Plan));
        Assert.Empty(nullElement.Store.SaveAttempts);

        Harness nullValue = CreateHarness();
        nullValue.Backend.PreparedChangeSet = new PlatformChangeSet
        {
            Description = "null value",
            Changes = [new PlatformResourceChange { Key = nullValue.R1, Value = null! }],
        };
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await nullValue.Manager.PrepareAsync(nullValue.Plan));
        Assert.Empty(nullValue.Store.SaveAttempts);
    }

    [Fact]
    public async Task Manager_rejects_blank_platform_identity_and_foreign_journals()
    {
        Harness blank = CreateHarness();
        blank.Backend.PlatformId = "   ";
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await blank.Manager.PrepareAsync(blank.Plan));
        Assert.Equal(0, blank.Backend.PrepareCalls);

        Harness h = CreateHarness();
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);
        PlatformTransactionJournal foreign = transaction.Journal with { PlatformId = "other-platform" };
        await Assert.ThrowsAsync<ArgumentException>(async () => await h.Manager.ApplyAsync(transaction with { Journal = foreign }));
        h.Store.Seed(foreign);
        await Assert.ThrowsAsync<ArgumentException>(async () => await h.Manager.RollbackAsync(foreign));
        Assert.Empty(h.Backend.WriteAttempts);
        Assert.Equal(PlatformTransactionStatus.Prepared, h.Store.TryGet(transaction.TransactionId)!.Status);
    }

    [Fact]
    public async Task Prepared_transaction_with_no_changes_applies_and_rolls_back_without_platform_writes()
    {
        Harness h = CreateHarness();
        h.Backend.PreparedChangeSet = new PlatformChangeSet { Description = "no-op", Changes = [] };
        PlatformTunTransaction transaction = await h.Manager.PrepareAsync(h.Plan);
        Assert.Empty(transaction.Journal.Entries);

        PlatformTransactionJournal applied = await h.Manager.ApplyAsync(transaction);
        Assert.Equal(PlatformTransactionStatus.Applied, applied.Status);
        Assert.Empty(h.Backend.WriteAttempts);
        Assert.Empty(h.Backend.Reads);

        PlatformTransactionJournal rolledBack = await h.Manager.RollbackAsync(applied);
        Assert.Equal(PlatformTransactionStatus.RolledBack, rolledBack.Status);
        Assert.Empty(h.Backend.WriteAttempts);
    }
}
