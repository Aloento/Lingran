using System.Collections.Immutable;
using System.Diagnostics;
using System.Runtime.ExceptionServices;

namespace TsubasaSharp.V1.SplitTun.Platform;

/// <summary>
/// Platform-neutral transaction coordinator for a single adapter and journal store. It captures original resource
/// values before writing, applies desired values in adapter order, compensates in reverse order on failure, and
/// restores abandoned transactions from persisted journals. It never invokes an OS by itself. Durability across
/// power loss and atomicity of the backend's individual writes are adapter/store obligations, not provided here.
/// A coordinator instance serializes its own operations; adapters shared across processes must provide their own lock.
/// This reference coordinator does not track resource ownership across transactions: when different active journals touch
/// the same resource, callers must roll them back newest-first (or reconcile ownership in the adapter). Recovering all
/// incomplete journals does not order independent, already-Applied owners against one another.
/// </summary>
public sealed class PlatformTunTransactionManager
{
    private readonly ITunPlatformBackend _backend;
    private readonly IPlatformJournalStore _journalStore;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public PlatformTunTransactionManager(ITunPlatformBackend backend, IPlatformJournalStore journalStore)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(journalStore);
        _backend = backend;
        _journalStore = journalStore;
    }

    /// <summary>
    /// Asks the adapter for concrete desired values and journals every original value before any write. Returns a
    /// prepared transaction; nothing in the platform is changed by this method.
    /// </summary>
    public async ValueTask<PlatformTunTransaction> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string platformId = ReadPlatformId();
            PlatformChangeSet changeSet = await _backend.PrepareAsync(plan, cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The platform adapter returned a null change set.");
            if (changeSet.Changes.IsDefault)
            {
                throw new InvalidOperationException("The platform adapter returned a change set without a change array.");
            }
            string description = string.IsNullOrWhiteSpace(changeSet.Description) ? "platform transaction" : changeSet.Description;
            HashSet<PlatformResourceKey> seen = [];
            ImmutableArray<PlatformJournalEntry>.Builder entries = ImmutableArray.CreateBuilder<PlatformJournalEntry>();
            foreach (PlatformResourceChange change in changeSet.Changes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (change is null || change.Value is null)
                {
                    throw new InvalidOperationException("The platform adapter returned a null resource change or desired value.");
                }
                if (!seen.Add(change.Key))
                {
                    throw new InvalidOperationException($"The platform adapter returned more than one change for resource {change.Key}.");
                }
                string? original = await _backend.ReadAsync(change.Key, cancellationToken).ConfigureAwait(false);
                entries.Add(new PlatformJournalEntry
                {
                    Key = change.Key,
                    OriginalValue = original,
                    NewValue = change.Value,
                });
            }
            PlatformTransactionJournal journal = new()
            {
                TransactionId = platformId + ":" + Guid.NewGuid().ToString("N"),
                PlatformId = platformId,
                Description = description,
                Status = PlatformTransactionStatus.Prepared,
                Entries = entries.ToImmutable(),
            };
            await _journalStore.SaveAsync(journal, cancellationToken).ConfigureAwait(false);
            return new PlatformTunTransaction { Plan = plan, Journal = journal };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Applies a prepared transaction. On any failure while writing or acknowledging the result, every journaled
    /// resource is restored in reverse order with cancellation disabled for compensation. The original failure is
    /// rethrown after successful rollback; a PlatformTransactionRollbackException reports a failed compensation.
    /// The returned journal is terminal Applied; an active applied transaction is never rolled back by RecoverAsync.
    /// </summary>
    public async ValueTask<PlatformTransactionJournal> ApplyAsync(PlatformTunTransaction transaction, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            PlatformTransactionJournal journal = transaction.Journal
                ?? throw new ArgumentException("The transaction has no journal.", nameof(transaction));
            string platformId = ReadPlatformId();
            if (!string.Equals(journal.PlatformId, platformId, StringComparison.Ordinal))
            {
                throw new ArgumentException("The transaction journal belongs to a different platform backend.", nameof(transaction));
            }
            // The caller-held snapshot can be stale after a rollback, recovery, or another apply attempt.
            // The store is authoritative: only its current Prepared snapshot may transition to Applying.
            PlatformTransactionJournal persisted = await _journalStore.LoadAsync(journal.TransactionId, cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The prepared transaction is not present in the journal store.");
            if (persisted.Status != PlatformTransactionStatus.Prepared)
            {
                throw new InvalidOperationException($"Only a current Prepared transaction can be applied; the persisted journal is {persisted.Status}.");
            }
            if (!string.Equals(persisted.PlatformId, platformId, StringComparison.Ordinal))
            {
                throw new ArgumentException("The persisted journal belongs to a different platform backend.", nameof(transaction));
            }
            PlatformTransactionJournal applying = persisted with { Status = PlatformTransactionStatus.Applying };
            await _journalStore.SaveAsync(applying, cancellationToken).ConfigureAwait(false);
            try
            {
                foreach (PlatformJournalEntry entry in applying.Entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    await _backend.WriteAsync(entry.Key, entry.NewValue, cancellationToken).ConfigureAwait(false);
                }
                PlatformTransactionJournal applied = applying with { Status = PlatformTransactionStatus.Applied };
                await _journalStore.SaveAsync(applied, cancellationToken).ConfigureAwait(false);
                return applied;
            }
            catch (Exception ex)
            {
                try
                {
                    await RestoreAsync(applying).ConfigureAwait(false);
                }
                catch (PlatformTransactionRollbackException rollbackException)
                {
                    throw new PlatformTransactionRollbackException(
                        applying.TransactionId,
                        "Platform apply did not complete and rollback also failed; the journal is retained for recovery.",
                        new AggregateException(ex, rollbackException));
                }
                ExceptionDispatchInfo.Capture(ex).Throw();
                throw new UnreachableException();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Explicitly rolls back a previously applied transaction, or retries a failed/incomplete compensation. Original
    /// values are restored in reverse order. This operation does not accept a Prepared journal; use a fresh
    /// transaction or recovery for abandoned prepared state. Compensation uses no cancellation token once started.
    /// Rolling back an older Applied journal after a newer overlapping transaction can overwrite the newer owner;
    /// the caller must enforce newest-first ownership because the manager does not infer dependencies between journals.
    /// </summary>
    public async ValueTask<PlatformTransactionJournal> RollbackAsync(PlatformTransactionJournal journal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(journal);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            string platformId = ReadPlatformId();
            if (!string.Equals(journal.PlatformId, platformId, StringComparison.Ordinal))
            {
                throw new ArgumentException("The journal belongs to a different platform backend.", nameof(journal));
            }
            // Use the latest stored snapshot so a stale caller copy cannot clobber a newer owner or a
            // transaction that has already been rolled back.
            PlatformTransactionJournal persisted = await _journalStore.LoadAsync(journal.TransactionId, cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The transaction is not present in the journal store.");
            if (!string.Equals(persisted.PlatformId, platformId, StringComparison.Ordinal))
            {
                throw new ArgumentException("The persisted journal belongs to a different platform backend.", nameof(journal));
            }
            if (persisted.Status is not (PlatformTransactionStatus.Applied or PlatformTransactionStatus.Applying
                or PlatformTransactionStatus.RollingBack or PlatformTransactionStatus.RollbackFailed))
            {
                throw new InvalidOperationException($"A {persisted.Status} journal cannot be rolled back explicitly; applied or incomplete journals are eligible.");
            }
            return await RestoreAsync(persisted).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Restores every non-terminal journal owned by this backend. Applied transactions are intentionally left active.
    /// A failed compensation leaves an unresolved journal and is reported rather than silently discarded.
    /// </summary>
    public async ValueTask<PlatformRecoveryReport> RecoverAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string platformId = ReadPlatformId();
            IReadOnlyList<PlatformTransactionJournal> pending = await _journalStore.LoadIncompleteAsync(cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The journal store returned null for the incomplete journal list.");
            ImmutableArray<string>.Builder recovered = ImmutableArray.CreateBuilder<string>();
            ImmutableArray<string>.Builder unresolved = ImmutableArray.CreateBuilder<string>();
            ImmutableArray<PlatformRecoveryFailure>.Builder failures = ImmutableArray.CreateBuilder<PlatformRecoveryFailure>();
            foreach (PlatformTransactionJournal journal in pending.OrderBy(static item => item?.TransactionId ?? string.Empty, StringComparer.Ordinal))
            {
                if (journal is null)
                {
                    throw new InvalidOperationException("The journal store returned a null journal entry.");
                }
                if (!string.Equals(journal.PlatformId, platformId, StringComparison.Ordinal) || journal.IsTerminal)
                {
                    continue;
                }
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    await RestoreAsync(journal).ConfigureAwait(false);
                    recovered.Add(journal.TransactionId);
                }
                catch (PlatformTransactionRollbackException ex)
                {
                    unresolved.Add(journal.TransactionId);
                    failures.Add(new PlatformRecoveryFailure { TransactionId = journal.TransactionId, Message = ex.Message });
                }
            }
            return new PlatformRecoveryReport
            {
                RecoveredTransactionIds = recovered.ToImmutable(),
                UnresolvedTransactionIds = unresolved.ToImmutable(),
                Failures = failures.ToImmutable(),
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    private string ReadPlatformId()
    {
        string platformId = _backend.PlatformId;
        if (string.IsNullOrWhiteSpace(platformId))
        {
            throw new InvalidOperationException("The platform backend must provide a non-empty PlatformId.");
        }
        return platformId;
    }

    private async ValueTask<PlatformTransactionJournal> RestoreAsync(PlatformTransactionJournal journal)
    {
        PlatformTransactionJournal rollingBack = journal with { Status = PlatformTransactionStatus.RollingBack };
        try
        {
            await _journalStore.SaveAsync(rollingBack, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            throw new PlatformTransactionRollbackException(
                journal.TransactionId,
                "Could not persist the RollingBack journal state; this attempt did not dispatch compensation writes.",
                ex);
        }
        try
        {
            for (int index = journal.Entries.Length - 1; index >= 0; index--)
            {
                PlatformJournalEntry entry = journal.Entries[index];
                // Restoring the same original value is idempotent by contract and covers a write that failed after
                // partially mutating its resource or before acknowledging completion.
                await _backend.WriteAsync(entry.Key, entry.OriginalValue, CancellationToken.None).ConfigureAwait(false);
            }
            PlatformTransactionJournal rolledBack = journal with { Status = PlatformTransactionStatus.RolledBack };
            await _journalStore.SaveAsync(rolledBack, CancellationToken.None).ConfigureAwait(false);
            return rolledBack;
        }
        catch (Exception ex)
        {
            PlatformTransactionJournal failed = journal with { Status = PlatformTransactionStatus.RollbackFailed };
            try
            {
                await _journalStore.SaveAsync(failed, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception saveException)
            {
                throw new PlatformTransactionRollbackException(
                    journal.TransactionId,
                    "Rollback failed and the RollbackFailed journal state could not be persisted.",
                    new AggregateException(ex, saveException));
            }
            throw new PlatformTransactionRollbackException(
                journal.TransactionId,
                "Rollback could not restore every journaled resource; the journal is retained for recovery.",
                ex);
        }
    }
}
