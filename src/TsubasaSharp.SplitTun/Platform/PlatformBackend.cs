using System.Collections.Immutable;

namespace TsubasaSharp.SplitTun.Platform;

/// <summary>A stable, adapter-owned handle for one piece of platform state, such as a route entry or interface setting.</summary>
public readonly record struct PlatformResourceKey
{
    public string Area { get; }
    public string Name { get; }

    public PlatformResourceKey(string area, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(area);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Area = area;
        Name = name;
    }

    public override string ToString() => Area + ":" + Name;
}

/// <summary>A desired resource value produced by a platform adapter. Values are opaque to the transaction layer.</summary>
public sealed record PlatformResourceChange
{
    public required PlatformResourceKey Key { get; init; }
    public required string Value { get; init; }
}

/// <summary>An adapter-prepared, ordered set of desired platform resource values.</summary>
public sealed record PlatformChangeSet
{
    public required string Description { get; init; }
    public required ImmutableArray<PlatformResourceChange> Changes { get; init; }
}

/// <summary>
/// The OS-facing boundary. This project supplies only the contract and transaction coordinator, not an OS backend.
/// Implementations are responsible for translating semantic PlatformTunPlan requirements into concrete state, for
/// collision detection against foreign state, and for durable journal storage. ReadAsync returns null when a resource
/// is absent. WriteAsync sets a resource, or removes it when value is null. Writes must be idempotent: the coordinator
/// restores original values during rollback and recovery, including values written by another owner before this transaction.
/// No implementation in this repository sends packets, runs commands, changes DNS, or touches a real interface.
/// </summary>
public interface ITunPlatformBackend
{
    /// <summary>A stable identifier for this OS backend, used to scope journals.</summary>
    string PlatformId { get; }

    /// <summary>Maps a semantic TUN plan to concrete adapter-owned resource values. Must not mutate platform state.</summary>
    ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default);

    /// <summary>
    /// Reads the opaque value to journal as the original for a prepared transaction key, or null when absent.
    /// The coordinator calls this only after PrepareAsync and before the first write. Most backends return the
    /// current live value. A backend whose keys embed the prepared baseline may instead require the live state
    /// to still match that baseline and fail with its typed collision exception rather than journal a value that
    /// could overwrite a concurrent change.
    /// </summary>
    ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default);

    /// <summary>Sets the value, or removes the resource when value is null. The coordinator owns ordering and rollback.</summary>
    ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default);
}

public enum PlatformTransactionStatus
{
    /// <summary>Original values are journaled; no platform writes have started.</summary>
    Prepared,
    /// <summary>Writes are in progress or were interrupted before an acknowledgement was persisted.</summary>
    Applying,
    /// <summary>The transaction completed and owns its new resource values until explicit rollback.</summary>
    Applied,
    /// <summary>Compensation is in progress or was interrupted.</summary>
    RollingBack,
    /// <summary>Every journaled resource was restored to its original value or absence.</summary>
    RolledBack,
    /// <summary>A compensation write failed; the journal is retained so recovery can retry it.</summary>
    RollbackFailed,
}

/// <summary>One resource slot with both the original state and the intended value, sufficient for compensation.</summary>
public sealed record PlatformJournalEntry
{
    public required PlatformResourceKey Key { get; init; }
    public string? OriginalValue { get; init; }
    public string? NewValue { get; init; }
}

/// <summary>An immutable snapshot of a transaction journal. Persistence of snapshots is the journal store's duty.</summary>
public sealed record PlatformTransactionJournal
{
    public required string TransactionId { get; init; }
    public required string PlatformId { get; init; }
    public required string Description { get; init; }
    public required PlatformTransactionStatus Status { get; init; }
    public required ImmutableArray<PlatformJournalEntry> Entries { get; init; }

    /// <summary>True for Applied and RolledBack; those states must not be silently replayed by recovery.</summary>
    public bool IsTerminal => Status is PlatformTransactionStatus.Applied or PlatformTransactionStatus.RolledBack;

    /// <summary>True when recovery must restore the original values of this journal.</summary>
    public bool NeedsRecovery => !IsTerminal;
}

/// <summary>A prepared transaction: the semantic plan plus the journal whose original values were captured before any write.</summary>
public sealed record PlatformTunTransaction
{
    public required PlatformTunPlan Plan { get; init; }
    public required PlatformTransactionJournal Journal { get; init; }
    public string TransactionId => Journal.TransactionId;
}

/// <summary>Stores transaction journals outside the mutation sequence. Implementations must persist whole snapshots.</summary>
public interface IPlatformJournalStore
{
    ValueTask SaveAsync(PlatformTransactionJournal journal, CancellationToken cancellationToken = default);

    /// <summary>Returns the most recently saved snapshot for the transaction, or null when the id is unknown.</summary>
    ValueTask<PlatformTransactionJournal?> LoadAsync(string transactionId, CancellationToken cancellationToken = default);

    /// <summary>Returns every journal that is not terminal, including Prepared and RollbackFailed.</summary>
    ValueTask<IReadOnlyList<PlatformTransactionJournal>> LoadIncompleteAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional backend ownership predicate for hosts that share a durable journal directory across multiple
/// adapters. A host must not recover a journal that belongs to a different adapter. Backends that omit this
/// interface are treated by the host as owning every journal with their platform id.
/// </summary>
public interface ITunJournalAdapterScope
{
    /// <summary>Returns true only when the journal's mutated resources belong to <paramref name="interfaceName"/>.</summary>
    bool OwnsJournal(PlatformTransactionJournal journal, string interfaceName);
}

/// <summary>An in-memory journal store for tests and simulation. It does NOT provide crash or disk durability.</summary>
public sealed class InMemoryPlatformJournalStore : IPlatformJournalStore
{
    private readonly Dictionary<string, PlatformTransactionJournal> _journals = new(StringComparer.Ordinal);
    private readonly object _sync = new();

    public ValueTask SaveAsync(PlatformTransactionJournal journal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(journal);
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(journal.TransactionId))
        {
            throw new ArgumentException("A journal requires a transaction id.", nameof(journal));
        }
        lock (_sync)
        {
            _journals[journal.TransactionId] = journal;
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask<PlatformTransactionJournal?> LoadAsync(string transactionId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(transactionId);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            return ValueTask.FromResult(_journals.TryGetValue(transactionId, out PlatformTransactionJournal? journal) ? journal : null);
        }
    }

    public ValueTask<IReadOnlyList<PlatformTransactionJournal>> LoadIncompleteAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            IReadOnlyList<PlatformTransactionJournal> incomplete = _journals.Values
                .Where(journal => journal.NeedsRecovery)
                .OrderBy(journal => journal.TransactionId, StringComparer.Ordinal)
                .ToArray();
            return ValueTask.FromResult(incomplete);
        }
    }

    /// <summary>Returns the persisted snapshot, if any. Intended for diagnostics and tests.</summary>
    public PlatformTransactionJournal? TryGet(string transactionId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(transactionId);
        lock (_sync)
        {
            return _journals.TryGetValue(transactionId, out PlatformTransactionJournal? journal) ? journal : null;
        }
    }
}

/// <summary>Raised when compensation could not restore every journaled resource. The journal remains recoverable.</summary>
public sealed class PlatformTransactionRollbackException : Exception
{
    public string TransactionId { get; }

    public PlatformTransactionRollbackException(string transactionId, string message, Exception innerException)
        : base(message, innerException)
    {
        TransactionId = transactionId;
    }
}

/// <summary>Describes one transaction that recovery could not restore in this pass.</summary>
public sealed record PlatformRecoveryFailure
{
    public required string TransactionId { get; init; }
    public required string Message { get; init; }
}

/// <summary>The result of one recovery pass. Unresolved journals remain persisted for a later retry.</summary>
public sealed record PlatformRecoveryReport
{
    public required ImmutableArray<string> RecoveredTransactionIds { get; init; }
    public required ImmutableArray<string> UnresolvedTransactionIds { get; init; }
    public required ImmutableArray<PlatformRecoveryFailure> Failures { get; init; }
    public bool IsComplete => UnresolvedTransactionIds.IsEmpty;
}
