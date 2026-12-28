using TsubasaSharp.V1.SplitTun.Platform;

namespace TsubasaSharp.V1.SplitTun.Tests;

internal sealed class SimulatedWriteException : Exception
{
    public SimulatedWriteException(string message) : base(message) { }
}

/// <summary>In-memory adapter double. It never opens an interface, edits a route, or calls an OS command.</summary>
internal sealed class SimulatedPlatformBackend : ITunPlatformBackend
{
    private readonly Dictionary<PlatformResourceKey, string> _values = [];
    private readonly Dictionary<PlatformResourceKey, int> _attemptsByKey = [];

    public string PlatformId { get; set; } = "sim-platform";
    public PlatformChangeSet? PreparedChangeSet { get; set; }
    public int PrepareCalls { get; private set; }
    public PlatformTunPlan? LastPlan { get; private set; }
    public List<PlatformResourceKey> Reads { get; } = [];
    public List<(PlatformResourceKey Key, string? Value)> WriteAttempts { get; } = [];
    public Func<PlatformResourceKey, string?, int, bool>? FailWrite { get; set; }
    public bool MutateBeforeFailingWrite { get; set; }

    public void Seed(PlatformResourceKey key, string value) => _values[key] = value;
    public string? CurrentValue(PlatformResourceKey key) => _values.TryGetValue(key, out string? value) ? value : null;
    public void ApplySimulatedWrite(PlatformResourceKey key, string? value) => SetValue(key, value);

    public ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        PrepareCalls++;
        LastPlan = plan;
        return ValueTask.FromResult(PreparedChangeSet ?? throw new InvalidOperationException("No simulated change set was configured."));
    }

    public ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Reads.Add(key);
        return ValueTask.FromResult(CurrentValue(key));
    }

    public ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _attemptsByKey.TryGetValue(key, out int attempt);
        attempt++;
        _attemptsByKey[key] = attempt;
        WriteAttempts.Add((key, value));
        if (FailWrite?.Invoke(key, value, attempt) == true)
        {
            if (MutateBeforeFailingWrite)
            {
                SetValue(key, value);
            }
            throw new SimulatedWriteException($"Injected write failure for {key} attempt {attempt}.");
        }
        SetValue(key, value);
        return ValueTask.CompletedTask;
    }

    private void SetValue(PlatformResourceKey key, string? value)
    {
        if (value is null)
        {
            _values.Remove(key);
        }
        else
        {
            _values[key] = value;
        }
    }
}

internal sealed class SimulatedJournalStore : IPlatformJournalStore
{
    private readonly InMemoryPlatformJournalStore _inner = new();

    public List<PlatformTransactionJournal> SaveAttempts { get; } = [];
    public Func<PlatformTransactionJournal, Exception?>? FailSave { get; set; }

    public ValueTask SaveAsync(PlatformTransactionJournal journal, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(journal);
        cancellationToken.ThrowIfCancellationRequested();
        SaveAttempts.Add(journal);
        Exception? failure = FailSave?.Invoke(journal);
        if (failure is not null)
        {
            throw failure;
        }
        return _inner.SaveAsync(journal, cancellationToken);
    }

    public ValueTask<PlatformTransactionJournal?> LoadAsync(string transactionId, CancellationToken cancellationToken = default)
    {
        return _inner.LoadAsync(transactionId, cancellationToken);
    }

    public ValueTask<IReadOnlyList<PlatformTransactionJournal>> LoadIncompleteAsync(CancellationToken cancellationToken = default)
    {
        return _inner.LoadIncompleteAsync(cancellationToken);
    }

    public PlatformTransactionJournal? TryGet(string transactionId) => _inner.TryGet(transactionId);

    public void Seed(PlatformTransactionJournal journal)
    {
        _inner.SaveAsync(journal).GetAwaiter().GetResult();
    }
}
