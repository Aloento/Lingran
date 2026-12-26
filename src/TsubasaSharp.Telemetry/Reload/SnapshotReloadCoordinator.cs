using System.Diagnostics;
using TsubasaSharp.Telemetry.Internal;
using TsubasaSharp.Telemetry.Management;

namespace TsubasaSharp.Telemetry.Reload;

/// <summary>
/// Product state that can be reloaded from an external definition (a peers file, a configuration
/// document). <see cref="LoadAsync"/> reads and validates the new snapshot; <see cref="ApplyAsync"/>
/// installs it, and should leave the running state untouched if it throws.
/// </summary>
public interface ISnapshotReloadSource<T>
{
    /// <summary>Reads and validates the next snapshot.</summary>
    Task<T> LoadAsync(CancellationToken cancellationToken);

    /// <summary>Installs a snapshot produced by <see cref="LoadAsync"/>.</summary>
    Task ApplyAsync(T snapshot, CancellationToken cancellationToken);
}

/// <summary>The result of one reload attempt.</summary>
public sealed record ReloadOutcome
{
    /// <summary>Whether the snapshot was loaded, applied and became current.</summary>
    public bool Succeeded { get; init; }

    /// <summary>The generation after the attempt; unchanged by a failure.</summary>
    public long Generation { get; init; }

    /// <summary>For a failure, a single-line reason; null on success.</summary>
    public string? Error { get; init; }

    /// <summary>How long the attempt took.</summary>
    public TimeSpan Elapsed { get; init; }
}

/// <summary>
/// Serializes snapshot reloads, bounds each attempt with a timeout, and only replaces
/// <see cref="Current"/> after both load and apply succeeded. A failed, timed-out or cancelled attempt
/// leaves the current snapshot and generation in place and returns a failed outcome rather than
/// throwing. Intended for a product server runtime to drive from the management reload hook.
/// </summary>
public sealed class SnapshotReloadCoordinator<T> : IDisposable
{
    private const int MaxErrorLength = 512;

    private readonly ISnapshotReloadSource<T> source;
    private readonly TimeSpan timeout;
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly object sync = new();
    private T current;
    private long generation;
    private ReloadOutcome? lastOutcome;

    /// <summary>Creates a coordinator whose initial snapshot is <paramref name="initial"/> at generation 0.</summary>
    public SnapshotReloadCoordinator(ISnapshotReloadSource<T> source, T initial, TimeSpan? timeout = null)
    {
        this.source = source ?? throw new ArgumentNullException(nameof(source));
        current = initial;
        this.timeout = timeout ?? TimeSpan.FromSeconds(15);
        if (this.timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeout), "The reload timeout must be positive.");
    }

    /// <summary>The snapshot currently in effect.</summary>
    public T Current
    {
        get { lock (sync) return current; }
    }

    /// <summary>The number of successful reloads so far.</summary>
    public long Generation
    {
        get { lock (sync) return generation; }
    }

    /// <summary>The result of the most recent attempt, or null before the first attempt.</summary>
    public ReloadOutcome? LastOutcome
    {
        get { lock (sync) return lastOutcome; }
    }

    /// <summary>Runs one reload attempt; concurrent callers are serialized.</summary>
    public async Task<ReloadOutcome> ReloadAsync(CancellationToken cancellationToken = default)
    {
        Stopwatch elapsed = Stopwatch.StartNew();
        try
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return RecordFailure("reload cancelled", elapsed.Elapsed);
        }
        try
        {
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            attempt.CancelAfter(timeout);
            T next;
            try
            {
                next = await source.LoadAsync(attempt.Token).ConfigureAwait(false);
                await source.ApplyAsync(next, attempt.Token).ConfigureAwait(false);
            }
            catch (ManagementHookException ex)
            {
                return RecordFailure(ErrorText.SingleLine(ex.Message, MaxErrorLength), elapsed.Elapsed);
            }
            catch (OperationCanceledException)
            {
                return RecordFailure(cancellationToken.IsCancellationRequested ? "reload cancelled" : "reload timed out", elapsed.Elapsed);
            }
            catch (Exception)
            {
                return RecordFailure("reload failed", elapsed.Elapsed);
            }
            ReloadOutcome outcome;
            lock (sync)
            {
                current = next;
                generation++;
                outcome = new ReloadOutcome { Succeeded = true, Generation = generation, Elapsed = elapsed.Elapsed };
                lastOutcome = outcome;
            }
            return outcome;
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>Releases the serialization gate; in-flight attempts are not interrupted.</summary>
    public void Dispose() => gate.Dispose();

    private ReloadOutcome RecordFailure(string error, TimeSpan elapsed)
    {
        ReloadOutcome outcome;
        lock (sync)
        {
            outcome = new ReloadOutcome { Succeeded = false, Generation = generation, Error = error, Elapsed = elapsed };
            lastOutcome = outcome;
        }
        return outcome;
    }
}
