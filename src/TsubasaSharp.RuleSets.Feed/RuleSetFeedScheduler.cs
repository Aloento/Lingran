namespace TsubasaSharp.RuleSets.Feed;

/// <summary>
/// Host-neutral timer loop for <see cref="RuleSetFeedService"/>. It uses the service's injected
/// <see cref="TimeProvider"/> for the daily gate and the wait, calls only CheckIfDueAsync, and never
/// runs two checks at once. It installs no OS service or background daemon; the host owns this task
/// and cancels it to stop. Feed failures are returned as results, not thrown, so connectivity does
/// not depend on a successful feed check.
/// </summary>
public sealed class RuleSetFeedScheduler
{
    // RuleSetUpdateSchedulePolicy allows an interval of up to 30 days. Clamp a malformed persisted
    // timestamp to the same bound so a timer never sees an arbitrarily distant due time.
    private static readonly TimeSpan MaximumTimerDelay = TimeSpan.FromDays(30);
    // A failed state write can leave no future NextEarliestCheckAt. Do not spin: look again after
    // this bounded fallback rather than immediately repeating a completed network attempt.
    private static readonly TimeSpan MissingDueTimeFallback = TimeSpan.FromMinutes(1);

    private readonly RuleSetFeedService _service;
    private readonly TimeProvider _time;
    private readonly Action<RuleSetFeedResult>? _onResult;
    private int _running;

    /// <summary>
    /// Creates a single-loop scheduler for one feed service. <paramref name="onResult"/> receives
    /// every completed check, including failures; it runs synchronously on the loop before the wait.
    /// Use the same RuleSetFeedService while this scheduler is running. Do not dispose it under a loop.
    /// </summary>
    public RuleSetFeedScheduler(RuleSetFeedService service, Action<RuleSetFeedResult>? onResult = null)
    {
        ArgumentNullException.ThrowIfNull(service);
        _service = service;
        _time = service.Clock;
        _onResult = onResult;
    }

    /// <summary>True while this instance has an active RunAsync loop.</summary>
    public bool IsRunning => Volatile.Read(ref _running) != 0;

    /// <summary>
    /// Runs until <paramref name="cancellationToken"/> is cancelled, then completes normally.
    /// The first check happens immediately when the durable gate allows it. Subsequent waits use
    /// the absolute NextEarliestCheckAt value, so this loop can be stopped and restarted across host
    /// restarts without resetting the daily gate. A second concurrent RunAsync on this instance is
    /// rejected; the feed service's own semaphore also serializes direct concurrent calls.
    /// </summary>
    public async Task RunAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.CompareExchange(ref _running, 1, 0) != 0)
            throw new InvalidOperationException("A rule-set feed scheduler loop is already running for this scheduler.");

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                RuleSetFeedResult? result;
                try
                {
                    result = await _service.CheckIfDueAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                if (result is not null) _onResult?.Invoke(result);
                if (cancellationToken.IsCancellationRequested) break;

                DateTimeOffset now = _time.GetUtcNow();
                DateTimeOffset? due = _service.NextEarliestCheckAt;
                TimeSpan delay = due is { } at && at > now ? at - now : MissingDueTimeFallback;
                if (delay > MaximumTimerDelay) delay = MaximumTimerDelay;

                try
                {
                    await Task.Delay(delay, _time, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
            }
        }
        finally
        {
            Volatile.Write(ref _running, 0);
        }
    }
}
