using System.Threading;

namespace TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

/// <summary>
/// Deterministic UTC clock whose timers fire only when Advance is called. Used for retry delays,
/// request timeouts, schedule gates and jittered next-attempt values; never for real elapsed time.
/// </summary>
internal sealed class ManualTimeProvider : TimeProvider, IDisposable
{
    public void Dispose()
    {
        lock (_sync)
        {
            foreach (ManualTimer timer in _timers) timer.Dispose();
            _timers.Clear();
        }
    }

    private readonly object _sync = new();
    private readonly List<ManualTimer> _timers = new();
    private DateTimeOffset _utcNow;

    public ManualTimeProvider(DateTimeOffset start) => _utcNow = start.ToUniversalTime();

    public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
    public DateTimeOffset UtcNow { get { lock (_sync) return _utcNow; } }
    public int ActiveTimerCount { get { lock (_sync) return _timers.Count(t => t.Active); } }
    public IReadOnlyList<DateTimeOffset> ActiveDueTimes
    {
        get { lock (_sync) return _timers.Where(t => t.Active && t.DueAt is not null).Select(t => t.DueAt!.Value).ToArray(); }
    }

    public override DateTimeOffset GetUtcNow() => UtcNow;
    public override long GetTimestamp() => UtcNow.UtcTicks;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        ArgumentNullException.ThrowIfNull(callback);
        var timer = new ManualTimer(this, callback, state);
        lock (_sync)
        {
            _timers.Add(timer);
            timer.ChangeLocked(dueTime, period);
        }
        return timer;
    }

    /// <summary>Moves the clock and fires timers due at or before the new time in registration order.</summary>
    public int Advance(TimeSpan by)
    {
        if (by < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(by));
        List<ManualTimer> due = new();
        lock (_sync)
        {
            _utcNow += by;
            foreach (ManualTimer timer in _timers)
            {
                if (timer.Active && timer.DueAt <= _utcNow)
                {
                    timer.MarkFiredLocked(_utcNow);
                    due.Add(timer);
                }
            }
            _timers.RemoveAll(t => t.Disposed);
        }
        foreach (ManualTimer timer in due)
        {
            if (!timer.Disposed) timer.Callback(timer.State);
        }
        return due.Count;
    }

    private void Remove(ManualTimer timer)
    {
        lock (_sync) _timers.Remove(timer);
    }

    private sealed class ManualTimer : ITimer
    {
        private readonly ManualTimeProvider _owner;
        private DateTimeOffset? _dueAt;
        private TimeSpan _period;

        public ManualTimer(ManualTimeProvider owner, TimerCallback callback, object? state)
        {
            _owner = owner;
            Callback = callback;
            State = state;
        }

        public TimerCallback Callback { get; }
        public object? State { get; }
        public DateTimeOffset? DueAt { get { lock (_owner._sync) return _dueAt; } }
        public bool Active { get { lock (_owner._sync) return !Disposed && _dueAt is not null; } }
        public bool Disposed { get; private set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (_owner._sync) ChangeLocked(dueTime, period);
            return true;
        }

        public void ChangeLocked(TimeSpan dueTime, TimeSpan period)
        {
            ObjectDisposedException.ThrowIf(Disposed, this);
            if (period != Timeout.InfiniteTimeSpan && period <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(period));
            if (dueTime < TimeSpan.Zero && dueTime != Timeout.InfiniteTimeSpan)
                throw new ArgumentOutOfRangeException(nameof(dueTime));
            _period = period == Timeout.InfiniteTimeSpan ? TimeSpan.Zero : period;
            _dueAt = dueTime == Timeout.InfiniteTimeSpan ? null : _owner._utcNow + dueTime;
        }

        public void MarkFiredLocked(DateTimeOffset now)
        {
            _dueAt = _period > TimeSpan.Zero ? now + _period : null;
        }

        public void Dispose()
        {
            lock (_owner._sync)
            {
                if (Disposed) return;
                Disposed = true;
                _dueAt = null;
            }
            _owner.Remove(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
