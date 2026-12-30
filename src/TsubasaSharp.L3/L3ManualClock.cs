namespace TsubasaSharp.L3;

/// <summary>
/// Deterministic TimeProvider for lease TTL, renewal, handshake and reassembly tests.
/// Timers fire only from <see cref="Advance"/>; callbacks run synchronously on the advancing
/// thread and never under the clock lock, so callbacks may inspect the clock or reschedule.
/// </summary>
public sealed class L3ManualClock : TimeProvider
{
    private readonly object _gate = new();
    private readonly List<ManualTimer> _timers = [];
    private DateTimeOffset _utcNow;
    private long _nextOrder;

    public L3ManualClock(DateTimeOffset? start = null)
    {
        _utcNow = start ?? new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate) return _utcNow;
    }

    public override long GetTimestamp() => GetUtcNow().UtcTicks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        ArgumentNullException.ThrowIfNull(callback);
        var timer = new ManualTimer(this, callback, state);
        timer.Change(dueTime, period);
        return timer;
    }

    /// <summary>Advances time and fires every timer due at or before the new instant, in due-time then registration order.</summary>
    public void Advance(TimeSpan delta)
    {
        if (delta < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(delta), delta, "A manual clock cannot move backwards.");
        DateTimeOffset target;
        lock (_gate) target = _utcNow + delta;
        while (true)
        {
            (ManualTimer Timer, DateTimeOffset Due)? next = null;
            lock (_gate)
            {
                foreach (ManualTimer timer in _timers)
                {
                    if (timer.Due is { } due && due <= target && (next is null || due < next.Value.Due || (due == next.Value.Due && timer.Order < next.Value.Timer.Order)))
                        next = (timer, due);
                }
                if (next is null)
                {
                    _utcNow = target;
                    break;
                }
                if (next.Value.Due > _utcNow) _utcNow = next.Value.Due;
                next.Value.Timer.PrepareFireLocked();
            }
            next.Value.Timer.Fire();
        }
    }

    private void Remove(ManualTimer timer)
    {
        lock (_gate) _timers.Remove(timer);
    }

    private sealed class ManualTimer : ITimer
    {
        private readonly L3ManualClock _clock;
        private readonly TimerCallback _callback;
        private readonly object? _state;
        private long _periodTicks;
        private bool _disposed;

        internal ManualTimer(L3ManualClock clock, TimerCallback callback, object? state)
        {
            _clock = clock;
            _callback = callback;
            _state = state;
        }

        internal DateTimeOffset? Due { get; private set; }
        internal long Order { get; private set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            if (period < TimeSpan.Zero && period != Timeout.InfiniteTimeSpan) throw new ArgumentOutOfRangeException(nameof(period));
            if (dueTime < TimeSpan.Zero && dueTime != Timeout.InfiniteTimeSpan) throw new ArgumentOutOfRangeException(nameof(dueTime));
            lock (_clock._gate)
            {
                if (_disposed) return false;
                _periodTicks = period == Timeout.InfiniteTimeSpan ? 0 : period.Ticks;
                if (dueTime == Timeout.InfiniteTimeSpan)
                {
                    Due = null;
                    return true;
                }
                if (!_clock._timers.Contains(this))
                {
                    _clock._timers.Add(this);
                    Order = _clock._nextOrder++;
                }
                Due = _clock._utcNow + dueTime;
                return true;
            }
        }

        internal void PrepareFireLocked()
        {
            if (Due is { } due && _periodTicks > 0)
                Due = due + TimeSpan.FromTicks(_periodTicks);
            else
                Due = null;
        }

        internal void Fire() => _callback(_state);

        public void Dispose()
        {
            lock (_clock._gate)
            {
                if (_disposed) return;
                _disposed = true;
                Due = null;
                _clock._timers.Remove(this);
            }
            GC.SuppressFinalize(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
