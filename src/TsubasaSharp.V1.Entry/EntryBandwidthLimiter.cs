namespace TsubasaSharp.V1.Entry;

/// <summary>
/// A single-direction token bucket. Tokens refill at a fixed byte rate and are consumed before a
/// relay write is admitted. Bursted data is bounded by one second of the configured rate.
/// </summary>
internal sealed class EntryBandwidthLimiter
{
    private readonly long _bytesPerSecond;
    private readonly TimeProvider _timeProvider;
    private readonly object _gate = new();
    private double _tokens;
    private long _lastTimestamp;

    public EntryBandwidthLimiter(long bytesPerSecond, TimeProvider timeProvider)
    {
        if (bytesPerSecond <= 0)
            throw new ArgumentOutOfRangeException(nameof(bytesPerSecond));
        _bytesPerSecond = bytesPerSecond;
        _timeProvider = timeProvider;
        _tokens = bytesPerSecond;
        _lastTimestamp = timeProvider.GetTimestamp();
    }

    /// <summary>Waits until all requested bytes may be written at the configured rate.</summary>
    public async ValueTask AcquireAsync(int bytes, CancellationToken cancellationToken)
    {
        if (bytes <= 0)
            return;

        long remaining = bytes;
        while (remaining > 0)
        {
            long slice = Math.Min(remaining, _bytesPerSecond);
            while (true)
            {
                TimeSpan wait = default;
                bool acquired = false;
                lock (_gate)
                {
                    Refill();
                    if (_tokens >= slice)
                    {
                        _tokens -= slice;
                        acquired = true;
                    }
                    else
                    {
                        double seconds = (double)(slice - _tokens) / _bytesPerSecond;
                        wait = TimeSpan.FromSeconds(seconds);
                        if (wait > TimeSpan.FromHours(1))
                            wait = TimeSpan.FromHours(1);
                    }
                }

                if (acquired)
                    break;

                await Task.Delay(wait, _timeProvider, cancellationToken).ConfigureAwait(false);
            }

            remaining -= slice;
        }
    }

    private void Refill()
    {
        long now = _timeProvider.GetTimestamp();
        long elapsed = now - _lastTimestamp;
        if (elapsed <= 0)
            return;

        double elapsedSeconds = (double)elapsed / _timeProvider.TimestampFrequency;
        _tokens = Math.Min(_bytesPerSecond, _tokens + elapsedSeconds * _bytesPerSecond);
        _lastTimestamp = now;
    }
}
