namespace Lingran.UdpCarrier;

/// <summary>Single-threaded token-bucket pacer driven by an injected microsecond clock.</summary>
public sealed class TokenBucketPacer
{
    private readonly double _burstUs;
    private readonly double _minCapacityBytes;
    private double _rateBytesPerSec;
    private double _capacityBytes;
    private double _tokens;
    private long _lastRefillUs;
    private bool _initialized;

    public TokenBucketPacer(double initialRateBytesPerSec, double burstUs, double minCapacityBytes)
    {
        if (!(initialRateBytesPerSec > 0)) throw new ArgumentOutOfRangeException(nameof(initialRateBytesPerSec));
        _rateBytesPerSec = initialRateBytesPerSec;
        _burstUs = Math.Max(burstUs, 1);
        _minCapacityBytes = Math.Max(1, minCapacityBytes);
        _capacityBytes = Math.Max(_minCapacityBytes, _rateBytesPerSec * _burstUs / 1e6);
        _tokens = _capacityBytes;
    }

    public double RateBytesPerSec => _rateBytesPerSec;
    public double CapacityBytes => _capacityBytes;

    private void Refill(long nowUs)
    {
        if (!_initialized)
        {
            _initialized = true;
            _lastRefillUs = nowUs;
            return;
        }
        if (nowUs <= _lastRefillUs) return;
        long elapsed = nowUs - _lastRefillUs;
        _lastRefillUs = nowUs;
        _tokens = Math.Min(_capacityBytes, _tokens + _rateBytesPerSec * elapsed / 1e6);
    }

    public void SetRate(double rateBytesPerSec, long nowUs)
    {
        if (!(rateBytesPerSec > 0)) return;
        Refill(nowUs);
        _rateBytesPerSec = rateBytesPerSec;
        _capacityBytes = Math.Max(_minCapacityBytes, _rateBytesPerSec * _burstUs / 1e6);
        if (_tokens > _capacityBytes) _tokens = _capacityBytes;
    }

    public bool TryConsume(int bytes, long nowUs)
    {
        Refill(nowUs);
        if (_tokens + 1e-9 >= bytes)
        {
            _tokens -= bytes;
            return true;
        }
        return false;
    }

    /// <summary>Microseconds until the bucket can afford <paramref name="bytes"/> (0 when already affordable).</summary>
    public long WaitUs(int bytes, long nowUs)
    {
        Refill(nowUs);
        if (_tokens + 1e-9 >= bytes) return 0;
        double deficit = bytes - _tokens;
        return (long)Math.Ceiling(deficit * 1e6 / _rateBytesPerSec);
    }

    public void Reset(long nowUs)
    {
        _tokens = _capacityBytes;
        _lastRefillUs = nowUs;
        _initialized = true;
    }
}
