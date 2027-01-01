namespace Lingran.FastTcp;

/// <summary>Pluggable congestion-control contract used by the FastTCP sender.</summary>
public interface IFastTcpCongestionControl
{
    string Name { get; }
    long CwndBytes { get; }
    long SsthreshBytes { get; }
    void OnAck(long bytesAcked, double srttMs, long nowMs, bool inRecovery);
    void OnLoss(long nowMs, long flightBytes, bool inRecovery);
    void OnTimeout(long nowMs, long flightBytes);
    void OnRecoveryExit(long nowMs);
}

/// <summary>RFC 5681 NewReno-style congestion control (one ACK per segment, byte-counting).</summary>
public sealed class RenoCongestionControl : IFastTcpCongestionControl
{
    private readonly int _mssBytes;
    private readonly long _maxCwndBytes;
    private double _cwnd;
    private long _ssthresh;

    public RenoCongestionControl(int mssBytes, int initialCwndSegments, long maxCwndBytes)
    {
        _mssBytes = mssBytes;
        _maxCwndBytes = maxCwndBytes;
        _cwnd = (double)mssBytes * initialCwndSegments;
        _ssthresh = maxCwndBytes;
    }

    public string Name => "reno";
    public long CwndBytes => (long)Math.Clamp(Math.Floor(_cwnd), _mssBytes, _maxCwndBytes);
    public long SsthreshBytes => _ssthresh;

    public void OnAck(long bytesAcked, double srttMs, long nowMs, bool inRecovery)
    {
        if (inRecovery || bytesAcked <= 0)
        {
            return;
        }

        if (_cwnd < _ssthresh)
        {
            // RFC 5681 slow start increases by at most SMSS per ACK.
            _cwnd += Math.Min(bytesAcked, _mssBytes);
        }
        else
        {
            // Congestion avoidance adds roughly one SMSS per RTT.
            _cwnd += ((double)_mssBytes * bytesAcked) / _cwnd;
        }

        _cwnd = Math.Min(_cwnd, _maxCwndBytes);
    }

    public void OnLoss(long nowMs, long flightBytes, bool inRecovery)
    {
        if (inRecovery)
        {
            return;
        }

        _ssthresh = Math.Max(flightBytes / 2, 2L * _mssBytes);
        _cwnd = _ssthresh;
    }

    public void OnTimeout(long nowMs, long flightBytes)
    {
        _ssthresh = Math.Max(flightBytes / 2, 2L * _mssBytes);
        _cwnd = _mssBytes;
    }

    public void OnRecoveryExit(long nowMs)
    {
    }
}

/// <summary>
/// RFC 8312/9438-inspired CUBIC congestion control with a Reno-friendly estimate.
/// Simplified for the prototype: no HyStart++, no PRR and no pacing; epoch starts when recovery exits.
/// </summary>
public sealed class CubicCongestionControl : IFastTcpCongestionControl
{
    private const double Beta = 0.7;
    private const double C = 0.4;
    private readonly int _mssBytes;
    private readonly long _maxCwndBytes;
    private double _cwnd;
    private long _ssthresh;
    private double _wMaxSegments;
    private double _k;
    private long _epochStartMs;
    private bool _hasEpoch;

    public CubicCongestionControl(int mssBytes, int initialCwndSegments, long maxCwndBytes)
    {
        _mssBytes = mssBytes;
        _maxCwndBytes = maxCwndBytes;
        _cwnd = (double)mssBytes * initialCwndSegments;
        _ssthresh = maxCwndBytes;
        _wMaxSegments = initialCwndSegments;
    }

    public string Name => "cubic";
    public long CwndBytes => (long)Math.Clamp(Math.Floor(_cwnd), _mssBytes, _maxCwndBytes);
    public long SsthreshBytes => _ssthresh;

    public void OnAck(long bytesAcked, double srttMs, long nowMs, bool inRecovery)
    {
        if (inRecovery || bytesAcked <= 0)
        {
            return;
        }

        if (_cwnd < _ssthresh)
        {
            _cwnd += Math.Min(bytesAcked, _mssBytes);
            _cwnd = Math.Min(_cwnd, _maxCwndBytes);
            return;
        }

        if (!_hasEpoch)
        {
            // Before the first loss, fall back to Reno additive increase.
            _cwnd += ((double)_mssBytes * bytesAcked) / _cwnd;
            _cwnd = Math.Min(_cwnd, _maxCwndBytes);
            return;
        }

        double rttSeconds = Math.Max(srttMs > 0 ? srttMs : 100.0, 1.0) / 1000.0;
        double elapsedSeconds = Math.Max(0, nowMs - _epochStartMs) / 1000.0;
        double lookAhead = elapsedSeconds + rttSeconds;
        double wCubicSegments = C * Math.Pow(lookAhead - _k, 3) + _wMaxSegments;
        double wEstimateSegments = (_wMaxSegments * Beta)
            + ((3.0 * (1.0 - Beta) / (1.0 + Beta)) * (elapsedSeconds / rttSeconds));
        double targetSegments = Math.Max(wCubicSegments, wEstimateSegments);
        double targetBytes = Math.Clamp(targetSegments * _mssBytes, _mssBytes, _maxCwndBytes);
        if (targetBytes > _cwnd)
        {
            _cwnd += ((targetBytes - _cwnd) / _cwnd) * bytesAcked;
        }

        _cwnd = Math.Clamp(_cwnd, _mssBytes, _maxCwndBytes);
    }

    public void OnLoss(long nowMs, long flightBytes, bool inRecovery)
    {
        if (inRecovery)
        {
            return;
        }

        _wMaxSegments = Math.Max(_cwnd / _mssBytes, 1.0);
        _ssthresh = (long)Math.Max(Math.Round(_wMaxSegments * Beta * _mssBytes), 2L * _mssBytes);
        _cwnd = Math.Max(_ssthresh, 2L * _mssBytes);
        _k = Math.Cbrt(_wMaxSegments * (1.0 - Beta) / C);
        _epochStartMs = nowMs;
        _hasEpoch = true;
    }

    public void OnTimeout(long nowMs, long flightBytes)
    {
        _wMaxSegments = Math.Max(_cwnd / _mssBytes, 1.0);
        _ssthresh = (long)Math.Max(Math.Round(_wMaxSegments * Beta * _mssBytes), 2L * _mssBytes);
        _cwnd = _mssBytes;
        _k = Math.Cbrt(_wMaxSegments * (1.0 - Beta) / C);
        _epochStartMs = nowMs;
        _hasEpoch = true;
    }

    public void OnRecoveryExit(long nowMs)
    {
        _epochStartMs = nowMs;
    }
}

/// <summary>Negative control only: fixed huge cwnd, never reacts to loss or timeout.</summary>
public sealed class UnboundedCongestionControl : IFastTcpCongestionControl
{
    public UnboundedCongestionControl(long cwndBytes)
    {
        CwndBytes = cwndBytes;
    }

    public string Name => "unbounded-negative-control";
    public long CwndBytes { get; }
    public long SsthreshBytes => CwndBytes;
    public void OnAck(long bytesAcked, double srttMs, long nowMs, bool inRecovery) { }
    public void OnLoss(long nowMs, long flightBytes, bool inRecovery) { }
    public void OnTimeout(long nowMs, long flightBytes) { }
    public void OnRecoveryExit(long nowMs) { }
}

/// <summary>Creates the configured congestion controller.</summary>
public static class FastTcpCongestionControlFactory
{
    public static IFastTcpCongestionControl Create(FastTcpOptions options, long maxCwndBytes)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.CongestionControl switch
        {
            FastTcpCongestionControl.Reno => new RenoCongestionControl(options.MssBytes, options.InitialCwndSegments, maxCwndBytes),
            FastTcpCongestionControl.Cubic => new CubicCongestionControl(options.MssBytes, options.InitialCwndSegments, maxCwndBytes),
            FastTcpCongestionControl.Unbounded => new UnboundedCongestionControl(maxCwndBytes),
            _ => throw new ArgumentOutOfRangeException(nameof(options), "Unknown congestion-control algorithm."),
        };
    }
}
