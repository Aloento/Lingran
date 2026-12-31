namespace TsubasaSharp.QuicFec;

/// <summary>
/// Bounded sliding-window packet-loss estimator. It uses the upper bound of a Wilson
/// score interval over the most recent block observations so a few unlucky reports do not
/// under-repair the next blocks. A single strongly lossy block arms a decaying burst guard,
/// and a window with zero observed loss reports estimate 0 so clean links pay no parity.
/// </summary>
public sealed class FecLossEstimator
{
    /// <summary>Default number of recent block observations in the sliding window.</summary>
    public const int DefaultWindowBlocks = 64;
    /// <summary>Default 95% Wilson score z value.</summary>
    public const double DefaultZScore = 1.96;
    /// <summary>Per-block loss fraction at or above which the decaying burst guard is armed.</summary>
    public const double DefaultBurstThreshold = 0.20;
    /// <summary>Per-observation decay applied to the burst guard.</summary>
    public const double DefaultBurstDecay = 0.85;
    /// <summary>Upper clamp of the estimated loss probability.</summary>
    public const double MaxEstimate = 0.6;
    /// <summary>Maximum elapsed time without an observation before the Wilson window is cleared.</summary>
    public const long DefaultWindowStaleMs = 1000;

    private readonly int _windowBlocks;
    private readonly double _zScore;
    private readonly double _burstThreshold;
    private readonly double _burstDecay;
    private readonly double _initialProbability;
    private readonly int[] _lostRing;
    private readonly int[] _totalRing;
    private int _ringCount;
    private int _ringIndex;
    private long _windowLost;
    private long _windowTotal;
    private double _burstGuard;
    private bool _hasSample;
    private long _ageSinceObservationMs;

    /// <summary>Creates an estimator that reports <paramref name="initialProbability"/> until the first block observation.</summary>
    public FecLossEstimator(
        double initialProbability = 0.0,
        int windowBlocks = DefaultWindowBlocks,
        double zScore = DefaultZScore,
        double burstThreshold = DefaultBurstThreshold,
        double burstDecay = DefaultBurstDecay)
    {
        if (double.IsNaN(initialProbability) || initialProbability is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(initialProbability));
        if (windowBlocks is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(windowBlocks));
        if (double.IsNaN(zScore) || zScore is < 0 or > 5) throw new ArgumentOutOfRangeException(nameof(zScore));
        if (double.IsNaN(burstThreshold) || burstThreshold is <= 0 or > 1) throw new ArgumentOutOfRangeException(nameof(burstThreshold));
        if (double.IsNaN(burstDecay) || burstDecay is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(burstDecay));
        _initialProbability = initialProbability;
        _windowBlocks = windowBlocks;
        _zScore = zScore;
        _burstThreshold = burstThreshold;
        _burstDecay = burstDecay;
        _lostRing = new int[windowBlocks];
        _totalRing = new int[windowBlocks];
    }

    /// <summary>Current loss estimate in [0, 0.6] suitable for repair-count selection.</summary>
    public double Estimate
    {
        get
        {
            double wilson = _hasSample ? 0 : _initialProbability;
            if (_hasSample && _windowLost > 0 && _windowTotal > 0)
            {
                double n = _windowTotal;
                double p = (double)_windowLost / n;
                double z2 = _zScore * _zScore;
                double denominator = 1.0 + z2 / n;
                double center = p + z2 / (2.0 * n);
                double margin = _zScore * Math.Sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n);
                wilson = (center + margin) / denominator;
            }
            return Math.Clamp(Math.Max(wilson, _burstGuard), 0.0, MaxEstimate);
        }
    }

    /// <summary>Observed lost symbol count and total sent symbol count for one block observation.</summary>
    public long WindowLost => _windowLost;

    /// <summary>Total symbols in the sliding window.</summary>
    public long WindowTotal => _windowTotal;

    /// <summary>Decaying guard armed by an individual block at or above the burst threshold.</summary>
    public double BurstGuard => _burstGuard;

    /// <summary>True once at least one block observation has entered the window.</summary>
    public bool HasSample => _hasSample;

    /// <summary>Number of block observations retained by the window (diagnostics).</summary>
    public int WindowBlocks => _windowBlocks;

    /// <summary>
    /// Ages the estimator without requiring a new block observation. The burst guard decays
    /// continuously; the Wilson window is cleared once no block has been observed for
    /// <see cref="DefaultWindowStaleMs"/> milliseconds, so an old high-loss window cannot freeze
    /// repair counts during a feedback or application pause.
    /// </summary>
    public void Age(long elapsedMs)
    {
        if (elapsedMs <= 0) return;
        if (_burstGuard > 0)
        {
            _burstGuard *= Math.Pow(_burstDecay, elapsedMs / 250.0);
            if (_burstGuard < 0.001) _burstGuard = 0;
        }
        if (_windowTotal == 0 && _ringCount == 0) return;
        _ageSinceObservationMs += elapsedMs;
        if (_ageSinceObservationMs < DefaultWindowStaleMs) return;
        Array.Clear(_lostRing);
        Array.Clear(_totalRing);
        _ringCount = 0;
        _ringIndex = 0;
        _windowLost = 0;
        _windowTotal = 0;
        _hasSample = false;
        _ageSinceObservationMs = 0;
    }

    /// <summary>Records one block observation. Reports with no symbols are ignored.</summary>
    public void ObserveBlock(int lost, int total)
    {
        if (total <= 0) return;
        if (lost < 0 || lost > total) throw new ArgumentOutOfRangeException(nameof(lost));
        if (_ringCount == _windowBlocks)
        {
            _windowLost -= _lostRing[_ringIndex];
            _windowTotal -= _totalRing[_ringIndex];
        }
        else
        {
            _ringCount++;
        }
        _lostRing[_ringIndex] = lost;
        _totalRing[_ringIndex] = total;
        _ringIndex = (_ringIndex + 1) % _windowBlocks;
        _windowLost += lost;
        _windowTotal += total;
        _hasSample = true;
        _ageSinceObservationMs = 0;
        double sample = (double)lost / total;
        _burstGuard *= _burstDecay;
        if (sample >= _burstThreshold) _burstGuard = Math.Max(_burstGuard, sample);
        if (_burstGuard < 0.001) _burstGuard = 0;
    }
}
