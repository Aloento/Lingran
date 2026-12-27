namespace TsubasaSharp.UpstreamStreams;

/// <summary>
/// Per-path loss measurement used to size tail repairs. The share covers the last 512 packet
/// outcomes; when the most recent 64 differ from the older history by an outcome unlikely
/// under the old share (one-sided binomial probability below 1/2000), only those 64 are used.
/// This lets repair sizing follow the start or end of a loss episode without a slow moving average.
/// </summary>
public sealed class StreamTailLossWindow
{
    public const int Capacity = 512;
    public const int RecentCapacity = 64;
    public const double ResetProbability = 1.0 / 2000.0;

    private readonly bool[] _outcomes = new bool[Capacity];
    private int _next;
    private int _count;
    private int _lost;

    /// <summary>Number of retained packet outcomes, up to 512.</summary>
    public int SampleCount => _count;

    /// <summary>Number of outcomes the current loss share is calculated from.</summary>
    public int EffectiveSampleCount
    {
        get
        {
            if (_count <= RecentCapacity) return _count;
            int recentLost = CountRecentLost(out _, out int recent);
            int oldCount = _count - recent;
            int oldLost = _lost - recentLost;
            return Deviates(recentLost, recent, oldCount, oldLost) ? recent : _count;
        }
    }

    /// <summary>Record one packet outcome. True means delivered; false means lost.</summary>
    public void Record(bool delivered)
    {
        if (_count == Capacity)
        {
            if (!_outcomes[_next]) _lost--;
        }
        else
        {
            _count++;
        }
        _outcomes[_next] = delivered;
        if (!delivered) _lost++;
        _next = (_next + 1) % Capacity;
    }

    /// <summary>Loss fraction in 0..1 over the effective measurement window.</summary>
    public double LossFraction
    {
        get
        {
            if (_count == 0) return 0;
            if (_count <= RecentCapacity) return _lost / (double)_count;
            int recentLost = CountRecentLost(out _, out int recent);
            int oldCount = _count - recent;
            int oldLost = _lost - recentLost;
            return Deviates(recentLost, recent, oldCount, oldLost)
                ? recentLost / (double)recent
                : _lost / (double)_count;
        }
    }

    private int CountRecentLost(out int firstIndex, out int recentCount)
    {
        recentCount = Math.Min(RecentCapacity, _count);
        firstIndex = (_next - recentCount + Capacity) % Capacity;
        int lost = 0;
        for (int i = 0; i < recentCount; i++)
        {
            if (!_outcomes[(firstIndex + i) % Capacity]) lost++;
        }
        return lost;
    }

    private static bool Deviates(int recentLost, int recentCount, int oldCount, int oldLost)
    {
        if (oldCount <= 0 || recentCount == 0) return false;
        double oldRate = oldLost / (double)oldCount;
        double probability = TailProbability(recentLost, recentCount, oldRate);
        return probability < ResetProbability;
    }

    private static double TailProbability(int observed, int trials, double rate)
    {
        // Probability of being at least this far from the old share in the observed direction.
        if (rate <= 0) return observed == 0 ? 1 : 0;
        if (rate >= 1) return observed == trials ? 1 : 0;
        double sum = 0;
        if (observed <= trials * rate)
        {
            for (int k = 0; k <= observed; k++) sum += BinomialProbability(k, trials, rate);
        }
        else
        {
            for (int k = observed; k <= trials; k++) sum += BinomialProbability(k, trials, rate);
        }
        return Math.Min(1.0, sum);
    }

    private static double BinomialProbability(int k, int n, double p)
    {
        double log = LogChoose(n, k) + k * Math.Log(p) + (n - k) * Math.Log(1 - p);
        return Math.Exp(log);
    }

    private static double LogChoose(int n, int k)
    {
        k = Math.Min(k, n - k);
        double value = 0;
        for (int i = 1; i <= k; i++) value += Math.Log(n - k + i) - Math.Log(i);
        return value;
    }
}
