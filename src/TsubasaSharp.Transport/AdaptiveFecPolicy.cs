namespace TsubasaSharp.Transport;

/// <summary>Rolling inbound loss sample and the monotonic counters the adaptive redundancy policy reads.</summary>
internal readonly record struct InboundFecStats(
    double Loss,
    int LossSymbols,
    ulong ExpectedSymbols,
    ulong ArrivedSymbols,
    ulong RebuiltSymbols,
    double PeerGeneration,
    ulong SymbolsArrived);

internal sealed class AdaptiveFecOptions
{
    /// <summary>Least repairs a generation is asked for. Zero (default): one, and none once the path has shown itself clean (calm).</summary>
    public int MinRedundancy { get; init; }
    public int MaxRedundancy { get; init; }
    public double ResidualTarget { get; init; } = 1e-3;
    public TimeSpan AdaptInterval { get; init; } = TimeSpan.FromSeconds(2);
    public int FirstSampleSymbols { get; init; } = 384;
    public int SparseGeneration { get; init; } = 4;

    public void Validate()
    {
        if (MinRedundancy < 0 || MinRedundancy > 256) throw new ArgumentOutOfRangeException(nameof(MinRedundancy));
        if (MaxRedundancy < 0 || MaxRedundancy > 256) throw new ArgumentOutOfRangeException(nameof(MaxRedundancy));
        if (!(ResidualTarget > 0 && ResidualTarget < 1)) throw new ArgumentOutOfRangeException(nameof(ResidualTarget));
        if (AdaptInterval < TimeSpan.FromMilliseconds(100)) throw new ArgumentOutOfRangeException(nameof(AdaptInterval));
        if (FirstSampleSymbols < 0) throw new ArgumentOutOfRangeException(nameof(FirstSampleSymbols));
        if (SparseGeneration < 0 || SparseGeneration > 256) throw new ArgumentOutOfRangeException(nameof(SparseGeneration));
    }
}

internal readonly record struct FecDeclarationUpdate(int Redundancy, int LossPpm, byte Flags);

/// <summary>
/// Adaptive redundancy for latest v2 FEC. Repairs are sized from the receiver's rolling inbound
/// loss sample, raised to the top of its one-sided 95% Wilson interval, so generations keep the
/// residual loss within target for the peer's typical generation size. A path that lost nothing for
/// long earns Rest (send little traffic plain, keep full-rate generations to the least repairs) or
/// Wide (let a full-rate sender widen its generations); either is lost as soon as a packet goes
/// missing, and a wrong guess doubles what must be earned again.
/// </summary>
internal sealed class AdaptiveFecController
{
    private const int CalmWide = 1;
    private const int CalmRest = 2;
    public const int CalmWideLevel = CalmWide;
    public const int CalmRestLevel = CalmRest;
    private const int CalmMost = 64;
    private const int MaxGenerationK = 256;
    private const double WilsonZ = 1.645;

    private static readonly double[] LogFactorials = BuildLogFactorials(MaxGenerationK * 2 + 1);

    private readonly AdaptiveFecOptions _options;
    private readonly int _maxGeneration;
    private readonly TimeSpan _wait;
    private readonly ulong _baseCount;
    private readonly bool _harq;

    private ulong _got, _of, _rebuilt;
    private ulong _clean, _wide, _bare;
    private int _level;
    private bool _judging;
    private long _owed;
    private DateTime _due;

    private DateTime _next;
    private ulong _counted;
    private bool _hasAsked;
    private int _askedRedundancy;
    private double _askedLoss;
    private ulong _askExpected, _askArrived;

    private bool _hasDeclared;
    private int _declaredRedundancy, _declaredLossPpm;
    private byte _declaredFlags;

    public AdaptiveFecController(AdaptiveFecOptions options, int maxGeneration, TimeSpan flushInterval, bool harqEnabled)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
        _maxGeneration = Math.Clamp(maxGeneration, 1, MaxGenerationK);
        _wait = flushInterval * 2 + TimeSpan.FromMilliseconds(10);
        _baseCount = (ulong)(3 / options.ResidualTarget) + 1;
        _harq = harqEnabled;
    }

    public int Level => _level;
    public int AskedRedundancy => _askedRedundancy;
    public bool IsJudging => _judging;

    private static double[] BuildLogFactorials(int count)
    {
        var table = new double[count];
        for (int i = 1; i < count; i++) table[i] = table[i - 1] + Math.Log(i);
        return table;
    }

    /// <summary>Upper end of a one-sided Wilson score interval for p observed over n trials.</summary>
    public static double WilsonUpper(double p, int n, double z)
    {
        if (n <= 0) return p;
        if (p < 0) p = 0;
        else if (p > 1) p = 1;
        double nf = n, z2 = z * z;
        double centre = p + z2 / (2 * nf);
        double margin = z * Math.Sqrt(p * (1 - p) / nf + z2 / (4 * nf * nf));
        double upper = (centre + margin) / (1 + z2 / nf);
        return upper > 1 ? 1 : upper;
    }

    /// <summary>Fraction of source symbols a generation of k sources and r repairs fails to deliver at independent loss p.</summary>
    public static double ResidualLoss(double p, int k, int r)
    {
        if (k <= 0 || p <= 0) return 0;
        if (r < 0) r = 0;
        if (p >= 1) return 1;
        int n = k + r;
        if (n >= LogFactorials.Length) r = LogFactorials.Length - 1 - k;
        n = k + r;
        if (n <= 0 || r >= n) return 0;
        double lp = Math.Log(p), lq = Math.Log(1 - p);
        double lgN = LogFactorials[n];
        double sum = 0;
        for (int j = r + 1; j <= n; j++)
        {
            double logProbability = lgN - LogFactorials[j] - LogFactorials[n - j] + j * lp + (n - j) * lq;
            sum += Math.Exp(logProbability) * j;
        }
        return sum / n;
    }

    /// <summary>Fewest repairs per generation of k sources that keep the residual loss within target.</summary>
    public int RepairsFor(double p, int k)
    {
        if (k < 1) k = 1;
        if (k > _maxGeneration) k = _maxGeneration;
        int minR = Math.Clamp(_options.MinRedundancy <= 0 ? 1 : _options.MinRedundancy, 0, _maxGeneration);
        int maxR = _options.MaxRedundancy <= 0 ? _maxGeneration : Math.Min(_options.MaxRedundancy, _maxGeneration);
        if (minR > maxR) minR = maxR;
        int lo = minR, hi = maxR;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (ResidualLoss(p, k, mid) <= _options.ResidualTarget) hi = mid;
            else lo = mid + 1;
        }
        return lo;
    }

    private int Look(in InboundFecStats stats, DateTime now)
    {
        ulong got = stats.ArrivedSymbols, of = stats.ExpectedSymbols, rebuilt = stats.RebuiltSymbols;
        ulong baseCount = _baseCount;
        if (_wide < baseCount) _wide = baseCount;
        if (_bare < baseCount) _bare = baseCount;
        if (of < _of || got < _got || rebuilt < _rebuilt)
        {
            // Another session's counters: they begin again.
            _got = 0;
            _of = 0;
            _rebuilt = 0;
            _judging = false;
        }
        long gone = (long)(of - _of) - (long)(got - _got);
        long back = (long)(rebuilt - _rebuilt);
        ulong sent = of - _of;
        _got = got;
        _of = of;
        _rebuilt = rebuilt;
        if (gone > 0 && _level > 0 && !_judging)
        {
            _bare = Math.Min(2 * _bare, CalmMost * baseCount);
            _judging = true;
            _owed = 0;
            _due = now + _wait;
        }
        if (_judging)
        {
            _owed += gone - back;
            if (_owed <= 0) _judging = false;
            else if (now >= _due)
            {
                _wide = Math.Min(2 * _wide, CalmMost * baseCount);
                _bare = Math.Max(_bare, _wide);
                _judging = false;
            }
        }
        if (gone > 0)
        {
            _clean = 0;
            _level = 0;
            return 0;
        }
        _clean += sent;
        if (_clean >= _bare)
        {
            _level = CalmRest;
            if (_bare > baseCount && _clean >= 8 * _bare) _bare = Math.Max(_bare / 2, _wide);
        }
        else if (_clean >= _wide)
        {
            _level = CalmWide;
        }
        if (_level > 0 && _wide > baseCount && _clean >= 8 * _wide) _wide /= 2;
        return _level;
    }

    private int ToK(double peerGeneration)
    {
        if (peerGeneration <= 0) return _maxGeneration;
        int k = (int)Math.Round(peerGeneration);
        if (k < 1) k = 1;
        if (k > MaxGenerationK) k = MaxGenerationK;
        return k;
    }

    private FecDeclarationUpdate? Declare(int redundancy, int lossPpm, byte flags)
    {
        if (_hasDeclared && _declaredRedundancy == redundancy && _declaredLossPpm == lossPpm && _declaredFlags == flags) return null;
        _hasDeclared = true;
        _declaredRedundancy = redundancy;
        _declaredLossPpm = lossPpm;
        _declaredFlags = flags;
        return new FecDeclarationUpdate(redundancy, lossPpm, flags);
    }

    private static ulong MissingInWindow(in InboundFecStats stats, ulong lastExpected, ulong lastArrived)
    {
        if (stats.ExpectedSymbols < lastExpected || stats.ArrivedSymbols < lastArrived)
            return stats.ExpectedSymbols > stats.ArrivedSymbols ? stats.ExpectedSymbols - stats.ArrivedSymbols : 0;
        ulong expected = stats.ExpectedSymbols - lastExpected;
        ulong arrived = stats.ArrivedSymbols - lastArrived;
        return expected > arrived ? expected - arrived : 0;
    }

    /// <summary>Evaluates the policy on the session's current counters; a declaration is returned only when it changed.</summary>
    public FecDeclarationUpdate? Tick(DateTime now, in InboundFecStats stats)
    {
        ulong missing = stats.ExpectedSymbols > stats.ArrivedSymbols ? stats.ExpectedSymbols - stats.ArrivedSymbols : 0;
        bool sparse = stats.PeerGeneration > 0 && stats.PeerGeneration <= _options.SparseGeneration;

        if (_judging || (_level > 0 && missing > 0))
        {
            int was = _level;
            int level = Look(stats, now);
            if (level == 0 && was > 0) return Ask(now, stats, missing, sparse);
        }

        if (sparse && _hasAsked && _level == 0 && missing > 0)
        {
            FecDeclarationUpdate? sooner = TrySooner(stats);
            if (sooner.HasValue) return sooner;
        }

        // The first ask is sized as soon as the sample is wide enough to size it, rather than
        // waiting a whole adapt interval with the opening redundancy.
        if (!_hasAsked && stats.LossSymbols >= _options.FirstSampleSymbols) return Ask(now, stats, missing, sparse);

        if (_next == default)
        {
            if (stats.SymbolsArrived == _counted) return null;
            _next = now + _options.AdaptInterval;
            return null;
        }
        if (now < _next) return null;
        _next = default;
        return Ask(now, stats, missing, sparse);
    }

    private FecDeclarationUpdate? TrySooner(in InboundFecStats stats)
    {
        if (stats.ExpectedSymbols < _askExpected || stats.SymbolsArrived == _counted) return null;
        ulong window = stats.ExpectedSymbols - _askExpected;
        if (window == 0) return null;
        ulong gone = MissingInWindow(stats, _askExpected, _askArrived);
        if (gone == 0) return null;
        double loss = (double)gone / window;
        if (_askedRedundancy > 0 && (gone < 3 || 1 - WilsonUpper(1 - loss, (int)Math.Min(window, int.MaxValue), 2.6) <= _askedLoss)) return null;
        int k = ToK(stats.PeerGeneration);
        int repairs = RepairsFor((double)(gone + 1) / (window + 2), k);
        if (repairs <= _askedRedundancy) return null;
        _askedRedundancy = repairs;
        _askedLoss = loss;
        _counted = stats.SymbolsArrived;
        _next = default;
        byte flags = (byte)(_harq ? FieldCodec.FecFlagHarq : 0);
        return Declare(repairs, (int)Math.Min(1_000_000, loss * 1e6), flags);
    }

    private FecDeclarationUpdate? Ask(DateTime now, in InboundFecStats stats, ulong missing, bool sparse)
    {
        int minR = _options.MinRedundancy <= 0 ? 1 : Math.Min(_options.MinRedundancy, _maxGeneration);
        int k = ToK(stats.PeerGeneration);
        int level = Look(stats, now);
        if (_options.MinRedundancy > 0) level = 0;
        ulong window = stats.ExpectedSymbols >= _askExpected ? stats.ExpectedSymbols - _askExpected : stats.ExpectedSymbols;
        ulong missingWindow = MissingInWindow(stats, _askExpected, _askArrived);
        _counted = stats.SymbolsArrived;
        _next = default;
        _askExpected = stats.ExpectedSymbols;
        _askArrived = stats.ArrivedSymbols;

        int redundancy;
        int lossPpm;
        byte flags = 0;
        if (level == CalmRest)
        {
            redundancy = minR;
            lossPpm = 0;
            flags = FieldCodec.FecFlagRest;
            _askedRedundancy = 0;
            _askedLoss = 0;
            _hasAsked = true;
        }
        else if (stats.LossSymbols == 0)
        {
            redundancy = minR;
            lossPpm = 0;
            flags = (byte)(FieldCodec.FecFlagKeep | (level == CalmWide ? FieldCodec.FecFlagWide : 0));
            _hasAsked = true;
        }
        else
        {
            redundancy = RepairsFor(WilsonUpper(stats.Loss, stats.LossSymbols, WilsonZ), k);
            if (sparse)
            {
                ulong n = window > 0 ? window : stats.ExpectedSymbols;
                ulong m = window > 0 ? missingWindow : missing;
                redundancy = Math.Max(RepairsFor((double)(m + 1) / (n + 2), k), minR);
            }
            lossPpm = (int)Math.Min(1_000_000, stats.Loss * 1e6);
            flags = (byte)(level == CalmWide ? FieldCodec.FecFlagWide : 0);
            _askedRedundancy = redundancy;
            _askedLoss = stats.Loss;
            _hasAsked = true;
        }
        if (_harq) flags |= FieldCodec.FecFlagHarq;
        return Declare(redundancy, lossPpm, flags);
    }
}
