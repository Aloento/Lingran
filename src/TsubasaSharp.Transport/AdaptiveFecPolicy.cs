namespace TsubasaSharp.Transport;

/// <summary>
/// Receiver-provided inbound sample and cumulative counters for the transport-side
/// adaptive FEC policy. <see cref="Loss"/> and <see cref="LossSymbols"/> belong to
/// the rolling finalized-generation window; the remaining values only grow during
/// one session, which lets the policy take differences between looks.
/// </summary>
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
    /// <summary>Floor for repairs per generation. Zero means one, unless rest has been earned.</summary>
    public int MinRedundancy { get; init; }
    /// <summary>Ceiling for repairs per generation. Zero lets the generation size be the ceiling.</summary>
    public int MaxRedundancy { get; init; }
    /// <summary>Largest expected unrecovered source fraction allowed when sizing repairs.</summary>
    public double ResidualTarget { get; init; } = 1e-3;
    /// <summary>Minimum spacing between scheduled re-evaluations.</summary>
    public TimeSpan AdaptInterval { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>Finalized symbols required before the loss sample is wide enough to size from.</summary>
    public int FirstSampleSymbols { get; init; } = 384;
    /// <summary>Peer generations at or below this size are re-sized sooner when fresh loss appears.</summary>
    public int SparseGeneration { get; init; } = 4;

    public void Validate()
    {
        if (MinRedundancy is < 0 or > 256) throw new ArgumentOutOfRangeException(nameof(MinRedundancy));
        if (MaxRedundancy is < 0 or > 256) throw new ArgumentOutOfRangeException(nameof(MaxRedundancy));
        if (!(ResidualTarget > 0 && ResidualTarget < 1)) throw new ArgumentOutOfRangeException(nameof(ResidualTarget));
        if (AdaptInterval < TimeSpan.FromMilliseconds(100)) throw new ArgumentOutOfRangeException(nameof(AdaptInterval));
        if (FirstSampleSymbols < 0) throw new ArgumentOutOfRangeException(nameof(FirstSampleSymbols));
        if (SparseGeneration is < 0 or > 256) throw new ArgumentOutOfRangeException(nameof(SparseGeneration));
    }
}

internal readonly record struct FecDeclarationUpdate(int Redundancy, int LossPpm, byte Flags);

/// <summary>
/// Chooses the redundancy a transport session asks its peer to send. The receiver
/// measures inbound loss; a one-sided Wilson limit turns the rolling sample into a
/// conservative erasure rate, and the binomial tail gives the repair count that keeps
/// the expected unrecovered source fraction under the configured budget. A long
/// loss-free streak can additionally earn Rest (send thin traffic without outer FEC)
/// or Wide (allow large generations); losing a symbol withdraws that licence at once.
/// </summary>
internal sealed class AdaptiveFecController
{
    private const int CalmWide = 1;
    private const int CalmRest = 2;
    public const int CalmWideLevel = CalmWide;
    public const int CalmRestLevel = CalmRest;
    private const int MaxGenerationK = 256;
    private const int MaxGenerationSlots = MaxGenerationK * 2;
    private const double WilsonZ = 1.6448536269514722;
    private const double SparseZ = 2.5758293035489004;
    private const int SparseMinMisses = 2;

    private static readonly double[] LogFactorials = BuildLogFactorials(MaxGenerationSlots + 1);

    private readonly AdaptiveFecOptions _options;
    private readonly int _maxGeneration;
    private readonly TimeSpan _wait;
    private readonly CalmTracker _calm;
    private readonly bool _harq;

    private DateTime _nextAskAt;
    private ulong _countedSymbols;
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
        _wait = flushInterval * 3;
        _calm = new CalmTracker(options.ResidualTarget);
        _harq = harqEnabled;
    }

    public int Level => _calm.Level;
    public int AskedRedundancy => _askedRedundancy;
    public bool IsJudging => _calm.Checking;

    private static double[] BuildLogFactorials(int length)
    {
        var table = new double[length];
        for (int i = 2; i < length; i++) table[i] = table[i - 1] + Math.Log(i);
        return table;
    }

    /// <summary>Upper limit of a one-sided Wilson score interval at confidence z.</summary>
    public static double WilsonUpper(double p, int n, double z)
    {
        if (n <= 0) return p;
        double observed = Math.Clamp(p, 0.0, 1.0);
        double trials = n;
        double zSquared = z * z;
        double numerator = observed + zSquared / (2 * trials)
            + z * Math.Sqrt(observed * (1 - observed) / trials + zSquared / (4 * trials * trials));
        double upper = numerator / (1 + zSquared / trials);
        return Math.Min(1.0, upper);
    }

    /// <summary>
    /// Expected fraction of source symbols a systematic MDS decoder cannot recover
    /// when a generation of <paramref name="k"/> sources plus <paramref name="r"/>
    /// repairs suffers independent symbol loss <paramref name="p"/>. With J erasures
    /// in the k + r sent symbols, max(J - r, 0) sources stay uncovered; this returns
    /// E[max(J - r, 0)] / k.
    /// </summary>
    public static double ResidualLoss(double p, int k, int r)
    {
        if (k <= 0 || p <= 0) return 0;
        if (p >= 1) return 1;
        if (k >= LogFactorials.Length) return 1;
        int repairs = Math.Max(r, 0);
        int sent = k + repairs;
        if (sent >= LogFactorials.Length)
        {
            repairs = LogFactorials.Length - 1 - k;
            sent = k + repairs;
        }
        if (repairs < 0 || repairs >= sent) return 0;

        double logP = Math.Log(p);
        double logQ = Math.Log(1 - p);
        double sentLog = LogFactorials[sent];
        double weightedTail = 0;
        for (int erased = repairs + 1; erased <= sent; erased++)
        {
            double logProbability = sentLog - LogFactorials[erased] - LogFactorials[sent - erased]
                + erased * logP + (sent - erased) * logQ;
            weightedTail += (erased - repairs) * Math.Exp(logProbability);
        }
        return Math.Clamp(weightedTail / k, 0.0, 1.0);
    }

    /// <summary>Fewest repairs per generation of k sources that keep residual loss within the configured target.</summary>
    public int RepairsFor(double p, int k)
    {
        int sourceCount = Math.Clamp(k, 1, _maxGeneration);
        int minimum = Math.Clamp(_options.MinRedundancy <= 0 ? 1 : _options.MinRedundancy, 0, _maxGeneration);
        int maximum = _options.MaxRedundancy <= 0 ? _maxGeneration : Math.Min(_options.MaxRedundancy, _maxGeneration);
        if (minimum > maximum) minimum = maximum;
        int low = minimum, high = maximum;
        while (low < high)
        {
            int middle = low + (high - low) / 2;
            if (ResidualLoss(p, sourceCount, middle) <= _options.ResidualTarget) high = middle;
            else low = middle + 1;
        }
        return low;
    }

    private static double SmoothedLoss(ulong misses, ulong trials) => (misses + 0.5) / (trials + 1.0);

    private int GenerationSize(double peerGeneration)
    {
        if (peerGeneration <= 0) return _maxGeneration;
        int k = (int)Math.Round(peerGeneration);
        if (k < 1) k = 1;
        if (k > MaxGenerationK) k = MaxGenerationK;
        return k;
    }

    private static int ToPpm(double loss)
    {
        if (!(loss > 0)) return 0;
        if (loss >= 1) return 1_000_000;
        return (int)Math.Round(loss * 1_000_000.0, MidpointRounding.AwayFromZero);
    }

    private FecDeclarationUpdate? Declare(int redundancy, int lossPpm, byte flags)
    {
        if (_hasDeclared && _declaredRedundancy == redundancy && _declaredLossPpm == lossPpm && _declaredFlags == flags)
            return null;
        _hasDeclared = true;
        _declaredRedundancy = redundancy;
        _declaredLossPpm = lossPpm;
        _declaredFlags = flags;
        return new FecDeclarationUpdate(redundancy, lossPpm, flags);
    }

    private static ulong MissingSince(in InboundFecStats stats, ulong expectedMark, ulong arrivedMark)
    {
        if (stats.ExpectedSymbols < expectedMark || stats.ArrivedSymbols < arrivedMark)
            return stats.ExpectedSymbols > stats.ArrivedSymbols ? stats.ExpectedSymbols - stats.ArrivedSymbols : 0;
        ulong expectedDelta = stats.ExpectedSymbols - expectedMark;
        ulong arrivedDelta = stats.ArrivedSymbols - arrivedMark;
        return expectedDelta > arrivedDelta ? expectedDelta - arrivedDelta : 0;
    }

    /// <summary>Evaluates the policy on the session's current counters; returns a declaration only when it changed.</summary>
    public FecDeclarationUpdate? Tick(DateTime now, in InboundFecStats stats)
    {
        ulong outstanding = stats.ExpectedSymbols > stats.ArrivedSymbols
            ? stats.ExpectedSymbols - stats.ArrivedSymbols : 0;
        bool sparse = stats.PeerGeneration > 0 && stats.PeerGeneration <= _options.SparseGeneration;
        int level = _calm.Level;

        if (_calm.Checking || (level > 0 && outstanding > 0))
        {
            int after = _calm.Review(now, stats.ArrivedSymbols, stats.ExpectedSymbols, stats.RebuiltSymbols, _wait);
            if (level > 0 && after == 0) return Ask(now, stats, outstanding, sparse);
        }

        if (sparse && _hasAsked && _calm.Level == 0 && outstanding > 0)
        {
            FecDeclarationUpdate? early = TrySooner(stats);
            if (early.HasValue) return early;
        }

        // The first ask is sized as soon as the sample can support it, instead of
        // waiting out the whole adaptation interval with the opening ask.
        if (!_hasAsked && stats.LossSymbols >= _options.FirstSampleSymbols)
            return Ask(now, stats, outstanding, sparse);

        if (_nextAskAt == default)
        {
            if (stats.SymbolsArrived == _countedSymbols) return null;
            _nextAskAt = now + _options.AdaptInterval;
            return null;
        }
        if (now < _nextAskAt) return null;
        _nextAskAt = default;
        return Ask(now, stats, outstanding, sparse);
    }

    private FecDeclarationUpdate? TrySooner(in InboundFecStats stats)
    {
        if (stats.ExpectedSymbols < _askExpected || stats.SymbolsArrived == _countedSymbols) return null;
        ulong window = stats.ExpectedSymbols - _askExpected;
        if (window == 0) return null;
        ulong lost = MissingSince(stats, _askExpected, _askArrived);
        if (lost == 0) return null;
        double observed = (double)lost / window;

        if (_askedRedundancy > 0)
        {
            if (lost < SparseMinMisses) return null;
            int trials = (int)Math.Min(window, (ulong)int.MaxValue);
            double lowerLimit = 1.0 - WilsonUpper(1.0 - observed, trials, SparseZ);
            if (lowerLimit <= _askedLoss) return null;
        }

        int k = GenerationSize(stats.PeerGeneration);
        int repairs = RepairsFor(SmoothedLoss(lost, window), k);
        if (repairs <= _askedRedundancy) return null;

        _askedRedundancy = repairs;
        _askedLoss = observed;
        _countedSymbols = stats.SymbolsArrived;
        _nextAskAt = default;
        byte flags = (byte)(_harq ? FieldCodec.FecFlagHarq : 0);
        return Declare(repairs, ToPpm(observed), flags);
    }

    private FecDeclarationUpdate? Ask(DateTime now, in InboundFecStats stats, ulong outstanding, bool sparse)
    {
        int floor = _options.MinRedundancy <= 0 ? 1 : Math.Min(_options.MinRedundancy, _maxGeneration);
        int k = GenerationSize(stats.PeerGeneration);
        int level = _calm.Review(now, stats.ArrivedSymbols, stats.ExpectedSymbols, stats.RebuiltSymbols, _wait);
        if (_options.MinRedundancy > 0) level = 0;

        ulong window = stats.ExpectedSymbols >= _askExpected ? stats.ExpectedSymbols - _askExpected : stats.ExpectedSymbols;
        ulong windowMissing = MissingSince(stats, _askExpected, _askArrived);
        _countedSymbols = stats.SymbolsArrived;
        _nextAskAt = default;
        _askExpected = stats.ExpectedSymbols;
        _askArrived = stats.ArrivedSymbols;

        int redundancy;
        int lossPpm;
        byte flags = 0;

        if (level == CalmRest)
        {
            redundancy = floor;
            lossPpm = 0;
            flags = FieldCodec.FecFlagRest;
            _askedRedundancy = 0;
            _askedLoss = 0;
            _hasAsked = true;
        }
        else if (stats.LossSymbols == 0)
        {
            redundancy = floor;
            lossPpm = 0;
            flags = (byte)(FieldCodec.FecFlagKeep | (level == CalmWide ? FieldCodec.FecFlagWide : 0));
            _hasAsked = true;
        }
        else
        {
            redundancy = RepairsFor(WilsonUpper(stats.Loss, stats.LossSymbols, WilsonZ), k);
            if (sparse)
            {
                ulong trials = window > 0 ? window : stats.ExpectedSymbols;
                ulong misses = window > 0 ? windowMissing : outstanding;
                int shortWindow = RepairsFor(SmoothedLoss(misses, trials), k);
                redundancy = Math.Max(Math.Max(shortWindow, floor), redundancy);
            }
            lossPpm = ToPpm(stats.Loss);
            flags = (byte)(level == CalmWide ? FieldCodec.FecFlagWide : 0);
            _askedRedundancy = redundancy;
            _askedLoss = stats.Loss;
            _hasAsked = true;
        }

        if (_harq) flags |= FieldCodec.FecFlagHarq;
        return Declare(redundancy, lossPpm, flags);
    }

    /// <summary>
    /// Clean-streak state for this policy. Thresholds are multiples of one run unit
    /// (ceil(4 / target) clean symbols); a failed guess adds a unit, and six times the
    /// threshold in clean symbols buys one unit back. See FecCalmController for the
    /// same policy expressed for the protocol-side controller.
    /// </summary>
    private sealed class CalmTracker
    {
        private const double UnitScale = 4.0;
        private const int MaxUnits = 16;
        private const int RelaxMultiples = 6;

        private readonly ulong _unit;
        private int _wideUnits = 1;
        private int _restUnits = 1;
        private ulong _clean;
        private ulong _seenArrived, _seenExpected, _seenRebuilt;
        private bool _checking;
        private long _unrecovered;
        private DateTime _deadline;

        public CalmTracker(double target) => _unit = ComputeUnit(target);

        public int Level { get; private set; }
        public bool Checking => _checking;

        private static ulong ComputeUnit(double target)
        {
            double run = Math.Ceiling(UnitScale / target);
            double limit = ulong.MaxValue / (ulong)MaxUnits;
            if (!(run <= limit)) return (ulong)limit;
            return Math.Max(1UL, (ulong)run);
        }

        public int Review(DateTime now, ulong arrived, ulong expected, ulong rebuilt, TimeSpan wait)
        {
            if (arrived < _seenArrived || expected < _seenExpected || rebuilt < _seenRebuilt)
            {
                _seenArrived = _seenExpected = _seenRebuilt = 0;
                _checking = false;
            }

            ulong sent = expected - _seenExpected;
            ulong delivered = arrived - _seenArrived;
            ulong rebuiltDelta = rebuilt - _seenRebuilt;
            long missing = (long)sent - (long)delivered;
            _seenArrived = arrived;
            _seenExpected = expected;
            _seenRebuilt = rebuilt;

            if (missing > 0 && Level > 0 && !_checking)
            {
                _restUnits = Math.Min(_restUnits + 1, MaxUnits);
                _checking = true;
                _unrecovered = 0;
                _deadline = now + wait;
            }

            if (_checking)
            {
                _unrecovered += missing - (long)rebuiltDelta;
                if (_unrecovered <= 0)
                {
                    _checking = false;
                }
                else if (now >= _deadline)
                {
                    _wideUnits = Math.Min(_wideUnits + 1, MaxUnits);
                    if (_restUnits < _wideUnits) _restUnits = _wideUnits;
                    _checking = false;
                }
            }

            if (missing > 0)
            {
                _clean = 0;
                Level = 0;
                return Level;
            }

            _clean = AddSaturated(_clean, sent);
            Level = Classify();
            if (Level > 0)
            {
                if (_restUnits > _wideUnits && Reached(RelaxMultiples * _restUnits)) _restUnits--;
                if (_wideUnits > 1 && Reached(RelaxMultiples * _wideUnits)) _wideUnits--;
            }
            return Level;
        }

        private int Classify()
        {
            if (_clean >= _unit * (ulong)_restUnits) return CalmRest;
            if (_clean >= _unit * (ulong)_wideUnits) return CalmWide;
            return 0;
        }

        private bool Reached(int runUnits) => _clean / _unit >= (ulong)runUnits;

        private static ulong AddSaturated(ulong left, ulong right) =>
            right > ulong.MaxValue - left ? ulong.MaxValue : left + right;
    }
}
