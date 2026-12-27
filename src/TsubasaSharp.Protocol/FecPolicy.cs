namespace TsubasaSharp.Protocol;

/// <summary>
/// Budgeting helpers for outer FEC. A generation carries k source symbols and r
/// repair symbols; an erasure-correcting decoder can tolerate up to r missing
/// sent symbols. These routines turn a measured loss rate into a one-sided upper
/// confidence limit and pick the smallest repair count whose expected unrecovered
/// source fraction stays within the caller's budget.
/// </summary>
public static class FecResidualMath
{
    // Phi^-1(0.95), the one-sided 95% normal quantile used by the Wilson bound.
    public const double WilsonZ = 1.6448536269514722;
    public const double DefaultTarget = 1e-3;
    public const int MaxSources = 1024;

    private const int MaxSlots = 4096;
    private const int PpmUnit = 1_000_000;
    private const int Q16Max = 65_535;
    private static readonly double[] LogFactorial = BuildLogFactorial();

    private static double[] BuildLogFactorial()
    {
        var values = new double[MaxSlots + 1];
        for (int n = 2; n <= MaxSlots; n++) values[n] = values[n - 1] + Math.Log(n);
        return values;
    }

    /// <summary>
    /// Upper limit of the one-sided Wilson score interval for a binomial proportion
    /// after <paramref name="symbols"/> observations. With no observations the raw
    /// proportion is returned unchanged.
    /// </summary>
    public static double WilsonUpper(double p, int symbols, double z = WilsonZ)
    {
        if (symbols <= 0) return p;
        double observed = Math.Clamp(p, 0.0, 1.0);
        double trials = symbols;
        double z2 = z * z;
        double denominator = 1 + z2 / trials;
        double centre = observed + z2 / (2 * trials);
        double radius = z * Math.Sqrt(observed * (1 - observed) / trials + z2 / (4 * trials * trials));
        return Math.Min(1.0, (centre + radius) / denominator);
    }

    /// <summary>
    /// Expected fraction of source symbols a systematic MDS decoder cannot recover
    /// when every sent symbol is independently erased with probability
    /// <paramref name="loss"/>. For J erasures among the k + r sent symbols, the
    /// decoder still has k - (source erasures) source symbols; each surviving repair
    /// covers one more, leaving max(J - r, 0) source symbols uncovered. Returns
    /// E[max(J - r, 0)] / k.
    /// </summary>
    public static double ResidualLoss(double loss, int sources, int repairs)
    {
        if (sources <= 0 || loss <= 0) return 0;
        if (loss >= 1) return 1;
        int extra = Math.Max(repairs, 0);
        int sent = sources + extra;
        if (sent > MaxSlots) return 1;

        double logLoss = Math.Log(loss);
        double logKeep = Math.Log(1 - loss);
        double weightedTail = 0;
        for (int erased = extra + 1; erased <= sent; erased++)
        {
            double logCombination = LogFactorial[sent] - LogFactorial[erased] - LogFactorial[sent - erased];
            double logProbability = logCombination + erased * logLoss + (sent - erased) * logKeep;
            weightedTail += (erased - extra) * Math.Exp(logProbability);
        }
        return Math.Clamp(weightedTail / sources, 0.0, 1.0);
    }

    /// <summary>
    /// Smallest repair count between <paramref name="minRepairs"/> and
    /// <paramref name="maxRepairs"/> for which <see cref="ResidualLoss"/> does not
    /// exceed <paramref name="target"/>. Negative bounds collapse to zero; a minimum
    /// above the maximum collapses to the maximum.
    /// </summary>
    public static int RepairsFor(double loss, int sources, double target, int minRepairs, int maxRepairs)
    {
        int low = Math.Max(minRepairs, 0);
        int high = Math.Max(maxRepairs, 0);
        if (low > high) low = high;
        if (sources <= 0 || !(loss > 0)) return low;

        while (low < high)
        {
            int middle = low + (high - low) / 2;
            if (ResidualLoss(loss, sources, middle) <= target) high = middle;
            else low = middle + 1;
        }
        return low;
    }

    /// <summary>Express a loss fraction as integer parts per million, rounding half away from zero.</summary>
    public static int LossToPpm(double loss)
    {
        if (!(loss > 0)) return 0;
        if (loss >= 1) return PpmUnit;
        return (int)Math.Round(loss * PpmUnit, MidpointRounding.AwayFromZero);
    }

    /// <summary>Scale parts per million to the 16-bit declaration field, rounding half away from zero.</summary>
    public static ushort LossPpmToQ16(int lossPpm)
    {
        int ppm = Math.Clamp(lossPpm, 0, PpmUnit);
        double q16 = ppm * (double)Q16Max / PpmUnit;
        return (ushort)Math.Clamp((int)Math.Round(q16, MidpointRounding.AwayFromZero), 0, Q16Max);
    }

    /// <summary>Scale a 16-bit declaration value back to parts per million, rounding half away from zero.</summary>
    public static int LossQ16ToPpm(ushort lossQ16)
    {
        double ppm = lossQ16 * (double)PpmUnit / Q16Max;
        return (int)Math.Round(ppm, MidpointRounding.AwayFromZero);
    }
}

/// <summary>Amount of trust a clean inbound streak has earned: none, wider generations, or rest.</summary>
public enum FecCalmLevel
{
    None = 0,
    Wide = 1,
    Rest = 2,
}

/// <summary>
/// Clean-streak controller for the outer-FEC ask. A path that keeps delivering
/// symbols without loss earns one of two relaxations: Wide permits larger
/// generations (useful when traffic needs them), and Rest asks for the least
/// repairs and plain frames while traffic is thin.
///
/// Progress is counted in clean sent symbols and thresholds in run units. One unit
/// is ceil(4 / target) symbols: with the default 1e-3 budget that is 4000, roughly
/// the streak at which a path still losing at 1e-3 would have gone clean by chance
/// with probability e^-4 (~1.8%). A failed guess adds one whole unit to the affected
/// threshold, capped at sixteen units. A loss ends the current level immediately
/// and resets the streak. The first loss after a calm level also opens a short grace
/// window: rebuilt symbols seen before it closes cancel the debt for the wide
/// allowance, but a shortfall still open at the deadline adds a unit to wide as well.
/// Once a level has been held for six times its threshold, one unit is handed back
/// per look.
/// </summary>
public sealed class FecCalmController
{
    private const double UnitScale = 4.0;
    private const int MaxUnits = 16;
    private const int RelaxMultiples = 6;

    private readonly double _target;
    private readonly ulong _unit;
    private int _wideUnits = 1;
    private int _restUnits = 1;
    private ulong _clean;
    private FecCalmLevel _level;
    private bool _checking;
    private long _unrecovered;
    private TimeSpan _deadline;
    private ulong _got, _of, _rebuilt;

    public FecCalmController(double target = FecResidualMath.DefaultTarget)
    {
        if (!(target > 0) || !(target < 1))
            throw new ArgumentOutOfRangeException(nameof(target));
        _target = target;
        _unit = MakeUnit(target);
    }

    private static ulong MakeUnit(double target)
    {
        double run = Math.Ceiling(UnitScale / target);
        double limit = ulong.MaxValue / (ulong)MaxUnits;
        if (!(run <= limit)) return (ulong)limit;
        return Math.Max(1UL, (ulong)run);
    }

    public double Target => _target;
    public ulong BaseCount => _unit;
    public ulong WideThreshold => _unit * (ulong)_wideUnits;
    public ulong RestThreshold => _unit * (ulong)_restUnits;
    public ulong Clean => _clean;
    public FecCalmLevel Level => _level;
    public bool Judging => _checking;

    /// <summary>Time granted to repair a loss before a pending guess is judged wrong.</summary>
    public static TimeSpan Wait(TimeSpan flushInterval) => flushInterval * 3;

    /// <summary>
    /// Feed the session's cumulative (arrived, sent, rebuilt) counters and the current
    /// time. Returns the level the clean streak supports now; a loss always yields
    /// <see cref="FecCalmLevel.None"/>.
    /// </summary>
    public FecCalmLevel Look(TimeSpan now, ulong got, ulong of, ulong rebuilt, TimeSpan wait)
    {
        if (got < _got || of < _of || rebuilt < _rebuilt)
        {
            // Counters never decrease within a session. A decrease starts a new
            // session, so the first look reads its counters from zero.
            _got = _of = _rebuilt = 0;
            _checking = false;
        }

        ulong sent = of - _of;
        ulong arrived = got - _got;
        ulong rebuiltDelta = rebuilt - _rebuilt;
        long missing = (long)sent - (long)arrived;
        _got = got;
        _of = of;
        _rebuilt = rebuilt;

        if (missing > 0 && _level != FecCalmLevel.None && !_checking)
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
            _level = FecCalmLevel.None;
            return _level;
        }

        _clean = AddSaturated(_clean, sent);
        _level = Classify();
        if (_level != FecCalmLevel.None)
        {
            if (_restUnits > _wideUnits && LongEnough(RelaxMultiples * _restUnits)) _restUnits--;
            if (_wideUnits > 1 && LongEnough(RelaxMultiples * _wideUnits)) _wideUnits--;
        }
        return _level;
    }

    private FecCalmLevel Classify()
    {
        if (_clean >= _unit * (ulong)_restUnits) return FecCalmLevel.Rest;
        if (_clean >= _unit * (ulong)_wideUnits) return FecCalmLevel.Wide;
        return FecCalmLevel.None;
    }

    private bool LongEnough(int runUnits) => _clean / _unit >= (ulong)runUnits;

    private static ulong AddSaturated(ulong left, ulong right) =>
        right > ulong.MaxValue - left ? ulong.MaxValue : left + right;

    public void Reset()
    {
        _got = _of = _rebuilt = 0;
        _clean = 0;
        _wideUnits = _restUnits = 1;
        _level = FecCalmLevel.None;
        _checking = false;
        _unrecovered = 0;
        _deadline = default;
    }
}
