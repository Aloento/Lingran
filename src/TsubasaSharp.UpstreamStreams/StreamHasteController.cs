namespace TsubasaSharp.UpstreamStreams;

/// <summary>Congestion observations used when judging a completed short burst.</summary>
public readonly record struct StreamHasteView(
    int MaximumSegmentBytes,
    double SmoothedRoundTripMilliseconds,
    double BandwidthBytesPerSecond,
    double QueueDelayMilliseconds);

/// <summary>One completed short burst retained for loss comparison by later bursts.</summary>
public readonly record struct StreamHasteSample(
    double SpeedBytesPerSecond,
    double LostFraction,
    int Bytes);

/// <summary>
/// Portable HASTE learning of one path. The running flight is intentionally excluded: only
/// completed evidence and the held/retry state seed the next connection in the same session.
/// </summary>
public sealed record StreamHasteMemory(
    double LearnedRateBytesPerSecond,
    bool Held,
    int SuccessesBeforeRetry,
    int SuccessfulBursts,
    int FailedBursts,
    double RetryPaceBytesPerSecond,
    IReadOnlyList<StreamHasteSample> History);

/// <summary>
/// Remembers how fast short flights after a rest actually arrived. A burst too short to update
/// the delivery-rate estimator still reveals loss and queue growth. Successful bursts raise a
/// bounded exploratory pace (by five quarters), failed bursts are retried once before the pace
/// falls back to the measured rate, and a history of bursts distinguishes loss caused by speed
/// from loss already present on the path. All times and observations are supplied by the caller.
/// </summary>
public sealed class StreamHasteController
{
    public const long FirstBurstBytes = 256 * 1024;
    public const double IncreaseFactor = 1.25;
    public const double WholeArrivalFraction = 0.8;
    public const int MinimumPackets = 10;
    public const int BriefDivisor = 32;
    public const int MaximumBurstHistory = 16;
    public const double MaximumOwnLossFraction = 0.8;

    private readonly record struct BurstRecord(double SpeedBytesPerSecond, double LostFraction, int Bytes);

    private double _rate;
    private bool _held;
    private int _after;
    private int _well;
    private int _ill;
    private double _again;
    private readonly List<BurstRecord> _past = new();

    private bool _on;
    private bool _over;
    private bool _more;
    private double _pace;
    private long _at;
    private long _last;
    private int _n;
    private int _bytes;
    private int _trail;
    private int _behind;
    private int _told;
    private double _gone;
    private double _queueStart = -1;

    /// <summary>Learned pace that survived the last judged bursts, in bytes per second.</summary>
    public double LearnedRateBytesPerSecond => _rate;
    /// <summary>True while the current flight is still collecting sends and fates.</summary>
    public bool BurstActive => _on;
    /// <summary>True once no more sends belong to the current burst, while its last fates are awaited.</summary>
    public bool BurstComplete => _over;
    /// <summary>True when no current burst exists or its packet set has already ended.</summary>
    public bool CanBegin => !_on || _over;
    /// <summary>Pace assigned to the current burst, or the learned rate when no burst is being sent.</summary>
    public double CurrentPaceBytesPerSecond => _on ? _pace : _rate;
    /// <summary>True when repeated overrun has held exploratory bursts to the measured rate.</summary>
    public bool Held => _held;
    /// <summary>Successful held bursts required before trying a faster pace again.</summary>
    public int SuccessesBeforeRetry => _after;
    /// <summary>Successful held bursts counted toward the retry threshold.</summary>
    public int SuccessfulBursts => _well;
    /// <summary>Consecutive failed bursts observed while not yet held.</summary>
    public int FailedBursts => _ill;
    /// <summary>Pace to retry after a single burst failed without being held, or zero.</summary>
    public double RetryPaceBytesPerSecond => _again;
    /// <summary>Start time of the current burst in caller milliseconds.</summary>
    public long BurstStartedAtMilliseconds => _at;

    /// <summary>Starts a new short flight. <paramref name="regularRate"/> already includes lane yield.</summary>
    public void Begin(double regularRateBytesPerSecond, double firstRateBytesPerSecond, long nowMilliseconds)
    {
        double rate = Math.Max(0, regularRateBytesPerSecond);
        double first = Math.Max(0, firstRateBytesPerSecond);
        double learned = _rate;
        bool held = _held;
        int after = _after, well = _well, ill = _ill;
        double again = _again;
        _on = true;
        _over = false;
        _more = false;
        _at = nowMilliseconds;
        _last = nowMilliseconds;
        _n = _bytes = _trail = _behind = _told = 0;
        _gone = 0;
        _queueStart = -1;
        _after = after;
        _well = well;
        _ill = ill;
        _held = held;
        if (learned <= 0)
        {
            _pace = Math.Max(rate, first);
            _again = 0;
        }
        else if (again > 0)
        {
            _pace = again;
            _more = true;
            _again = again;
        }
        else if (!held)
        {
            _pace = Math.Max(rate, 2.0 * learned);
            _more = true;
        }
        else if (well >= after)
        {
            _pace = IncreaseFactor * learned;
            _more = true;
        }
        else
        {
            _pace = learned;
        }
    }

    /// <summary>Counts one packet of the active burst. Only member packets add to the burst's measured tail.</summary>
    public void OnSent(int wireBytes, bool carriesMember, long nowMilliseconds)
    {
        if (!_on || _over) return;
        if (wireBytes < 0) throw new ArgumentOutOfRangeException(nameof(wireBytes));
        _trail++;
        _behind += wireBytes;
        if (carriesMember)
        {
            _n += _trail;
            _bytes += _behind;
            _last = nowMilliseconds;
            _trail = 0;
            _behind = 0;
        }
    }

    /// <summary>Feeds newly determined packet fates and judges the burst when all its members are known.</summary>
    public void OnFates(int newlyFatedPackets, int newlyLostPackets, StreamHasteView view, long nowMilliseconds)
    {
        if (!_on || _told == _n || newlyFatedPackets <= 0) return;
        if (_queueStart < 0) _queueStart = Math.Max(0, view.QueueDelayMilliseconds);
        int determined = Math.Min(newlyFatedPackets, _n - _told);
        double lost = Math.Clamp(newlyLostPackets, 0, newlyFatedPackets) * ((double)determined / newlyFatedPackets);
        _told += determined;
        _gone += lost;
        Judge(view, nowMilliseconds);
    }

    /// <summary>Marks the end of the burst's packet set; once all were told the burst is judged.</summary>
    public void End(StreamHasteView view, long nowMilliseconds)
    {
        if (!_on || _over) return;
        _over = true;
        Judge(view, nowMilliseconds);
    }

    private void Judge(StreamHasteView view, long nowMilliseconds)
    {
        if (!_on || !_over || _told < _n) return;
        _on = false;
        double arrived = _bytes * ((double)_n - _gone) / Math.Max(_n, 1);
        if (arrived < MinimumPackets * Math.Max(1, view.MaximumSegmentBytes)) return;
        double elapsed = Math.Max(0, _last - _at);
        double charged = _bytes * 1000.0 / Math.Max(1, _pace);
        double took = Math.Max(elapsed, charged);
        if (took <= 0) return;
        double went = _bytes * 1000.0 / took;
        double lostShare = _gone / Math.Max(_n, 1);
        double own = OwnLoss(went, lostShare);
        _past.Add(new BurstRecord(went, lostShare, _bytes));
        if (_past.Count > MaximumBurstHistory) _past.RemoveAt(0);
        double grew = Math.Max(0, view.QueueDelayMilliseconds - Math.Max(0, _queueStart));
        if (grew < Math.Max(1.0, took / 4.0)) grew = 0;
        double survived = Math.Min(1.0, (1.0 - lostShare) / (1.0 - Math.Min(own, MaximumOwnLossFraction)));
        double through = survived * took / (took + grew);
        double came = went * through;
        bool whole = through >= WholeArrivalFraction;
        bool brief = took < view.SmoothedRoundTripMilliseconds / BriefDivisor;
        came = Math.Max(came, Math.Max(0, view.BandwidthBytesPerSecond));
        if (whole && went < WholeArrivalFraction * _pace) return;
        _ill++;
        if (whole) _ill = 0;
        if (!_held && whole)
        {
            _again = 0;
            if (!brief) _rate = came;
            else if (_rate <= 0) _rate = came / 2.0;
        }
        else if (!_held && _ill < 2)
        {
            _again = _pace;
        }
        else if (!_held)
        {
            _held = true;
            _after = 1;
            SetLearnedRate(came);
        }
        else if (_more && whole && came > _rate * (1.0 + IncreaseFactor) / 2.0)
        {
            _after = 1;
            SetLearnedRate(came);
        }
        else if (_more)
        {
            _after = Math.Min(64, 2 * _after);
            _well = 0;
            _ill = 0;
        }
        else if (_ill > 2 || (_ill > 1 && _well == 0))
        {
            SetLearnedRate(came);
        }
        else if (whole && !brief)
        {
            _well++;
        }
    }

    private void SetLearnedRate(double rateBytesPerSecond)
    {
        _rate = Math.Max(0, rateBytesPerSecond);
        _again = 0;
        _well = 0;
        _ill = 0;
    }

    private double OwnLoss(double speedBytesPerSecond, double share)
    {
        double slower = 1.0, faster = 1.0;
        foreach (BurstRecord past in _past)
        {
            if (past.SpeedBytesPerSecond * IncreaseFactor <= speedBytesPerSecond)
                slower = Math.Min(slower, past.LostFraction);
            else if (past.SpeedBytesPerSecond >= speedBytesPerSecond * IncreaseFactor && past.Bytes >= _bytes)
                faster = Math.Min(faster, past.LostFraction);
        }
        if (faster < 1.0 && share >= WholeArrivalFraction * faster) return share;
        if (slower < 1.0) return slower;
        return 0.0;
    }

    /// <summary>Largest loss share among recent bursts not much faster than the current pace.</summary>
    public double WorstLossFraction()
    {
        double worst = 0;
        double limit = _pace * 2.0;
        foreach (BurstRecord past in _past)
            if (past.SpeedBytesPerSecond <= limit) worst = Math.Max(worst, past.LostFraction);
        return worst;
    }

    /// <summary>Snapshots completed-learning state without interrupting the current flight.</summary>
    public StreamHasteMemory CaptureMemory()
    {
        StreamHasteSample[] history = new StreamHasteSample[_past.Count];
        for (int i = 0; i < history.Length; i++)
            history[i] = new StreamHasteSample(_past[i].SpeedBytesPerSecond, _past[i].LostFraction, _past[i].Bytes);
        return new StreamHasteMemory(_rate, _held, _after, _well, _ill, _again, history);
    }

    /// <summary>Restores completed-learning state on a new lane. Only sensible bounded values survive.</summary>
    public void RestoreMemory(StreamHasteMemory? memory)
    {
        ArgumentNullException.ThrowIfNull(memory);
        _rate = Sanitize(memory.LearnedRateBytesPerSecond);
        _held = memory.Held;
        _after = Math.Clamp(memory.SuccessesBeforeRetry, 1, 64);
        _well = Math.Clamp(memory.SuccessfulBursts, 0, 64);
        _ill = Math.Clamp(memory.FailedBursts, 0, int.MaxValue);
        _again = Sanitize(memory.RetryPaceBytesPerSecond);
        _past.Clear();
        if (memory.History is not null)
        {
            foreach (StreamHasteSample sample in memory.History)
            {
                if (!double.IsFinite(sample.SpeedBytesPerSecond) || !double.IsFinite(sample.LostFraction)) continue;
                _past.Add(new BurstRecord(
                    Math.Max(0, sample.SpeedBytesPerSecond),
                    Math.Clamp(sample.LostFraction, 0.0, 1.0),
                    Math.Max(0, sample.Bytes)));
            }
            if (_past.Count > MaximumBurstHistory) _past.RemoveRange(0, _past.Count - MaximumBurstHistory);
        }
    }

    private static double Sanitize(double rate) =>
        double.IsFinite(rate) && rate > 0 ? rate : 0.0;
}
