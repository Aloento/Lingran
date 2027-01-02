namespace Lingran.StreamCore;

/// <summary>Minimal pacing/feedback contract consumed by StreamSender and exercised directly by engine tests.</summary>
internal interface IRateController
{
    double PacingRateBps { get; }
    double SrttMs { get; }
    bool IsHighRateRegime { get; }
    /// <summary>True while the controller sees path congestion (queue drain, sustained RTT inflation, or a loss spike).
    /// Adaptive FEC uses this opt-in to avoid converting queue-overflow loss into permanent random-loss parity expansion.</summary>
    bool CongestionSignaled => false;
    RateControlState State { get; }
    void OnBandwidthSample(long nowUs, double bitsPerSecond);
    void OnDeliveryCounters(long nowUs, uint receivedPackets);
    /// <summary>Optional sender-side cumulative counter at the time a report is processed; controllers use it to
    /// reject delivery-rate samples inflated by report/thread bunching beyond what the sender actually transmitted.</summary>
    void OnSentCounters(long nowUs, long sentPackets) { }
    void OnRttSample(long nowUs, long rttUs);
    void AddLossSample(long nowUs, long sentPackets, long lostPackets, bool highRate);
    void OnRound(long nowUs);
    void OnApplicationLimited(long nowUs, bool applicationLimited);
}

internal static class RateControllerFactory
{
    public static IRateController Create(ProtocolConfig config) => config.RateControlMode switch
    {
        RateControlMode.Brutal => new BrutalRateController(config),
        RateControlMode.Bbr => new BbrRateController(config),
        _ => new FateRateController(config),
    };
}

/// <summary>
/// Clean-room fixed-bandwidth, loss-tolerant pacer in the spirit of Hysteria2's Brutal controller: the operator
/// specifies the sending rate and the session keeps pacing at exactly that rate regardless of loss feedback.
/// Feedback is still observed for statistics and RTT diagnostics, but it can never lower or raise the rate.
/// </summary>
internal sealed class BrutalRateController : IRateController
{
    private readonly double _rateBps;
    private long _minRttUs = long.MaxValue;
    private long _latestRttUs;
    private double _srttUs;
    private bool _hasRtt;
    private double _deliveredMaxBps;
    private long _lowSent, _lowLost, _highSent, _highLost;

    public BrutalRateController(ProtocolConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (!(config.BrutalRateMbps > 0)) throw new ArgumentOutOfRangeException(nameof(config.BrutalRateMbps));
        _rateBps = config.BrutalRateMbps * 1_000_000.0;
    }

    public double PacingRateBps => _rateBps;
    public double SrttMs => _srttUs / 1000.0;
    // Loss attribution is irrelevant to this controller, but keep the sender's sent-time bookkeeping cheap and stable.
    public bool IsHighRateRegime => false;
    public RateControlState State => RateControlState.Fixed;
    public double DeliveredRateMaxBps => _deliveredMaxBps;
    public double LossFactor => 1.0;
    public bool HasRtt => _hasRtt;
    public long LatestRttUs => _latestRttUs;
    public long MinRttUs => _minRttUs == long.MaxValue ? 0 : _minRttUs;
    public long RttAlarmCount { get; private set; }
    public long LowLossSent => _lowSent;
    public long LowLossLost => _lowLost;
    public long HighLossSent => _highSent;
    public long HighLossLost => _highLost;

    public void OnBandwidthSample(long nowUs, double bitsPerSecond)
    {
        if (bitsPerSecond > 0 && double.IsFinite(bitsPerSecond)) _deliveredMaxBps = bitsPerSecond;
    }

    public void OnDeliveryCounters(long nowUs, uint receivedPackets) { }

    public void OnRttSample(long nowUs, long rttUs)
    {
        if (rttUs < 0) return;
        _latestRttUs = rttUs;
        if (!_hasRtt) { _hasRtt = true; _minRttUs = rttUs; _srttUs = rttUs; }
        else { if (rttUs < _minRttUs) _minRttUs = rttUs; _srttUs = (_srttUs * 7.0 + rttUs) / 8.0; }
    }

    public void AddLossSample(long nowUs, long sentPackets, long lostPackets, bool highRate)
    {
        if (sentPackets <= 0) return;
        if (lostPackets < 0) lostPackets = 0;
        if (lostPackets > sentPackets) lostPackets = sentPackets;
        if (highRate) { _highSent += sentPackets; _highLost += lostPackets; }
        else { _lowSent += sentPackets; _lowLost += lostPackets; }
    }

    public void OnRound(long nowUs) { }
    public void OnApplicationLimited(long nowUs, bool applicationLimited) { }
}

/// <summary>
/// Delay/loss-signal aware max-delivery-rate controller (BBR-inspired, clean-room C#):
///  - Startup grows pacing geometrically, capped at a bounded overshoot over measured delivery, and exits on
///    a delivery plateau or a congestion signal;
///  - the delivered-rate estimate is a long max-filter, so a drain/probe episode cannot collapse the estimate;
///  - loss below the recent baseline is treated as random and compensated with a bounded 1/(1-loss) headroom,
///    while a loss spike above the slow baseline or smoothed RTT inflation is treated as a standing queue and
///    triggers a one-RTT drain;
///  - Cruise performs a short periodic Probe above the current delivered rate instead of permanently dwelling there.
/// No upstream protocol or BBR source code is used; the mechanism is implemented from public congestion-control ideas.
/// </summary>
internal sealed class BbrRateController : IRateController
{
    private static readonly bool DiagEnabled = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_BBR") == "1";
    private const int FilterCapacity = 1024;
    private const int HistoryCapacity = 512;
    private const long LossBucketUs = 100_000;

    private readonly ProtocolConfig _cfg;
    private readonly long _roundUs;
    private readonly long _filterUs;
    private readonly long _rttAlarmMinUs;
    private readonly double _floorBps;
    private readonly double _initialBps;
    private readonly double _startupGuardBps;
    private readonly bool _ignoreCongestedLossBaseline;
    private bool _lossBucketSawCongestion;
    private readonly double _baseScale;
    private readonly double[] _bwValues = new double[FilterCapacity];
    private readonly long[] _bwTimes = new long[FilterCapacity];
    private readonly long[] _historyTimes = new long[HistoryCapacity];
    private readonly uint[] _historyPackets = new uint[HistoryCapacity];
    private readonly long[] _historySent = new long[HistoryCapacity];
    private long _latestSentPackets;
    private int _historyHead;
    private int _historyCount;
    private long _lastFilterSampleUs = -1;
    private int _bwHead;
    private int _bwCount;
    private long _lastRoundUs = -1;
    private long _minRttUs = long.MaxValue;
    private long _minSrttUs = long.MaxValue;
    private long _latestRttUs;
    private double _srttUs;
    private bool _hasRtt;
    private long _lossBucketStartUs = -1;
    private long _lossBucketSent;
    private long _lossBucketLost;
    private bool _hasLossBaseline;
    private double _lossEwma;
    private double _lossBaseline;
    private int _drainRounds;
        private int _drainMaxRounds = 1;
    private int _probeRoundsLeft;
    private int _probeCooldownRoundsLeft;
    private int _congestionGraceRoundsLeft;
    private int _rttOnlyCongestionCount;
    private int _roundsSinceProbe;
    private long _nextStartupUpdateUs = -1;
    private double _startupBestBps;
    private int _startupStallUpdates;
    private long _lastApplicationLimitedUs = -1;

    public BbrRateController(ProtocolConfig config)
    {
        _cfg = config ?? throw new ArgumentNullException(nameof(config));
        _roundUs = config.RoundMs * 1000L;
        _filterUs = config.BbrBandwidthFilterMs * 1000L;
        _rttAlarmMinUs = (long)(config.BbrRttAlarmMinMs * 1000.0);
        _floorBps = config.FloorMbps * 1_000_000.0;
        _initialBps = Math.Max(config.InitialRateMbps * 1_000_000.0, _floorBps);
        _startupGuardBps = config.BbrStartupRateGuardMbps > 0
            ? Math.Max(Math.Min(config.BbrStartupRateGuardMbps, config.InitialRateMbps) * 1_000_000.0, _floorBps)
            : _initialBps;
        _ignoreCongestedLossBaseline = config.BbrIgnoreCongestedLossBaseline;
        _baseScale = 1.0 - config.BbrPacingMargin;
        PacingRateBps = _startupGuardBps;
        if (config.InitialRateMbps <= 0) throw new ArgumentOutOfRangeException(nameof(config.InitialRateMbps));
    }

    public RateControlState State { get; private set; } = RateControlState.Startup;
    public double PacingRateBps { get; private set; }
    public double DeliveredRateMaxBps { get; private set; }
    public double LossFactor { get; private set; } = 1.0;
    public double SrttMs => _srttUs / 1000.0;
    public bool IsHighRateRegime => State is RateControlState.Startup or RateControlState.Probe;
    public bool CongestionSignaled => State == RateControlState.Drain || IsRttInflated() || HasLossSpike();
    public string LastTransitionReason { get; private set; } = "init";
    public long Rounds { get; private set; }
    public long ProbeCount { get; private set; }
    public long RttAlarmCount { get; private set; }
    public long CongestionEvents { get; private set; }
    public double LossEwma => _lossEwma;
    public double LossBaseline => _lossBaseline;
    public bool HasLossBaseline => _hasLossBaseline;
    public long MinRttUs => _minRttUs == long.MaxValue ? 0 : _minRttUs;
    public long MinSrttUs => _minSrttUs == long.MaxValue ? 0 : _minSrttUs;
    public long LatestRttUs => _latestRttUs;
    public bool HasRtt => _hasRtt;
    public double StartupBestBps => _startupBestBps;
    public int DrainRoundsLeft => State == RateControlState.Drain ? Math.Max(0, _drainMaxRounds - _drainRounds) : 0;

    public void OnBandwidthSample(long nowUs, double bitsPerSecond) { }
    public void OnSentCounters(long nowUs, long sentPackets) => _latestSentPackets = sentPackets;

    public void OnApplicationLimited(long nowUs, bool applicationLimited)
    {
        if (!applicationLimited) return;
        _lastApplicationLimitedUs = nowUs;
        _historyHead = 0;
        _historyCount = 0;
        _lastFilterSampleUs = -1;
    }

    private bool IsApplicationLimited(long nowUs) =>
        _lastApplicationLimitedUs >= 0 && nowUs >= _lastApplicationLimitedUs && nowUs - _lastApplicationLimitedUs <= 2 * _roundUs;

    /// <summary>Estimates delivery rate over a smoothed time window (at least 200 ms, about 1.5-2 RTT) from the
    /// receiver's cumulative packet counter. A per-report delta is far too noisy: timer bunching and the sender's
    /// own pacing bursts produce instantaneous spikes well above the physical link, which would make Startup
    /// overshoot by multiples instead of the intended bounded fraction.</summary>
    public void OnDeliveryCounters(long nowUs, uint receivedPackets)
    {
        // Packets measured while draining were serialized before the reduction (often while a queue was full).
        // Feeding that backlog drain-rate into the max filter would overestimate the path and re-inflate pacing.
        if (State == RateControlState.Drain) return;
        if (IsApplicationLimited(nowUs)) return;
        if (_historyCount > 0)
        {
            uint lastPackets = _historyPackets[(_historyHead + _historyCount - 1) % HistoryCapacity];
            if (receivedPackets < lastPackets)
            {
                _historyHead = 0;
                _historyCount = 0;
            }
        }
        if (_historyCount == HistoryCapacity)
        {
            _historyHead = (_historyHead + 1) % HistoryCapacity;
            _historyCount--;
        }
        int tail = (_historyHead + _historyCount) % HistoryCapacity;
        _historyTimes[tail] = nowUs;
        _historyPackets[tail] = receivedPackets;
        _historySent[tail] = _latestSentPackets;
        _historyCount++;
        // Match the Fate delivery window: scale with RTT down to 50 ms so low-RTT Startup growth is visible within
        // one round instead of being averaged over 10+ RTTs of stale samples (which caused premature startup drains).
        long windowUs = Math.Clamp(_hasRtt ? (long)(_srttUs * 2.0) : 100_000L, 50_000L, 500_000L);
        uint chosenPackets = 0;
        long chosenTime = 0;
        int chosenIndex = -1;
        bool found = false;
        for (int i = 0; i < _historyCount; i++)
        {
            int idx = (_historyHead + i) % HistoryCapacity;
            if (nowUs - _historyTimes[idx] >= windowUs)
            {
                chosenTime = _historyTimes[idx];
                chosenPackets = _historyPackets[idx];
                chosenIndex = idx;
                found = true;
            }
        }
        if (!found)
        {
            int oldest = _historyHead;
            if (_historyCount >= 2 && nowUs - _historyTimes[oldest] >= 50_000)
            {
                chosenTime = _historyTimes[oldest];
                chosenPackets = _historyPackets[oldest];
                chosenIndex = oldest;
                found = true;
            }
        }
        if (!found) return;
        long dtUs = nowUs - chosenTime;
        if (dtUs < 50_000) return;
        long deltaPackets = (long)receivedPackets - chosenPackets;
        if (deltaPackets <= 0) return;
        double bps = deltaPackets * (double)_cfg.PacketWireBytes * 8.0 * 1_000_000.0 / dtUs;
        if (!(bps > 0) || !double.IsFinite(bps)) return;
        // Receiver cumulative counters are sampled when reports are processed; a blocked receive thread or bunched
        // report delivery can make one window look faster than the sender actually transmitted (seen as 111 Mbps
        // samples on a 100 Mbps path). Cap by the sender's own packet counter over the same window so a single
        // bunching spike cannot inflate the 2 s max filter and drive sustained queue-building overdrive.
        long sentDelta = chosenIndex >= 0 ? _latestSentPackets - _historySent[chosenIndex] : 0;
        if (sentDelta > 0)
        {
            double sentBps = sentDelta * (double)_cfg.PacketWireBytes * 8.0 * 1_000_000.0 / dtUs;
            if (bps > sentBps * 1.02) bps = sentBps * 1.02;
        }
        double sendCap = PacingRateBps * 1.05;
        if (bps > sendCap) bps = sendCap;
        ExpireBandwidth(nowUs);
        if (_lastFilterSampleUs >= 0 && nowUs - _lastFilterSampleUs < 50_000) return;
        _lastFilterSampleUs = nowUs;
        if (_bwCount == _bwValues.Length)
        {
            _bwValues[_bwHead] = bps;
            _bwTimes[_bwHead] = nowUs;
            _bwHead = (_bwHead + 1) % _bwValues.Length;
        }
        else
        {
            int bwTail = (_bwHead + _bwCount) % _bwValues.Length;
            _bwValues[bwTail] = bps;
            _bwTimes[bwTail] = nowUs;
            _bwCount++;
        }
        double max = 0;
        for (int i = 0; i < _bwCount; i++)
        {
            double value = _bwValues[(_bwHead + i) % _bwValues.Length];
            if (value > max) max = value;
        }
        DeliveredRateMaxBps = max;
    }

    private void ExpireBandwidth(long nowUs)
    {
        while (_bwCount > 0 && nowUs - _bwTimes[_bwHead] > _filterUs)
        {
            _bwHead = (_bwHead + 1) % _bwValues.Length;
            _bwCount--;
        }
        if (_bwCount == 0) DeliveredRateMaxBps = 0;
    }

    public void OnRttSample(long nowUs, long rttUs)
    {
        if (rttUs < 0) return;
        _latestRttUs = rttUs;
        if (!_hasRtt)
        {
            _hasRtt = true;
            _minRttUs = rttUs;
            _srttUs = rttUs;
        }
        else
        {
            if (rttUs < _minRttUs) _minRttUs = rttUs;
            _srttUs = (_srttUs * 7.0 + rttUs) / 8.0;
        }
        // Compare smoothed RTT against the best smoothed RTT seen so far. Raw per-sample minima capture the
        // one-in-many report that happened to fire immediately, while the mean includes a timer-tick of ACK delay;
        // using minimum smoothed RTT removes that constant report-timer bias from the queueing signal.
        if ((long)_srttUs < _minSrttUs) _minSrttUs = (long)_srttUs;
        if (IsRttInflated()) RttAlarmCount++;
    }

    public bool IsRttInflated()
    {
        if (!_hasRtt) return false;
        // Smoothed RTT is intentionally used here: report timers add up to a timer tick of ACK-delay jitter to
        // individual samples (about 15 ms on Windows), which must not be mistaken for a queued bottleneck.
        if (_minSrttUs == long.MaxValue) return false;
        // Bound the queueing-delay alarm to a fixed small delay instead of scaling it with propagation RTT. Scaling
        // by 25% of RTT made a shallow 1 MiB queue invisible until it was almost full at 120-200 ms RTT, so Startup
        // dropped packets before the first RTT alarm. SRTT smoothing (and the configurable minimum) still filter
        // report-timer jitter, while the alarm now trips at the same queue depth at every RTT.
        long threshold = _rttAlarmMinUs;
        return _srttUs > _minSrttUs + threshold;
    }

    public void AddLossSample(long nowUs, long sentPackets, long lostPackets, bool highRate)
    {
        if (sentPackets <= 0) return;
        if (lostPackets < 0) lostPackets = 0;
        if (lostPackets > sentPackets) lostPackets = sentPackets;
        if (State == RateControlState.Drain) return; // queue-drain losses are congestion, never random headroom
        if (_ignoreCongestedLossBaseline && (State == RateControlState.Startup || IsRttInflated() || HasLossSpike()))
            _lossBucketSawCongestion = true;
        if (_lossBucketStartUs < 0) _lossBucketStartUs = nowUs;
        else if (nowUs - _lossBucketStartUs >= LossBucketUs)
        {
            FinishLossBucket();
            _lossBucketStartUs = nowUs;
            _lossBucketSent = 0;
            _lossBucketLost = 0;
        }
        _lossBucketSent += sentPackets;
        _lossBucketLost += lostPackets;
    }

    private void FinishLossBucket()
    {
        // _lossBucketSent already includes lost packets (AddLossSample's sentPackets spans both outcomes).
        long total = _lossBucketSent;
        bool congested = _lossBucketSawCongestion;
        _lossBucketSawCongestion = false;
        if (total <= 0) return;
        // Startup overshoot and standing-queue episodes can drop a large fraction of a send bucket. Learning that
        // fraction as the random-loss baseline feeds it back as permanent 1/(1-loss) pacing headroom, which keeps
        // the queue full and causes repeated drain/probe cycles on capacity-limited links. Only clean-path buckets
        // (outside Startup/Drain and without RTT inflation or a loss spike) are eligible as baseline samples.
        if (_ignoreCongestedLossBaseline && congested) return;
        double instant = _lossBucketLost / (double)total;
        if (!_hasLossBaseline)
        {
            _hasLossBaseline = true;
            _lossEwma = instant;
            _lossBaseline = instant;
            return;
        }
        _lossEwma += 0.25 * (instant - _lossEwma);
        _lossBaseline += 0.02 * (instant - _lossBaseline);
    }

    private double CurrentLossFactor()
    {
        double loss = Math.Clamp(_lossEwma, 0.0, 0.95);
        double factor = Math.Min(1.0 / (1.0 - loss), _cfg.BbrMaxLossFactor);
        LossFactor = factor;
        return factor;
    }

    private double CruiseRate()
    {
        double delivered = DeliveredRateMaxBps;
        if (delivered <= 0) return Math.Max(_floorBps, PacingRateBps * 0.98);
        double factor = CurrentLossFactor();
        double gain = factor * _baseScale;
        return Math.Max(delivered * gain, _floorBps);
    }

    private bool CheckCongestion(long nowUs)
    {
        if (HasLossSpike())
        {
            _rttOnlyCongestionCount = 0;
            return true;
        }
        if (IsRttInflated())
        {
            if (_rttOnlyCongestionCount >= 2)
            {
                // Two consecutive drains did not bring SRTT back while delivery stayed healthy: accept the new
                // RTT level as the path baseline instead of letting stale min-SRTT comparisons trigger an endless
                // drain -> low-rate-feedback -> lower-delivered-rate spiral (seen at BbrPacingMargin 0.03).
                _minSrttUs = (long)_srttUs;
                _rttOnlyCongestionCount = 0;
                _congestionGraceRoundsLeft = 2;
                return false;
            }
            _rttOnlyCongestionCount++;
            return true;
        }
        _rttOnlyCongestionCount = 0;
        return false;
    }

    private bool HasLossSpike()
    {
        return _hasLossBaseline && _lossEwma > _lossBaseline + _cfg.BbrLossSpikeFraction;
    }

    private void EnterDrain(string reason)
    {
        State = RateControlState.Drain;
        LastTransitionReason = reason;
        CongestionEvents++;
        _drainRounds = 0;
        double rttUs = _hasRtt ? Math.Max(_srttUs, _roundUs) : _roundUs;
        _drainMaxRounds = Math.Clamp((int)Math.Ceiling(2.0 * rttUs / _roundUs), 1, Math.Max(1, _cfg.DrainMaxRounds));
        // Discard queue-induced loss above the slow random-loss baseline; random compensation resumes from baseline
        // after the drain, while queue loss cannot inflate the next cruise pacing rate.
        _lossEwma = _hasLossBaseline ? _lossBaseline : 0.0;
        _lossBucketStartUs = -1;
        _lossBucketSent = 0;
        _lossBucketLost = 0;
        _lossBucketSawCongestion = false;
        _probeRoundsLeft = 0;
        _probeCooldownRoundsLeft = 0;
        _roundsSinceProbe = 0;
        // A drain reduces pacing before the already-queued reports arrive. Keep a short grace window in Cruise
        // so the first post-drain RTT/loss samples (still describing packets sent at the old rate) cannot start a
        // self-sustaining drain loop and let the bandwidth filter refresh at the new rate.
        _congestionGraceRoundsLeft = 2;
        _nextStartupUpdateUs = -1;
        double delivered = DeliveredRateMaxBps;
        PacingRateBps = delivered > 0 ? Math.Max(delivered * _cfg.DrainGain, _floorBps) : Math.Max(PacingRateBps * 0.9, _floorBps);
        Diag("drain", 0);
    }

    public void OnRound(long nowUs)
    {
        if (_lastRoundUs < 0) { _lastRoundUs = nowUs; return; }
        if (nowUs - _lastRoundUs < _roundUs) return;
        _lastRoundUs += _roundUs;
        if (nowUs - _lastRoundUs > 10 * _roundUs) _lastRoundUs = nowUs;
        Rounds++;
        bool appLimited = IsApplicationLimited(nowUs);
        if (!appLimited) ExpireBandwidth(nowUs);
        if (appLimited && State != RateControlState.Drain)
        {
            LastTransitionReason = "app-limited";
            return;
        }
        switch (State)
        {
            case RateControlState.Startup:
            {
                if (CheckCongestion(nowUs)) { EnterDrain("drain-startup-congestion"); break; }
                if (DeliveredRateMaxBps <= 0) break;
                long intervalUs = Math.Max(_roundUs, _hasRtt ? (long)(_srttUs * 1.5) : _roundUs);
                intervalUs = Math.Max(intervalUs, 100_000L);
                // Wait for a delivery window plus half an RTT of feedback delay after each pacing change before
                // judging growth/stall. Otherwise the max filter still contains only pre-change samples and two
                // early 'stall' updates drain Startup back to the initial rate on both low- and high-RTT paths.
                long deliveryWindowUs = Math.Clamp(_hasRtt ? (long)(_srttUs * 2.0) : 100_000L, 50_000L, 500_000L);
                intervalUs = Math.Max(intervalUs, deliveryWindowUs + (_hasRtt ? (long)(_srttUs * 0.5) : 0) + 5_000L);
                if (_nextStartupUpdateUs < 0) _nextStartupUpdateUs = nowUs + intervalUs;
                if (nowUs < _nextStartupUpdateUs) break;
                _nextStartupUpdateUs = nowUs + intervalUs;
                double delivered = DeliveredRateMaxBps;
                bool deliveryGrowing = false;
                if (_startupBestBps <= 0)
                {
                    _startupBestBps = delivered;
                    _startupStallUpdates = 0;
                    deliveryGrowing = true;
                }
                else if (delivered > _startupBestBps * 1.10)
                {
                    _startupBestBps = delivered;
                    _startupStallUpdates = 0;
                    deliveryGrowing = true;
                }
                else
                {
                    _startupStallUpdates++;
                }
                double factor = CurrentLossFactor();
                // A guarded startup deliberately begins below the configured initial rate. Keep using the configured
                // overshoot cap while delivery supports the current pace so a lower guard rate cannot pin a capable
                // path into Startup's 1.05x plateau behavior (e.g. 75 Mbps stuck at 75 on a 100 Mbps path). RTT/loss
                // congestion above still drains first; at the configured target normal plateau rules resume.
                bool guardedClimb = _startupGuardBps < _initialBps && PacingRateBps < _initialBps;
                if (_startupStallUpdates >= 2 && !guardedClimb)
                {
                    EnterDrain("drain-startup-stall");
                    break;
                }
                double fromPrevious = PacingRateBps * _cfg.StartupGain;
                double fromDelivered = delivered * factor * 1.05;
                double next = Math.Max(fromPrevious, fromDelivered);
                // A startup overshoot is only productive while measured delivery is still growing, and its extra bytes
                // per interval grow with RTT. Repeating 1.25x for several 1.5-RTT intervals on a plateau queued
                // 0.25x link rate per interval and overflowed shallow bottleneck queues at 120-200 ms RTT, leaving
                // zero-loss queue drops for slow HARQ. On a plateau use the 1.05x probe cap; while growing, scale the
                // configured overshoot by min(1, 80ms/SRTT) so one interval's excess stays ~constant (~375 KB at
                // 100 Mbps) instead of growing linearly with RTT. Low-RTT paths keep the full configured cap.
                double overshoot = (_cfg.BbrStartupOvershootCapRatio - 1.0)
                    * Math.Min(1.0, 80_000.0 / Math.Max(_roundUs, _hasRtt ? _srttUs : _roundUs));
                double capRatio = deliveryGrowing ? 1.0 + overshoot : 1.05;
                if (guardedClimb && delivered * factor * _baseScale >= PacingRateBps * 0.95) capRatio = 1.0 + overshoot;
                double cap = delivered * factor * capRatio;
                if (cap > 0 && next > cap) next = cap;
                if (guardedClimb && next > _initialBps) next = _initialBps;
                PacingRateBps = Math.Max(next, _floorBps);
                break;
            }
            case RateControlState.Probe:
                // A one-round probe deliberately overdrives the link slightly. RTT inflation caused by that
                // probe is not a standing queue; only a loss spike cancels it early. The post-probe grace
                // window lets the RTT EWMA decay before Cruise evaluates congestion.
                if (HasLossSpike())
                {
                    _probeCooldownRoundsLeft = Math.Max(1, _cfg.ProbeIntervalRounds * 2);
                    EnterDrain("drain-probe-congestion");
                    break;
                }
                _probeRoundsLeft--;
                if (_probeRoundsLeft <= 0)
                {
                    State = RateControlState.Cruise;
                    LastTransitionReason = "cruise-probe-complete";
                    _roundsSinceProbe = 0;
                    _congestionGraceRoundsLeft = 2;
                    PacingRateBps = CruiseRate();
                }
                break;
            case RateControlState.Drain:
                _drainRounds++;
                double deliverNow = DeliveredRateMaxBps;
                PacingRateBps = deliverNow > 0 ? Math.Max(deliverNow * _cfg.DrainGain, _floorBps) : Math.Max(PacingRateBps * 0.9, _floorBps);
                if (_drainRounds >= 1 && (!IsRttInflated() || _drainRounds >= _drainMaxRounds))
                {
                    State = RateControlState.Cruise;
                    LastTransitionReason = "cruise-drain-complete";
                    _roundsSinceProbe = 0;
                    _lossEwma = _hasLossBaseline ? _lossBaseline : 0.0;
                    _lossBucketStartUs = -1;
                    _lossBucketSent = 0;
                    _lossBucketLost = 0;
                    PacingRateBps = CruiseRate();
                }
                break;
            default:
                if (_congestionGraceRoundsLeft > 0) _congestionGraceRoundsLeft--;
                else if (CheckCongestion(nowUs)) { EnterDrain("drain-cruise-congestion"); break; }
                if (_probeCooldownRoundsLeft > 0) _probeCooldownRoundsLeft--;
                _roundsSinceProbe++;
                if (_roundsSinceProbe >= _cfg.ProbeIntervalRounds && _probeCooldownRoundsLeft == 0 && DeliveredRateMaxBps > 0)
                {
                    State = RateControlState.Probe;
                    ProbeCount++;
                    LastTransitionReason = "probe";
                    _roundsSinceProbe = 0;
                    _probeRoundsLeft = 1;
                    double factor = CurrentLossFactor();
                    PacingRateBps = Math.Max(PacingRateBps * _cfg.ProbeGain, _floorBps);
                }
                else
                {
                    PacingRateBps = CruiseRate();
                }
                break;
        }
        Diag("round", nowUs);
    }

    private void Diag(string tag, long nowUs)
    {
        if (!DiagEnabled) return;
        double minSrttMs = _minSrttUs == long.MaxValue ? 0 : _minSrttUs / 1000.0;
        Console.Error.WriteLine(string.Format(System.Globalization.CultureInfo.InvariantCulture,
            "BBRDIAG {0} t={1} state={2} reason={3} paceMbps={4:F2} delivMaxMbps={5:F2} srttMs={6:F2} minSrttMs={7:F2} latestRttMs={8:F2} loss={9:F4} baseline={10:F4} rttInflated={11} appLimited={12} rounds={13} cong={14} probes={15} startupBestMbps={16:F2} startupStalls={17} sent={18}",
            tag, nowUs, State, LastTransitionReason, PacingRateBps / 1e6, DeliveredRateMaxBps / 1e6, _srttUs / 1000.0, minSrttMs,
            _latestRttUs / 1000.0, _lossEwma, _lossBaseline, IsRttInflated(), IsApplicationLimited(nowUs), Rounds,
            CongestionEvents, ProbeCount, _startupBestBps / 1e6, _startupStallUpdates, _latestSentPackets));
    }
}
