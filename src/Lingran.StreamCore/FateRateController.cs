namespace Lingran.StreamCore;

internal enum RateControlState
{
    Startup,
    Cruise,
    Probe,
    Drain,
    Fixed,
}

/// <summary>
/// Fate-aware rate controller. Delivered rate comes from receiver byte counters carried in unacknowledged reports.
/// Loss is attributed by the send-time regime: loss seen when sending at/below the cruise rate is treated as path
/// random loss and compensated by 1/(1-lowLoss); loss that rises with offered rate is treated as congestion and not
/// compensated. RTT inflation exits Startup and ends a Probe early. One short Probe refreshes the bandwidth filter.
/// </summary>
internal sealed class FateRateController : IRateController
{
    private readonly ProtocolConfig _cfg;
    private readonly long _roundUs;
    private readonly long _probeIntervalRounds;
    private readonly long _bandwidthFilterUs;
    private readonly long _fateWindowUs;
    private readonly long _lossBucketUs;
    private readonly double _minRateBps;
    private readonly double _floorBps;
    private readonly double _lossAlarmFraction;
    private readonly double _rttAlarmFraction;
    private readonly long _rttAlarmMinUs;
    private readonly double _maxLossFactor;
    private readonly long _minHighRatePackets;
    private readonly long _minLowRatePackets;
    private readonly double _startupExtremeLossFraction;
    private readonly double _drainGain;
    private readonly double _startupGain;
    private readonly double _startupSaturationRatio;
    private readonly double _startupOvershootCapRatio;
    private readonly int _drainMinRounds;
    private readonly int _drainMaxRounds;
    private long _startupHoldUntilUs;
    private long _startupPhaseStartUs;
    private double _startupFreshDeliveredMaxBps;
    private double _startupPreviousReferenceBps;
    private int _drainRounds;
    private int _pendingDrainMinRounds;
    private int _pendingDrainMaxRounds;
    private readonly double _probeGain;
    private readonly double _pacingScale;
    private readonly double _adaptiveZeroLossPacingScale;
    private readonly int _cooldownRounds;
    private readonly int _startupMaxRounds;
    private long _lastApplicationLimitedUs = -1;

    private readonly double[] _bwValues = new double[64];
    private readonly long[] _bwTimes = new long[64];
    private int _bwHead;
    private int _bwCount;

    private readonly long[] _bucketStartUs = new long[128];
    private readonly long[] _lowSent = new long[128];
    private readonly long[] _lowLost = new long[128];
    private readonly long[] _highSent = new long[128];
    private readonly long[] _highLost = new long[128];
    private int _bucketHead;
    private int _bucketCount;

    private long _lastRoundUs = -1;
    private int _stateRounds;
    private int _cruiseRoundsSinceProbe;
    private int _cooldownRoundsLeft;
    private int _probeCooldownRoundsLeft;
    private int _probeRoundsLeft;
    private int _rttCongestedRounds;
    private long _minRttUs = long.MaxValue;
    private long _latestRttUs;
    private double _srttUs;
    private bool _hasRtt;
    private long _minSrttUs = long.MaxValue;
    private long _lastSeenNowUs;
    private long _lastCongestionUs = long.MinValue / 2;
    private long _lossIgnoreUntilUs;
    private double _bestDeliveredBps;
    private const int HistoryCapacity = 512;
    private const double ColdStartBoostTargetBps = 100_000_000.0;
    private const long ColdStartBoostMaxRttUs = 150_000L;
    private const double ColdStartBoostMinDeliveryRatio = 0.90;
    private const double ColdStartBoostMaxLoss = 0.08;
    private bool _coldStartBoostUsed;
    private readonly long[] _historyTimes = new long[HistoryCapacity];
    private readonly uint[] _historyPackets = new uint[HistoryCapacity];
    private int _historyHead;
    private int _historyCount;
    private long _lastFilterSampleUs = -1;

    public FateRateController(ProtocolConfig config, bool fixedMode = false, double fixedRateBps = 0.0)
    {
        _cfg = config ?? throw new ArgumentNullException(nameof(config));
        _roundUs = config.RoundMs * 1000L;
        _probeIntervalRounds = config.ProbeIntervalRounds;
        _bandwidthFilterUs = config.BandwidthFilterMs * 1000L;
        _fateWindowUs = config.FateWindowMs * 1000L;
        _lossBucketUs = config.LossBucketMs * 1000L;
        _minRateBps = config.FloorMbps * 1_000_000.0;
        _floorBps = config.FloorMbps * 1_000_000.0;
        _lossAlarmFraction = config.LossAlarmFraction;
        _rttAlarmFraction = config.RttAlarmFraction;
        _rttAlarmMinUs = (long)(config.RttAlarmMinMs * 1000.0);
        _maxLossFactor = config.MaxLossFactor;
        _minHighRatePackets = config.MinHighRatePackets;
        _minLowRatePackets = config.MinLowRatePackets;
        _startupExtremeLossFraction = config.StartupExtremeLossFraction;
        _drainGain = config.DrainGain;
        _startupGain = config.StartupGain;
        _startupSaturationRatio = config.StartupSaturationRatio;
        _startupOvershootCapRatio = config.StartupOvershootCapRatio;
        _drainMinRounds = config.DrainMinRounds;
        _drainMaxRounds = config.DrainMaxRounds;
        _probeGain = config.ProbeGain;
        _pacingScale = 1.0 - config.PacingMargin;
        _adaptiveZeroLossPacingScale = 1.0 - config.AdaptiveZeroLossPacingMargin;
        _cooldownRounds = config.CongestionCooldownRounds;
        _startupMaxRounds = config.StartupMaxRounds;
        if (fixedMode)
        {
            if (!(fixedRateBps > 0)) throw new ArgumentOutOfRangeException(nameof(fixedRateBps));
            State = RateControlState.Fixed;
            PacingRateBps = fixedRateBps;
        }
        else
        {
            State = RateControlState.Startup;
            PacingRateBps = config.InitialRateMbps * 1_000_000.0;
        }
    }

    public RateControlState State { get; private set; }
    public double PacingRateBps { get; private set; }
    public double DeliveredRateMaxBps { get; private set; }
    public double LossFactor { get; private set; } = 1.0;
    public double LowLoss { get; private set; }
    public double HighLoss { get; private set; }
    public bool Congested { get; private set; }
    public long Rounds { get; private set; }
    public long ProbeCount { get; private set; }
    public long RttAlarmCount { get; private set; }
    public long MinRttUs => _minRttUs == long.MaxValue ? 0 : _minRttUs;
    public long LatestRttUs => _latestRttUs;
    public double SrttMs => _srttUs / 1000.0;
    public bool IsHighRateRegime => State == RateControlState.Startup || State == RateControlState.Probe;
    public int CooldownRoundsLeft => _cooldownRoundsLeft;
    public string LastTransitionReason { get; private set; } = "init";
    public int DrainRoundsLeft => State == RateControlState.Drain ? Math.Max(0, _pendingDrainMinRounds - _drainRounds) : 0;
    public double StartupFreshDeliveredMaxBps => _startupFreshDeliveredMaxBps;
    public bool HasRtt => _hasRtt;

    /// <summary>Per-report delta samples are intentionally ignored. Report-timer bunching and Startup bursts make
    /// them exceed the physical link by a large factor, which used to make Startup overshoot repeatedly. The
    /// authoritative delivery signal is the cumulative receiver counter consumed by <see cref="OnDeliveryCounters"/>.</summary>
    public void OnBandwidthSample(long nowUs, double bitsPerSecond) { }

    public void OnApplicationLimited(long nowUs, bool applicationLimited)
    {
        if (!applicationLimited)
        {
            // A batch that actually drained pacing tokens is positive evidence of bulk flow; do not keep
            // suppressing delivery samples for a full two-round grace period after an early idle gap.
            _lastApplicationLimitedUs = -1;
            return;
        }
        _lastApplicationLimitedUs = nowUs;
        _historyHead = 0;
        _historyCount = 0;
        _lastFilterSampleUs = -1;
    }

    private bool IsApplicationLimited(long nowUs) =>
        _lastApplicationLimitedUs >= 0 && nowUs >= _lastApplicationLimitedUs && nowUs - _lastApplicationLimitedUs <= 2 * _roundUs;

    private long DeliveryWindowUs() =>
        Math.Clamp(_hasRtt ? (long)(_srttUs * 2.0) : 100_000L, 50_000L, 500_000L);

    private long StartupFreshnessUs() =>
        DeliveryWindowUs() + (_hasRtt ? (long)(_srttUs * 0.5) : 0);

    public void OnDeliveryCounters(long nowUs, uint receivedPackets)
    {
        _lastSeenNowUs = nowUs;
        if (IsApplicationLimited(nowUs)) return;
        // Samples taken while draining describe the pre-drain queue, not sustainable path capacity.
        if (State == RateControlState.Drain) return;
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
        _historyCount++;
        // Scale the delivery window with path RTT. A fixed 200 ms floor is ten RTTs on a 20 ms path and makes a
        // Startup step (held for about one RTT) invisible until after the next round, so the controller mistakes the
        // delayed sample for a delivery plateau and drains back to the initial rate. Keep >=50 ms of samples so the
        // estimate still spans several 5 ms reports, and leave the 120 ms+ RTT window unchanged.
        long windowUs = DeliveryWindowUs();
        uint chosenPackets = 0;
        long chosenTime = 0;
        bool found = false;
        for (int i = 0; i < _historyCount; i++)
        {
            int idx = (_historyHead + i) % HistoryCapacity;
            if (nowUs - _historyTimes[idx] >= windowUs)
            {
                chosenTime = _historyTimes[idx];
                chosenPackets = _historyPackets[idx];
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
        if (bps > _bestDeliveredBps) _bestDeliveredBps = bps;
        if (State == RateControlState.Startup && _hasRtt)
        {
            // The delivery sample spans the full window plus half an RTT of receiver-to-sender feedback delay.
            // Waiting only one RTT let a sample taken after a pacing increase still average pre-increase send bursts,
            // so Startup read its own stale rate as a plateau and drained back toward the initial rate.
            long freshnessUs = StartupFreshnessUs();
            if (nowUs >= _startupPhaseStartUs + freshnessUs && bps > _startupFreshDeliveredMaxBps)
                _startupFreshDeliveredMaxBps = bps;
        }
    }

    private void ExpireBandwidth(long nowUs)
    {
        while (_bwCount > 0 && nowUs - _bwTimes[_bwHead] > _bandwidthFilterUs)
        {
            _bwHead = (_bwHead + 1) % _bwValues.Length;
            _bwCount--;
        }
        if (_bwCount == 0) DeliveredRateMaxBps = 0;
    }

    public void OnRttSample(long nowUs, long rttUs)
    {
        _lastSeenNowUs = nowUs;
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
        if ((long)_srttUs < _minSrttUs) _minSrttUs = (long)_srttUs;
        if (IsRttInflated())
        {
            RttAlarmCount++;
            if (IsApplicationLimited(nowUs)) return;
            if (State == RateControlState.Startup)
            {
                LastTransitionReason = "drain-startup-rtt";
                EnterDrain(_drainMinRounds, _drainMaxRounds);
            }
            else if (State == RateControlState.Probe)
            {
                _probeCooldownRoundsLeft = Math.Max(_probeCooldownRoundsLeft, 4);
                LastTransitionReason = "drain-probe-rtt";
                EnterDrain(1, 4);
            }
        }
    }

    public bool IsRttInflated()
    {
        if (!_hasRtt || _minSrttUs == long.MaxValue) return false;
        // Compare smoothed RTT against the best smoothed RTT: the raw latest sample carries a report-timer tick of
        // noise (~15 ms on Windows) and raw minima make the baseline itself noisy.
        long threshold = Math.Max(_rttAlarmMinUs, (long)(_minSrttUs * _rttAlarmFraction));
        return _srttUs > _minSrttUs + threshold;
    }

    public void AddLossSample(long nowUs, long sentPackets, long lostPackets, bool highRate)
    {
        if (sentPackets <= 0) return;
        if (lostPackets < 0) lostPackets = 0;
        if (lostPackets > sentPackets) lostPackets = sentPackets;
        _lastSeenNowUs = nowUs;
        // Queue-drain losses and the in-flight reports describing packets sent just before the drain are
        // congestion, never random-loss headroom. Counting them here used to inflate LossFactor and recreate the
        // overflow that triggered the drain.
        if (State == RateControlState.Drain || nowUs < _lossIgnoreUntilUs) return;
        ExpireBuckets(nowUs);
        int tail;
        if (_bucketCount > 0)
        {
            tail = (_bucketHead + _bucketCount - 1) % _bucketStartUs.Length;
            if (nowUs - _bucketStartUs[tail] >= _lossBucketUs)
            {
                if (_bucketCount == _bucketStartUs.Length)
                {
                    _bucketStartUs[_bucketHead] = nowUs;
                    _lowSent[_bucketHead] = 0; _lowLost[_bucketHead] = 0; _highSent[_bucketHead] = 0; _highLost[_bucketHead] = 0;
                    _bucketHead = (_bucketHead + 1) % _bucketStartUs.Length;
                    tail = (_bucketHead + _bucketCount - 1) % _bucketStartUs.Length;
                }
                else
                {
                    tail = (_bucketHead + _bucketCount) % _bucketStartUs.Length;
                    _bucketStartUs[tail] = nowUs;
                    _lowSent[tail] = 0; _lowLost[tail] = 0; _highSent[tail] = 0; _highLost[tail] = 0;
                    _bucketCount++;
                }
            }
        }
        else
        {
            tail = _bucketHead;
            _bucketStartUs[tail] = nowUs;
            _lowSent[tail] = 0; _lowLost[tail] = 0; _highSent[tail] = 0; _highLost[tail] = 0;
            _bucketCount = 1;
        }
        if (highRate)
        {
            _highSent[tail] += sentPackets;
            _highLost[tail] += lostPackets;
        }
        else
        {
            _lowSent[tail] += sentPackets;
            _lowLost[tail] += lostPackets;
        }
        RecomputeFate();
    }

    private void ExpireBuckets(long nowUs)
    {
        while (_bucketCount > 0 && nowUs - _bucketStartUs[_bucketHead] > _fateWindowUs)
        {
            _bucketHead = (_bucketHead + 1) % _bucketStartUs.Length;
            _bucketCount--;
        }
    }

    private void RecomputeFate()
    {
        long lowSent = 0, lowLost = 0, highSent = 0, highLost = 0;
        for (int i = 0; i < _bucketCount; i++)
        {
            int idx = (_bucketHead + i) % _bucketStartUs.Length;
            lowSent += _lowSent[idx];
            lowLost += _lowLost[idx];
            highSent += _highSent[idx];
            highLost += _highLost[idx];
        }
        LowLoss = lowSent > 0 ? (double)lowLost / lowSent : 0.0;
        HighLoss = highSent > 0 ? (double)highLost / highSent : 0.0;
        bool normalAlarm = lowSent >= _minLowRatePackets && highSent >= _minHighRatePackets && HighLoss > LowLoss + Math.Max(_lossAlarmFraction, LowLoss / 2.0);
        bool startupExtreme = State == RateControlState.Startup && lowSent < _minLowRatePackets && highSent >= 100 && HighLoss > _startupExtremeLossFraction && IsRttInflated();
        // High loss at a low offered rate is only treated as queue overflow when RTT also shows a standing queue.
        // A steady 15-25% random-loss path with unchanged RTT must stay in the compensated random-loss regime;
        // otherwise the controller labels every round congested and the cooldown ramp-down collapses the rate.
        bool lossCeiling = lowSent >= _minLowRatePackets && LowLoss > _startupExtremeLossFraction && IsRttInflated();
        Congested = normalAlarm || startupExtreme || lossCeiling;
        // Random loss must be compensated on every send-time bucket, not only on packets sent in Cruise. Startup
        // and Probe bursts are attributed to the high-rate bucket, so using LowLoss alone left LossFactor at 1.0
        // exactly while the controller was growing or probing. On a 5-20% random-loss path the delivered counter
        // then reads only (1-loss) of the offered rate: Startup compared that raw value against PacingRateBps *
        // saturation and declared saturation at any rate (draining back toward the initial rate), while Cruise
        // probes could not hold their gain. Only random loss is compensated: a congested regime or RTT inflation
        // keeps LossFactor at 1.0.
        long totalSent = lowSent + highSent;
        long totalLost = lowLost + highLost;
        double randomLoss = totalSent > 0 ? (double)totalLost / totalSent : 0.0;
        bool compensateRandomLoss = !Congested && !IsRttInflated() && totalSent >= _minHighRatePackets && randomLoss > 0 && randomLoss < 1.0;
        LossFactor = compensateRandomLoss ? Math.Min(1.0 / (1.0 - randomLoss), _maxLossFactor) : 1.0;
    }

    public void OnRound(long nowUs)
    {
        if (State == RateControlState.Fixed) return;
        if (_lastRoundUs < 0)
        {
            _lastRoundUs = nowUs;
            return;
        }
        if (nowUs - _lastRoundUs < _roundUs) return;
        _lastSeenNowUs = nowUs;
        _lastRoundUs += _roundUs;
        if (nowUs - _lastRoundUs > 10 * _roundUs) _lastRoundUs = nowUs;
        Rounds++;
        bool appLimited = IsApplicationLimited(nowUs);
        ExpireBuckets(nowUs);
        if (!appLimited && State != RateControlState.Drain) ExpireBandwidth(nowUs);
        if (_bestDeliveredBps > 0) _bestDeliveredBps = Math.Max(DeliveredRateMaxBps, _bestDeliveredBps * 0.995);
        RecomputeFate();
        if (appLimited)
        {
            LastTransitionReason = "app-limited";
            return;
        }
        if (_cooldownRoundsLeft > 0) _cooldownRoundsLeft--;
        if (_probeCooldownRoundsLeft > 0) _probeCooldownRoundsLeft--;
        switch (State)
        {
            case RateControlState.Startup:
                if (Congested)
                {
                    LastTransitionReason = "drain-congested";
                    EnterDrain(_drainMinRounds, _drainMaxRounds);
                    break;
                }
                if (nowUs < _startupHoldUntilUs) break;
                // Never compound blind growth before the first RTT/feedback round-trip. At 120-200 ms RTT the
                // old 50 ms holds multiplied 100 -> 150 -> 225 -> 337 Mbps before any report arrived.
                if (!_hasRtt || _srttUs <= 0 || _startupFreshDeliveredMaxBps <= 0) break;
                double startupReference = _startupFreshDeliveredMaxBps > 0 ? _startupFreshDeliveredMaxBps : DeliveredRateMaxBps;
                // Delivered counters count received wire packets, so on a random-loss path they read only
                // offered * (1 - loss). Compensate only the saturation comparison with the bounded LossFactor
                // (non-congested, RTT not inflated); growth and its overshoot cap stay anchored to raw delivery so a
                // lossy high-RTT Startup cannot compound a larger pacing raise.
                double startupSaturationReference = startupReference * (LossFactor > 1.0 ? LossFactor : 1.0);
                if (startupSaturationReference > 0 && PacingRateBps > 0 && startupSaturationReference < PacingRateBps * _startupSaturationRatio)
                {
                    LastTransitionReason = "drain-saturation";
                    EnterDrain(_drainMinRounds, _drainMaxRounds);
                    break;
                }
                // A moderate-RTT (up to the gate), low-to-moderate random-loss path that delivered the initial
                // probe at close to its pacing after loss compensation can try the bounded 100 Mbps cold-start
                // target once. Above-gate RTT paths, high-loss paths (above ColdStartBoostMaxLoss, including
                // 20% loss), and links already showing RTT inflation keep the conservative 50 Mbps Startup and
                // its bounded growth; later post-boost delivery/RTT guards still decide Cruise versus Drain.
                bool coldStartPathHealthy = !IsRttInflated()
                    && _srttUs > 0 && _srttUs <= ColdStartBoostMaxRttUs
                    && _latestRttUs > 0 && _latestRttUs <= ColdStartBoostMaxRttUs;
                if (!_coldStartBoostUsed
                    && coldStartPathHealthy
                    && startupSaturationReference >= PacingRateBps * ColdStartBoostMinDeliveryRatio
                    && HighLoss <= ColdStartBoostMaxLoss
                    && PacingRateBps < ColdStartBoostTargetBps)
                {
                    _coldStartBoostUsed = true;
                    _startupPreviousReferenceBps = startupSaturationReference;
                    PacingRateBps = ColdStartBoostTargetBps;
                    _startupPhaseStartUs = nowUs;
                    _startupFreshDeliveredMaxBps = 0;
                    _startupHoldUntilUs = nowUs + Math.Max(_roundUs, (long)(_srttUs * 1.10) + 10_000);
                    LastTransitionReason = "startup-cold-boost";
                    break;
                }
                if (_coldStartBoostUsed && PacingRateBps >= ColdStartBoostTargetBps)
                {
                    // A delay spike after the boost, or a fresh delivery that fails to fill the boosted rate,
                    // must not hand over to Cruise and must never take the normal 1.5x Startup growth to 150 Mbps.
                    if (coldStartPathHealthy && startupSaturationReference >= PacingRateBps * _startupSaturationRatio)
                    {
                        State = RateControlState.Cruise;
                        LastTransitionReason = "cruise-cold-boost";
                        _stateRounds = 0;
                        _cruiseRoundsSinceProbe = 0;
                        _rttCongestedRounds = 0;
                        PacingRateBps = CruiseRateBps();
                    }
                    else
                    {
                        LastTransitionReason = "drain-startup-boost-rtt";
                        EnterDrain(_drainMinRounds, _drainMaxRounds);
                    }
                    break;
                }
                // On a high-RTT path the fresh-delivery interval is hundreds of ms. Letting Startup jump from
                // 75 to 150 Mbps and hold that rate for a full fresh window built >1.5 MiB of excess queue in a
                // shallow 1 MiB bottleneck, causing queue loss, inflated adaptive parity and head-of-line stalls.
                // Bound each step to the loss-adjusted delivery estimate plus a small byte budget per fresh
                // window, and end Startup on the first reference plateau instead of dwelling at overshoot.
                if (_startupPreviousReferenceBps > 0
                    && startupReference <= _startupPreviousReferenceBps * 1.05
                    && PacingRateBps > startupReference * 1.05)
                {
                    LastTransitionReason = "drain-startup-plateau";
                    EnterDrain(_drainMinRounds, _drainMaxRounds);
                    break;
                }
                _startupPreviousReferenceBps = startupReference;
                _stateRounds++;
                double fromPrevious = PacingRateBps * _startupGain;
                double fromDelivered = startupReference > 0 ? startupReference * 1.2 : 0.0;
                double next = Math.Max(fromPrevious, fromDelivered);
                if (startupReference > 0) next = Math.Min(next, startupReference * _startupOvershootCapRatio);
                double startupLoss = !IsRttInflated() && HighLoss > 0 && HighLoss < 0.5 ? HighLoss : 0.0;
                double lossAdjustedReference = startupReference / (1.0 - startupLoss);
                double pacingBudgetBps = 512.0 * 1024.0 * 8.0 * 1_000_000.0 / Math.Max(1L, StartupFreshnessUs());
                next = Math.Min(next, lossAdjustedReference + pacingBudgetBps);
                PacingRateBps = Math.Max(next, _cfg.InitialRateMbps * 1_000_000.0);
                long holdDurationUs = Math.Max(_roundUs, (long)(_srttUs * 1.10) + 10_000);
                _startupHoldUntilUs = nowUs + holdDurationUs;
                _startupPhaseStartUs = nowUs;
                _startupFreshDeliveredMaxBps = 0;
                if (_stateRounds >= _startupMaxRounds)
                {
                    LastTransitionReason = "drain-startup-max-rounds";
                    EnterDrain(_drainMinRounds, _drainMaxRounds);
                }
                break;
            case RateControlState.Probe:
                if (Congested || IsRttInflated())
                {
                    LastTransitionReason = "drain-probe-congestion";
                    EnterDrain(1, 4);
                    _probeRoundsLeft = 0;
                }
                else
                {
                    _probeRoundsLeft--;
                    if (_probeRoundsLeft <= 0)
                    {
                        State = RateControlState.Cruise;
                        LastTransitionReason = "cruise-probe-complete";
                        _stateRounds = 0;
                        _cruiseRoundsSinceProbe = 0;
                        _rttCongestedRounds = 0;
                        ApplyCruiseWithDeadband();
                    }
                    // Otherwise keep the probe pacing until at least one RTT plus report delay has elapsed so
                    // the delivery filter can observe whether the extra rate found spare capacity.
                }
                break;
            case RateControlState.Drain:
                _drainRounds++;
                bool rttOk = !IsRttInflated();
                if (_drainRounds >= _pendingDrainMinRounds && (rttOk || _drainRounds >= _pendingDrainMaxRounds))
                {
                    State = RateControlState.Cruise;
                    LastTransitionReason = "cruise-drain-complete";
                    _stateRounds = 0;
                    _cruiseRoundsSinceProbe = 0;
                    PacingRateBps = CruiseRateBps();
                    _lossIgnoreUntilUs = nowUs + Math.Max(50_000L, _hasRtt ? (long)_srttUs : 0);
                    if (Congested) _cooldownRoundsLeft = Math.Max(_cooldownRoundsLeft, _cooldownRounds);
                }
                else
                {
                    PacingRateBps = DrainRateBps();
                }
                break;
            default:
                double currentBps = DeliveredRateMaxBps > 0 ? DeliveredRateMaxBps : PacingRateBps;
                if (_bestDeliveredBps > currentBps * 2.0 && _cooldownRoundsLeft == 0 && nowUs - _lastCongestionUs > _fateWindowUs)
                {
                    // The delivery filter collapsed far below a recently observed rate. Re-enter the bounded
                    // Startup probe to recover in ~log(ratio) round trips instead of waiting for +10% probes.
                    State = RateControlState.Startup;
                    LastTransitionReason = "startup-recovery";
                    _stateRounds = 0;
                    _startupHoldUntilUs = 0;
                    _startupPhaseStartUs = nowUs;
                    _startupFreshDeliveredMaxBps = 0;
                    _startupPreviousReferenceBps = 0;
                    _cruiseRoundsSinceProbe = 0;
                    PacingRateBps = Math.Max(PacingRateBps * _startupGain, currentBps * _startupGain);
                    break;
                }
                if (Congested && _cooldownRoundsLeft == 0) _cooldownRoundsLeft = _cooldownRounds;
                // RTT inflation in steady Cruise is a standing-queue signal even when rate-dependent loss does
                // not fire. Require three consecutive rounds so report-timer jitter and a single late ACK cannot
                // start a drain; the episode ends after the bounded cooldown instead of resetting every round.
                if (IsRttInflated()) _rttCongestedRounds++; else _rttCongestedRounds = 0;
                if (_cooldownRoundsLeft == 0 && _rttCongestedRounds >= 3)
                {
                    _cooldownRoundsLeft = _cooldownRounds;
                    _rttCongestedRounds = 0;
                    _lastCongestionUs = nowUs;
                }
                if (_cooldownRoundsLeft > 0)
                {
                    double cooldownBase = DeliveredRateMaxBps > 0
                        ? DeliveredRateMaxBps * LossFactor * _pacingScale
                        : PacingRateBps;
                    PacingRateBps = Math.Max(cooldownBase * 0.97, _floorBps);
                }
                else if (++_cruiseRoundsSinceProbe >= _probeIntervalRounds && _probeCooldownRoundsLeft == 0 && DeliveredRateMaxBps > 0)
                {
                    State = RateControlState.Probe;
                    _stateRounds = 0;
                    _cruiseRoundsSinceProbe = 0;
                    ProbeCount++;
                    double probeBase = Math.Max(PacingRateBps, DeliveredRateMaxBps * LossFactor);
                    PacingRateBps = Math.Max(probeBase * _probeGain, _floorBps);
                    int probeRounds = _hasRtt && _srttUs > 0
                        ? (int)Math.Ceiling((_srttUs + 60_000.0) / _roundUs)
                        : 1;
                    _probeRoundsLeft = Math.Clamp(probeRounds, 1, 8);
                }
                else
                {
                    ApplyCruiseWithDeadband();
                }
                break;
        }
    }

    private void EnterDrain(int minRounds, int maxRounds)
    {
        State = RateControlState.Drain;
        _lastCongestionUs = _lastSeenNowUs;
        _lossIgnoreUntilUs = _lastSeenNowUs + Math.Max(100_000L, _hasRtt ? (long)(_srttUs * 2.0) : 0);
        _bucketHead = 0;
        _bucketCount = 0;
        LowLoss = 0;
        HighLoss = 0;
        LossFactor = 1.0;
        Congested = false;
        _historyHead = 0;
        _historyCount = 0;
        _lastFilterSampleUs = -1;
        _stateRounds = 0;
        _drainRounds = 0;
        _pendingDrainMinRounds = minRounds;
        _pendingDrainMaxRounds = maxRounds;
        _startupHoldUntilUs = 0;
        _startupPreviousReferenceBps = 0;
        _rttCongestedRounds = 0;
        PacingRateBps = DeliveredRateMaxBps > 0
            ? DrainRateBps()
            : Math.Max(PacingRateBps * _drainGain, _floorBps);
    }

    private double CruiseRateBps()
    {
        if (DeliveredRateMaxBps <= 0) return Math.Max(PacingRateBps * 0.98, _minRateBps);
        double scale = _pacingScale;
        if (_cfg.AdaptiveParity && !Congested && LowLoss < _cfg.AdaptiveZeroLossBelow) scale = _adaptiveZeroLossPacingScale;
        double rate = DeliveredRateMaxBps * LossFactor * scale;
        return Math.Max(rate, _floorBps);
    }

    private void ApplyCruiseWithDeadband()
    {
        double target = CruiseRateBps();
        // CruiseRateBps applies the safety margin, so re-applying it every round against a delivery estimate
        // that itself equals offered*(1-loss) compounds 1.2% decay per 50 ms. That turned each 10% probe into
        // mere maintenance and left startup-drained flows stuck near their post-drain rate at high loss/RTT.
        // Hold inside a 5% band, only raise when the loss-compensated target rises, and fall when delivery drops.
        if (target >= PacingRateBps * 0.95)
        {
            if (target > PacingRateBps) PacingRateBps = target;
        }
        else
        {
            PacingRateBps = target;
        }
    }

    private double DrainRateBps()
    {
        // Before the first delivery estimate exists, apply the drain discount once when entering Drain and then
        // hold that rate. Re-applying it every round compounded 0.8^N down to the floor during a long RTT stall,
        // so a flow that briefly overshot a low-capacity link took seconds to climb back through Cruise probes.
        // If the filter already has an estimate, DrainRateBps returns the same fixed estimate-based target each
        // round (it does not compound), so holding is consistent with the estimated-drain path.
        if (DeliveredRateMaxBps <= 0) return Math.Max(PacingRateBps, _floorBps);
        return Math.Max(DeliveredRateMaxBps * _drainGain, _floorBps);
    }
}

/// <summary>Attributes prefix loss deltas from cumulative receiver reports to the send-time rate regime.</summary>
internal sealed class LossAttribution
{
    private struct Segment
    {
        public long StartSeq;
        public long EndSeqExclusive;
        public bool HighRate;
    }

    private readonly List<Segment> _segments = new(64);
    private long _lastLargestSeq;
    private long _lastRecvPackets;
    private bool _haveBaseline;

    public long AttributedSent { get; private set; }
    public long AttributedLost { get; private set; }

    public void OnPacketSent(uint seq, bool highRate)
    {
        long s = seq;
        if (_segments.Count == 0)
        {
            _segments.Add(new Segment { StartSeq = s, EndSeqExclusive = long.MaxValue, HighRate = highRate });
            return;
        }
        Segment last = _segments[^1];
        if (last.HighRate == highRate)
        {
            last.EndSeqExclusive = long.MaxValue;
            _segments[^1] = last;
            return;
        }
        last.EndSeqExclusive = s;
        _segments[^1] = last;
        _segments.Add(new Segment { StartSeq = s, EndSeqExclusive = long.MaxValue, HighRate = highRate });
    }

    public void OnReport(long nowUs, uint largestSeq, uint recvPackets, IRateController controller)
    {
        long newL = largestSeq;
        if (newL <= 0) return;
        if (!_haveBaseline)
        {
            _haveBaseline = true;
            _lastLargestSeq = newL;
            _lastRecvPackets = recvPackets;
            return;
        }
        if (newL <= _lastLargestSeq) return;
        if (recvPackets < _lastRecvPackets) return;
        long prevL = _lastLargestSeq;
        long deltaL = newL - prevL;
        long deltaRecv = recvPackets - _lastRecvPackets;
        long totalLost = deltaL - deltaRecv;
        if (totalLost < 0) totalLost = 0;
        if (totalLost > deltaL) totalLost = deltaL;
        long rangeStart = prevL + 1;
        long rangeEndExclusive = newL + 1;
        long lostRemaining = totalLost;
        long sentRemaining = deltaL;
        for (int i = 0; i < _segments.Count; )
        {
            Segment seg = _segments[i];
            long overlapStart = Math.Max(seg.StartSeq, rangeStart);
            long overlapEnd = Math.Min(seg.EndSeqExclusive, rangeEndExclusive);
            if (overlapEnd > overlapStart)
            {
                long n = overlapEnd - overlapStart;
                long lostPart = sentRemaining <= n ? lostRemaining : (totalLost * n) / deltaL;
                if (lostPart > n) lostPart = n;
                if (lostPart > lostRemaining) lostPart = lostRemaining;
                controller.AddLossSample(nowUs, n, lostPart, seg.HighRate);
                AttributedSent += n;
                AttributedLost += lostPart;
                lostRemaining -= lostPart;
                sentRemaining -= n;
            }
            if (seg.EndSeqExclusive <= rangeEndExclusive) _segments.RemoveAt(i);
            else i++;
        }
        _lastLargestSeq = newL;
        _lastRecvPackets = recvPackets;
    }

    public int PendingSegmentCount => _segments.Count;
}
