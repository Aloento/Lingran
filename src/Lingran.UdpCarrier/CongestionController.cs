namespace Lingran.UdpCarrier;

public enum LucCcState
{
    Startup = 0,
    Drain = 1,
    Cruise = 2,
    Probe = 3,
}

/// <summary>
/// LUC/1 loss-tolerant, fairness-oriented congestion control (original design; ideas studied from
/// BBR-style bandwidth/RTT probing and Hysteria2's loss-compensated pacing, without copying code).
/// The bandwidth estimate is built from wire-arrival rates reported by the receiver, normalized
/// by observed random loss, so random loss does not collapse pacing; queue-delay growth still
/// drains the probe. Fixed-rate mode is kept only as an ablation control.
/// </summary>
public sealed class LucCongestionController
{
    private const int MaxSamples = 512;
    private readonly LucCarrierOptions _options;
    private readonly long[] _sampleTimesUs = new long[MaxSamples];
    private readonly double[] _sampleRatesBps = new double[MaxSamples];
    private int _sampleHead;
    private int _sampleCount;

    private double _bandwidthBps;
    private double _pacingGain;
    private double _cwndBytes;
    private double _inflightBytes;
    private long _minRttUs;
    private long _minRttStampUs;
    private long _srttUs;
    private long _roundStartUs;
    private long _roundCount;
    private long _phaseRounds;
    private double _roundMaxRateBps;
    private double _roundMaxRawRateBps;
    private double _previousRoundMaxRateBps;
    private int _noGrowthRounds;
    private int _queueAlarmRounds;

    public LucCongestionController(LucCarrierOptions options, long nowUs)
    {
        _options = options;
        if (options.FixedRate)
        {
            State = LucCcState.Cruise;
            _bandwidthBps = options.FixedRateMbps * 1e6;
            _pacingGain = 1.0;
            _cwndBytes = Math.Max(options.MinCwndBytes, options.FixedRateMbps * 1e6 * 120_000 / 8e6 * options.CwndGain);
        }
        else
        {
            State = LucCcState.Startup;
            _bandwidthBps = options.InitialRateMbps * 1e6;
            _pacingGain = options.StartupGain;
            _cwndBytes = Math.Max(options.MinCwndBytes, _bandwidthBps * 120_000 / 8e6 * options.StartupCwndGain);
        }
        _roundStartUs = nowUs;
    }

    public LucCcState State { get; private set; }
    public double BandwidthBps => _bandwidthBps;
    public double PacingGain => _pacingGain;
    public double PacingRateBps
    {
        get
        {
            if (_options.FixedRate) return _bandwidthBps;
            return Math.Clamp(_bandwidthBps * _pacingGain, _options.MinRateMbps * 1e6, _options.MaxRateMbps * 1e6);
        }
    }
    public double CwndBytes => _cwndBytes;
    public double InflightBytes => _inflightBytes;
    public long MinRttUs => _minRttUs;
    public long SrttUs => _srttUs;
    public long RoundCount => _roundCount;
    public long PhaseRounds => _phaseRounds;
    public long RttSamples { get; private set; }
    public long RateSamples { get; private set; }
    /// <summary>Incremented every time the controller enters Drain (queue alarm or startup exit); sessions use it to quarantine stale loss samples from rate normalization.</summary>
    public long DrainEvents { get; private set; }
    public int NoGrowthRounds => _noGrowthRounds;
    public int QueueAlarmRounds => _queueAlarmRounds;
    public double LastSampleRateBps { get; private set; }
    public double BdpBytes
    {
        get
        {
            long rtt = _minRttUs > 0 ? _minRttUs : (_srttUs > 0 ? _srttUs : 50_000);
            return Math.Max(1.0, _bandwidthBps * rtt / 8e6);
        }
    }

    private long RoundDurationUs
    {
        get
        {
            long rtt = _srttUs > 0 ? _srttUs : 50_000;
            return Math.Clamp(rtt, 20_000, 1_000_000);
        }
    }

    public bool HasBandwidthEstimate => _options.FixedRate || _sampleCount > 0;
    public long NextRoundDueUs => _options.FixedRate ? long.MaxValue : _roundStartUs + RoundDurationUs;

    public void OnRttSample(long rttUs, long nowUs)
    {
        if (rttUs < 0 || rttUs > 10_000_000) return;
        RttSamples++;
        if (_srttUs == 0) _srttUs = rttUs;
        else _srttUs = (_srttUs * 7 + rttUs) / 8;
        if (_minRttUs == 0 || rttUs <= _minRttUs)
        {
            _minRttUs = rttUs;
            _minRttStampUs = nowUs;
        }
        else if (nowUs - _minRttStampUs > 10_000_000)
        {
            _minRttUs = _srttUs;
            _minRttStampUs = nowUs;
        }
        if (!_options.FixedRate && QueueAlarm())
        {
            _queueAlarmRounds = Math.Max(_queueAlarmRounds, 1);
            if (State != LucCcState.Drain) EnterDrain();
        }
        RecomputeCwnd();
    }

    /// <summary>True when smoothed RTT exceeds min RTT by the configured queue-delay threshold.</summary>
    public bool IsQueueInflated() => !_options.FixedRate && QueueAlarm();

    /// <summary>Feeds a receiver-observed wire-arrival rate sample (bits/s, already normalized for loss).</summary>
    public void OnRateSample(double rateBps, long nowUs, double rawRateBps = 0)
    {
        if (!(rateBps > 0) || double.IsNaN(rateBps) || double.IsInfinity(rateBps)) return;
        RateSamples++;
        LastSampleRateBps = rateBps;
        if (_options.FixedRate) return;
        _sampleTimesUs[_sampleHead] = nowUs;
        _sampleRatesBps[_sampleHead] = rateBps;
        _sampleHead = (_sampleHead + 1) % MaxSamples;
        if (_sampleCount < MaxSamples) _sampleCount++;
        _roundMaxRateBps = Math.Max(_roundMaxRateBps, rateBps);
        if (rawRateBps > 0) _roundMaxRawRateBps = Math.Max(_roundMaxRawRateBps, rawRateBps);
        RecomputeBandwidth(nowUs);
        RecomputeCwnd();
    }

    private void RecomputeBandwidth(long nowUs)
    {
        long windowUs = Math.Max(_options.MinBandwidthWindowUs, (long)(BandwidthWindowRttUs() * _options.BandwidthWindowRtts));
        double max = 0;
        for (int i = 0; i < _sampleCount; i++)
        {
            int index = (_sampleHead - 1 - i + MaxSamples) % MaxSamples;
            if (nowUs - _sampleTimesUs[index] > windowUs) break;
            if (_sampleRatesBps[index] > max) max = _sampleRatesBps[index];
        }
        if (max > 0) _bandwidthBps = max;
    }

    private long BandwidthWindowRttUs()
    {
        long rtt = _srttUs > 0 ? _srttUs : 50_000;
        return Math.Clamp(rtt, 10_000, 1_000_000);
    }

    private void RecomputeCwnd()
    {
        if (_options.FixedRate)
        {
            long rtt = _minRttUs > 0 ? _minRttUs : (_srttUs > 0 ? _srttUs : 120_000);
            _cwndBytes = Math.Min(_options.MaxCwndBytes, Math.Max(_options.MinCwndBytes, _bandwidthBps * rtt / 8e6 * _options.CwndGain));
            return;
        }
        long useRtt = _minRttUs > 0 ? _minRttUs : (_srttUs > 0 ? _srttUs : 120_000);
        double gain = State == LucCcState.Startup ? _options.StartupCwndGain : _options.CwndGain;
        _cwndBytes = Math.Min(_options.MaxCwndBytes, Math.Max(_options.MinCwndBytes, _bandwidthBps * useRtt / 8e6 * gain));
    }

    private bool QueueAlarm()
    {
        if (_minRttUs <= 0 || _srttUs <= 0) return false;
        double threshold = Math.Max(_options.QueueDelayMinUs, _minRttUs * _options.QueueDelayMinRttFraction);
        return _srttUs - _minRttUs > threshold;
    }

    /// <summary>Called regularly by the session; evaluates round boundaries and returns whether pacing changed.</summary>
    public bool OnTick(long nowUs, double inflightBytes)
    {
        _inflightBytes = inflightBytes;
        if (_options.FixedRate)
        {
            RecomputeCwnd();
            return false;
        }
        long roundUs = RoundDurationUs;
        if (nowUs - _roundStartUs < roundUs) return false;
        // Evaluate any number of elapsed rounds without inventing samples for empty ones.
        long elapsedRounds = (nowUs - _roundStartUs) / roundUs;
        for (long r = 0; r < elapsedRounds; r++)
        {
            _roundStartUs += roundUs;
            _roundCount++;
            AdvanceRound();
            _roundMaxRateBps = 0;
            _roundMaxRawRateBps = 0;
        }
        RecomputeCwnd();
        return true;
    }

    private void AdvanceRound()
    {
        bool alarm = QueueAlarm();
        if (alarm) _queueAlarmRounds++; else _queueAlarmRounds = 0;

        switch (State)
        {
            case LucCcState.Startup:
                // Startup growth is judged on the receiver's raw wire-rate progress, not the
                // loss-normalized estimate: loss normalization lags while its estimator fills and
                // must not be mistaken for a bottleneck that ends the search.
                double roundRate = _roundMaxRawRateBps > 0 ? _roundMaxRawRateBps : _roundMaxRateBps;
                if (roundRate > 0)
                {
                    if (_previousRoundMaxRateBps > 0 && roundRate < _previousRoundMaxRateBps * (1.0 + _options.StartupMinGrowthFraction)) _noGrowthRounds++;
                    else _noGrowthRounds = 0;
                    _previousRoundMaxRateBps = roundRate;
                }
                if (_noGrowthRounds >= 2 || _queueAlarmRounds >= 2) EnterDrain();
                break;
            case LucCcState.Drain:
                _phaseRounds++;
                // Leave Drain as soon as the queue signal is gone (or after at most one round).
                if (!QueueAlarm() || _phaseRounds >= 1) EnterCruise();
                break;
            case LucCcState.Cruise:
                _phaseRounds++;
                if (_queueAlarmRounds >= 1) EnterDrain();
                else if (_phaseRounds >= _options.CruiseRounds) EnterProbe();
                break;
            case LucCcState.Probe:
                _phaseRounds++;
                if (_queueAlarmRounds >= 1) EnterDrain();
                else if (_phaseRounds >= 1) EnterCruise();
                break;
        }
    }

    private void EnterDrain()
    {
        DrainEvents++;
        State = LucCcState.Drain;
        _pacingGain = _options.DrainGain;
        _phaseRounds = 0;
        _queueAlarmRounds = 0;
    }

    private void EnterCruise()
    {
        State = LucCcState.Cruise;
        _pacingGain = _options.CruiseGain;
        _phaseRounds = 0;
        _queueAlarmRounds = 0;
    }

    private void EnterProbe()
    {
        State = LucCcState.Probe;
        _pacingGain = _options.ProbeGain;
        _phaseRounds = 0;
        _queueAlarmRounds = 0;
    }

    public string StateName => State.ToString();
}
