using System;

namespace TsubasaSharp.Transport;

internal enum CongestionRateMode
{
    Startup,
    Drain,
    ProbeBandwidth,
    ProbeRtt,
}

internal readonly record struct CongestionRateSample(
    double Rate,
    ulong PriorDelivered,
    ulong Delivered,
    bool AppLimited,
    TimeSpan Rtt,
    TimeSpan Out,
    TimeSpan Queue,
    DateTime SentAt,
    bool Cruised);

internal readonly record struct CongestionRateSnapshot(
    CongestionRateMode Mode,
    double PacingGain,
    double CwndGain,
    long Round,
    double Bandwidth,
    double FullBandwidth,
    TimeSpan MinRtt,
    TimeSpan LeastRtt,
    TimeSpan Queue,
    TimeSpan Keep,
    TimeSpan OwnRtt,
    TimeSpan Trip,
    int Cwnd,
    int Bdp,
    double LossFactor,
    double LossDown,
    double LossUp,
    bool Congested,
    int FateRuns,
    bool Filled,
    bool PathSampled,
    int CycleIndex,
    bool Queues,
    int Cycles,
    double LossMoodMean,
    double LossMoodVariance,
    int LossMoodRounds,
    DateTime StillUntil);

/// <summary>BBR-style per-path rate, window and gain state. It consumes report samples; it owns no clock or socket.</summary>
internal sealed class CongestionRateController
{
    public const double StartupGain = 2.885;
    public const double ProbeOver = 0.25;
    public const double Margin = 0.012;
    public static readonly TimeSpan MinRttWindow = TimeSpan.FromSeconds(10);
    private static readonly double[] ProbeGains = { 1.25, 0.75, 1, 1, 1, 1, 1, 1 };

    private readonly int _mss;
    private readonly int _initialWindow;
    private readonly Random _random;
    private readonly CongestionBandwidthMaxFilter _bandwidth = new();
    private readonly CongestionWindowedMinimum _least = new(MinRttWindow);
    private readonly CongestionLossMood _mood = new();
    private readonly double[] _delivered = new double[2];
    private readonly double[] _lost = new double[2];

    private CongestionRateMode _mode;
    private double _pacingGain;
    private double _cwndGain;
    private long _bandwidthRound;
    private bool _fed;
    private bool _pathSampled;
    private bool _filled;
    private double _fullBandwidth;
    private int _fullBandwidthRounds;
    private int _inflatedRounds;
    private double _inflatedBandwidth;
    private TimeSpan _minRtt;
    private DateTime _minAt;
    private TimeSpan _own;
    private TimeSpan _lastRtt;
    private DateTime _lastRttAt;
    private int _round;
    private ulong _nextRoundAt;
    private TimeSpan _roundMinRtt;
    private TimeSpan _trip;
    private TimeSpan _tripNow;
    private TimeSpan _queueRound;
    private TimeSpan _queueLast;
    private bool _queueSeen;
    private bool _queues;
    private double _probeBandwidth;
    private TimeSpan _probeQueue;
    private TimeSpan _queueProbe;
    private int _cycleIndex;
    private DateTime _cycleAt;
    private DateTime _probeFrom;
    private DateTime _probedAt;
    private TimeSpan _emptyFor;
    private TimeSpan _gapMean;
    private TimeSpan _gapDev;
    private DateTime _still;
    private int _cycles;
    private int _fateRuns;
    private double _lossDown;
    private double _lossUp;
    private bool _congested;
    private int _probeRttFrom;
    private TimeSpan _probeRttMin;

    public CongestionRateController(int mss, Random? random = null)
    {
        if (mss <= 0) throw new ArgumentOutOfRangeException(nameof(mss));
        _mss = mss;
        _initialWindow = 32 * mss;
        _random = random ?? Random.Shared;
        EnterStartup();
    }

    public CongestionRateMode Mode => _mode;
    public double Bandwidth => _bandwidth.Maximum;
    public TimeSpan MinRtt => _minRtt;
    public TimeSpan Queue => _queueLast;
    public DateTime StillUntil => _still;
    public TimeSpan LeastRtt { get { var m = _least.Minimum; return m.HasValue ? m.Value : TimeSpan.Zero; } }
    public double LossFactor => _fateRuns >= 1 && !_congested && _lossDown < 1 ? 1 / (1 - _lossDown) : 1;
    public TimeSpan Keep => _gapMean + 2 * _gapDev;

    private void EnterStartup()
    {
        _mode = CongestionRateMode.Startup;
        _pacingGain = StartupGain;
        _cwndGain = StartupGain;
    }

    private void CheckFullPipe(CongestionRateSample sample)
    {
        if (_filled || sample.AppLimited) return;
        if (Bandwidth >= _fullBandwidth * 1.25)
        {
            _fullBandwidth = Bandwidth;
            _fullBandwidthRounds = 0;
        }
        else
        {
            _fullBandwidthRounds++;
            if (_fullBandwidthRounds >= 3) _filled = true;
        }
    }

    private void CheckStartupQueue(bool appLimited)
    {
        if (_mode != CongestionRateMode.Startup || _filled || appLimited || _minRtt == TimeSpan.Zero || _roundMinRtt == TimeSpan.Zero) return;
        if (_roundMinRtt <= TimeSpan.FromSeconds(_minRtt.TotalSeconds * 1.25) + TimeSpan.FromMilliseconds(2))
        {
            _inflatedRounds = 0;
            return;
        }
        _inflatedRounds++;
        if (_inflatedRounds == 1) _inflatedBandwidth = Bandwidth;
        if (_inflatedRounds >= 3)
        {
            _filled = Bandwidth <= 1.25 * _inflatedBandwidth;
            _inflatedRounds = 0;
        }
    }

    private void WeighLoss()
    {
        double nd = _delivered[0] + _lost[0];
        double nu = _delivered[1] + _lost[1];
        double some = 32.0 * _mss;
        if (_fateRuns == 0 && nd < some) return;
        _fateRuns++;
        _lossDown = _lost[0] / Math.Max(nd, 1);
        _lossUp = _lost[1] / Math.Max(nu, 1);
        _congested = nu > 0 && _lossUp > _lossDown + Math.Max(0.02, _lossDown / 2);
        if (nd * 0.875 >= 2 * some)
        {
            for (int i = 0; i < 2; i++)
            {
                _delivered[i] *= 0.875;
                _lost[i] *= 0.875;
            }
        }
    }

    public void ObserveFate(byte phase, double delivered, double lost)
    {
        if (phase > 1) return;
        _delivered[phase] += delivered;
        _lost[phase] += lost;
        if (phase == 1)
        {
            _mood.Delivered += delivered;
            _mood.Lost += lost;
        }
        if (_fateRuns == 0 && _delivered[0] + _lost[0] >= 32.0 * _mss) WeighLoss();
    }

    public byte SendPhase(bool appLimited)
    {
        if (appLimited && _mode != CongestionRateMode.Startup && _pacingGain <= 1) return 0;
        if (_mode == CongestionRateMode.Drain) return 3;
        if (_mode == CongestionRateMode.Startup) return 3;
        if (_mode != CongestionRateMode.ProbeBandwidth) return 3;
        if (_pacingGain < 1) return 0;
        if (_pacingGain > 1) return 2;
        return 1;
    }

    public void Gap(TimeSpan duration)
    {
        if (duration < TimeSpan.Zero) duration = TimeSpan.Zero;
        if (_gapMean == TimeSpan.Zero)
        {
            _gapMean = duration;
            _gapDev = duration / 2;
            return;
        }
        _gapDev += ((_gapMean - duration).Duration() - _gapDev) / 4;
        _gapMean += (duration - _gapMean) / 8;
    }

    public void Still(DateTime until) => _still = until;

    private bool HeldByWindow(TimeSpan rtt) => _mode == CongestionRateMode.ProbeBandwidth && _minRtt > TimeSpan.Zero && rtt > _minRtt + _own + Keep;

    private void Ask(double share)
    {
        _mode = CongestionRateMode.ProbeRtt;
        _pacingGain = 1;
        _cwndGain = share;
        _probeRttFrom = 0;
        _probeRttMin = TimeSpan.Zero;
    }

    private void BeginCycle()
    {
        _cycles++;
        _probeBandwidth = Bandwidth;
        _probeQueue = _queueLast;
        _queueProbe = TimeSpan.Zero;
    }

    private void EnterProbeBandwidth(DateTime now)
    {
        _mode = CongestionRateMode.ProbeBandwidth;
        _cwndGain = 2;
        _cycleIndex = 2 + _random.Next(6);
        BeginCycle();
        _pacingGain = ProbeGains[_cycleIndex];
        _cycleAt = now;
        _probedAt = default;
    }

    private void BeginProbe(DateTime now)
    {
        BeginCycle();
        _probeFrom = now;
        _cycleIndex = 0;
        _cycleAt = now;
        _pacingGain = 1 + ProbeOver;
        _probedAt = default;
    }

    private bool ProbeRose()
    {
        return Bandwidth > _probeBandwidth * (1 + ProbeOver / 2) &&
            Math.Max(_queueLast.TotalSeconds, Keep.TotalSeconds) <= Math.Max(_probeQueue.TotalSeconds, Keep.TotalSeconds);
    }

    private void AdvanceCycle(DateTime now, int inflight)
    {
        bool elapsed = now - _cycleAt > _minRtt;
        if (_pacingGain > 1)
        {
            if (!elapsed) return;
            _probedAt = now;
        }
        else if (_pacingGain < 1)
        {
            if (now - _cycleAt <= _emptyFor && inflight > Bdp * LossFactor) return;
        }
        else if (!elapsed) return;

        _cycleIndex = (_cycleIndex + 1) % ProbeGains.Length;
        if (_cycleIndex == 0)
        {
            BeginProbe(now);
            return;
        }
        if (_cycleIndex == 2) _queues = _queueProbe > Keep;
        _pacingGain = 1;
        if (_cycleIndex == 1)
        {
            _pacingGain = Math.Max(1 - ProbeOver, 0.25);
            _emptyFor = TimeSpan.FromSeconds(_minRtt.TotalSeconds * ProbeOver / (1 - _pacingGain));
        }
        _cycleAt = now;
    }

    public void ObserveAck(DateTime now, CongestionRateSample rs, int inflight)
    {
        if (rs.Out > TimeSpan.Zero && (_roundMinRtt == TimeSpan.Zero || rs.Out < _roundMinRtt)) _roundMinRtt = rs.Out;
        if (rs.Out > TimeSpan.Zero && (!_queueSeen || rs.Queue < _queueRound))
        {
            _queueRound = rs.Queue;
            _queueSeen = true;
        }
        if (rs.Out > TimeSpan.Zero && _mode == CongestionRateMode.ProbeBandwidth && _cycleIndex < 2 && rs.Queue > _queueProbe)
            _queueProbe = rs.Queue;
        if (rs.Rtt > TimeSpan.Zero && (_tripNow == TimeSpan.Zero || rs.Rtt < _tripNow)) _tripNow = rs.Rtt;

        if (rs.PriorDelivered >= _nextRoundAt)
        {
            _round++;
            _nextRoundAt = rs.Delivered;
            if (_fed)
            {
                _bandwidthRound++;
                _fed = false;
                if (_queueSeen && _queueRound > Keep) _bandwidthRound += 2;
            }
            if (_tripNow > TimeSpan.Zero)
            {
                _trip = _tripNow;
                _tripNow = TimeSpan.Zero;
            }
            CheckFullPipe(rs);
            if (_queueSeen) _queueLast = _queueRound;
            CheckStartupQueue(rs.AppLimited);
            _roundMinRtt = TimeSpan.Zero;
            _mood.Round(_mss);
            WeighLoss();
            _queueSeen = false;
        }

        if (rs.Rate > 0 && (!rs.AppLimited || rs.Rate > Bandwidth))
        {
            _bandwidth.Update(_bandwidthRound, rs.Rate);
            _fed = _fed || !rs.AppLimited;
            _pathSampled = _pathSampled || !rs.AppLimited;
        }

        bool stale = _minRtt > TimeSpan.Zero && now - _minAt > MinRttWindow;
        if (rs.Rtt > TimeSpan.Zero)
        {
            _least.Add(rs.Rtt, now);
            TimeSpan leapt = rs.Rtt - _lastRtt;
            if (_lastRtt > TimeSpan.Zero && HeldByWindow(rs.Rtt) && _minRtt > TimeSpan.Zero &&
                leapt > (rs.Rtt - _minRtt) / 2 && leapt > 2 * (rs.SentAt - _lastRttAt))
            {
                _minRtt = rs.Rtt;
                _minAt = now;
            }
            _lastRtt = rs.Rtt;
            _lastRttAt = rs.SentAt;
            if (_minRtt == TimeSpan.Zero || rs.Rtt <= _minRtt || (stale && rs.AppLimited && _mode != CongestionRateMode.ProbeRtt))
            {
                if (_minRtt == TimeSpan.Zero || rs.Rtt > _minRtt || _own > rs.Rtt) _own = rs.Rtt;
                _minRtt = rs.Rtt;
                _minAt = now;
            }
            else if (rs.Rtt <= _minRtt + Keep && _mode != CongestionRateMode.ProbeRtt)
            {
                _minAt = now;
            }
            if (_mode == CongestionRateMode.ProbeRtt && _probeRttFrom > 0 && (_probeRttMin == TimeSpan.Zero || rs.Rtt < _probeRttMin))
                _probeRttMin = rs.Rtt;
        }

        switch (_mode)
        {
            case CongestionRateMode.Startup:
                if (_filled)
                {
                    _mode = CongestionRateMode.Drain;
                    _pacingGain = 1 / StartupGain;
                    _cwndGain = StartupGain;
                    _queues = _queueLast > Keep;
                }
                break;
            case CongestionRateMode.Drain:
                if (inflight <= Bdp * LossFactor) EnterProbeBandwidth(now);
                break;
            case CongestionRateMode.ProbeBandwidth:
                if (now < _still)
                {
                    _pacingGain = 1;
                    if (_cycleIndex < 2) _cycleIndex = 2;
                    _cycleAt = now;
                    _probedAt = default;
                    break;
                }
                if (_probedAt != default && rs.SentAt > _probedAt)
                {
                    _probedAt = default;
                    if (ProbeRose())
                    {
                        BeginProbe(now);
                        break;
                    }
                }
                AdvanceCycle(now, inflight);
                break;
            case CongestionRateMode.ProbeRtt:
                if (_probeRttFrom == 0)
                {
                    if (inflight <= Cwnd)
                    {
                        _probeRttFrom = _round + 1;
                        _nextRoundAt = rs.Delivered;
                    }
                }
                else if (_round >= _probeRttFrom)
                {
                    if (_probeRttMin > TimeSpan.Zero) _minRtt = _probeRttMin;
                    _trip = _own = _minRtt;
                    _minAt = now;
                    if (_filled) EnterProbeBandwidth(now);
                    else EnterStartup();
                }
                break;
        }

        if (_mode != CongestionRateMode.ProbeRtt && _minRtt > TimeSpan.Zero && now >= _still &&
            (stale || (!rs.AppLimited && HeldByWindow(rs.Rtt))))
            Ask(0.5);
    }

    public int BdpGain(double gain)
    {
        double bw = Bandwidth;
        if (bw <= 0 || _minRtt <= TimeSpan.Zero) return _initialWindow;
        return (int)(gain * bw * _minRtt.TotalSeconds);
    }

    public int Bdp => BdpGain(1);

    public int Cwnd
    {
        get
        {
            if (_mode == CongestionRateMode.ProbeRtt)
            {
                TimeSpan least = _least.Minimum.Value;
                if (least == TimeSpan.MaxValue) least = _minRtt;
                return Math.Max(4 * _mss, (int)(Bandwidth * least.TotalSeconds * _cwndGain * LossFactor));
            }
            int window = (int)(BdpGain(_cwndGain) * LossFactor) + 3 * _mss;
            if (_mode == CongestionRateMode.ProbeBandwidth && _own > TimeSpan.Zero && _own < _minRtt)
                window = (int)(Bandwidth * (_minRtt + _own).TotalSeconds * LossFactor) + 3 * _mss;
            if (_mode == CongestionRateMode.Startup && _trip > _minRtt && _minRtt > TimeSpan.Zero)
                window += BdpGain((_trip - _minRtt).TotalSeconds / _minRtt.TotalSeconds);
            if (Bandwidth <= 0 || (!_pathSampled && window < _initialWindow)) window = _initialWindow;
            return Math.Max(4 * _mss, window);
        }
    }

    private double Gain
    {
        get
        {
            double gain = _pacingGain;
            if (_mode == CongestionRateMode.ProbeBandwidth && gain == 1 && _minRtt > TimeSpan.Zero && _queues)
            {
                double add = (Keep - _queueLast).TotalSeconds / _minRtt.TotalSeconds;
                gain += Math.Clamp(add, 0, 0.25);
            }
            return gain;
        }
    }

    public double PacingRate(TimeSpan srtt)
    {
        if (srtt <= TimeSpan.Zero) srtt = TimeSpan.FromMilliseconds(300);
        double floor = 4.0 * _mss / srtt.TotalSeconds;
        double initial = _pacingGain * _initialWindow / srtt.TotalSeconds;
        double estimated = Bandwidth * (1 - Margin);
        if (estimated > 0)
        {
            if (!_filled) floor = Math.Max(floor, initial);
            if (_mode == CongestionRateMode.ProbeBandwidth && _pacingGain < 1)
                return Math.Max(_pacingGain * estimated, floor);
            return Math.Max(Gain * estimated * LossFactor, floor);
        }
        return Math.Max(initial, floor);
    }

    public CongestionRateSnapshot Snapshot(TimeSpan srtt)
    {
        var least = _least.Minimum;
        return new CongestionRateSnapshot(
            _mode, _pacingGain, _cwndGain, _round, Bandwidth, _fullBandwidth, _minRtt,
            least.HasValue ? least.Value : TimeSpan.Zero, _queueLast, Keep, _own, _trip, Cwnd, Bdp,
            LossFactor, _lossDown, _lossUp, _congested, _fateRuns, _filled, _pathSampled, _cycleIndex,
            _queues, _cycles, _mood.Mean, _mood.Variance, _mood.Rounds, _still);
    }
}
