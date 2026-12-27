using System;

namespace TsubasaSharp.Transport;

internal readonly record struct CongestionAck(
    ulong Counter,
    ulong Number,
    ulong Packets,
    ulong Bytes,
    ulong ReceivedAtMicros,
    uint HoldMicros);

internal readonly record struct CongestionSample(
    TimeSpan Rtt,
    TimeSpan Queue,
    int VanishedLength);

internal readonly record struct CongestionView(
    TimeSpan Srtt,
    TimeSpan RttVar,
    TimeSpan LastRtt,
    TimeSpan MinRtt,
    TimeSpan Queue,
    TimeSpan OutLeast,
    TimeSpan OutMost,
    bool OutKnown,
    double OwnLoss,
    double OwnLossPackets,
    int InFlight,
    int Window,
    int InitialWindow,
    double PacingRate,
    double Bandwidth,
    int Bdp,
    bool HaveReport,
    bool Told,
    ulong Delivered,
    ulong Fated,
    ulong Lost,
    int Passes,
    int Drops,
    int VanishedLength,
    ulong LimitedUntil,
    DateTime StillUntil,
    int Changes,
    CongestionRateSnapshot Rate);

/// <summary>Per-path delivery, loss and round-trip accounting fed by latest v2 FieldReport values.</summary>
internal sealed class CongestionEstimator
{
    public const int DefaultMss = 1200;
    public const int InitialSendRing = 1 << 14;
    private const int TagShare = 8;
    private static readonly TimeSpan LossTau = TimeSpan.FromSeconds(15);
    private const int MinimumLossPackets = 50;
    private static readonly TimeSpan MaxHold = TimeSpan.FromTicks(uint.MaxValue * 10L);

    private readonly object _gate = new();
    private readonly int _mss;
    private readonly Random? _random;
    private readonly CongestionWindowedMinimum _owd = new(TimeSpan.FromSeconds(10));
    private readonly CongestionWindowedMinimum _far = new(TimeSpan.FromSeconds(10));
    private CongestionLengthTracker _lengths = new();

    private struct SendInfo
    {
        public bool Set;
        public ulong Ctr;
        public TimeSpan At;
        public ulong Sum;
        public uint Tag;
        public ushort Bytes;
        public bool Told;
    }

    private struct SentTag
    {
        public uint N;
        public ulong Delivered;
        public TimeSpan RecvAt;
        public TimeSpan SentAt;
        public bool Clocked;
        public bool Limited;
        public bool Pushed;
        public byte Phase;
        public byte Cycle;
    }

    private DateTime _epoch;
    private bool _hasEpoch;
    private CongestionRateController _rate;
    private SendInfo[] _sent = Array.Empty<SendInfo>();
    private SentTag[] _tags = Array.Empty<SentTag>();
    private SentTag _currentTag;
    private bool _retag = true;
    private ulong _sum;
    private ulong _ackSum;
    private ulong _newest;
    private ulong _oldest;
    private CongestionAck _last;
    private bool _haveLast;
    private bool _first = true;
    private ulong _limitedUntil;
    private DateTime _heldAt;
    private bool _told;
    private TimeSpan _srtt;
    private TimeSpan _rttVar;
    private bool _seeded;
    private TimeSpan _lastSentAt;
    private TimeSpan _out;
    private bool _outKnown;
    private TimeSpan _queue;
    private TimeSpan _lastRtt;
    private TimeSpan _wentAt;
    private DateTime _heard;
    private ulong _late;
    private int _vanished;
    private double _lossSent;
    private double _lossRecv;
    private double _ownSent;
    private double _ownRecv;
    private double _lossCounted;
    private readonly double[] _sinceSent = new double[16];
    private readonly double[] _sinceRecv = new double[16];
    private DateTime _lossAt;
    private ulong _fated;
    private ulong _lost;
    private int _changes;
    private int _rttSamples;

    public CongestionEstimator(int mss = DefaultMss, DateTime? epoch = null, Random? random = null)
    {
        if (mss <= 0) throw new ArgumentOutOfRangeException(nameof(mss));
        _mss = mss;
        _random = random;
        _rate = new CongestionRateController(mss, random);
        if (epoch.HasValue && epoch.Value != default)
        {
            _epoch = epoch.Value;
            _hasEpoch = true;
        }
    }

    public int Mss => _mss;
    public int InitialWindow => 32 * _mss;

    public void OnSend(ulong counter, int wireBytes, DateTime now, bool filler)
    {
        lock (_gate)
        {
            _changes++;
            if (!_hasEpoch)
            {
                _epoch = now;
                _hasEpoch = true;
            }
            if (_sent.Length == 0)
            {
                _sent = new SendInfo[InitialSendRing];
                _tags = new SentTag[InitialSendRing / TagShare];
            }
            TimeSpan at = now - _epoch;
            bool idle = _sum == _ackSum;
            bool still = now < _rate.StillUntil;
            bool limited = filler || _limitedUntil > 0 || _rate.Mode == CongestionRateMode.ProbeRtt || still;
            byte phase = filler ? _rate.SendFillerPhase() : _rate.SendPhase(limited);
            byte cycle = filler ? (byte)0 : _rate.CycleMark(limited);
            if (!filler)
            {
                if (limited && !idle && phase == 0 &&
                    (at - _wentAt).TotalSeconds * _rate.PacingRate(_srtt) < 2.0 * wireBytes)
                    phase = 3;
                _wentAt = at;
            }
            if (still) phase = 3;
            if (phase == 4) _rate.NoteResumeSend(wireBytes);
            bool pushed = still || (_told && _limitedUntil == 0 && !idle && _rate.SendPhase(false) > 1);
            SentTag tag = _currentTag;
            if (_retag || idle || tag.N == 0 || tag.Limited != limited || tag.Pushed != pushed || tag.Phase != phase || tag.Cycle != cycle)
            {
                tag = new SentTag
                {
                    N = tag.N + 1,
                    Delivered = _last.Bytes,
                    RecvAt = MicrosecondsToTimeSpan(_last.ReceivedAtMicros),
                    SentAt = _lastSentAt,
                    Clocked = _haveLast,
                    Limited = limited,
                    Pushed = pushed,
                    Phase = phase,
                    Cycle = cycle,
                };
                if (tag.N == 0) tag.N = 1;
                if (idle)
                {
                    tag.SentAt = at;
                    var minimum = _owd.Minimum;
                    if (minimum.HasValue)
                    {
                        tag.RecvAt = at + minimum.Value;
                        tag.Clocked = true;
                    }
                    else
                    {
                        tag.Clocked = false;
                    }
                }
                _currentTag = tag;
                _retag = false;
                _tags[(int)(tag.N & (uint)(_tags.Length - 1))] = tag;
            }

            int bytes = Math.Min(Math.Max(wireBytes, 0), ushort.MaxValue);
            int index = (int)(counter & (ulong)(_sent.Length - 1));
            if (_sent[index].Set && _sent[index].Sum > _ackSum &&
                (int)Math.Min((ulong)int.MaxValue, _sum - _ackSum) <= 2 * _rate.Cwnd)
                Lengthen(index);

            _newest = Math.Max(_newest, counter);
            if (!filler)
            {
                _sum += (ulong)Math.Max(wireBytes, 0);
                if (idle) _oldest = counter;
            }
            _sent[(int)(counter & (ulong)(_sent.Length - 1))] = new SendInfo
            {
                Set = true,
                Ctr = counter,
                At = at,
                Sum = _sum,
                Tag = _currentTag.N,
                Bytes = (ushort)bytes,
                Told = false,
            };
        }
    }

    private void Lengthen(int _)
    {
        var sent = new SendInfo[_sent.Length * 2];
        foreach (SendInfo item in _sent)
            if (item.Set) sent[(int)(item.Ctr & (ulong)(sent.Length - 1))] = item;
        var tags = new SentTag[_tags.Length * 2];
        foreach (SentTag tag in _tags)
            if (tag.N != 0) tags[(int)(tag.N & (uint)(tags.Length - 1))] = tag;
        _sent = sent;
        _tags = tags;
    }

    private bool TryGetSent(ulong counter, out SendInfo info)
    {
        info = default;
        if (_sent.Length == 0) return false;
        SendInfo found = _sent[(int)(counter & (ulong)(_sent.Length - 1))];
        if (!found.Set || found.Ctr != counter) return false;
        info = found;
        return true;
    }

    private bool TryGetTag(uint number, out SentTag tag)
    {
        tag = default;
        if (_tags.Length == 0 || number == 0) return false;
        SentTag found = _tags[(int)(number & (uint)(_tags.Length - 1))];
        if (found.N != number) return false;
        tag = found;
        return true;
    }

    private static TimeSpan MicrosecondsToTimeSpan(ulong microseconds)
    {
        ulong max = (ulong)TimeSpan.MaxValue.Ticks / 10;
        return TimeSpan.FromTicks((long)Math.Min(microseconds, max) * 10);
    }

    public CongestionSample OnAck(CongestionAck ack, DateTime now)
    {
        lock (_gate)
        {
            _changes++;
            var sample = new CongestionSample();
            if (!_hasEpoch) return sample;
            CongestionRateController rate = _rate;
            TimeSpan receiveAt = MicrosecondsToTimeSpan(ack.ReceivedAtMicros);
            TimeSpan hold = TimeSpan.FromTicks((long)ack.HoldMicros * 10);
            bool hasSend = TryGetSent(ack.Counter, out SendInfo si);
            if (hasSend && (si.Told || hold >= MaxHold)) hasSend = false;
            var rs = new CongestionRateSample(0, 0, 0, false, TimeSpan.Zero, TimeSpan.Zero, TimeSpan.Zero, default, false);
            if (hasSend)
            {
                TimeSpan elapsed = now - _epoch - si.At;
                if (elapsed >= TimeSpan.Zero)
                {
                    TimeSpan rtt = elapsed - hold;
                    if (rtt < TimeSpan.FromTicks(1)) rtt = TimeSpan.FromTicks(1);
                    sample = new CongestionSample(rtt, TimeSpan.Zero, 0);
                    _lastRtt = rtt;
                    _rttSamples++;
                    if (_srtt == TimeSpan.Zero || _seeded)
                    {
                        _srtt = rtt;
                        _rttVar = rtt / 2;
                        _seeded = false;
                    }
                    else
                    {
                        _rttVar = (3 * _rttVar + (_srtt - rtt).Duration()) / 4;
                        _srtt = (7 * _srtt + rtt) / 8;
                    }
                    TimeSpan owd = receiveAt - si.At;
                    _owd.Add(owd, now);
                    _far.Add(-owd, now);
                    TimeSpan minimumOwd = _owd.Minimum.Value;
                    sample = new CongestionSample(rtt, owd - minimumOwd, 0);
                    double weight = Math.Clamp(8 * (now - _heard).TotalSeconds / Math.Max(_srtt.TotalSeconds, 1e-9), 0.25, 1);
                    if (!_outKnown)
                    {
                        weight = 1;
                        _outKnown = true;
                    }
                    _out += TimeSpan.FromSeconds(weight * (owd - _out).TotalSeconds);
                    _queue = sample.Queue;
                    TimeSpan least = rate.LeastRtt;
                    if (least <= TimeSpan.Zero || rtt < least) least = rtt;
                    rs = rs with
                    {
                        Rtt = rtt,
                        SentAt = _epoch + si.At,
                        Out = least + sample.Queue,
                        Queue = sample.Queue,
                    };
                }
                si.Told = true;
                _sent[(int)(ack.Counter & (ulong)(_sent.Length - 1))] = si;
            }
            rs = rs with { Delivered = ack.Bytes };

            if (_haveLast && (ack.Bytes < _last.Bytes || ack.Packets < _last.Packets || ack.Number < _last.Number))
                return sample;

            if (hasSend)
            {
                if (TryGetTag(si.Tag, out SentTag tag))
                {
                    TimeSpan interval = tag.Clocked ? receiveAt - tag.RecvAt : now - _epoch - tag.SentAt;
                    interval = TimeSpan.FromTicks(Math.Max(interval.Ticks, (si.At - tag.SentAt).Ticks));
                TimeSpan floor = rate.MinRtt;
                if (floor <= TimeSpan.Zero) floor = TimeSpan.FromMilliseconds(1);
                TimeSpan half = floor / 2;
                if (interval > TimeSpan.Zero && ack.Bytes > tag.Delivered)
                {
                    // Match latest upstream: a short sample is never thrown away. The
                    // elapsed interval is raised to at least half the counted round trip,
                    // so a fast loopback that answers in under a millisecond still yields
                    // a real delivery rate instead of a permanently unknown path.
                    TimeSpan measured = interval > half ? interval : half;
                    rs = rs with { Rate = (ack.Bytes - tag.Delivered) / measured.TotalSeconds };
                }
                rs = rs with { PriorDelivered = tag.Delivered, AppLimited = tag.Limited, Cruised = tag.Phase == 1 };
                }
                if (si.Sum > _ackSum) _ackSum = si.Sum;
                _lastSentAt = si.At;
            }
            if (_limitedUntil > 0 && ack.Bytes > _limitedUntil) _limitedUntil = 0;
            bool advanced = !_haveLast || ack.Bytes > _last.Bytes || ack.Number > _last.Number;
            if (_haveLast || _first)
            {
                ulong sent = ack.Number - _last.Number;
                if (sent > 0)
                {
                    DecayLoss(now);
                    _lossSent += sent;
                    _lossRecv += ack.Packets - _last.Packets;
                    double own = Span(ack, ref sample);
                    sample = sample with { VanishedLength = _vanished };
                    double got = own * (ack.Packets - _last.Packets) / (double)sent;
                    _ownSent += own;
                    _ownRecv += got;
                    _lossCounted += sent;
                    for (int mark = 0; mark < _sinceSent.Length; mark++)
                    {
                        _sinceSent[mark] += own;
                        _sinceRecv[mark] += got;
                    }
                }
                else
                {
                    _late += ack.Packets - _last.Packets;
                }
            }
            else
            {
                DecayLoss(now);
            }
            _last = ack;
            _haveLast = true;
            _first = false;
            _heard = now;
            while (_oldest > 0)
            {
                if (_oldest > _newest || _sum == _ackSum)
                {
                    _oldest = 0;
                    break;
                }
                if (TryGetSent(_oldest, out SendInfo oldest) && oldest.Sum > _ackSum) break;
                _oldest++;
            }
            _retag = true;
            if (advanced)
                rate.ObserveAck(now, rs, (int)Math.Min(int.MaxValue, _sum - _ackSum));
            return sample;
        }
    }

    private double Span(CongestionAck ack, ref CongestionSample sample)
    {
        ulong from = _last.Number;
        ulong to = ack.Number;
        ulong sent = to - from;
        ulong owed = _late;
        ulong got = ack.Packets - _last.Packets + _late;
        ulong arrived = Math.Min(got, sent);
        _late = got - arrived;
        _vanished = 0;
        _fated += sent;
        _lost += sent - arrived;
        double share = (double)arrived / sent;
        double own = sent;
        if (_sent.Length == 0) return own;

        if (sent > (ulong)_sent.Length) from = to - (ulong)_sent.Length;
        ulong baseCounter = unchecked(ack.Counter - ack.Number);
        ulong known = 0;
        long bytes = 0;
        TimeSpan told = TimeSpan.MinValue;
        SendInfo previousSend = default;
        bool haveTold = _haveLast && TryGetSent(_last.Counter, out previousSend);
        if (haveTold) told = previousSend.At + TimeSpan.FromTicks((long)_last.HoldMicros * 10) + _rttVar;
        Span<double> phaseBytes = stackalloc double[5];
        Span<byte> cycleIds = stackalloc byte[16];
        Span<byte> cyclePhases = stackalloc byte[16];
        Span<double> cycleBytes = stackalloc double[16];
        int cycleCount = 0;
        for (ulong n = from + 1; n <= to; n++)
        {
            ulong ctr = unchecked(baseCounter + n);
            if (!TryGetSent(ctr, out SendInfo item)) continue;
            _lengths.Add(item.Bytes, haveTold && item.At <= told);
            known++;
            bytes += item.Bytes;
            byte phase = 3, cycle = 0;
            if (TryGetTag(item.Tag, out SentTag tag))
            {
                phase = tag.Phase;
                cycle = tag.Cycle;
                if (tag.Pushed) own -= 1;
            }
            phaseBytes[phase] += item.Bytes;
            if (cycle != 0 && phase <= 2)
            {
                int slot = -1;
                for (int i = 0; i < cycleCount; i++)
                    if (cycleIds[i] == cycle && cyclePhases[i] == phase) { slot = i; break; }
                if (slot < 0 && cycleCount < cycleIds.Length)
                {
                    slot = cycleCount++;
                    cycleIds[slot] = cycle;
                    cyclePhases[slot] = phase;
                }
                if (slot >= 0) cycleBytes[slot] += item.Bytes;
            }
        }
        long lostBytes = bytes - (long)(ack.Bytes - _last.Bytes);
        int lost = -1;
        if (known == sent && owed == 0)
        {
            if (got <= sent) lost = (int)Math.Min(int.MaxValue, sent - got);
            else if (got == sent + 1 && lostBytes < 0) _lengths.Came((int)Math.Min(int.MaxValue, -lostBytes));
        }
        _vanished = _lengths.Judge(lost, (int)Math.Clamp(lostBytes, int.MinValue, int.MaxValue));
        for (int phase = 0; phase < phaseBytes.Length; phase++)
        {
            double delivered = phaseBytes[phase] * share;
            double lostShare = phaseBytes[phase] - delivered;
            _rate.ObserveFate((byte)phase, delivered, lostShare);
            if (phase == 4) _rate.NoteResumeFate(delivered, lostShare);
        }
        for (int i = 0; i < cycleCount; i++)
        {
            double delivered = cycleBytes[i] * share;
            _rate.ObserveCycleFate(cycleIds[i], cyclePhases[i], delivered, cycleBytes[i] - delivered);
        }
        return own;
    }

    private void DecayLoss(DateTime now)
    {
        if (_lossAt != default)
        {
            double decay = Math.Exp(-(now - _lossAt).TotalSeconds / LossTau.TotalSeconds);
            _lossSent *= decay;
            _lossRecv *= decay;
            _ownSent *= decay;
            _ownRecv *= decay;
            for (int mark = 0; mark < _sinceSent.Length; mark++)
            {
                _sinceSent[mark] *= decay;
                _sinceRecv[mark] *= decay;
            }
        }
        _lossAt = now;
    }

    private static double FractionLost(double sent, double received)
    {
        if (sent <= 0) return 0;
        return Math.Clamp(1 - received / sent, 0, 1);
    }

    public (double Loss, bool HasValue) Loss
    {
        get
        {
            lock (_gate) return (FractionLost(_lossSent, _lossRecv), _lossSent >= MinimumLossPackets);
        }
    }

    public (double Loss, double Packets) OwnLoss
    {
        get { lock (_gate) return (FractionLost(_ownSent, _ownRecv), _ownSent); }
    }

    /// <summary>The number of packets the lifetime loss estimate has counted, without ageing.</summary>
    public double LossCounted
    {
        get { lock (_gate) return _lossCounted; }
    }

    /// <summary>Restarts one of sixteen loss-since counters, for comparing paths over the same interval.</summary>
    public void Mark(int index)
    {
        if (index < 0 || index >= _sinceSent.Length) throw new ArgumentOutOfRangeException(nameof(index));
        lock (_gate)
        {
            _changes++;
            _sinceSent[index] = 0;
            _sinceRecv[index] = 0;
        }
    }

    /// <summary>OwnLoss counted from the latest Mark(index), aged with the ordinary loss estimate.</summary>
    public (double Loss, double Packets) LossSince(int index)
    {
        if (index < 0 || index >= _sinceSent.Length) throw new ArgumentOutOfRangeException(nameof(index));
        lock (_gate) return (FractionLost(_sinceSent[index], _sinceRecv[index]), _sinceSent[index]);
    }

    public TimeSpan MinRtt
    {
        get { lock (_gate) return _rate.LeastRtt; }
    }

    public double Bandwidth
    {
        get { lock (_gate) return _rate.Bandwidth; }
    }

    public TimeSpan Srtt
    {
        get { lock (_gate) return _srtt; }
    }

    public int Cwnd
    {
        get { lock (_gate) return _rate.Cwnd; }
    }

    public double PacingRate
    {
        get { lock (_gate) return _rate.PacingRate(_srtt); }
    }

    public (TimeSpan Least, TimeSpan Most, bool Known) Out
    {
        get
        {
            lock (_gate)
            {
                var near = _owd.Minimum;
                var far = _far.Minimum;
                if (!near.HasValue || !far.HasValue) return (TimeSpan.Zero, TimeSpan.Zero, false);
                return (near.Value, -far.Value, true);
            }
        }
    }

    /// <summary>Marks the path as having something waiting: returns true when the sender is held to be app-limited.</summary>
    public bool Offer(int waitingBytes, DateTime now)
    {
        lock (_gate)
        {
            _changes++;
            _told = true;
            int inflight = (int)Math.Min(int.MaxValue, _sum - _ackSum);
            if (waitingBytes < 0)
            {
                TimeSpan srtt = _srtt > TimeSpan.Zero ? _srtt : TimeSpan.FromMilliseconds(300);
                bool held = _heldAt != default && now - _heldAt < srtt;
                if (held) _rate.CheckResume(now, _rate.InitialWindow + 1);
                else if (_rate.ResumeState == CongestionResumeState.Unvalidated) _rate.CheckResume(now, 0);
                bool queued = _rate.MinRtt > TimeSpan.Zero && _queue > TimeSpan.FromSeconds(_rate.MinRtt.TotalSeconds * 0.25) + TimeSpan.FromMilliseconds(2);
                if (held || queued || _rate.MinRtt == TimeSpan.Zero) _limitedUntil = 0;
                else _limitedUntil = Math.Max(_limitedUntil, _last.Bytes + (ulong)Math.Max(0, inflight) + 1);
            }
            else
            {
                ulong waiting = (ulong)Math.Max(0, waitingBytes);
                _rate.CheckResume(now, waitingBytes);
                double bw = _rate.Bandwidth;
                if ((bw > 0 && (ulong)Math.Max(0, inflight) + waiting < (ulong)Math.Max(0, _rate.Bdp)) ||
                    (bw <= 0 && waiting < (ulong)_mss && inflight < _rate.Cwnd))
                    _limitedUntil = Math.Max(_limitedUntil, _last.Bytes + (ulong)Math.Max(0, inflight) + waiting + 1);
            }
            return _limitedUntil > 0;
        }
    }

    public bool Offer(DateTime now) => Offer(-1, now);

    public void Held(DateTime now)
    {
        lock (_gate)
        {
            _changes++;
            _heldAt = now;
            _limitedUntil = 0;
        }
    }

    /// <summary>Returns what this path measured so a later session can resume carefully, if bandwidth and a round trip are known.</summary>
    public bool TryRetainResume(out CongestionResumeHint hint)
    {
        lock (_gate)
        {
            double bandwidth = _rate.Bandwidth;
            TimeSpan minRtt = _rate.LeastRtt;
            if (bandwidth <= 0 || minRtt <= TimeSpan.Zero)
            {
                hint = default;
                return false;
            }
            hint = new CongestionResumeHint(
                bandwidth, minRtt, _rate.FateRuns > 0 ? _rate.LossDown : 0,
                FractionLost(_lossSent, _lossRecv), !_rate.Filled);
            return true;
        }
    }

    /// <summary>Seeds careful resume from an earlier session's measurement; only a new controller without a prior hint accepts it.</summary>
    public void Resume(CongestionResumeHint hint)
    {
        lock (_gate)
        {
            _changes++;
            _rate.StartResume(hint);
        }
    }

    public void Dry()
    {
        lock (_gate)
        {
            _changes++;
            int inflight = (int)Math.Min(int.MaxValue, _sum - _ackSum);
            _limitedUntil = _last.Bytes + (ulong)Math.Max(0, inflight) + 1;
        }
    }

    public void Gap(TimeSpan duration)
    {
        lock (_gate)
        {
            _changes++;
            _rate.Gap(duration);
        }
    }

    public void Still(DateTime until)
    {
        lock (_gate)
        {
            _changes++;
            _rate.Still(until);
        }
    }

    public void Seed(TimeSpan rtt)
    {
        lock (_gate)
        {
            _changes++;
            if (_srtt != TimeSpan.Zero) return;
            _srtt = rtt;
            _rttVar = rtt / 2;
            _seeded = true;
        }
    }

    public void SkipOutage()
    {
        lock (_gate)
        {
            _haveLast = false;
            _first = false;
            _retag = true;
            _changes++;
            _rate.AbandonResumeOnOutage();
        }
    }

    public void Reset()
    {
        lock (_gate)
        {
            _changes++;
            _hasEpoch = false;
            _epoch = default;
            _rate = new CongestionRateController(_mss, _random);
            _sent = Array.Empty<SendInfo>();
            _tags = Array.Empty<SentTag>();
            _currentTag = default;
            _retag = true;
            _sum = _ackSum = _newest = _oldest = 0;
            _last = default;
            _haveLast = false;
            _first = true;
            _limitedUntil = 0;
            _heldAt = default;
            _told = false;
            _srtt = _rttVar = TimeSpan.Zero;
            _seeded = false;
            _lastSentAt = TimeSpan.Zero;
            _out = TimeSpan.Zero;
            _outKnown = false;
            _queue = TimeSpan.Zero;
            _lastRtt = TimeSpan.Zero;
            _wentAt = TimeSpan.Zero;
            _heard = default;
            _late = 0;
            _vanished = 0;
            _lossSent = _lossRecv = _ownSent = _ownRecv = 0;
            _lossCounted = 0;
            Array.Clear(_sinceSent);
            Array.Clear(_sinceRecv);
            _lossAt = default;
            _fated = _lost = 0;
            _rttSamples = 0;
            _owd.Reset();
            _far.Reset();
            _lengths = new CongestionLengthTracker();
        }
    }

    public CongestionView View()
    {
        lock (_gate)
        {
            int inflight = (int)Math.Min(int.MaxValue, _sum - _ackSum);
            var outWindow = Out;
            return new CongestionView(
                _srtt, _rttVar, _lastRtt, _rate.LeastRtt, _queue, outWindow.Least, outWindow.Most, outWindow.Known,
                _ownSent > 0 ? FractionLost(_ownSent, _ownRecv) : 0, _ownSent,
                inflight, _rate.Cwnd, InitialWindow, _rate.PacingRate(_srtt), _rate.Bandwidth, _rate.Bdp,
                _haveLast, _told, _last.Bytes, _fated, _lost, _lengths.Passes, _lengths.Drops, _vanished,
                _limitedUntil, _rate.StillUntil, _changes, _rate.Snapshot(_srtt));
        }
    }
}
