using System.Globalization;
using System.Text;
using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry.Report;

/// <summary>One path's measured account at one look. A null measurement means unknown, never zero.</summary>
public readonly record struct ScorecardPathSample
{
    public byte Id { get; init; }
    public bool Active { get; init; }
    public bool CarriesIn { get; init; }
    /// <summary>Smoothed round trip, excluding this end's send queue, when measured.</summary>
    public TimeSpan? Srtt { get; init; }
    /// <summary>Smoothed RTT variation; null until at least two RTT samples exist.</summary>
    public TimeSpan? RttVariation { get; init; }
    /// <summary>This end's queue inferred from RTT above the path's lowest RTT.</summary>
    public TimeSpan? Queue { get; init; }
    /// <summary>Full-path capacity in bytes per second when measured with the path full.</summary>
    public double? CapacityBytesPerSecond { get; init; }
    /// <summary>True when capacity came from a full-path measurement; false means only a lower bound (application limited).</summary>
    public bool CapacityIsFull { get; init; }
    /// <summary>Outbound wire loss before repair, 0..1; null when not measured.</summary>
    public double? LossOut { get; init; }
    /// <summary>Inbound wire loss before repair, 0..1; null when not measured.</summary>
    public double? LossIn { get; init; }
    /// <summary>Cumulative bytes received on the path.</summary>
    public ulong Came { get; init; }
    /// <summary>Cumulative bytes sent on the path.</summary>
    public ulong Went { get; init; }
}

/// <summary>Cumulative application datagram accounts for one session; outer stream frames are excluded.</summary>
public readonly record struct ScorecardDatagramSample
{
    /// <summary>Highest peer application sequence observed plus one.</summary>
    public ulong PeerSent { get; init; }
    /// <summary>Distinct application datagrams delivered.</summary>
    public ulong Delivered { get; init; }
    /// <summary>Delivered application datagrams whose delivery depended on a FEC-rebuilt frame.</summary>
    public ulong Rebuilt { get; init; }
}

/// <summary>Everything the scorecard needs for one look at one live session.</summary>
public readonly record struct ScorecardSample
{
    public DateTimeOffset At { get; init; }
    public IReadOnlyList<ScorecardPathSample>? Paths { get; init; }
    /// <summary>True only when every way to the peer was asked and did not answer.</summary>
    public bool Silent { get; init; }
    public ScorecardDatagramSample? Datagrams { get; init; }
    public WindowRange Window { get; init; }
    /// <summary>Monotonic generation assigned by the live sampler; a changed value denotes a replacement session.</summary>
    public long SessionGeneration { get; init; }
}

/// <summary>
/// Aggregates one report interval from measured path and datagram accounts. Delay and loss feed
/// the public formula: 100 - (delay/15ms + loss/1%) averaged over time, with a silent second
/// costing 100. Unknown measurements remain unknown and the score is unavailable until a timed
/// round trip exists. Rate peaks are one observation apart (one second at the default cadence).
/// Not thread-safe; one instance belongs to one reporting loop.
/// </summary>
public sealed class ScorecardAggregator
{
    private readonly DateTimeOffset _openedAt;
    private readonly Dictionary<byte, PathState> _pathStates = new();
    private readonly List<byte> _pathOrder = new();
    private Tally _closed;
    private LinkState _previousState;
    private bool _hasPreviousState;
    private DateTimeOffset _previousAt;
    private bool _lastSilent;
    private int _outages;
    private int _observationCount;
    private WindowRange _window;
    private DatagramTotals _datagrams;
    private bool _hasDatagrams;
    private bool _datagramBaseline;
    private ulong _lastPeerSent, _lastDelivered, _lastRebuilt;

    public ScorecardAggregator(DateTimeOffset openedAt) => _openedAt = openedAt;

    public int Outages => _outages;

    /// <summary>Adds one look; its time holds until the next look or until scoring at now.</summary>
    public void Observe(ScorecardSample sample)
    {
        if (_observationCount > 0 && sample.At < _previousAt)
            throw new ArgumentException("scorecard observations must not go backwards in time", nameof(sample));
        double seconds = _observationCount > 0 ? Math.Max((sample.At - _previousAt).TotalSeconds, 0) : 0;
        LinkState state = EvaluateLinkState(sample);
        if (_hasPreviousState) _closed.Add(_previousState, seconds);
        if (sample.Silent && !_lastSilent) _outages++;
        _lastSilent = sample.Silent;
        _previousState = state;
        _hasPreviousState = true;
        if (sample.Paths is not null)
        {
            foreach (ScorecardPathSample path in sample.Paths)
            {
                if (!_pathStates.TryGetValue(path.Id, out PathState? account))
                {
                    account = new PathState(sample.At, path.Id);
                    _pathStates.Add(path.Id, account);
                    _pathOrder.Add(path.Id);
                }
                account.Include(path, seconds, _observationCount > 0);
            }
        }
        _window = sample.Window;
        if (sample.Datagrams is ScorecardDatagramSample datagrams) RecordDatagrams(datagrams, _observationCount > 0);
        _previousAt = sample.At;
        _observationCount++;
    }

    /// <summary>Computes the time-weighted score for this interval at the supplied instant.</summary>
    public bool TryGetScore(DateTimeOffset now, out int score)
    {
        score = 0;
        if (!_hasPreviousState) return false;
        Tally tally = _closed;
        tally.Add(_previousState, Math.Max((now - _previousAt).TotalSeconds, 0));
        return tally.TryScore(out score);
    }

    /// <summary>Renders the interval scorecard. Missing quantities are named, not printed as zeros.</summary>
    public string Render(DateTimeOffset now)
    {
        TimeSpan elapsed = now > _openedAt ? now - _openedAt : TimeSpan.Zero;
        string elapsedText = GoFormat.Duration(GoFormat.RoundDuration(elapsed, TimeSpan.FromSeconds(1)));
        var output = new StringBuilder();
        output.Append("\n═══ tsubasa scorecard · ran ").Append(elapsedText).Append(" ═══\n");
        if (_observationCount == 0)
        {
            output.Append("no samples recorded\nSCORE unavailable\n");
            return output.ToString();
        }
        _pathOrder.Sort();
        foreach (byte id in _pathOrder) RenderPath(output, _pathStates[id], now);
        RenderDatagrams(output);
        Tally health = _closed;
        health.Add(_previousState, Math.Max((now - _previousAt).TotalSeconds, 0));
        RenderAvailability(output, health);
        output.Append("window ").Append(_window.IsActive
            ? "detected: payload [" + _window.Lo.ToString(CultureInfo.InvariantCulture) + "," + _window.Hi.ToString(CultureInfo.InvariantCulture) + "] bytes"
            : "none detected").Append('\n');
        if (TryGetScore(now, out int score)) output.Append("SCORE ").Append(score.ToString(CultureInfo.InvariantCulture)).Append("/100\n");
        else output.Append("SCORE unavailable (no round-trip measurement)\n");
        return output.ToString();
    }

    private static LinkState EvaluateLinkState(in ScorecardSample sample)
    {
        var paths = new List<PathSample>();
        if (sample.Paths is not null)
        {
            foreach (ScorecardPathSample path in sample.Paths)
            {
                paths.Add(new PathSample
                {
                    Id = path.Id, Active = path.Active, CarriesIn = path.CarriesIn,
                    Srtt = path.Srtt ?? TimeSpan.Zero, RttVar = path.RttVariation ?? TimeSpan.Zero,
                    OutKnown = path.LossOut.HasValue, LossOut = path.LossOut ?? 0,
                    InKnown = path.LossIn.HasValue, LossIn = path.LossIn ?? 0,
                });
            }
        }
        return LinkState.Evaluate(new ReportSample { At = sample.At, Paths = paths, Silent = sample.Silent });
    }

    private void RecordDatagrams(in ScorecardDatagramSample d, bool baseline)
    {
        if (_datagramBaseline)
        {
            _datagrams.PeerSent += Delta(d.PeerSent, _lastPeerSent);
            _datagrams.Delivered += Delta(d.Delivered, _lastDelivered);
            _datagrams.Rebuilt += Delta(d.Rebuilt, _lastRebuilt);
        }
        _datagramBaseline = true;
        _hasDatagrams = true;
        _lastPeerSent = d.PeerSent;
        _lastDelivered = d.Delivered;
        _lastRebuilt = d.Rebuilt;
    }

    private static ulong Delta(ulong current, ulong previous) => current >= previous ? current - previous : current;

    private void RenderPath(StringBuilder output, PathState path, DateTimeOffset now)
    {
        output.Append("path ").Append(path.Id.ToString(CultureInfo.InvariantCulture)).Append(path.Active ? "*" : " ").Append(" · ");
        output.Append(path.Srtt is TimeSpan rtt ? "own " + WireDuration(rtt) : "own RTT not measured");
        output.Append(" · ").Append(path.Queue is TimeSpan queue ? "this end's queue " + WireDuration(queue) : "queue not measured");
        output.Append(" · ").Append(path.RttVariation is TimeSpan variation ? "varies ±" + WireDuration(variation) : "variation not measured");
        if (path.CapacityBytesPerSecond is double capacity && capacity > 0)
            output.Append(" · way out ").Append(path.CapacityIsFull ? "" : "at least ").Append(Megabits(capacity)).Append(" Mbit/s (" ).Append(path.CapacityIsFull ? "full" : "never full").Append(')');
        else output.Append(" · way out capacity not measured");
        output.Append('\n');
        if (path.InRateMeasured)
            output.Append("    came ").Append(Megabits(path.ReceivedPeak)).Append(" Mbit/s at most in a second (").Append(path.AverageReceived).Append(" on average)");
        else output.Append("    came rate not measured");
        if (path.OutRateMeasured)
            output.Append(" · went ").Append(Megabits(path.SentPeak)).Append(" Mbit/s at most (").Append(path.AverageSent).Append(" on average)\n");
        else output.Append(" · went rate not measured\n");
        if (!path.LossOut.HasValue && !path.LossIn.HasValue)
            output.Append("    wire loss before repair not measured\n");
        else
            output.Append("    wire loss before repair: ").Append(path.LossOut is double lo ? GoFormat.Fixed(lo * 100, 2) + "% of what was sent" : "outbound not measured")
                .Append(", ").Append(path.LossIn is double li ? GoFormat.Fixed(li * 100, 2) + "% of what came" : "inbound not measured").Append('\n');
    }

    private void RenderDatagrams(StringBuilder output)
    {
        if (!_hasDatagrams || _datagrams.PeerSent == 0)
        {
            output.Append("datagrams no numbered application traffic measured\n");
            return;
        }
        ulong sent = _datagrams.PeerSent;
        ulong delivered = _datagrams.Delivered;
        ulong rebuilt = Math.Min(_datagrams.Rebuilt, delivered);
        ulong lostAfter = delivered >= sent ? 0 : Math.Min(sent - delivered, sent);
        ulong before = Math.Min(sent, lostAfter + rebuilt);
        output.Append("datagrams ").Append(delivered.ToString(CultureInfo.InvariantCulture)).Append(" received · ")
            .Append(rebuilt.ToString(CultureInfo.InvariantCulture)).Append(" rebuilt by repair · ")
            .Append(Share(lostAfter, sent)).Append("% lost after it (").Append(Share(before, sent)).Append("% before)\n");
    }

    private static string Share(ulong part, ulong whole) => whole == 0 ? "n/a" : GoFormat.Fixed(Math.Clamp((double)part / whole * 100, 0, 100), 2);

    private static void RenderAvailability(StringBuilder output, Tally health)
    {
        double total = health.Up + health.Down;
        if (total <= 0)
        {
            output.Append("available time not measured\n");
            return;
        }
        string duration = GoFormat.Duration(GoFormat.RoundDuration(TimeSpan.FromSeconds(total), TimeSpan.FromSeconds(1)));
        if (health.Down > 0)
            output.Append("available ").Append(GoFormat.Duration(GoFormat.RoundDuration(TimeSpan.FromSeconds(health.Up), TimeSpan.FromSeconds(1))))
                .Append(" of ").Append(duration).Append(" measured (").Append(GoFormat.Fixed(health.Down, 0)).Append("s unavailable)\n");
        else output.Append("available all of ").Append(duration).Append(" measured\n");
    }

    private static string WireDuration(TimeSpan value)
    {
        double ms = Math.Max(value.TotalMilliseconds, 0);
        return ms > 0 && ms < 1000 ? ms.ToString("0.#", CultureInfo.InvariantCulture) + "ms" : GoFormat.Duration(GoFormat.RoundDuration(value, TimeSpan.FromMilliseconds(1)));
    }

    private static string Megabits(double bytesPerSecond) => GoFormat.Fixed(bytesPerSecond * 8 / 1e6, 1);

    private struct DatagramTotals { public ulong PeerSent, Delivered, Rebuilt; }

    private sealed class PathState
    {
        private int _rateSeconds;
        private double _rateTime;
        private double _lossOutSum, _lossInSum;
        private int _lossOutCount, _lossInCount;
        private ByteCounter _came, _went;
        private double _receivedPeak, _sentPeak;

        public PathState(DateTimeOffset firstAt, byte id) { Id = id; }

        public byte Id { get; }
        public bool Active { get; private set; }
        public TimeSpan? Srtt { get; private set; }
        public TimeSpan? RttVariation { get; private set; }
        public TimeSpan? Queue { get; private set; }
        public double? CapacityBytesPerSecond { get; private set; }
        public bool CapacityIsFull { get; private set; }
        public double? LossOut => _lossOutCount > 0 ? _lossOutSum / _lossOutCount : null;
        public double? LossIn => _lossInCount > 0 ? _lossInSum / _lossInCount : null;
        public bool InRateMeasured => _rateSeconds > 0;
        public bool OutRateMeasured => _rateSeconds > 0;
        public double ReceivedPeak => _receivedPeak;
        public double SentPeak => _sentPeak;
        public string AverageReceived => GoFormat.Fixed((double)_came.Total * 8 / 1e6 / Math.Max(_rateTime, 1), 1);
        public string AverageSent => GoFormat.Fixed((double)_went.Total * 8 / 1e6 / Math.Max(_rateTime, 1), 1);

        public void Include(in ScorecardPathSample path, double seconds, bool measureRates)
        {
            Active = path.Active;
            if (path.Srtt.HasValue) Srtt = path.Srtt;
            if (path.RttVariation.HasValue) RttVariation = path.RttVariation;
            if (path.Queue.HasValue) Queue = path.Queue;
            if (path.CapacityBytesPerSecond is double capacity && capacity > 0)
            {
                CapacityBytesPerSecond = capacity;
                CapacityIsFull = path.CapacityIsFull;
            }
            if (path.LossOut is double lo) { _lossOutSum += Math.Clamp(lo, 0, 1); _lossOutCount++; }
            if (path.LossIn is double li) { _lossInSum += Math.Clamp(li, 0, 1); _lossInCount++; }
            ulong cameDelta = _came.Advance(path.Came);
            ulong wentDelta = _went.Advance(path.Went);
            if (measureRates && seconds > 0)
            {
                _receivedPeak = Math.Max(_receivedPeak, cameDelta / seconds);
                _sentPeak = Math.Max(_sentPeak, wentDelta / seconds);
                _rateSeconds++;
                _rateTime += seconds;
            }
        }
    }

    private struct ByteCounter
    {
        private bool _primed;
        private ulong _last;
        public ulong Total { get; private set; }
        public ulong Advance(ulong reading)
        {
            if (!_primed) { _primed = true; _last = reading; return 0; }
            ulong delta = reading >= _last ? reading - _last : 0;
            _last = reading;
            Total += delta;
            return delta;
        }
    }
}
