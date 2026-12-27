using System.Globalization;
using System.Text;
using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry.Report;

/// <summary>
/// Tracks live measurements for one reporting interval. Observations feed a time ledger for
/// availability and link quality, a summary for each path, delta-only datagram totals, and an
/// optional hop chain; rendering evaluates those structures at a supplied instant. A card is
/// owned by one polling loop and is not thread-safe.
/// </summary>
public sealed class ScoreCard
{
    private static readonly TimeSpan Millisecond = TimeSpan.FromMilliseconds(1);
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private readonly DateTimeOffset _openedAt;
    private readonly Dictionary<byte, PathSummary> _pathSummaries = new();
    private readonly HealthLedger _health = new();
    private DatagramTotals _datagrams;
    private Dictionary<int, HopSummary>? _hopSummaries;
    private WindowRange _dropWindow;
    private DateTimeOffset _previousObservationAt;
    private bool _hasPreviousObservation;
    private int _observationCount;

    /// <summary>Creates an empty card whose elapsed time starts at <paramref name="now"/>.</summary>
    public ScoreCard(DateTimeOffset now)
    {
        _openedAt = now;
    }

    /// <summary>
    /// Adds one observation. The first observation seeds every counter baseline; later
    /// observations add elapsed time, counter deltas and path readings.
    /// </summary>
    public void Observe(ReportSample sample)
    {
        TimeSpan interval = _hasPreviousObservation ? sample.At - _previousObservationAt : TimeSpan.Zero;
        _health.Record(sample);
        _datagrams.Record(sample);
        _observationCount++;
        if (sample.Paths is not null)
        {
            bool measureRates = _observationCount > 1;
            double seconds = interval.TotalSeconds;
            foreach (PathSample path in sample.Paths)
            {
                if (!_pathSummaries.TryGetValue(path.Id, out PathSummary? summary))
                {
                    summary = new PathSummary(sample.At);
                    _pathSummaries.Add(path.Id, summary);
                }
                summary.Include(path, measureRates, seconds);
            }
        }
        _dropWindow = sample.Window;
        _previousObservationAt = sample.At;
        _hasPreviousObservation = true;
    }

    /// <summary>
    /// Adds the latest per-hop readings. Each hop retains its lowest positive round trip,
    /// its highest bottleneck rate, and its most recent loss and drop window.
    /// </summary>
    public void ObserveHops(IReadOnlyList<HopSample> samples)
    {
        ArgumentNullException.ThrowIfNull(samples);
        if (samples.Count == 0) return;
        _hopSummaries ??= new Dictionary<int, HopSummary>();
        foreach (HopSample sample in samples)
        {
            if (!_hopSummaries.TryGetValue(sample.Hop, out HopSummary? summary))
            {
                summary = new HopSummary();
                _hopSummaries.Add(sample.Hop, summary);
            }
            summary.Include(sample);
        }
    }

    /// <summary>
    /// Evaluates the health ledger at <paramref name="now"/> and returns a score out of 100.
    /// Returns false while no timed round-trip observation is available.
    /// </summary>
    public bool TryGetScore(DateTimeOffset now, out int score)
    {
        score = 0;
        if (_observationCount == 0) return false;
        return _health.At(now).TryScore(out score);
    }

    /// <summary>Renders the interval report as of <paramref name="now"/>.</summary>
    public string Render(DateTimeOffset now)
    {
        string elapsedText = GoFormat.Duration(GoFormat.RoundDuration(now - _openedAt, Second));
        var output = new StringBuilder();
        output.Append("\n[tsubasa link report] elapsed ").Append(elapsedText).Append('\n');
        if (_observationCount == 0)
        {
            output.Append("  no samples recorded\n");
            return output.ToString();
        }

        Tally health = _health.At(now);
        foreach (byte id in _pathSummaries.Keys.Order()) AppendPath(output, id, _pathSummaries[id], now);
        AppendDatagrams(output);
        AppendReachability(output, health, elapsedText);
        output.Append("  drop-window  ").Append(DescribeWindow(_dropWindow));
        if (_dropWindow.IsActive) output.Append(" (bypassed)");
        output.Append('\n');
        AppendHopChain(output);
        AppendScore(output, health);
        return output.ToString();
    }

    private static void AppendPath(StringBuilder output, byte id, PathSummary path, DateTimeOffset now)
    {
        string mark = path.ActiveSamples > 0 ? "*" : " ";
        int samples = Math.Max(path.SampleCount, 1);
        string egress;
        if (path.LoadedRate > 0)
            egress = Megabits(path.LoadedRate) + " Mbit/s (saturated)";
        else if (path.ObservedRate > 0)
            egress = "≥ " + Megabits(path.ObservedRate) + " Mbit/s (unsaturated)";
        else
            egress = "not measured";

        output.Append("  path ").Append(id.ToString(CultureInfo.InvariantCulture)).Append(mark)
            .Append("    base-rtt ").Append(GoFormat.Duration(GoFormat.RoundDuration(path.LowestRtt, Millisecond)))
            .Append(" | local-queue ").Append(GoFormat.Duration(GoFormat.DivideAndRound(path.QueueSum, samples, Millisecond)))
            .Append(" | jitter ±").Append(GoFormat.Duration(GoFormat.DivideAndRound(path.JitterSum, samples, Millisecond)))
            .Append(" | egress ").Append(egress).Append('\n');

        double span = Math.Max((now - path.FirstSeenAt).TotalSeconds, 1);
        output.Append("             inbound peak ").Append(Megabits(path.ReceivedPeak))
            .Append(" Mbit/s, average ").Append(AverageMegabits(path.ReceivedTotal, span))
            .Append(" Mbit/s | outbound peak ").Append(Megabits(path.SentPeak))
            .Append(" Mbit/s, average ").Append(AverageMegabits(path.SentTotal, span))
            .Append(" Mbit/s\n");

        output.Append("             pre-repair loss: outbound ").Append(LossShare(path.OutboundLossSum, path.OutboundLossSamples))
            .Append(", inbound ").Append(LossShare(path.InboundLossSum, path.InboundLossSamples)).Append('\n');
    }

    private void AppendDatagrams(StringBuilder output)
    {
        if (_datagrams.Sent == 0)
        {
            output.Append("  datagrams  no delta-measured traffic (stream retransmits are excluded)\n");
            return;
        }
        double sent = _datagrams.Sent;
        double lost = Math.Min(Math.Max(1 - (double)_datagrams.Delivered / sent, 0), 1);
        double before = Math.Min(lost + (double)_datagrams.Repaired / sent, 1);
        output.Append("  datagrams  delivered=").Append(_datagrams.Delivered.ToString(CultureInfo.InvariantCulture))
            .Append(", repaired=").Append(_datagrams.Repaired.ToString(CultureInfo.InvariantCulture))
            .Append(", loss=").Append(GoFormat.Fixed(lost * 100, 2))
            .Append("% post-repair (").Append(GoFormat.Fixed(before * 100, 2)).Append("% pre-repair)\n");
    }

    private void AppendReachability(StringBuilder output, Tally health, string elapsedText)
    {
        if (health.Down > 0)
        {
            output.Append("  reachability  ")
                .Append(GoFormat.Fixed(health.Up / (health.Up + health.Down) * 100, 1))
                .Append("% over ").Append(elapsedText)
                .Append(" (outages=").Append(_health.Outages.ToString(CultureInfo.InvariantCulture))
                .Append(", offline=").Append(GoFormat.Fixed(health.Down, 0)).Append("s)\n");
        }
        else
        {
            output.Append("  reachability  full for ").Append(elapsedText).Append('\n');
        }
    }

    private void AppendHopChain(StringBuilder output)
    {
        if (_hopSummaries is null || _hopSummaries.Count == 0) return;
        int highest = 0;
        foreach (int hop in _hopSummaries.Keys) if (hop > highest) highest = hop;
        output.Append("  hop chain  ").Append(_hopSummaries.Count.ToString(CultureInfo.InvariantCulture))
            .Append(" segment(s) from the client\n");
        for (int hop = 0; hop <= highest; hop++)
        {
            if (!_hopSummaries.TryGetValue(hop, out HopSummary? summary)) continue;
            output.Append("    hop ").Append((hop + 1).ToString(CultureInfo.InvariantCulture))
                .Append("  rtt ").Append(GoFormat.Duration(GoFormat.RoundDuration(summary.LowestRtt, Millisecond)))
                .Append(" | loss ").Append(GoFormat.Fixed(summary.LastLoss * 100, 2))
                .Append("% | rate ").Append(Megabits(summary.PeakBytesPerSecond))
                .Append(" Mbit/s | window ").Append(DescribeWindow(summary.Window)).Append('\n');
        }
    }

    private static void AppendScore(StringBuilder output, Tally health)
    {
        if (health.TryScore(out int score))
            output.Append("  overall score  ").Append(score.ToString(CultureInfo.InvariantCulture)).Append(" / 100\n");
        else
            output.Append("  overall score  unavailable (no round-trip measurements)\n");
    }

    private static string DescribeWindow(WindowRange range)
    {
        if (!range.IsActive) return "inactive";
        return "IP-size [" + (range.Lo + 28).ToString(CultureInfo.InvariantCulture)
            + "," + (range.Hi + 28).ToString(CultureInfo.InvariantCulture) + "]";
    }

    private static string LossShare(double sum, int count) =>
        count == 0 ? "n/a" : GoFormat.Fixed(sum / count * 100, 2) + "%";

    private static string Megabits(double bytesPerSecond) => GoFormat.Fixed(bytesPerSecond * 8 / 1e6, 1);

    private static string AverageMegabits(ulong bytes, double seconds) =>
        GoFormat.Fixed((double)bytes * 8 / 1e6 / seconds, 1);

    /// <summary>Reads cumulative byte counters and keeps only forward movement, discarding resets.</summary>
    private struct ByteCounter
    {
        private bool _primed;
        private ulong _last;
        public ulong Total { get; private set; }

        public ulong Advance(ulong reading)
        {
            if (!_primed)
            {
                _primed = true;
                _last = reading;
                return 0;
            }
            ulong delta = reading >= _last ? reading - _last : 0;
            _last = reading;
            Total += delta;
            return delta;
        }
    }

    /// <summary>Datagram counters treat a lower reading as a fresh count rather than a wrap.</summary>
    private struct DatagramTotals
    {
        private bool _primed;
        private ulong _lastSent;
        private ulong _lastDelivered;
        private ulong _lastRepaired;
        public ulong Sent { get; private set; }
        public ulong Delivered { get; private set; }
        public ulong Repaired { get; private set; }

        public void Record(in ReportSample sample)
        {
            if (_primed)
            {
                Sent += Delta(sample.Sent, _lastSent);
                Delivered += Delta(sample.Delivered, _lastDelivered);
                Repaired += Delta(sample.Recovered, _lastRepaired);
            }
            _primed = true;
            _lastSent = sample.Sent;
            _lastDelivered = sample.Delivered;
            _lastRepaired = sample.Recovered;
        }

        private static ulong Delta(ulong current, ulong previous) => current < previous ? current : current - previous;
    }

    /// <summary>
    /// Closes each elapsed interval under the previous link state and holds the latest state
    /// open for evaluation at an arbitrary instant. Also counts entries into a silent state.
    /// </summary>
    private sealed class HealthLedger
    {
        private Tally _closed;
        private DateTimeOffset _previousAt;
        private LinkState _previousState;
        private bool _started;
        private bool _lastSilent;
        private int _outages;

        public int Outages => _outages;

        public void Record(in ReportSample sample)
        {
            if (_started) _closed.Add(_previousState, (sample.At - _previousAt).TotalSeconds);
            if (sample.Silent && !_lastSilent) _outages++;
            _lastSilent = sample.Silent;
            _previousState = LinkState.Evaluate(sample);
            _previousAt = sample.At;
            _started = true;
        }

        public Tally At(DateTimeOffset now)
        {
            Tally snapshot = _closed;
            if (_started) snapshot.Add(_previousState, (now - _previousAt).TotalSeconds);
            return snapshot;
        }
    }

    private sealed class PathSummary
    {
        private int _sampleCount;
        private int _activeSamples;
        private TimeSpan _lowestRtt;
        private TimeSpan _queueSum;
        private TimeSpan _jitterSum;
        private double _loadedRate;
        private double _observedRate;
        private double _outboundLossSum;
        private int _outboundLossSamples;
        private double _inboundLossSum;
        private int _inboundLossSamples;
        private ByteCounter _received;
        private ByteCounter _sent;
        private double _receivedPeak;
        private double _sentPeak;

        public PathSummary(DateTimeOffset firstSeenAt)
        {
            FirstSeenAt = firstSeenAt;
        }

        public DateTimeOffset FirstSeenAt { get; }
        public int SampleCount => _sampleCount;
        public int ActiveSamples => _activeSamples;
        public TimeSpan LowestRtt => _lowestRtt;
        public TimeSpan QueueSum => _queueSum;
        public TimeSpan JitterSum => _jitterSum;
        public double LoadedRate => _loadedRate;
        public double ObservedRate => _observedRate;
        public double OutboundLossSum => _outboundLossSum;
        public int OutboundLossSamples => _outboundLossSamples;
        public double InboundLossSum => _inboundLossSum;
        public int InboundLossSamples => _inboundLossSamples;
        public ulong ReceivedTotal => _received.Total;
        public ulong SentTotal => _sent.Total;
        public double ReceivedPeak => _receivedPeak;
        public double SentPeak => _sentPeak;

        public void Include(PathSample path, bool measureRates, double intervalSeconds)
        {
            _sampleCount++;
            if (path.Active) _activeSamples++;
            if (path.MinRtt > TimeSpan.Zero && (_lowestRtt == TimeSpan.Zero || path.MinRtt < _lowestRtt)) _lowestRtt = path.MinRtt;
            _queueSum += path.Queue;
            _jitterSum += path.RttVar;
            if (path.Pressed) _loadedRate = Math.Max(_loadedRate, path.Rate);
            else _observedRate = Math.Max(_observedRate, path.Rate);
            if (path.OutKnown)
            {
                _outboundLossSum += path.LossOut;
                _outboundLossSamples++;
            }
            if (path.InKnown)
            {
                _inboundLossSum += path.LossIn;
                _inboundLossSamples++;
            }
            ulong receivedDelta = _received.Advance(path.Came);
            ulong sentDelta = _sent.Advance(path.Went);
            if (measureRates)
            {
                _receivedPeak = Math.Max(_receivedPeak, receivedDelta / intervalSeconds);
                _sentPeak = Math.Max(_sentPeak, sentDelta / intervalSeconds);
            }
        }
    }

    private sealed class HopSummary
    {
        public TimeSpan LowestRtt { get; private set; }
        public double PeakBytesPerSecond { get; private set; }
        public double LastLoss { get; private set; }
        public WindowRange Window { get; private set; }

        public void Include(HopSample sample)
        {
            if (sample.MinRtt > TimeSpan.Zero && (LowestRtt == TimeSpan.Zero || sample.MinRtt < LowestRtt)) LowestRtt = sample.MinRtt;
            if (sample.BottleneckBytesPerSecond > PeakBytesPerSecond) PeakBytesPerSecond = sample.BottleneckBytesPerSecond;
            LastLoss = sample.Loss;
            Window = sample.Window;
        }
    }
}
