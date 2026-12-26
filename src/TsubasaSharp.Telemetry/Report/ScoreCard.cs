using System.Globalization;
using System.Text;
using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry.Report;

/// <summary>
/// Accumulates a session's live measurements and renders the upstream "test while running"
/// scorecard: each path's round trip split into path and local queue, what the path carries,
/// what loss looked like before repair, datagram outcomes, availability and one score out of
/// 100. Instances are not thread-safe; feed them from the telemetry polling loop.
/// </summary>
public sealed class ScoreCard
{
    private static readonly TimeSpan Millisecond = TimeSpan.FromMilliseconds(1);
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    private readonly DateTimeOffset start;
    private readonly Dictionary<byte, PathAccumulator> paths = new();
    private Dictionary<int, HopAccumulator>? hops;
    private int n;
    private ReportSample last;
    private Tally tally;
    private long sent;
    private long came;
    private long recovered;
    private int silences;
    private bool inSilent;
    private WindowRange window;

    /// <summary>Starts a fresh card at <paramref name="now"/>.</summary>
    public ScoreCard(DateTimeOffset now)
    {
        start = now;
    }

    /// <summary>Folds one sample into the card. Samples are expected about a second apart; the first sample establishes the counter baseline.</summary>
    public void Observe(ReportSample sample)
    {
        TimeSpan held = sample.At - last.At;
        if (n > 0)
        {
            tally.Add(LinkState.Evaluate(last), held.TotalSeconds);
            sent += Counted(sample.Sent, last.Sent);
            came += Counted(sample.Delivered, last.Delivered);
            recovered += Counted(sample.Recovered, last.Recovered);
        }
        last = sample;
        n++;
        if (sample.Silent && !inSilent) silences++;
        inSilent = sample.Silent;
        if (sample.Paths is not null)
        {
            foreach (PathSample path in sample.Paths)
            {
                if (!paths.TryGetValue(path.Id, out PathAccumulator? acc))
                {
                    acc = new PathAccumulator { Came = path.Came, Went = path.Went, Since = sample.At };
                    paths.Add(path.Id, acc);
                }
                acc.Samples++;
                ulong cameDelta = CounterDelta(path.Came, acc.Came);
                ulong wentDelta = CounterDelta(path.Went, acc.Went);
                acc.Came = path.Came;
                acc.Went = path.Went;
                acc.CameAll += cameDelta;
                acc.WentAll += wentDelta;
                if (n > 1)
                {
                    double seconds = held.TotalSeconds;
                    acc.CameMax = Math.Max(acc.CameMax, cameDelta / seconds);
                    acc.WentMax = Math.Max(acc.WentMax, wentDelta / seconds);
                }
                if (path.MinRtt > TimeSpan.Zero && (acc.MinRtt == TimeSpan.Zero || path.MinRtt < acc.MinRtt)) acc.MinRtt = path.MinRtt;
                acc.Srtt += path.Srtt;
                acc.RttVar += path.RttVar;
                acc.Queue += path.Queue;
                if (path.Pressed) acc.Pressed = Math.Max(acc.Pressed, path.Rate);
                else acc.Seen = Math.Max(acc.Seen, path.Rate);
                if (path.OutKnown)
                {
                    acc.LossOut += path.LossOut;
                    acc.OutCount++;
                }
                if (path.InKnown)
                {
                    acc.LossIn += path.LossIn;
                    acc.InCount++;
                }
                if (path.Active) acc.ActiveCount++;
            }
        }
        window = sample.Window;
    }

    /// <summary>Folds a per-hop chain snapshot in; each hop tracks the minimum RTT and peak bandwidth seen, plus the latest loss and window.</summary>
    public void ObserveHops(IReadOnlyList<HopSample> samples)
    {
        ArgumentNullException.ThrowIfNull(samples);
        if (samples.Count == 0) return;
        hops ??= new Dictionary<int, HopAccumulator>();
        foreach (HopSample sample in samples)
        {
            if (!hops.TryGetValue(sample.Hop, out HopAccumulator? acc))
            {
                acc = new HopAccumulator();
                hops.Add(sample.Hop, acc);
            }
            if (sample.MinRtt > TimeSpan.Zero && (acc.MinRtt == TimeSpan.Zero || sample.MinRtt < acc.MinRtt)) acc.MinRtt = sample.MinRtt;
            if (sample.BottleneckBytesPerSecond > acc.PeakBytesPerSecond) acc.PeakBytesPerSecond = sample.BottleneckBytesPerSecond;
            acc.LastLoss = sample.Loss;
            acc.Window = sample.Window;
        }
    }

    /// <summary>Computes the current score out of 100; false while no round trip has been measured.</summary>
    public bool TryGetScore(DateTimeOffset now, out int score)
    {
        score = 0;
        if (n == 0) return false;
        Tally total = tally;
        total.Add(LinkState.Evaluate(last), (now - last.At).TotalSeconds);
        return total.TryScore(out score);
    }

    /// <summary>Renders the human-readable scorecard up to <paramref name="now"/>.</summary>
    public string Render(DateTimeOffset now)
    {
        TimeSpan ran = GoFormat.RoundDuration(now - start, Second);
        string ranText = GoFormat.Duration(ran);
        var text = new StringBuilder();
        text.Append("\n═══ tsubasa scorecard · ran ").Append(ranText).Append(" ═══\n");
        if (n == 0)
        {
            text.Append("  (nothing sampled in this window)\n");
            return text.ToString();
        }
        foreach (int id in paths.Keys.Order())
        {
            PathAccumulator acc = paths[(byte)id];
            string mark = acc.ActiveCount > 0 ? "*" : " ";
            int count = Math.Max(acc.Samples, 1);
            string rate;
            if (acc.Pressed > 0) rate = GoFormat.Fixed(acc.Pressed * 8 / 1e6, 1) + " Mbit/s with the path full";
            else if (acc.Seen > 0) rate = "at least " + GoFormat.Fixed(acc.Seen * 8 / 1e6, 1) + " Mbit/s (never full)";
            else rate = "rate not yet measured";
            text.Append("  path ").Append(id.ToString(CultureInfo.InvariantCulture)).Append(mark).Append("    own ")
                .Append(GoFormat.Duration(GoFormat.RoundDuration(acc.MinRtt, Millisecond)))
                .Append(" · this end's queue ").Append(GoFormat.Duration(GoFormat.DivideAndRound(acc.Queue, count, Millisecond)))
                .Append(" · varies ±").Append(GoFormat.Duration(GoFormat.DivideAndRound(acc.RttVar, count, Millisecond)))
                .Append(" · way out ").Append(rate).Append('\n');
            double seconds = Math.Max((now - acc.Since).TotalSeconds, 1);
            text.Append("             came ").Append(GoFormat.Fixed(Mbits(acc.CameMax, 1), 1))
                .Append(" Mbit/s at most in a second (").Append(GoFormat.Fixed(Mbits(acc.CameAll, seconds), 1))
                .Append(" on average) · went ").Append(GoFormat.Fixed(Mbits(acc.WentMax, 1), 1))
                .Append(" (").Append(GoFormat.Fixed(Mbits(acc.WentAll, seconds), 1)).Append(")\n");
            string lossOut = acc.OutCount > 0 ? GoFormat.Fixed(acc.LossOut / acc.OutCount * 100, 2) + "%" : "not yet known";
            string lossIn = acc.InCount > 0 ? GoFormat.Fixed(acc.LossIn / acc.InCount * 100, 2) + "%" : "not yet known";
            text.Append("             lost before repair: ").Append(lossOut).Append(" of what was sent, ").Append(lossIn).Append(" of what came\n");
        }
        if (sent > 0)
        {
            double lost = Math.Min(Math.Max(1 - (double)came / sent, 0), 1);
            double before = Math.Min(lost + (double)recovered / sent, 1);
            text.Append("  datagrams  ").Append(came.ToString(CultureInfo.InvariantCulture))
                .Append(" received · ").Append(recovered.ToString(CultureInfo.InvariantCulture))
                .Append(" rebuilt by repair · ").Append(GoFormat.Fixed(lost * 100, 2))
                .Append("% lost after it (").Append(GoFormat.Fixed(before * 100, 2)).Append("% before)\n");
        }
        else
        {
            text.Append("  datagrams  none received: streams resend what they lose\n");
        }
        Tally available = tally;
        available.Add(LinkState.Evaluate(last), (now - last.At).TotalSeconds);
        if (available.Down > 0)
        {
            text.Append("  available  ").Append(GoFormat.Fixed(available.Up / (available.Up + available.Down) * 100, 1))
                .Append("% of ").Append(ranText).Append(" (nothing got through ")
                .Append(silences.ToString(CultureInfo.InvariantCulture)).Append(" time(s), ")
                .Append(GoFormat.Fixed(available.Down, 0)).Append("s in all)\n");
        }
        else
        {
            text.Append("  available  all of ").Append(ranText).Append('\n');
        }
        string windowText = window.IsActive
            ? "IP-total [" + (window.Lo + 28).ToString(CultureInfo.InvariantCulture) + "," + (window.Hi + 28).ToString(CultureInfo.InvariantCulture) + "] (dodged)"
            : "none detected";
        text.Append("  window     ").Append(windowText).Append('\n');
        AppendChain(text);
        if (available.TryScore(out int score)) text.Append("  SCORE      ").Append(score.ToString(CultureInfo.InvariantCulture)).Append(" / 100\n");
        else text.Append("  SCORE      none: no round trip was measured\n");
        return text.ToString();
    }

    private void AppendChain(StringBuilder text)
    {
        if (hops is null || hops.Count == 0) return;
        int maxHop = 0;
        foreach (int hop in hops.Keys) if (hop > maxHop) maxHop = hop;
        text.Append("  chain      ").Append(hops.Count.ToString(CultureInfo.InvariantCulture)).Append(" hops (client outward)\n");
        for (int hop = 0; hop <= maxHop; hop++)
        {
            if (!hops.TryGetValue(hop, out HopAccumulator? acc)) continue;
            string windowText = acc.Window.IsActive
                ? "IP-total [" + (acc.Window.Lo + 28).ToString(CultureInfo.InvariantCulture) + "," + (acc.Window.Hi + 28).ToString(CultureInfo.InvariantCulture) + "]"
                : "no window";
            string padded = (hop + 1).ToString(CultureInfo.InvariantCulture).PadRight(7);
            text.Append("    hop").Append(padded)
                .Append(" minRTT ").Append(GoFormat.Duration(GoFormat.RoundDuration(acc.MinRtt, Millisecond)))
                .Append(" · loss ").Append(GoFormat.Fixed(acc.LastLoss * 100, 2))
                .Append("% · bw ").Append(GoFormat.Fixed(acc.PeakBytesPerSecond * 8 / 1e6, 1))
                .Append(" Mbit/s · ").Append(windowText).Append('\n');
        }
    }

    private static double Mbits(double bytesOrRate, double seconds) => bytesOrRate * 8 / 1e6 / seconds;

    private static long Counted(ulong now, ulong previous) => now < previous ? (long)now : (long)(now - previous);

    private static ulong CounterDelta(ulong now, ulong previous) => now < previous ? 0 : now - previous;

    private sealed class PathAccumulator
    {
        public int Samples;
        public int ActiveCount;
        public TimeSpan MinRtt;
        public TimeSpan Srtt;
        public TimeSpan RttVar;
        public TimeSpan Queue;
        public double Pressed;
        public double Seen;
        public double LossOut;
        public double LossIn;
        public int OutCount;
        public int InCount;
        public ulong Came;
        public ulong Went;
        public double CameMax;
        public double WentMax;
        public ulong CameAll;
        public ulong WentAll;
        public DateTimeOffset Since;
    }

    private sealed class HopAccumulator
    {
        public TimeSpan MinRtt;
        public double PeakBytesPerSecond;
        public double LastLoss;
        public WindowRange Window;
    }
}
