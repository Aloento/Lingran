using TsubasaSharp.Telemetry.Internal;

namespace TsubasaSharp.Telemetry.Report;

/// <summary>
/// Rolling score over a fixed two-minute window. Each observation's link state holds until
/// the next observation (or until "now" for the last one); time outside the window is
/// ignored. Thread-safe.
/// </summary>
public sealed class RecentScore
{
    /// <summary>The span of observations a score covers.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(2);

    private readonly object gate = new();
    private readonly List<Look> looks = new();

    /// <summary>Records one observation.</summary>
    public void Observe(ReportSample sample)
    {
        lock (gate)
        {
            int past = 0;
            while (past + 1 < looks.Count && sample.At - looks[past + 1].At >= Window) past++;
            if (past > 0) looks.RemoveRange(0, past);
            looks.Add(new Look(sample.At, LinkState.Evaluate(sample)));
        }
    }

    /// <summary>Computes the score out of 100 at <paramref name="now"/>; false when nothing was observed in the window.</summary>
    public bool TryScore(DateTimeOffset now, out int score)
    {
        lock (gate)
        {
            var tally = default(Tally);
            DateTimeOffset cutoff = now - Window;
            for (int i = 0; i < looks.Count; i++)
            {
                DateTimeOffset from = looks[i].At;
                DateTimeOffset to = i + 1 < looks.Count ? looks[i + 1].At : now;
                if (from < cutoff) from = cutoff;
                tally.Add(looks[i].State, (to - from).TotalSeconds);
            }
            return tally.TryScore(out score);
        }
    }

    private readonly record struct Look(DateTimeOffset At, LinkState State);
}
