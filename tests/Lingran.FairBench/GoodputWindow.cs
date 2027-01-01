using System.Diagnostics;

namespace Lingran.FairBench;

/// <summary>Auxiliary throughput window derived from the same QPC chunk timestamps as the official metric.</summary>
public sealed record WindowMetrics(
    bool Available,
    string? UnavailableReason,
    double WindowSeconds,
    long MeasuredBytes,
    double GoodputMbps,
    long WindowStartTicks,
    long WindowEndTicks,
    int StartAfterChunkIndex,
    int EndChunkIndex,
    int SkippedMeasuredChunks,
    int CountedChunks);

/// <summary>Optional, additive steady-state views. The official goodput fields are never recomputed by this code.</summary>
public sealed record SteadyStateWindows(
    bool Available,
    string? UnavailableReason,
    int TotalChunks,
    int WarmupChunks,
    int MeasuredChunks,
    double RequestedSkipPercent,
    int SkipMeasuredChunks,
    double? WarmupDoneMinusFirstMeasuredSubmitSeconds,
    double WarmupDrainInsideOfficialWindowSeconds,
    WindowMetrics PostWarmup,
    WindowMetrics Tail);

/// <summary>
/// Pure window arithmetic over RunState timestamps. Official goodput starts at the first measured WriteAsync call and
/// includes any undrained warmup backlog in its denominator while excluding warmup bytes from its numerator. The two
/// auxiliary windows below remove that asymmetry without changing the official metric or validation rules.
/// </summary>
public static class GoodputWindow
{
    public const double DefaultSteadyStateSkipPercent = 25.0;

    public const string PostWarmupDefinition =
        "auxiliary (not official): benchmark application bytes of all measured chunks (total minus warmup, SHA-256 verified at receiver) * 8 / seconds from receiver completion of the last warmup chunk (the warmup boundary) to receiver completion of the final chunk; removes warmup backlog drain from the denominator while excluding warmup bytes from the numerator; can read high if the receiver already buffered measured bytes behind an incomplete warmup boundary";

    public const string TailDefinition =
        "auxiliary (not official): benchmark application bytes of the trailing measured chunks after discarding floor(measuredChunks * skipPercent / 100) measured chunks * 8 / seconds from receiver completion of the boundary chunk immediately before the tail to receiver completion of the final chunk; removes warmup backlog drain and the initial measured-prefix transient; receiver buffering before the tail boundary can still make a very short tail optimistic, so use the same skipPercent for every arm and enough measured bytes (long-run recipe: prefer skipPercent <= 10% so the tail is at least 9x the discarded byte count)";

    public const string CpuAccounting =
        "CPU snapshots, processes and summary remain on the official window (warmup-boundary completion to final-chunk completion) and official measured bytes (total minus warmup). They are not recomputed for the auxiliary postWarmup or tail windows and must not be divided by auxiliary bytes or paired with auxiliary rates.";

    public static void ValidateSkipPercent(double skipPercent)
    {
        if (!double.IsFinite(skipPercent) || skipPercent < 0.0 || skipPercent >= 100.0)
            throw new ArgumentOutOfRangeException(nameof(skipPercent), "steady-state skip percent must be finite and in [0, 100)");
    }

    public static int SkipChunkCount(int measuredChunks, double skipPercent)
    {
        ValidateSkipPercent(skipPercent);
        if (measuredChunks <= 0) throw new ArgumentOutOfRangeException(nameof(measuredChunks));
        int skipped = (int)Math.Floor(measuredChunks * skipPercent / 100.0 + 1e-9);
        return Math.Clamp(skipped, 0, measuredChunks - 1);
    }

    public static SteadyStateWindows Measure(RunState state, double skipPercent)
    {
        ValidateSkipPercent(skipPercent);
        int totalChunks = state.ChunkCount;
        int warmupChunks = state.WarmupChunks;
        int measuredChunks = totalChunks - warmupChunks;
        if (measuredChunks <= 0) throw new InvalidOperationException("RunState has no measured chunks");
        int skipped = SkipChunkCount(measuredChunks, skipPercent);
        double frequency = Stopwatch.Frequency;
        long warmupDoneTick = state.GetWindowStartTicks();
        long finalTick = state.GetWindowEndTicks();
        long firstMeasuredSubmitTick = state.GetSubmitTick(warmupChunks);
        double? delta = firstMeasuredSubmitTick > 0 && warmupDoneTick > 0
            ? (warmupDoneTick - firstMeasuredSubmitTick) / frequency
            : null;
        double drainInside = delta is { } value && value > 0 ? value : 0.0;

        static WindowMetrics Unavailable(string reason, int startAfter, int end, int skippedCount, int counted) =>
            new(false, reason, 0.0, 0, 0.0, 0, 0, startAfter, end, skippedCount, counted);

        WindowMetrics postWarmup = Unavailable("not computed", warmupChunks - 1, totalChunks - 1, 0, measuredChunks);
        WindowMetrics tail = Unavailable("not computed", warmupChunks + skipped - 1, totalChunks - 1, skipped, measuredChunks - skipped);
        string? wholeReason = null;
        if (!state.IsDone || state.GetError() != 0)
        {
            wholeReason = "transfer is not complete or recorded an error";
        }
        else if (warmupDoneTick <= 0 || finalTick <= 0)
        {
            wholeReason = "missing warmup-boundary or final completion timestamp";
        }
        else if (state.GetCompletionTick(warmupChunks - 1) != warmupDoneTick || state.GetCompletionTick(totalChunks - 1) != finalTick)
        {
            wholeReason = "warmup-boundary or final timestamp does not match its per-chunk completion timestamp";
        }
        else if (finalTick <= warmupDoneTick)
        {
            wholeReason = "final completion is not after the warmup boundary";
        }

        if (wholeReason is not null)
        {
            postWarmup = Unavailable(wholeReason, warmupChunks - 1, totalChunks - 1, 0, measuredChunks);
            tail = Unavailable(wholeReason, warmupChunks + skipped - 1, totalChunks - 1, skipped, measuredChunks - skipped);
            return new SteadyStateWindows(false, wholeReason, totalChunks, warmupChunks, measuredChunks, skipPercent, skipped, delta, drainInside, postWarmup, tail);
        }

        double seconds = (finalTick - warmupDoneTick) / frequency;
        long bytes = (long)measuredChunks * state.ChunkBytes;
        postWarmup = new WindowMetrics(true, null, seconds, bytes, bytes * 8.0 / seconds / 1e6, warmupDoneTick, finalTick,
            warmupChunks - 1, totalChunks - 1, 0, measuredChunks);

        int tailBoundaryIndex = warmupChunks + skipped - 1;
        long tailStartTick = state.GetCompletionTick(tailBoundaryIndex);
        int tailChunks = measuredChunks - skipped;
        long tailBytes = (long)tailChunks * state.ChunkBytes;
        if (tailStartTick <= 0 || finalTick <= tailStartTick)
        {
            string reason = tailStartTick <= 0 ? "missing tail boundary completion timestamp" : "final completion is not after the tail boundary";
            tail = Unavailable(reason, tailBoundaryIndex, totalChunks - 1, skipped, tailChunks);
            return new SteadyStateWindows(false, reason, totalChunks, warmupChunks, measuredChunks, skipPercent, skipped, delta, drainInside, postWarmup, tail);
        }
        double tailSeconds = (finalTick - tailStartTick) / frequency;
        tail = new WindowMetrics(true, null, tailSeconds, tailBytes, tailBytes * 8.0 / tailSeconds / 1e6, tailStartTick, finalTick,
            tailBoundaryIndex, totalChunks - 1, skipped, tailChunks);
        return new SteadyStateWindows(true, null, totalChunks, warmupChunks, measuredChunks, skipPercent, skipped, delta, drainInside, postWarmup, tail);
    }
}
