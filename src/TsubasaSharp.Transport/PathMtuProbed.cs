namespace TsubasaSharp.Transport;

/// <summary>Result of matching a report's came bitmap against probes this end sent.</summary>
internal readonly record struct ProbedReportOutcome(bool HasCame, bool AnyCame, int LongestCameWire, bool CompletedRound);

/// <summary>
/// CapProbed (bit 21) unsolicited path-MTU discovery. A round sends probes of eight lengths between
/// half the largest size reported missing and that size, round 0xffffffff, with the report flag on
/// the last. Reports on bit 21 carry a 128-bit came bitmap; the longest probe that arrived caps
/// this end's later sends. Requested probes (PROBEREQ, Look, calibration) are recorded too so the
/// bitmap can be attributed, while only an unsolicited round changes the ceiling.
/// </summary>
internal sealed class ProbedPathTracker
{
    public const uint UnsolicitedRound = 0xffffffffu;
    public const int ProbeCount = 8;
    private const int MaxTrackedProbes = 512;

    private sealed class ProbeRecord
    {
        public int WireBytes;
        public uint Round;
    }

    private sealed class PathState
    {
        public readonly Dictionary<ulong, ProbeRecord> Probes = new();
        public readonly Queue<ulong> ProbeOrder = new();
        public bool Active;
        public DateTime ActiveStartedAt;
        public ulong ActiveMinCounter;
        public ulong ActiveMaxCounter;
        public bool ActiveSawProbe;
        public DateTime LastRoundFinishedAt = DateTime.MinValue;
        public int RoundsStarted;
    }

    private readonly PathState?[] _paths = new PathState?[PacketLayer.MaxPaths];

    private PathState? State(int path) => (uint)path < PacketLayer.MaxPaths ? _paths[path] ??= new PathState() : null;

    /// <summary>Eight ascending wire sizes from half of the failed size to the failed size.</summary>
    public static IReadOnlyList<int> BuildProbeWireSizes(int longestWire)
    {
        if (longestWire < 32) return Array.Empty<int>();
        int first = longestWire / 2;
        var sizes = new List<int>(ProbeCount);
        for (int i = 0; i < ProbeCount; i++)
        {
            int size = i == ProbeCount - 1 ? longestWire : first + (int)((long)Math.Max(0, longestWire - first) * i / (ProbeCount - 1));
            if (size < 1) continue;
            if (sizes.Count == 0 || size > sizes[^1]) sizes.Add(size);
        }
        if (sizes.Count == 0 || sizes[^1] != longestWire) sizes.Add(longestWire);
        return sizes;
    }

    /// <summary>Remembers a sent PROBE by its full session counter.</summary>
    public void RecordProbe(int path, ulong counter, int wireBytes, uint round)
    {
        PathState? state = State(path);
        if (state == null) return;
        if (!state.Probes.ContainsKey(counter))
        {
            state.Probes[counter] = new ProbeRecord { WireBytes = wireBytes, Round = round };
            state.ProbeOrder.Enqueue(counter);
        }
        while (state.ProbeOrder.Count > MaxTrackedProbes)
        {
            ulong old = state.ProbeOrder.Dequeue();
            state.Probes.Remove(old);
        }
        if (state.Active && round == UnsolicitedRound)
        {
            state.ActiveSawProbe = true;
            if (counter < state.ActiveMinCounter) state.ActiveMinCounter = counter;
            if (counter > state.ActiveMaxCounter) state.ActiveMaxCounter = counter;
        }
    }

    /// <summary>Starts at most three rounds per path, with a short cooldown between completed rounds.</summary>
    public bool TryBeginRound(int path, int longestWire, DateTime now, out IReadOnlyList<int> sizes)
    {
        sizes = Array.Empty<int>();
        PathState? state = State(path);
        if (state == null) return false;
        if (state.Active)
        {
            if (now - state.ActiveStartedAt < TimeSpan.FromSeconds(2)) return false;
            state.Active = false;
            state.LastRoundFinishedAt = now;
        }
        if (state.RoundsStarted >= 3 || now - state.LastRoundFinishedAt < TimeSpan.FromSeconds(2)) return false;
        sizes = BuildProbeWireSizes(longestWire);
        if (sizes.Count == 0) return false;
        state.Active = true;
        state.ActiveStartedAt = now;
        state.ActiveSawProbe = false;
        state.ActiveMinCounter = ulong.MaxValue;
        state.ActiveMaxCounter = 0;
        state.RoundsStarted++;
        return true;
    }

    /// <summary>
    /// Reads the came bitmap of a report. A report on bit 21 covers the newest 128 counters on its
    /// path; a round completes once such a report includes every unsolicited probe's newest counter.
    /// </summary>
    public ProbedReportOutcome OnReport(int path, FieldReport report, DateTime now)
    {
        PathState? state = State(path);
        if (state == null || !report.HasCame) return default;
        int longest = 0;
        bool any = false;
        for (int i = 0; i < 128; i++)
        {
            bool came = i < 64 ? ((report.Came >> i) & 1UL) != 0 : ((report.CameOlder >> (i - 64)) & 1UL) != 0;
            if (!came) continue;
            ulong counter = unchecked(report.Counter - (ulong)i);
            if (state.Probes.TryGetValue(counter, out ProbeRecord? probe))
            {
                any = true;
                if (probe.WireBytes > longest) longest = probe.WireBytes;
            }
        }
        bool completed = false;
        if (state.Active && state.ActiveSawProbe)
        {
            ulong span = unchecked(report.Counter - state.ActiveMaxCounter);
            // Counter order can wrap at 2^56, but within one session and path the difference is tiny.
            bool coversNewest = report.Counter >= state.ActiveMaxCounter && span < 128;
            bool newestFellOut = report.Counter >= state.ActiveMaxCounter && span >= 128;
            if (coversNewest || newestFellOut)
            {
                state.Active = false;
                state.LastRoundFinishedAt = now;
                completed = true;
            }
        }
        return new ProbedReportOutcome(true, any, longest, completed);
    }
}
