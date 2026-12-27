namespace TsubasaSharp.UpstreamStreams;

/// <summary>The kind of work selected for the next stream packet.</summary>
public enum StreamSendClass
{
    None = 0,
    Urgent = 1,
    Repair = 2,
    Bulk = 3,
    /// <summary>Forward-erasure repair for a short-lived brief/datagram stripe.</summary>
    BriefRepair = 4,
    /// <summary>Ahead-of-loss repair that may pass a filled window for the sender's final flight.</summary>
    TailRepair = 5,
}

/// <summary>Queued work visible to a send scheduler for one packet-selection decision.</summary>
public readonly record struct StreamSendDemand(
    bool UrgentReady,
    bool RepairReady,
    bool BulkReady,
    int RequiredWireBytes,
    int RequiredWindowBytes)
{
    /// <summary>True when a brief-stripe repair can bypass a window filled by download traffic.</summary>
    public bool BriefRepairReady { get; init; }

    /// <summary>True when a repair for a closed stripe is being sent ahead of confirmed loss.</summary>
    public bool TailRepairReady { get; init; }

    /// <summary>True when the next bulk work is a short reply whose latency matters more than main affinity.</summary>
    public bool PreferQuickestBulk { get; init; }

    /// <summary>Stream bytes still queued behind this packet, used to predict the main path's drain time.</summary>
    public long PendingBulkBytes { get; init; }

    /// <summary>True after final-flight tail repairs were supplied; the next data packet may pass the window.</summary>
    public bool BehindTail { get; init; }
}

/// <summary>A point-in-time view of one path. A multipath connection supplies one view per offered path.</summary>
public readonly record struct StreamPathView(
    int PathId,
    bool Available,
    double SmoothedRoundTripMilliseconds,
    double MinimumRoundTripMilliseconds,
    double PacingRateBytesPerSecond,
    double PacingTokens,
    bool PacingActive,
    double PacingGain,
    long CongestionWindowBytes,
    long InFlightBytes,
    int UrgentInFlightPackets,
    long UrgentInFlightBytes,
    long NowMilliseconds)
{
    /// <summary>True while the adaptive path policy treats this as the main route.</summary>
    public bool IsMainPath { get; init; }

    /// <summary>True when a trial established this route as a useful helper.</summary>
    public bool IsHelpingPath { get; init; }

    /// <summary>True while this secondary route may take overflow bulk work as a trial.</summary>
    public bool IsTrialPath { get; init; }

    /// <summary>Share of the lane's rate after accounting for a queue shared with the main path.</summary>
    public double YieldFraction { get; init; } = 1.0;

    /// <summary>True after WIDEN selected this lane as the route currently being tried.</summary>
    public bool IsTrialActive { get; init; }

    /// <summary>True while paired beside/top interval measurements are running.</summary>
    public bool IsTrialMeasuring { get; init; }

    /// <summary>True while the trial's on-top half is sending above the main path's rate.</summary>
    public bool TrialIsOnTop { get; init; }

    /// <summary>Rate limit while the trial sends in place of the main path, or zero when uncapped.</summary>
    public double TrialRateShareBytesPerSecond { get; init; }
}

/// <summary>Admission decision for the next packet, including any bounded urgent override.</summary>
public readonly record struct StreamSendDecision(
    StreamSendClass Class,
    int PathId,
    bool BypassCongestionWindow,
    int PacingBorrowAllowanceBytes);

/// <summary>Policy seam between a stream connection's queues and its per-path congestion and pacing state.</summary>
public interface IStreamSendScheduler
{
    StreamSendDecision Choose(StreamSendDemand demand, IReadOnlyList<StreamPathView> paths);
    void OnSent(StreamPathView path, StreamSendClass trafficClass, long wireBytes);
}

/// <summary>Limits for <see cref="PriorityLatencyScheduler"/>.</summary>
public sealed class StreamSendSchedulerOptions
{
    /// <summary>Maximum unacknowledged urgent packets per path before urgent admission waits for a report.</summary>
    public int MaxUrgentInFlightPackets { get; init; } = 4;

    /// <summary>Maximum consecutive urgent or repair packets before a sendable bulk packet gets one turn.</summary>
    public int MaxConsecutivePriorityPackets { get; init; } = 8;

    /// <summary>How far an urgent packet may borrow pacing tokens to avoid waiting behind a bulk burst.</summary>
    public double UrgentPacingBorrowMilliseconds { get; init; } = 8.0;
}

/// <summary>
/// Latency-first scheduler: control and datagram packets go before repairs and bulk data. A small
/// number of urgent packets may bypass the congestion window because they are independently useful
/// and bounded by an in-flight cap; bulk packets always observe the window. Priority work may borrow
/// a short slice of pacing tokens, and a priority streak always yields to a sendable bulk packet so
/// continuous control, repair, or datagram traffic cannot starve bulk transfers.
/// </summary>
public sealed class PriorityLatencyScheduler : IStreamSendScheduler
{
    private readonly StreamSendSchedulerOptions _options;
    private readonly object _gate = new();
    private readonly Dictionary<int, int> _priorityStreak = new();

    public PriorityLatencyScheduler(StreamSendSchedulerOptions? options = null)
    {
        _options = options ?? new StreamSendSchedulerOptions();
        if (_options.MaxUrgentInFlightPackets < 1)
            throw new ArgumentOutOfRangeException(nameof(options), "at least one urgent packet must be allowed in flight");
        if (_options.MaxConsecutivePriorityPackets < 1)
            throw new ArgumentOutOfRangeException(nameof(options), "the priority burst must allow at least one packet");
        if (_options.UrgentPacingBorrowMilliseconds < 0)
            throw new ArgumentOutOfRangeException(nameof(options), "the pacing borrow interval cannot be negative");
    }

    public StreamSendDecision Choose(StreamSendDemand demand, IReadOnlyList<StreamPathView> paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        int required = Math.Max(1, demand.RequiredWireBytes);
        bool anyRoles = false;
        for (int i = 0; i < paths.Count; i++)
            if (paths[i].IsMainPath || paths[i].IsHelpingPath || paths[i].IsTrialActive) { anyRoles = true; break; }
        List<(StreamSendDecision Decision, double Cost, int Rank, int Order)> candidates = new();
        for (int i = 0; i < paths.Count; i++)
        {
            StreamPathView path = paths[i];
            StreamSendDecision decision = DecidePath(demand, path, required, anyRoles);
            if (decision.Class == StreamSendClass.None) continue;
            double rate = EffectiveRate(path);
            double serialization = rate > 0 ? 1000.0 * (required + (decision.Class == StreamSendClass.Urgent ? 0 : path.InFlightBytes)) / rate : 0;
            double cost = Math.Max(0, path.SmoothedRoundTripMilliseconds) + serialization;
            candidates.Add((decision, cost, ClassRank(decision.Class), i));
        }
        if (candidates.Count == 0) return new StreamSendDecision(StreamSendClass.None, -1, false, 0);
        int rank = candidates.Min(item => item.Rank);
        List<(StreamSendDecision Decision, double Cost, int Rank, int Order)> atRank = candidates.Where(item => item.Rank == rank).ToList();
        if (rank == ClassRank(StreamSendClass.Bulk) && anyRoles)
        {
            // A trial plateau sends a bounded share in place of main traffic. Its lane
            // has its own trial-rate token budget; the main pacer must also be able to
            // pay for the packet because the trial is substituting for that path.
            int mainIndex = -1;
            for (int i = 0; i < paths.Count; i++)
                if (paths[i].IsMainPath) { mainIndex = i; break; }
            bool mainCanPay = true;
            if (mainIndex >= 0)
            {
                StreamPathView mainView = paths[mainIndex];
                mainCanPay = !mainView.PacingActive || mainView.PacingTokens >= required;
                if (!mainCanPay)
                {
                    atRank.RemoveAll(item => !paths[item.Order].IsMainPath
                        && paths[item.Order].IsTrialPath && paths[item.Order].IsTrialActive
                        && !paths[item.Order].TrialIsOnTop);
                    if (atRank.Count == 0)
                        return new StreamSendDecision(StreamSendClass.None, -1, false, 0);
                }
            }
            List<(StreamSendDecision Decision, double Cost, int Rank, int Order)> mainBulk = atRank
                .Where(item => paths[item.Order].IsMainPath).ToList();
            if (mainBulk.Count > 0)
            {
                if (demand.PreferQuickestBulk)
                {
                    // A small waited-for reply is useful on whichever route reaches the peer
                    // first, including a path that has not yet earned a helper role.
                    return atRank.OrderBy(item => item.Cost).ThenBy(item => item.Order).First().Decision;
                }

                if (mainCanPay)
                {
                    var besideTrial = atRank
                        .Where(item => !paths[item.Order].IsMainPath
                            && paths[item.Order].IsTrialPath && paths[item.Order].IsTrialActive
                            && !paths[item.Order].TrialIsOnTop)
                        .OrderBy(item => item.Cost).ThenBy(item => item.Order).FirstOrDefault();
                    if (besideTrial.Decision.Class == StreamSendClass.Bulk) return besideTrial.Decision;
                }

                if (demand.PendingBulkBytes > 0)
                {
                    // A helper takes from the tail of the main path's line even while the
                    // main window still has room, if it gets the next flit there sooner than
                    // the main route finishes what waits. An on-top trial interval behaves
                    // like a helper for this comparison; a beside interval never does.
                    var main = mainBulk[0];
                    double mainDrain = EstimateCompletionMilliseconds(paths[main.Order], required)
                        + EstimateSerializationMilliseconds(paths[main.Order], demand.PendingBulkBytes);
                    var assistant = atRank
                        .Where(item => !paths[item.Order].IsMainPath
                            && (paths[item.Order].IsHelpingPath
                                || (paths[item.Order].IsTrialPath && paths[item.Order].IsTrialMeasuring
                                    && paths[item.Order].TrialIsOnTop))
                            && item.Cost < mainDrain)
                        .OrderBy(item => item.Cost).ThenBy(item => item.Order).FirstOrDefault();
                    if (assistant.Decision.Class == StreamSendClass.Bulk) return assistant.Decision;
                }
                // Without a spawned trial, a merely eligible secondary route still does not
                // displace an incumbent just by cost; it can only take overflow.
                atRank = mainBulk;
            }
            else
            {
                // The incumbent cannot take this bulk turn itself. Only a route that has
                // already earned a role may take its overflow; an untried route has to
                // wait for WIDEN to create a bounded trial. A short waited-for reply is
                // different: it is useful on whichever path reaches the peer first.
                if (demand.PreferQuickestBulk)
                    return atRank.OrderBy(item => item.Cost).ThenBy(item => item.Order).First().Decision;
                atRank = atRank
                    .Where(item => paths[item.Order].IsHelpingPath
                        || (paths[item.Order].IsTrialPath && paths[item.Order].IsTrialActive))
                    .ToList();
                if (atRank.Count == 0)
                    return new StreamSendDecision(StreamSendClass.None, -1, false, 0);
            }
        }
        return atRank.OrderBy(item => item.Cost).ThenBy(item => item.Order).First().Decision;
    }

    private static int ClassRank(StreamSendClass trafficClass) => trafficClass switch
    {
        StreamSendClass.Urgent => 0,
        StreamSendClass.BriefRepair => 1,
        StreamSendClass.TailRepair => 2,
        StreamSendClass.Repair => 3,
        StreamSendClass.Bulk => 4,
        _ => 5,
    };

    private static double EstimateSerializationMilliseconds(StreamPathView path, long bytes)
    {
        double rate = EffectiveRate(path);
        return rate > 0 ? 1000.0 * Math.Max(0, bytes) / rate : double.PositiveInfinity;
    }

    private static double EstimateCompletionMilliseconds(StreamPathView path, int requiredBytes)
    {
        double serialization = EstimateSerializationMilliseconds(path, path.InFlightBytes + requiredBytes);
        double tokenDelay = 0;
        if (path.PacingActive && EffectiveRate(path) > 0 && path.PacingTokens < requiredBytes)
            tokenDelay = 1000.0 * (requiredBytes - path.PacingTokens) / EffectiveRate(path);
        return Math.Max(0, path.SmoothedRoundTripMilliseconds) + serialization + tokenDelay;
    }

    private static double EffectiveRate(StreamPathView path)
    {
        double rate = Math.Max(0, path.PacingRateBytesPerSecond);
        if (path.IsTrialPath && path.IsTrialActive && !path.TrialIsOnTop
            && path.TrialRateShareBytesPerSecond > 0)
            rate = Math.Min(rate, path.TrialRateShareBytesPerSecond);
        double yield = path.YieldFraction > 0 ? Math.Min(1.0, path.YieldFraction) : 1.0;
        return rate * yield;
    }

    private StreamSendDecision DecidePath(StreamSendDemand demand, StreamPathView path, int required, bool anyRoles)
    {
        if (!path.Available) return new(StreamSendClass.None, -1, false, 0);
        double effectiveRate = EffectiveRate(path);
        bool enoughTokens = !path.PacingActive || path.PacingTokens >= required;
        double borrowBytes = effectiveRate > 0
            ? effectiveRate * _options.UrgentPacingBorrowMilliseconds / 1000.0
            : 0;
        bool canBorrowUrgent = !path.PacingActive || enoughTokens
            || (effectiveRate > 0 && path.PacingTokens + borrowBytes >= required);
        int allowance = enoughTokens ? 0 : (int)Math.Min(int.MaxValue, Math.Ceiling(Math.Max(0, required - path.PacingTokens)));
        int windowRequired = Math.Max(1, demand.RequiredWindowBytes);
        bool windowRoom = path.CongestionWindowBytes > 0 && path.InFlightBytes + windowRequired <= path.CongestionWindowBytes;
        bool doubleWindowRoom = path.CongestionWindowBytes > 0
            && path.InFlightBytes + windowRequired <= path.CongestionWindowBytes * 2;
        bool urgent = demand.UrgentReady && canBorrowUrgent
            && path.UrgentInFlightPackets < _options.MaxUrgentInFlightPackets;
        bool briefRepair = demand.BriefRepairReady && canBorrowUrgent
            && path.UrgentInFlightPackets < _options.MaxUrgentInFlightPackets;
        bool tailRepair = demand.TailRepairReady && enoughTokens && doubleWindowRoom;
        bool repairRoom = windowRoom || (demand.BehindTail && doubleWindowRoom);
        bool repair = demand.RepairReady && repairRoom && enoughTokens;
        bool roleAllowsBulk = !anyRoles || demand.PreferQuickestBulk
            || path.IsMainPath || path.IsHelpingPath || path.IsTrialPath;
        bool bulk = demand.BulkReady && (windowRoom || (demand.BehindTail && doubleWindowRoom))
            && enoughTokens && roleAllowsBulk;

        int streak;
        lock (_gate) streak = _priorityStreak.GetValueOrDefault(path.PathId);
        if (streak >= _options.MaxConsecutivePriorityPackets && bulk)
            return new(StreamSendClass.Bulk, path.PathId, false, 0);
        if (urgent)
            return new(StreamSendClass.Urgent, path.PathId, true, allowance);
        if (briefRepair)
            return new(StreamSendClass.BriefRepair, path.PathId, true, allowance);
        if (tailRepair)
            return new(StreamSendClass.TailRepair, path.PathId, true, 0);
        if (repair)
            return new(StreamSendClass.Repair, path.PathId, !windowRoom, 0);
        if (bulk)
            return new(StreamSendClass.Bulk, path.PathId, !windowRoom, 0);
        return new(StreamSendClass.None, -1, false, 0);
    }

    public void OnSent(StreamPathView path, StreamSendClass trafficClass, long wireBytes)
    {
        lock (_gate)
        {
            if (trafficClass is StreamSendClass.Urgent or StreamSendClass.Repair or StreamSendClass.BriefRepair or StreamSendClass.TailRepair)
                _priorityStreak[path.PathId] = _priorityStreak.GetValueOrDefault(path.PathId) + 1;
            else if (trafficClass == StreamSendClass.Bulk)
                _priorityStreak[path.PathId] = 0;
        }
    }
}
