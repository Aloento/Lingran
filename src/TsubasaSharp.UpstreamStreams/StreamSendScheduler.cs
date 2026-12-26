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
            if (paths[i].IsMainPath || paths[i].IsHelpingPath || paths[i].IsTrialPath) { anyRoles = true; break; }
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
        if (rank == 3 && anyRoles)
        {
            // The main route keeps ordinary bulk traffic while it can admit it. A helper or a
            // trial receives the overflow; a trial does not displace an incumbent just by cost.
            List<(StreamSendDecision Decision, double Cost, int Rank, int Order)> mainBulk = atRank
                .Where(item => paths[item.Order].IsMainPath).ToList();
            if (mainBulk.Count > 0) atRank = mainBulk;
        }
        return atRank.OrderBy(item => item.Cost).ThenBy(item => item.Order).First().Decision;
    }

    private static int ClassRank(StreamSendClass trafficClass) => trafficClass switch
    {
        StreamSendClass.Urgent => 0,
        StreamSendClass.BriefRepair => 1,
        StreamSendClass.Repair => 2,
        StreamSendClass.Bulk => 3,
        _ => 4,
    };

    private static double EffectiveRate(StreamPathView path)
    {
        double yield = path.YieldFraction > 0 ? Math.Min(1.0, path.YieldFraction) : 1.0;
        return Math.Max(0, path.PacingRateBytesPerSecond) * yield;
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
        bool urgent = demand.UrgentReady && canBorrowUrgent
            && path.UrgentInFlightPackets < _options.MaxUrgentInFlightPackets;
        bool briefRepair = demand.BriefRepairReady && canBorrowUrgent
            && path.UrgentInFlightPackets < _options.MaxUrgentInFlightPackets;
        bool repair = demand.RepairReady && windowRoom && enoughTokens;
        bool roleAllowsBulk = !anyRoles || path.IsMainPath || path.IsHelpingPath || path.IsTrialPath;
        bool bulk = demand.BulkReady && windowRoom && enoughTokens && roleAllowsBulk;

        int streak;
        lock (_gate) streak = _priorityStreak.GetValueOrDefault(path.PathId);
        if (streak >= _options.MaxConsecutivePriorityPackets && bulk)
            return new(StreamSendClass.Bulk, path.PathId, false, 0);
        if (urgent)
            return new(StreamSendClass.Urgent, path.PathId, true, allowance);
        if (briefRepair)
            return new(StreamSendClass.BriefRepair, path.PathId, true, allowance);
        if (repair)
            return new(StreamSendClass.Repair, path.PathId, false, 0);
        if (bulk)
            return new(StreamSendClass.Bulk, path.PathId, false, 0);
        return new(StreamSendClass.None, -1, false, 0);
    }

    public void OnSent(StreamPathView path, StreamSendClass trafficClass, long wireBytes)
    {
        lock (_gate)
        {
            if (trafficClass is StreamSendClass.Urgent or StreamSendClass.Repair or StreamSendClass.BriefRepair)
                _priorityStreak[path.PathId] = _priorityStreak.GetValueOrDefault(path.PathId) + 1;
            else if (trafficClass == StreamSendClass.Bulk)
                _priorityStreak[path.PathId] = 0;
        }
    }
}
