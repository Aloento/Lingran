namespace TsubasaSharp.UpstreamStreams;

/// <summary>One observation of a lane used by <see cref="AdaptivePathPolicy"/> to choose a main path and trial helpers.</summary>
public readonly record struct StreamPathObservation(
    byte PathId,
    bool Available,
    bool Doubt,
    double SmoothedRoundTripMilliseconds,
    double MinimumRoundTripMilliseconds,
    double DeliveryRateBytesPerSecond,
    long CongestionWindowBytes,
    long InFlightBytes,
    double SmoothedLossFraction,
    long PacketsSent,
    long DeliveredBytes,
    double QueueDelayMilliseconds)
{
    /// <summary>True when the lane has a measured, non-recovering rate and can be compared with a trial.</summary>
    public bool Steady { get; init; }

    /// <summary>Remote-clock time of the cumulative delivery count, or negative to use the observation time.</summary>
    public long DeliveredAtMilliseconds { get; init; } = -1;

    /// <summary>Bulk bytes still waiting, or negative when the caller did not supply demand information.</summary>
    public long BacklogBytes { get; init; } = -1;
}

/// <summary>Role of a path in the connection's adaptive multipath policy.</summary>
public readonly record struct AdaptiveLaneDecision(
    byte PathId,
    bool IsMain,
    bool Helps,
    bool IsTrial,
    double YieldFraction,
    bool SharedLine)
{
    /// <summary>True after WIDEN selected this lane as the one route under trial.</summary>
    public bool IsTrialActive { get; init; }
    /// <summary>True while the paired round-trip measurements are running.</summary>
    public bool IsTrialMeasuring { get; init; }
    /// <summary>True during a measured interval in which the trial lane is sent above the main path's rate.</summary>
    public bool TrialIsOnTop { get; init; }
    /// <summary>Rate the trial may use while it substitutes for the main path, or zero outside a trial.</summary>
    public double TrialRateShareBytesPerSecond { get; init; }
}

/// <summary>Portable per-path learning that can seed another connection in the same session.</summary>
public readonly record struct StreamPathMemoryEntry(
    byte PathId,
    bool Helps,
    double RestartRateBytesPerSecond,
    long RetryAtMilliseconds)
{
    /// <summary>Completed HASTE learning for this path, or null when not yet measured.</summary>
    public StreamHasteMemory? Haste { get; init; }
}

/// <summary>Immutable snapshot of learned path roles and restart rates.</summary>
public sealed record StreamPathMemory(byte? MainPathId, IReadOnlyList<StreamPathMemoryEntry> Paths)
{
    public static StreamPathMemory Empty { get; } = new(null, Array.Empty<StreamPathMemoryEntry>());
}

/// <summary>Tunable deterministic thresholds for adaptive path selection, paired trials, yield and restart learning.</summary>
public sealed class AdaptivePathPolicyOptions
{
    /// <summary>Relative predicted-time improvement required before moving the main path.</summary>
    public double MainSwitchImprovement { get; init; } = 0.25;
    /// <summary>Round trips of queued bulk work needed before another path is considered for WIDEN.</summary>
    public int FullRounds { get; init; } = 3;
    /// <summary>Maximum routes including the main one that may carry bulk work at once.</summary>
    public int MaximumPathsInUse { get; init; } = 16;
    /// <summary>Fraction of the main path's delivery rate used while a trial runs beside it.</summary>
    public double TrialShare { get; init; } = 0.25;
    /// <summary>Maximum number of adjacent beside/top interval pairs compared by one trial.</summary>
    public int TrialPairs { get; init; } = 8;
    /// <summary>Shortest interval used for one paired sample, keeping short-RTT trials observable.</summary>
    public double TrialMinimumTripMilliseconds { get; init; } = 20.0;
    public long TrialTimeoutMilliseconds { get; init; } = 5000;
    public long TrialRetryBaseMilliseconds { get; init; } = 10_000;
    public long TrialRetryMaximumMilliseconds { get; init; } = 600_000;
    public int LineSamples { get; init; } = 4;
    public int LineHistoryCapacity { get; init; } = 128;
    public double LineMinimumIntervalMilliseconds { get; init; } = 31.25;
    public int YieldCycleRounds { get; init; } = 8;
    public double MinimumYieldFraction { get; init; } = 1.0 / 16.0;
    public long FirstBurstBytes { get; init; } = 256 * 1024;

    internal void Validate()
    {
        if (MainSwitchImprovement < 0 || MainSwitchImprovement > 1)
            throw new ArgumentOutOfRangeException(nameof(MainSwitchImprovement), "main path improvement must be in 0..1");
        if (FullRounds < 1) throw new ArgumentOutOfRangeException(nameof(FullRounds));
        if (MaximumPathsInUse < 2) throw new ArgumentOutOfRangeException(nameof(MaximumPathsInUse));
        if (TrialShare is <= 0 or > 1) throw new ArgumentOutOfRangeException(nameof(TrialShare));
        if (TrialPairs < 1) throw new ArgumentOutOfRangeException(nameof(TrialPairs));
        if (TrialMinimumTripMilliseconds < 0) throw new ArgumentOutOfRangeException(nameof(TrialMinimumTripMilliseconds));
        if (TrialTimeoutMilliseconds < 1) throw new ArgumentOutOfRangeException(nameof(TrialTimeoutMilliseconds));
        if (TrialRetryBaseMilliseconds < 1 || TrialRetryMaximumMilliseconds < TrialRetryBaseMilliseconds)
            throw new ArgumentOutOfRangeException(nameof(TrialRetryBaseMilliseconds));
        if (LineSamples < 2) throw new ArgumentOutOfRangeException(nameof(LineSamples));
        if (LineHistoryCapacity < LineSamples) throw new ArgumentOutOfRangeException(nameof(LineHistoryCapacity));
        if (LineMinimumIntervalMilliseconds < 0) throw new ArgumentOutOfRangeException(nameof(LineMinimumIntervalMilliseconds));
        if (YieldCycleRounds < 1) throw new ArgumentOutOfRangeException(nameof(YieldCycleRounds));
        if (MinimumYieldFraction is <= 0 or > 1) throw new ArgumentOutOfRangeException(nameof(MinimumYieldFraction));
        if (FirstBurstBytes < 0) throw new ArgumentOutOfRangeException(nameof(FirstBurstBytes));
    }
}

/// <summary>
/// Chooses one main route, widens only for sustained bulk demand, and admits another route first as
/// a short WIDEN trial. A trial alternates intervals beside the main rate and on top of it, pairs
/// adjacent interval rates, and decides from their mean relative to its uncertainty. Paths whose
/// queue variation moves independently are taken directly as helpers; helpers sharing variation
/// with the main path yield their rate and retire after a full pinned cycle. Restart bursts reuse
/// a bounded remembered rate. All measurements and time are injected, so the policy is deterministic.
/// </summary>
public sealed class AdaptivePathPolicy
{
    private readonly record struct QueueSample(long AtMilliseconds, double DelayMilliseconds);
    private struct TrialIntervalRate { public double Total; public double Trial; }

    private sealed class LaneState
    {
        public LaneState(byte pathId, long retryBase)
        {
            PathId = pathId;
            RetryDelayMilliseconds = retryBase;
        }

        public byte PathId { get; }
        public bool Available;
        public bool Doubt;
        public bool HasObservation;
        public double RttMilliseconds;
        public double MinRttMilliseconds;
        public double RateBytesPerSecond;
        public double QueueDelayMilliseconds;
        public double LossFraction;
        public long CongestionWindowBytes;
        public long InFlightBytes;
        public long LastPacketsSent;
        public long LastDeliveredBytes;
        public long DeliveredAtMilliseconds;
        public bool Steady;
        public bool Helps;
        public long RetryAtMilliseconds;
        public long RetryDelayMilliseconds;
        public bool Pinned;
        public long PinnedAtMilliseconds;
        public double YieldFraction = 1.0;
        public bool SharedLine;
        public bool LineSeen;
        public bool LineAlike;
        public double RestartRateBytesPerSecond;
        public bool RestartActive;
        public StreamHasteMemory? Haste;
        public readonly List<QueueSample> QueueSamples = new();
        public long LastQueueSampleAtMilliseconds = long.MinValue / 4;
    }

    private sealed class ActiveTrial
    {
        public ActiveTrial(byte pathId, long startedAt)
        {
            PathId = pathId;
            StartedAtMilliseconds = startedAt;
        }

        public byte PathId { get; }
        public long StartedAtMilliseconds { get; }
        public long MeasurementFromMilliseconds;
        public double TripMilliseconds;
        public bool OnTop;
        public long LoanBytes;
        public readonly List<TrialIntervalRate> Intervals = new();
        public readonly List<TrialCounter> Counters = new();
    }

    private sealed class TrialCounter
    {
        public byte PathId;
        public int CompletedIntervals;
        public ulong DeliveredAtLast;
        public long AtLast;
    }

    private readonly AdaptivePathPolicyOptions _options;
    private readonly List<LaneState> _states = new();
    private readonly Dictionary<byte, LaneState> _byId = new();
    private readonly Dictionary<byte, AdaptiveLaneDecision> _decisions = new();
    private byte? _mainId;
    private long _nowMilliseconds;
    private long _backlogBytes = -1;
    private bool _long;
    private ActiveTrial? _trial;
    private int _trialPairs;
    private double _trialSum;
    private double _trialSquares;
    private long _pendingRepaymentBytes;

    public AdaptivePathPolicy(AdaptivePathPolicyOptions? options = null, StreamPathMemory? memory = null)
    {
        _options = options ?? new AdaptivePathPolicyOptions();
        _options.Validate();
        if (memory is not null)
        {
            _mainId = memory.MainPathId;
            foreach (StreamPathMemoryEntry entry in memory.Paths ?? Array.Empty<StreamPathMemoryEntry>())
            {
                LaneState state = GetOrCreate(entry.PathId);
                state.Helps = entry.Helps;
                state.RestartRateBytesPerSecond = Math.Max(0, entry.RestartRateBytesPerSecond);
                state.RetryAtMilliseconds = entry.RetryAtMilliseconds;
                state.Haste = entry.Haste;
            }
        }
    }

    /// <summary>Current main path id, or null before the first observation.</summary>
    public byte? MainPathId => _mainId;

    /// <summary>Current role decisions, keyed by path id.</summary>
    public IReadOnlyDictionary<byte, AdaptiveLaneDecision> Decisions => _decisions;

    /// <summary>True once sustained bulk demand has asked for more capacity than the main path carries.</summary>
    public bool IsWidening => _long;

    /// <summary>Path currently selected for a trial, or null when no trial is underway.</summary>
    public int? ActiveTrialPathId => _trial is null ? null : _trial.PathId;

    /// <summary>Paired beside/top samples from the latest trial (or the running trial).</summary>
    public int TrialPairsCompleted => _trialPairs;

    /// <summary>Mean excess delivery of a top interval over its beside interval and half the trial's own rate.</summary>
    public double TrialMeanExcessBytesPerSecond => _trialPairs > 0 ? _trialSum / _trialPairs : 0;

    /// <summary>Small-sample standard error used by the one-standard-error verdict, or positive infinity before two pairs.</summary>
    public double TrialStandardErrorBytesPerSecond => ComputeStandardError(_trialPairs, _trialSum, _trialSquares);

    /// <summary>True while the current trial alternates an on-top interval.</summary>
    public bool TrialIsOnTop => _trial is not null && _trial.MeasurementFromMilliseconds > 0 && _trial.OnTop;

    /// <summary>True when the current trial has started collecting paired interval rates.</summary>
    public bool TrialIsMeasuring => _trial is not null && _trial.MeasurementFromMilliseconds > 0;

    /// <summary>Bytes sent above the main rate during the current trial that a failed verdict repays.</summary>
    public long TrialLoanBytes => _trial?.LoanBytes ?? 0;

    /// <summary>Pacing debt queued by failed trials and not yet taken by the connection.</summary>
    public long PendingTrialRepaymentBytes => _pendingRepaymentBytes;

    /// <summary>Remaining bytes to delay on the main pacer, clearing the policy's pending debt.</summary>
    public long TakeTrialLoanRepayment()
    {
        long debt = _pendingRepaymentBytes;
        _pendingRepaymentBytes = 0;
        return debt;
    }

    public bool TryGetDecision(byte pathId, out AdaptiveLaneDecision decision) =>
        _decisions.TryGetValue(pathId, out decision);

    private LaneState GetOrCreate(byte pathId)
    {
        if (_byId.TryGetValue(pathId, out LaneState? existing)) return existing;
        LaneState created = new(pathId, _options.TrialRetryBaseMilliseconds);
        _byId.Add(pathId, created);
        _states.Add(created);
        return created;
    }

    private static double ComputeStandardError(int count, double sum, double squares)
    {
        if (count < 2) return double.PositiveInfinity;
        double mean = sum / count;
        double variance = Math.Max(0, squares / count - mean * mean);
        return Math.Sqrt(variance / (count - 1)) * (1.0 + 2.0 / (count - 1));
    }

    private int StatisticalVerdict()
    {
        if (_trialPairs < 2) return 0;
        double mean = TrialMeanExcessBytesPerSecond;
        double uncertainty = TrialStandardErrorBytesPerSecond;
        return mean > uncertainty ? 1 : mean < -uncertainty ? -1 : 0;
    }

    private double PredictedMilliseconds(LaneState state)
    {
        // A route that has never returned a packet has no delivery estimate. Treating
        // zero as a 20 ms path with the initial cwnd as a measured bandwidth would make
        // every freshly offered idle route look faster than an active main route and
        // turn the first WIDEN opportunity into an unintended main-path switch.
        if (!(state.RttMilliseconds > 0))
            return state.RateBytesPerSecond > 0 ? 20.0 : double.PositiveInfinity;
        double rtt = state.RttMilliseconds;
        double rate = state.RateBytesPerSecond;
        if (rate <= 0 && state.CongestionWindowBytes > 0)
            rate = state.CongestionWindowBytes * 1000.0 / Math.Max(1.0, rtt);
        if (rate <= 0) return double.PositiveInfinity;
        double serialization = 1000.0 * (state.InFlightBytes + 1200.0) / rate;
        return rtt + serialization;
    }

    private double OutLeastMilliseconds(LaneState state)
    {
        if (state.MinRttMilliseconds > 0) return state.MinRttMilliseconds;
        if (state.RttMilliseconds > 0) return state.RttMilliseconds;
        return double.PositiveInfinity;
    }

    private void ResetForMain(LaneState state)
    {
        state.Helps = false;
        state.RetryAtMilliseconds = 0;
        state.RetryDelayMilliseconds = _options.TrialRetryBaseMilliseconds;
        state.YieldFraction = 1.0;
        state.SharedLine = false;
        state.Pinned = false;
    }

    private void FailTrial(ActiveTrial trial, long nowMilliseconds)
    {
        _pendingRepaymentBytes += trial.LoanBytes;
        LaneState? state = _byId.TryGetValue(trial.PathId, out LaneState? existing) ? existing : null;
        if (state is not null)
        {
            state.Helps = false;
            state.SharedLine = false;
            state.YieldFraction = 1.0;
            state.Pinned = false;
            state.RetryAtMilliseconds = nowMilliseconds + state.RetryDelayMilliseconds;
            state.RetryDelayMilliseconds = Math.Min(_options.TrialRetryMaximumMilliseconds, state.RetryDelayMilliseconds * 2);
        }
        _trial = null;
    }

    private void CompleteTrial(ActiveTrial trial, bool helps, long nowMilliseconds)
    {
        LaneState? state = _byId.TryGetValue(trial.PathId, out LaneState? existing) ? existing : null;
        if (!helps)
        {
            FailTrial(trial, nowMilliseconds);
            return;
        }
        if (state is not null)
        {
            state.Helps = true;
            state.RetryAtMilliseconds = 0;
            state.RetryDelayMilliseconds = _options.TrialRetryBaseMilliseconds;
            state.Pinned = false;
        }
        _trial = null;
    }

    private void CancelTrial()
    {
        _trial = null;
        _trialPairs = 0;
        _trialSum = 0;
        _trialSquares = 0;
    }

    private void RecordQueueSample(LaneState state, long nowMilliseconds, double queueDelayMilliseconds)
    {
        LaneState? main = _mainId is byte mainId && _byId.TryGetValue(mainId, out LaneState? found) ? found : null;
        double mainRtt = main is not null && !ReferenceEquals(main, state) ? main.RttMilliseconds
            : state.RttMilliseconds;
        double interval = Math.Max(_options.LineMinimumIntervalMilliseconds, mainRtt / 4.0);
        if (state.QueueSamples.Count == 0 || nowMilliseconds - state.LastQueueSampleAtMilliseconds >= interval)
        {
            state.QueueSamples.Add(new QueueSample(nowMilliseconds, Math.Max(0, queueDelayMilliseconds)));
            if (state.QueueSamples.Count > _options.LineHistoryCapacity)
                state.QueueSamples.RemoveRange(0, state.QueueSamples.Count - _options.LineHistoryCapacity);
            state.LastQueueSampleAtMilliseconds = nowMilliseconds;
        }
    }

    private void RefreshLineAndYield(LaneState state, LaneState? main)
    {
        if (main is null || state.PathId == main.PathId || !state.HasObservation || !state.Available || state.Doubt
            || !main.HasObservation || !main.Available)
        {
            state.LineSeen = false;
            state.LineAlike = false;
            state.SharedLine = false;
            state.YieldFraction = 1.0;
            state.Pinned = false;
            return;
        }

        int n = 0;
        double meanX = 0, meanY = 0;
        List<(double X, double Y)> pairs = new();
        int firstLane = Math.Max(0, state.QueueSamples.Count - _options.LineHistoryCapacity);
        int firstMain = Math.Max(0, main.QueueSamples.Count - _options.LineHistoryCapacity);
        for (int i = firstLane; i < state.QueueSamples.Count; i++)
        {
            QueueSample laneSample = state.QueueSamples[i];
            for (int j = firstMain; j < main.QueueSamples.Count; j++)
            {
                QueueSample mainSample = main.QueueSamples[j];
                if (mainSample.AtMilliseconds != laneSample.AtMilliseconds) continue;
                pairs.Add((mainSample.DelayMilliseconds, laneSample.DelayMilliseconds));
                meanX += mainSample.DelayMilliseconds;
                meanY += laneSample.DelayMilliseconds;
                n++;
                break;
            }
        }
        if (n < _options.LineSamples)
        {
            state.LineSeen = false;
            state.LineAlike = false;
            state.SharedLine = false;
            state.YieldFraction = 1.0;
            state.Pinned = false;
            return;
        }
        meanX /= n;
        meanY /= n;
        double varX = 0, varY = 0, covariance = 0;
        foreach ((double x, double y) in pairs)
        {
            double dx = x - meanX, dy = y - meanY;
            varX += dx * dx;
            varY += dy * dy;
            covariance += dx * dy;
        }
        varX /= n;
        varY /= n;
        covariance /= n;
        double changeThreshold = Math.Max(main.MinRttMilliseconds, _options.TrialMinimumTripMilliseconds)
            * _options.TrialShare * 0.5;
        state.LineSeen = Math.Sqrt(varX) > changeThreshold;
        state.LineAlike = state.LineSeen && 4.0 * covariance > varX + varY;
        if (!state.Helps)
        {
            state.SharedLine = false;
            state.YieldFraction = 1.0;
            state.Pinned = false;
            return;
        }
        state.SharedLine = state.LineAlike;
        if (!state.LineAlike)
        {
            state.YieldFraction = 1.0;
            state.Pinned = false;
            return;
        }
        double keep = Math.Max(0.5, Math.Min(state.MinRttMilliseconds, main.MinRttMilliseconds) / 32.0);
        double shared = Math.Min(state.QueueDelayMilliseconds, main.QueueDelayMilliseconds)
            - Math.Abs(state.QueueDelayMilliseconds - main.QueueDelayMilliseconds) - keep;
        if (shared <= 0)
        {
            state.YieldFraction = 1.0;
            state.Pinned = false;
            return;
        }
        double yield = Math.Clamp(1.0 - 4.0 * shared / Math.Max(1.0, state.MinRttMilliseconds),
            _options.MinimumYieldFraction, 1.0);
        state.YieldFraction = yield;
        if (yield <= _options.MinimumYieldFraction + 1e-9)
        {
            if (!state.Pinned)
            {
                state.Pinned = true;
                state.PinnedAtMilliseconds = _nowMilliseconds;
            }
            else
            {
                double helperRtt = state.RttMilliseconds > 0 ? state.RttMilliseconds : main.RttMilliseconds;
                if (_nowMilliseconds - state.PinnedAtMilliseconds >= _options.YieldCycleRounds * Math.Max(20.0, helperRtt))
                {
                    state.Helps = false;
                    state.SharedLine = false;
                    state.YieldFraction = 1.0;
                    state.Pinned = false;
                    state.RetryAtMilliseconds = _nowMilliseconds + state.RetryDelayMilliseconds;
                    state.RetryDelayMilliseconds = Math.Min(_options.TrialRetryMaximumMilliseconds, state.RetryDelayMilliseconds * 2);
                }
            }
        }
        else
        {
            state.Pinned = false;
        }
    }

    private int UsedPathCount(LaneState main)
    {
        int count = 1;
        foreach (LaneState state in _states)
            if (state.PathId != main.PathId && state.Helps && state.Available && !state.Doubt) count++;
        return count;
    }

    private bool AllUsedPathsSteady(LaneState main)
    {
        if (!main.Steady) return false;
        foreach (LaneState state in _states)
            if (state.PathId != main.PathId && state.Helps && state.Available && !state.Doubt && !state.Steady)
                return false;
        return true;
    }

    private LaneState? PickCandidate(long nowMilliseconds, bool onlyOwnLines)
    {
        LaneState? best = null;
        double bestCost = double.PositiveInfinity;
        foreach (LaneState state in _states)
        {
            if (state.PathId == _mainId || state.Helps || !state.Available || state.Doubt
                || !state.HasObservation || nowMilliseconds < state.RetryAtMilliseconds) continue;
            if (onlyOwnLines && !(state.LineSeen && !state.LineAlike)) continue;
            double cost = OutLeastMilliseconds(state);
            if (best is null || cost < bestCost || (cost == bestCost && state.PathId < best.PathId))
            {
                best = state;
                bestCost = cost;
            }
        }
        return best;
    }

    private bool TrySelectTrial(long nowMilliseconds, byte? explicitPath = null)
    {
        if (!_long || _trial is not null || _mainId is not byte mainId || !_byId.TryGetValue(mainId, out LaneState? main))
            return false;
        if (!main.Steady || UsedPathCount(main) >= _options.MaximumPathsInUse) return false;
        LaneState? chosen;
        if (explicitPath is byte wanted)
        {
            if (!_byId.TryGetValue(wanted, out chosen) || chosen.PathId == mainId || chosen.Helps
                || !chosen.Available || chosen.Doubt || nowMilliseconds < chosen.RetryAtMilliseconds)
                return false;
        }
        else
        {
            chosen = PickCandidate(nowMilliseconds, onlyOwnLines: false);
            if (chosen is null) return false;
        }
        _trial = new ActiveTrial(chosen.PathId, nowMilliseconds);
        _trialPairs = 0;
        _trialSum = 0;
        _trialSquares = 0;
        return true;
    }

    private void UpdateWidenDemand(LaneState? main)
    {
        if (main is null || _backlogBytes <= 0) return;
        double rtt = main.RttMilliseconds > 0 ? main.RttMilliseconds : main.MinRttMilliseconds;
        if (rtt <= 0) return;
        double rate = main.RateBytesPerSecond;
        if (rate <= 0 && main.CongestionWindowBytes > 0)
            rate = main.CongestionWindowBytes * 1000.0 / rtt;
        if (rate <= 0) return;
        double doneMilliseconds = 1000.0 * Math.Min(_backlogBytes, 1L << 30) / rate;
        if (doneMilliseconds > _options.FullRounds * rtt) _long = true;
    }

    private void BeginMeasurement(long nowMilliseconds, LaneState main)
    {
        ActiveTrial trial = _trial!;
        trial.MeasurementFromMilliseconds = nowMilliseconds;
        double trip = _options.TrialMinimumTripMilliseconds;
        trial.Counters.Clear();
        trial.Intervals.Clear();
        for (int i = 0; i < _options.TrialPairs * 2; i++) trial.Intervals.Add(default);
        foreach (LaneState state in _states)
        {
            if (state.PathId != main.PathId && state.PathId != trial.PathId && !(state.Helps && state.Available && !state.Doubt))
                continue;
            if (state.PathId != main.PathId && state.PathId != trial.PathId && !state.Steady) continue;
            if (state.PathId == trial.PathId && state.RttMilliseconds <= 0) continue;
            if (state.PathId != trial.PathId && state.MinRttMilliseconds > trip) trip = state.MinRttMilliseconds;
            trial.Counters.Add(new TrialCounter
            {
                PathId = state.PathId,
                DeliveredAtLast = (ulong)Math.Max(0, state.LastDeliveredBytes),
                AtLast = state.DeliveredAtMilliseconds,
            });
        }
        trial.TripMilliseconds = Math.Max(_options.TrialMinimumTripMilliseconds, trip);
        trial.OnTop = false;
    }

    private void WeighTrial(long nowMilliseconds)
    {
        ActiveTrial trial = _trial!;
        int totalIntervals = _options.TrialPairs * 2;
        int told = totalIntervals;
        foreach (TrialCounter counter in trial.Counters)
        {
            if (!_byId.TryGetValue(counter.PathId, out LaneState? state))
            {
                told = 0;
                continue;
            }
            while (counter.CompletedIntervals < totalIntervals)
            {
                double boundary = trial.MeasurementFromMilliseconds
                    + (counter.CompletedIntervals + 1) * trial.TripMilliseconds;
                if (nowMilliseconds < boundary) break;
                int interval = counter.CompletedIntervals;
                TrialIntervalRate rates = trial.Intervals[interval];
                if (state.RttMilliseconds > 0 && state.DeliveredAtMilliseconds > counter.AtLast
                    && (ulong)Math.Max(0, state.LastDeliveredBytes) > counter.DeliveredAtLast)
                {
                    double rate = ((ulong)Math.Max(0, state.LastDeliveredBytes) - counter.DeliveredAtLast)
                        * 1000.0 / Math.Max(1.0, state.DeliveredAtMilliseconds - counter.AtLast);
                    rates.Total += rate;
                    if (state.PathId == trial.PathId) rates.Trial = rate;
                }
                trial.Intervals[interval] = rates;
                counter.DeliveredAtLast = (ulong)Math.Max(0, state.LastDeliveredBytes);
                counter.AtLast = state.DeliveredAtMilliseconds;
                counter.CompletedIntervals++;
            }
            told = Math.Min(told, counter.CompletedIntervals);
        }
        while (_trialPairs < _options.TrialPairs && 2 * _trialPairs + 2 <= told)
        {
            TrialIntervalRate beside = trial.Intervals[2 * _trialPairs];
            TrialIntervalRate onTop = trial.Intervals[2 * _trialPairs + 1];
            double excess = onTop.Total - beside.Total - onTop.Trial * 0.5;
            _trialSum += excess;
            _trialSquares += excess * excess;
            _trialPairs++;
        }
    }

    private void AdvanceWiden(long nowMilliseconds)
    {
        if (_mainId is not byte mainId || !_byId.TryGetValue(mainId, out LaneState? main))
        {
            if (_trial is not null) CancelTrial();
            return;
        }
        UpdateWidenDemand(main);
        if (_trial is not null)
        {
            if (!_byId.TryGetValue(_trial.PathId, out LaneState? trialState)
                || !trialState.Available || trialState.Doubt || trialState.PathId == mainId)
            {
                CancelTrial();
                return;
            }
            if (_trial.MeasurementFromMilliseconds == 0)
            {
                if (nowMilliseconds - _trial.StartedAtMilliseconds > _options.TrialTimeoutMilliseconds)
                {
                    bool helpsOnTimeout = _trialSum > 0 || (!trialState.LineAlike && trialState.RateBytesPerSecond > 0);
                    CompleteTrial(_trial, helpsOnTimeout, nowMilliseconds);
                    return;
                }
                if (trialState.Steady && trialState.RateBytesPerSecond > 0 && trialState.RttMilliseconds > 0
                    && AllUsedPathsSteady(main))
                    BeginMeasurement(nowMilliseconds, main);
            }
            if (_trial is null) return;
            if (_trial.MeasurementFromMilliseconds > 0)
            {
                double elapsed = nowMilliseconds - _trial.MeasurementFromMilliseconds;
                _trial.OnTop = elapsed > 0 && Math.Floor(elapsed / _trial.TripMilliseconds) % 2 == 1;
                WeighTrial(nowMilliseconds);
                int verdict = StatisticalVerdict();
                if (verdict != 0)
                {
                    CompleteTrial(_trial, verdict > 0, nowMilliseconds);
                    return;
                }
                if (_trialPairs >= _options.TrialPairs
                    || nowMilliseconds - _trial.StartedAtMilliseconds > _options.TrialTimeoutMilliseconds)
                {
                    bool helps = _trialSum > 0 || (!trialState.LineAlike && trialState.RateBytesPerSecond > 0);
                    CompleteTrial(_trial, helps, nowMilliseconds);
                    return;
                }
            }
            return;
        }

        if (!_long || _trial is not null || UsedPathCount(main) >= _options.MaximumPathsInUse) return;
        LaneState? ownLine;
        while ((ownLine = PickCandidate(nowMilliseconds, onlyOwnLines: true)) is not null)
        {
            ownLine.Helps = true;
            ownLine.SharedLine = false;
            ownLine.YieldFraction = 1.0;
            ownLine.RetryAtMilliseconds = 0;
            ownLine.RetryDelayMilliseconds = _options.TrialRetryBaseMilliseconds;
            if (UsedPathCount(main) >= _options.MaximumPathsInUse) return;
        }
        if (AllUsedPathsSteady(main) && UsedPathCount(main) < _options.MaximumPathsInUse)
            TrySelectTrial(nowMilliseconds);
    }

    /// <summary>Applies one snapshot of per-path delivery and congestion observations.</summary>
    public void Observe(IReadOnlyList<StreamPathObservation> observations, long nowMilliseconds)
    {
        ArgumentNullException.ThrowIfNull(observations);
        _nowMilliseconds = nowMilliseconds;
        HashSet<byte> present = new();
        foreach (StreamPathObservation observation in observations)
        {
            if (!present.Add(observation.PathId))
                throw new ArgumentException($"stream path id {observation.PathId} was observed twice", nameof(observations));
            LaneState state = GetOrCreate(observation.PathId);
            state.Available = observation.Available;
            state.Doubt = observation.Doubt;
            state.HasObservation = true;
            state.RttMilliseconds = Math.Max(0, observation.SmoothedRoundTripMilliseconds);
            state.MinRttMilliseconds = Math.Max(0, observation.MinimumRoundTripMilliseconds);
            state.RateBytesPerSecond = Math.Max(0, observation.DeliveryRateBytesPerSecond);
            state.CongestionWindowBytes = Math.Max(0, observation.CongestionWindowBytes);
            state.InFlightBytes = Math.Max(0, observation.InFlightBytes);
            state.LossFraction = Math.Clamp(observation.SmoothedLossFraction, 0.0, 1.0);
            state.QueueDelayMilliseconds = Math.Max(0, observation.QueueDelayMilliseconds);
            state.LastPacketsSent = observation.PacketsSent;
            state.LastDeliveredBytes = observation.DeliveredBytes;
            state.DeliveredAtMilliseconds = observation.DeliveredAtMilliseconds >= 0
                ? observation.DeliveredAtMilliseconds : nowMilliseconds;
            state.Steady = observation.Steady && state.RttMilliseconds > 0 && state.RateBytesPerSecond > 0;
            if (observation.BacklogBytes >= 0) _backlogBytes = Math.Max(0, observation.BacklogBytes);
            RecordQueueSample(state, nowMilliseconds, state.QueueDelayMilliseconds);
        }
        if (!observations.Any(item => item.BacklogBytes >= 0) && _backlogBytes < 0) _backlogBytes = -1;
        foreach (LaneState state in _states)
        {
            if (present.Contains(state.PathId)) continue;
            state.Available = false;
            state.Doubt = false;
            state.Steady = false;
        }

        LaneState? main = _mainId is byte mainId && _byId.TryGetValue(mainId, out LaneState? existingMain) ? existingMain : null;
        LaneState? best = null;
        double bestCost = double.PositiveInfinity;
        foreach (LaneState state in _states)
        {
            if (!state.HasObservation || !state.Available || state.Doubt) continue;
            double cost = PredictedMilliseconds(state);
            if (best is null || cost < bestCost)
            {
                bestCost = cost;
                best = state;
            }
        }
        if (best is null)
        {
            foreach (LaneState state in _states)
            {
                if (!state.HasObservation || !state.Available) continue;
                double cost = PredictedMilliseconds(state);
                if (best is null || cost < bestCost)
                {
                    bestCost = cost;
                    best = state;
                }
            }
        }
        bool mainValid = main is not null && main.HasObservation && main.Available && (main.Doubt is false || best == main);
        if (best is not null && (main is null || !mainValid))
        {
            if (main is not null) ResetForMain(main);
            main = best;
            _mainId = main.PathId;
            ResetForMain(main);
            if (_trial is not null) CancelTrial();
        }
        else if (best is not null && main is not null && best != main)
        {
            double mainCost = PredictedMilliseconds(main);
            if (bestCost * (1.0 + _options.MainSwitchImprovement) < mainCost)
            {
                ResetForMain(main);
                main = best;
                _mainId = main.PathId;
                ResetForMain(main);
                if (_trial is not null) CancelTrial();
            }
        }

        if (main is not null)
        {
            foreach (LaneState state in _states)
                if (state.PathId != main.PathId) RefreshLineAndYield(state, main);
        }
        AdvanceWiden(nowMilliseconds);
        if (main is not null)
        {
            foreach (LaneState state in _states)
                if (state.PathId != main.PathId) RefreshLineAndYield(state, main);
        }

        foreach (LaneState state in _states)
        {
            bool isMain = state.PathId == _mainId;
            bool activeTrial = _trial is not null && state.PathId == _trial.PathId;
            bool eligible = !isMain && !state.Helps && state.Available && !state.Doubt
                && nowMilliseconds >= state.RetryAtMilliseconds && (_trial is null || activeTrial);
            double share = activeTrial && _mainId is byte id && _byId.TryGetValue(id, out LaneState? mainForShare)
                ? mainForShare.RateBytesPerSecond * _options.TrialShare : 0;
            _decisions[state.PathId] = new AdaptiveLaneDecision(
                state.PathId,
                isMain,
                state.Helps && !isMain,
                activeTrial || eligible,
                isMain || !state.Helps ? 1.0 : state.YieldFraction,
                state.SharedLine && state.Helps && !isMain)
            {
                IsTrialActive = activeTrial,
                IsTrialMeasuring = activeTrial && _trial!.MeasurementFromMilliseconds > 0,
                TrialIsOnTop = activeTrial && _trial!.MeasurementFromMilliseconds > 0 && _trial.OnTop,
                TrialRateShareBytesPerSecond = share,
            };
        }
    }

    /// <summary>Marks a bulk packet sent on a route, optionally selecting it for a pending WIDEN trial.</summary>
    public void OnBulkPacketSent(byte pathId, long nowMilliseconds) => OnBulkPacketSent(pathId, nowMilliseconds, 0);

    /// <summary>Marks a bulk packet sent on a route and accounts for on-top trial bytes that a failure repays.</summary>
    public void OnBulkPacketSent(byte pathId, long nowMilliseconds, long wireBytes)
    {
        LaneState state = GetOrCreate(pathId);
        if (_trial is null)
        {
            if (TrySelectTrial(nowMilliseconds, pathId)) state = _byId[pathId];
            else return;
        }
        if (_trial is not null && _trial.PathId == pathId && _trial.MeasurementFromMilliseconds > 0
            && _trial.OnTop && wireBytes > 0)
            _trial.LoanBytes += wireBytes;
    }

    /// <summary>Records an acknowledgement or loss sample and its queue-delay estimate for a lane.</summary>
    /// <param name="deliveryRateBytesPerSecond">The estimator's current delivery rate, used to learn a restart burst.</param>
    public void OnAck(byte pathId, long nowMilliseconds, int deliveredBytes, int lostPackets,
        double queueDelayMilliseconds, double deliveryRateBytesPerSecond = 0)
    {
        LaneState state = GetOrCreate(pathId);
        RecordQueueSample(state, nowMilliseconds, Math.Max(0, queueDelayMilliseconds));
        if (state.RestartActive && deliveredBytes + lostPackets > 0)
        {
            if (lostPackets > 0)
                state.RestartRateBytesPerSecond = Math.Max(0, state.RestartRateBytesPerSecond * 0.75);
            else if (deliveredBytes > 0 && deliveryRateBytesPerSecond > 0)
                state.RestartRateBytesPerSecond = Math.Max(state.RestartRateBytesPerSecond, deliveryRateBytesPerSecond);
            state.RestartActive = false;
        }
    }

    /// <summary>
    /// Starts a restart burst on a path and returns the bytes that may be granted above the normal
    /// pacing allowance for a quarter round trip. The first burst uses startup speed; later bursts
    /// use a remembered rate plus 25 percent. A loss sample reduces the remembered rate instead of
    /// letting an old burst drive repeated overrun.
    /// </summary>
    public long OnRestart(byte pathId, long nowMilliseconds, double minimumRoundTripMilliseconds, double baseRateBytesPerSecond)
    {
        LaneState state = GetOrCreate(pathId);
        double rtt = minimumRoundTripMilliseconds > 0 ? minimumRoundTripMilliseconds
            : state.MinRttMilliseconds > 0 ? state.MinRttMilliseconds
            : state.RttMilliseconds > 0 ? state.RttMilliseconds : 100.0;
        double speed = state.RestartRateBytesPerSecond > 0
            ? state.RestartRateBytesPerSecond * 1.25
            : Math.Max(baseRateBytesPerSecond * 2.0, Math.Max(baseRateBytesPerSecond, state.RateBytesPerSecond));
        double allowance = speed * rtt / 4000.0;
        state.RestartActive = true;
        return (long)Math.Floor(Math.Min(_options.FirstBurstBytes, Math.Max(0, allowance)));
    }

    /// <summary>Captures learned roles, cooldowns and restart rates for another connection.</summary>
    public StreamPathMemory CaptureMemory()
    {
        List<StreamPathMemoryEntry> entries = new();
        foreach (LaneState state in _states.OrderBy(item => item.PathId))
            entries.Add(new StreamPathMemoryEntry(state.PathId, state.Helps, state.RestartRateBytesPerSecond,
                state.RetryAtMilliseconds) { Haste = state.Haste });
        return new StreamPathMemory(_mainId, entries);
    }

    /// <summary>Reads HASTE learning carried by the memory supplied to this policy.</summary>
    public bool TryGetHasteMemory(byte pathId, out StreamHasteMemory? memory)
    {
        if (_byId.TryGetValue(pathId, out LaneState? state) && state.Haste is not null)
        {
            memory = state.Haste;
            return true;
        }
        memory = null;
        return false;
    }
}
