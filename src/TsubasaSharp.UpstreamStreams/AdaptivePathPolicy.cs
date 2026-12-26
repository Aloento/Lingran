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
    double QueueDelayMilliseconds);

/// <summary>Role of a path in the connection's adaptive multipath policy.</summary>
public readonly record struct AdaptiveLaneDecision(
    byte PathId,
    bool IsMain,
    bool Helps,
    bool IsTrial,
    double YieldFraction,
    bool SharedLine);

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

/// <summary>Tunable deterministic thresholds for adaptive path selection, trial, yield and restart learning.</summary>
public sealed class AdaptivePathPolicyOptions
{
    /// <summary>Relative predicted-time improvement required before moving the main path.</summary>
    public double MainSwitchImprovement { get; init; } = 0.25;
    public int TrialMinimumReports { get; init; } = 2;
    public long TrialMinimumDeliveredBytes { get; init; } = 1200;
    public double TrialMaximumLossFraction { get; init; } = 0.25;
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
        if (TrialMinimumReports < 1) throw new ArgumentOutOfRangeException(nameof(TrialMinimumReports));
        if (TrialMinimumDeliveredBytes < 0) throw new ArgumentOutOfRangeException(nameof(TrialMinimumDeliveredBytes));
        if (TrialMaximumLossFraction is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(TrialMaximumLossFraction));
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
/// Chooses one main route at a time, admitting a secondary route first as a bounded trial and only
/// then as a helper. Secondary routes are considered for bulk overflow while on trial, and a helper
/// that shares queue variation with the main route yields pacing bandwidth. Queue-delay samples are
/// correlated rather than trusting carrier identity. A short restart burst learns a per-path rate
/// from the first acknowledged sample, so a subsequent connection can resume without re-probing.
/// All inputs are injected observations, making the policy independent of a clock and transport.
/// </summary>
public sealed class AdaptivePathPolicy
{
    private readonly record struct QueueSample(long AtMilliseconds, double DelayMilliseconds);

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
        public bool Helps;
        public bool TrialActive;
        public long TrialStartedAtMilliseconds;
        public long TrialReports;
        public long TrialDeliveredBytes;
        public long RetryAtMilliseconds;
        public long RetryDelayMilliseconds;
        public bool Pinned;
        public long PinnedAtMilliseconds;
        public double YieldFraction = 1.0;
        public bool SharedLine;
        public double RestartRateBytesPerSecond;
        public bool RestartActive;
        public StreamHasteMemory? Haste;
        public readonly List<QueueSample> QueueSamples = new();
        public long LastQueueSampleAtMilliseconds = long.MinValue / 4;
    }

    private readonly AdaptivePathPolicyOptions _options;
    private readonly List<LaneState> _states = new();
    private readonly Dictionary<byte, LaneState> _byId = new();
    private readonly Dictionary<byte, AdaptiveLaneDecision> _decisions = new();
    private byte? _mainId;
    private long _nowMilliseconds;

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

    private void BeginTrial(LaneState state, long nowMilliseconds, long deliveredAnchor)
    {
        state.TrialActive = true;
        state.TrialStartedAtMilliseconds = nowMilliseconds;
        state.TrialReports = 0;
        state.TrialDeliveredBytes = Math.Max(0, state.LastDeliveredBytes - deliveredAnchor);
    }

    /// <summary>Marks the first bulk packet offered to a secondary path after its cooldown.</summary>
    /// <remarks>The scheduler should invoke this immediately after admitting a bulk packet; waiting
    /// for the next observation misses early delivery reports.</remarks>
    public void OnBulkPacketSent(byte pathId, long nowMilliseconds)
    {
        LaneState state = GetOrCreate(pathId);
        if (state.PathId == _mainId || state.Helps || state.TrialActive) return;
        if (nowMilliseconds < state.RetryAtMilliseconds) return;
        BeginTrial(state, nowMilliseconds, state.LastDeliveredBytes);
    }

    private double PredictedMilliseconds(LaneState state)
    {
        double rtt = state.RttMilliseconds > 0 ? state.RttMilliseconds : 20.0;
        double rate = state.RateBytesPerSecond;
        if (rate <= 0 && state.CongestionWindowBytes > 0)
            rate = state.CongestionWindowBytes * 1000.0 / Math.Max(1.0, rtt);
        double serialization = rate > 0 ? 1000.0 * (state.InFlightBytes + 1200.0) / rate : double.PositiveInfinity;
        return rtt + serialization;
    }

    private void ResetForMain(LaneState state)
    {
        state.Helps = false;
        state.TrialActive = false;
        state.RetryAtMilliseconds = 0;
        state.YieldFraction = 1.0;
        state.SharedLine = false;
        state.Pinned = false;
    }

    private void FailTrial(LaneState state, long nowMilliseconds)
    {
        state.TrialActive = false;
        state.Helps = false;
        state.SharedLine = false;
        state.YieldFraction = 1.0;
        state.Pinned = false;
        state.RetryAtMilliseconds = nowMilliseconds + state.RetryDelayMilliseconds;
        state.RetryDelayMilliseconds = Math.Min(_options.TrialRetryMaximumMilliseconds, state.RetryDelayMilliseconds * 2);
    }

    private void UpdateSharedLine(LaneState state, LaneState main)
    {
        if (!state.Helps || state.PathId == main.PathId)
        {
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
        bool seen = Math.Sqrt(varX) > Math.Max(main.MinRttMilliseconds, 20.0) * 0.125;
        bool alike = seen && 4.0 * covariance > varX + varY;
        state.SharedLine = alike;
        if (!alike)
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
            else if (_nowMilliseconds - state.PinnedAtMilliseconds >= _options.YieldCycleRounds * Math.Max(20.0, main.RttMilliseconds))
            {
                state.Helps = false;
                state.SharedLine = false;
                state.YieldFraction = 1.0;
                state.Pinned = false;
                state.RetryAtMilliseconds = _nowMilliseconds + state.RetryDelayMilliseconds;
                state.RetryDelayMilliseconds = Math.Min(_options.TrialRetryMaximumMilliseconds, state.RetryDelayMilliseconds * 2);
            }
        }
        else
        {
            state.Pinned = false;
        }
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
            long deliveredDelta = Math.Max(0, observation.DeliveredBytes - state.LastDeliveredBytes);
            bool sent = observation.PacketsSent > state.LastPacketsSent;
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
            if (state.TrialActive) state.TrialDeliveredBytes += deliveredDelta;
            if (!state.TrialActive && sent && state.PathId != _mainId && !state.Helps
                && nowMilliseconds >= state.RetryAtMilliseconds)
                BeginTrial(state, nowMilliseconds, state.LastDeliveredBytes - deliveredDelta);
        }
        foreach (LaneState state in _states)
        {
            if (present.Contains(state.PathId)) continue;
            state.Available = false;
            state.Doubt = false;
        }

        // Select a main path only when the incumbent is gone or another is better by the margin.
        LaneState? main = _mainId is byte mainId && _byId.TryGetValue(mainId, out LaneState? existingMain) ? existingMain : null;
        LaneState? best = null;
        double bestCost = double.PositiveInfinity;
        foreach (LaneState state in _states)
        {
            if (!state.HasObservation || !state.Available || state.Doubt) continue;
            double cost = PredictedMilliseconds(state);
            if (cost < bestCost)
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
                if (cost < bestCost)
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
            }
        }

        foreach (LaneState state in _states)
        {
            bool isMain = state.PathId == _mainId;
            if (isMain) continue;
            if (state.TrialActive)
            {
                if (!state.Available || state.Doubt)
                {
                    state.TrialActive = false;
                }
                else if (state.TrialReports >= _options.TrialMinimumReports
                    && state.TrialDeliveredBytes >= _options.TrialMinimumDeliveredBytes)
                {
                    if (state.LossFraction <= _options.TrialMaximumLossFraction && state.RateBytesPerSecond > 0 && state.RttMilliseconds > 0)
                    {
                        state.Helps = true;
                        state.TrialActive = false;
                        state.RetryAtMilliseconds = 0;
                        state.RetryDelayMilliseconds = _options.TrialRetryBaseMilliseconds;
                    }
                    else
                    {
                        FailTrial(state, nowMilliseconds);
                    }
                }
                else if (nowMilliseconds - state.TrialStartedAtMilliseconds >= _options.TrialTimeoutMilliseconds)
                {
                    if (state.TrialDeliveredBytes >= _options.TrialMinimumDeliveredBytes
                        && state.LossFraction <= _options.TrialMaximumLossFraction
                        && state.RateBytesPerSecond > 0 && state.RttMilliseconds > 0)
                    {
                        state.Helps = true;
                        state.TrialActive = false;
                        state.RetryAtMilliseconds = 0;
                        state.RetryDelayMilliseconds = _options.TrialRetryBaseMilliseconds;
                    }
                    else
                    {
                        FailTrial(state, nowMilliseconds);
                    }
                }
            }
        }

        if (main is not null)
        {
            foreach (LaneState state in _states)
                if (state.PathId != main.PathId) UpdateSharedLine(state, main);
        }

        foreach (LaneState state in _states)
        {
            bool isMain = state.PathId == _mainId;
            bool trial = !isMain && !state.Helps && state.Available && !state.Doubt
                && (state.TrialActive || nowMilliseconds >= state.RetryAtMilliseconds);
            _decisions[state.PathId] = new AdaptiveLaneDecision(
                state.PathId,
                isMain,
                state.Helps && !isMain,
                trial,
                isMain || !state.Helps ? 1.0 : state.YieldFraction,
                state.SharedLine && state.Helps && !isMain);
        }
    }

    /// <summary>Records an acknowledgement or loss sample and its queue-delay estimate for a lane.</summary>
    /// <param name="deliveryRateBytesPerSecond">The estimator's current delivery rate, used to learn a restart burst.</param>
    public void OnAck(byte pathId, long nowMilliseconds, int deliveredBytes, int lostPackets,
        double queueDelayMilliseconds, double deliveryRateBytesPerSecond = 0)
    {
        LaneState state = GetOrCreate(pathId);
        if (state.TrialActive && deliveredBytes + lostPackets > 0) state.TrialReports++;
        double mainRtt = _mainId is byte mainId && _byId.TryGetValue(mainId, out LaneState? main) ? main.RttMilliseconds : 0;
        double interval = Math.Max(_options.LineMinimumIntervalMilliseconds, mainRtt / 4.0);
        if (state.QueueSamples.Count == 0 || nowMilliseconds - state.LastQueueSampleAtMilliseconds >= interval)
        {
            state.QueueSamples.Add(new QueueSample(nowMilliseconds, Math.Max(0, queueDelayMilliseconds)));
            if (state.QueueSamples.Count > _options.LineHistoryCapacity)
                state.QueueSamples.RemoveRange(0, state.QueueSamples.Count - _options.LineHistoryCapacity);
            state.LastQueueSampleAtMilliseconds = nowMilliseconds;
        }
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
