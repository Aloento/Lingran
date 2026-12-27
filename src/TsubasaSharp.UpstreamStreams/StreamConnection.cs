using System.Text;

namespace TsubasaSharp.UpstreamStreams;

/// <summary>One packet handed to a path's transport callback with the route it belongs to.</summary>
internal readonly record struct OutgoingStreamPacket(
    byte PathId,
    byte[] Bytes,
    Action<ReadOnlyMemory<byte>> Send,
    bool Filler = false);

/// <summary>
/// Upstream Tsubasa stream connection: numbered packets with TALLY reports, OPEN/STREAM/FIN/RESET,
/// MAXDATA/WINDOWS flow control, MEMBER stripe accounting, WREPAIR forward erasure correction and
/// DATAGRAM delivery. Congestion control and pacing are sender-local policy on top of the wire
/// protocol; they do not change the bytes the peer reads.
/// </summary>
public sealed class StreamConnection
{
    private const int MaxAcceptBacklog = 4096;
    private const int MaxRecvSets = 4096;
    private const int StripeSpanLimit = 1024;
    private const int MaxOutgoingDatagrams = 64;
    private const long DatagramLifetimeMilliseconds = 50;
    private const long BriefSpanMilliseconds = 8;
    private const long BriefLifetimeMilliseconds = 1000;
    private const int PacketOverhead = 28;
    private const long MaxCongestionWindow = 64L * 1024 * 1024;
    private const int MaxRepairsPerStripe = 4 * StreamProtocol.StripeMax;
    private const int MaxPaths = 16;
    // A whole-symbol repair carries an entire member packet plus the repair packet's own
    // headers. Member packets leave this much room so a WREPAIR with the longest packet as
    // its symbol always fits MaxPacketSize: 20 bytes for packet number + below, and 22 bytes
    // for type, first, span, k, seed, and coded length.
    private const int WholeRepairHeaderReserve = 20 + 22;
    private const int LocalPathId = 0;
    private const double InitialMultipathGapGraceMilliseconds = 50.0;
    private const double MaximumMultipathGapGraceMilliseconds = 5000.0;

    private sealed class SentPacket
    {
        public SentPacket(ulong pn, byte[] bytes, long sentAt, SendStripe stripe, int index, byte pathId, bool urgent = false)
        {
            Pn = pn;
            Bytes = bytes;
            LastSentAt = sentAt;
            SentAt = sentAt;
            Stripe = stripe;
            Index = index;
            PathId = pathId;
            Urgent = urgent;
        }

        public ulong Pn { get; }
        public byte[] Bytes { get; }
        public long SentAt { get; }
        public long LastSentAt { get; set; }
        public SendStripe Stripe { get; }
        public int Index { get; }
        public byte PathId { get; }
        public bool Arrived { get; set; }
        public bool Urgent { get; }
    }

    private sealed class SendStripe
    {
        public byte PathId;
        public ulong First;
        public ulong LastPn;
        public readonly List<SentPacket> Members = new();
        public readonly List<StreamFecRepair> Generated = new();
        public bool Closed;
        public bool Done;
        public bool Whole;
        public int Got;
        public int RemoteRepairs;
        public int PendingRepairs;
        public int RepairTarget;
        public int SentRepairs;
        public uint GeneratedBaseIndex;
        public bool MissingKnown;
        public bool CoverageKnown;
        public bool Priority;
        public bool Brief;
        public bool Beside;
        /// <summary>Repairs code each member packet as two halves instead of one whole source.</summary>
        public bool Half;
        /// <summary>The sender stopped with this stripe unfinished: its repairs are final-flight work.</summary>
        public bool TailAhead;
        /// <summary>Chance of rebuilding this stripe to which its repairs are sized.</summary>
        public double AheadConfidence;
        /// <summary>A full timeout passed with members still unreported; top the stripe up to its full symbol count.</summary>
        public bool RecoverFully;
        /// <summary>Last time a full-loss repair set was queued; retries stay no faster than the RTO.</summary>
        public long LastRecoveryAtMilliseconds;
        /// <summary>Stripe carries a small awaited reply rather than a bulk download.</summary>
        public bool Soon;
        /// <summary>Members were sent as part of a short exploratory flight after a rest.</summary>
        public bool Burst;
        public long OpenedAtMilliseconds;
        public long DeadlineMilliseconds;
        public long RideByMilliseconds;
        public int Span => LastPn > First ? (int)(LastPn - First) : 0;
        public int K => Members.Count;
    }

    private readonly record struct PendingRepair(SendStripe Stripe, StreamFecRepair Repair, uint RepairIndex);

    private sealed class RecvStripe
    {
        public ulong First;
        public int Span;
        public int K;
        public int E;
        /// <summary>True for one symbol per source packet; false for the two-half coding.</summary>
        public bool Uncut;
        public bool Whole;
        public byte PathId;
        public bool HasPath;
        public readonly Dictionary<int, byte[]> Members = new();
        public readonly List<StreamFecRepair> Repairs = new();
        public int Got => K > 0 ? Math.Min(Members.Count, K) : Members.Count;
    }

    private readonly record struct OutgoingDatagram(ulong StreamId, byte[] Data, long QueuedAt);

    private sealed class LaneAckSample
    {
        public int Acked;
        public int Lost;
        public long AckedBytes;
        public long LostBytes;
        public ulong NewestAcked;
        public List<PathPacketOutcome>? Outcomes;
    }

    private sealed class StreamLane
    {
        public StreamLane(byte id, Action<ReadOnlyMemory<byte>> send, PathCongestionEstimator congestion, PacingShaper pacer)
        {
            Id = id;
            Send = send;
            Congestion = congestion;
            Pacer = pacer;
        }

        public byte Id { get; }
        public Action<ReadOnlyMemory<byte>> Send { get; set; }
        public bool Available { get; set; } = true;
        public bool Doubt { get; set; }
        public bool EffectiveAvailable { get; set; } = true;
        public PathCongestionEstimator Congestion { get; }
        public PacingShaper Pacer { get; }
        public StreamHasteController Haste { get; } = new();
        public StreamTailLossWindow TailLoss { get; } = new();
        public bool HalfRepairs;
        public SendStripe? OpenStripe { get; set; }
        public SendStripe? OpenBriefStripe { get; set; }
        public long BriefDueAtMilliseconds { get; set; }
        public long PacketsSent;
        public long WireBytesSent;
        public long CopiesSent;
        public ulong LastSentPacketNumber;
        public long LastSentAtMilliseconds;
    }

    private readonly object _gate = new();
    private readonly StreamConnectionOptions _options;
    private readonly Action<ReadOnlyMemory<byte>> _send;
    private readonly Func<long> _now;
    private readonly bool _reads312;
    private readonly bool _reads310;
    private long _malformedPackets;
    private string? _lastWireError;
    private long _datagramsSent;
    private long _datagramsDropped;
    private long _datagramsReceived;
    private long _datagramsOverrun;
    private long _datagramCrowdedEventCount;
    private bool _hasCrowdedAt;
    private long _crowdedAtMilliseconds;
    private double _busiestLatelyBytes;
    private double _worthBytes;
    private long _lastStreamActivityUpdate;
    private bool _hasStreamActivityUpdate;
    private readonly SortedDictionary<ulong, SentPacket> _unacked = new();
    private readonly List<SendStripe> _stripes = new();
    private readonly Queue<PendingRepair> _repairs = new();
    private readonly Queue<PendingRepair> _urgentRepairs = new();
    private readonly Queue<PendingRepair> _briefRepairs = new();
    private readonly Queue<PendingRepair> _tailRepairs = new();
    private bool _behindTail;
    private readonly List<RecvStripe> _recvSets = new();
    private readonly Queue<OutgoingDatagram> _datagrams = new();
    private readonly Dictionary<ulong, StreamChannel> _channels = new();
    private readonly List<StreamChannel> _channelList = new();
    private readonly Queue<StreamChannel> _acceptQueue = new();
    private readonly Queue<StreamFrame> _ctrl = new();
    private readonly HashSet<ulong> _recvAhead = new();
    private TaskCompletionSource? _acceptSignal;
    private int _cursor;
    private uint _nextRepairIndex;
    private ulong _nextLocalStreamId;
    private ulong _nextPacketNumber;
    private ulong _peerWindow;
    private ulong _connPeerMax;
    private ulong _connSent;
    private ulong _connConsumed;
    private ulong _connRecvd;
    private ulong _connRecvMax;
    private bool _connTold;
    private bool _windowsDue;
    private ulong _recvBase = 1;
    private ulong _recvNext = 1;
    private ulong _recvSettled = 1;
    private long _recvLargestAtMilliseconds;
    private double _multipathGapGraceMilliseconds = InitialMultipathGapGraceMilliseconds;
    private ulong _recvLargest;
    private ulong _farLargest;
    private ulong _farSettled;
    private ulong _farNext;
    private bool _closed;
    private bool _hasBriefSend;
    private long _lastBriefSentAtMilliseconds;
    private double _briefGapMilliseconds = BriefSpanMilliseconds;
    private bool _hasTally;
    private long _lastTallyAtMilliseconds;
    private bool _hasExpandedTally;
    private long _lastExpandedTallyAtMilliseconds;
    private ulong _recvHistorySettled = 1;
    private ulong _recvHistoryPassed;
    private ulong _recvHistoryGone;
    private double _recvHistoryAfter;
    private double _recvHistoryAgain;
    private bool _recvHistoryWasGone;
    private double _peerLossAgainProbability;

    private readonly List<StreamLane> _lanes = new();
    private readonly Dictionary<byte, StreamLane> _laneById = new();
    private readonly StreamLane _primaryLane;
    private readonly AdaptivePathPolicy _pathPolicy;
    private readonly Dictionary<byte, ulong> _recvPathBelow = new();
    private readonly Dictionary<byte, ulong> _peerPathProgress = new();
    private readonly IStreamSendScheduler _scheduler;
    private readonly StreamPacketBatchDispatcher? _batchDispatcher;
    // Legacy observations and the report cadence describe the primary path. Packet admission,
    // accounting, retransmission and pacing use the selected lane explicitly.
    private PathCongestionEstimator _congestion => _primaryLane.Congestion;
    private PacingShaper _pacer => _primaryLane.Pacer;
    private long _lastRestartBurstBytes;
    private ulong _ackSequence;
    private bool _ackFrequencySent;
    private int _advertisedAckEvery = -1;
    private long _advertisedAckDelayUs = -1;
    private ulong _peerAckFrequencySequence;
    private int _peerAckEvery = StreamProtocol.DefaultAckEvery;
    private long _peerAckDelayUs = 5000;
    private bool _peerAckFrequencyReceived;
    private int _ackPacketsSinceReport;
    private long _ackDelayStartMilliseconds;
    private bool _urgentReportPending;

    /// <summary>Creates one endpoint. Send is invoked with each complete stream-layer packet to wrap in the outer 0x0F frame.</summary>
    public StreamConnection(StreamConnectionOptions options, Action<ReadOnlyMemory<byte>> send)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(send);
        options.Validate();
        _options = options;
        _send = send;
        _now = options.NowMilliseconds ?? (static () => Environment.TickCount64);
        _reads312 = options.Reads312;
        _reads310 = options.Reads310 || options.Reads312;
        _nextLocalStreamId = options.IsClient ? 1UL : 2UL;
        // Start from the older baseline for the peer's limits. An endpoint that has not seen our
        // WINDOWS frame may still enforce those smaller limits, so never assume the raised local
        // defaults on its behalf.
        _peerWindow = StreamProtocol.BaselineStreamWindow;
        _connPeerMax = StreamProtocol.BaselineConnectionWindow;
        _connRecvMax = options.ConnectionWindow;
        // Always announce local receive windows in a numbered packet. The 310 baseline only sent
        // them for non-default options and otherwise assumed both ends used the default, which no
        // longer holds after raising the defaults here.
        _windowsDue = true;
        PathCongestionEstimator CreateEstimator() => new(new PathEstimatorOptions
        {
            MaxDatagramBytes = options.MaxPacketSize,
            InitialWindowBytes = Math.Max(16384L, 16L * options.MaxPacketSize),
            MinimumWindowPackets = 2,
            MaximumWindowBytes = MaxCongestionWindow,
        });
        _pathPolicy = new AdaptivePathPolicy(options.AdaptivePathPolicy, options.PathMemory);
        _primaryLane = new StreamLane(0, send, CreateEstimator(), new PacingShaper(options.MaxPacketSize + PacketOverhead));
        _primaryLane.HalfRepairs = options.ForceHalfRepairs;
        if (_pathPolicy.TryGetHasteMemory(0, out StreamHasteMemory? primaryHasteMemory))
            _primaryLane.Haste.RestoreMemory(primaryHasteMemory);
        _lanes.Add(_primaryLane);
        _laneById.Add(0, _primaryLane);
        _scheduler = options.SendScheduler ?? new PriorityLatencyScheduler();
        _batchDispatcher = options.BatchSender is null
            ? null
            : new StreamPacketBatchDispatcher(options.BatchSender, options.MaximumInFlightBatches);
    }

    /// <summary>Counters for the optional asynchronous packet-batch transport, or default when unset.</summary>
    public StreamPacketBatchStatistics PacketBatchStatistics =>
        _batchDispatcher?.GetStatistics() ?? default;

    /// <summary>Completes when all packets handed to the optional batch transport have completed or failed.</summary>
    public Task DrainPacketBatchesAsync() => _batchDispatcher?.DrainAsync() ?? Task.CompletedTask;

    /// <summary>Reads the provider's current route snapshot, retaining estimator state by path id.</summary>
    private void RefreshPathsLocked()
    {
        Func<IReadOnlyList<StreamPathEndpoint>>? provider = _options.PathProvider;
        if (provider is null)
        {
            foreach (StreamLane existing in _lanes)
            {
                bool active = ReferenceEquals(existing, _primaryLane);
                existing.Send = active ? _send : existing.Send;
                existing.Available = active;
                existing.Doubt = false;
                existing.EffectiveAvailable = active;
            }
            return;
        }

        IReadOnlyList<StreamPathEndpoint> offered = provider()
            ?? throw new InvalidOperationException("the path provider returned null");
        foreach (StreamLane existing in _lanes)
        {
            existing.Available = false;
            existing.Doubt = false;
            existing.EffectiveAvailable = false;
        }
        HashSet<byte> seen = new();
        bool anyAvailableNonDoubt = false;
        foreach (StreamPathEndpoint endpoint in offered)
        {
            if (endpoint is null) throw new InvalidOperationException("the path provider returned a null endpoint");
            if (endpoint.PathId >= MaxPaths)
                throw new InvalidOperationException($"stream path id {endpoint.PathId} is outside 0..{MaxPaths - 1}");
            if (!seen.Add(endpoint.PathId))
                throw new InvalidOperationException($"stream path id {endpoint.PathId} was offered twice");
            ArgumentNullException.ThrowIfNull(endpoint.Send);
            if (!_laneById.TryGetValue(endpoint.PathId, out StreamLane? lane))
            {
                lane = new StreamLane(endpoint.PathId, endpoint.Send,
                    new PathCongestionEstimator(new PathEstimatorOptions
                    {
                        MaxDatagramBytes = _options.MaxPacketSize,
                        InitialWindowBytes = Math.Max(16384L, 16L * _options.MaxPacketSize),
                        MinimumWindowPackets = 2,
                        MaximumWindowBytes = MaxCongestionWindow,
                    }),
                    new PacingShaper(_options.MaxPacketSize + PacketOverhead));
                _laneById.Add(endpoint.PathId, lane);
                _lanes.Add(lane);
                lane.HalfRepairs = _options.ForceHalfRepairs;
                if (_pathPolicy.TryGetHasteMemory(endpoint.PathId, out StreamHasteMemory? hasteMemory))
                    lane.Haste.RestoreMemory(hasteMemory);
            }
            lane.Send = endpoint.Send;
            lane.Available = endpoint.Available;
            lane.Doubt = endpoint.Doubt;
            lane.EffectiveAvailable = endpoint.Available;
            if (endpoint.Available && !endpoint.Doubt) anyAvailableNonDoubt = true;
        }
        if (anyAvailableNonDoubt)
        {
            foreach (StreamLane lane in _lanes)
                if (lane.Doubt) lane.EffectiveAvailable = false;
        }
    }

    /// <summary>Returns one snapshot per path that has been offered to this connection.</summary>
    public IReadOnlyList<StreamPathStatistics> GetPathStatistics()
    {
        lock (_gate)
        {
            List<StreamPathStatistics> result = new(_lanes.Count);
            foreach (StreamLane lane in _lanes)
            {
                AdaptiveLaneDecision decision = LaneDecisionLocked(lane);
                result.Add(new StreamPathStatistics(
                    lane.Id,
                    lane.Available,
                    lane.Doubt,
                    lane.Congestion.SmoothedRoundTripMilliseconds,
                    lane.Congestion.MinRoundTripMilliseconds,
                    lane.Congestion.EstimatedBandwidthBytesPerSecond,
                    lane.Congestion.BdpBytes,
                    lane.Congestion.PacingGain,
                    lane.Congestion.PacingRateBytesPerSecond,
                    lane.Congestion.CongestionWindow,
                    InFlightBytesLocked(lane),
                    UrgentInFlightPacketsLocked(lane),
                    UrgentInFlightBytesLocked(lane),
                    lane.PacketsSent,
                    lane.WireBytesSent,
                    lane.CopiesSent)
                {
                    IsMainPath = decision.IsMain,
                    IsHelpingPath = decision.Helps,
                    IsTrialPath = decision.IsTrial,
                    YieldFraction = decision.YieldFraction,
                    SharedLine = decision.SharedLine,
                    IsTrialActive = decision.IsTrialActive,
                    IsTrialMeasuring = decision.IsTrialMeasuring,
                    TrialIsOnTop = decision.TrialIsOnTop,
                    TrialRateShareBytesPerSecond = decision.TrialRateShareBytesPerSecond,
                    HasteLearnedRateBytesPerSecond = lane.Haste.LearnedRateBytesPerSecond,
                    HasteBurstActive = lane.Haste.BurstActive,
                    HasteBurstComplete = lane.Haste.BurstComplete,
                    HastePaceBytesPerSecond = lane.Haste.CurrentPaceBytesPerSecond,
                    HasteHeld = lane.Haste.Held,
                    HasteWorstLossFraction = lane.Haste.WorstLossFraction(),
                });
            }
            return result;
        }
    }

    private AdaptiveLaneDecision LaneDecisionLocked(StreamLane lane)
    {
        return _pathPolicy.TryGetDecision(lane.Id, out AdaptiveLaneDecision decision)
            ? decision
            : new AdaptiveLaneDecision(lane.Id, ReferenceEquals(lane, _primaryLane), false, false, 1.0, false);
    }

    private double EffectivePacingRateLocked(StreamLane lane)
    {
        if (lane.Haste.BurstActive && !lane.Haste.BurstComplete)
            return Math.Max(0.0, lane.Haste.CurrentPaceBytesPerSecond);
        AdaptiveLaneDecision decision = LaneDecisionLocked(lane);
        double rate = lane.Congestion.PacingRateBytesPerSecond;
        if (decision.IsTrialActive && !decision.TrialIsOnTop
            && decision.TrialRateShareBytesPerSecond > 0)
            rate = Math.Min(rate, decision.TrialRateShareBytesPerSecond);
        double yield = decision.YieldFraction > 0 ? Math.Min(1.0, decision.YieldFraction) : 1.0;
        return rate * yield;
    }

    private StreamLane? MainLaneLocked()
    {
        foreach (StreamLane lane in _lanes)
            if (LaneDecisionLocked(lane).IsMain) return lane;
        return null;
    }

    private StreamHasteView HasteViewLocked(StreamLane lane)
    {
        double rtt = lane.Congestion.SmoothedRoundTripMilliseconds;
        if (!(rtt > 0)) rtt = 100;
        double queue = Math.Max(0.0, lane.Congestion.SmoothedRoundTripMilliseconds
            - lane.Congestion.MinRoundTripMilliseconds);
        return new StreamHasteView(
            _options.MaxPacketSize,
            rtt,
            lane.Congestion.EstimatedBandwidthBytesPerSecond,
            queue);
    }

    /// <summary>Ends bursts whose packet set has been open for a full path round trip without closing.</summary>
    private void ExpireHasteBurstsLocked(long now)
    {
        foreach (StreamLane lane in _lanes)
        {
            StreamHasteController haste = lane.Haste;
            if (!haste.BurstActive || haste.BurstComplete) continue;
            double rtt = lane.Congestion.SmoothedRoundTripMilliseconds;
            if (!(rtt > 0)) rtt = 100;
            if (now - haste.BurstStartedAtMilliseconds > rtt)
                haste.End(HasteViewLocked(lane), now);
        }
    }

    /// <summary>Recomputes adaptive lane roles from current path observations under the connection gate.</summary>
    private void RefreshLanePolicyLocked(long now)
    {
        List<StreamPathObservation> observations = new(_lanes.Count);
        foreach (StreamLane lane in _lanes)
        {
            double queueDelay = Math.Max(0.0, lane.Congestion.SmoothedRoundTripMilliseconds
                - lane.Congestion.MinRoundTripMilliseconds);
            observations.Add(new StreamPathObservation(
                lane.Id, lane.Available, lane.Doubt,
                lane.Congestion.SmoothedRoundTripMilliseconds,
                lane.Congestion.MinRoundTripMilliseconds,
                lane.Congestion.EstimatedBandwidthBytesPerSecond,
                lane.Congestion.CongestionWindow,
                InFlightBytesLocked(lane),
                lane.Congestion.SmoothedLossFraction,
                lane.PacketsSent,
                lane.Congestion.DeliveredBytes,
                queueDelay)
            {
                Steady = lane.Congestion.Phase != CongestionControlPhase.Recovery
                    && lane.Congestion.HasRoundTripSample
                    && lane.Congestion.EstimatedBandwidthBytesPerSecond > 0,
                DeliveredAtMilliseconds = now,
                BacklogBytes = PendingBulkBytesLocked(),
            });
        }
        _pathPolicy.Observe(observations, now);
        long debt = _pathPolicy.PendingTrialRepaymentBytes;
        if (debt > 0)
        {
            StreamLane? main = MainLaneLocked();
            if (main is not null && main.Pacer.IsPrimed)
            {
                main.Pacer.Repay(_pathPolicy.TakeTrialLoanRepayment());
            }
        }
    }

    /// <summary>Returns learned main/helping roles, trial cooldowns, and restart burst rates.</summary>
    public StreamPathMemory CapturePathMemory()
    {
        lock (_gate)
        {
            StreamPathMemory memory = _pathPolicy.CaptureMemory();
            StreamPathMemoryEntry[] paths = new StreamPathMemoryEntry[memory.Paths.Count];
            for (int i = 0; i < paths.Length; i++)
            {
                StreamPathMemoryEntry entry = memory.Paths[i];
                paths[i] = _laneById.TryGetValue(entry.PathId, out StreamLane? lane)
                    ? entry with { Haste = lane.Haste.CaptureMemory() }
                    : entry;
            }
            return new StreamPathMemory(memory.MainPathId, paths);
        }
    }

    /// <summary>Chooses the usable path with the earliest predicted delivery for a standalone report.</summary>
    private StreamLane ReportLaneLocked()
    {
        StreamLane? best = null;
        double bestCost = double.PositiveInfinity;
        foreach (StreamLane lane in _lanes)
        {
            if (!lane.EffectiveAvailable) continue;
            double rate = Math.Max(1.0, EffectivePacingRateLocked(lane));
            double cost = lane.Congestion.SmoothedRoundTripMilliseconds
                + InFlightBytesLocked(lane) * 1000.0 / rate;
            if (cost < bestCost)
            {
                bestCost = cost;
                best = lane;
            }
        }
        if (best is not null) return best;
        foreach (StreamLane lane in _lanes)
            if (lane.Available) return lane;
        return _primaryLane;
    }

    private double ShortestSmoothedRoundTripMillisecondsLocked()
    {
        double shortest = double.PositiveInfinity;
        foreach (StreamLane lane in _lanes)
        {
            if (!lane.EffectiveAvailable || !lane.Congestion.HasRoundTripSample) continue;
            double rtt = lane.Congestion.SmoothedRoundTripMilliseconds;
            if (rtt > 0 && rtt < shortest) shortest = rtt;
        }
        if (double.IsPositiveInfinity(shortest))
            shortest = _primaryLane.Congestion.SmoothedRoundTripMilliseconds;
        return Math.Max(0.0, shortest);
    }

    /// <summary>
    /// Deferred common settlement is used when this endpoint has at least two usable paths and
    /// both sides read the latest reports. A late arrival on one path must not make a packet on
    /// another path look lost merely because a newer number arrived first. Single-path operation
    /// retains eager settlement.
    /// </summary>
    private bool UsesDeferredSettlementLocked()
    {
        // Once two paths have actually been offered, keep the receiver's common cursor
        // deferred through a temporary outage of one of them. Dropping the deferral while
        // one path is unavailable would misread its in-flight packets as lost.
        return _options.PathProvider is not null && _reads312 && _lanes.Count >= 2;
    }

    /// <summary>
    /// Advances the receiver's common settled cursor. Contiguous arrivals are always settled.
    /// Gaps are settled after a grace period, taking the largest recent out-of-order delay into
    /// account and never reducing an already advertised cursor.
    /// </summary>
    private void RefreshReceiverSettlementLocked(long now)
    {
        ulong topNext = _recvLargest == ulong.MaxValue ? ulong.MaxValue : _recvLargest + 1;
        if (!UsesDeferredSettlementLocked())
        {
            if (topNext > _recvSettled) _recvSettled = topNext;
            return;
        }
        if (_recvNext > _recvSettled) _recvSettled = _recvNext;
        if (_recvLargest == 0) return;
        double grace = _multipathGapGraceMilliseconds;
        foreach (StreamLane lane in _lanes)
        {
            if (!lane.EffectiveAvailable || !lane.Congestion.HasRoundTripSample) continue;
            double sample = lane.Congestion.SmoothedRoundTripMilliseconds;
            if (sample > 0 && sample < MaximumMultipathGapGraceMilliseconds) grace = Math.Max(grace, sample);
        }
        if (now - _recvLargestAtMilliseconds >= grace && topNext > _recvSettled) _recvSettled = topNext;
    }

    public bool IsClient => _options.IsClient;

    public bool IsClosed
    {
        get
        {
            lock (_gate) return _closed;
        }
    }

    /// <summary>The highest packet number assigned so far (0 before the first send).</summary>
    public ulong LastSentPacketNumber
    {
        get
        {
            lock (_gate) return _nextPacketNumber;
        }
    }

    public int UnacknowledgedPacketCount
    {
        get
        {
            lock (_gate) return _unacked.Count;
        }
    }

    /// <summary>Sender congestion window in bytes, derived from delivery rate and RTT (BDP).</summary>
    public long CongestionWindow
    {
        get
        {
            lock (_gate) return _congestion.CongestionWindow;
        }
    }

    /// <summary>Smoothed round-trip time in milliseconds, or 0 before a sample of at least 1 ms is available.</summary>
    public double SmoothedRoundTripMilliseconds
    {
        get
        {
            lock (_gate) return _congestion.SmoothedRoundTripMilliseconds;
        }
    }

    /// <summary>Minimum RTT in the estimator's rolling window, or 0 before a sample.</summary>
    public double MinimumRoundTripMilliseconds
    {
        get { lock (_gate) return _congestion.MinRoundTripMilliseconds; }
    }

    /// <summary>Largest RTT in the recent queue-delay window, or 0 before a sample.</summary>
    public double MaximumRecentRoundTripMilliseconds
    {
        get { lock (_gate) return _congestion.MaxRecentRoundTripMilliseconds; }
    }

    /// <summary>Maximum recent delivery rate in bytes per second (zero before an ACK sample).</summary>
    public double EstimatedBandwidthBytesPerSecond
    {
        get { lock (_gate) return _congestion.EstimatedBandwidthBytesPerSecond; }
    }

    /// <summary>Bandwidth-delay product implied by the delivery-rate and minimum-RTT estimates.</summary>
    public double BdpBytes
    {
        get { lock (_gate) return _congestion.BdpBytes; }
    }

    /// <summary>Current congestion-control phase for this path.</summary>
    public CongestionControlPhase CongestionPhase
    {
        get { lock (_gate) return _congestion.Phase; }
    }

    /// <summary>Current pacing gain multiplier chosen by Startup, ProbeBandwidth, or Recovery.</summary>
    public double PacingGain
    {
        get { lock (_gate) return _congestion.PacingGain; }
    }

    /// <summary>Current pacer rate in bytes per second (BDP bandwidth times pacing gain).</summary>
    public double PacingRateBytesPerSecond
    {
        get { lock (_gate) return EffectivePacingRateLocked(_primaryLane); }
    }

    /// <summary>True while the latest report says the sender ran out of application data below its window.</summary>
    public bool IsApplicationLimited
    {
        get { lock (_gate) return _congestion.IsApplicationLimited; }
    }

    /// <summary>Classification of the most recent loss report.</summary>
    public PathLossKind LastLossKind
    {
        get { lock (_gate) return _congestion.LastLossKind; }
    }

    /// <summary>Number of distinct burst-loss spells or timeout spell entries.</summary>
    public int LossSpellCount
    {
        get { lock (_gate) return _congestion.LossSpellCount; }
    }

    /// <summary>Number of idle-restart bursts granted to this sender.</summary>
    public long RestartCount
    {
        get { lock (_gate) return _congestion.RestartCount; }
    }

    /// <summary>Bytes of one-shot pacer credit granted by the most recent restart.</summary>
    public long LastRestartBurstBytes
    {
        get { lock (_gate) return _lastRestartBurstBytes; }
    }

    /// <summary>Acknowledgment packet threshold requested by the peer's newest ACKFREQ (1..8).</summary>
    public int PeerAckEvery
    {
        get
        {
            lock (_gate) return _peerAckEvery;
        }
    }

    /// <summary>Acknowledgment delay in microseconds requested by the peer's newest ACKFREQ (0..5000).</summary>
    public long PeerAckDelayMicroseconds
    {
        get
        {
            lock (_gate) return _peerAckDelayUs;
        }
    }

    /// <summary>Stream send limit currently believed for the peer (baseline until it announces a window).</summary>
    public ulong PeerStreamWindowBytes
    {
        get
        {
            lock (_gate) return _peerWindow;
        }
    }

    /// <summary>Connection send limit currently believed for the peer (baseline until it announces a window).</summary>
    public ulong PeerConnectionWindowBytes
    {
        get
        {
            lock (_gate) return _connPeerMax;
        }
    }

    /// <summary>Largest DATAGRAM payload this connection accepts, leaving room for frame and packet framing.</summary>
    public int MaxDatagramSize => PacketDatagramIsEnabled ? _options.PacketDatagramMaxSize : Math.Max(0, _options.MaxPacketSize - 64);

    internal bool PacketDatagramIsEnabled => _options.PacketDatagramSender is not null && (_options.PacketDatagramEnabled?.Invoke() ?? true);

    internal Action<ulong, ReadOnlyMemory<byte>>? PacketDatagramSender => PacketDatagramIsEnabled ? _options.PacketDatagramSender : null;

    /// <summary>Number of incoming stream packets rejected as malformed wire data.</summary>
    public long MalformedPacketCount => Interlocked.Read(ref _malformedPackets);

    /// <summary>Reason the most recent malformed stream packet was rejected, or null if none was rejected.</summary>
    public string? LastWireError => Volatile.Read(ref _lastWireError);

    /// <summary>True when the peer's negotiated capabilities allow the compact Cap312 stream-layer forms.</summary>
    public bool PeerReadsCompactStream { get => _reads312; }

    /// <summary>The peer's latest AGAIN report, clamped to 0..1: its estimated chance of another loss after a loss.</summary>
    public double PeerLossAgainProbability { get { lock (_gate) return _peerLossAgainProbability; } }

    /// <summary>Datagram frames placed into sent packets; queued frames that expired or were displaced are not included.</summary>
    public long DatagramsSent { get { lock (_gate) return _datagramsSent; } }

    /// <summary>Queued datagrams discarded because of overflow, expiry, or a vanished stream.</summary>
    public long DatagramsDropped { get { lock (_gate) return _datagramsDropped; } }

    /// <summary>Datagram frames received for an existing or newly accepted stream, including inbox overruns.</summary>
    public long DatagramsReceived { get { lock (_gate) return _datagramsReceived; } }

    /// <summary>Inbound datagrams accepted after the per-stream inbox had to discard its oldest entry.</summary>
    public long DatagramsOverrun { get { lock (_gate) return _datagramsOverrun; } }

    /// <summary>Times a datagram was marked crowded after waiting beyond one brief span, or dropped past its lifetime.</summary>
    public long DatagramCrowdedEventCount { get { lock (_gate) return _datagramCrowdedEventCount; } }

    /// <summary>Latest vanished packet-length finding from the path estimator, or zero.</summary>
    public int VanishedLengthBytes
    {
        get { lock (_gate) return _congestion.LatestVanishedLengthBytes; }
    }

    /// <summary>Number of distinct vanished-length findings on this connection.</summary>
    public int VanishedLengthEventCount
    {
        get { lock (_gate) return _congestion.VanishedLengthEventCount; }
    }

    internal object Gate => _gate;
    internal StreamConnectionOptions Options => _options;
    internal bool IsClosedLocked => _closed;
    internal long NowMilliseconds => _now();
    internal ulong ConnectionPeerMaximum { get => _connPeerMax; set => _connPeerMax = value; }
    internal ulong ConnectionSent { get => _connSent; set => _connSent = value; }
    internal ulong ConnectionConsumed { get => _connConsumed; set => _connConsumed = value; }
    internal ulong ConnectionReceived { get => _connRecvd; set => _connRecvd = value; }
    internal ulong ConnectionRecvMaximum { get => _connRecvMax; set => _connRecvMax = value; }

    internal void ThrowIfClosedLocked()
    {
        if (_closed) throw new StreamConnectionClosedException();
    }

    internal void QueueConnectionControlLocked(StreamFrame frame)
    {
        _ctrl.Enqueue(frame);
    }

    internal void EnqueueDatagramLocked(ulong streamId, byte[] data)
    {
        if (_datagrams.Count >= MaxOutgoingDatagrams)
        {
            _datagrams.Dequeue();
            _datagramsDropped++;
        }
        _datagrams.Enqueue(new OutgoingDatagram(streamId, data, _now()));
    }

    private void MarkDatagramCrowdedLocked(long now)
    {
        _hasCrowdedAt = true;
        _crowdedAtMilliseconds = now;
        _datagramCrowdedEventCount++;
    }

    internal void RecomputeBusiestLatelyLocked()
    {
        double busiest = 0;
        foreach (StreamChannel channel in _channelList)
            if (channel._latelyBytes > busiest) busiest = channel._latelyBytes;
        _busiestLatelyBytes = busiest;
    }

    /// <summary>
    /// Ages per-stream recent send totals and unanswered volumes once per report interval.
    /// A stream with little recent traffic is a candidate for the beside lane when its peer
    /// has not sent data since this side started answering: its bytes can then leave in the
    /// brief stripe, whose FEC repairs are scheduled ahead of bulk work.
    /// </summary>
    private void UpdateStreamActivityLocked(long now)
    {
        double worth = 0;
        foreach (StreamLane lane in _lanes)
            if (lane.EffectiveAvailable) worth += Math.Max(0, lane.Congestion.BdpBytes);
        _worthBytes = worth;
        if (!_hasStreamActivityUpdate)
        {
            _lastStreamActivityUpdate = now;
            _hasStreamActivityUpdate = true;
            RecomputeBusiestLatelyLocked();
            return;
        }
        long elapsed = now - _lastStreamActivityUpdate;
        if (elapsed <= 0)
        {
            RecomputeBusiestLatelyLocked();
            return;
        }
        double rtt = Math.Max(1.0, ShortestSmoothedRoundTripMillisecondsLocked());
        long trips = Math.Min(63L, (long)(elapsed / rtt));
        _lastStreamActivityUpdate = now;
        if (trips > 0)
        {
            double decay = Math.Pow(0.5, trips);
            double debit = trips * _worthBytes / 16.0;
            foreach (StreamChannel channel in _channelList)
            {
                channel._latelyBytes *= decay;
                channel._answerBytes = Math.Max(0, channel._answerBytes - debit);
            }
        }
        RecomputeBusiestLatelyLocked();
    }

    internal static TaskCompletionSource GetSignal(ref TaskCompletionSource? signal)
    {
        return signal ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    internal static void Pulse(ref TaskCompletionSource? signal)
    {
        TaskCompletionSource? current = signal;
        signal = null;
        current?.TrySetResult();
    }

    /// <summary>Opens a locally originated stream; the returned channel is accepted immediately and sends OPEN first.</summary>
    public StreamChannel Open(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (Encoding.UTF8.GetByteCount(address) > StreamProtocol.MaxOpenAddressBytes)
            throw new ArgumentOutOfRangeException(nameof(address), "an OPEN address may hold at most 255 UTF-8 bytes");
        List<OutgoingStreamPacket> outbox = new();
        StreamChannel channel;
        lock (_gate)
        {
            ThrowIfClosedLocked();
            if (_channels.Count >= _options.MaxStreams)
                throw new InvalidOperationException("the stream limit has been reached");
            ulong id = _nextLocalStreamId;
            _nextLocalStreamId += 2;
            channel = new StreamChannel(this, id, isLocal: true, address, openPending: true);
            _channels.Add(id, channel);
            _channelList.Add(channel);
            FlushPendingLocked(outbox);
        }
        Dispatch(outbox);
        return channel;
    }

    /// <summary>Waits until the peer's OPEN creates an acceptable stream.</summary>
    public async ValueTask<StreamChannel> AcceptAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task wait;
            lock (_gate)
            {
                ThrowIfClosedLocked();
                if (_acceptQueue.Count > 0) return _acceptQueue.Dequeue();
                wait = GetSignal(ref _acceptSignal).Task;
            }
            await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Feeds one parsed stream-layer packet received on the default path 0.</summary>
    public void ReceivePacket(ReadOnlySpan<byte> encodedPacket) => ReceivePacket(0, encodedPacket);

    /// <summary>Delivers a stream datagram carried as CapDatagramPacket application data.</summary>
    public void ReceiveDatagram(ulong streamId, ReadOnlyMemory<byte> payload)
    {
        lock (_gate)
        {
            if (_closed) return;
            StreamChannel? channel = GetPeerChannelLocked(streamId);
            if (channel is null) return;
            if (channel.PushDatagramLocked(payload.ToArray())) _datagramsOverrun++;
            _datagramsReceived++;
        }
    }

    /// <summary>
    /// Feeds one parsed stream-layer packet (inner bytes of an outer 0x0F frame) and the path id
    /// on which it arrived. The id is used for WAYS progress and for not reattributing a COPY.
    /// </summary>
    public void ReceivePacket(byte pathId, ReadOnlySpan<byte> encodedPacket)
    {
        if (pathId >= MaxPaths) throw new ArgumentOutOfRangeException(nameof(pathId));
        StreamPacket packet;
        try
        {
            packet = StreamPacket.Parse(encodedPacket);
        }
        catch (Exception error) when (error is StreamWireException or ArgumentException or OverflowException)
        {
            Interlocked.Increment(ref _malformedPackets);
            Volatile.Write(ref _lastWireError, error.Message);
            return;
        }

        List<OutgoingStreamPacket> outbox = new();
        lock (_gate)
        {
            if (_closed) return;
            if (packet.Below > packet.PacketNumber) return;

            // AGAIN follows TALLY on the wire, but its estimate belongs to that same report:
            // take it before the TALLY handler plans any further repair tail.
            foreach (StreamFrame report in packet.ReportFrames)
            {
                if (report is AgainFrame again)
                    _peerLossAgainProbability = Math.Min(again.Permille / 1000.0, 1.0);
            }
            bool hadAhead = _recvAhead.Count > 0;
            Dictionary<byte, ulong>? ways = null;
            bool copied = false;
            foreach (StreamFrame report in packet.ReportFrames)
            {
                if (report is WaysFrame frame)
                {
                    ways ??= new();
                    foreach (WaysProgress progress in frame.Paths)
                    {
                        if (!ways.TryGetValue(progress.PathId, out ulong current)
                            || progress.OldestOutstanding < current)
                            ways[progress.PathId] = progress.OldestOutstanding;
                    }
                }
                else if (report is CopyFrame) copied = true;
            }
            foreach (StreamFrame report in packet.ReportFrames)
            {
                if (report is TallyFrame tally) OnTallyLocked(tally, ways, outbox);
                else if (report is GoneFrame)
                {
                    CloseInternalLocked();
                    break;
                }
            }

            if (!_closed && packet.PacketNumber != 0)
                OnNumberedPacketLocked(packet, pathId, copied);

            if (!_closed)
            {
                FlushPendingLocked(outbox);
                if (packet.PacketNumber != 0 && _recvLargest > 0)
                    AfterNumberedPacketReportLocked(outbox, hadAhead);
            }
        }
        Dispatch(outbox);
    }

    /// <summary>
    /// Resends unacknowledged packets older than RetransmitMilliseconds (including repair packets), closes a
    /// stalled open stripe and queues missing repair symbols, then flushes new work. Retransmission is a
    /// fallback to forward erasure correction for a peer that is slow to report; the wire remains the
    /// stream protocol's numbered packets, WREPAIR and MEMBER frames.
    /// </summary>
    public void Tick()
    {
        List<OutgoingStreamPacket> outbox = new();
        lock (_gate)
        {
            if (_closed) return;
            RefreshPathsLocked();
            long now = _now();
            RefreshLanePolicyLocked(now);
            ExpireHasteBurstsLocked(now);
            ulong settledBefore = _recvSettled;
            RefreshReceiverSettlementLocked(now);
            ExpireBriefStripesLocked(now);
            CloseBriefIfDueLocked(now);
            CloseNormalStripesIfDueLocked(now);
            PromoteQuietTailRepairsLocked(now);
            foreach (StreamLane lane in _lanes)
            {
                long threshold = RetransmitThresholdMillisecondsLocked(lane);
                if (lane.OpenStripe is { } open
                    && open.Members.Any(member => !member.Arrived && now - member.SentAt >= threshold))
                    CloseOpenStripeLocked(lane);
            }
            if (_options.TailRepairEnabled && !_options.LegacyRetransmitEnabled)
            {
                foreach (SentPacket sent in _unacked.Values)
                {
                    if (sent.Arrived || sent.Stripe.Brief || sent.Stripe.Done) continue;
                    if (!_laneById.TryGetValue(sent.PathId, out StreamLane? lane) || !lane.EffectiveAvailable) continue;
                    long threshold = RetransmitThresholdMillisecondsLocked(lane);
                    if (now - sent.SentAt >= threshold && now - sent.Stripe.LastRecoveryAtMilliseconds >= threshold)
                        sent.Stripe.RecoverFully = true;
                }
            }
            if (_options.LegacyRetransmitEnabled)
            {
                HashSet<StreamLane>? timedOutLanes = null;
                foreach (SentPacket sent in _unacked.Values)
                {
                    if (sent.Arrived) continue;
                    if (sent.Stripe.Brief) continue;
                    if (!_laneById.TryGetValue(sent.PathId, out StreamLane? lane) || !lane.EffectiveAvailable) continue;
                    long retransmitAfter = RetransmitThresholdMillisecondsLocked(lane);
                    if (now - sent.LastSentAt >= retransmitAfter)
                    {
                        outbox.Add(new OutgoingStreamPacket(sent.PathId, sent.Bytes, lane.Send));
                        sent.LastSentAt = now;
                        lane.LastSentAtMilliseconds = now;
                        lane.Congestion.OnRetransmit(now, sent.Pn, sent.Bytes.Length + PacketOverhead);
                        (timedOutLanes ??= new()).Add(lane);
                    }
                }
                if (timedOutLanes is not null)
                {
                    foreach (StreamLane lane in timedOutLanes)
                    {
                        lane.Congestion.OnRetransmitTimeout(now);
                        lane.Pacer.Pause(now);
                    }
                }
            }
            foreach (SendStripe stripe in _stripes)
            {
                if (!stripe.Done && (stripe.MissingKnown || stripe.RecoverFully)) EnsureRepairsLocked(stripe);
            }
            FlushPendingLocked(outbox);
            if (_recvLargest > 0 && (_recvSettled > settledBefore || AckDelayDueLocked(now)))
            {
                // The grace timer can move the settled cursor without another arrival to prompt
                // a report. Send the updated cursor so the peer can retire the gaps it covers.
                QueueReportLocked(outbox);
            }
        }
        Dispatch(outbox);
    }

    private bool AckDelayDueLocked(long now)
    {
        if (!_peerAckFrequencyReceived || _ackPacketsSinceReport == 0) return false;
        long delay = Math.Max(1, (_peerAckDelayUs + 999) / 1000);
        return now - _ackDelayStartMilliseconds >= delay;
    }

    private void QueueReportLocked(List<OutgoingStreamPacket> outbox)
    {
        if (_recvLargest == 0) return;
        byte[] report = StreamPacket.ReportOnly(BuildReportFramesLocked()).Encode();
        StreamLane reportLane = ReportLaneLocked();
        outbox.Add(new OutgoingStreamPacket(reportLane.Id, report, reportLane.Send, true));
        _ackPacketsSinceReport = 0;
        _urgentReportPending = false;
    }

    private void AfterNumberedPacketReportLocked(List<OutgoingStreamPacket> outbox, bool hadAhead)
    {
        if (_recvLargest == 0) return;
        if (_ackPacketsSinceReport == 0) _ackDelayStartMilliseconds = _now();
        _ackPacketsSinceReport++;
        bool urgent = !_peerAckFrequencyReceived || _urgentReportPending || hadAhead || _recvAhead.Count > 0
            || _ackPacketsSinceReport >= _peerAckEvery;
        if (urgent) QueueReportLocked(outbox);
    }

    internal void NoteUrgentReportLocked() => _urgentReportPending = true;

    /// <summary>
    /// The configured retransmit interval is a floor; once an RTT sample exists the sender waits
    /// at least SmoothedRTT + 4*RTTVAR so high-RTT paths do not spuriously resend while their first
    /// report is still in flight.
    /// </summary>
    private long RetransmitThresholdMillisecondsLocked(StreamLane lane)
    {
        long threshold = _options.RetransmitMilliseconds;
        if (lane.Congestion.HasRoundTripSample)
        {
            double adaptive = lane.Congestion.SmoothedRoundTripMilliseconds + 4.0 * lane.Congestion.RoundTripVarianceMilliseconds;
            if (adaptive > threshold) threshold = (long)Math.Ceiling(adaptive);
        }
        return Math.Max(1, threshold);
    }

    /// <summary>Closes the connection locally, failing all blocked and later stream operations.</summary>
    public void Close()
    {
        lock (_gate)
        {
            CloseInternalLocked();
        }
    }

    private void OnNumberedPacketLocked(StreamPacket packet, byte pathId, bool copied)
    {
        ulong pn = packet.PacketNumber;
        ulong watermark = pn - packet.Below;
        AdvanceReceiveWatermarkLocked(watermark);
        // Even a copy or a duplicate tells us how far this path has got. WAYS is emitted when
        // that progress is ahead of the common settled cursor, which is deferred for multipath
        // gaps and eager on a single path.
        ulong pathNext = pn == ulong.MaxValue ? pn : pn + 1;
        if (!_recvPathBelow.TryGetValue(pathId, out ulong previousPathNext) || pathNext > previousPathNext)
            _recvPathBelow[pathId] = pathNext;

        ulong previousLargest = _recvLargest;
        long receivedAt = _now();
        if (pn > _recvLargest)
        {
            _recvLargest = pn;
            _recvLargestAtMilliseconds = receivedAt;
        }
        bool duplicate = pn < _recvNext || !_recvAhead.Add(pn);
        if (duplicate) return;
        if (pn < previousLargest && UsesDeferredSettlementLocked())
        {
            // This number arrived after higher ones. Remember how late it was so future gaps
            // get the same opportunity to fill before the common cursor passes them.
            long late = receivedAt - _recvLargestAtMilliseconds;
            if (late > _multipathGapGraceMilliseconds)
                _multipathGapGraceMilliseconds = Math.Min(MaximumMultipathGapGraceMilliseconds, late);
        }

        foreach (StreamFrame frame in packet.Frames)
        {
            switch (frame)
            {
                case MemberFrame member:
                    OnMemberLocked(pn, member, packet.OwnPart, pathId, copied);
                    break;
                case WholeRepairFrame whole:
                    OnRepairLocked(whole);
                    break;
                case RepairFrame half:
                    OnRepairLocked(half);
                    break;
                default:
                    ApplyOwnFrameLocked(frame);
                    break;
            }
        }
        AdvanceRecvNextLocked();
        RefreshReceiverSettlementLocked(receivedAt);
    }

    private void AdvanceReceiveWatermarkLocked(ulong watermark)
    {
        if (watermark <= _recvBase) return;
        _recvBase = watermark;
        _recvSets.RemoveAll(set => set.First < watermark);
        if (watermark > _recvNext) _recvNext = watermark;
        _recvAhead.RemoveWhere(pn => pn < watermark);
        AdvanceRecvNextLocked();
    }

    private void AdvanceRecvNextLocked()
    {
        while (_recvNext != ulong.MaxValue && _recvAhead.Remove(_recvNext)) _recvNext++;
    }

    private int FindRecvSetIndex(ulong first)
    {
        int low = 0, high = _recvSets.Count - 1;
        while (low <= high)
        {
            int middle = low + ((high - low) >> 1);
            ulong value = _recvSets[middle].First;
            if (value == first) return middle;
            if (value < first) low = middle + 1;
            else high = middle - 1;
        }
        return ~low;
    }

    private RecvStripe GetOrCreateRecvSet(ulong first)
    {
        int index = FindRecvSetIndex(first);
        if (index >= 0) return _recvSets[index];
        int insertAt = ~index;
        if (_recvSets.Count >= MaxRecvSets)
        {
            for (int i = 0; i < _recvSets.Count; i++)
            {
                if (_recvSets[i].Whole)
                {
                    _recvSets.RemoveAt(i);
                    if (i < insertAt) insertAt--;
                    break;
                }
            }
            if (_recvSets.Count >= MaxRecvSets) throw new InvalidOperationException("receive stripe table is full");
            index = FindRecvSetIndex(first);
            insertAt = ~index;
        }
        RecvStripe created = new() { First = first };
        _recvSets.Insert(insertAt, created);
        return created;
    }

    private void OnMemberLocked(ulong pn, MemberFrame member, byte[] ownPart, byte pathId, bool copied)
    {
        if (member.Offset >= pn) return;
        ulong first = pn - member.Offset;
        if (first == 0 || first < _recvBase || member.Index >= StreamProtocol.StripeMax) return;
        RecvStripe? set;
        try
        {
            set = GetOrCreateRecvSet(first);
        }
        catch (InvalidOperationException)
        {
            return;
        }
        if (set.Whole) return;
        if (_reads312 && !copied && !set.HasPath)
        {
            set.HasPath = true;
            set.PathId = pathId;
        }
        int index = (int)member.Index;
        if (set.K > 0 && index >= set.K) return;
        if (set.Members.ContainsKey(index)) return;
        set.Members[index] = ownPart;
        if (set.K > 0)
        {
            if (set.Members.Count >= set.K) MarkRecvWholeLocked(set);
            else TryRecvSetLocked(set);
        }
    }

    private void OnRepairLocked(WholeRepairFrame repair) =>
        OnRepairLocked(repair.First, repair.Span, repair.K, repair.Seed, repair.Coded, whole: true, repair.Brief);

    private void OnRepairLocked(RepairFrame repair) =>
        OnRepairLocked(repair.First, repair.Span, repair.K, repair.Seed, repair.Coded, whole: false, repair.Brief);

    private void OnRepairLocked(ulong first, ulong span, ulong k, uint seed, ReadOnlyMemory<byte> coded, bool whole, bool brief)
    {
        if (first == 0 || first < _recvBase) return;
        if (k < 1 || k > StreamProtocol.StripeMax) return;
        if (span >= StripeSpanLimit || k > span + 1) return;
        if (first > ulong.MaxValue - span) return;
        if (coded.Length == 0 || coded.Length > ushort.MaxValue) return;

        int existing = FindRecvSetIndex(first);
        if (existing >= 0)
        {
            RecvStripe found = _recvSets[existing];
            if (found.Whole) return;
            if (found.K > 0 && (found.K != (int)k || found.Span != (int)span
                || found.E != coded.Length || found.Uncut != whole)) return;
        }
        else if (first < _recvNext)
        {
            // A repair for a stripe already wholly below the contiguous watermark is redundant.
            return;
        }

        RecvStripe set;
        try
        {
            set = GetOrCreateRecvSet(first);
        }
        catch (InvalidOperationException)
        {
            return;
        }
        if (set.Whole) return;
        if (set.K == 0)
        {
            set.K = (int)k;
            set.Span = (int)span;
            set.E = coded.Length;
            set.Uncut = whole;
        }
        else if (set.K != (int)k || set.Span != (int)span || set.E != coded.Length || set.Uncut != whole)
        {
            return;
        }
        if (set.Repairs.Count >= 2 * set.K + 8) return;

        byte[] repairBytes = coded.ToArray();
        for (int i = 0; i < set.Repairs.Count; i++)
        {
            StreamFecRepair present = set.Repairs[i];
            if (present.Seed == seed && present.Coded.AsSpan().SequenceEqual(repairBytes)) return;
        }
        set.Repairs.Add(new StreamFecRepair(seed, repairBytes));
        TryRecvSetLocked(set);
    }

    private void TryRecvSetLocked(RecvStripe set)
    {
        if (set.K == 0 || set.Whole) return;
        int absent = 0;
        for (int i = 0; i < set.K; i++) if (!set.Members.ContainsKey(i)) absent++;
        if (absent == 0)
        {
            MarkRecvWholeLocked(set);
            return;
        }
        int sourcesNeeded = set.Uncut ? absent : 2 * absent;
        if (set.Repairs.Count < sourcesNeeded) return;

        int sourceCount = set.Uncut ? set.K : 2 * set.K;
        ReadOnlyMemory<byte>?[] sources = new ReadOnlyMemory<byte>?[sourceCount];
        if (set.Uncut)
        {
            for (int i = 0; i < set.K; i++)
            {
                if (set.Members.TryGetValue(i, out byte[]? own))
                    sources[i] = own;
            }
        }
        else
        {
            for (int i = 0; i < set.K; i++)
            {
                if (!set.Members.TryGetValue(i, out byte[]? own)) continue;
                int firstHalf = (own.Length + 1) / 2;
                sources[2 * i] = own.AsMemory(0, firstHalf);
                sources[2 * i + 1] = own.AsMemory(firstHalf);
            }
        }
        StreamFecRepair[] repairs = set.Repairs.ToArray();
        if (!StreamFec.TryRebuild(sources, repairs, set.E, out byte[]?[]? recovered) || recovered is null) return;

        List<byte[]> rebuilt = new();
        if (set.Uncut)
        {
            for (int i = 0; i < set.K; i++)
            {
                if (set.Members.ContainsKey(i)) continue;
                rebuilt.Add(recovered[i] ?? Array.Empty<byte>());
            }
        }
        else
        {
            for (int i = 0; i < set.K; i++)
            {
                if (set.Members.ContainsKey(i)) continue;
                byte[]? left = recovered[2 * i];
                byte[]? right = recovered[2 * i + 1];
                if (left is null || right is null) return;
                byte[] own = new byte[left.Length + right.Length];
                left.CopyTo(own, 0);
                right.CopyTo(own, left.Length);
                rebuilt.Add(own);
            }
        }
        MarkRecvWholeLocked(set);
        foreach (byte[] own in rebuilt) OnRebuiltLocked(own);
    }

    private static void MarkRecvWholeLocked(RecvStripe set)
    {
        set.Whole = true;
        set.Members.Clear();
        set.Repairs.Clear();
    }

    private void OnRebuiltLocked(byte[] ownPart)
    {
        StreamPacket packet;
        try
        {
            packet = StreamPacket.Parse(ownPart);
        }
        catch (StreamWireException)
        {
            return;
        }
        if (packet.PacketNumber == 0 || packet.Below > packet.PacketNumber) return;
        ulong pn = packet.PacketNumber;
        if (pn < _recvNext || !_recvAhead.Add(pn))
        {
            AdvanceRecvNextLocked();
            return;
        }
        if (pn > _recvLargest) _recvLargest = pn;
        foreach (StreamFrame frame in packet.Frames)
        {
            switch (frame)
            {
                case MemberFrame:
                case RepairFrame:
                case WholeRepairFrame:
                    break;
                default:
                    ApplyOwnFrameLocked(frame);
                    break;
            }
        }
        AdvanceRecvNextLocked();
    }

    private void UpdateReceiverLossHistoryLocked(ulong throughInclusive)
    {
        ulong start = _recvHistorySettled;
        if (throughInclusive < start) return;
        List<ulong>? ahead = null;
        if (_recvAhead.Count > 0)
        {
            foreach (ulong pn in _recvAhead)
                if (pn >= start && pn <= throughInclusive) (ahead ??= new List<ulong>()).Add(pn);
            ahead?.Sort();
        }
        ulong cursor = start;
        if (cursor < _recvNext)
        {
            ulong contiguousEnd = Math.Min(throughInclusive, _recvNext - 1);
            AccountArrivedRunLocked(contiguousEnd - cursor + 1);
            if (contiguousEnd == throughInclusive)
            {
                _recvHistorySettled = throughInclusive == ulong.MaxValue ? ulong.MaxValue : throughInclusive + 1;
                return;
            }
            cursor = contiguousEnd + 1;
        }
        if (ahead is not null)
        {
            foreach (ulong pn in ahead)
            {
                if (pn < cursor) continue;
                if (pn > throughInclusive) break;
                if (pn > cursor) AccountLostRunLocked(pn - cursor);
                AccountArrivedRunLocked(1);
                cursor = pn + 1;
                if (cursor == 0)
                {
                    _recvHistorySettled = ulong.MaxValue;
                    return;
                }
            }
        }
        if (cursor <= throughInclusive) AccountLostRunLocked(throughInclusive - cursor + 1);
        _recvHistorySettled = throughInclusive == ulong.MaxValue ? ulong.MaxValue : throughInclusive + 1;
    }

    private void AccountArrivedRunLocked(ulong count)
    {
        if (count == 0) return;
        if (_recvHistoryWasGone)
        {
            _recvHistoryAfter += 1.0;
            if (_recvHistoryAfter >= 128.0)
            {
                _recvHistoryAfter /= 2.0;
                _recvHistoryAgain /= 2.0;
            }
            _recvHistoryWasGone = false;
        }
        _recvHistoryPassed += count;
    }

    private void AccountLostRunLocked(ulong count)
    {
        if (count == 0) return;
        if (!_recvHistoryWasGone)
        {
            _recvHistoryWasGone = true;
            _recvHistoryPassed++;
            _recvHistoryGone++;
            count--;
            if (count == 0) return;
        }
        // A malicious packet number can leave an enormous settled gap. Simulating enough lost
        // successors reaches the sliding statistic's steady state; add the remaining totals in
        // bulk instead of letting that gap dictate CPU time.
        if (count > 4096)
        {
            ulong extra = count - 4096;
            _recvHistoryPassed += extra;
            _recvHistoryGone += extra;
            count = 4096;
        }
        while (count-- > 0)
        {
            _recvHistoryAfter += 1.0;
            _recvHistoryAgain += 1.0;
            _recvHistoryPassed++;
            _recvHistoryGone++;
            if (_recvHistoryAfter >= 128.0)
            {
                _recvHistoryAfter /= 2.0;
                _recvHistoryAgain /= 2.0;
            }
        }
    }

    private double ReceiveLossAgainProbabilityLocked()
    {
        if (_recvHistoryPassed == 0 || _recvHistoryGone == 0) return 0.0;
        double loss = (double)_recvHistoryGone / _recvHistoryPassed;
        return Math.Max((_recvHistoryAgain + 8.0 * loss) / (_recvHistoryAfter + 8.0), loss);
    }

    private TallyFrame BuildTallyLocked()
    {
        ulong top = _recvLargest;
        ulong topPlusOne = top == ulong.MaxValue ? ulong.MaxValue : top + 1;
        long now = _now();
        RefreshReceiverSettlementLocked(now);
        if (_reads310) UpdateReceiverLossHistoryLocked(top);
        ulong next = Math.Min(_recvNext, topPlusOne);
        SetsBelowLocked(next);

        int count = Math.Min(_recvSets.Count, StreamProtocol.MaxTallyStripesNamed);
        bool tellAll = false;
        int room = 0;
        if (_reads310 && _recvSets.Count > count)
        {
            long spacing = (long)Math.Ceiling(ShortestSmoothedRoundTripMillisecondsLocked() / 8.0);
            if (!_hasExpandedTally || now - _lastExpandedTallyAtMilliseconds >= spacing)
            {
                tellAll = true;
                room = Math.Max(0, _options.MaxPacketSize - 84);
            }
        }
        int limit = Math.Min(_recvSets.Count, StreamProtocol.MaxTallyStripesAll);
        List<TallyStripe> stripes = new(limit);
        for (int i = 0; i < limit; i++)
        {
            RecvStripe set = _recvSets[i];
            if (tellAll)
            {
                room -= 6;
                if (set.Whole) room += 3;
            }
            if (i >= count && (!tellAll || room < 0)) break;
            if (set.Whole) stripes.Add(TallyStripe.WholeStripe(set.First));
            else
            {
                int packets = set.K > 0 ? Math.Min(set.Got, set.K) : Math.Min(set.Got, StreamProtocol.StripeMax);
                stripes.Add(new TallyStripe(set.First, false, packets, Math.Min(set.Repairs.Count, StreamProtocol.StripeRepairsMax)));
            }
        }
        if (tellAll)
        {
            _hasExpandedTally = true;
            _lastExpandedTallyAtMilliseconds = now;
        }
        // Single-path reports settle eagerly, as before. A multipath receiver keeps a gap open
        // through its grace window so a slow path is not mistaken for loss; WAYS can then settle
        // completed path progress ahead of the common cursor.
        return new TallyFrame(top, _recvSettled, next, stripes, _recvSets.Count > stripes.Count);
    }

    private StreamFrame[] BuildReportFramesLocked()
    {
        TallyFrame tally = BuildTallyLocked();
        if (!_reads310) return new StreamFrame[] { tally };
        ulong permille = (ulong)(ReceiveLossAgainProbabilityLocked() * 1000.0 + 0.5);
        if (permille > 1000) permille = 1000;
        if (!_reads312)
            return new StreamFrame[] { tally, new AgainFrame(permille) };

        // WAYS is compact path progress beyond the common settled cursor. It is what lets the
        // sender stop waiting for packets on a completed path while a different path still has
        // a gap below the common next watermark. Fully settled progress needs no WAYS entry.
        List<WaysProgress> progress = new();
        ulong fromTop = tally.Largest == ulong.MaxValue ? ulong.MaxValue : tally.Largest + 1;
        foreach (KeyValuePair<byte, ulong> item in _recvPathBelow)
        {
            if (item.Value <= tally.Settled || item.Value > fromTop) continue;
            progress.Add(new WaysProgress(item.Key, fromTop - item.Value));
        }
        progress.Sort((left, right) => left.PathId.CompareTo(right.PathId));
        if (progress.Count == 0)
            return new StreamFrame[] { tally, new AgainFrame(permille) };
        return new StreamFrame[] { tally, new AgainFrame(permille), new WaysFrame(progress) };
    }

    private void SetsBelowLocked(ulong next)
    {
        while (_recvSets.Count > 1 && _recvSets[1].First <= next) _recvSets.RemoveAt(0);
    }

    private void ApplyOwnFrameLocked(StreamFrame frame)
    {
        switch (frame)
        {
            case StreamDataFrame data:
            {
                StreamChannel? channel = GetPeerChannelLocked(data.StreamId);
                channel?.OnStreamFrameLocked(data);
                break;
            }
            case OpenFrame open:
                OnOpenLocked(open);
                break;
            case MaxDataFrame max:
                OnMaxDataLocked(max);
                break;
            case ResetFrame reset:
                if (_channels.TryGetValue(reset.StreamId, out StreamChannel? resetChannel))
                    resetChannel.AbortFromPeerLocked(reset.Code);
                break;
            case WindowsFrame windows:
                OnWindowsLocked(windows);
                break;
            case DatagramFrame datagram:
            {
                // Peers may send a datagram before the OPEN that names its stream. Create the
                // same unaccepted peer channel that stream data would, so the payload waits
                // for AcceptAsync instead of being dropped. OPEN later announces that channel.
                StreamChannel? datagramChannel = GetPeerChannelLocked(datagram.StreamId);
                if (datagramChannel is null) break;
                if (datagramChannel.PushDatagramLocked(datagram.Data.ToArray())) _datagramsOverrun++;
                _datagramsReceived++;
                break;
            }
            case AckFrequencyFrame frequency:
                if (frequency.Sequence > _peerAckFrequencySequence)
                {
                    _peerAckFrequencySequence = frequency.Sequence;
                    _peerAckEvery = (int)Math.Clamp(frequency.Every, 1UL, (ulong)StreamProtocol.DefaultAckEvery);
                    _peerAckDelayUs = (long)Math.Min(frequency.DelayMicroseconds, 5000UL);
                    _peerAckFrequencyReceived = true;
                    _urgentReportPending = true;
                }
                break;
            default:
                // PING is answered implicitly by the report sent for the packet that carried it.
                break;
        }
    }

    private void OnOpenLocked(OpenFrame frame)
    {
        StreamChannel? channel = GetPeerChannelLocked(frame.StreamId);
        if (channel is null) return;
        bool announce = channel.Address.Length == 0 && !channel.Accepted;
        channel.Address = frame.Address;
        if (!announce) return;
        channel.Accepted = true;
        if (_acceptQueue.Count >= MaxAcceptBacklog)
        {
            channel.InitiateResetLocked(StreamResetCodes.DialFailed);
            return;
        }
        _acceptQueue.Enqueue(channel);
        Pulse(ref _acceptSignal);
    }

    private StreamChannel? GetPeerChannelLocked(ulong id)
    {
        if (_channels.TryGetValue(id, out StreamChannel? existing)) return existing;
        if (id == 0) return null;
        bool odd = (id & 1) != 0;
        if (odd == _options.IsClient) return null;
        if (_channels.Count >= _options.MaxStreams) return null;
        StreamChannel created = new(this, id, isLocal: false, address: string.Empty, openPending: false);
        _channels.Add(id, created);
        _channelList.Add(created);
        return created;
    }

    private void OnMaxDataLocked(MaxDataFrame frame)
    {
        if (frame.StreamId == 0)
        {
            _connTold = true;
            if (frame.Maximum > _connPeerMax)
            {
                _connPeerMax = frame.Maximum;
                foreach (StreamChannel pending in _channelList) pending.GrantConnectionAllowanceLocked();
            }
        }
        else if (_channels.TryGetValue(frame.StreamId, out StreamChannel? channel))
        {
            if (frame.Maximum >= channel._peerMax || !channel._peerTold)
            {
                channel._peerMax = frame.Maximum;
                channel._peerTold = true;
                channel.GrantConnectionAllowanceLocked();
            }
        }
        PulseAllWritersLocked();
    }

    private void OnWindowsLocked(WindowsFrame frame)
    {
        if (!_connTold)
        {
            _connPeerMax = frame.ConnectionWindow;
            foreach (StreamChannel pending in _channelList) pending.ResetConnectionAllowanceLocked();
        }
        _peerWindow = frame.StreamWindow;
        foreach (StreamChannel channel in _channelList) channel.ApplyPeerWindowLocked(_peerWindow);
        PulseAllWritersLocked();
    }

    private void PulseAllWritersLocked()
    {
        foreach (StreamChannel channel in _channelList) channel.PulseWrite();
    }

    private void OnTallyLocked(TallyFrame tally, Dictionary<byte, ulong>? ways, List<OutgoingStreamPacket> outbox)
    {
        if (tally.Largest > _nextPacketNumber)
        {
            byte[] gone = StreamPacket.ReportOnly(new GoneFrame()).Encode();
            StreamLane goneLane = ReportLaneLocked();
            outbox.Add(new OutgoingStreamPacket(goneLane.Id, gone, goneLane.Send));
            CloseInternalLocked();
            return;
        }
        if (tally.Largest < _farLargest || tally.Settled < _farSettled || tally.Next < _farNext) return;
        _farLargest = tally.Largest;
        _farSettled = tally.Settled;
        _farNext = tally.Next;
        if (ways is not null)
        {
            ulong fromTop = tally.Largest == ulong.MaxValue ? ulong.MaxValue : tally.Largest + 1;
            foreach (KeyValuePair<byte, ulong> item in ways)
            {
                if (item.Value > fromTop) continue;
                ulong below = fromTop - item.Value;
                if (!_peerPathProgress.TryGetValue(item.Key, out ulong previous) || below > previous)
                    _peerPathProgress[item.Key] = below;
            }
        }
        long now = _now();

        IReadOnlyList<TallyStripe> named = tally.Stripes;
        int namedIndex = 0;
        ulong lastNamed = tally.Stripes.Count > 0 ? tally.Stripes[^1].First : 0;
        ulong stop = Math.Max(tally.Settled, tally.Next);
        for (int i = 0; i < _stripes.Count; i++)
        {
            SendStripe stripe = _stripes[i];
            if (stripe.First >= stop && stripe.First > lastNamed) break;
            if (stripe.Done) continue;
            while (namedIndex < named.Count && named[namedIndex].First < stripe.First) namedIndex++;
            foreach (SentPacket member in stripe.Members)
                if (member.Pn < tally.Next) member.Arrived = true;

            bool covered = false;
            if (stripe.Closed && stripe.First + (ulong)stripe.Span < tally.Next)
            {
                MarkSendStripeWholeLocked(stripe);
            }
            else if (namedIndex < named.Count && named[namedIndex].First == stripe.First)
            {
                TallyStripe entry = named[namedIndex];
                if (entry.Whole)
                {
                    if (stripe.Closed) MarkSendStripeWholeLocked(stripe);
                    else stripe.MissingKnown = false;
                }
                else
                {
                    covered = true;
                    stripe.Got = Math.Min(entry.Packets, stripe.K);
                    stripe.RemoteRepairs = entry.Repairs;
                    if (stripe.Got == stripe.K && stripe.Closed) MarkSendStripeWholeLocked(stripe);
                }
            }
            else if (stripe.First < tally.Settled && (!tally.More || stripe.First < lastNamed))
            {
                covered = true;
                int below = 0;
                foreach (SentPacket member in stripe.Members)
                    if (member.Pn < tally.Next) below++;
                stripe.Got = Math.Min(below, stripe.K);
                stripe.RemoteRepairs = 0;
                if (stripe.Got == stripe.K && stripe.Closed) MarkSendStripeWholeLocked(stripe);
            }
            if (!stripe.Done && covered)
            {
                stripe.CoverageKnown = true;
                stripe.MissingKnown = stripe.Got < stripe.K;
            }
        }
        _stripes.RemoveAll(stripe => stripe.Done);

        // The report's largest number names one path's packet, not every path's delivery clock.
        // Use it for the owning lane (preserving single-path RTT samples even across gaps), while
        // another lane samples its own newest acknowledged packet from this report.
        byte? largestOwnerPath = _unacked.TryGetValue(tally.Largest, out SentPacket? largestOwner)
            ? largestOwner.PathId
            : null;
        Dictionary<byte, LaneAckSample> samples = new();
        List<ulong>? retired = null;
        foreach (KeyValuePair<ulong, SentPacket> entry in _unacked)
        {
            byte pathId = entry.Value.PathId;
            ulong passedOnPath = _peerPathProgress.TryGetValue(pathId, out ulong pathPassed) ? pathPassed : 0;
            ulong reach = Math.Max(Math.Max(tally.Settled, tally.Next), passedOnPath);
            if (entry.Key >= reach) break;
            (retired ??= new List<ulong>()).Add(entry.Key);
            long packetBytes = entry.Value.Bytes.Length + PacketOverhead;
            // Next is the receiver's contiguous watermark: every numbered packet below it arrived,
            // including WREPAIR packets, which are not members of a SendStripe and so were never marked
            // through the member loop above. A repair sent before the gap closed is also credited once
            // its stripe is done (the receiver rebuilt that whole stripe). Counting delivered repairs
            // as loss would turn FEC recovery into a spurious congestion backoff.
            bool repairDeliveredWithStripe = entry.Value.Index < 0 && entry.Value.Stripe.Whole;
            bool delivered = entry.Value.Arrived || entry.Key < tally.Next || repairDeliveredWithStripe;
            if (!samples.TryGetValue(pathId, out LaneAckSample? sample))
            {
                sample = new LaneAckSample();
                samples.Add(pathId, sample);
            }
            if (delivered)
            {
                sample.Acked++;
                sample.AckedBytes += packetBytes;
                sample.NewestAcked = entry.Key;
            }
            else
            {
                sample.Lost++;
                sample.LostBytes += packetBytes;
            }
            (sample.Outcomes ??= new List<PathPacketOutcome>()).Add(
                new PathPacketOutcome(entry.Key, packetBytes, entry.Value.LastSentAt, delivered));
            if (_laneById.TryGetValue(pathId, out StreamLane? outcomeLane))
                outcomeLane.TailLoss.Record(delivered);
        }
        if (retired is not null)
        {
            foreach (ulong pn in retired) _unacked.Remove(pn);
        }

        foreach (SendStripe stripe in _stripes)
        {
            if (!stripe.Done && stripe.MissingKnown) EnsureRepairsLocked(stripe);
        }

        if (samples.Count > 0)
        {
            bool queueEmpty = !HasWorkLocked();
            foreach (KeyValuePair<byte, LaneAckSample> item in samples)
            {
                if (!_laneById.TryGetValue(item.Key, out StreamLane? lane)) continue;
                LaneAckSample sample = item.Value;
                // App-limited is observed per path: no queued work exists while this lane still has
                // congestion-window headroom. Startup plateau checks pause and resume for that lane.
                bool appLimited = queueEmpty && InFlightBytesLocked(lane) < lane.Congestion.CongestionWindow;
                if (lane.Haste.BurstActive)
                    lane.Haste.OnFates(sample.Acked + sample.Lost, sample.Lost, HasteViewLocked(lane), now);
                ulong largestOnLane = largestOwnerPath == lane.Id
                    ? tally.Largest
                    : (sample.Acked > 0 ? sample.NewestAcked : 0);
                PathAckResult decision = lane.Congestion.OnAck(now, new PathAckObservation
                {
                    LargestReceivedPacketNumber = largestOnLane,
                    NewestAckedPacketNumber = sample.Acked > 0 ? sample.NewestAcked : 0,
                    NewlyAckedPackets = sample.Acked,
                    NewlyAckedBytes = sample.AckedBytes,
                    LostPackets = sample.Lost,
                    LostBytes = sample.LostBytes,
                    AppLimited = appLimited,
                    PacketOutcomes = sample.Outcomes,
                    ToldAtMilliseconds = _hasTally
                        ? _lastTallyAtMilliseconds + (long)Math.Ceiling(Math.Max(0, lane.Congestion.RoundTripVarianceMilliseconds))
                        : long.MinValue,
                });
                if (decision.VanishedLengthBytes > 0) lane.HalfRepairs = true;
                if (lane.Congestion.HasRoundTripSample && !lane.Pacer.IsPrimed) lane.Pacer.Prime(now);
                if (decision.EnteredRecovery || (decision.Phase == CongestionControlPhase.Recovery && decision.LossKind == PathLossKind.Burst))
                    lane.Pacer.Pause(now);
                double delay = Math.Max(0.0, lane.Congestion.SmoothedRoundTripMilliseconds
                    - lane.Congestion.MinRoundTripMilliseconds);
                _pathPolicy.OnAck(lane.Id, now,
                    (int)Math.Min(int.MaxValue, sample.AckedBytes), sample.Lost,
                    delay, lane.Congestion.EstimatedBandwidthBytesPerSecond);
            }
            RefreshLanePolicyLocked(now);
            UpdateStreamActivityLocked(now);
            MaybeQueueAckFrequencyLocked();
            _hasTally = true;
            _lastTallyAtMilliseconds = now;
        }
    }

    private void MaybeQueueAckFrequencyLocked()
    {
        StreamLane lane = ReportLaneLocked();
        if (!lane.Congestion.HasRoundTripSample) return;
        long cwnd = lane.Congestion.CongestionWindow;
        int every = (int)Math.Clamp(cwnd / (4L * _options.MaxPacketSize), 1L, (long)StreamProtocol.DefaultAckEvery);
        long delayMicroseconds = Math.Clamp((long)(lane.Congestion.SmoothedRoundTripMilliseconds * 250.0), 1000L, 5000L);
        if (_ackFrequencySent && every == _advertisedAckEvery && delayMicroseconds == _advertisedAckDelayUs) return;
        _ackSequence++;
        _ctrl.Enqueue(new AckFrequencyFrame(_ackSequence, (ulong)every, (ulong)delayMicroseconds));
        _advertisedAckEvery = every;
        _advertisedAckDelayUs = delayMicroseconds;
        _ackFrequencySent = true;
    }

    private void MarkSendStripeWholeLocked(SendStripe stripe)
    {
        if (stripe.Done) return;
        foreach (StreamLane lane in _lanes)
        {
            if (lane.OpenBriefStripe == stripe)
            {
                lane.OpenBriefStripe = null;
                lane.BriefDueAtMilliseconds = 0;
            }
        }
        stripe.Whole = true;
        stripe.Got = stripe.K;
        foreach (SentPacket member in stripe.Members) member.Arrived = true;
        stripe.Done = true;
        DropQueuedRepairsLocked(_repairs, stripe);
        DropQueuedRepairsLocked(_urgentRepairs, stripe);
        DropQueuedRepairsLocked(_briefRepairs, stripe);
        DropQueuedRepairsLocked(_tailRepairs, stripe);
    }

    private static void DropQueuedRepairsLocked(Queue<PendingRepair> queue, SendStripe stripe)
    {
        int count = queue.Count;
        for (int i = 0; i < count; i++)
        {
            PendingRepair pending = queue.Dequeue();
            if (pending.Stripe == stripe)
            {
                if (stripe.PendingRepairs > 0) stripe.PendingRepairs--;
            }
            else
            {
                queue.Enqueue(pending);
            }
        }
    }

    private void CloseOpenStripeLocked(StreamLane lane)
    {
        if (lane.OpenStripe is { } stripe)
        {
            stripe.Closed = true;
            lane.OpenStripe = null;
            if (stripe.CoverageKnown && stripe.Got == stripe.K && !stripe.MissingKnown)
            {
                MarkSendStripeWholeLocked(stripe);
                return;
            }
            // An end to a flight, or a reply somebody waits for, is made safe for one round trip.
            // Bulk closes at even odds: its next stripe will reveal loss before the tail matters.
            bool limited = !HasBulkWorkLocked();
            double confidence = stripe.Soon || limited ? 0.97 : 0.5;
            stripe.AheadConfidence = Math.Max(stripe.AheadConfidence, confidence);
            if (!stripe.Done) EnsureRepairsLocked(stripe);
        }
    }

    private void CloseOpenBriefStripeLocked(StreamLane lane)
    {
        if (lane.OpenBriefStripe is { } stripe)
        {
            long now = _now();
            if (stripe.K > 0)
            {
                int quarter = _options.MaxPacketSize / 4;
                if (stripe.Brief)
                {
                    int longest = 0;
                    foreach (SentPacket member in stripe.Members)
                        if (member.Bytes.Length > longest) longest = member.Bytes.Length;
                    if (longest + 22 <= quarter) stripe.RideByMilliseconds = now + BriefSpanMilliseconds;
                }
                else if (stripe.Beside)
                {
                    long size = 0;
                    foreach (SentPacket member in stripe.Members) size += member.Bytes.Length;
                    if (size <= (long)quarter * stripe.K) stripe.RideByMilliseconds = now + BriefSpanMilliseconds;
                }
            }
            stripe.Closed = true;
            lane.OpenBriefStripe = null;
            lane.BriefDueAtMilliseconds = 0;
            if (!stripe.Done) EnsureRepairsLocked(stripe);
        }
    }

    private bool IsBriefCrowdedLocked(StreamLane lane, long now)
    {
        return _hasCrowdedAt
            && now - _crowdedAtMilliseconds < (long)Math.Ceiling(lane.Congestion.SmoothedRoundTripMilliseconds);
    }

    private void CloseBriefIfDueLocked(long now)
    {
        foreach (StreamLane lane in _lanes)
            if (lane.OpenBriefStripe is not null && now >= lane.BriefDueAtMilliseconds)
                CloseOpenBriefStripeLocked(lane);
    }

    private void CloseNormalStripesIfDueLocked(long now)
    {
        foreach (StreamLane lane in _lanes)
        {
            if (lane.OpenStripe is { } stripe && stripe.Soon && stripe.DeadlineMilliseconds <= now)
                CloseOpenStripeLocked(lane);
        }
    }

    private void ExpireBriefStripesLocked(long now)
    {
        foreach (SendStripe stripe in _stripes)
        {
            if (!stripe.Brief || stripe.Beside || stripe.Done || now - stripe.OpenedAtMilliseconds < BriefLifetimeMilliseconds) continue;
            stripe.Closed = true;
            // An expired brief stripe was not acknowledged. Marking it finished only stops further
            // FEC and retransmission; it deliberately does not mark its members arrived for CC.
            stripe.Done = true;
            DropQueuedRepairsLocked(_briefRepairs, stripe);
            DropQueuedRepairsLocked(_tailRepairs, stripe);
            if (_laneById.TryGetValue(stripe.PathId, out StreamLane? lane) && lane.OpenBriefStripe == stripe)
            {
                lane.OpenBriefStripe = null;
                lane.BriefDueAtMilliseconds = 0;
            }
        }
    }

    private static int BinomialLossQuantile(int packets, double lossRate, double confidence = 0.97)
    {
        if (packets <= 0) return 0;
        double p = Math.Clamp(lossRate, 0.0, 0.5);
        if (p <= 0) return 0;
        double term = Math.Pow(1.0 - p, packets);
        double cdf = term;
        int lost = 0;
        while (lost < packets && cdf < confidence)
        {
            lost++;
            term *= (packets - lost + 1) / (double)lost * p / (1.0 - p);
            cdf += term;
        }
        return lost;
    }

    /// <summary>
    /// A whole numbered packet is a single source, so one dependent WREPAIR symbol is enough per
    /// missing packet. Closed stripes also queue a small loss-rate-derived tail before a report
    /// arrives; the 97% binomial tail covers a long stripe without waiting a full RTT for TALLY.
    /// </summary>
    private void EnsureRepairsLocked(SendStripe stripe)
    {
        if (stripe.Done || !stripe.Closed || stripe.K == 0) return;
        if (stripe.Brief && !stripe.Beside && _now() - stripe.OpenedAtMilliseconds >= BriefLifetimeMilliseconds) return;
        StreamLane? lane = _laneById.TryGetValue(stripe.PathId, out StreamLane? owner) ? owner : _primaryLane;
        int missing = stripe.MissingKnown ? stripe.K - stripe.Got : 0;
        int missingSymbols = stripe.Half ? 2 * missing : missing;
        int cap = Math.Min(4 * stripe.K + 8, MaxRepairsPerStripe);
        double lossRate = lane.TailLoss.LossFraction;
        bool crowded = IsBriefCrowdedLocked(lane, _now());
        double confidence = stripe.Brief
            ? (crowded ? 0.5 : 0.999)
            : stripe.Beside ? (crowded ? 0.97 : 0.999)
            : stripe.AheadConfidence > 0 ? stripe.AheadConfidence : 0.5;
        double tailLoss = stripe.Brief || stripe.Beside
            ? Math.Max(lossRate, _peerLossAgainProbability)
            : lossRate;
        if (stripe.Burst && confidence >= 0.999)
            tailLoss = Math.Max(tailLoss, Math.Min(0.8, lane.Haste.WorstLossFraction()));
        int tail = 0;
        if (_options.TailRepairEnabled)
        {
            tail = BinomialLossQuantile(stripe.K, tailLoss, confidence);
            if (tail == 0 && stripe.K >= 2 && confidence >= 0.97
                && (!stripe.Priority || stripe.Brief || stripe.Beside || lossRate >= 0.01)) tail = 1;
        }
        if (stripe.Brief && stripe.MissingKnown) tail = 0;
        if (stripe.K <= 1 && !stripe.Brief) tail = 0;
        int tailSymbols = stripe.Half ? 2 * tail : tail;
        int want = Math.Min(cap, Math.Max(0, missingSymbols) + tailSymbols);
        if (stripe.RecoverFully)
        {
            // A report is required to learn which members are missing. If none arrives within
            // the retransmit interval, send enough new repairs to carry the whole stripe
            // without any member. This is a forward-erasure top-up, not a retransmitted data
            // packet. Previous tail repairs may themselves have been lost, so add a full
            // symbol set instead of counting old RepairTarget as recovery.
            int wholeStripeSymbols = stripe.Half ? 2 * stripe.K : stripe.K;
            stripe.RecoverFully = false;
            stripe.LastRecoveryAtMilliseconds = _now();
            cap = Math.Max(cap, stripe.RepairTarget + wholeStripeSymbols);
            want = Math.Max(want, stripe.RepairTarget + wholeStripeSymbols);
        }
        if (want <= 0) return;

        if (stripe.Generated.Count < want)
        {
            int add = want - stripe.Generated.Count;
            if (stripe.Generated.Count == 0) stripe.GeneratedBaseIndex = _nextRepairIndex;
            ReadOnlyMemory<byte>[] sources = stripe.Half
                ? new ReadOnlyMemory<byte>[2 * stripe.K]
                : new ReadOnlyMemory<byte>[stripe.K];
            if (stripe.Half)
            {
                for (int i = 0; i < stripe.K; i++)
                {
                    ReadOnlyMemory<byte> bytes = stripe.Members[i].Bytes;
                    int first = (bytes.Length + 1) / 2;
                    sources[2 * i] = bytes[..first];
                    sources[2 * i + 1] = bytes[first..];
                }
            }
            else
            {
                for (int i = 0; i < stripe.K; i++) sources[i] = stripe.Members[i].Bytes;
            }
            int symbolLength = StreamFec.SymbolLength(sources);
            StreamFecRepair[] generated = StreamFec.EncodeRepairs(sources, symbolLength, unchecked((int)_nextRepairIndex), add);
            _nextRepairIndex = unchecked(_nextRepairIndex + (uint)add);
            stripe.Generated.AddRange(generated);
        }

        // RepairTarget is the cumulative number of symbols already queued or sent for this stripe.
        // A report can race ahead of repair packets that are still in flight: do not generate a
        // fresh batch merely because RemoteRepairs is temporarily below the target. Add symbols
        // only when the target grows (for example a larger loss-rate tail) or when every symbol
        // already accounted for has arrived and the stripe still lacks enough equations.
        int required = missingSymbols;
        int coveredAfterArrival = stripe.RemoteRepairs + stripe.PendingRepairs
            + Math.Max(0, stripe.SentRepairs - stripe.RemoteRepairs);
        if (required > coveredAfterArrival)
            want = Math.Max(want, Math.Min(cap, stripe.RepairTarget + (required - coveredAfterArrival)));
        if (want > stripe.RepairTarget)
        {
            int add = want - stripe.RepairTarget;
            Queue<PendingRepair> repairQueue = stripe.Brief || stripe.Beside
                ? _briefRepairs
                : stripe.TailAhead ? _tailRepairs
                : stripe.Priority ? _urgentRepairs : _repairs;
            for (int i = 0; i < add; i++)
            {
                int pick = (stripe.RepairTarget + i) % stripe.Generated.Count;
                PendingRepair pending = new(stripe, stripe.Generated[pick], stripe.GeneratedBaseIndex + (uint)pick);
                repairQueue.Enqueue(pending);
                stripe.PendingRepairs++;
            }
            stripe.RepairTarget = want;
        }
    }

    /// <summary>
    /// Marks a stripe's outstanding repairs as ahead-of-loss work after the sender has gone
    /// quiet. Repairs already queued for it move to the final-flight queue, and the higher
    /// confidence may queue a few extra symbols. Brief/datagram stripes already ride the
    /// priority queue, so only their confidence/tail state changes.
    /// </summary>
    private void PromoteTailAheadLocked(SendStripe stripe)
    {
        if (!_options.TailRepairEnabled) return;
        if (stripe.Done || stripe.TailAhead) return;
        stripe.TailAhead = true;
        stripe.AheadConfidence = Math.Max(stripe.AheadConfidence, 0.999);
        if (!stripe.Brief && !stripe.Beside)
        {
            MoveRepairsToTailLocked(_repairs, stripe);
            MoveRepairsToTailLocked(_urgentRepairs, stripe);
        }
        EnsureRepairsLocked(stripe);
    }

    private void MoveRepairsToTailLocked(Queue<PendingRepair> source, SendStripe stripe)
    {
        int count = source.Count;
        for (int i = 0; i < count; i++)
        {
            PendingRepair pending = source.Dequeue();
            if (pending.Stripe == stripe) _tailRepairs.Enqueue(pending);
            else source.Enqueue(pending);
        }
    }

    /// <summary>
    /// Runs the sender-quiet transition independently of the retransmission timeout. If
    /// application work is waiting behind a full congestion window, the open final stripe is
    /// promoted; if there is no application work left, every closed stripe on that path is
    /// promoted so its tail repairs are made with final-flight certainty. The two millisecond
    /// silence threshold matches the stream protocol's burst boundary, not its RTO.
    /// </summary>
    private void PromoteQuietTailRepairsLocked(long now)
    {
        bool applicationWork = HasBulkWorkLocked() || HasUrgentWorkLocked();
        foreach (StreamLane lane in _lanes)
        {
            if (!lane.EffectiveAvailable || now - lane.LastSentAtMilliseconds < 2) continue;
            bool held = applicationWork
                && InFlightBytesLocked(lane) + _options.MaxPacketSize + PacketOverhead > lane.Congestion.CongestionWindow;
            if (held)
            {
                if (lane.OpenStripe is { } open)
                {
                    CloseOpenStripeLocked(lane);
                    PromoteTailAheadLocked(open);
                }
            }
            else if (!applicationWork)
            {
                if (lane.Haste.BurstActive && !lane.Haste.BurstComplete)
                    lane.Haste.End(HasteViewLocked(lane), now);
                if (lane.OpenStripe is not null) CloseOpenStripeLocked(lane);
                foreach (SendStripe stripe in _stripes)
                {
                    if (stripe.Closed && !stripe.Done && stripe.PathId == lane.Id)
                        PromoteTailAheadLocked(stripe);
                }
            }
        }
    }
    private void CloseInternalLocked()
    {
        if (_closed) return;
        _closed = true;
        _ctrl.Clear();
        _unacked.Clear();
        _stripes.Clear();
        _repairs.Clear();
        _urgentRepairs.Clear();
        _briefRepairs.Clear();
        _tailRepairs.Clear();
        _behindTail = false;
        _datagrams.Clear();
        _recvSets.Clear();
        _recvAhead.Clear();
        _recvPathBelow.Clear();
        _peerPathProgress.Clear();
        foreach (StreamLane lane in _lanes)
        {
            lane.OpenStripe = null;
            lane.OpenBriefStripe = null;
            lane.BriefDueAtMilliseconds = 0;
        }
        _hasBriefSend = false;
        _briefGapMilliseconds = BriefSpanMilliseconds;
        foreach (StreamChannel channel in _channelList) channel.OnConnectionClosedLocked();
        _acceptQueue.Clear();
        Pulse(ref _acceptSignal);
    }

    private bool HasWorkLocked()
    {
        if (_repairs.Count > 0 || _urgentRepairs.Count > 0 || _briefRepairs.Count > 0 || _tailRepairs.Count > 0
            || _ctrl.Count > 0 || _datagrams.Count > 0) return true;
        if (WindowsNeedPromptSendLocked) return true;
        foreach (StreamChannel channel in _channelList)
            if (channel.HasSendableLocked()) return true;
        return false;
    }

    private bool HasUrgentWorkLocked()
    {
        if (_ctrl.Count > 0 || _datagrams.Count > 0 || WindowsNeedPromptSendLocked) return true;
        foreach (StreamChannel channel in _channelList)
            if (channel.HasPriorityControlLocked()) return true;
        return false;
    }

    private bool HasBulkWorkLocked()
    {
        foreach (StreamChannel channel in _channelList)
            if (channel.HasBulkSendableLocked()) return true;
        return false;
    }

    private bool HasUnsentBulkWorkLocked()
    {
        foreach (StreamChannel channel in _channelList)
            if (channel.HasUnsentBulkDataLocked()) return true;
        return false;
    }

    private int NormalStripeTargetLocked(StreamLane lane)
    {
        double flight = lane.Congestion.EstimatedBandwidthBytesPerSecond
            * lane.Congestion.SmoothedRoundTripMilliseconds / 1000.0;
        if (!(flight > 0)) return StreamProtocol.StripeMin;
        int members = (int)Math.Ceiling(flight / (_options.MaxPacketSize + PacketOverhead));
        return Math.Clamp(members, StreamProtocol.StripeMin, StreamProtocol.StripeMax);
    }

    private bool HasPromptBulkWorkLocked()
    {
        foreach (StreamChannel channel in _channelList)
            if (channel.HasBulkSendableLocked()
                && channel.IsBesideCandidateLocked(_busiestLatelyBytes, _worthBytes, _reads312))
                return true;
        return false;
    }

    private long PendingBulkBytesLocked()
    {
        long total = 0;
        foreach (StreamChannel channel in _channelList)
            if (channel.HasBulkSendableLocked()) total += Math.Max(0, channel.PendingByteCount);
        return total;
    }

    private bool TryDequeueRepairLocked(StreamSendClass sendClass, out PendingRepair pending)
    {
        Queue<PendingRepair>? chosen = sendClass switch
        {
            StreamSendClass.BriefRepair => _briefRepairs,
            StreamSendClass.TailRepair => _tailRepairs,
            _ => null,
        };
        if (chosen is not null)
        {
            while (chosen.Count > 0)
            {
                PendingRepair candidate = chosen.Dequeue();
                if (candidate.Stripe.PendingRepairs > 0) candidate.Stripe.PendingRepairs--;
                if (candidate.Stripe.Done) continue;
                pending = candidate;
                return true;
            }
            pending = default;
            return false;
        }
        for (int pass = 0; pass < 2; pass++)
        {
            Queue<PendingRepair> queue = pass == 0 ? _urgentRepairs : _repairs;
            while (queue.Count > 0)
            {
                PendingRepair candidate = queue.Dequeue();
                if (candidate.Stripe.PendingRepairs > 0) candidate.Stripe.PendingRepairs--;
                if (candidate.Stripe.Done) continue;
                pending = candidate;
                return true;
            }
        }
        pending = default;
        return false;
    }

    private int UrgentInFlightPacketsLocked(StreamLane lane)
    {
        int count = 0;
        foreach (SentPacket packet in _unacked.Values)
            if (!packet.Arrived && packet.Urgent && packet.PathId == lane.Id) count++;
        return count;
    }

    private long UrgentInFlightBytesLocked(StreamLane lane)
    {
        long total = 0;
        foreach (SentPacket packet in _unacked.Values)
            if (!packet.Arrived && packet.Urgent && packet.PathId == lane.Id) total += packet.Bytes.Length + PacketOverhead;
        return total;
    }

    private StreamPathView BuildPathViewLocked(StreamLane lane, long now)
    {
        return new StreamPathView(
            lane.Id,
            Available: lane.EffectiveAvailable,
            lane.Congestion.SmoothedRoundTripMilliseconds,
            lane.Congestion.MinRoundTripMilliseconds,
            lane.Congestion.PacingRateBytesPerSecond,
            lane.Pacer.Tokens,
            lane.Pacer.IsPrimed,
            lane.Congestion.PacingGain,
            lane.Congestion.CongestionWindow,
            InFlightBytesLocked(lane),
            UrgentInFlightPacketsLocked(lane),
            UrgentInFlightBytesLocked(lane),
            now)
        {
            IsMainPath = LaneDecisionLocked(lane).IsMain,
            IsHelpingPath = LaneDecisionLocked(lane).Helps,
            IsTrialPath = LaneDecisionLocked(lane).IsTrial,
            YieldFraction = LaneDecisionLocked(lane).YieldFraction,
            IsTrialActive = LaneDecisionLocked(lane).IsTrialActive,
            IsTrialMeasuring = LaneDecisionLocked(lane).IsTrialMeasuring,
            TrialIsOnTop = LaneDecisionLocked(lane).TrialIsOnTop,
            TrialRateShareBytesPerSecond = LaneDecisionLocked(lane).TrialRateShareBytesPerSecond,
        };
    }

    private StreamPathView[] BuildPathViewsLocked(long now)
    {
        StreamPathView[] views = new StreamPathView[_lanes.Count];
        for (int i = 0; i < _lanes.Count; i++) views[i] = BuildPathViewLocked(_lanes[i], now);
        return views;
    }

    // A window smaller than the baseline must be announced at once: a peer may still use the
    // baseline and, more importantly, stop sending stream-window credits after it has sent FIN.
    // Raised windows are safe to announce lazily on the next numbered packet.
    private bool WindowsNeedPromptSendLocked =>
        _windowsDue && (_options.StreamWindow < StreamProtocol.BaselineStreamWindow
            || _options.ConnectionWindow < StreamProtocol.BaselineConnectionWindow);

    private long InFlightBytesLocked(StreamLane lane)
    {
        long total = 0;
        foreach (SentPacket packet in _unacked.Values)
            if (!packet.Arrived && packet.PathId == lane.Id) total += packet.Bytes.Length + PacketOverhead;
        return total;
    }

    private int FillDatagramsLocked(WireWriter body, int limit, long now)
    {
        int written = 0;
        while (_datagrams.Count > 0)
        {
            OutgoingDatagram datagram = _datagrams.Peek();
            long age = now - datagram.QueuedAt;
            if (!_channels.ContainsKey(datagram.StreamId))
            {
                _datagrams.Dequeue();
                _datagramsDropped++;
                continue;
            }
            if (age > DatagramLifetimeMilliseconds)
            {
                _datagrams.Dequeue();
                _datagramsDropped++;
                MarkDatagramCrowdedLocked(now);
                continue;
            }
            int before = body.Length;
            new DatagramFrame(datagram.StreamId, datagram.Data).EncodeTo(body);
            if (body.Length > limit)
            {
                body.Truncate(before);
                break;
            }
            _datagrams.Dequeue();
            written++;
            _datagramsSent++;
            if (age > BriefSpanMilliseconds) MarkDatagramCrowdedLocked(now);
        }
        return written;
    }

    /// <summary>
    /// Appends one bulk stream frame chosen from the current stream activity classes. A packet
    /// never mixes a beside-lane reply with ordinary bulk data; the next packet starts with a
    /// fresh class decision. Among eligible streams, prompt replies (recently idle, low recent
    /// send volume, or small pending queues) go before large bulk flows, then the lowest recent
    /// send volume wins with the cursor breaking ties, preserving round-robin fairness.
    /// </summary>
    private bool TryFillNextBulkLocked(WireWriter body, int limit, ref bool hasStreamFrame, ref bool packetBeside, ref bool packetHasFin)
    {
        int count = _channelList.Count;
        if (count == 0) return false;
        int bestIndex = -1;
        bool bestBeside = false;
        int bestTier = int.MaxValue;
        double bestLately = double.PositiveInfinity;
        for (int step = 0; step < count; step++)
        {
            int index = (_cursor + step) % count;
            StreamChannel channel = _channelList[index];
            if (!channel.HasBulkSendableLocked()) continue;
            double lately = channel._latelyBytes;
            bool sooner = lately * 2.0 < _busiestLatelyBytes;
            bool beside = channel.IsBesideCandidateLocked(_busiestLatelyBytes, _worthBytes, _reads312);
            if (hasStreamFrame && beside != packetBeside) continue;
            int tier = beside || sooner || channel.PendingByteCount <= 512 ? 0 : 1;
            if (tier < bestTier || (tier == bestTier && lately < bestLately))
            {
                bestIndex = index;
                bestBeside = beside;
                bestTier = tier;
                bestLately = lately;
            }
        }
        if (bestIndex < 0) return false;
        if (!_channelList[bestIndex].TryFillBulkPacketLocked(body, limit, out bool finSent)) return false;
        if (finSent) packetHasFin = true;
        hasStreamFrame = true;
        packetBeside = bestBeside;
        _cursor = (bestIndex + 1) % count;
        return true;
    }

    private bool CanRideBriefRepairLocked(StreamLane lane, PendingRepair pending, long now, ulong packetNumber,
        long inflightBytes, int wireReservation, bool paced)
    {
        SendStripe stripe = pending.Stripe;
        if (!stripe.Closed || stripe.Done || !(stripe.Brief || stripe.Beside)) return false;
        if (stripe.RideByMilliseconds <= now) return false;
        if (packetNumber < stripe.First || packetNumber - stripe.First > (1UL << 18)) return false;
        if (_datagrams.Count > 0 || HasUrgentWorkLocked()) return false;
        if (!HasBulkWorkLocked()) return false;
        if (inflightBytes + wireReservation > lane.Congestion.CongestionWindow) return false;
        if (paced && lane.Pacer.Tokens < wireReservation) return false;
        return true;
    }

    /// <summary>
    /// Chooses when the open brief stripe should close. A short burst of datagrams stays
    /// together, bounded by the 8 ms stripe span. The gap estimate adapts to recent traffic:
    /// an idle sender closes at once, while a sustained burst closes once quiet time or the
    /// span bound is reached. All times are supplied by the connection's injected clock.
    /// </summary>
    private void UpdateBriefDeadlineLocked(SendStripe stripe, StreamLane lane, long now)
    {
        long gap = _hasBriefSend
            ? Math.Min(BriefSpanMilliseconds, Math.Max(0L, now - _lastBriefSentAtMilliseconds))
            : BriefSpanMilliseconds;
        _lastBriefSentAtMilliseconds = now;
        _hasBriefSend = true;
        _briefGapMilliseconds = Math.Max(gap, _briefGapMilliseconds - _briefGapMilliseconds / 16.0);
        long spanEnd = stripe.OpenedAtMilliseconds + BriefSpanMilliseconds;
        long deadline;
        if (_briefGapMilliseconds >= BriefSpanMilliseconds || now + _briefGapMilliseconds > spanEnd)
        {
            deadline = now;
        }
        else
        {
            long quiet = now + (long)Math.Ceiling(2.0 * _briefGapMilliseconds);
            deadline = Math.Min(quiet, spanEnd);
        }
        stripe.DeadlineMilliseconds = deadline;
        lane.BriefDueAtMilliseconds = deadline;
    }

    private void UpdateBesideDeadlineLocked(SendStripe stripe, StreamLane lane, long now)
    {
        double srtt = lane.Congestion.SmoothedRoundTripMilliseconds;
        long eighth = Math.Max(1L, (long)Math.Ceiling(srtt / 8.0));
        long spanEnd = stripe.OpenedAtMilliseconds + eighth;
        long quiet = now + 2;
        long deadline = Math.Min(spanEnd, quiet);
        stripe.DeadlineMilliseconds = deadline;
        lane.BriefDueAtMilliseconds = deadline;
    }

    private bool IsShortWorkForCopyLocked()
    {
        long pending = 0;
        foreach (StreamChannel channel in _channelList)
        {
            if (!channel.HasBulkSendableLocked()) continue;
            if (channel.IsBesideCandidateLocked(_busiestLatelyBytes, _worthBytes, _reads312))
                return true;
            pending += channel.PendingByteCount;
        }
        return pending <= 4L * _options.MaxPacketSize;
    }

    /// <summary>
    /// Short replies are useful on whichever path reaches the peer first. Keep the numbered packet
    /// unchanged, put one or more COPY report markers before that exact own part, and send it on
    /// other usable paths. Copies never consume a new packet number or enter the unacknowledged
    /// table; the original packet still owns the stripe, loss accounting, and retransmission.
    /// </summary>
    private void TryQueueCopiesLocked(StreamLane original, byte[] bytes, ulong pn, long now,
        List<OutgoingStreamPacket> outbox)
    {
        if (!_reads312 || _options.MaxPacketCopies == 0 || !IsShortWorkForCopyLocked()) return;
        // Do not shadow an older gap: a repair packet may take a bulk turn for fairness, but
        // remains the only kind of work allowed while anything is owed to the peer.
        if (_repairs.Count > 0 || _urgentRepairs.Count > 0 || _briefRepairs.Count > 0 || _tailRepairs.Count > 0) return;
        int maxCopies = Math.Min(32, _options.MaxPacketSize - bytes.Length - 2);
        if (maxCopies < 1) return;
        uint varied = unchecked((uint)(pn * 2654435761UL));
        int copies = 1 + (int)(varied % (uint)maxCopies);
        WireWriter writer = new();
        writer.WriteByte(0);
        writer.WriteUvarint((ulong)copies);
        for (int i = 0; i < copies; i++) new CopyFrame().EncodeTo(writer);
        writer.WriteBytes(bytes);
        byte[] copyBytes = writer.ToArray();
        if (copyBytes.Length > _options.MaxPacketSize) return;
        int copyWireBytes = copyBytes.Length + PacketOverhead;

        List<(StreamLane Lane, double Soonest)> candidates = new();
        foreach (StreamLane lane in _lanes)
        {
            if (ReferenceEquals(lane, original) || !lane.EffectiveAvailable) continue;
            long inflight = InFlightBytesLocked(lane);
            if (inflight + copyWireBytes > lane.Congestion.CongestionWindow) continue;
            double rate = Math.Max(1.0, EffectivePacingRateLocked(lane));
            double queue = lane.Congestion.SmoothedRoundTripMilliseconds
                + (inflight + copyWireBytes) * 1000.0 / rate;
            candidates.Add((lane, queue));
        }
        candidates.Sort((left, right) => left.Soonest.CompareTo(right.Soonest));
        int limit = Math.Min(_options.MaxPacketCopies, candidates.Count);
        for (int i = 0; i < limit; i++)
        {
            StreamLane lane = candidates[i].Lane;
            if (lane.Pacer.IsPrimed)
            {
                double copyRate = EffectivePacingRateLocked(lane);
                lane.Pacer.Refill(now, copyRate);
                if (lane.Pacer.Tokens < copyWireBytes) continue;
                if (!lane.Pacer.TryReserve(now, copyRate, copyWireBytes))
                    continue;
            }
            lane.CopiesSent++;
            lane.WireBytesSent += copyWireBytes;
            outbox.Add(new OutgoingStreamPacket(lane.Id, copyBytes, lane.Send, Filler: true));
        }
    }

    private ulong WatermarkLocked(ulong pn)
    {
        while (_stripes.Count > 0 && _stripes[0].Done) _stripes.RemoveAt(0);
        return _stripes.Count > 0 ? _stripes[0].First : pn;
    }

    /// <summary>
    /// Builds as many numbered packets as the peer's windows, congestion window, pacing budget and
    /// MaxPacketSize allow. A packet carrying anything but a WREPAIR is a stripe member and ends in a
    /// MEMBER frame; WREPAIR packets have priority and are not members. The open stripe is closed when it
    /// reaches the span or member limit, on a report, and when a tick finds it stalled.
    /// </summary>
    internal void FlushPendingLocked(List<OutgoingStreamPacket> outbox)
    {
        if (_closed) return;
        RefreshPathsLocked();
        long now = _now();
        RefreshLanePolicyLocked(now);
        ExpireHasteBurstsLocked(now);
        bool hasWork = HasWorkLocked();
        foreach (StreamLane lane in _lanes)
        {
            if (!hasWork || !lane.EffectiveAvailable) continue;
            long restartBurst = lane.Congestion.TryRestart(now);
            if (restartBurst > 0)
            {
                long learned = _pathPolicy.OnRestart(lane.Id, now,
                    lane.Congestion.MinRoundTripMilliseconds, lane.Congestion.PacingRateBytesPerSecond);
                restartBurst = Math.Max(restartBurst, learned);
            }
            if (restartBurst > 0)
            {
                if (!lane.Pacer.IsPrimed) lane.Pacer.Prime(now);
                long validFor = Math.Max(50L, (long)Math.Ceiling(lane.Congestion.MinRoundTripMilliseconds));
                lane.Pacer.GrantBurst(now, restartBurst, validFor);
                if (ReferenceEquals(lane, _primaryLane) || restartBurst > _lastRestartBurstBytes)
                    _lastRestartBurstBytes = restartBurst;
            }
            if (lane.Pacer.IsPrimed)
                lane.Pacer.Refill(now, EffectivePacingRateLocked(lane));
        }
        while (true)
        {
            CloseBriefIfDueLocked(now);
            CloseNormalStripesIfDueLocked(now);
            ExpireBriefStripesLocked(now);
            if (!HasWorkLocked()) break;
            ulong pn = _nextPacketNumber + 1;
            ulong watermark = WatermarkLocked(pn);
            if (watermark > pn) watermark = pn;
            ulong below = pn - watermark;
            int headerLength = Uvarint.EncodedLength(pn) + Uvarint.EncodedLength(below);
            int maxPacket = _options.MaxPacketSize;
            if (headerLength + StreamProtocol.MemberRoom + 1 > maxPacket) break;
            int bodyLimit = maxPacket - headerLength - StreamProtocol.MemberRoom;
            int wireReservation = maxPacket + PacketOverhead;
            StreamPathView[] pathViews = BuildPathViewsLocked(now);
            StreamSendDemand demand = new(
                HasUrgentWorkLocked(),
                _urgentRepairs.Count > 0 || _repairs.Count > 0,
                HasBulkWorkLocked(),
                wireReservation,
                PacketOverhead + 1)
            {
                BriefRepairReady = _briefRepairs.Count > 0,
                TailRepairReady = _tailRepairs.Count > 0,
                PreferQuickestBulk = HasPromptBulkWorkLocked(),
                PendingBulkBytes = PendingBulkBytesLocked(),
                BehindTail = _behindTail,
            };
            StreamSendDecision decision = _scheduler.Choose(demand, pathViews);
            if (decision.Class == StreamSendClass.None) break;
            if (decision.PathId < 0 || decision.PathId >= MaxPaths
                || !_laneById.TryGetValue((byte)decision.PathId, out StreamLane? lane)
                || !lane.EffectiveAvailable)
                break;
            StreamPathView path = default;
            bool pathFound = false;
            foreach (StreamPathView candidate in pathViews)
            {
                if (candidate.PathId == decision.PathId)
                {
                    path = candidate;
                    pathFound = true;
                    break;
                }
            }
            if (!pathFound) break;
            long inflight = path.InFlightBytes;
            bool paced = lane.Pacer.IsPrimed;
            double pacingRate = EffectivePacingRateLocked(lane);
            bool urgent = decision.Class == StreamSendClass.Urgent;
            bool repair = decision.Class is StreamSendClass.Repair or StreamSendClass.BriefRepair or StreamSendClass.TailRepair;
            long pendingBulkForBurst = PendingBulkBytesLocked();
            if (!repair && decision.Class == StreamSendClass.Bulk && inflight == 0
                && lane.Haste.CanBegin && !HasUrgentWorkLocked()
                && !LaneDecisionLocked(lane).IsTrialActive
                && pendingBulkForBurst > 0 && pendingBulkForBurst <= StreamHasteController.FirstBurstBytes)
            {
                double burstRtt = lane.Congestion.HasRoundTripSample
                    ? Math.Max(1.0, lane.Congestion.SmoothedRoundTripMilliseconds)
                    : 100.0;
                double firstRate = 4.0 * Math.Min(StreamHasteController.FirstBurstBytes,
                    pendingBulkForBurst + wireReservation) * 1000.0 / burstRtt;
                lane.Haste.Begin(pacingRate, firstRate, now);
                if (lane.Haste.BurstActive)
                {
                    double burstPace = Math.Max(1.0, EffectivePacingRateLocked(lane));
                    long desired = Math.Min(StreamHasteController.FirstBurstBytes,
                        (long)Math.Ceiling(burstPace * burstRtt / 4000.0));
                    long available = (long)Math.Ceiling(Math.Max(0.0, lane.Pacer.ActiveBurstCredit));
                    if (desired > available)
                        lane.Pacer.GrantBurst(now, desired - available, Math.Max(20L, (long)Math.Ceiling(burstRtt / 4.0)));
                    pacingRate = EffectivePacingRateLocked(lane);
                }
            }
            if (!decision.BypassCongestionWindow && inflight + PacketOverhead + 1 > lane.Congestion.CongestionWindow) break;
            double tokenDeficit = Math.Max(0, wireReservation - lane.Pacer.Tokens);
            if (paced && tokenDeficit > 0
                && (decision.Class is not (StreamSendClass.Urgent or StreamSendClass.BriefRepair)
                    || tokenDeficit > decision.PacingBorrowAllowanceBytes))
                break;

            PendingRepair pending = default;
            if (repair)
            {
                if (!TryDequeueRepairLocked(decision.Class, out pending)) continue;
            }

            bool briefRepair = repair && (pending.Stripe.Brief || pending.Stripe.Beside);
            bool ride = repair && decision.Class == StreamSendClass.BriefRepair
                && CanRideBriefRepairLocked(lane, pending, now, pn, inflight, wireReservation, paced);

            WireWriter body = new();
            WireWriter? windows = null;
            bool windowsWritten = false;
            bool datagramOnly = false;
            bool packetBeside = false;
            bool packetHasBulkFrame = false;
            bool packetHasFin = false;
            bool promptWindows = WindowsNeedPromptSendLocked;
            if (repair)
            {
                uint ordinal = pending.RepairIndex;
                // The compact tail form has no length field and consumes the rest of the
                // packet, so it is valid only when the repair stands alone. A riding repair
                // uses the length-delimited non-last form before the stream data frame.
                bool compactRepair = !ride && !pending.Stripe.Half && _reads312
                    && pending.Stripe.First <= pn && pn - pending.Stripe.First < (1UL << 24)
                    && pending.Stripe.Span <= ushort.MaxValue && pending.Stripe.K <= 256
                    && ordinal <= ushort.MaxValue
                    && pending.Repair.Coded.Length > 0
                    && pending.Repair.Seed == StreamFec.RepairSeed(unchecked((int)ordinal));
                if (compactRepair)
                {
                    uint back = (uint)(pn - pending.Stripe.First);
                    byte flags = (byte)StreamFrameType.FlagUncut;
                    if (briefRepair) flags |= (byte)StreamFrameType.FlagBrief;
                    body.WriteByte((byte)((byte)StreamFrameType.LastRepair | flags));
                    body.WriteByte((byte)(back >> 16));
                    body.WriteByte((byte)(back >> 8));
                    body.WriteByte((byte)back);
                    body.WriteByte((byte)(pending.Stripe.Span >> 8));
                    body.WriteByte((byte)pending.Stripe.Span);
                    body.WriteByte((byte)(pending.Stripe.K - 1));
                    body.WriteByte((byte)(ordinal >> 8));
                    body.WriteByte((byte)ordinal);
                    body.WriteBytes(pending.Repair.Coded);
                }
                else if (briefRepair)
                {
                    new WholeRepairFrame(pending.Stripe.First, (ulong)pending.Stripe.Span,
                        (ulong)pending.Stripe.K, pending.Repair.Seed, pending.Repair.Coded)
                    {
                        Brief = true,
                    }.EncodeTo(body);
                }
                else if (pending.Stripe.Half)
                {
                    new RepairFrame(pending.Stripe.First, (ulong)pending.Stripe.Span,
                        (ulong)pending.Stripe.K, pending.Repair.Seed, pending.Repair.Coded).EncodeTo(body);
                }
                else
                {
                    body.WriteByte((byte)StreamFrameType.WholeRepair);
                    body.WriteUvarint(pending.Stripe.First);
                    body.WriteUvarint((ulong)pending.Stripe.Span);
                    body.WriteUvarint((ulong)pending.Stripe.K);
                    body.WriteUInt32BigEndian(pending.Repair.Seed);
                    body.WriteUvarint((ulong)pending.Repair.Coded.Length);
                    body.WriteBytes(pending.Repair.Coded);
                }
                if (ride)
                {
                    bool rideHasBulkFrame = false;
                    bool rideBeside = false;
                    while (body.Length < bodyLimit
                        && TryFillNextBulkLocked(body, bodyLimit, ref rideHasBulkFrame, ref rideBeside, ref packetHasFin))
                    {
                    }
                    if (rideHasBulkFrame)
                    {
                        packetHasBulkFrame = true;
                        packetBeside = rideBeside;
                    }
                    else
                    {
                        // Without data to carry it, the repair goes out on its own.
                        ride = false;
                    }
                }
            }
            else
            {
                if (urgent || !lane.HalfRepairs || lane.OpenStripe is { Half: false })
                    bodyLimit -= WholeRepairHeaderReserve;
                int fillLimit = bodyLimit;
                if (urgent && _reads312)
                {
                    // A brief packet carries only datagrams. WINDOWS/control stay due for the
                    // next packet instead of sharing a datagram's repair stripe.
                    datagramOnly = FillDatagramsLocked(body, fillLimit, now) > 0;
                }
                if (!datagramOnly && _windowsDue)
                {
                    WireWriter candidate = new();
                    new WindowsFrame(_options.StreamWindow, _options.ConnectionWindow).EncodeTo(candidate);
                    if (candidate.WrittenSpan.Length <= bodyLimit)
                    {
                        windows = candidate;
                        fillLimit = bodyLimit - candidate.WrittenSpan.Length;
                    }
                }
                for (int attempt = 0; !datagramOnly && attempt < 2; attempt++)
                {
                    if (urgent)
                    {
                        while (_ctrl.Count > 0)
                        {
                            int before = body.Length;
                            _ctrl.Peek().EncodeTo(body);
                            if (body.Length > fillLimit)
                            {
                                body.Truncate(before);
                                break;
                            }
                            _ctrl.Dequeue();
                        }
                        if (!_reads312) FillDatagramsLocked(body, fillLimit, now);
                        bool progress = true;
                        int lastIndex = -1;
                        while (progress && body.Length < fillLimit)
                        {
                            progress = false;
                            int count = _channelList.Count;
                            for (int step = 0; step < count; step++)
                            {
                                int index = (_cursor + step) % count;
                                if (_channelList[index].TryFillPriorityControlLocked(body, fillLimit))
                                {
                                    progress = true;
                                    lastIndex = index;
                                    if (body.Length >= fillLimit) break;
                                }
                            }
                        }
                        if (lastIndex >= 0 && _channelList.Count > 0) _cursor = (lastIndex + 1) % _channelList.Count;
                    }
                    else
                    {
                        while (body.Length < fillLimit
                            && TryFillNextBulkLocked(body, fillLimit, ref packetHasBulkFrame, ref packetBeside, ref packetHasFin))
                        {
                        }
                    }
                    if (body.Length > 0 || windows is null || promptWindows) break;
                    // Nothing fit beside the reserved advertisement: drop the reservation and retry
                    // once so an oversized control frame still makes progress. WINDOWS stays due.
                    windows = null;
                    fillLimit = bodyLimit;
                }
                if (body.Length == 0 && !promptWindows) break;
            }

            SendStripe? stripe = null;
            int memberIndex = 0;
            bool brief = !repair && _reads312 && datagramOnly;
            bool beside = (!repair || ride) && _reads312 && packetHasBulkFrame && packetBeside && !brief;
            bool briefMember = brief || beside;
            if (!repair || ride)
            {
                if (brief || beside)
                {
                    if (lane.OpenBriefStripe is { } fullBrief)
                    {
                        if (fullBrief.Brief != brief || fullBrief.Beside != beside
                            || pn - fullBrief.First >= StripeSpanLimit
                            || fullBrief.Members.Count >= StreamProtocol.StripeMax)
                            CloseOpenBriefStripeLocked(lane);
                    }
                    if (lane.OpenBriefStripe is null)
                    {
                        lane.OpenBriefStripe = new SendStripe
                        {
                            PathId = lane.Id,
                            First = pn,
                            Priority = true,
                            Brief = brief,
                            Beside = beside,
                            OpenedAtMilliseconds = now,
                        };
                        _stripes.Add(lane.OpenBriefStripe);
                    }
                    stripe = lane.OpenBriefStripe;
                }
                else
                {
                    if (lane.OpenStripe is { } full
                        && (pn - full.First >= StripeSpanLimit || full.Members.Count >= NormalStripeTargetLocked(lane) || full.Priority != urgent))
                        CloseOpenStripeLocked(lane);
                    if (lane.OpenStripe is null)
                    {
                        bool soon = !urgent && (demand.PreferQuickestBulk || packetBeside);
                        lane.OpenStripe = new SendStripe
                        {
                            PathId = lane.Id, First = pn, Priority = urgent,
                            Soon = soon, Half = lane.HalfRepairs,
                            OpenedAtMilliseconds = now,
                            DeadlineMilliseconds = soon
                                ? now + Math.Max(1L, (long)Math.Ceiling(lane.Congestion.SmoothedRoundTripMilliseconds / 8.0))
                                : 0,
                        };
                        _stripes.Add(lane.OpenStripe);
                    }
                    stripe = lane.OpenStripe;
                    if (!urgent)
                    {
                        if (!stripe.Soon && (demand.PreferQuickestBulk || packetBeside))
                        {
                            stripe.Soon = true;
                            stripe.DeadlineMilliseconds = now + Math.Max(1L, (long)Math.Ceiling(lane.Congestion.SmoothedRoundTripMilliseconds / 8.0));
                        }
                    }
                }
                memberIndex = stripe.Members.Count;
                ulong memberOffset = pn - stripe.First;
                bool lastFits = _reads312 && memberIndex < 256 && memberOffset <= ushort.MaxValue;
                bool compactLastWritten = false;
                if (lastFits)
                {
                    // LAST consumes the rest of the packet, so any WINDOWS must precede it.
                    WireWriter withWindows = new();
                    withWindows.WriteBytes(body.WrittenSpan);
                    if (windows is not null) withWindows.WriteBytes(windows.WrittenSpan);
                    if (StreamPacket.TryEncodeLastMember(withWindows.WrittenSpan, (byte)memberIndex, (ushort)memberOffset, briefMember, out byte[] compact)
                        && headerLength + compact.Length <= maxPacket)
                    {
                        body = new WireWriter();
                        body.WriteBytes(compact);
                        compactLastWritten = true;
                        if (windows is not null) windowsWritten = true;
                    }
                    else if (windows is not null
                        && StreamPacket.TryEncodeLastMember(body.WrittenSpan, (byte)memberIndex, (ushort)memberOffset, briefMember, out byte[] compactNoWindows)
                        && headerLength + compactNoWindows.Length <= maxPacket)
                    {
                        body = new WireWriter();
                        body.WriteBytes(compactNoWindows);
                        compactLastWritten = true;
                    }
                }
                if (!compactLastWritten)
                {
                    new MemberFrame((ulong)memberIndex, memberOffset) { Brief = briefMember }.EncodeTo(body);
                    if (windows is not null)
                    {
                        int before = body.Length;
                        body.WriteBytes(windows.WrittenSpan);
                        if (body.Length + headerLength <= maxPacket) windowsWritten = true;
                        else body.Truncate(before);
                    }
                }
            }

            WireWriter writer = new();
            writer.WriteUvarint(pn);
            writer.WriteUvarint(below);
            writer.WriteBytes(body.WrittenSpan);
            byte[] bytes = writer.ToArray();
            int wireBytes = bytes.Length + PacketOverhead;
            bool burstMember = !repair || ride;
            if (lane.Haste.BurstActive && !lane.Haste.BurstComplete)
            {
                lane.Haste.OnSent(wireBytes, burstMember, now);
                if (burstMember && stripe is not null) stripe.Burst = true;
            }
            if (paced)
            {
                bool reserved;
                if (decision.Class is StreamSendClass.Urgent or StreamSendClass.BriefRepair
                    && lane.Pacer.Tokens < wireReservation)
                    reserved = lane.Pacer.TryReserveBorrowing(now, pacingRate, wireReservation, decision.PacingBorrowAllowanceBytes);
                else
                    reserved = lane.Pacer.TryReserve(now, pacingRate, wireReservation);
                if (!reserved) throw new InvalidOperationException("send scheduler admitted a packet that pacing rejected");
                if (wireReservation > wireBytes) lane.Pacer.Refund(wireReservation - wireBytes);
            }
            AdaptiveLaneDecision laneRole = LaneDecisionLocked(lane);
            if (!repair && !brief && !beside && decision.Class == StreamSendClass.Bulk
                && packetHasBulkFrame && laneRole.IsTrialActive && !laneRole.TrialIsOnTop)
            {
                // A beside-trial packet substitutes for main traffic. The trial lane has its
                // own share-limited pacer; the main route also pays for the bytes it lent.
                StreamLane? mainLane = MainLaneLocked();
                if (mainLane is not null && !ReferenceEquals(mainLane, lane) && mainLane.Pacer.IsPrimed)
                {
                    double mainRate = EffectivePacingRateLocked(mainLane);
                    if (!mainLane.Pacer.TryReserve(now, mainRate, wireReservation))
                        throw new InvalidOperationException("send scheduler admitted a trial packet that main pacing rejected");
                    if (wireReservation > wireBytes) mainLane.Pacer.Refund(wireReservation - wireBytes);
                }
            }
            lane.Congestion.OnSend(now, pn, wireBytes);
            lane.PacketsSent++;
            lane.WireBytesSent += wireBytes;
            lane.LastSentPacketNumber = pn;
            if (repair)
            {
                pending.Stripe.SentRepairs++;
                if (decision.Class == StreamSendClass.TailRepair && _tailRepairs.Count == 0)
                    _behindTail = true;
            }
            if (!repair || ride)
            {
                if (stripe!.CoverageKnown && stripe.Got == stripe.K && !stripe.MissingKnown)
                {
                    // The open stripe grew after a report fully covered its old members. The
                    // newly added member is not known missing; wait for the next report.
                    stripe.CoverageKnown = false;
                    stripe.Got = 0;
                }
                SentPacket member = new(pn, bytes, now, stripe!, memberIndex, lane.Id, urgent);
                stripe!.Members.Add(member);
                stripe.LastPn = pn;
                _unacked.Add(pn, member);
                // A report can cover an open brief stripe before its next member arrives. When
                // that member is added the stripe is known to be short by at least one.
                if (stripe.CoverageKnown && stripe.Got < stripe.K)
                {
                    stripe.MissingKnown = true;
                }
                _behindTail = false;
            }
            else
            {
                SentPacket repairPacket = new(pn, bytes, now, pending.Stripe, -1, lane.Id, pending.Stripe.Priority);
                _unacked.Add(pn, repairPacket);
            }
            _nextPacketNumber = pn;
            lane.LastSentAtMilliseconds = now;
            if (!repair || ride)
            {
                if (brief)
                {
                    UpdateBriefDeadlineLocked(stripe!, lane, now);
                    if (lane.BriefDueAtMilliseconds <= now) CloseOpenBriefStripeLocked(lane);
                }
                else if (stripe!.Beside)
                {
                    UpdateBesideDeadlineLocked(stripe, lane, now);
                }
                else if (urgent)
                {
                    // Non-datagram urgent stripes close on every member so their repairs and report
                    // can settle without waiting for a bulk stripe to reach its span.
                    CloseOpenStripeLocked(lane);
                }
                else if (!brief && !beside && stripe is not null)
                {
                    bool targetReached = stripe.Members.Count >= NormalStripeTargetLocked(lane);
                    bool soonFlushed = stripe.Soon && !HasUnsentBulkWorkLocked();
                    if (targetReached || soonFlushed || packetHasFin)
                        CloseOpenStripeLocked(lane);
                }
            }
            if (windowsWritten) _windowsDue = false;
            _scheduler.OnSent(path, decision.Class, wireBytes);
            outbox.Add(new OutgoingStreamPacket(lane.Id, bytes, lane.Send));
            if (!repair && !brief && !beside && decision.Class == StreamSendClass.Bulk)
            {
                if (packetHasBulkFrame) _pathPolicy.OnBulkPacketSent(lane.Id, now, wireBytes);
                TryQueueCopiesLocked(lane, bytes, pn, now, outbox);
            }
        }
    }
    internal void Dispatch(List<OutgoingStreamPacket> outbox)
    {
        if (_batchDispatcher is not null)
        {
            StreamPacketBatchItem[] items = new StreamPacketBatchItem[outbox.Count];
            for (int i = 0; i < outbox.Count; i++)
                items[i] = new StreamPacketBatchItem(outbox[i].PathId, outbox[i].Bytes, outbox[i].Filler);
            _batchDispatcher.Dispatch(items);
            return;
        }
        for (int i = 0; i < outbox.Count; i++) outbox[i].Send(outbox[i].Bytes);
    }
}
