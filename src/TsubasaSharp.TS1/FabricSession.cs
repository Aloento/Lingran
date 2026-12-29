using TsubasaSharp.TS1.Coding;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.TS1;

/// <summary>
/// One TS1 Stream Fabric session: packet framing, flow lifecycle, reliable unit streams,
/// unreliable message assemblies, recovery, flow control and timers. All application entry
/// points and OnPacketReceived are expected to be called from one logical thread at a time.
/// </summary>
public sealed partial class FabricSession
{
    private readonly ITs1Carrier _carrier;
    private readonly Ts1SessionOptions _options;
    private readonly ITs1Clock _clock;
    private readonly int _mps;
    private readonly FlowReceiveParameters _defaultReliableRx;
    private readonly FlowReceiveParameters _defaultUnreliableRx;
    private readonly long _createdAtMs;

    private readonly Dictionary<uint, Flow> _flows = new();
    private readonly Dictionary<uint, Tombstone> _tombstones = new();
    private readonly List<uint> _pendingAcceptIds = new();
    private readonly Queue<Ts1Record> _sessionControlQueue = new();
    private readonly List<DecodedPacketEntry> _decodeEntries = new(32);
    private readonly Dictionary<string, long> _counters = new(StringComparer.Ordinal);
    private readonly object _counterLock = new();
    private readonly Dictionary<uint, long> _deficits = new();
    private readonly Dictionary<uint, int> _roundRobinCursor = new();
    private readonly Queue<Ts1FlowClosedInfo> _closedFlowOutcomes = new();
    private const int MaxQueuedClosedFlowOutcomes = 1024;

    private uint _nextPacketSeq;
    private uint _nextAutoFlowId;
    private byte[]? _pendingPacket;
    private List<Ts1Record> _pendingRecords = new();
    private Ts1Record? _terminalRecord;
    private bool _closed;
    private ushort _closeReason;
    private bool _closedByPeer;
    private long _lastSessionActivityMs;
    private long _lastValidRxMs;
    private long _sessionTxBufferedBytes;
    private long _gapInferenceScans;

    internal long GapInferenceScans => Volatile.Read(ref _gapInferenceScans);
    private long _sessionRxBufferedBytes;
    private long _sessionRxRepairBytes;
    private long _sessionRxChargeBytes;
    private long _sessionAssemblyBytes;

    private uint _nextPingId;
    private bool _pingOutstanding;
    private uint _outstandingPingId;
    private long _pingSentAtMs;
    private int _pingRetries;
    private bool _pingQueued;
    private double _srttMs;
    private double _rttvarMs;
    private double _srtoMs;
    private bool _hasRttSample;

    private sealed class Tombstone
    {
        public required uint FlowId;
        public bool EverAccepted;
        public bool IsPeerOwned;
        public byte[]? OpenBody;
        public Ts1Record? ResponseRecord;
        public FlowReportRecord? FinalReportRecord;
        public bool HasFinalFinals;
        public ulong PeerFinalUnits;
        public ulong PeerFinalBytes;
        public bool Normal;
        public long CreatedAtMs;
        public long ExpiresAtMs;
    }

    public FabricSession(ITs1Carrier carrier, Ts1SessionOptions? options = null, ITs1Clock? clock = null)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        _carrier = carrier;
        _options = options ?? new Ts1SessionOptions();
        _clock = clock ?? new StopwatchClock();
        _mps = carrier.Mps;
        if (_mps < Ts1Limits.MinMps)
        {
            throw new ArgumentOutOfRangeException(nameof(carrier), "Carrier MPS must be at least 64 bytes.");
        }

        ValidateOptions(_options);
        _defaultReliableRx = _options.ReliableReceiveParameters ?? ComputeDefaultReliableRx();
        _defaultUnreliableRx = _options.UnreliableReceiveParameters
            ?? new FlowReceiveParameters(0, 0, 0, 0, 64 * 1024, 2000);
        if (FlowParameters.Validate(FlowKind.ReliableBytes, _defaultReliableRx, _mps) != FlowParameterValidation.Ok)
        {
            throw new ArgumentException("Reliable receive parameters are invalid for this MPS.", nameof(options));
        }

        if (FlowParameters.Validate(FlowKind.UnreliableMessages, _defaultUnreliableRx, _mps) != FlowParameterValidation.Ok)
        {
            throw new ArgumentException("Unreliable receive parameters are invalid for this MPS.", nameof(options));
        }

        _nextAutoFlowId = _options.IsInitiator ? 0u : 1u;
        _srtoMs = Math.Clamp(_options.InitialSrtoMs, _options.MinSrtoMs, _options.MaxSrtoMs);
        _lastSessionActivityMs = _clock.NowMs;
        _lastValidRxMs = _lastSessionActivityMs;
        _createdAtMs = _lastSessionActivityMs;
    }

    public bool IsInitiator => _options.IsInitiator;

    public int Mps => _mps;

    public bool IsClosed => _closed;

    public ushort? CloseReason => _closed ? _closeReason : null;

    public bool ClosedByPeer => _closed && _closedByPeer;

    public Ts1SessionOptions Options => _options;

    /// <summary>Flow ids waiting for an application accept/refuse decision, in arrival order.</summary>
    public IReadOnlyList<uint> PendingAcceptFlowIds => _pendingAcceptIds.ToArray();
    internal IReadOnlyList<uint> PendingAcceptFlowIdsView => _pendingAcceptIds;

    /// <summary>Reliable transmit bytes buffered across active flows (unacknowledged/uncredited).</summary>
    public long PendingSendBytes => _sessionTxBufferedBytes;

    /// <summary>Reliable transmit units buffered across active flows (unacknowledged/uncredited).</summary>
    public int PendingSendUnits
    {
        get
        {
            int total = 0;
            foreach (Flow flow in _flows.Values)
            {
                total += flow._txUnits.Count;
            }

            return total;
        }
    }

    /// <summary>True while queued records, reliable TX data, a pending packet or a ping still need carrier allowance.</summary>
    public bool HasOutboundBacklog
    {
        get
        {
            if (_pendingPacket is not null || _pendingRecords.Count != 0 || _sessionControlQueue.Count != 0
                || _terminalRecord is not null || _pingQueued || _pingOutstanding)
            {
                return true;
            }

            foreach (Flow flow in _flows.Values)
            {
                if (flow._controlQueue.Count != 0 || flow._dataQueue.Count != 0 || flow._reportPending || flow._finishDeferred)
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>Non-blocking bounded FIFO of flows that closed since the last dequeue. No payload is retained.</summary>
    public bool TryDequeueClosedFlow(out Ts1FlowClosedInfo closed) => _closedFlowOutcomes.TryDequeue(out closed);

    /// <summary>Number of queued flow-close notices (bounded to 1024).</summary>
    public int QueuedClosedFlowCount => _closedFlowOutcomes.Count;

    public long GetCounter(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        lock (_counterLock)
        {
            return _counters.TryGetValue(name, out long value) ? value : 0;
        }
    }

    internal long GetCounterSum(ReadOnlySpan<string> names)
    {
        long total = 0;
        lock (_counterLock)
        {
            for (int i = 0; i < names.Length; i++)
            {
                if (_counters.TryGetValue(names[i], out long value)) total += value;
            }
        }

        return total;
    }

    public IReadOnlyDictionary<string, long> GetCountersSnapshot()
    {
        lock (_counterLock)
        {
            return new Dictionary<string, long>(_counters, StringComparer.Ordinal);
        }
    }

    public bool TryGetFlow(uint flowId, out Flow? flow)
    {
        if (_flows.TryGetValue(flowId, out Flow? active))
        {
            flow = active;
            return true;
        }

        flow = null;
        return false;
    }

    private static void ValidateOptions(Ts1SessionOptions o)
    {
        if (o.DefaultPriority > Ts1Limits.MaxPriority)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "DefaultPriority must be 0..7.");
        }

        if (o.MaxLiveFlows < 1 || o.MaxPendingAccepts < 0 || o.MaxTombstones < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "Session table limits are out of range.");
        }

        if (o.MaxPendingControlRecords < 1 || o.MaxPendingFlowControlRecords < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "Control queue limits must be positive.");
        }

        if (o.SessionSendBufferBytes < 1 || o.FlowSendBufferBytes < 1 || o.FlowSendBufferUnits < 1
            || o.SessionReceiveBufferBytes < 1 || o.FlowRepairBufferBytes < 1 || o.MaxUnreliableTxQueueBytes < 1
            || o.MaxUnreliableRxQueueBytes < 1 || o.MaxUnreliableAssemblyBytesPerFlow < 1
            || o.MaxUnreliableAssemblyBytesPerSession < 1 || o.MaxUnreliableTxQueueMessages < 1
            || o.MaxUnreliableRxQueueMessages < 1 || o.MaxUnreliableAssembliesPerFlow < 1 || o.MaxUnreliableMessageHistory < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "Buffer and queue limits must be positive.");
        }

        if (o.OpenTimeoutMs < 1 || o.OpenInitialRtoMs < 1 || o.AcceptTimeoutMs < 1 || o.AcceptInitialRtoMs < 1
            || o.FinishTimeoutMs < 1 || o.FinishInitialRtoMs < 1 || o.DrainTimeoutMs < 1
            || o.ReportIntervalMs < 1 || o.TombstoneLifetimeMs < 1
            || o.PingIdleMs < 1 || o.PingTimeoutMs < 1 || o.RetryWindowMs < 1 || o.InitialSrtoMs < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "Timer values must be positive.");
        }

        if (o.MinSrtoMs < 1 || o.MaxSrtoMs < o.MinSrtoMs || o.OpenMaxRetransmits < 0 || o.AcceptMaxRetransmits < 0
            || o.FinishMaxRetransmits < 0 || o.PingMaxRetries < 0 || o.MaxUnitRetransmits < 0 || o.GapThreshold < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "Retransmission policy values are out of range.");
        }

        if (o.ProactiveRepairSymbolsPerBlock < 0 || o.WdrrQuantumBytes < 1 || o.MaxRetransmitQueuedRecords < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "Repair and scheduling values are out of range.");
        }

        if (o.FlowIdleTimeoutMs != 0 && o.FlowIdleTimeoutMs < 120000)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "FlowIdleTimeoutMs is disabled by default; when enabled it must be at least 120000 ms.");
        }

        if (o.SessionIdleTimeoutMs < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(o), "SessionIdleTimeoutMs must be zero (disabled) or positive.");
        }
    }

    private FlowReceiveParameters ComputeDefaultReliableRx()
    {
        int k = _mps >= 300 ? 16 : 1;
        int c = Math.Min(1200, _mps - 28 - 3 * k);
        if (c < Ts1Limits.MinSymbolSize)
        {
            throw new InvalidOperationException("Carrier MPS is too small for the default reliable flow parameters.");
        }

        return new FlowReceiveParameters(
            WindowBytes: Ts1SessionOptions.DefaultReliableWindowBytes,
            WindowUnits: Ts1SessionOptions.DefaultReliableWindowUnits,
            SymbolSize: (ushort)c,
            BlockSymbols: (ushort)k,
            MaxMessageSize: 0,
            MessageTtlMs: 0);
    }

    private FlowReceiveParameters DefaultRx(FlowKind kind) =>
        kind == FlowKind.UnreliableMessages ? _defaultUnreliableRx : _defaultReliableRx;

    internal void Count(string name, long delta = 1)
    {
        if (delta == 0)
        {
            return;
        }

        lock (_counterLock)
        {
            _counters.TryGetValue(name, out long current);
            _counters[name] = current + delta;
        }
    }

    // ---------------------------------------------------------------------
    // Application flow creation
    // ---------------------------------------------------------------------

    public ReliableBytesFlow OpenReliableBytes(byte? priority = null, uint? flowId = null, FlowReceiveParameters? receiveParameters = null)
        => (ReliableBytesFlow)CreateLocalFlow(FlowKind.ReliableBytes, priority ?? _options.DefaultPriority, flowId, receiveParameters);

    public ReliableIpPacketsFlow OpenReliableIpPackets(byte? priority = null, uint? flowId = null, FlowReceiveParameters? receiveParameters = null)
        => (ReliableIpPacketsFlow)CreateLocalFlow(FlowKind.ReliableIpPackets, priority ?? _options.DefaultPriority, flowId, receiveParameters);

    public UnreliableMessageFlow OpenUnreliableMessages(byte? priority = null, uint? flowId = null, FlowReceiveParameters? receiveParameters = null)
        => (UnreliableMessageFlow)CreateLocalFlow(FlowKind.UnreliableMessages, priority ?? _options.DefaultPriority, flowId, receiveParameters);

    private Flow CreateLocalFlow(FlowKind kind, byte priority, uint? flowId, FlowReceiveParameters? receiveParameters)
    {
        long now = _clock.NowMs;
        if (_closed)
        {
            throw new InvalidOperationException("The TS1 session is closed.");
        }

        if (priority > Ts1Limits.MaxPriority)
        {
            throw new ArgumentOutOfRangeException(nameof(priority), "Priority must be 0..7.");
        }

        FlowReceiveParameters localRx = receiveParameters ?? DefaultRx(kind);
        if (FlowParameters.Validate(kind, localRx, _mps) != FlowParameterValidation.Ok)
        {
            throw new ArgumentException("Receive parameters are invalid for this flow kind and MPS.", nameof(receiveParameters));
        }

        if (_flows.Count >= _options.MaxLiveFlows)
        {
            throw new InvalidOperationException("The maximum number of live flows has been reached.");
        }

        uint id;
        if (flowId is { } requested)
        {
            uint ownParity = _options.IsInitiator ? 0u : 1u;
            if ((requested & 1u) != ownParity)
            {
                throw new ArgumentException("Local flow ids must use this endpoint's parity (initiator even, responder odd).", nameof(flowId));
            }

            if (_flows.ContainsKey(requested) || _tombstones.ContainsKey(requested))
            {
                throw new InvalidOperationException("The flow id is still in use or retained by a tombstone.");
            }

            id = requested;
        }
        else
        {
            id = AllocateFlowId();
        }

        Flow flow = kind switch
        {
            FlowKind.ReliableBytes => new ReliableBytesFlow(this, id, isOpener: true, localRx, priority),
            FlowKind.ReliableIpPackets => new ReliableIpPacketsFlow(this, id, isOpener: true, localRx, priority),
            _ => new UnreliableMessageFlow(this, id, isOpener: true, localRx, priority),
        };

        flow._state = FlowPhase.OpenSent;
        flow._priority = priority;
        flow._localRx = localRx;
        flow._lastActivityMs = now;
        flow._lastReportMs = now;
        flow._openRecord = new FlowOpenRecord(id, (byte)kind, priority, localRx);
        flow._openBody = PacketCodec.GetBodyBytes(flow._openRecord);
        QueueFlowControl(flow, flow._openRecord);
        flow._openDeadlineMs = now + _options.OpenTimeoutMs;
        flow._openNextMs = now + _options.OpenInitialRtoMs;
        flow._openTimerActive = true;
        _flows.Add(id, flow);
        Count("flows_opened");
        return flow;
    }

    private uint AllocateFlowId()
    {
        for (int attempt = 0; attempt < 0x7FFFFFFF; attempt++)
        {
            uint candidate = _nextAutoFlowId;
            _nextAutoFlowId = unchecked(_nextAutoFlowId + 2);
            if (_nextAutoFlowId == 0 || _nextAutoFlowId == 1)
            {
                _nextAutoFlowId = _options.IsInitiator ? 0u : 1u;
            }

            if (!_flows.ContainsKey(candidate) && !_tombstones.ContainsKey(candidate))
            {
                return candidate;
            }
        }

        throw new InvalidOperationException("No local flow ids remain.");
    }

    /// <summary>Accepts a pending inbound OPEN and sends FLOW_ACCEPT (T13).</summary>
    public Flow AcceptFlow(uint flowId, FlowReceiveParameters? receiveParameters = null, byte? priorityGranted = null)
    {
        long now = _clock.NowMs;
        if (_closed)
        {
            throw new InvalidOperationException("The TS1 session is closed.");
        }

        if (!_flows.TryGetValue(flowId, out Flow? flow) || flow._isOpener || flow._state != FlowPhase.AcceptPending)
        {
            throw new InvalidOperationException("No pending inbound flow with that id.");
        }

        FlowReceiveParameters localRx = receiveParameters ?? DefaultRx(flow.Kind);
        if (FlowParameters.Validate(flow.Kind, localRx, _mps) != FlowParameterValidation.Ok)
        {
            throw new ArgumentException("Receive parameters are invalid for this flow kind and MPS.", nameof(receiveParameters));
        }

        byte granted = priorityGranted ?? flow._priority;
        if (granted > Ts1Limits.MaxPriority || granted < flow._priority)
        {
            throw new ArgumentException("priority_granted must be in requestedPriority..7.", nameof(priorityGranted));
        }

        _pendingAcceptIds.Remove(flowId);
        flow._localRx = localRx;
        flow._priorityGranted = granted;
        flow._hasPriorityGranted = true;
        flow._everAccepted = true;
        flow._acceptReceived = false;
        flow._peerReady = false;
        flow._peersAcceptAcked = false;
        flow._acceptRecord = new FlowAcceptRecord(flowId, granted, localRx);
        flow._acceptBody = PacketCodec.GetBodyBytes(flow._acceptRecord);
        QueueFlowControl(flow, flow._acceptRecord);
        flow._state = FlowPhase.Established;
        flow._txRightBytes = flow._peerRx.WindowBytes;
        flow._txRightUnits = flow._peerRx.WindowUnits;
        flow._lastActivityMs = now;
        flow._acceptDeadlineMs = now + _options.AcceptTimeoutMs;
        flow._acceptNextMs = now + _options.AcceptInitialRtoMs;
        flow._acceptRetries = 0;
        flow._acceptTimerActive = true;
        Count("flows_accepted");
        return flow;
    }

    /// <summary>Refuses a pending inbound flow with FLOW_REFUSE (T14).</summary>
    public void RefuseFlow(uint flowId, Ts1ErrorCode reason = Ts1ErrorCode.Refused)
    {
        long now = _clock.NowMs;
        if (!_flows.TryGetValue(flowId, out Flow? flow) || flow._isOpener || flow._state != FlowPhase.AcceptPending)
        {
            throw new InvalidOperationException("No pending inbound flow with that id.");
        }

        byte reasonByte = Ts1ErrorCodes.ToRefuseReason(reason);
        var record = new FlowRefuseRecord(flowId, reasonByte);
        flow._refuseRecord = record;
        _pendingAcceptIds.Remove(flowId);
        QueueSessionControl(record);
        Count("flows_refused");
        CloseFlowCore(flow, (ushort)Ts1ErrorCodes.FromRefuseReason(reasonByte), byPeer: false, normal: false, tombstone: true, now);
    }

    private void RefuseInboundWithoutFlow(uint flowId, Ts1ErrorCode code, byte[]? openBody, long now)
    {
        byte reasonByte = Ts1ErrorCodes.ToRefuseReason(code);
        var record = new FlowRefuseRecord(flowId, reasonByte);
        QueueSessionControl(record);
        Count("flows_refused");
    }

    private void AddTombstoneForFlow(Flow flow, long now, bool normal)
    {
        _tombstones.Remove(flow.FlowId);
        if (_options.MaxTombstones == 0)
        {
            return;
        }

        // Prefer evicting non-normal tombstones so NORMAL final-report tombstones survive longest.
        while (_tombstones.Count >= _options.MaxTombstones)
        {
            uint oldestId = 0;
            long oldest = long.MaxValue;
            bool found = false;
            foreach (KeyValuePair<uint, Tombstone> pair in _tombstones)
            {
                if (!pair.Value.Normal && pair.Value.CreatedAtMs < oldest)
                {
                    oldest = pair.Value.CreatedAtMs;
                    oldestId = pair.Key;
                    found = true;
                }
            }

            if (!found)
            {
                foreach (KeyValuePair<uint, Tombstone> pair in _tombstones)
                {
                    if (pair.Value.CreatedAtMs < oldest)
                    {
                        oldest = pair.Value.CreatedAtMs;
                        oldestId = pair.Key;
                    }
                }
            }

            _tombstones.Remove(oldestId);
            Count("tombstone_evictions");
        }

        long lifetime = Math.Max(_options.TombstoneLifetimeMs, 2L * _options.MaxSrtoMs);
        bool peerOwned = !flow._isOpener;
        Ts1Record? response = null;
        if (peerOwned)
        {
            if (flow._resetSentRecord is { } reset)
            {
                response = reset;
            }
            else if (!flow._everAccepted && flow._refuseRecord is { } refuse)
            {
                response = refuse;
            }
            else
            {
                response = new FlowResetRecord(flow.FlowId, (ushort)Ts1ErrorCode.FlowClosed);
            }
        }

        var tomb = new Tombstone
        {
            FlowId = flow.FlowId,
            EverAccepted = flow._everAccepted,
            IsPeerOwned = peerOwned,
            OpenBody = flow._openBody,
            ResponseRecord = response,
            Normal = normal,
            CreatedAtMs = now,
            ExpiresAtMs = now + lifetime,
        };
        if (normal && flow.Kind != FlowKind.UnreliableMessages
            && flow._finReportEmitted && flow._finReportRecord is { } finalReport)
        {
            tomb.FinalReportRecord = finalReport;
            tomb.HasFinalFinals = true;
            tomb.PeerFinalUnits = flow._peerFinalUnits;
            tomb.PeerFinalBytes = flow._peerFinalBytes;
        }

        _tombstones[flow.FlowId] = tomb;
    }

    // ---------------------------------------------------------------------
    // Carriers / session lifecycle
    // ---------------------------------------------------------------------

    /// <summary>Handles carrier loss: all live flows close with CARRIER_LOST and no terminal TS1 record is sent.</summary>
    public void OnCarrierClosed(Ts1ErrorCode reason = Ts1ErrorCode.CarrierLost)
    {
        if (_closed)
        {
            return;
        }

        Count("carrier_closed");
        ShutdownSession((ushort)reason, terminal: null, byPeer: false);
    }

    /// <summary>Application-initiated close: best-effort SESSION_CLOSE then no further TS1 traffic (spec §11.3).</summary>
    public void Close(Ts1ErrorCode reason = Ts1ErrorCode.NoError)
    {
        if (_closed)
        {
            return;
        }

        if (_terminalRecord is not null)
        {
            return;
        }

        Count("local_close");
        ushort flowCode = reason == Ts1ErrorCode.NoError ? (ushort)Ts1ErrorCode.SessionClosed : (ushort)reason;
        ShutdownSession(flowCode, new SessionCloseRecord((ushort)reason), byPeer: false, sessionReason: (ushort)reason);
    }

    private void HandleRemoteSessionClose(ushort reason)
    {
        Count("session_close_received");
        ShutdownSession((ushort)Ts1ErrorCode.SessionClosed, terminal: null, byPeer: true, sessionReason: reason);
    }

    private void HandleRemoteSessionError(ushort code)
    {
        Count("session_error_received");
        ShutdownSession(code, terminal: null, byPeer: true);
    }

    internal void FailSession(Ts1ErrorCode code)
    {
        if (_closed)
        {
            return;
        }

        Count("session_errors");
        Count("session_error_" + code.ToString());
        ShutdownSession((ushort)code, new ErrorRecord((ushort)code), byPeer: false);
    }

    private void ShutdownSession(ushort flowCode, Ts1Record? terminal, bool byPeer, ushort? sessionReason = null)
    {
        if (_closed)
        {
            return;
        }

        _closed = true;
        _closeReason = sessionReason ?? flowCode;
        _closedByPeer = byPeer;
        foreach (Flow flow in _flows.Values.ToArray())
        {
            CloseFlowCore(flow, flowCode, byPeer: false, normal: false, tombstone: false, _clock.NowMs);
        }

        _flows.Clear();
        _pendingAcceptIds.Clear();
        _sessionControlQueue.Clear();
        _pendingPacket = null;
        _pendingRecords.Clear();
        _terminalRecord = terminal;
        Count("flows_session_closed", 0);
        Count("session_closed");
    }

    private bool IsPeerFlowId(uint flowId) => ((flowId & 1u) == 0) != _options.IsInitiator;

    private void InvalidatePendingPacket()
    {
        _pendingPacket = null;
        if (_pendingRecords.Count == 0)
        {
            return;
        }

        if (_closed)
        {
            _pendingRecords.Clear();
            return;
        }

        List<Ts1Record> pending = _pendingRecords;
        _pendingRecords = new List<Ts1Record>();
        var sessionRecords = new List<Ts1Record>();
        var flowControl = new Dictionary<uint, List<Ts1Record>>();
        var flowData = new Dictionary<uint, List<Ts1Record>>();

        static void AddTo(Dictionary<uint, List<Ts1Record>> map, uint flowId, Ts1Record record)
        {
            if (!map.TryGetValue(flowId, out List<Ts1Record>? list))
            {
                list = new List<Ts1Record>();
                map.Add(flowId, list);
            }

            list.Add(record);
        }

        // The records were already dequeued when the packet was built. If any flow closes
        // while the packet waits for carrier allowance, put every still-relevant record
        // back at the front of its queue instead of silently losing unrelated work.
        foreach (Ts1Record record in pending)
        {
            switch (record)
            {
                case FlowOpenRecord open:
                    if (_flows.ContainsKey(open.FlowId))
                    {
                        AddTo(flowControl, open.FlowId, open);
                    }

                    break;
                case FlowAcceptRecord accept:
                    if (_flows.ContainsKey(accept.FlowId))
                    {
                        AddTo(flowControl, accept.FlowId, accept);
                    }

                    break;
                case FlowReportRecord flowReport:
                    if (_flows.ContainsKey(flowReport.FlowId))
                    {
                        AddTo(flowControl, flowReport.FlowId, flowReport);
                    }

                    break;
                case FlowFinishRecord finish:
                    if (_flows.ContainsKey(finish.FlowId))
                    {
                        AddTo(flowControl, finish.FlowId, finish);
                    }

                    break;
                case DataReliableRecord data:
                    if (_flows.TryGetValue(data.FlowId, out Flow? dataFlow))
                    {
                        if (dataFlow._txUnits.TryGetValue(data.UnitSeq, out SendUnit? unit) && !unit.Acked)
                        {
                            if (unit.Sent)
                            {
                                unit.RetransmitQueued = true;
                            }

                            AddTo(flowData, data.FlowId, data);
                        }
                    }

                    break;
                case RepairReliableRecord repair:
                    if (_flows.ContainsKey(repair.FlowId))
                    {
                        AddTo(flowData, repair.FlowId, repair);
                    }

                    break;
                case DataMessageRecord message:
                    if (_flows.ContainsKey(message.FlowId))
                    {
                        AddTo(flowData, message.FlowId, message);
                    }

                    break;
                default:
                    sessionRecords.Add(record);
                    break;
            }
        }

        if (sessionRecords.Count > 0)
        {
            Ts1Record[] rest = _sessionControlQueue.ToArray();
            _sessionControlQueue.Clear();
            foreach (Ts1Record record in sessionRecords)
            {
                _sessionControlQueue.Enqueue(record);
            }

            foreach (Ts1Record record in rest)
            {
                _sessionControlQueue.Enqueue(record);
            }
        }

        foreach (KeyValuePair<uint, List<Ts1Record>> pair in flowControl)
        {
            if (!_flows.TryGetValue(pair.Key, out Flow? controlFlow))
            {
                continue;
            }

            Ts1Record[] rest = controlFlow._controlQueue.ToArray();
            controlFlow._controlQueue.Clear();
            foreach (Ts1Record record in pair.Value)
            {
                controlFlow._controlQueue.Enqueue(record);
            }

            foreach (Ts1Record record in rest)
            {
                controlFlow._controlQueue.Enqueue(record);
            }
        }

        foreach (KeyValuePair<uint, List<Ts1Record>> pair in flowData)
        {
            if (!_flows.TryGetValue(pair.Key, out Flow? dataFlow))
            {
                continue;
            }

            Ts1Record[] rest = dataFlow._dataQueue.ToArray();
            dataFlow._dataQueue.Clear();
            foreach (Ts1Record record in pair.Value)
            {
                dataFlow._dataQueue.Enqueue(record);
            }

            foreach (Ts1Record record in rest)
            {
                dataFlow._dataQueue.Enqueue(record);
            }
        }
    }

    /// <summary>Closes one flow, releasing all of its buffers and queues.</summary>
    internal void CloseFlowCore(Flow flow, ushort code, bool byPeer, bool normal, bool tombstone, long now)
    {
        if (flow._state == FlowPhase.Closed)
        {
            return;
        }

        bool wasPending = flow._state == FlowPhase.AcceptPending;
        flow._state = FlowPhase.Closed;
        flow._closeReason = code;
        flow._closedByPeer = byPeer;
        flow._closedNormally = normal;
        flow._openTimerActive = false;
        flow._acceptTimerActive = false;
        flow._finishTimerActive = false;
        flow._reportPending = false;

        _sessionTxBufferedBytes -= flow._txBufferedBytes;
        flow._txBufferedBytes = 0;
        _sessionRxBufferedBytes -= flow._rxBufferedBytes;
        flow._rxBufferedBytes = 0;
        _sessionRxChargeBytes -= flow._rxChargeBytes;
        if (_sessionRxChargeBytes < 0)
        {
            _sessionRxChargeBytes = 0;
        }

        flow._rxChargeBytes = 0;
        flow._rxRepairChargeBytes = 0;
        flow._rxRepairChargeByBlock.Clear();
        _sessionAssemblyBytes -= flow._assemblyBytes;
        flow._assemblyBytes = 0;
        _sessionRxRepairBytes -= flow._rxRepairBytes;
        if (_sessionRxRepairBytes < 0)
        {
            _sessionRxRepairBytes = 0;
        }

        flow._rxRepairBytes = 0;
        flow._rxRepairBytesByBlock.Clear();
        flow._txUnits.Clear();
        flow._txCovered.Clear();
        flow._rxReorder.Clear();
        flow._rxDecoders.Clear();
        flow._rxKnownLens.Clear();
        flow._rxWindowExtraBytes = 0;
        flow._rxWindowHighExclusive = flow._rxCreditUnit;
        flow._controlQueue.Clear();
        flow._dataQueue.Clear();
        flow._assemblies.Clear();
        if (!normal)
        {
            flow._receivedMessages.Clear();
            flow._receivedMessageBytes = 0;
        }

        flow._completedMessageIds.Clear();
        flow._deadMessageIds.Clear();
        flow._unreliableTxQueuedMessages = 0;
        flow._unreliableTxQueuedBytes = 0;
        flow._finishDeferred = false;
        _deficits.Remove(flow.FlowId);
        _roundRobinCursor.Remove(flow.FlowId);

        if (_flows.TryGetValue(flow.FlowId, out Flow? active) && ReferenceEquals(active, flow))
        {
            _flows.Remove(flow.FlowId);
        }

        if (wasPending)
        {
            _pendingAcceptIds.Remove(flow.FlowId);
        }

        InvalidatePendingPacket();
        if (tombstone)
        {
            AddTombstoneForFlow(flow, now, normal);
        }

        if (_closedFlowOutcomes.Count >= MaxQueuedClosedFlowOutcomes)
        {
            _closedFlowOutcomes.Dequeue();
            Count("closed_outcome_evictions");
        }

        _closedFlowOutcomes.Enqueue(new Ts1FlowClosedInfo(
            flow.FlowId, flow.Kind, flow._closedNormally, flow._closedByPeer, code, flow._everAccepted));
    }

    internal void LocalResetFlow(Flow flow, ushort reason)
    {
        if (flow._state == FlowPhase.Closed)
        {
            return;
        }

        if (!ReferenceEquals(flow._session, this))
        {
            throw new ArgumentException("The flow belongs to another session.", nameof(flow));
        }

        Count("flows_reset_local");
        ResetFlow(flow, reason, byPeer: false, sendReset: true);
    }

    private void ResetFlow(Flow flow, ushort code, bool byPeer, bool sendReset)
    {
        if (flow._state == FlowPhase.Closed)
        {
            return;
        }

        long now = _clock.NowMs;
        if (sendReset && !_closed)
        {
            var reset = new FlowResetRecord(flow.FlowId, code);
            flow._resetSentRecord = reset;
            if (QueueSessionControl(reset))
            {
                Count("flows_reset_sent");
                Count("flow_resets_sent");
            }
        }

        CloseFlowCore(flow, code, byPeer, normal: false, tombstone: true, now);
    }

    internal void LocalFinish(Flow flow)
    {
        if (flow._state != FlowPhase.Established)
        {
            throw new InvalidOperationException("Only an established flow can be finished.");
        }

        if (flow._localFinSent)
        {
            return;
        }

        long now = _clock.NowMs;
        flow._localFinSent = true;
        if (flow.Kind == FlowKind.UnreliableMessages)
        {
            flow._finalUnits = (ulong)flow._unreliableFinishMessages;
            flow._finalBytes = (ulong)flow._unreliableFinishBytes;
            flow._unreliableFinishCounted = true;
        }
        else
        {
            flow._finalUnits = flow._nextUnitSeq;
            flow._finalBytes = flow._txAllocatedBytes;
            if (_options.ProactiveRepairSymbolsPerBlock > 0)
            {
                GenerateTailRepairs(flow);
            }
        }

        flow._finishRecord = new FlowFinishRecord(flow.FlowId, flow._finalUnits, flow._finalBytes);
        flow._lastActivityMs = now;
        if (flow._peerFinReceived && flow._bothFinAtMs < 0)
        {
            flow._bothFinAtMs = now;
        }

        Count("flows_finish_requested");
        // A data record already removed from the queue and placed in a packet awaiting allowance
        // has not been handed to the carrier yet. FLOW_FINISH must stay behind that record even if
        // the packet is invalidated and its data is returned to the queue before it is sent.
        if (flow._dataQueue.Count == 0 && !HasPendingDataForFlow(flow.FlowId))
        {
            QueueFlowControl(flow, flow._finishRecord);
            if (flow.Kind == FlowKind.UnreliableMessages)
            {
                TryCloseUnreliable(flow, now);
            }
        }
        else
        {
            flow._finishDeferred = true;
        }
    }

    private bool HasPendingDataForFlow(uint flowId)
    {
        foreach (Ts1Record pending in _pendingRecords)
        {
            switch (pending)
            {
                case DataReliableRecord data when data.FlowId == flowId:
                case RepairReliableRecord repair when repair.FlowId == flowId:
                case DataMessageRecord message when message.FlowId == flowId:
                    return true;
            }
        }

        return false;
    }

    private bool PromoteFinish(Flow flow, long now)
    {
        if (!flow._finishDeferred || flow._state == FlowPhase.Closed)
        {
            return false;
        }

        if (flow._dataQueue.Count != 0 || HasPendingDataForFlow(flow.FlowId))
        {
            return false;
        }

        flow._finishDeferred = false;
        bool queued = false;
        if (flow._finishRecord is { } finish)
        {
            queued = QueueFlowControl(flow, finish);
        }

        if (flow.Kind == FlowKind.UnreliableMessages)
        {
            TryCloseUnreliable(flow, now);
        }
        // The finish retransmission timer starts only when the first FLOW_FINISH is handed to the carrier.
        return queued;
    }

    private bool PromoteDeferredFinishes(long now)
    {
        bool promoted = false;
        foreach (uint id in SortedFlowIds())
        {
            if (!_flows.TryGetValue(id, out Flow? flow) || !flow._finishDeferred)
            {
                continue;
            }

            promoted |= PromoteFinish(flow, now);
        }

        return promoted;
    }

    private void StartFinishTimer(Flow flow, long now)
    {
        flow._finishDeadlineMs = now + _options.FinishTimeoutMs;
        flow._finishNextMs = now + _options.FinishInitialRtoMs;
        flow._finishRetries = 0;
        flow._finishTimerActive = true;
    }

    private void StopFinishTimer(Flow flow) => flow._finishTimerActive = false;

    // ---------------------------------------------------------------------
    // Inbound packet dispatch (spec §11, §14)
    // ---------------------------------------------------------------------

    /// <summary>
    /// Feeds one carrier datagram into the session. Session-level decode failures are handled
    /// atomically; per-record flow errors reset only the attributable flow.
    /// </summary>
    public void OnPacketReceived(ReadOnlySpan<byte> datagram)
    {
        long now = _clock.NowMs;
        if (_closed)
        {
            Count("rx_after_close_dropped");
            return;
        }

        DecodedPacket decoded;
        try
        {
            decoded = PacketCodec.Decode(datagram, _mps, _decodeEntries);
        }
        catch (Exception)
        {
            Count("malformed_packets");
            FailSession(Ts1ErrorCode.ProtocolError);
            return;
        }

        switch (decoded.Status)
        {
            case PacketDecodeStatus.ShortDatagram:
                Count("short_packets");
                return;
            case PacketDecodeStatus.UnsupportedVersion:
                Count("version_rejects");
                FailSession(Ts1ErrorCode.UnsupportedVersion);
                return;
            case PacketDecodeStatus.TooLarge:
                Count("oversize_packets");
                FailSession(Ts1ErrorCode.ProtocolError);
                return;
            case PacketDecodeStatus.Malformed:
                Count("malformed_packets");
                FailSession(Ts1ErrorCode.ProtocolError);
                return;
            case PacketDecodeStatus.TooManyRecords:
                Count("too_many_records");
                FailSession(Ts1ErrorCode.TooManyRecords);
                return;
        }

        _lastSessionActivityMs = now;
        _lastValidRxMs = now;
        Count("rx_packets");
        Count("rx_bytes", datagram.Length);

        IReadOnlyList<DecodedPacketEntry> entries = decoded.Entries;
        for (int i = 0; i < entries.Count; i++)
        {
            if (_closed)
            {
                return;
            }

            DecodedPacketEntry entry = entries[i];
            if (entry.Error is { } error)
            {
                HandleRecordDecodeError(error, now);
                continue;
            }

            Ts1Record record = entry.Record!;
            try
            {
                DispatchRecord(record, now);
            }
            catch (Ts1ProtocolException ex)
            {
                if (ex.Scope == Ts1ErrorScope.Session)
                {
                    FailSession(ex.Code);
                }
                else
                {
                    uint? flowId = FlowIdOf(record);
                    if (flowId is { } id && _flows.TryGetValue(id, out Flow? flow))
                    {
                        Count("flow_record_errors");
                        ResetFlow(flow, (ushort)ex.Code, byPeer: false, sendReset: true);
                    }
                    else
                    {
                        Count("unknown_flow_records_ignored");
                    }
                }
            }
        }

        if (!_closed && _pingOutstanding)
        {
            // Any valid TS1 packet proves liveness; a matching PONG already sampled RTT.
            _pingOutstanding = false;
            _pingRetries = 0;
        }

        if (!_closed)
        {
            // A queued PING has not been sent yet and must not arm a timeout after liveness
            // was just proven by another valid packet. Drop the record itself too; merely
            // clearing the flag would still transmit it and arm a fresh probe.
            if (_pingQueued)
            {
                CancelQueuedPing();
            }

            _pingRetries = 0;
        }
    }

    private static uint? FlowIdOf(Ts1Record record) => record switch
    {
        FlowOpenRecord r => r.FlowId,
        FlowAcceptRecord r => r.FlowId,
        FlowRefuseRecord r => r.FlowId,
        FlowFinishRecord r => r.FlowId,
        FlowResetRecord r => r.FlowId,
        FlowReportRecord r => r.FlowId,
        DataReliableRecord r => r.FlowId,
        RepairReliableRecord r => r.FlowId,
        DataMessageRecord r => r.FlowId,
        _ => null,
    };

    private void HandleRecordDecodeError(Ts1RecordError error, long now)
    {
        Count("record_decode_errors");
        if (error.RecordType == RecordType.FlowOpen)
        {
            if (!IsPeerFlowId(error.FlowId))
            {
                Count("wrong_flow_parity");
                FailSession(Ts1ErrorCode.ProtocolError);
                return;
            }

            if (_flows.TryGetValue(error.FlowId, out Flow? existingOpen))
            {
                // T12/T22: malformed duplicate OPEN for an existing flow is FRAME_ERROR.
                ResetFlow(existingOpen, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
                return;
            }

            if (_tombstones.ContainsKey(error.FlowId))
            {
                Count("closed_flow_records_ignored");
                return;
            }

            // T10: unknown peer-owned flow, invalid OPEN params: stateless REFUSE.
            Ts1ErrorCode refuse = error.Code == Ts1ErrorCode.NotSupported ? Ts1ErrorCode.NotSupported : Ts1ErrorCode.ParameterError;
            RefuseInboundWithoutFlow(error.FlowId, refuse, null, now);
            return;
        }

        if (!_flows.TryGetValue(error.FlowId, out Flow? flow))
        {
            Count("unknown_flow_records_ignored");
            return;
        }

        if (flow._state == FlowPhase.AcceptPending)
        {
            // T16: state gate before body validation.
            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            return;
        }

        if (flow._state == FlowPhase.OpenSent)
        {
            if (error.RecordType == RecordType.FlowReport)
            {
                Count("reports_ignored_open_sent");
                return;
            }

            if (error.RecordType == RecordType.FlowAccept)
            {
                // T2b: any malformed/invalid ACCEPT while OPEN_SENT is a parameter error.
                ResetFlow(flow, (ushort)Ts1ErrorCode.ParameterError, byPeer: false, sendReset: true);
                return;
            }

            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            return;
        }

        if (error.RecordType == RecordType.DataMessage && flow.Kind == FlowKind.UnreliableMessages)
        {
            // Invalid geometry is reset with FRAME_ERROR; the counter name from the unreliable
            // fragment rules is retained even though the flow is discarded.
            Count("unreliable_bad_fragments");
        }

        // State gates precede type and body validation (§14.2a). The two established
        // state violations below would otherwise be misclassified by their body decoder.
        if (error.RecordType == RecordType.FlowRefuse
            || (error.RecordType == RecordType.FlowAccept && !flow._isOpener))
        {
            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            return;
        }

        // Established type gates precede semantic body validation.
        if ((flow.Kind == FlowKind.UnreliableMessages
                && error.RecordType is RecordType.FlowReport or RecordType.DataReliable or RecordType.RepairReliable)
            || (flow.Kind != FlowKind.UnreliableMessages && error.RecordType == RecordType.DataMessage))
        {
            Count("flow_record_type_mismatch");
            ResetFlow(flow, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
            return;
        }

        Count("flow_record_errors");
        ResetFlow(flow, (ushort)error.Code, byPeer: false, sendReset: true);
    }

    private void DispatchRecord(Ts1Record record, long now)
    {
        switch (record)
        {
            case PaddingRecord:
                return;
            case FlowOpenRecord open:
                HandleOpenRecord(open, now);
                return;
            case FlowAcceptRecord accept:
                HandleAcceptRecord(accept, now);
                return;
            case FlowRefuseRecord refuse:
                HandleRefuseRecord(refuse, now);
                return;
            case FlowFinishRecord finish:
                HandleFinishRecord(finish, now);
                return;
            case FlowResetRecord reset:
                HandleResetRecord(reset, now);
                return;
            case FlowReportRecord report:
                HandleReportRecord(report, now);
                return;
            case DataReliableRecord data:
                HandleDataReliableRecord(data, now);
                return;
            case RepairReliableRecord repair:
                HandleRepairRecord(repair, now);
                return;
            case DataMessageRecord message:
                HandleDataMessageRecord(message, now);
                return;
            case SessionCloseRecord close:
                HandleRemoteSessionClose(close.Reason);
                return;
            case PingRecord ping:
                if (!_closed)
                {
                    QueueSessionControl(new PongRecord(ping.PingId));
                    Count("ping_received");
                }

                return;
            case PongRecord pong:
                HandlePong(pong, now);
                return;
            case ErrorRecord error:
                HandleRemoteSessionError(error.Code);
                return;
        }
    }

    private void HandlePong(PongRecord pong, long now)
    {
        Count("pong_received");
        if (_pingOutstanding && pong.PingId == _outstandingPingId)
        {
            long sample = Math.Max(0, now - _pingSentAtMs);
            UpdateRtt(sample);
            _pingOutstanding = false;
            _pingRetries = 0;
        }
    }

    // ---------------------------------------------------------------------
    // Lifecycle record handlers
    // ---------------------------------------------------------------------

    private void HandleOpenRecord(FlowOpenRecord record, long now)
    {
        byte[] body = PacketCodec.GetBodyBytes(record);
        uint id = record.FlowId;
        if (!IsPeerFlowId(id))
        {
            Count("wrong_flow_parity");
            FailSession(Ts1ErrorCode.ProtocolError);
            return;
        }

        if (_flows.TryGetValue(id, out Flow? existing))
        {
            if (existing._isOpener)
            {
                FailSession(Ts1ErrorCode.ProtocolError);
                return;
            }

            bool same = existing._openBody is not null && body.AsSpan().SequenceEqual(existing._openBody);
            if (!same)
            {
                ResetFlow(existing, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
                return;
            }

            if (existing._state == FlowPhase.AcceptPending)
            {
                Count("duplicate_opens_ignored");
            }
            else if (existing._state == FlowPhase.Established && existing._acceptRecord is { } accept)
            {
                if (!existing._controlQueue.Any(r => r is FlowAcceptRecord))
                {
                    QueueFlowControl(existing, accept);
                }
                Count("duplicate_opens_ignored");
            }

            return;
        }

        if (_tombstones.TryGetValue(id, out Tombstone? tomb))
        {
            bool same = tomb.OpenBody is not null && body.AsSpan().SequenceEqual(tomb.OpenBody);
            if (same && tomb.ResponseRecord is { } response)
            {
                // T33: resend the stored response bytes once for a repeated OPEN of a closed peer-owned flow.
                if (QueueSessionControl(response))
                {
                    Count("tombstone_responses_resent");
                }
            }
            else
            {
                Count("closed_flow_records_ignored");
            }

            return;
        }

        FlowParameterValidation validation;
        if (record.Priority > Ts1Limits.MaxPriority)
        {
            validation = FlowParameterValidation.Invalid;
        }
        else
        {
            validation = FlowParameters.ValidateOpen(record, _mps);
        }

        if (validation == FlowParameterValidation.UnsupportedFlowType)
        {
            RefuseInboundWithoutFlow(id, Ts1ErrorCode.NotSupported, body, now);
            return;
        }

        if (validation == FlowParameterValidation.Invalid)
        {
            RefuseInboundWithoutFlow(id, Ts1ErrorCode.ParameterError, body, now);
            return;
        }

        if (_pendingAcceptIds.Count >= _options.MaxPendingAccepts)
        {
            RefuseInboundWithoutFlow(id, Ts1ErrorCode.Busy, body, now);
            return;
        }

        if (_flows.Count >= _options.MaxLiveFlows)
        {
            RefuseInboundWithoutFlow(id, Ts1ErrorCode.Busy, body, now);
            return;
        }

        FlowKind kind = record.Kind!.Value;
        Flow flow = kind switch
        {
            FlowKind.ReliableBytes => new ReliableBytesFlow(this, id, isOpener: false, DefaultRx(kind), record.Priority),
            FlowKind.ReliableIpPackets => new ReliableIpPacketsFlow(this, id, isOpener: false, DefaultRx(kind), record.Priority),
            _ => new UnreliableMessageFlow(this, id, isOpener: false, DefaultRx(kind), record.Priority),
        };

        flow._state = FlowPhase.AcceptPending;
        flow._priority = record.Priority;
        flow._openBody = body;
        flow._openRecord = record;
        flow._peerRx = record.Rx;
        flow._hasPeerRx = true;
        flow._lastActivityMs = now;
        flow._lastReportMs = now;
        flow._acceptDeadlineMs = now + _options.AcceptTimeoutMs;
        flow._acceptTimerActive = true;
        flow._acceptNextMs = long.MaxValue;
        _flows.Add(id, flow);
        _pendingAcceptIds.Add(id);
        Count("flows_open_received");
    }

    private void HandleAcceptRecord(FlowAcceptRecord record, long now)
    {
        if (!_flows.TryGetValue(record.FlowId, out Flow? flow))
        {
            Count("unknown_flow_records_ignored");
            return;
        }

        if (!flow._isOpener)
        {
            if (flow._state is FlowPhase.AcceptPending or FlowPhase.Established)
            {
                ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            }
            else
            {
                Count("closed_flow_records_ignored");
            }

            return;
        }

        if (flow._state == FlowPhase.OpenSent)
        {
            if (FlowParameters.ValidateAccept(record, flow.Kind, flow._priority, _mps) != FlowParameterValidation.Ok)
            {
                ResetFlow(flow, (ushort)Ts1ErrorCode.ParameterError, byPeer: false, sendReset: true);
                return;
            }

            flow._peerRx = record.Rx;
            flow._hasPeerRx = true;
            flow._priorityGranted = record.PriorityGranted;
            flow._hasPriorityGranted = true;
            flow._txRightBytes = record.Rx.WindowBytes;
            flow._txRightUnits = record.Rx.WindowUnits;
            flow._state = FlowPhase.Established;
            flow._acceptReceived = true;
            flow._acceptBody = PacketCodec.GetBodyBytes(record);
            flow._acceptRecord = null;
            flow._openTimerActive = false;
            flow._lastActivityMs = now;
            flow._lastReportMs = long.MinValue / 2;
            if (flow.Kind == FlowKind.UnreliableMessages)
            {
                // Spec §5.6: unreliable handshake report, accepted only as this exact body.
                var handshake = new FlowReportRecord(
                    flow.FlowId,
                    0,
                    FlowReportRecord.AcceptReceivedFlag,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    Array.Empty<UnitRange>());
                flow._nextReportSeq = 1;
                QueueFlowControl(flow, handshake);
            }
            else
            {
                RequestReport(flow);
            }

            Count("flows_accepted");
            Count("flows_established");
            return;
        }

        if (flow._state == FlowPhase.Established)
        {
            byte[] body = PacketCodec.GetBodyBytes(record);
            if (flow._acceptBody is not null && body.AsSpan().SequenceEqual(flow._acceptBody))
            {
                Count("duplicate_accepts_ignored");
            }
            else
            {
                ResetFlow(flow, (ushort)Ts1ErrorCode.FrameError, byPeer: false, sendReset: true);
            }
        }
    }

    private void HandleRefuseRecord(FlowRefuseRecord record, long now)
    {
        if (!_flows.TryGetValue(record.FlowId, out Flow? flow))
        {
            Count("unknown_flow_records_ignored");
            return;
        }

        if (flow._isOpener && flow._state == FlowPhase.OpenSent)
        {
            flow._refuseRecord = new FlowRefuseRecord(record.FlowId, record.Reason);
            Count("flows_refused");
            CloseFlowCore(flow, (ushort)Ts1ErrorCodes.FromRefuseReason(record.Reason), byPeer: true, normal: false, tombstone: true, now);
        }
        else
        {
            // T16 and the state matrix: REFUSE is only legal in opener OPEN_SENT.
            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
        }
    }

    private void HandleResetRecord(FlowResetRecord record, long now)
    {
        if (!_flows.TryGetValue(record.FlowId, out Flow? flow))
        {
            Count("unknown_flow_records_ignored");
            return;
        }

        Count("flows_reset_remote");
        CloseFlowCore(flow, record.Reason, byPeer: true, normal: false, tombstone: true, now);
    }

    private void HandleFinishRecord(FlowFinishRecord record, long now)
    {
        if (!_flows.TryGetValue(record.FlowId, out Flow? flow))
        {
            if (_tombstones.TryGetValue(record.FlowId, out Tombstone? tomb)
                && tomb.Normal && tomb.FinalReportRecord is { } finalReport && tomb.HasFinalFinals
                && tomb.PeerFinalUnits == record.FinalUnits && tomb.PeerFinalBytes == record.FinalBytes)
            {
                // T36: the peer did not receive our final FIN_RECEIVED report; resend the exact stored report.
                if (QueueSessionControl(finalReport))
                {
                    Count("finish_dup_on_closed");
                    Count("final_report_resends");
                }
            }
            else
            {
                Count("unknown_flow_records_ignored");
            }

            return;
        }

        if (flow._state is FlowPhase.OpenSent or FlowPhase.AcceptPending)
        {
            ResetFlow(flow, (ushort)Ts1ErrorCode.StreamStateError, byPeer: false, sendReset: true);
            return;
        }

        if (flow._state != FlowPhase.Established)
        {
            return;
        }

        if (flow.Kind == FlowKind.UnreliableMessages)
        {
            bool firstUnreliable = !flow._peerFinReceived;
            flow._peerFinReceived = true;
            flow._peerFinalUnits = record.FinalUnits;
            flow._peerFinalBytes = record.FinalBytes;
            flow._lastActivityMs = now;
            if (!flow._isOpener)
            {
                flow._peerReady = true;
            }

            if (flow._localFinSent && flow._bothFinAtMs < 0)
            {
                flow._bothFinAtMs = now;
            }

            if (firstUnreliable)
            {
                Count("flows_peer_finished");
            }

            TryCloseUnreliable(flow, now);
            return;
        }

        ValidateReliableFinish(flow, record);
        RepairBlockDecoder[] decoders = flow._rxDecoders.Values.ToArray();
        long confirmCharge = 0;
        long confirmInsertion = 0;
        foreach (RepairBlockDecoder decoder in decoders)
        {
            confirmCharge += decoder.ProjectConfirmFinalAccounting(record.FinalUnits);
            confirmInsertion += decoder.ProjectConfirmFinalInsertion(record.FinalUnits, ReorderUnitMetadataCharge);
        }
        if (confirmCharge + confirmInsertion > 0
            && (FlowRepairBudgetExceeded(flow, confirmCharge)
                || SessionReceiveBudgetExceeded(confirmCharge + confirmInsertion)))
        {
            ThrowFlowError(flow, Ts1ErrorCode.Limit, "Session receive buffer limit reached.");
        }
        var finalDecoded = new List<(ulong Seq, byte[] Data)>();
        foreach (RepairBlockDecoder decoder in decoders)
        {
            long beforeConfirm = decoder.AccountingCharge;
            if (decoder.ConfirmFinal(record.FinalUnits))
            {
                Count("repairs_bad_tail_k");
            }
            long decodedCharge = Math.Max(0, decoder.AccountingCharge - beforeConfirm);
            if (decodedCharge > 0)
            {
                ChargeRepairMetadata(flow, decoder.BlockStartSeq, decodedCharge);
            }

            foreach (DecodedSourceUnit decoded in decoder.DrainDecoded())
            {
                finalDecoded.Add((decoder.BlockStartSeq + (ulong)decoded.Index, decoded.Data));
            }
        }

        bool first = !flow._peerFinReceived;
        flow._peerFinReceived = true;
        flow._peerFinalUnits = record.FinalUnits;
        flow._peerFinalBytes = record.FinalBytes;
        flow._lastActivityMs = now;
        flow._finReportPending = true;
        if (!flow._isOpener)
        {
            flow._peerReady = true;
        }

        if (flow._localFinSent && flow._bothFinAtMs < 0)
        {
            flow._bothFinAtMs = now;
        }

        // Tail equations held before FINISH can become solvable only now that k_tail is known.
        // Insert their outputs before validating final_bytes and before scheduling the report.
        foreach ((ulong seq, byte[] data) in finalDecoded)
        {
            InsertReceivedUnit(flow, seq, data, now, fromRepair: true);
        }

        ValidateReceivedTotals(flow);
        AfterReliableRxChange(flow, now);
        if (first)
        {
            Count("flows_peer_finished");
        }

    }

    private static void ValidateReliableFinish(Flow flow, FlowFinishRecord record)
    {
        if (flow._peerFinReceived)
        {
            if (flow._peerFinalUnits != record.FinalUnits || flow._peerFinalBytes != record.FinalBytes)
            {
                throw new Ts1ProtocolException(Ts1ErrorScope.Flow, Ts1ErrorCode.FinalSizeError, flow.FlowId, "Conflicting FLOW_FINISH values.");
            }

            return;
        }

        ulong cAdv = flow._localRx.SymbolSize;
        if (record.FinalBytes < record.FinalUnits)
        {
            throw new Ts1ProtocolException(Ts1ErrorScope.Flow, Ts1ErrorCode.FinalSizeError, flow.FlowId, "FLOW_FINISH final_bytes is smaller than final_units.");
        }

        if (record.FinalUnits == 0)
        {
            if (record.FinalBytes != 0)
            {
                throw new Ts1ProtocolException(Ts1ErrorScope.Flow, Ts1ErrorCode.FinalSizeError, flow.FlowId, "FLOW_FINISH with zero units must have zero bytes.");
            }
        }
        else if (record.FinalUnits > ulong.MaxValue / cAdv || record.FinalBytes > record.FinalUnits * cAdv)
        {
            throw new Ts1ProtocolException(Ts1ErrorScope.Flow, Ts1ErrorCode.FinalSizeError, flow.FlowId, "FLOW_FINISH final_bytes exceeds final_units * C.");
        }

        if (record.FinalUnits < flow._rxHighestReceivedPlusOne || record.FinalBytes < flow._rxCreditBytes
            || (ulong)flow._rxReceivedBytesSum > record.FinalBytes)
        {
            throw new Ts1ProtocolException(Ts1ErrorScope.Flow, Ts1ErrorCode.FinalSizeError, flow.FlowId, "FLOW_FINISH is smaller than received data.");
        }

        if ((ulong)flow._rxReceivedCount == record.FinalUnits && (ulong)flow._rxReceivedBytesSum != record.FinalBytes)
        {
            throw new Ts1ProtocolException(Ts1ErrorScope.Flow, Ts1ErrorCode.FinalSizeError, flow.FlowId, "FLOW_FINISH final_bytes does not match all received units.");
        }
    }

    private void CheckReliableClose(Flow flow, long now)
    {
        if (flow._state != FlowPhase.Established || flow.Kind == FlowKind.UnreliableMessages)
        {
            return;
        }

        if (!flow._localFinSent || !flow._finishRecordSent || !flow._finReceivedFlag
            || !flow._peerFinReceived || flow._lastAckUnit < flow._finalUnits)
        {
            return;
        }

        if (!flow._finReportEmitted || flow._finReportPending)
        {
            return;
        }

        if (flow._rxCreditUnit != flow._peerFinalUnits || flow._rxCreditBytes != flow._peerFinalBytes)
        {
            return;
        }

        Count("flows_closed_normal");
        CloseFlowCore(flow, (ushort)Ts1ErrorCode.NoError, byPeer: false, normal: true, tombstone: true, now);
    }

    private void RequestReport(Flow flow)
    {
        if (flow._state == FlowPhase.Established && flow.Kind != FlowKind.UnreliableMessages)
        {
            flow._reportPending = true;
        }
    }

    private byte CurrentReportFlags(Flow flow)
    {
        byte flags = 0;
        if (flow._peerFinReceived)
        {
            flags |= FlowReportRecord.FinReceivedFlag;
        }

        if (flow._isOpener && flow._acceptReceived)
        {
            flags |= FlowReportRecord.AcceptReceivedFlag;
        }

        return flags;
    }

    private int MaxReportRangesForMps => Math.Min(Ts1Limits.MaxReportRanges, Math.Max(0, (_mps - 56) / 16));

    private void MaterializeReport(Flow flow, long now)
    {
        if (!flow._reportPending || flow._state != FlowPhase.Established)
        {
            return;
        }

        if (flow.Kind == FlowKind.UnreliableMessages)
        {
            flow._reportPending = false;
            return;
        }

        // At most one not-yet-sent report per flow. A newer trigger is coalesced
        // into the queued report only after that report is handed to the carrier.
        if (flow._controlQueue.Any(r => r is FlowReportRecord))
        {
            return;
        }

        byte flags = CurrentReportFlags(flow);
        var report = new FlowReportRecord(
            flow.FlowId,
            flow._nextReportSeq,
            flags,
            0,
            flow._rxAckUnit,
            flow._rxCreditUnit,
            flow._rxCreditBytes,
            flow._localRx.WindowBytes,
            flow._localRx.WindowUnits,
            BuildReportRanges(flow, flow._rxAckUnit));
        flow._nextReportSeq = unchecked(flow._nextReportSeq + 1);
        flow._reportPending = false;
        flow._lastReportMs = now;
        QueueFlowControl(flow, report);
    }

    private UnitRange[] BuildReportRanges(Flow flow, ulong ackUnit)
    {
        int nMax = MaxReportRangesForMps;
        if (nMax == 0 || flow._rxReorder.Count == 0)
        {
            return Array.Empty<UnitRange>();
        }

        // With no received unit above the cumulative ACK there is no SACK range.
        // This is the normal in-order case; sorting every buffered key there
        // costs O(receive window) for a result already known to be empty.
        if (ackUnit >= flow._rxHighestReceivedPlusOne)
        {
            return Array.Empty<UnitRange>();
        }

        var keys = new List<ulong>(flow._rxReorder.Keys);
        keys.Sort();
        int i = 0;
        while (i < keys.Count && keys[i] <= ackUnit)
        {
            i++;
        }

        if (i >= keys.Count)
        {
            return Array.Empty<UnitRange>();
        }

        var ranges = new List<UnitRange>();
        ulong start = keys[i];
        ulong prev = start;
        i++;
        for (; i < keys.Count; i++)
        {
            ulong current = keys[i];
            if (current <= ackUnit)
            {
                continue;
            }

            if (current == prev + 1)
            {
                prev = current;
                continue;
            }

            ranges.Add(new UnitRange(start, prev + 1));
            if (ranges.Count >= nMax)
            {
                return ranges.ToArray();
            }

            start = current;
            prev = current;
        }

        if (ranges.Count < nMax)
        {
            ranges.Add(new UnitRange(start, prev + 1));
        }

        return ranges.ToArray();
    }

    // ---------------------------------------------------------------------
    // Outbound scheduling and transmission (spec §9.4, §9.5)
    // ---------------------------------------------------------------------

    private long EffectiveSrtoMs() => (long)Math.Clamp(_srtoMs, _options.MinSrtoMs, _options.MaxSrtoMs);

    private int EffectiveWeight(Flow flow) => 1 << (Ts1Limits.MaxPriority - (flow._hasPriorityGranted ? flow._priorityGranted : flow._priority));

    /// <summary>Builds and attempts to transmit the next packet.</summary>
    public async ValueTask PumpAsync(CancellationToken cancellationToken = default)
    {
        // Drains outbound work until no record can be built, the carrier allowance is short,
        // or the session is closed. A pending packet is kept intact until allowance permits it.
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            long now = _clock.NowMs;

            if (_pendingPacket is null)
            {
                if (_terminalRecord is not null)
                {
                    try
                    {
                        _pendingPacket = PacketCodec.Encode(new Ts1Packet(_nextPacketSeq++, new Ts1Record[] { _terminalRecord }), _mps);
                    }
                    catch (Ts1ProtocolException)
                    {
                        _terminalRecord = null;
                        break;
                    }

                    _pendingRecords = new List<Ts1Record> { _terminalRecord };
                }
                else if (_closed)
                {
                    break;
                }
                else
                {
                    PromoteDeferredFinishes(now);
                    List<Ts1Record>? records = BuildNextPacketRecords(now);
                    if (records is null && PromoteDeferredFinishes(now))
                    {
                        // A pass that only discarded stale retransmissions can make a deferred
                        // FLOW_FINISH eligible without having sent a packet. Build again in the
                        // same pump so draining does not depend on a later Timers.Tick call.
                        now = _clock.NowMs;
                        records = BuildNextPacketRecords(now);
                    }

                    if (records is null)
                    {
                        break;
                    }

                    try
                    {
                        _pendingPacket = PacketCodec.Encode(new Ts1Packet(_nextPacketSeq++, records), _mps);
                    }
                    catch (Ts1ProtocolException)
                    {
                        Count("encode_failures");
                        InvalidatePendingPacket();
                        break;
                    }

                    _pendingRecords = records;
                }
            }

            int allowance = _carrier.GetTxAllowanceBytes();
            if (allowance < _pendingPacket.Length)
            {
                Count("allowance_blocked");
                await _carrier.WaitForTxAllowanceAsync(cancellationToken).ConfigureAwait(false);
                allowance = _carrier.GetTxAllowanceBytes();
                if (allowance < _pendingPacket.Length)
                {
                    break;
                }
            }

            byte[] packet = _pendingPacket;
            List<Ts1Record> sentRecords = _pendingRecords;
            Ts1CarrierSendResult result = await _carrier.SendPacketAsync(packet, cancellationToken).ConfigureAwait(false);
            if (result == Ts1CarrierSendResult.Closed)
            {
                OnCarrierClosed(Ts1ErrorCode.CarrierLost);
                break;
            }

            if (ReferenceEquals(packet, _pendingPacket))
            {
                _pendingPacket = null;
                _pendingRecords = new List<Ts1Record>();
            }

            if (_closed && sentRecords.Count == 1 && ReferenceEquals(sentRecords[0], _terminalRecord))
            {
                _terminalRecord = null;
            }

            _lastSessionActivityMs = now;
            Count("tx_packets");
            Count("tx_bytes", packet.Length);
            ApplySendEffects(sentRecords, now);
            // Handoff (not queueing) is the promotion barrier: once this packet has been accepted
            // by the carrier, data that was ahead of a deferred FLOW_FINISH is causally sent.
            PromoteDeferredFinishes(now);
        }
    }

    private List<Ts1Record>? BuildNextPacketRecords(long now)
    {
        int budget = _mps - Ts1Limits.PacketHeaderSize;
        int recordCount = 0;
        var selected = new List<Ts1Record>();
        var skippedFlows = new HashSet<uint>();

        int SessionControlCost(Ts1Record r) => Ts1Limits.RecordHeaderSize + r.BodyLength;
        int FlowControlCost(Ts1Record r) => Ts1Limits.RecordHeaderSize + r.BodyLength;

        // 1. Session control records.
        while (_sessionControlQueue.Count > 0)
        {
            Ts1Record record = _sessionControlQueue.Peek();
            int cost = SessionControlCost(record);
            if (cost > budget || recordCount >= Ts1Limits.MaxRecordsPerPacket)
            {
                break;
            }

            _sessionControlQueue.Dequeue();
            selected.Add(record);
            budget -= cost;
            recordCount++;
        }

        // 2. Per-flow control records, materialising coalesced reports first.
        List<uint> flowIds = SortedFlowIds();
        HashSet<uint> controlBlocked = new();
        foreach (uint id in flowIds)
        {
            Flow flow = _flows[id];
            MaterializeReport(flow, now);
            if (flow._controlQueue.Count == 0)
            {
                continue;
            }

            while (flow._controlQueue.Count > 0)
            {
                Ts1Record record = flow._controlQueue.Peek();
                if (record is FlowFinishRecord && !flow._isOpener && !flow._peerReady)
                {
                    // T24: an acceptor queues FINISH but does not hand it to the carrier before peer_ready.
                    controlBlocked.Add(id);
                    break;
                }

                int cost = FlowControlCost(record);
                if (cost > budget || recordCount >= Ts1Limits.MaxRecordsPerPacket)
                {
                    controlBlocked.Add(id);
                    break;
                }

                flow._controlQueue.Dequeue();
                selected.Add(record);
                budget -= cost;
                recordCount++;
            }
        }

        // 3. Data records: weighted deficit round-robin over flows with pending data.
        while (budget > 0 && recordCount < Ts1Limits.MaxRecordsPerPacket)
        {
            bool progressed = false;
            List<uint> dataFlows = new();
            foreach (uint id in flowIds)
            {
                Flow flow = _flows[id];
                if (flow._state == FlowPhase.Closed || flow._dataQueue.Count == 0
                    || flow._controlQueue.Count > 0 || controlBlocked.Contains(id) || skippedFlows.Contains(id))
                {
                    _deficits[id] = 0;
                    continue;
                }

                dataFlows.Add(id);
            }

            if (dataFlows.Count == 0)
            {
                break;
            }

            foreach (uint id in dataFlows)
            {
                Flow flow = _flows[id];
                int weight = EffectiveWeight(flow);
                long quantum = (long)_options.WdrrQuantumBytes * weight;
                long deficitCap = Math.Max(2 * quantum, _mps - 8);
                _deficits.TryGetValue(id, out long deficit);
                deficit = Math.Min(deficit + quantum, deficitCap);
                _deficits[id] = deficit;
            }

            foreach (uint id in dataFlows)
            {
                Flow flow = _flows[id];
                long quantum = (long)_options.WdrrQuantumBytes * EffectiveWeight(flow);
                while (flow._dataQueue.Count > 0)
                {
                    while (flow._dataQueue.Count > 0
                        && flow._dataQueue.Peek() is DataReliableRecord stale
                        && stale.Retransmit
                        && (!flow._txUnits.TryGetValue(stale.UnitSeq, out SendUnit? staleUnit) || staleUnit.Acked))
                    {
                        flow._dataQueue.Dequeue();
                    }

                    if (flow._dataQueue.Count == 0)
                    {
                        break;
                    }

                    Ts1Record record = flow._dataQueue.Peek();
                    int cost = Ts1Limits.RecordHeaderSize + record.BodyLength;
                    if (cost > budget || recordCount >= Ts1Limits.MaxRecordsPerPacket)
                    {
                        skippedFlows.Add(id);
                        break;
                    }

                    _deficits.TryGetValue(id, out long deficit);
                    if (deficit < cost)
                    {
                        break;
                    }

                    flow._dataQueue.Dequeue();
                    selected.Add(record);
                    budget -= cost;
                    recordCount++;
                    deficit -= cost;
                    _deficits[id] = Math.Max(0, deficit);
                    progressed = true;
                }
            }

            if (!progressed)
            {
                bool anyFit = false;
                foreach (uint id in dataFlows)
                {
                    Flow flow = _flows[id];
                    if (flow._dataQueue.Count > 0)
                    {
                        int cost = Ts1Limits.RecordHeaderSize + flow._dataQueue.Peek().BodyLength;
                        if (cost <= budget)
                        {
                            anyFit = true;
                            break;
                        }
                    }
                }

                if (!anyFit)
                {
                    break;
                }
            }
        }

        foreach (uint id in flowIds)
        {
            if (_flows.TryGetValue(id, out Flow? flow) && flow._dataQueue.Count == 0)
            {
                _deficits[id] = 0;
            }
        }

        return selected.Count == 0 ? null : selected;
    }

    private List<uint> SortedFlowIds()
    {
        var ids = new List<uint>(_flows.Keys);
        ids.Sort();
        return ids;
    }

    private void ApplySendEffects(List<Ts1Record> records, long now)
    {
        for (int i = 0; i < records.Count; i++)
        {
            Ts1Record record = records[i];
            switch (record)
            {
                case DataReliableRecord data:
                    if (_flows.TryGetValue(data.FlowId, out Flow? flow)
                        && flow._txUnits.TryGetValue(data.UnitSeq, out SendUnit? unit) && !unit.Acked)
                    {
                        if (unit.Sent)
                        {
                            unit.LastSentAtMs = now;
                            unit.Transmissions++;
                            unit.RetransmitQueued = false;
                            // The actual carrier handoff, not queueing, is the
                            // evidence boundary for this send attempt.
                            unit.LastGapEvidenceVersion = flow._ackEvidenceVersion;
                            Count("data_units_retransmitted");
                            Count("data_bytes_retransmitted", data.Data.Length);
                        }
                        else
                        {
                            unit.Sent = true;
                            unit.FirstSentAtMs = now;
                            unit.LastSentAtMs = now;
                            unit.Transmissions = 1;
                            unit.GapRetransmitUsed = false;
                            unit.LastGapEvidenceVersion = flow._ackEvidenceVersion;
                            Count("data_units_sent");
                            Count("data_bytes_sent", data.Data.Length);
                        }

                        flow._lastActivityMs = now;
                        MarkCovered(flow, data.UnitSeq);
                        if (unit.Transmissions == 1 && flow._txHighestSentPlusOne <= data.UnitSeq)
                        {
                            flow._txHighestSentPlusOne = data.UnitSeq + 1;
                        }
                    }

                    break;

                case RepairReliableRecord repair:
                    Count("repairs_sent");
                    Count("repair_bytes_sent", repair.Payload.Length);
                    if (_flows.TryGetValue(repair.FlowId, out Flow? repairFlow))
                    {
                        repairFlow._lastActivityMs = now;
                        for (int ri = 0; ri < repair.K; ri++)
                        {
                            MarkCovered(repairFlow, repair.BlockStartSeq + (ulong)ri);
                        }
                    }

                    break;

                case FlowReportRecord report:
                    if (_flows.TryGetValue(report.FlowId, out Flow? reporting))
                    {
                        reporting._lastReportedAck = report.AckUnit;
                        reporting._lastReportedCredit = report.CreditUnit;
                        reporting._lastReportedFlags = report.ReportFlags;
                        reporting._reportedCreditBytes = (long)report.CreditBytes;
                        reporting._lastReportMs = now;
                        if (reporting.Kind != FlowKind.UnreliableMessages
                            && (report.ReportFlags & FlowReportRecord.FinReceivedFlag) != 0)
                        {
                            reporting._finReportPending = false;
                            reporting._finReportEmitted = true;
                            reporting._finReportRecord = report;
                        }
                    }

                    Count("reports_sent");
                    if (_flows.TryGetValue(report.FlowId, out Flow? countedReportOwner)
                        && countedReportOwner.Kind != FlowKind.UnreliableMessages
                        && (report.ReportFlags & FlowReportRecord.FinReceivedFlag) != 0)
                    {
                        Count("reports_sent_fin_received");
                    }

                    if (_flows.TryGetValue(report.FlowId, out Flow? reportOwner)
                        && reportOwner.Kind != FlowKind.UnreliableMessages
                        && (report.ReportFlags & FlowReportRecord.FinReceivedFlag) != 0)
                    {
                        CheckReliableClose(reportOwner, now);
                    }

                    break;

                case DataMessageRecord message:
                    Count("data_message_fragments_sent");
                    Count("data_message_bytes_sent", message.Data.Length);
                    if (_flows.TryGetValue(message.FlowId, out Flow? messageFlow))
                    {
                        messageFlow._lastActivityMs = now;
                    }

                    break;

                case PingRecord ping:
                    Count("pings_sent");
                    if (_pingQueued && ping.PingId == _outstandingPingId)
                    {
                        _pingQueued = false;
                        _pingOutstanding = true;
                        _pingSentAtMs = now;
                    }

                    break;

                case FlowOpenRecord:
                    Count("opens_sent");
                    break;

                case FlowAcceptRecord:
                    Count("accepts_sent");
                    break;

                case FlowFinishRecord finish:
                    Count("finishes_sent");
                    if (_flows.TryGetValue(finish.FlowId, out Flow? finishFlow))
                    {
                        finishFlow._finishRecordSent = true;
                        if (finishFlow.Kind == FlowKind.UnreliableMessages)
                        {
                            TryCloseUnreliable(finishFlow, now);
                        }
                        else if (finishFlow._state == FlowPhase.Established && !finishFlow._finReceivedFlag && !finishFlow._finishTimerActive)
                        {
                            StartFinishTimer(finishFlow, now);
                        }
                    }

                    break;

                case FlowResetRecord:
                    Count("resets_sent");
                    break;

                case FlowRefuseRecord:
                    Count("refuses_sent");
                    break;

                case PongRecord:
                    Count("pongs_sent");
                    break;
            }
        }
    }

    private void UpdateRtt(long sampleMs)
    {
        double r = Math.Max(0, sampleMs);
        if (!_hasRttSample)
        {
            _srttMs = r;
            _rttvarMs = r / 2.0;
            _hasRttSample = true;
        }
        else
        {
            _rttvarMs = 0.75 * _rttvarMs + 0.25 * Math.Abs(_srttMs - r);
            _srttMs = 0.875 * _srttMs + 0.125 * r;
        }

        _srtoMs = Math.Clamp(_srttMs + Math.Max(1.0, 4.0 * _rttvarMs), _options.MinSrtoMs, _options.MaxSrtoMs);
    }

    private static void MarkCovered(Flow flow, ulong seq)
    {
        if (seq < flow._txHighestCoveredPlusOne)
        {
            return;
        }

        flow._txCovered.Add(seq);
        while (flow._txCovered.Remove(flow._txHighestCoveredPlusOne))
        {
            flow._txHighestCoveredPlusOne++;
        }
    }

    private void CancelQueuedPing()
    {
        _pingQueued = false;
        bool pendingContainsPing = false;
        foreach (Ts1Record pending in _pendingRecords)
        {
            if (pending is PingRecord ping && ping.PingId == _outstandingPingId)
            {
                pendingContainsPing = true;
                break;
            }
        }

        if (pendingContainsPing)
        {
            // Requeues the rest of the unsent packet, including its PING record; the queue
            // sweep below removes only the cancelled probe.
            InvalidatePendingPacket();
        }

        if (_sessionControlQueue.Count == 0)
        {
            return;
        }

        Ts1Record[] queued = _sessionControlQueue.ToArray();
        _sessionControlQueue.Clear();
        foreach (Ts1Record record in queued)
        {
            if (record is PingRecord ping && ping.PingId == _outstandingPingId)
            {
                continue;
            }

            _sessionControlQueue.Enqueue(record);
        }
    }

    /// <summary>Bounds session-level queued control records; exhaustion closes with ERROR(LIMIT).</summary>
    private bool QueueSessionControl(Ts1Record record)
    {
        if (_closed)
        {
            return false;
        }

        if (_sessionControlQueue.Count >= _options.MaxPendingControlRecords)
        {
            Count("control_queue_overflows");
            FailSession(Ts1ErrorCode.Limit);
            return false;
        }

        _sessionControlQueue.Enqueue(record);
        return true;
    }

    /// <summary>Bounds per-flow queued control records; exhaustion resets only that flow.</summary>
    private bool QueueFlowControl(Flow flow, Ts1Record record)
    {
        if (_closed || flow._state == FlowPhase.Closed)
        {
            return false;
        }

        if (flow._controlQueue.Count >= _options.MaxPendingFlowControlRecords)
        {
            Count("control_queue_overflows");
            ResetFlow(flow, (ushort)Ts1ErrorCode.Limit, byPeer: false, sendReset: true);
            return false;
        }

        flow._controlQueue.Enqueue(record);
        return true;
    }
}
