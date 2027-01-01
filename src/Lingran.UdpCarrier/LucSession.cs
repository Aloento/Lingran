using System.Buffers;
using System.Numerics;
using System.Security.Cryptography;

namespace Lingran.UdpCarrier;

public delegate void LucSendFrame(ReadOnlySpan<byte> packet, long nowUs);
public delegate void LucUnitCallback(uint flowId, ReadOnlySpan<byte> payload);
public delegate void LucFlowKindCallback(uint flowId, LucFlowKind kind);
public delegate void LucFlowCloseCallback(uint flowId, uint code);
public delegate void LucFlowOpenFailedCallback(uint flowId, LucFlowOpenStatus status);

/// <summary>
/// Single-threaded LUC/1 session core: handshake/authentication/anti-amplification, flow
/// multiplexing, block-FEC datagram/stream sender, reliable-stream retransmission and
/// feedback-driven congestion control. Time is an explicit microsecond clock supplied by the
/// caller (real sockets use Stopwatch; the simulator uses virtual time).
/// </summary>
public sealed partial class LucSession : IDisposable
{
    private enum SessionState { ClientInit, ClientHelloSent, ClientConfirmSent, ServerWaiting, ServerAcceptSent, Established, Failed, Closed }

    private enum FlowLifecycle { Opening, Open, Rejected, Closed }

    private sealed class FlowState
    {
        public uint FlowId;
        public LucFlowKind Kind;
        public FlowLifecycle State;
        public bool LocalInitiated;
        public long CreatedUs;
        public long LastOpenSentUs;
        public uint RequestId;
        public uint CreditWindowBytes;
        public long AckedDeliveredBytes;
        public int OpenOpenAttempts;
        // send side
        public byte[]? OpenBlockBuf;
        public int OpenCount;
        public long OpenBlockStartUs;
        public uint NextBlockId;
        public long StreamSentPayloadBytes;
        public Dictionary<uint, byte[]>? History;
        public Queue<HistoryEntry>? HistoryOrder;
        public Dictionary<uint, SentBlockMeta>? SentBlockMeta;
        public Dictionary<uint, int>? BlockRemainingUnits;
        public Dictionary<uint, SentBlockRec>? SentBlocks;
        public bool FinSent;
        public bool FinAcked;
        public uint LocalFinBlockCount;
        public long FinLastSentUs;
        public long[]? SendTimeRing;
        public uint[]? SendSeqRing;
        // receive side
        public Dictionary<uint, RecvBlock>? RecvBlocks;
        public PriorityQueue<RecvBlock, long>? RecvDeadlines;
        public Queue<FeedbackEntry>? PendingFeedback;
        public long LastFeedbackSentUs;
        public bool HasPendingEcho;
        public uint PendingEchoSeq;
        public long HighestRecvBlockId = -1;
        public HashSet<uint>? SettledBlockSet;
        public Queue<uint>? SettledBlockOrder;
        public Dictionary<uint, int>? KnownBlocks;
        public Dictionary<uint, byte[]>? StreamPending;
        public uint StreamNextDeliverSeq;
        public bool StreamFinReceived;
        public uint StreamFinBlockCount;
        public bool RecvComplete;
        public bool RecvFinAckSent;
        public long FinAckLastSentUs;
        public Dictionary<uint, RepairState>? Repairs;
        public long NextGapNackUs;
        public long GapTailThresholdUs;
        public long RecvDeliveredBytes;
        public long RecvDeliveredUnits;
        public long RecvRecoveredUnits;
        public long RecvFailedUnits;
        public long RecvRxWireBytes;
        public long PeerObservedRxWireBytes;
        public long PeerDeliveredBytes;
        public long FeedbackDeliveredUnits;

        public void EnsureSendRings(int size)
        {
            if (SendTimeRing != null) return;
            SendTimeRing = new long[size];
            SendSeqRing = new uint[size];
        }
    }

    private sealed class RepairState
    {
        public ulong MissingMask;
        public long NextRetryUs;
    }

    private readonly record struct HistoryEntry(uint Seq, long CumulativeEnd);
    private readonly record struct SentBlockMeta(int KActual, int R);

    private sealed class SentBlockRec
    {
        public FlowState Flow = null!;
        public uint BlockId;
        public int KActual;
        public int R;
        public long BytesCommitted;
        public long CreatedUs;
        public long DeadlineUs;
    }

    private sealed class PendingBlock
    {
        public FlowState Flow = null!;
        public uint BlockId;
        public int KActual;
        public int R;
        public byte[] DataBuf = null!;
        public byte[]? ParityBuf;
        public SentBlockRec Rec = null!;
        public int DataCursor;
        public int ParityCursor;
    }

    private readonly record struct RetransmitItem(uint FlowId, uint Seq);

    private readonly record struct FeedbackEntry(uint BlockId, byte KActual, byte DataRx, byte Decoded);

    private sealed class RecvBlock
    {
        public FlowState Flow = null!;
        public uint BlockId;
        public int KActual;
        public int RPlanned;
        public bool MetaKnown;
        public ulong DataMask;
        public ulong ParityMask;
        public int DataRxCount;
        public int ParityRxCount;
        public byte[]? DataBuf;
        public byte[]? ParityBuf;
        public int[]? ParityRows;
        public long DeadlineUs;
        public bool Settled;
        public bool Decoded;
        public ulong DeliveredMask;
    }

    private sealed class ReplayWindow256
    {
        private bool _initialized;
        private uint _highest;
        private readonly ulong[] _bits = new ulong[4];

        public bool TryAccept(uint wireSeq)
        {
            if (!_initialized)
            {
                _initialized = true;
                _highest = wireSeq;
                Array.Clear(_bits);
                _bits[0] = 1UL;
                return true;
            }
            long diff = (long)wireSeq - _highest;
            if (diff > 0)
            {
                if (diff >= 256) Array.Clear(_bits);
                else
                {
                    for (uint i = 1; i <= diff; i++) ClearBit(wireSeq - i);
                }
                _highest = wireSeq;
                SetBit(wireSeq);
                return true;
            }
            long back = _highest - wireSeq;
            if (back >= 256) return false;
            uint index = wireSeq & 255U;
            if (((_bits[index >> 6] >> (int)(index & 63)) & 1UL) != 0) return false;
            SetBit(wireSeq);
            return true;
        }

        private void SetBit(uint wireSeq) { uint i = wireSeq & 255U; _bits[i >> 6] |= 1UL << (int)(i & 63); }
        private void ClearBit(uint wireSeq) { uint i = wireSeq & 255U; _bits[i >> 6] &= ~(1UL << (int)(i & 63)); }
    }

    private readonly bool _isClient;
    private readonly LucCarrierOptions _options;
    private readonly LucSendFrame _sendFrame;
    private readonly int _blockK;
    private readonly int _symbolBytes;
    private readonly bool _useAead;
    private readonly TokenBucketPacer _pacer;
    private readonly LucCongestionController _controller;
    private readonly Lingran.QuicFec.FecLossEstimator _lossEstimator;
    private Lingran.QuicFec.FecLossEstimator _randomLossEstimator;
    private long _lastDrainEvents;
    private long _lossNormalizationHoldoffUntilUs;
    private readonly byte[] _txScratch;
    private readonly byte[] _rxScratch;
    private readonly byte[] _decodeWorkspace;
    private readonly Dictionary<uint, FlowState> _flows = new();
    private readonly Queue<PendingBlock> _pendingBlocks = new();
    private readonly Queue<RetransmitItem> _retransmits = new();
    private readonly PriorityQueue<SentBlockRec, long> _sentTimeouts = new();
    private ReplayWindow256 _replay = new();
    private ReplayWindow256 _prevReplay = new();

    private SessionState _state;
    private uint _sessionId;
    private ulong _clientNonce;
    private ulong _serverNonce;
    private byte[] _helloTag = Array.Empty<byte>();
    private byte[] _acceptTag = Array.Empty<byte>();
    private IPacketProtector? _txProtector;
    private IPacketProtector? _rxProtector;
    private IPacketProtector? _prevTxProtector;
    private IPacketProtector? _prevRxProtector;
    private int _txTagBytes;
    private int _rxTagBytes;
    private uint _txWireSeq;
    private uint _txEpoch;
    private uint _rxEpoch;
    private uint _txEpochStartWireSeq;
    private uint _rekeyNewEpoch;
    private long _rekeyLastResendUs;
    private long _prevRxValidUntilUs;
    private long _stateStartUs;
    private long _helloLastSentUs;
    private long _confirmLastSentUs;
    private long _acceptLastSentUs;
    private long _lastPingSentUs;
    private long _lastHeardUs;
    private long _lastLossAgeUs;
    private long _lastAggRxWireBytes;
    private long _lastAggSampleUs;
    private bool _established;
    private bool _peerProven;
    private bool _dead;
    private long _bytesReceivedBeforeConfirm;
    private long _bytesSentBeforeConfirm;
    private uint _nextFlowId = 1;
    private double _lastPacerRateBps = -1;
    private string? _failureReason;
    private bool _disposed;

    /// <summary>Session-level counters (monotonic since session construction).</summary>
    public LucSessionStats Stats { get; } = new();

    public LucUnitCallback? UnitReceived { get; set; }
    public LucFlowKindCallback? FlowOpened { get; set; }
    public LucFlowCloseCallback? FlowClosed { get; set; }
    public LucFlowOpenFailedCallback? FlowOpenFailed { get; set; }
    public Action<uint>? StreamFinished { get; set; }
    public Action? HandshakeCompleted { get; set; }

    public bool IsClient => _isClient;
    public bool IsEstablished => _established && !_dead;
    public bool IsDead => _dead;
    public uint SessionId => _sessionId;
    public string? FailureReason => _failureReason;
    public LucCongestionController Controller => _controller;
    public LucCarrierOptions Options => _options;
    public int MaxDatagramPayloadBytes => _options.MaxDatagramPayloadBytes;
    public double InflightBlockBytes => _inflightBlockBytes;
    public double LossEstimateUpper => _lossEstimator.Estimate;
    public double LossRawObserved => _lossEstimator.WindowTotal > 0 ? (double)_lossEstimator.WindowLost / _lossEstimator.WindowTotal : 0.0;
    public double RandomLossRaw => _randomLossEstimator.WindowTotal > 0 ? (double)_randomLossEstimator.WindowLost / _randomLossEstimator.WindowTotal : 0.0;
    public long LossWindowLost => _lossEstimator.WindowLost;
    public long LossWindowTotal => _lossEstimator.WindowTotal;
    public int ActiveReceiveBlocks { get { int n = 0; if (_flows.Count > 0) foreach (FlowState f in _flows.Values) n += f.RecvBlocks?.Count ?? 0; return n; } }
    public int ActiveReassemblyUnits { get { int n = 0; if (_flows.Count > 0) foreach (FlowState f in _flows.Values) n += f.StreamPending?.Count ?? 0; return n; } }
    public uint TxWireSequence => _txWireSeq;
    public uint TxEpoch => _txEpoch;
    public uint RxEpoch => _rxEpoch;

    /// <summary>Test-only seam: forces epoch/protector state so uint32 epoch/sequence ceiling guards can be exercised without 2^32 frames.</summary>
    internal void ForceEpochStateForTest(uint txEpoch, uint rxEpoch, uint? txWireSeq = null, uint? txEpochStartWireSeq = null)
    {
        _txEpoch = txEpoch;
        _rxEpoch = rxEpoch;
        _txProtector = CreateDirectionProtector(serverToClient: !_isClient, txEpoch);
        _rxProtector = CreateDirectionProtector(serverToClient: _isClient, rxEpoch);
        _prevTxProtector = null;
        _prevRxProtector = null;
        _replay = new ReplayWindow256();
        _prevReplay = new ReplayWindow256();
        if (txWireSeq.HasValue) _txWireSeq = txWireSeq.Value;
        _txEpochStartWireSeq = txEpochStartWireSeq ?? _txWireSeq;
    }

    private long _inflightBlockBytes;

    public LucSession(bool isClient, LucCarrierOptions options, LucSendFrame sendFrame, long nowUs)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sendFrame);
        options.Validate();
        _isClient = isClient;
        _options = options;
        _sendFrame = sendFrame;
        _blockK = options.BlockK;
        _symbolBytes = options.SymbolBytes;
        _useAead = options.UseAead;
        _lossEstimator = new Lingran.QuicFec.FecLossEstimator(0.0, options.LossWindowBlocks);
        _randomLossEstimator = new Lingran.QuicFec.FecLossEstimator(0.0, options.LossWindowBlocks);
        _txScratch = new byte[LucProtocol.HeaderLength + LucProtocol.MaxSymbolBytes + LucProtocol.AeadTagLength + 64];
        _rxScratch = new byte[LucProtocol.HeaderLength + LucProtocol.MaxFrameBodyBytes + LucProtocol.AeadTagLength];
        _decodeWorkspace = new byte[LucProtocol.MaxBlockK * LucProtocol.MaxSymbolBytes];
        double initialPacingBps = (options.FixedRate ? options.FixedRateMbps : options.InitialRateMbps * options.StartupGain) * 1e6;
        _controller = new LucCongestionController(options, nowUs);
        _pacer = new TokenBucketPacer(Math.Max(1.0, initialPacingBps / 8.0), options.PacerBurstUs, 4.0 * options.MaxWirePacketBytes);
        _lastPacerRateBps = initialPacingBps;
        _lastLossAgeUs = nowUs;
        _lastHeardUs = nowUs;
        if (isClient)
        {
            _sessionId = options.ClientSessionId != 0 ? options.ClientSessionId : NextNonZeroRandomU32();
            _clientNonce = options.FixedClientNonce ?? NextNonZeroRandomU64();
            _state = SessionState.ClientInit;
        }
        else
        {
            _state = SessionState.ServerWaiting;
        }
        _stateStartUs = nowUs;
    }

    private static uint NextNonZeroRandomU32()
    {
        Span<byte> b = stackalloc byte[4];
        RandomNumberGenerator.Fill(b);
        uint v = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b);
        return v == 0 ? 1U : v;
    }

    private static ulong NextNonZeroRandomU64()
    {
        Span<byte> b = stackalloc byte[8];
        RandomNumberGenerator.Fill(b);
        ulong v = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(b);
        return v == 0 ? 1UL : v;
    }

    /// <summary>Client starts the handshake; server stays waiting for Hello. Safe to call once.</summary>
    public void Start(long nowUs)
    {
        if (_dead) return;
        if (!_isClient) return;
        if (_state != SessionState.ClientInit) return;
        SendHello(nowUs);
        _state = SessionState.ClientHelloSent;
        _stateStartUs = nowUs;
        _helloLastSentUs = nowUs;
    }

    private static bool IsHandshakeType(LucFrameType type) => type is LucFrameType.Hello or LucFrameType.Accept or LucFrameType.Confirm;

    private double EstimateBlockWireBytes()
    {
        int rEst = 0;
        if (_options.FecEnabled) rEst = LucFec.ChooseParity(_blockK, _lossEstimator.Estimate, _options.TargetResidual, _options.MaxParityR, _options.MaxOverheadRatio);
        return (double)(_blockK + rEst) * FrameWireBytes;
    }

    private int FrameWireBytes => LucProtocol.HeaderLength + _symbolBytes + _txTagBytes;

    /// <summary>Quarantines the random-loss estimator after a queue-drain event: losses from the
    /// congestion burst settle up to a block deadline later and must not be normalized into pacing
    /// (that would feed congestion loss back as extra send rate while the queue is already empty).</summary>
    private void SyncLossNormalizationState(long nowUs)
    {
        if (_controller.DrainEvents == _lastDrainEvents) return;
        _lastDrainEvents = _controller.DrainEvents;
        _randomLossEstimator = new Lingran.QuicFec.FecLossEstimator(0.0, _options.LossWindowBlocks);
        _lossNormalizationHoldoffUntilUs = nowUs + Math.Max(_options.LossNormalizationHoldoffUs, 4L * Math.Max(_controller.SrttUs, 10_000));
    }

    private bool CanStartBlock()
    {
        return _pendingBlocks.Count < LucProtocol.MaxPendingBlockEntries &&
            _inflightBlockBytes + EstimateBlockWireBytes() <= _controller.CwndBytes + 1.0;
    }

    private bool TryGetFlow(uint flowId, out FlowState flow) => _flows.TryGetValue(flowId, out flow!);

    public bool IsFlowOpen(uint flowId) => _flows.TryGetValue(flowId, out FlowState? flow) && flow.State == FlowLifecycle.Open;

    public int ActiveFlowCount => _flows.Count;

    /// <summary>Client opens a new flow (Open is retransmitted until OpenAck). Flow data may only be sent once IsFlowOpen is true.</summary>
    public bool TryOpenFlow(LucFlowKind kind, out uint flowId, long nowUs)
    {
        flowId = 0;
        if (!_isClient || _dead || !_established) return false;
        if (_flows.Count >= LucProtocol.MaxFlowsPerSession) return false;
        uint id = _nextFlowId++;
        if (_nextFlowId == 0) _nextFlowId = 1;
        while (_flows.ContainsKey(id)) { id = _nextFlowId++; if (_nextFlowId == 0) _nextFlowId = 1; }
        var flow = new FlowState
        {
            FlowId = id,
            Kind = kind,
            State = FlowLifecycle.Opening,
            LocalInitiated = true,
            CreatedUs = nowUs,
            LastOpenSentUs = nowUs,
            RequestId = id,
            CreditWindowBytes = _options.ReceiveCreditWindowBytes,
        };
        _flows[id] = flow;
        SendOpen(flow, nowUs);
        flowId = id;
        Stats.FlowsRequested++;
        return true;
    }

    private void SendOpen(FlowState flow, long nowUs)
    {
        Span<byte> body = stackalloc byte[8];
        LucWire.WriteU16(body, 0, (ushort)Math.Min(ushort.MaxValue, _options.SymbolBytes - 2));
        LucWire.WriteU16(body, 2, 0);
        LucWire.WriteU32(body, 4, Math.Min(_options.ReceiveCreditWindowBytes, uint.MaxValue));
        byte flags = flow.Kind == LucFlowKind.Stream ? LucFrameFlags.OpenStream : LucFrameFlags.None;
        SendProtectedFrame(LucFrameType.Open, flags, body, flow.FlowId, flow.RequestId, 0, nowUs);
        flow.OpenOpenAttempts++;
    }

    private void SendOpenAck(FlowState? flow, uint flowId, uint requestId, LucFlowOpenStatus status, long nowUs)
    {
        Span<byte> body = stackalloc byte[8];
        body[0] = (byte)status;
        body[1] = (byte)_blockK;
        LucWire.WriteU16(body, 2, (ushort)_symbolBytes);
        LucWire.WriteU32(body, 4, Math.Min(_options.ReceiveCreditWindowBytes, uint.MaxValue));
        SendProtectedFrame(LucFrameType.OpenAck, 0, body, flowId, requestId, 0, nowUs);
        Stats.OpenAcksSent++;
        _ = flow;
    }

    /// <summary>Sends a best-effort datagram on an open Datagram flow. Returns false when flow is not open or congestion credit is exhausted.</summary>
    public bool TrySendDatagram(uint flowId, ReadOnlySpan<byte> payload, long nowUs)
    {
        if (_dead || !_established) return false;
        if (!_flows.TryGetValue(flowId, out FlowState? flow) || flow.State != FlowLifecycle.Open || flow.Kind != LucFlowKind.Datagram) return false;
        if (payload.Length > _options.MaxDatagramPayloadBytes) return false;
        if (flow.OpenCount == 0 && !CanStartBlock()) { Stats.BackpressureRejections++; return false; }
        if (flow.OpenBlockBuf == null)
        {
            flow.OpenBlockBuf = ArrayPool<byte>.Shared.Rent(_blockK * _symbolBytes);
            Array.Clear(flow.OpenBlockBuf, 0, _blockK * _symbolBytes);
            flow.OpenCount = 0;
        }
        int index = flow.OpenCount;
        int off = index * _symbolBytes;
        LucWire.WriteU16(flow.OpenBlockBuf, off, (ushort)payload.Length);
        payload.CopyTo(flow.OpenBlockBuf.AsSpan(off + 2));
        flow.OpenCount++;
        if (flow.OpenCount == 1) flow.OpenBlockStartUs = nowUs;
        Stats.AppDatagramsAccepted++;
        Stats.AppBytesAccepted += payload.Length;
        if (flow.OpenCount == _blockK) SealBlock(flow, nowUs);
        else DrainOutbound(nowUs);
        return true;
    }

    /// <summary>Writes bytes to an open Stream flow; returns the number of bytes accepted (0 when blocked). Partial acceptance is allowed.</summary>
    public int WriteStream(uint flowId, ReadOnlySpan<byte> data, long nowUs)
    {
        if (_dead || !_established || data.IsEmpty) return 0;
        if (!_flows.TryGetValue(flowId, out FlowState? flow) || flow.State != FlowLifecycle.Open || flow.Kind != LucFlowKind.Stream || flow.FinSent) return 0;
        int offset = 0;
        int maxPayload = _options.MaxDatagramPayloadBytes;
        while (offset < data.Length)
        {
            if (flow.OpenCount == 0)
            {
                long outstanding = flow.StreamSentPayloadBytes - flow.AckedDeliveredBytes;
                if (outstanding >= flow.CreditWindowBytes) { Stats.BackpressureRejections++; break; }
                if (!CanStartBlock()) { Stats.BackpressureRejections++; break; }
                flow.OpenBlockBuf = ArrayPool<byte>.Shared.Rent(_blockK * _symbolBytes);
                Array.Clear(flow.OpenBlockBuf, 0, _blockK * _symbolBytes);
                flow.OpenCount = 0;
            }
            int chunk = Math.Min(data.Length - offset, maxPayload);
            int index = flow.OpenCount;
            uint seq = flow.NextBlockId * (uint)_blockK + (uint)index;
            int boff = index * _symbolBytes;
            LucWire.WriteU16(flow.OpenBlockBuf!, boff, (ushort)chunk);
            data.Slice(offset, chunk).CopyTo(flow.OpenBlockBuf.AsSpan(boff + 2));
            flow.OpenCount++;
            if (flow.OpenCount == 1) flow.OpenBlockStartUs = nowUs;
            flow.StreamSentPayloadBytes += chunk;
            flow.History ??= new Dictionary<uint, byte[]>();
            flow.HistoryOrder ??= new Queue<HistoryEntry>();
            flow.History[seq] = data.Slice(offset, chunk).ToArray();
            flow.HistoryOrder.Enqueue(new HistoryEntry(seq, flow.StreamSentPayloadBytes));
            Stats.AppStreamBytesAccepted += chunk;
            offset += chunk;
            if (flow.OpenCount == _blockK) SealBlock(flow, nowUs);
        }
        if (offset > 0) DrainOutbound(nowUs);
        return offset;
    }

    /// <summary>Marks the end of a Stream flow send direction, flushing a partial block and sending Fin (retransmitted until FinAck).</summary>
    public void CompleteStream(uint flowId, long nowUs)
    {
        if (!_flows.TryGetValue(flowId, out FlowState? flow) || flow.State != FlowLifecycle.Open || flow.Kind != LucFlowKind.Stream || flow.FinSent) return;
        if (flow.OpenCount > 0) SealBlock(flow, nowUs);
        flow.FinSent = true;
        flow.LocalFinBlockCount = flow.NextBlockId;
        SendFin(flow, false, nowUs);
        flow.FinLastSentUs = nowUs;
    }

    private void SendFin(FlowState flow, bool ack, long nowUs)
    {
        SendProtectedFrame(LucFrameType.Fin, ack ? LucFrameFlags.FinAck : LucFrameFlags.None, ReadOnlySpan<byte>.Empty, flow.FlowId, ack ? flow.StreamFinBlockCount : flow.LocalFinBlockCount, 0, nowUs);
    }

    /// <summary>Closes a flow locally and informs the peer (Reset with a code when non-zero, otherwise Close).</summary>
    public void CloseFlow(uint flowId, long nowUs, uint code = 0)
    {
        if (!_flows.TryGetValue(flowId, out FlowState? flow)) return;
        if (flow.State == FlowLifecycle.Open)
        {
            if (code != 0)
            {
                Span<byte> body = stackalloc byte[4];
                LucWire.WriteU32(body, 0, code);
                SendProtectedFrame(LucFrameType.Reset, 0, body, flowId, 0, 0, nowUs);
            }
            else
            {
                SendProtectedFrame(LucFrameType.Close, 0, ReadOnlySpan<byte>.Empty, flowId, 0, 0, nowUs);
            }
        }
        RemoveFlow(flow, code);
    }

    private void RemoveFlow(FlowState flow, uint code)
    {
        if (flow.State == FlowLifecycle.Closed) return;
        flow.State = FlowLifecycle.Closed;
        _flows.Remove(flow.FlowId);
        if (flow.OpenBlockBuf != null) { ArrayPool<byte>.Shared.Return(flow.OpenBlockBuf); flow.OpenBlockBuf = null; }
        if (flow.RecvBlocks != null)
        {
            foreach (RecvBlock block in flow.RecvBlocks.Values) FreeRecvBlockBuffers(block);
            flow.RecvBlocks.Clear();
        }
        if (flow.SentBlocks != null)
        {
            foreach (SentBlockRec rec in flow.SentBlocks.Values) _inflightBlockBytes -= rec.BytesCommitted;
            flow.SentBlocks.Clear();
        }
        if (_inflightBlockBytes < 0) _inflightBlockBytes = 0;
        Stats.FlowsClosed++;
        FlowClosed?.Invoke(flow.FlowId, code);
    }

    private void SealBlock(FlowState flow, long nowUs)
    {
        int kActual = flow.OpenCount;
        if (kActual <= 0) return;
        byte[] dataBuf = flow.OpenBlockBuf!;
        flow.OpenBlockBuf = null;
        flow.OpenCount = 0;
        flow.OpenBlockStartUs = 0;
        int r = 0;
        if (_options.FecEnabled) r = LucFec.ChooseParity(kActual, _lossEstimator.Estimate, _options.TargetResidual, _options.MaxParityR, _options.MaxOverheadRatio);
        byte[]? parityBuf = null;
        if (r > 0)
        {
            parityBuf = ArrayPool<byte>.Shared.Rent(r * _symbolBytes);
            LucFec.Encode(_blockK, r, _symbolBytes, dataBuf.AsSpan(0, _blockK * _symbolBytes), parityBuf.AsSpan(0, r * _symbolBytes));
        }
        uint blockId = flow.NextBlockId++;
        long blockBytes = (long)(kActual + r) * FrameWireBytes;
        // Inflight is only accounting for congestion control; feedback frames are best-effort, so a
        // missing block report must retire promptly (3 SRTT) instead of pinning cwnd for seconds.
        long timeoutUs = Math.Max(_options.SenderBlockTimeoutMinUs, 3L * Math.Max(_controller.SrttUs, 50_000));
        var rec = new SentBlockRec { Flow = flow, BlockId = blockId, KActual = kActual, R = r, BytesCommitted = blockBytes, CreatedUs = nowUs, DeadlineUs = nowUs + timeoutUs };
        flow.SentBlocks ??= new Dictionary<uint, SentBlockRec>();
        flow.SentBlocks[blockId] = rec;
        _inflightBlockBytes += blockBytes;
        _sentTimeouts.Enqueue(rec, rec.DeadlineUs);
        if (flow.Kind == LucFlowKind.Stream)
        {
            flow.SentBlockMeta ??= new Dictionary<uint, SentBlockMeta>();
            flow.SentBlockMeta[blockId] = new SentBlockMeta(kActual, r);
            flow.BlockRemainingUnits ??= new Dictionary<uint, int>();
            flow.BlockRemainingUnits[blockId] = kActual;
        }
        _pendingBlocks.Enqueue(new PendingBlock { Flow = flow, BlockId = blockId, KActual = kActual, R = r, DataBuf = dataBuf, ParityBuf = parityBuf, Rec = rec });
        Stats.BlocksSealed++;
        Stats.ParitySymbolsEncoded += r;
        Stats.FlushedBlocks += (kActual < _blockK) ? 1 : 0;
        DrainOutbound(nowUs);
    }

    private void RecordSendTime(FlowState flow, uint seq, long nowUs)
    {
        flow.EnsureSendRings(_options.RttRingSize);
        int index = (int)(seq & (uint)(_options.RttRingSize - 1));
        if (flow.SendSeqRing![index] == seq && flow.SendTimeRing![index] != 0) return;
        flow.SendSeqRing[index] = seq;
        flow.SendTimeRing![index] = nowUs + 1;
    }

    private bool TryGetSendTime(FlowState flow, uint seq, out long sentUs)
    {
        sentUs = 0;
        if (flow.SendTimeRing == null) return false;
        int index = (int)(seq & (uint)(_options.RttRingSize - 1));
        if (flow.SendSeqRing![index] != seq) return false;
        long stored = flow.SendTimeRing[index];
        if (stored == 0) return false;
        sentUs = stored - 1;
        return true;
    }

    private void SendDataFrame(PendingBlock pb, int index, long nowUs)
    {
        uint seq = pb.BlockId * (uint)_blockK + (uint)index;
        uint aux = (uint)pb.KActual | ((uint)pb.R << 8);
        RecordSendTime(pb.Flow, seq, nowUs);
        Span<byte> body = pb.DataBuf.AsSpan(index * _symbolBytes, _symbolBytes);
        SendProtectedFrame(LucFrameType.Data, 0, body, pb.Flow.FlowId, seq, aux, nowUs);
        Stats.DataFramesSent++;
        Stats.DataBytesSentWire += FrameWireBytes;
    }

    private void SendParityFrame(PendingBlock pb, int parityIndex, long nowUs)
    {
        uint aux = (uint)parityIndex | ((uint)pb.KActual << 8) | ((uint)pb.R << 16);
        ReadOnlySpan<byte> body = pb.ParityBuf.AsSpan(parityIndex * _symbolBytes, _symbolBytes);
        SendProtectedFrame(LucFrameType.Parity, 0, body, pb.Flow.FlowId, pb.BlockId, aux, nowUs);
        Stats.ParityFramesSent++;
        Stats.ParityBytesSentWire += FrameWireBytes;
    }

    private void SendRetransmit(RetransmitItem item, byte[] payload, long nowUs)
    {
        _flows.TryGetValue(item.FlowId, out FlowState? flow);
        int kActual = _blockK;
        int rPlanned = 0;
        if (flow?.SentBlockMeta != null && flow.SentBlockMeta.TryGetValue(item.Seq / (uint)_blockK, out SentBlockMeta meta)) { kActual = meta.KActual; rPlanned = meta.R; }
        int bodyLen = _symbolBytes;
        Span<byte> body = _txScratch.AsSpan(LucProtocol.HeaderLength, bodyLen);
        body.Clear();
        LucWire.WriteU16(body, 0, (ushort)Math.Min(payload.Length, ushort.MaxValue));
        payload.AsSpan(0, Math.Min(payload.Length, bodyLen - 2)).CopyTo(body.Slice(2));
        uint aux = (uint)kActual | ((uint)rPlanned << 8);
        SendProtectedFrame(LucFrameType.Data, LucFrameFlags.DataRetransmit, body, item.FlowId, item.Seq, aux, nowUs);
        Stats.DataFramesSent++;
        Stats.RetransmitFramesSent++;
        Stats.DataBytesSentWire += FrameWireBytes;
    }

    private void UpdatePacerRate(long nowUs)
    {
        double rateBps = _controller.PacingRateBps;
        if (Math.Abs(rateBps - _lastPacerRateBps) > 1000.0)
        {
            _pacer.SetRate(Math.Max(1.0, rateBps / 8.0), nowUs);
            _lastPacerRateBps = rateBps;
        }
    }

    /// <summary>Transmits queued DATA/PARITY/retransmit frames under the pacing token bucket.</summary>
    public void DrainOutbound(long nowUs)
    {
        if (_dead || _pendingBlocks.Count == 0 && _retransmits.Count == 0) return;
        UpdatePacerRate(nowUs);
        while (_retransmits.Count > 0)
        {
            RetransmitItem item = _retransmits.Peek();
            if (!_flows.TryGetValue(item.FlowId, out FlowState? flow) || flow.State != FlowLifecycle.Open || flow.History == null || !flow.History.TryGetValue(item.Seq, out byte[]? payload))
            {
                _retransmits.Dequeue();
                continue;
            }
            if (!_pacer.TryConsume(FrameWireBytes, nowUs)) break;
            _retransmits.Dequeue();
            SendRetransmit(item, payload, nowUs);
        }
        while (_pendingBlocks.Count > 0)
        {
            PendingBlock pb = _pendingBlocks.Peek();
            while (pb.DataCursor < pb.KActual)
            {
                if (!_pacer.TryConsume(FrameWireBytes, nowUs)) return;
                SendDataFrame(pb, pb.DataCursor, nowUs);
                pb.DataCursor++;
            }
            while (pb.ParityCursor < pb.R)
            {
                if (!_pacer.TryConsume(FrameWireBytes, nowUs)) return;
                SendParityFrame(pb, pb.ParityCursor, nowUs);
                pb.ParityCursor++;
            }
            _pendingBlocks.Dequeue();
            ArrayPool<byte>.Shared.Return(pb.DataBuf);
            if (pb.ParityBuf != null) ArrayPool<byte>.Shared.Return(pb.ParityBuf);
        }
    }

    /// <summary>Microseconds until the next pacer-induced send opportunity, or 0 when a frame can be sent now; -1 when nothing is queued.</summary>
    public long OutboundWaitUs(long nowUs)
    {
        if (_retransmits.Count == 0 && _pendingBlocks.Count == 0) return -1;
        UpdatePacerRate(nowUs);
        return _pacer.WaitUs(FrameWireBytes, nowUs);
    }

    private void SendHello(long nowUs)
    {
        Span<byte> body = stackalloc byte[28];
        LucWire.WriteU64(body, 0, _clientNonce);
        LucWire.WriteU16(body, 8, (ushort)_symbolBytes);
        body[10] = (byte)_blockK;
        body[11] = 0;
        _helloTag = LucHandshakeCrypto.HelloTag(_options.Psk, _sessionId, _clientNonce, (ushort)_symbolBytes, (byte)_blockK);
        _helloTag.CopyTo(body.Slice(12, 16));
        SendRawFrame(LucFrameType.Hello, 0, body, 0, 0, 0, nowUs, protectedFrame: false);
    }

    private void SendAccept(long nowUs, byte status, ulong clientNonce, ulong serverNonce)
    {
        Span<byte> body = stackalloc byte[36];
        body[0] = status;
        body[1] = (byte)_blockK;
        LucWire.WriteU16(body, 2, (ushort)_symbolBytes);
        LucWire.WriteU64(body, 4, clientNonce);
        LucWire.WriteU64(body, 12, serverNonce);
        byte[] tag = LucHandshakeCrypto.AcceptTag(_options.Psk, _sessionId, status, (byte)_blockK, (ushort)_symbolBytes, clientNonce, serverNonce);
        tag.CopyTo(body.Slice(20, 16));
        SendRawFrame(LucFrameType.Accept, 0, body, 0, 0, 0, nowUs, protectedFrame: false);
        _acceptLastSentUs = nowUs;
    }

    private void SendConfirm(long nowUs)
    {
        Span<byte> body = stackalloc byte[32];
        LucWire.WriteU64(body, 0, _clientNonce);
        LucWire.WriteU64(body, 8, _serverNonce);
        byte[] tag = LucHandshakeCrypto.ConfirmTag(_options.Psk, _sessionId, _clientNonce, _serverNonce);
        tag.CopyTo(body.Slice(16, 16));
        SendRawFrame(LucFrameType.Confirm, 0, body, 0, 0, 0, nowUs, protectedFrame: false);
        _confirmLastSentUs = nowUs;
    }

    private void SendPing(long nowUs)
    {
        Span<byte> body = stackalloc byte[8];
        LucWire.WriteU64(body, 0, (ulong)nowUs);
        SendProtectedFrame(LucFrameType.Ping, 0, body, 0, 0, 0, nowUs);
        _lastPingSentUs = nowUs;
        Stats.PingSent++;
    }

    private void SendPong(ulong echo, long nowUs)
    {
        Span<byte> body = stackalloc byte[8];
        LucWire.WriteU64(body, 0, echo);
        SendProtectedFrame(LucFrameType.Pong, 0, body, 0, 0, 0, nowUs);
        Stats.PongSent++;
    }

    private void SendNack(FlowState flow, uint blockId, ulong missingMask, long nowUs)
    {
        Span<byte> body = stackalloc byte[12];
        LucWire.WriteU32(body, 0, blockId);
        LucWire.WriteU64(body, 4, missingMask);
        SendProtectedFrame(LucFrameType.Nack, 0, body, flow.FlowId, blockId, 0, nowUs);
        Stats.NacksSent++;
    }

    private void SendProtectedFrame(LucFrameType type, byte flags, ReadOnlySpan<byte> body, uint flowId, uint seq, uint aux, long nowUs)
    {
        if (_dead || !_established || _txProtector == null) return;
        if (_useAead && !PrepareEpochForSend(nowUs)) return;
        SendRawFrame(type, flags, body, flowId, seq, aux, nowUs, protectedFrame: true);
    }

    /// <summary>
    /// Rotates the sender key before the 32-bit wire sequence reaches its ceiling: emits an authenticated
    /// Rekey frame under the old epoch, switches to epoch+1 for all subsequent frames, and keeps the old
    /// protector until the peer acknowledges the new receive epoch with RekeyAck. While unacknowledged the
    /// Rekey frame is retransmitted idempotently under the old key (bounded by idle timeout, not by a fixed
    /// timer), so losing Rekey for seconds cannot strand the session in mismatched epochs. Fails the session
    /// closed if no further epoch or wire sequence is available, so an AEAD nonce is never reused.
    /// </summary>
    private bool PrepareEpochForSend(long nowUs)
    {
        if (_txProtector == null) return false;
        if (_txWireSeq - _txEpochStartWireSeq >= _options.RekeyThresholdPackets)
        {
            if (_txEpoch == uint.MaxValue)
            {
                Fail("rekey epoch exhausted; refusing AEAD nonce reuse");
                return false;
            }
            if (_prevTxProtector != null)
            {
                Fail("previous rekey was not acknowledged; refusing concurrent key rotation");
                return false;
            }
            uint newEpoch = _txEpoch + 1;
            byte[] body = new byte[4];
            LucWire.WriteU32(body, 0, newEpoch);
            if (!SendRekeyWith(_txProtector, _txEpoch, newEpoch, nowUs)) return false;
            _prevTxProtector = _txProtector;
            _txProtector = CreateDirectionProtector(serverToClient: !_isClient, newEpoch);
            _txEpoch = newEpoch;
            _txEpochStartWireSeq = _txWireSeq;
            _rekeyNewEpoch = newEpoch;
            _rekeyLastResendUs = nowUs;
            Stats.RekeysSent++;
        }
        else if (_prevTxProtector != null && _txEpoch > 0 && nowUs - _rekeyLastResendUs >= _options.RekeyRetransmitUs)
        {
            if (!SendRekeyWith(_prevTxProtector, _txEpoch - 1, _rekeyNewEpoch, nowUs)) return false;
            _rekeyLastResendUs = nowUs;
            Stats.RekeyRetransmits++;
        }
        if (_txWireSeq >= uint.MaxValue - 1)
        {
            Fail("wire sequence exhausted; refusing AEAD nonce reuse");
            return false;
        }
        return true;
    }

    /// <summary>Sends an authenticated acknowledgement (under our TX key) that the peer's epoch was installed.</summary>
    private void SendRekeyAck(uint ackEpoch, long nowUs)
    {
        Span<byte> body = stackalloc byte[4];
        LucWire.WriteU32(body, 0, ackEpoch);
        SendProtectedFrame(LucFrameType.Rekey, LucFrameFlags.RekeyAck, body, 0, 0, 0, nowUs);
        if (!_dead) Stats.RekeyAcksSent++;
    }

    private bool SendRekeyWith(IPacketProtector protector, uint epoch, uint newEpoch, long nowUs)
    {
        if (_dead || _txWireSeq >= uint.MaxValue - 1)
        {
            Fail("wire sequence exhausted; refusing AEAD nonce reuse");
            return false;
        }
        int bodyLen = 4;
        int total = LucProtocol.HeaderLength + bodyLen + _txTagBytes;
        uint wireSeq = _txWireSeq++;
        LucFrameHeader.WriteHeader(_txScratch, LucFrameType.Rekey, 0, bodyLen, _sessionId, 0, 0, 0, wireSeq);
        LucWire.WriteU32(_txScratch.AsSpan(LucProtocol.HeaderLength, bodyLen), 0, newEpoch);
        protector.Seal(_sessionId, epoch, wireSeq, _txScratch.AsSpan(0, total), LucProtocol.HeaderLength, bodyLen);
        // Old-epoch Rekey retransmissions consume old-epoch wireSeq values only; they must not count
        // toward the new epoch's rotation budget (otherwise a long unacknowledged rotation would trip
        // the next rotation threshold long before 2^29 new-epoch frames).
        if (epoch != _txEpoch) _txEpochStartWireSeq = _txWireSeq;
        Stats.PacketsSent++;
        Stats.BytesSentWire += total;
        _sendFrame(_txScratch.AsSpan(0, total), nowUs);
        return true;
    }

    private IPacketProtector CreateDirectionProtector(bool serverToClient, uint epoch)
    {
        (byte[] c2s, byte[] s2c) = LucHandshakeCrypto.DeriveAeadKeys(_options.Psk, _sessionId, _clientNonce, _serverNonce, epoch);
        return new AesGcmPacketProtector(serverToClient ? s2c : c2s);
    }

    private static void DisposeProtector(IPacketProtector? protector)
    {
        if (protector == null || ReferenceEquals(protector, NullPacketProtector.Instance)) return;
        if (protector is IDisposable disposable) disposable.Dispose();
    }

    private void SendRawFrame(LucFrameType type, byte flags, ReadOnlySpan<byte> body, uint flowId, uint seq, uint aux, long nowUs, bool protectedFrame)
    {
        if (_dead) return;
        int bodyLen = body.Length;
        int tagBytes = protectedFrame ? _txTagBytes : 0;
        int total = LucProtocol.HeaderLength + bodyLen + tagBytes;
        if (total > _txScratch.Length) throw new InvalidOperationException("LUC frame exceeds scratch buffer.");
        if (!_isClient && !_established)
        {
            // Anti-amplification: never send more than 3x received before Confirm authenticates the peer.
            if (_bytesSentBeforeConfirm + total > _bytesReceivedBeforeConfirm * LucProtocol.AntiAmplificationFactor)
            {
                Stats.AntiAmplificationBlocked++;
                return;
            }
            _bytesSentBeforeConfirm += total;
        }
        if (protectedFrame && _txWireSeq >= uint.MaxValue - 1)
        {
            Fail("wire sequence exhausted; refusing AEAD nonce reuse");
            return;
        }
        uint wireSeq = _txWireSeq++;
        LucFrameHeader.WriteHeader(_txScratch, type, flags, bodyLen, _sessionId, flowId, seq, aux, wireSeq);
        body.CopyTo(_txScratch.AsSpan(LucProtocol.HeaderLength, bodyLen));
        if (protectedFrame)
        {
            _txProtector!.Seal(_sessionId, _txEpoch, wireSeq, _txScratch.AsSpan(0, total), LucProtocol.HeaderLength, bodyLen);
        }
        Stats.PacketsSent++;
        Stats.BytesSentWire += total;
        _sendFrame(_txScratch.AsSpan(0, total), nowUs);
    }

    private bool Establish(long nowUs, bool isServer, ulong clientNonce, ulong serverNonce)
    {
        _clientNonce = clientNonce;
        _serverNonce = serverNonce;
        if (_useAead)
        {
            _txEpoch = 0;
            _rxEpoch = 0;
            _txEpochStartWireSeq = _txWireSeq;
            _prevTxProtector = null;
            _prevRxProtector = null;
            _replay = new ReplayWindow256();
            _prevReplay = new ReplayWindow256();
            _txProtector = CreateDirectionProtector(serverToClient: isServer, 0);
            _rxProtector = CreateDirectionProtector(serverToClient: !isServer, 0);
            _txTagBytes = LucProtocol.AeadTagLength;
            _rxTagBytes = LucProtocol.AeadTagLength;
        }
        else
        {
            _txProtector = NullPacketProtector.Instance;
            _rxProtector = NullPacketProtector.Instance;
            _txTagBytes = 0;
            _rxTagBytes = 0;
        }
        _established = true;
        _state = SessionState.Established;
        _stateStartUs = nowUs;
        _lastHeardUs = nowUs;
        Stats.HandshakeCompleted = true;
        return true;
    }

    private void Fail(string reason)
    {
        if (_dead) return;
        _failureReason = reason;
        _dead = true;
        _state = SessionState.Failed;
        Stats.HandshakeFailed = true;
        CloseAllFlows(0);
    }

    private void CloseAllFlows(uint code)
    {
        if (_flows.Count == 0) return;
        var list = new List<FlowState>(_flows.Values);
        foreach (FlowState flow in list) RemoveFlow(flow, code);
    }

    /// <summary>Closes the session locally and informs the peer with a best-effort Close frame.</summary>
    public void Shutdown(long nowUs)
    {
        if (_dead) return;
        if (_established) SendProtectedFrame(LucFrameType.Close, 0, ReadOnlySpan<byte>.Empty, 0, 0, 0, nowUs);
        _dead = true;
        _state = SessionState.Closed;
        CloseAllFlows(0);
        ReleaseProtectors();
    }

    private void ReleaseProtectors()
    {
        DisposeProtector(_prevTxProtector);
        DisposeProtector(_prevRxProtector);
        DisposeProtector(_txProtector);
        DisposeProtector(_rxProtector);
        _prevTxProtector = null;
        _prevRxProtector = null;
        _txProtector = null;
        _rxProtector = null;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _dead = true;
        CloseAllFlows(0);
        ReleaseProtectors();
        while (_pendingBlocks.Count > 0)
        {
            PendingBlock pb = _pendingBlocks.Dequeue();
            ArrayPool<byte>.Shared.Return(pb.DataBuf);
            if (pb.ParityBuf != null) ArrayPool<byte>.Shared.Return(pb.ParityBuf);
        }
    }

    /// <summary>Drives timers: handshake/handshake retries, block flush, deadlines, feedback, control retries, timeouts and CC rounds.</summary>
    public void Tick(long nowUs)
    {
        if (_dead) return;
        long lossAgeMs = (nowUs - _lastLossAgeUs) / 1000;
        if (lossAgeMs > 0) { _lossEstimator.Age(lossAgeMs); _randomLossEstimator.Age(lossAgeMs); _lastLossAgeUs = nowUs; }

        if (_state == SessionState.ClientHelloSent)
        {
            if (nowUs - _stateStartUs >= _options.HandshakeTimeoutUs) { Fail("hello timeout"); return; }
            if (nowUs - _helloLastSentUs >= _options.HandshakeRetransmitUs) { SendHello(nowUs); _helloLastSentUs = nowUs; Stats.HandshakeRetransmits++; }
        }
        else if (_state == SessionState.ClientConfirmSent)
        {
            if (!_peerProven && nowUs - _stateStartUs >= _options.HandshakeTimeoutUs) { Fail("confirm timeout"); return; }
            if (!_peerProven && nowUs - _confirmLastSentUs >= _options.HandshakeRetransmitUs) { SendConfirm(nowUs); Stats.HandshakeRetransmits++; }
        }
        else if (_state == SessionState.ServerAcceptSent)
        {
            if (nowUs - _stateStartUs >= _options.HandshakeTimeoutUs) { Fail("accept timeout"); return; }
        }

        // Sender block accounting timeouts (covers lost Feedback frames).
        while (_sentTimeouts.TryPeek(out SentBlockRec? rec, out long due) && due <= nowUs)
        {
            _sentTimeouts.Dequeue();
            if (rec.Flow.SentBlocks != null && rec.Flow.SentBlocks.Remove(rec.BlockId))
            {
                _inflightBlockBytes -= rec.BytesCommitted;
                Stats.SenderBlockTimeouts++;
            }
        }
        if (_inflightBlockBytes < 0) _inflightBlockBytes = 0;

        if (_flows.Count > 0)
        {
            List<uint>? remove = null;
            foreach (FlowState flow in _flows.Values)
            {
                // Receiver deadlines first (may emit NACK/feedback).
                if (flow.RecvDeadlines != null && flow.RecvDeadlines.Count > 0)
                {
                    while (flow.RecvDeadlines.TryPeek(out RecvBlock? block, out long blockDue) && blockDue <= nowUs)
                    {
                        flow.RecvDeadlines.Dequeue();
                        if (!block.Settled && block.DeadlineUs == blockDue) SettleFailedBlock(block, nowUs);
                    }
                }
                if (flow.State == FlowLifecycle.Opening)
                {
                    if (nowUs - flow.CreatedUs >= _options.HandshakeTimeoutUs) { remove ??= new List<uint>(); remove.Add(flow.FlowId); continue; }
                    if (nowUs - flow.LastOpenSentUs >= _options.ControlRetransmitUs) { SendOpen(flow, nowUs); flow.LastOpenSentUs = nowUs; Stats.ControlRetransmits++; }
                    continue;
                }
                if (flow.State != FlowLifecycle.Open) continue;
                if (flow.Kind == LucFlowKind.Stream && flow.Repairs != null && flow.Repairs.Count > 0)
                {
                    List<uint>? done = null;
                    foreach ((uint repairBlockId, RepairState repair) in flow.Repairs)
                    {
                        if (repairBlockId < flow.StreamNextDeliverSeq / (uint)_blockK || repair.MissingMask == 0) { done ??= new List<uint>(); done.Add(repairBlockId); continue; }
                        if (nowUs >= repair.NextRetryUs)
                        {
                            SendNack(flow, repairBlockId, repair.MissingMask, nowUs);
                            repair.NextRetryUs = nowUs + _options.NackRetryIntervalUs;
                        }
                    }
                    if (done != null) foreach (uint id in done) flow.Repairs.Remove(id);
                }
                if (flow.Kind == LucFlowKind.Stream && flow.StreamFinReceived && !flow.RecvComplete && nowUs >= flow.NextGapNackUs)
                {
                    SendMissingBlockNacks(flow, nowUs);
                    flow.NextGapNackUs = nowUs + _options.NackRetryIntervalUs;
                }
                if (flow.OpenCount > 0 && nowUs - flow.OpenBlockStartUs >= _options.BlockFlushUs) SealBlock(flow, nowUs);
                if (flow.Kind == LucFlowKind.Stream && flow.FinSent && !flow.FinAcked && nowUs - flow.FinLastSentUs >= _options.ControlRetransmitUs)
                {
                    SendFin(flow, false, nowUs);
                    flow.FinLastSentUs = nowUs;
                    Stats.ControlRetransmits++;
                }
                if (flow.Kind == LucFlowKind.Stream && flow.StreamFinReceived && flow.RecvComplete && nowUs - flow.FinAckLastSentUs >= _options.ControlRetransmitUs)
                {
                    // FinAck is idempotent and must survive loss: keep answering until the peer stops retrying Fin.
                    SendFin(flow, true, nowUs);
                    flow.FinAckLastSentUs = nowUs;
                    Stats.FinAckRetransmits++;
                }
                FlushFeedback(flow, nowUs, force: false);
            }
            if (remove != null)
            {
                foreach (uint id in remove)
                {
                    if (_flows.TryGetValue(id, out FlowState? flow)) RemoveFlow(flow, 1);
                }
            }
        }

        if (_established)
        {
            if (_options.IdleTimeoutUs > 0 && nowUs - _lastHeardUs >= _options.IdleTimeoutUs)
            {
                Stats.IdleTimeouts++;
                Fail("idle timeout");
                return;
            }
            if (_state == SessionState.ClientConfirmSent && _peerProven) _state = SessionState.Established;
            if (_useAead && _prevTxProtector != null) PrepareEpochForSend(nowUs);
            if (!_dead && nowUs - _lastPingSentUs >= _options.PingIntervalUs) SendPing(nowUs);
        }
        if (_controller.OnTick(nowUs, _inflightBlockBytes)) UpdatePacerRate(nowUs);
        SyncLossNormalizationState(nowUs);
        DrainOutbound(nowUs);
    }

    /// <summary>Snapshot of controller-provided hints for drivers; -1 when no wake-up is needed.</summary>
    public long NextDueUs(long nowUs)
    {
        long best = long.MaxValue;
        long waitOutbound = OutboundWaitUs(nowUs);
        if (waitOutbound >= 0) best = Math.Min(best, nowUs + waitOutbound);
        if (_state == SessionState.ClientHelloSent) best = Math.Min(best, _helloLastSentUs + _options.HandshakeRetransmitUs);
        if (_state == SessionState.ClientConfirmSent && !_peerProven) best = Math.Min(best, _confirmLastSentUs + _options.HandshakeRetransmitUs);
        if (_flows.Count > 0)
        {
            foreach (FlowState flow in _flows.Values)
            {
                if (flow.State == FlowLifecycle.Opening) best = Math.Min(best, flow.LastOpenSentUs + _options.ControlRetransmitUs);
                if (flow.State != FlowLifecycle.Open) continue;
                if (flow.OpenCount > 0) best = Math.Min(best, flow.OpenBlockStartUs + _options.BlockFlushUs);
                if (flow.RecvDeadlines != null && flow.RecvDeadlines.TryPeek(out _, out long due)) best = Math.Min(best, due);
                if (flow.PendingFeedback != null && flow.PendingFeedback.Count > 0)
                    best = Math.Min(best, flow.PendingFeedback.Count >= _options.MaxFeedbackEntriesPerFrame ? nowUs : flow.LastFeedbackSentUs + _options.FeedbackMinIntervalUs);
                else if (flow.HasPendingEcho)
                    best = Math.Min(best, flow.LastFeedbackSentUs + _options.FeedbackMinIntervalUs);
                if (flow.Kind == LucFlowKind.Stream && flow.FinSent && !flow.FinAcked) best = Math.Min(best, flow.FinLastSentUs + _options.ControlRetransmitUs);
                if (flow.Kind == LucFlowKind.Stream && flow.StreamFinReceived && flow.RecvComplete) best = Math.Min(best, flow.FinAckLastSentUs + _options.ControlRetransmitUs);
                if (flow.Kind == LucFlowKind.Stream && flow.Repairs != null)
                {
                    foreach (RepairState repair in flow.Repairs.Values) best = Math.Min(best, repair.NextRetryUs);
                }
                if (flow.Kind == LucFlowKind.Stream && flow.StreamFinReceived && !flow.RecvComplete) best = Math.Min(best, flow.NextGapNackUs);
            }
        }
        if (_established) best = Math.Min(best, _lastPingSentUs + _options.PingIntervalUs);
        if (_established && _prevTxProtector != null) best = Math.Min(best, _rekeyLastResendUs + _options.RekeyRetransmitUs);
        if (_sentTimeouts.TryPeek(out _, out long recDue)) best = Math.Min(best, recDue);
        best = Math.Min(best, _controller.NextRoundDueUs);
        return best == long.MaxValue ? -1 : Math.Max(nowUs, best);
    }
}

/// <summary>Mutable session-level counters exposed for tests, reports and integration diagnostics.</summary>
public sealed class LucSessionStats
{
    public long PacketsSent, PacketsReceived, BytesSentWire, BytesReceivedWire;
    public long PacketsMalformed, PacketsDroppedAuth, PacketsDroppedReplay, PacketsDroppedSession, PacketsDroppedUnknownFlow, PacketsDroppedOverflow;
    public long DuplicateSymbols, LatePackets, AntiAmplificationBlocked, AuthFailures;
    public long AppDatagramsAccepted, AppDatagramsDelivered, AppBytesAccepted, AppBytesDelivered, StreamBytesDelivered;
    public long AppStreamBytesAccepted;
    public long DataFramesSent, ParityFramesSent, RetransmitFramesSent, DataBytesSentWire, ParityBytesSentWire;
    public long DataFramesReceived, ParityFramesReceived;
    public long BlocksSealed, FlushedBlocks, BlocksDecoded, BlocksAllData, BlocksFailed, BlocksSettled, FecRecoveredUnits, FecFailedUnits;
    public long ParitySymbolsEncoded;
    public long FeedbackSent, FeedbackReceived, NacksSent, NacksReceived, RetransmitFramesReceived;
    public long PingSent, PongSent, OpenAcksSent, FlowsRequested, FlowsOpened, FlowsRejected, FlowsClosed;
    public long HandshakeRetransmits, ControlRetransmits, SenderBlockTimeouts, BackpressureRejections, SenderBlockReports;
    public long RekeysSent, RekeysReceived, RekeyRetransmits, RekeyAcksSent, RekeyAcksReceived, FinAckRetransmits, IdleTimeouts;
    public bool HandshakeCompleted, HandshakeFailed;
    public readonly List<long> RttSamplesUs = new();
    public void AddRtt(long rttUs, int cap = 200_000) { if (RttSamplesUs.Count < cap) RttSamplesUs.Add(rttUs); }
}
