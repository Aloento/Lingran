using System.Numerics;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// CDRL/HARQ sender kernel for one TCP flow direction. Bytestream Write/CompleteWrite
/// calls are split into blocks of k data symbols (immediately sent as DATA), closed by
/// k/full-block, BlockFlushMs, or EOF, then repaired with adaptive Cauchy parity. REPORT
/// frames drive additional parity (HARQ) and deadline-driven direct DATA retransmission.
/// The kernel is synchronous and caller-clocked via Tick(nowMs); it does not own QUIC I/O,
/// encryption, congestion control or a real timer loop. Available-send-credit gating and
/// timers are supplied by the QUIC-FEC/1 flow adapter.
/// </summary>
public sealed class CodedDatagramSender
{
    private const int MaxDirectRetransmits = 6;
    private const int MaxLossHistoryBlocks = 2048;
    private sealed class LossBlockInfo
    {
        public LossBlockInfo(uint blockId, int k, int initialParity, long closeTimeMs)
        {
            BlockId = blockId; K = k; InitialParity = initialParity; CloseTimeMs = closeTimeMs;
        }
        public uint BlockId { get; }
        public int K { get; }
        public int InitialParity { get; }
        public long CloseTimeMs { get; }
        public bool Sampled;
        public ulong DataStartedMask;
        public int ParityStartedHighWater;
        public long InitialOutputsStartedCausalMs = long.MinValue / 4;
    }
    private sealed class SendBlock
    {
        public SendBlock(uint blockId, int symbolBytes, int kMax, long openedAtMs)
        {
            BlockId = blockId;
            W = symbolBytes;
            Data = new byte[kMax * symbolBytes];
            DataLengths = new ushort[kMax];
            OpenedAtMs = openedAtMs;
        }
        public uint BlockId { get; }
        public int W { get; }
        public byte[] Data { get; }
        public ushort[] DataLengths { get; }
        public int KActual;
        public bool Closed;
        public long OpenedAtMs;
        public long CloseTimeMs;
        public long WallCloseTimeMs;
        public int ParitySentHighWater;
        public ulong DataStartedMask;
        public ulong PendingMissingMask;
        public long NextDirectRetransmitAtMs;
        public int DirectAttempts;
        public int InitialParity;
        public int ParityBudget;
        public bool HasSettledFeedback;
        public bool LossObserved;
        public long SettledAtMs;
        public long NextHarqAtMs;
        public int HarqRounds;
        public long LastHarqParitySentAtMs = -1;
    }

    private readonly uint _flowId;
    private readonly QuicFecOptions _options;
    private readonly FecDatagramSendCallback _sendDatagram;
    private readonly FecControlSendCallback _sendControl;
    private readonly int _kMax;
    private readonly int _rMax;
    private readonly int _maxSymbolBytes;
    private readonly int _symbolBytes;
    private readonly int _blockFlushMs;
    private readonly int _reportIntervalMs;
    private int _rttMs;
    private long _lastSyncSentMs = long.MinValue / 4;
    private long _lastEstimatorAgeMs = long.MinValue / 4;
    private readonly Dictionary<uint, LossBlockInfo> _lossHistory = new();
    private readonly Queue<uint> _lossHistoryOrder = new();
    private readonly HashSet<uint> _pendingInitialStart = new();
    private readonly byte[] _pending;
    private readonly byte[] _datagramScratch;
    private readonly byte[] _parityScratch;
    private readonly List<SendBlock> _unacked = new();
    private int _pendingCount;
    private long _pendingSinceMs;
    private uint _nextBlockId;
    private SendBlock? _openBlock;
    private bool _completed;
    private bool _aborted;
    private bool _peerAborted;
    private long _deliveredBytes;
    private long _sentAppBytes;
    private long _ackedDeliveredBytes;
    private readonly FecLossEstimator _lossEstimator;
    private readonly bool _deferRepairEncoding;
    private readonly bool _feedbackV2Negotiated;
    private readonly List<FecRepairJob> _deferredRepairs = new();
    private int _deferredRepairInFlight;
    private bool _deferredSyncRequested;
    private long _lastCausalEventMs = long.MinValue / 4;
    private bool _haveClosedBlock;
    private uint _lastBlockId;
    private ushort _lastSymbolIndex;
    private ushort _lastDataLength;
    private uint _cumulativeDeliveredBlockId;

    /// <summary>Creates a sender for one flow direction. Requires options.Enabled and negotiated TCP capability.</summary>
    public CodedDatagramSender(
        uint flowId,
        QuicFecOptions options,
        FecCapabilities negotiated,
        int symbolBytes,
        int srtMs,
        FecDatagramSendCallback sendDatagram,
        FecControlSendCallback sendControl,
        double initialLossProbability = 0.0,
        bool deferRepairEncoding = false)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(sendDatagram);
        ArgumentNullException.ThrowIfNull(sendControl);
        if (!options.Enabled) throw new InvalidOperationException("QUIC-FEC/1 is disabled by configuration (QuicFecOptions.Enabled=false).");
        options.Validate();
        if (negotiated.Validate() != FecProtocolError.None) throw new ArgumentException("Invalid negotiated capabilities.", nameof(negotiated));
        if (!negotiated.SupportsTcp) throw new InvalidOperationException("TCP FEC capability was not negotiated.");
        if (srtMs < 0) throw new ArgumentOutOfRangeException(nameof(srtMs));
        if (double.IsNaN(initialLossProbability) || initialLossProbability is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(initialLossProbability));
        _flowId = flowId;
        _options = options;
        _deferRepairEncoding = deferRepairEncoding;
        _feedbackV2Negotiated = negotiated.SupportsFeedbackV2;
        _sendDatagram = sendDatagram;
        _sendControl = sendControl;
        _kMax = Math.Min(options.MaxBlockK, negotiated.MaxBlockK);
        _rMax = Math.Min(options.MaxParityR, negotiated.MaxParityR);
        _maxSymbolBytes = Math.Min(options.MaxSymbolBytes, negotiated.MaxSymbolBytes);
        if (symbolBytes < 1 || symbolBytes > _maxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(symbolBytes), "symbolBytes must be between 1 and the negotiated maximum.");
        _symbolBytes = symbolBytes;
        _blockFlushMs = options.BlockFlushMs;
        _reportIntervalMs = options.ReportIntervalMs;
        _rttMs = srtMs;
        _pending = new byte[symbolBytes];
        _datagramScratch = new byte[QuicFecProtocol.DatagramHeaderLength + symbolBytes];
        _parityScratch = new byte[symbolBytes];
        _lossEstimator = new FecLossEstimator(initialLossProbability);
    }

    /// <summary>Current Wilson/burst-guard loss estimate in [0, 0.6].</summary>
    public double LossEstimate => _lossEstimator.Estimate;

    /// <summary>Current RTT in milliseconds used for settlement, freshness and retry gates.</summary>
    public int CurrentRttMs => _rttMs;

    /// <summary>Current wait between a transmission round and feedback that can reflect it.</summary>
    public long FeedbackRoundTripMs => Math.Max(20L, (long)_rttMs + _reportIntervalMs + 10L);

    /// <summary>Current base direct-retransmission deadline before exponential backoff.</summary>
    public long DirectRetransmitAfterMs => Math.Clamp(4L * _rttMs, 150L, 2000L);

    /// <summary>Updates the measured connection RTT used by subsequent gates (adapter calls periodically).</summary>
    public void UpdateRttMs(int rttMs)
    {
        if (rttMs < 0) throw new ArgumentOutOfRangeException(nameof(rttMs));
        _rttMs = Math.Min(rttMs, ushort.MaxValue);
        long feedback = FeedbackRoundTripMs;
        for (int i = 0; i < _unacked.Count; i++)
        {
            SendBlock block = _unacked[i];
            block.SettledAtMs = block.WallCloseTimeMs + feedback;
            if (block.NextDirectRetransmitAtMs < block.SettledAtMs) block.NextDirectRetransmitAtMs = block.SettledAtMs;
        }
    }

    /// <summary>
    /// Marks one DATA DATAGRAM as started by the transport (handed to MsQuic by the adapter).
    /// The caller must serialize this with other sender operations. Feedback that names a block
    /// whose initial transmission has not started is never admitted as loss evidence.
    /// </summary>
    public void MarkDataOutputStarted(uint blockId, ushort symbolIndex, long nowMs)
    {
        _ = nowMs;
        if (_aborted || _peerAborted) return;
        if (_lossHistory.TryGetValue(blockId, out LossBlockInfo? info))
        {
            if (symbolIndex < info.K)
            {
                info.DataStartedMask |= 1UL << symbolIndex;
            }
            NoteInitialTransmissionStarted(info, nowMs);
            TryFlushDeferredSync(nowMs);
            return;
        }
        SendBlock? open = _openBlock;
        if (open is not null && open.BlockId == blockId && symbolIndex < 64)
            open.DataStartedMask |= 1UL << symbolIndex;
        TryFlushDeferredSync(nowMs);
    }

    /// <summary>
    /// Marks one REPAIR DATAGRAM row as started by the transport. Initial and HARQ parity
    /// must be acknowledged here before feedback can admit a live sample/HARQ or trigger a
    /// direct retransmission for the block.
    /// </summary>
    public void MarkRepairOutputStarted(uint blockId, int k, int paritySeq, long nowMs)
    {
        _ = nowMs;
        if (_aborted || _peerAborted || paritySeq < 0) return;
        if (!_lossHistory.TryGetValue(blockId, out LossBlockInfo? info)) return;
        if (k > 0 && k != info.K) return;
        if (paritySeq + 1 > info.ParityStartedHighWater)
            info.ParityStartedHighWater = paritySeq + 1;
        NoteInitialTransmissionStarted(info, nowMs);
        TryFlushDeferredSync(nowMs);
    }

    /// <summary>REPORT_V2 snapshots accepted as fresh (diagnostics).</summary>
    public long FreshReportsAccepted { get; private set; }

    /// <summary>REPORT_V2 snapshots rejected as stale for HARQ/loss/absence processing (diagnostics).</summary>
    public long StaleReportsRejected { get; private set; }

    /// <summary>REPORT_V2 snapshots carrying no SYNC echo; only credit/cumulative release is applied (diagnostics).</summary>
    public long EchoLessReportsRejected { get; private set; }

    /// <summary>Age in milliseconds of the most recent REPORT_V2 relative to its echoed SYNC (diagnostics).</summary>
    public long LastReportAgeMs { get; private set; }

    /// <summary>Number of block loss observations fed to the estimator, including clean blocks (diagnostics).</summary>
    public long LossSamplesObserved { get; private set; }

    /// <summary>Lost/total of the most recent loss observation (diagnostics).</summary>
    public int LastObservedLost { get; private set; }

    /// <summary>Total symbols of the most recent loss observation (diagnostics).</summary>
    public int LastObservedTotal { get; private set; }

    /// <summary>Loss fraction of the most recent observation (diagnostics).</summary>
    public double LastObservedLoss => LastObservedTotal > 0 ? (double)LastObservedLost / LastObservedTotal : 0.0;

    /// <summary>Completed raw entries processed from REPORT_V2 (diagnostics).</summary>
    public long CompletedRawSamplesProcessed { get; private set; }

    /// <summary>Loss observations sourced from settled live REPORT_V2 entries (diagnostics).</summary>
    public long LiveEntrySamples { get; private set; }

    /// <summary>Loss observations sourced from completed raw REPORT_V2 entries (diagnostics).</summary>
    public long CompletedEntrySamples { get; private set; }

    /// <summary>Loss observations sourced from fresh-report absence inference (diagnostics).</summary>
    public long AbsenceSamples { get; private set; }

    /// <summary>Block id of the most recent loss observation (diagnostics).</summary>
    public uint LastSampledBlockId { get; private set; }

    /// <summary>Raw DATA count carried by the most recent live-entry loss sample (diagnostics).</summary>
    public int LastLiveRawData { get; private set; }

    /// <summary>Raw initial-parity count carried by the most recent live-entry loss sample (diagnostics).</summary>
    public int LastLiveRawParity { get; private set; }

    /// <summary>HARQ parity availability count on the most recent live-entry loss sample (diagnostics).</summary>
    public int LastLiveParityReceived { get; private set; }

    /// <summary>Missing DATA symbols on the most recent live-entry loss sample (diagnostics).</summary>
    public int LastLiveMissing { get; private set; }

    /// <summary>True when the most recently closed block's selected parity met TargetResidual (diagnostics).</summary>
    public bool LastPlannedTargetMet { get; private set; }

    /// <summary>Number of closed blocks whose bounded parity budget could not meet TargetResidual (diagnostics).</summary>
    public long TargetMisses { get; private set; }

    /// <summary>Current estimator window lost symbols (diagnostics).</summary>
    public long LossWindowLost => _lossEstimator.WindowLost;

    /// <summary>Current estimator window total symbols (diagnostics).</summary>
    public long LossWindowTotal => _lossEstimator.WindowTotal;

    /// <summary>Current decaying burst guard (diagnostics).</summary>
    public double LossBurstGuard => _lossEstimator.BurstGuard;

    /// <summary>Unique application bytes sent but not yet acknowledged as delivered by peer REPORT.</summary>
    public long InFlightBytes => Math.Max(0, _sentAppBytes - _ackedDeliveredBytes);

    /// <summary>Remaining per-flow application send credit in bytes before the peer must acknowledge delivery.</summary>
    public long AvailableSendCredit => Math.Max(0, _options.FlowWindowBytes - InFlightBytes);

    /// <summary>Repair count chosen for the most recently closed block.</summary>
    public int LastPlannedParity { get; private set; }

    /// <summary>True after CompleteWrite sent FIN.</summary>
    public bool IsCompleted => _completed;

    /// <summary>True after a local abort or a peer ABORT.</summary>
    public bool IsAborted => _aborted;

    /// <summary>Number of closed blocks still retained for retransmission/HARQ.</summary>
    public int UnackedBlockCount => _unacked.Count;

    /// <summary>Next sender block id to be allocated (diagnostics).</summary>
    public uint NextBlockId => _nextBlockId;

    /// <summary>Number of DATA symbols emitted including retransmissions (diagnostics).</summary>
    public long DataSymbolsSent { get; private set; }

    /// <summary>Number of REPAIR symbols emitted including HARQ additional parity (diagnostics).</summary>
    public long RepairSymbolsSent { get; private set; }

    /// <summary>Number of direct DATA retransmission attempts (diagnostics).</summary>
    public long DirectRetransmits { get; private set; }

    /// <summary>Initial repair symbols emitted at block close (diagnostics).</summary>
    public long InitialRepairSymbolsSent { get; private set; }

    /// <summary>Feedback-driven additional repair symbols emitted by HARQ (diagnostics).</summary>
    public long HarqRepairSymbolsSent { get; private set; }

    /// <summary>Number of HARQ rounds that emitted additional repair symbols (diagnostics).</summary>
    public long HarqRounds { get; private set; }

    /// <summary>Largest total number of repair rows sent for any block so far (diagnostics).</summary>
    public int MaxParitySentPerBlock { get; private set; }

    /// <summary>Number of direct DATA retransmission rounds performed (diagnostics).</summary>
    public long DirectRetransmitRounds { get; private set; }

    /// <summary>Number of local ABORT decisions caused by direct retransmission exhaustion (diagnostics).</summary>
    public long RetransmitExhaustionAborts { get; private set; }

    /// <summary>Number of REPORT control frames processed (diagnostics).</summary>
    public long ReportsReceived { get; private set; }

    /// <summary>Number of block entries contained in processed REPORT frames (diagnostics).</summary>
    public long ReportEntriesReceived { get; private set; }

    /// <summary>
    /// Upper bound on DATA datagrams the next <see cref="Tick"/> will emit for direct
    /// retransmission. I/O wrappers use it to bound their send queue before calling Tick.
    /// </summary>
    public int GetDueDirectRetransmitCount(long nowMs)
    {
        if (_aborted || _peerAborted || !_options.DirectRetransmitEnabled) return 0;
        int count = 0;
        for (int i = 0; i < _unacked.Count; i++)
        {
            SendBlock block = _unacked[i];
            if (!block.HasSettledFeedback || block.PendingMissingMask == 0 || nowMs < block.NextDirectRetransmitAtMs || nowMs < block.SettledAtMs || nowMs < block.NextHarqAtMs || block.DirectAttempts >= MaxDirectRetransmits) continue;
            if (!IsBlockFullyStarted(block)) continue;
            int missing = BitOperations.PopCount(block.PendingMissingMask);
            int k = block.KActual;
            if (k < 64) missing &= (1 << k) - 1;
            count += missing;
        }
        return count;
    }

    /// <summary>Writes TCP bytes, immediately emitting every full DATA symbol and closing full blocks.</summary>
    public void Write(ReadOnlySpan<byte> data, long nowMs)
    {
        ThrowIfStopped();
        if (data.IsEmpty) return;
        if (data.Length > AvailableSendCredit)
            throw new InvalidOperationException("The QUIC-FEC flow window is exhausted; wait for a peer REPORT or use WriteUpTo.");
        WriteCore(data, nowMs);
    }

    /// <summary>
    /// Writes at most the available flow-window credit and returns the number of bytes accepted.
    /// Returns 0 when the peer REPORT has not released credit yet; callers wait and retry.
    /// </summary>
    public int WriteUpTo(ReadOnlySpan<byte> data, long nowMs)
    {
        ThrowIfStopped();
        if (data.IsEmpty) return 0;
        long credit = AvailableSendCredit;
        if (credit <= 0) return 0;
        int allowed = (int)Math.Min(data.Length, Math.Min(credit, int.MaxValue));
        if (allowed <= 0) return 0;
        WriteCore(data[..allowed], nowMs);
        return allowed;
    }

    private void WriteCore(ReadOnlySpan<byte> data, long nowMs)
    {
        _sentAppBytes += data.Length;
        int w = _symbolBytes;
        while (!data.IsEmpty)
        {
            if (_pendingCount == 0 && data.Length >= w)
            {
                EmitFullSymbol(data[..w], nowMs);
                data = data[w..];
                continue;
            }
            int need = w - _pendingCount;
            int take = Math.Min(need, data.Length);
            if (_pendingCount == 0) _pendingSinceMs = nowMs;
            data[..take].CopyTo(_pending.AsSpan(_pendingCount));
            _pendingCount += take;
            data = data[take..];
            if (_pendingCount == w)
            {
                EmitFullSymbol(_pending.AsSpan(0, w), nowMs);
                _pendingCount = 0;
            }
        }
    }

    private void EmitFullSymbol(ReadOnlySpan<byte> symbol, long nowMs)
    {
        if (_openBlock is null) _openBlock = new SendBlock(_nextBlockId++, _symbolBytes, _kMax, nowMs);
        SendBlock block = _openBlock;
        int symbolIndex = block.KActual;
        symbol.CopyTo(block.Data.AsSpan(symbolIndex * _symbolBytes));
        block.DataLengths[symbolIndex] = (ushort)_symbolBytes;
        block.KActual = symbolIndex + 1;
        EmitData(block, symbolIndex, (ushort)_symbolBytes, closed: false);
        if (block.KActual == _kMax) CloseBlock(block, nowMs);
    }

    /// <summary>
    /// Ends the sending direction: flushes any final short symbol, closes the final block,
    /// sends its BLOCK/parity and then FIN. Duplicate calls are ignored; an empty stream emits the
    /// empty-FIN sentinel (LastSymbolIndex=0xFFFF) so both half-close directions can complete.
    /// </summary>
    public void CompleteWrite(long nowMs)
    {
        if (_completed) return;
        if (_aborted) throw new InvalidOperationException("Sender is aborted.");
        if (_openBlock is not null || _pendingCount > 0)
        {
            // A lone final short symbol uses block-local W equal to its length, matching the
            // timer-flushed single-symbol rule. This makes every closed k=1 block self-describing.
            if (_openBlock is null) _openBlock = new SendBlock(_nextBlockId++, _pendingCount, _kMax, nowMs);
            SendBlock open = _openBlock;
            if (_pendingCount > 0)
            {
                int index = open.KActual;
                _pending.AsSpan(0, _pendingCount).CopyTo(open.Data.AsSpan(index * _symbolBytes));
                open.DataLengths[index] = (ushort)_pendingCount;
                open.KActual++;
                _pendingCount = 0;
                EmitData(open, index, open.DataLengths[index], closed: false);
            }
            CloseBlock(open, nowMs);
        }
        if (!_haveClosedBlock)
        {
            _sendControl(new FecFinFrame(0, QuicFecProtocol.EmptyFinSymbolIndex, 0));
            _completed = true;
            return;
        }
        _sendControl(new FecFinFrame(_lastBlockId, _lastSymbolIndex, _lastDataLength));
        _completed = true;
    }

    /// <summary>Caller-driven timer: flush partial blocks and perform due direct retransmissions.</summary>
    public void Tick(long nowMs, bool deferBlockFlush = false)
    {
        if (_aborted || _peerAborted) return;
        AgeEstimator(nowMs);
        if (!deferBlockFlush && _openBlock is { KActual: > 0 } open && nowMs - open.OpenedAtMs >= _blockFlushMs)
            CloseBlock(open, nowMs);
        if (!deferBlockFlush && _pendingCount > 0 && _openBlock is null && !_completed && nowMs - _pendingSinceMs >= _blockFlushMs)
        {
            // A timer-flushed partial-only block (one short data symbol, no full symbol yet)
            // uses W = its own data length for this block, including parity symbols. This is
            // the sole exception to the flow's configured W; block-local W is always carried
            // in each DATAGRAM header, so every symbol of this block has dataLen == W.
            int dataLength = _pendingCount;
            var block = new SendBlock(_nextBlockId++, dataLength, _kMax, nowMs);
            _pending.AsSpan(0, dataLength).CopyTo(block.Data);
            block.DataLengths[0] = (ushort)dataLength;
            block.KActual = 1;
            _pendingCount = 0;
            EmitData(block, 0, (ushort)dataLength, closed: false);
            CloseBlock(block, nowMs);
        }
        // SYNC must be causally after every block closed in this tick. CloseBlock advances
        // the causal clock and emits its own SYNC (after parity in deferred mode), so a
        // report echoing a pre-close tick SYNC can never satisfy echo >= block.CloseTimeMs.
        if ((_unacked.Count > 0 || _openBlock is not null || _pendingCount > 0)
            && nowMs - _lastSyncSentMs >= Math.Max(5, _reportIntervalMs))
        {
            SendSync(nowMs);
        }
        if (!_options.DirectRetransmitEnabled) return;
        for (int i = _unacked.Count - 1; i >= 0; i--)
        {
            SendBlock block = _unacked[i];
            if (!block.HasSettledFeedback || block.PendingMissingMask == 0 || nowMs < block.NextDirectRetransmitAtMs || nowMs < block.SettledAtMs || nowMs < block.NextHarqAtMs) continue;
            if (!IsBlockFullyStarted(block)) continue;
            if (block.DirectAttempts >= MaxDirectRetransmits)
            {
                _sendControl(new FecAbortFrame(0x2002));
                RetransmitExhaustionAborts++;
                _aborted = true;
                _unacked.Clear();
                return;
            }
            ulong mask = block.PendingMissingMask;
            while (mask != 0)
            {
                int symbolIndex = BitOperations.TrailingZeroCount(mask);
                mask &= mask - 1;
                if (symbolIndex >= block.KActual) continue;
                EmitData(block, symbolIndex, block.DataLengths[symbolIndex], closed: true);
                DirectRetransmits++;
            }
            // MaxDirectRetransmits bounds rounds for the block, not individual symbols in a round.
            DirectRetransmitRounds++;
            block.DirectAttempts++;
            block.NextDirectRetransmitAtMs = nowMs + DirectRetransmitAfterMs * (1L << Math.Min(block.DirectAttempts - 1, 10));
        }
    }

    /// <summary>Processes an incoming REPORT or ABORT control frame and triggers HARQ/retransmission bookkeeping.</summary>
    public void OnControlFrame(FecControlFrame frame, long nowMs)
    {
        ArgumentNullException.ThrowIfNull(frame);
        if (_aborted) return;
        switch (frame)
        {
            case FecAbortFrame:
                _peerAborted = true;
                _aborted = true;
                _unacked.Clear();
                break;
            case FecReportFrame report:
                HandleReport(report, nowMs);
                break;
            case FecReportV2Frame report:
                HandleReportV2(report, nowMs);
                break;
        }
    }

    private void HandleReportV2(FecReportV2Frame report, long nowMs)
    {
        AgeEstimator(nowMs);
        ReportsReceived++;
        ReportEntriesReceived += report.Entries.Length;
        CompletedRawSamplesProcessed += report.CompletedEntries.Length;
        if ((ulong)_deliveredBytes < report.DeliveredBytes) _deliveredBytes = (long)Math.Min(report.DeliveredBytes, long.MaxValue);
        long delivered = (long)Math.Min(report.DeliveredBytes, (ulong)Math.Max(0, _sentAppBytes));
        if (delivered > _ackedDeliveredBytes) _ackedDeliveredBytes = delivered;
        _unacked.RemoveAll(block => block.BlockId < report.CumBlockId);
        if (report.CumBlockId > _cumulativeDeliveredBlockId)
        {
            _cumulativeDeliveredBlockId = report.CumBlockId;
            foreach (SendBlock block in _unacked)
            {
                if (!block.HasSettledFeedback || block.PendingMissingMask == 0) continue;
                block.DirectAttempts = 0;
                block.NextDirectRetransmitAtMs = Math.Max(nowMs + DirectRetransmitAfterMs, Math.Max(block.SettledAtMs, block.NextHarqAtMs));
            }
        }
        bool hasEcho = report.EchoSentAtMs != 0;
        long signedAge = hasEcho
            ? unchecked((int)((uint)nowMs - (uint)(report.EchoSentAtMs - 1)))
            : -1;
        // A causal clock may be a few milliseconds ahead when several ordered events occur
        // in the same millisecond; treat only that small skew as age zero.
        long reportAge = signedAge is < 0 and > -64 ? 0 : signedAge;
        long maxAge = Math.Max(20L, (long)_rttMs) + 2L * _reportIntervalMs + 40L;
        bool fresh = hasEcho && reportAge >= 0 && reportAge <= maxAge;
        LastReportAgeMs = reportAge;
        if (!hasEcho)
        {
            EchoLessReportsRejected++;
            return;
        }
        // Completed raw entries are final pre-decode counts of finished blocks, not
        // in-flight snapshots. A report with a nonzero causal echo may contribute them;
        // echo-less reports returned above and never reach this loop.
        uint echoSentMs = unchecked((uint)(report.EchoSentAtMs - 1));
        foreach (FecRawBlockReport raw in report.CompletedEntries) ProcessRawReport(raw, echoSentMs);
        if (fresh) FreshReportsAccepted++;
        else
        {
            // Stale live lists, absence inference and HARQ are ignored; credit/cumulative
            // release was applied above and completed raw samples are already processed.
            // Raw-only frames deliberately carry their capture-time (possibly older) echo
            // and have no live snapshot to reject, so they do not count as stale live reports.
            if (report.Entries.Length > 0) StaleReportsRejected++;
            return;
        }

        foreach (FecReportV2Entry entry in report.Entries)
        {
            SendBlock? block = null;
            for (int i = 0; i < _unacked.Count; i++)
            {
                if (_unacked[i].BlockId == entry.BlockId) { block = _unacked[i]; break; }
            }
            if (block is null || block.KActual == 0) continue;
            int k = block.KActual;
            ulong sentMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
            ulong receivedMask = entry.DataReceivedMask & sentMask;
            ulong missingMask = sentMask & ~receivedMask;
            int missingCount = BitOperations.PopCount(missingMask);
            int paritySent = block.ParitySentHighWater;
            int parityReceived = Math.Min((int)entry.ParityReceivedCount, paritySent);
            if (missingCount == 0)
            {
                // Completion is always safe to apply, but loss sampling is deferred to the
                // receiver's settled raw completed sample so late initial symbols are counted.
                _unacked.Remove(block);
                continue;
            }
            if (nowMs < block.SettledAtMs) continue;
            uint echoSentMsForEntry = unchecked(report.EchoSentAtMs - 1);
            // A snapshot generated before this block closed (or before the latest HARQ
            // round was emitted) is stale for this block even when a late HOL-delayed copy
            // happens to arrive after the settlement instant.
            if (!EchoIsAtOrAfter(echoSentMsForEntry, block.CloseTimeMs)) continue;
            if (block.LastHarqParitySentAtMs >= 0 && !EchoIsAtOrAfter(echoSentMsForEntry, block.LastHarqParitySentAtMs)) continue;
            // A control echo alone is not proof that the data/parity symbols it refers to
            // have even left the local output queue. Require the block's DATA and all parity
            // sent so far (including the latest HARQ round) to be marked output-started.
            if (!IsBlockFullyStarted(block)) continue;
            SampleLiveEntry(block, entry);
            ApplyRecoveryFeedback(block, missingMask, parityReceived, nowMs);
        }

        if (fresh && hasEcho)
        {
            for (int i = 0; i < _unacked.Count; i++)
            {
                SendBlock candidate = _unacked[i];
                if (candidate.HasSettledFeedback || nowMs < candidate.SettledAtMs) continue;
                if (candidate.BlockId < report.CumBlockId) continue;
                // BLOCK precedes SYNC on the ordered control stream. Only an echo sent at or
                // after this block's close proves metadata was processed rather than delayed.
                // Do not bound this age above: a completely unobserved block can remain the
                // delivery cursor while later blocks are already present, and its close may be
                // much older than one report freshness window. Report freshness itself is
                // already checked above; only the causal ordering echo >= close matters here.
                if (!EchoIsAtOrAfter(echoSentMs, candidate.CloseTimeMs)) continue;
                if (candidate.BlockId - report.CumBlockId >= (uint)QuicFecProtocol.MaxReportEntries) continue;
                bool listed = false;
                bool laterBlockSeen = false;
                foreach (FecReportV2Entry entry in report.Entries)
                {
                    if (entry.BlockId == candidate.BlockId) { listed = true; break; }
                    if (entry.BlockId > candidate.BlockId) laterBlockSeen = true;
                }
                if (listed) continue;
                if (!_lossHistory.TryGetValue(candidate.BlockId, out LossBlockInfo? candidateInfo)
                    || !IsBlockFullyStarted(candidate)) continue;
                // A fresh post-settlement SYNC reply proves the receiver's cursor even
                // when no later block exists. The receiver emits a report for every SYNC while
                // this sender still has open/unacked data, including an empty live list when
                // the terminal cursor block never reached it. If that report has reached the
                // normal fresh/echo/settled/started checks and the cursor block is absent, it is
                // lost; allowing the cursor itself (not only a listed later block) closes the
                // terminal-block report-starvation case. Unlisted non-cursor blocks still
                // require evidence that a later block was retained.
                bool cursorBlockMissing = candidate.BlockId == report.CumBlockId;
                if (!laterBlockSeen && !cursorBlockMissing) continue;
                ulong fullMask = candidate.KActual == 64 ? ulong.MaxValue : (1UL << candidate.KActual) - 1;
                ApplyRecoveryFeedback(candidate, fullMask, parityReceived: 0, nowMs);
                // Absence drives recovery policy but is not a final loss sample. Only the
                // receiver's completed raw pre-decode count is authoritative for the estimator.
                if (!candidateInfo.Sampled) AbsenceSamples++;
            }
        }
    }

    private void ApplyRecoveryFeedback(SendBlock block, ulong missingMask, int parityReceived, long nowMs)
    {
        int k = block.KActual;
        int missingCount = BitOperations.PopCount(missingMask);
        block.HasSettledFeedback = true;
        block.PendingMissingMask = missingMask;
        if (_options.HarqEnabled && nowMs >= block.NextHarqAtMs)
        {
            int needed = missingCount - parityReceived;
            if (needed > 0)
            {
                int paritySent = block.ParitySentHighWater;
                int limitByMax = block.ParityBudget - paritySent;
                int limitByTotal = CauchyReedSolomon.MaxTotalSymbols - k - paritySent;
                int newParity = Math.Min(needed, Math.Min(16, Math.Min(limitByMax, limitByTotal)));
                if (newParity > 0)
                {
                    for (int n = 0; n < newParity; n++)
                    {
                        int paritySeq = block.ParitySentHighWater;
                        block.ParitySentHighWater++;
                        EmitRepair(block, paritySeq);
                    }
                    block.LastHarqParitySentAtMs = NextCausalTimestamp(nowMs);
                    block.HarqRounds++;
                    HarqRounds++;
                    HarqRepairSymbolsSent += newParity;
                    long nextFeedbackMs = nowMs + FeedbackRoundTripMs;
                    block.NextHarqAtMs = nextFeedbackMs;
                    if (block.NextDirectRetransmitAtMs < nextFeedbackMs)
                        block.NextDirectRetransmitAtMs = nextFeedbackMs;
                }
            }
        }
    }

    private void ProcessRawReport(FecRawBlockReport raw, uint echoSentMs)
    {
        if (!_lossHistory.TryGetValue(raw.BlockId, out LossBlockInfo? info) || info.Sampled) return;
        ulong mask = DataMaskForK(info.K);
        int rawData = Math.Min(info.K, BitOperations.PopCount(raw.RawDataReceivedMask & mask));
        int rawParity = Math.Min((int)raw.RawParityReceivedCount, info.InitialParity);
        if (!IsInitialTransmissionStarted(info))
        {
            // A raw count captured while some initial DATA or parity datagrams had not even
            // started cannot distinguish locally queued symbols from network loss. Discard it;
            // never carry the stale count forward and apply it once the remaining outputs start.
            return;
        }
        // Arrival after start is not enough: a report captured earlier can be delayed by control
        // HOL/retransmission. Accept an echo of a SYNC emitted after every initial DATA and
        // parity symbol of this block had actually started output (the causal post-start epoch).
        bool epochProvesExposure = info.InitialOutputsStartedCausalMs != long.MinValue / 4
            && EchoIsAtOrAfter(echoSentMs, info.InitialOutputsStartedCausalMs);
        // A raw sample that already observed every planned initial parity row proves those
        // parity outputs had started; adapter/kernel output order starts all initial DATA before
        // initial parity, so no initial symbol in this sample can still be locally unstarted.
        // For a parity-free block, observing all k raw DATA symbols likewise proves exposure.
        bool rawCountsProveExposure = info.InitialParity > 0
            ? rawParity >= info.InitialParity
            : rawData >= info.K;
        if (!epochProvesExposure && !rawCountsProveExposure) return;
        CompletedEntrySamples++;
        int totalSent = info.K + info.InitialParity;
        int received = Math.Min(totalSent, rawData + rawParity);
        RecordLoss(info, totalSent - received, totalSent);
    }

    private void SampleLiveEntry(SendBlock block, FecReportV2Entry entry)
    {
        // Live entries are provisional in-flight snapshots: they drive missing-mask/HARQ
        // recovery only and never consume the one-shot estimator sample. The completed raw
        // entry (initial k + initial parity) remains authoritative even if it arrives later
        // and reports that all remaining symbols eventually arrived cleanly.
        LastLiveRawData = entry.RawDataReceivedCount;
        LastLiveRawParity = entry.RawParityReceivedCount;
        LastLiveParityReceived = entry.ParityReceivedCount;
        LastLiveMissing = BitOperations.PopCount(DataMaskForK(block.KActual) & ~entry.DataReceivedMask);
        LiveEntrySamples++;
    }

    private static ulong DataMaskForK(int k) => k >= 64 ? ulong.MaxValue : (1UL << k) - 1;

    private static bool IsInitialTransmissionStarted(LossBlockInfo info)
        => (info.DataStartedMask & DataMaskForK(info.K)) == DataMaskForK(info.K)
            && info.ParityStartedHighWater >= info.InitialParity;

    private void NoteInitialTransmissionStarted(LossBlockInfo info, long nowMs)
    {
        if (!IsInitialTransmissionStarted(info)) return;
        _pendingInitialStart.Remove(info.BlockId);
        if (info.InitialOutputsStartedCausalMs == long.MinValue / 4)
            info.InitialOutputsStartedCausalMs = NextCausalTimestamp(nowMs);
    }

    private bool IsBlockFullyStarted(SendBlock block)
    {
        if (!_lossHistory.TryGetValue(block.BlockId, out LossBlockInfo? info)) return false;
        return (info.DataStartedMask & DataMaskForK(info.K)) == DataMaskForK(info.K)
            && info.ParityStartedHighWater >= block.ParitySentHighWater;
    }

    private void RecordLoss(LossBlockInfo info, int lost, int total)
    {
        if (info.Sampled || total <= 0) return;
        info.Sampled = true;
        LastSampledBlockId = info.BlockId;
        ObserveLoss(Math.Clamp(lost, 0, total), total);
    }

    private void RegisterLossBlock(SendBlock block, long nowMs)
    {
        var info = new LossBlockInfo(block.BlockId, block.KActual, block.InitialParity, nowMs)
        {
            DataStartedMask = block.DataStartedMask,
        };
        _lossHistory[block.BlockId] = info;
        // closeEventMs is already a fresh causal timestamp after all prior SYNCs.
        if (IsInitialTransmissionStarted(info)) info.InitialOutputsStartedCausalMs = nowMs;
        else _pendingInitialStart.Add(block.BlockId);
        _lossHistoryOrder.Enqueue(block.BlockId);
        while (_lossHistoryOrder.Count > MaxLossHistoryBlocks)
        {
            uint old = _lossHistoryOrder.Dequeue();
            _lossHistory.Remove(old);
        }
    }

    private void AgeEstimator(long nowMs)
    {
        if (_lastEstimatorAgeMs == long.MinValue / 4)
        {
            _lastEstimatorAgeMs = nowMs;
            return;
        }
        if (nowMs > _lastEstimatorAgeMs)
        {
            _lossEstimator.Age(nowMs - _lastEstimatorAgeMs);
            _lastEstimatorAgeMs = nowMs;
        }
    }

    private static bool EchoIsAtOrAfter(uint echoSentMs, long eventMs)
        => unchecked((int)(echoSentMs - (uint)eventMs)) >= 0;

    private long NextCausalTimestamp(long nowMs)
    {
        long next = nowMs;
        if (next <= _lastCausalEventMs) next = _lastCausalEventMs + 1;
        _lastCausalEventMs = next;
        return next;
    }

    private void SendSync(long nowMs)
    {
        if (_deferRepairEncoding)
        {
            _deferredSyncRequested = true;
            TryFlushDeferredSync(nowMs);
            return;
        }
        EmitSync(nowMs);
    }

    private void EmitSync(long nowMs)
    {
        long sentAt = NextCausalTimestamp(nowMs);
        _lastSyncSentMs = nowMs;
        _sendControl(new FecSyncFrame(unchecked((uint)(sentAt + 1))));
    }

    private bool AreAllEmittedDatagramsStarted()
    {
        // Blocks released from _unacked by a cumulative report or decoded mask can still have
        // locally emitted initial DATA/parity datagrams that have not started output yet.
        if (_pendingInitialStart.Count != 0) return false;
        if (_openBlock is { } open)
        {
            ulong openMask = DataMaskForK(open.KActual);
            if ((open.DataStartedMask & openMask) != openMask) return false;
        }
        for (int i = 0; i < _unacked.Count; i++)
        {
            SendBlock block = _unacked[i];
            if (!_lossHistory.TryGetValue(block.BlockId, out LossBlockInfo? info)) return false;
            ulong mask = DataMaskForK(block.KActual);
            if ((info.DataStartedMask & mask) != mask) return false;
            if (info.ParityStartedHighWater < block.ParitySentHighWater) return false;
        }
        return true;
    }

    private void TryFlushDeferredSync(long nowMs)
    {
        if (!_deferRepairEncoding || !_deferredSyncRequested) return;
        if (_deferredRepairs.Count > 0 || _deferredRepairInFlight > 0) return;
        if (!AreAllEmittedDatagramsStarted()) return;
        _deferredSyncRequested = false;
        EmitSync(nowMs);
    }

    /// <summary>Emits an initial SYNC if none has been sent yet (adapter calls at flow open).</summary>
    public void SendInitialSync(long nowMs)
    {
        if (_aborted || _peerAborted) return;
        if (_lastSyncSentMs != long.MinValue / 4) return;
        SendSync(nowMs);
    }

    /// <summary>Takes repair jobs queued since the last call. Caller must serialize with sender operations.</summary>
    public FecRepairJob[] TakeDeferredRepairs()
    {
        if (!_deferRepairEncoding || _deferredRepairs.Count == 0) return Array.Empty<FecRepairJob>();
        FecRepairJob[] jobs = _deferredRepairs.ToArray();
        _deferredRepairs.Clear();
        _deferredRepairInFlight += jobs.Length;
        return jobs;
    }

    /// <summary>Marks a previously taken deferred batch as encoded/enqueued and releases a deferred SYNC.</summary>
    public void CompleteDeferredRepairs(long nowMs, int completedJobs)
    {
        if (completedJobs > 0)
        {
            _deferredRepairInFlight = Math.Max(0, _deferredRepairInFlight - completedJobs);
            RepairSymbolsSent += completedJobs;
        }
        if (!_aborted && !_peerAborted) TryFlushDeferredSync(nowMs);
    }

    private void HandleReport(FecReportFrame report, long nowMs)
    {
        AgeEstimator(nowMs);
        if (_feedbackV2Negotiated)
        {
            // Legacy REPORT 0x03 has biased in-flight samples. Peers that negotiated the
            // FeedbackV2 capability must use REPORT_V2 for all feedback; legacy reports
            // cannot influence the new estimator, HARQ or direct retransmission.
            ReportsReceived++;
            return;
        }
        ReportsReceived++;
        ReportEntriesReceived += report.Entries.Length;
        if ((ulong)_deliveredBytes < report.DeliveredBytes) _deliveredBytes = (long)Math.Min(report.DeliveredBytes, long.MaxValue);
        long delivered = (long)Math.Min(report.DeliveredBytes, (ulong)Math.Max(0, _sentAppBytes));
        if (delivered > _ackedDeliveredBytes) _ackedDeliveredBytes = delivered;
        _unacked.RemoveAll(block => block.BlockId < report.CumBlockId);
        if (report.CumBlockId > _cumulativeDeliveredBlockId)
        {
            _cumulativeDeliveredBlockId = report.CumBlockId;
            // Delivery-cursor progress means the receiver is making room for blocks it may
            // previously have dropped while they were out of order. Give those blocks a fresh
            // bounded retry budget; a peer that stops reporting progress still hits the cap.
            foreach (SendBlock block in _unacked)
            {
                if (!block.HasSettledFeedback || block.PendingMissingMask == 0) continue;
                block.DirectAttempts = 0;
                block.NextDirectRetransmitAtMs = Math.Max(nowMs + DirectRetransmitAfterMs, Math.Max(block.SettledAtMs, block.NextHarqAtMs));
            }
        }
        foreach (FecReportEntry entry in report.Entries)
        {
            SendBlock? block = null;
            for (int i = 0; i < _unacked.Count; i++)
            {
                if (_unacked[i].BlockId == entry.BlockId) { block = _unacked[i]; break; }
            }
            if (block is null || block.KActual == 0) continue;
            int k = block.KActual;
            ulong sentMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
            ulong receivedMask = entry.DataReceivedMask & sentMask;
            ulong missingMask = sentMask & ~receivedMask;
            int missingCount = BitOperations.PopCount(missingMask);
            int paritySent = block.ParitySentHighWater;
            int parityReceived = Math.Min((int)entry.ParityReceivedCount, paritySent);
            if (missingCount == 0)
            {
                _unacked.Remove(block);
                continue;
            }
            // Reports emitted while symbols are still in flight describe a partial snapshot:
            // unreceived DATA/parity looks lost. Only settled feedback may drive HARQ, direct
            // retransmission masks or loss estimation; stale reports must not create repair.
            if (nowMs < block.SettledAtMs) continue;
            block.HasSettledFeedback = true;
            block.PendingMissingMask = missingMask;
            if (!block.LossObserved)
            {
                block.LossObserved = true;
                int initialParity = block.InitialParity;
                int totalSent = k + initialParity;
                int totalReceived = BitOperations.PopCount(receivedMask) + Math.Min(parityReceived, initialParity);
                ObserveLoss(Math.Max(0, totalSent - totalReceived), totalSent);
                if (_lossHistory.TryGetValue(block.BlockId, out LossBlockInfo? legacyInfo)) legacyInfo.Sampled = true;
            }
            if (_options.HarqEnabled && nowMs >= block.NextHarqAtMs)
            {
                int needed = missingCount - parityReceived;
                if (needed > 0)
                {
                    int limitByMax = block.ParityBudget - paritySent;
                    int limitByTotal = CauchyReedSolomon.MaxTotalSymbols - k - paritySent;
                    int newParity = Math.Min(needed, Math.Min(16, Math.Min(limitByMax, limitByTotal)));
                    if (newParity > 0)
                    {
                        for (int n = 0; n < newParity; n++)
                        {
                            int paritySeq = block.ParitySentHighWater;
                            block.ParitySentHighWater++;
                            EmitRepair(block, paritySeq);
                        }
                        block.LastHarqParitySentAtMs = nowMs;
                        block.HarqRounds++;
                        HarqRounds++;
                        HarqRepairSymbolsSent += newParity;
                        long nextFeedbackMs = nowMs + FeedbackRoundTripMs;
                        block.NextHarqAtMs = nextFeedbackMs;
                        // Do not send DATA copies while this dedicated parity round is still
                        // in flight; if it is lost or insufficient the direct timer still fires.
                        if (block.NextDirectRetransmitAtMs < nextFeedbackMs)
                            block.NextDirectRetransmitAtMs = nextFeedbackMs;
                    }
                }
            }
        }
        // A settled report that neither acknowledges nor lists an undelivered block inside
        // its oldest-64 report window is evidence that the receiver has no state for that
        // block (for example every DATA symbol was dropped). Absence in
        // [cumBlockId, cumBlockId + MaxReportEntries) is conclusive because the receiver
        // reports the oldest pending candidates in blockId order. Mark that block as having
        // a settled all-symbols missing mask so direct retransmission can recover it. Blocks
        // beyond the report window are not inferred from this report.
        for (int i = 0; i < _unacked.Count; i++)
        {
            SendBlock candidate = _unacked[i];
            if (candidate.HasSettledFeedback || nowMs < candidate.SettledAtMs) continue;
            if (candidate.BlockId < report.CumBlockId) continue;
            if (candidate.BlockId - report.CumBlockId >= (uint)QuicFecProtocol.MaxReportEntries) continue;
            bool listed = false;
            foreach (FecReportEntry entry in report.Entries)
            {
                if (entry.BlockId == candidate.BlockId) { listed = true; break; }
            }
            if (listed) continue;
            candidate.HasSettledFeedback = true;
            candidate.PendingMissingMask = candidate.KActual == 64 ? ulong.MaxValue : (1UL << candidate.KActual) - 1;
        }
    }

    private void ObserveLoss(int lost, int total)
    {
        if (total <= 0) return;
        lost = Math.Clamp(lost, 0, total);
        _lossEstimator.ObserveBlock(lost, total);
        LossSamplesObserved++;
        LastObservedLost = lost;
        LastObservedTotal = total;
    }

    private void CloseBlock(SendBlock block, long nowMs)
    {
        if (block.Closed) return;
        block.Closed = true;
        if (ReferenceEquals(_openBlock, block)) _openBlock = null;
        long closeEventMs = NextCausalTimestamp(nowMs);
        block.CloseTimeMs = closeEventMs;
        block.WallCloseTimeMs = nowMs;
        block.SettledAtMs = nowMs + FeedbackRoundTripMs;
        block.NextDirectRetransmitAtMs = Math.Max(nowMs + DirectRetransmitAfterMs, block.SettledAtMs);
        block.ParityBudget = GetParityBudget(block.KActual);
        // No retransmit mask exists until a settled REPORT entry supplies the actual missing
        // symbols. Treating the initial all-data placeholder as feedback would let a clean
        // loopback flow blind-retransmit whole blocks when ACKs are late under host load.
        block.HasSettledFeedback = false;
        block.PendingMissingMask = 0;
        _haveClosedBlock = true;
        _lastBlockId = block.BlockId;
        _lastSymbolIndex = (ushort)(block.KActual - 1);
        _lastDataLength = block.DataLengths[block.KActual - 1];
        _unacked.Add(block);
        int repairCount = FecRedundancy.ChooseRepairCount(block.KActual, _lossEstimator.Estimate, _options.TargetResidual, _rMax, _options.MaxOverheadRatio, out bool targetMet);
        LastPlannedParity = repairCount;
        LastPlannedTargetMet = targetMet;
        if (!targetMet) TargetMisses++;
        block.InitialParity = repairCount;
        RegisterLossBlock(block, closeEventMs);
        InitialRepairSymbolsSent += repairCount;
        _sendControl(new FecBlockFrame(block.BlockId, (byte)block.KActual, (byte)repairCount));
        for (int paritySeq = 0; paritySeq < repairCount; paritySeq++)
        {
            block.ParitySentHighWater = paritySeq + 1;
            EmitRepair(block, paritySeq);
        }
        // Always emit a post-close SYNC backed by the block's initial outputs. In deferred mode
        // SendSync holds it until the repair jobs are encoded and every emitted initial datagram
        // has started; an echo at/after this causal epoch proves a raw count was captured after
        // the block's initial DATA and parity were exposed to the network.
        SendSync(nowMs);
    }

    private void EmitData(SendBlock block, int symbolIndex, ushort dataLen, bool closed)
    {
        byte blockK = closed ? (byte)block.KActual : (byte)0;
        var header = new FecDatagramHeader(
            QuicFecProtocol.Version,
            FecDatagramType.Data,
            FecDatagramMode.Tcp,
            blockK,
            _flowId,
            block.BlockId,
            (ushort)symbolIndex,
            (ushort)block.W,
            dataLen,
            0);
        ReadOnlySpan<byte> payload = block.Data.AsSpan(symbolIndex * block.W, dataLen);
        FecDatagramCodec.Encode(header, payload, _datagramScratch);
        _sendDatagram(_datagramScratch.AsSpan(0, header.TotalLength));
        if (!_deferRepairEncoding)
        {
            if (symbolIndex < 64) block.DataStartedMask |= 1UL << symbolIndex;
            MarkDataOutputStarted(block.BlockId, (ushort)symbolIndex, 0);
        }
        DataSymbolsSent++;
    }

    private void EmitRepair(SendBlock block, int paritySeq)
    {
        int w = block.W;
        if (_deferRepairEncoding)
        {
            _deferredRepairs.Add(new FecRepairJob(_flowId, block.BlockId, block.KActual, w, paritySeq, block.Data));
            if (block.ParitySentHighWater > MaxParitySentPerBlock) MaxParitySentPerBlock = block.ParitySentHighWater;
            return;
        }
        Span<byte> parity = _parityScratch.AsSpan(0, w);
        parity.Clear();
        for (int i = 0; i < block.KActual; i++)
        {
            byte coefficient = CauchyReedSolomon.GetCoefficient(block.KActual, paritySeq, i);
            GaloisField256.MultiplyAdd(coefficient, block.Data.AsSpan(i * w, w), parity);
        }
        var header = new FecDatagramHeader(
            QuicFecProtocol.Version,
            FecDatagramType.Repair,
            FecDatagramMode.Tcp,
            (byte)block.KActual,
            _flowId,
            block.BlockId,
            (ushort)(block.KActual + paritySeq),
            (ushort)w,
            0,
            0);
        FecDatagramCodec.Encode(header, parity, _datagramScratch);
        _sendDatagram(_datagramScratch.AsSpan(0, header.TotalLength));
        if (!_deferRepairEncoding) MarkRepairOutputStarted(block.BlockId, block.KActual, paritySeq, 0);
        RepairSymbolsSent++;
        if (block.ParitySentHighWater > MaxParitySentPerBlock) MaxParitySentPerBlock = block.ParitySentHighWater;
    }

    private int GetParityBudget(int k)
    {
        int ratioLimit = (int)Math.Floor(_options.MaxOverheadRatio * k + 1e-9);
        int budget = Math.Min(_rMax, Math.Min(ratioLimit, CauchyReedSolomon.MaxTotalSymbols - k));
        // k<4 blocks cap initial parity at one row and rely on HARQ. Their initial ratio
        // budget would otherwise leave no room for feedback repair (k=1 => floor(1.25)=1).
        // Grant a small bounded reserve (up to 8 total parity rows) when parity is enabled.
        if (k < 4 && budget > 0)
            budget = Math.Min(_rMax, Math.Max(budget, Math.Min(8, CauchyReedSolomon.MaxTotalSymbols - k)));
        return Math.Max(0, budget);
    }

    private void ThrowIfStopped()
    {
        if (_aborted) throw new InvalidOperationException("Sender is aborted.");
        if (_completed) throw new InvalidOperationException("Sender has completed its write direction.");
    }
}
