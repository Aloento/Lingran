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
        public int ParitySentHighWater;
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
    private readonly long _directRetransmitAfterMs;
    private readonly long _feedbackRoundTripMs;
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
        double initialLossProbability = 0.0)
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
        _sendDatagram = sendDatagram;
        _sendControl = sendControl;
        _kMax = Math.Min(options.MaxBlockK, negotiated.MaxBlockK);
        _rMax = Math.Min(options.MaxParityR, negotiated.MaxParityR);
        _maxSymbolBytes = Math.Min(options.MaxSymbolBytes, negotiated.MaxSymbolBytes);
        if (symbolBytes < 1 || symbolBytes > _maxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(symbolBytes), "symbolBytes must be between 1 and the negotiated maximum.");
        _symbolBytes = symbolBytes;
        _blockFlushMs = options.BlockFlushMs;
        _reportIntervalMs = options.ReportIntervalMs;
        _directRetransmitAfterMs = Math.Clamp(4L * srtMs, 150L, 2000L);
        // A REPORT is actionable only after all symbols sent at block close had time to reach
        // the peer and a report covering them had time to return. The same interval bounds the
        // wait between a HARQ round and the first report that can reflect its parity.
        _feedbackRoundTripMs = Math.Max(20L, (long)srtMs + _reportIntervalMs + 10L);
        _pending = new byte[symbolBytes];
        _datagramScratch = new byte[QuicFecProtocol.DatagramHeaderLength + symbolBytes];
        _parityScratch = new byte[symbolBytes];
        _lossEstimator = new FecLossEstimator(initialLossProbability);
    }

    /// <summary>Current Wilson/burst-guard loss estimate in [0, 0.6].</summary>
    public double LossEstimate => _lossEstimator.Estimate;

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
    public void Tick(long nowMs)
    {
        if (_aborted || _peerAborted) return;
        if (_openBlock is { KActual: > 0 } open && nowMs - open.OpenedAtMs >= _blockFlushMs)
            CloseBlock(open, nowMs);
        if (_pendingCount > 0 && _openBlock is null && !_completed && nowMs - _pendingSinceMs >= _blockFlushMs)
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
        if (!_options.DirectRetransmitEnabled) return;
        for (int i = _unacked.Count - 1; i >= 0; i--)
        {
            SendBlock block = _unacked[i];
            if (!block.HasSettledFeedback || block.PendingMissingMask == 0 || nowMs < block.NextDirectRetransmitAtMs || nowMs < block.SettledAtMs || nowMs < block.NextHarqAtMs) continue;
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
            block.NextDirectRetransmitAtMs = nowMs + _directRetransmitAfterMs * (1L << Math.Min(block.DirectAttempts - 1, 10));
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
        }
    }

    private void HandleReport(FecReportFrame report, long nowMs)
    {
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
                block.NextDirectRetransmitAtMs = Math.Max(nowMs + _directRetransmitAfterMs, Math.Max(block.SettledAtMs, block.NextHarqAtMs));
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
                        block.HarqRounds++;
                        HarqRounds++;
                        HarqRepairSymbolsSent += newParity;
                        long nextFeedbackMs = nowMs + _feedbackRoundTripMs;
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
        _lossEstimator.ObserveBlock(lost, total);
    }

    private void CloseBlock(SendBlock block, long nowMs)
    {
        if (block.Closed) return;
        block.Closed = true;
        if (ReferenceEquals(_openBlock, block)) _openBlock = null;
        block.CloseTimeMs = nowMs;
        block.SettledAtMs = nowMs + _feedbackRoundTripMs;
        block.NextDirectRetransmitAtMs = Math.Max(nowMs + _directRetransmitAfterMs, block.SettledAtMs);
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
        int repairCount = FecRedundancy.ChooseRepairCount(block.KActual, _lossEstimator.Estimate, _options.TargetResidual, _rMax, _options.MaxOverheadRatio);
        LastPlannedParity = repairCount;
        block.InitialParity = repairCount;
        InitialRepairSymbolsSent += repairCount;
        _sendControl(new FecBlockFrame(block.BlockId, (byte)block.KActual, (byte)repairCount));
        for (int paritySeq = 0; paritySeq < repairCount; paritySeq++)
        {
            block.ParitySentHighWater = paritySeq + 1;
            EmitRepair(block, paritySeq);
        }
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
        DataSymbolsSent++;
    }

    private void EmitRepair(SendBlock block, int paritySeq)
    {
        int w = block.W;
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
