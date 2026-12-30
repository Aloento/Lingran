using System.Numerics;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// M1 CDRL/HARQ sender kernel for one TCP flow direction. Bytestream Write/CompleteWrite
/// calls are split into blocks of k data symbols (immediately sent as DATA), closed by
/// k/full-block, BlockFlushMs, or EOF, then repaired with adaptive Cauchy parity. REPORT
/// frames drive additional parity (HARQ) and deadline-driven direct DATA retransmission.
/// The kernel is synchronous and caller-clocked via Tick(nowMs); it does not own QUIC I/O,
/// encryption, congestion control, credit gating or a real timer loop.
/// </summary>
public sealed class CodedDatagramSender
{
    private const int MaxDirectRetransmits = 4;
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
    private readonly byte[] _pending;
    private readonly byte[] _datagramScratch;
    private readonly byte[] _parityScratch;
    private readonly List<SendBlock> _unacked = new();
    private int _pendingCount;
    private uint _nextBlockId;
    private SendBlock? _openBlock;
    private bool _completed;
    private bool _aborted;
    private bool _peerAborted;
    private long _deliveredBytes;
    private double _lossEstimate;
    private bool _haveClosedBlock;
    private uint _lastBlockId;
    private ushort _lastSymbolIndex;
    private ushort _lastDataLength;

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
        _pending = new byte[symbolBytes];
        _datagramScratch = new byte[QuicFecProtocol.DatagramHeaderLength + symbolBytes];
        _parityScratch = new byte[symbolBytes];
        _lossEstimate = initialLossProbability;
    }

    /// <summary>Current simplified EWMA loss estimate in [0, 0.6].</summary>
    public double LossEstimate => _lossEstimate;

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
            if (block.PendingMissingMask == 0 || nowMs < block.NextDirectRetransmitAtMs || block.DirectAttempts >= MaxDirectRetransmits) continue;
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
        while (!data.IsEmpty)
        {
            SendBlock block = EnsureOpenBlock(nowMs, data.Length);
            int w = block.W;
            int symbolIndex = block.KActual;
            int offset = symbolIndex * w;
            int filled = 0;
            if (_pendingCount > 0)
            {
                _pending.AsSpan(0, _pendingCount).CopyTo(block.Data.AsSpan(offset));
                filled = _pendingCount;
                _pendingCount = 0;
            }
            int take = Math.Min(w - filled, data.Length);
            data[..take].CopyTo(block.Data.AsSpan(offset + filled));
            filled += take;
            data = data[take..];
            if (filled < w)
            {
                block.Data.AsSpan(offset, filled).CopyTo(_pending);
                _pendingCount = filled;
                break;
            }
            block.DataLengths[symbolIndex] = (ushort)w;
            block.KActual = symbolIndex + 1;
            EmitData(block, symbolIndex, (ushort)w, closed: false);
            if (block.KActual == _kMax) CloseBlock(block, nowMs);
        }
    }

    /// <summary>
    /// Ends the sending direction: flushes any final short symbol, closes the final block,
    /// sends its BLOCK/parity and then FIN. Duplicate calls are ignored; empty streams are rejected.
    /// </summary>
    public void CompleteWrite(long nowMs)
    {
        if (_completed) return;
        if (_aborted) throw new InvalidOperationException("Sender is aborted.");
        if (_openBlock is { } open)
        {
            if (open.KActual == 0 && _pendingCount == 0)
            {
                _openBlock = null;
                throw new InvalidOperationException("Cannot complete an empty stream in the M1 CDRL kernel.");
            }
            if (_pendingCount > 0)
            {
                int index = open.KActual;
                _pending.AsSpan(0, _pendingCount).CopyTo(open.Data.AsSpan(index * open.W));
                open.DataLengths[index] = (ushort)_pendingCount;
                open.KActual++;
                _pendingCount = 0;
                EmitData(open, index, open.DataLengths[index], closed: false);
            }
            CloseBlock(open, nowMs);
        }
        else if (_pendingCount > 0)
        {
            int w = _pendingCount;
            var block = new SendBlock(_nextBlockId++, w, _kMax, nowMs);
            _pending.AsSpan(0, w).CopyTo(block.Data);
            block.DataLengths[0] = (ushort)w;
            block.KActual = 1;
            _pendingCount = 0;
            EmitData(block, 0, (ushort)w, closed: false);
            CloseBlock(block, nowMs);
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
        if (_pendingCount > 0 && _openBlock is null && !_completed)
        {
            int w = _pendingCount;
            var block = new SendBlock(_nextBlockId++, w, _kMax, nowMs);
            _pending.AsSpan(0, w).CopyTo(block.Data);
            block.DataLengths[0] = (ushort)w;
            block.KActual = 1;
            _pendingCount = 0;
            _openBlock = block;
            EmitData(block, 0, (ushort)w, closed: false);
        }
        if (!_options.DirectRetransmitEnabled) return;
        for (int i = _unacked.Count - 1; i >= 0; i--)
        {
            SendBlock block = _unacked[i];
            if (block.PendingMissingMask == 0 || nowMs < block.NextDirectRetransmitAtMs) continue;
            if (block.DirectAttempts >= MaxDirectRetransmits)
            {
                _sendControl(new FecAbortFrame(0x2002));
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
                block.DirectAttempts++;
                DirectRetransmits++;
            }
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

    private SendBlock EnsureOpenBlock(long nowMs, int incomingBytes)
    {
        if (_openBlock is not null) return _openBlock;
        int available = _pendingCount + incomingBytes;
        int w = Math.Min(_symbolBytes, Math.Max(1, available));
        var block = new SendBlock(_nextBlockId++, w, _kMax, nowMs);
        _openBlock = block;
        return block;
    }

    private void HandleReport(FecReportFrame report, long nowMs)
    {
        if ((ulong)_deliveredBytes < report.DeliveredBytes) _deliveredBytes = (long)Math.Min(report.DeliveredBytes, long.MaxValue);
        _unacked.RemoveAll(block => block.BlockId < report.CumBlockId);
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
            int totalSent = k + paritySent;
            int totalReceived = BitOperations.PopCount(receivedMask) + parityReceived;
            int lost = Math.Max(0, totalSent - totalReceived);
            if (totalSent > 0 && nowMs >= block.CloseTimeMs + _reportIntervalMs)
                ObserveLoss(lost, totalSent);
            if (missingCount == 0)
            {
                _unacked.Remove(block);
                continue;
            }
            block.PendingMissingMask = missingMask;
            if (_options.HarqEnabled)
            {
                int needed = missingCount - parityReceived;
                if (needed > 0)
                {
                    int limitByMax = _rMax - paritySent;
                    int limitByTotal = CauchyReedSolomon.MaxTotalSymbols - k - paritySent;
                    int newParity = Math.Min(needed, Math.Min(16, Math.Min(limitByMax, limitByTotal)));
                    for (int n = 0; n < newParity; n++)
                    {
                        int paritySeq = block.ParitySentHighWater;
                        block.ParitySentHighWater++;
                        EmitRepair(block, paritySeq);
                    }
                }
            }
        }
    }

    private void ObserveLoss(int lost, int total)
    {
        double sample = Math.Clamp((double)lost / total, 0.0, 0.6);
        if (sample > _lossEstimate) _lossEstimate = sample;
        else _lossEstimate += 0.05 * (sample - _lossEstimate);
        if (_lossEstimate < 0.001) _lossEstimate = 0;
    }

    private void CloseBlock(SendBlock block, long nowMs)
    {
        if (block.Closed) return;
        block.Closed = true;
        if (ReferenceEquals(_openBlock, block)) _openBlock = null;
        block.CloseTimeMs = nowMs;
        block.NextDirectRetransmitAtMs = nowMs + _directRetransmitAfterMs;
        block.PendingMissingMask = block.KActual == 64 ? ulong.MaxValue : (1UL << block.KActual) - 1;
        _haveClosedBlock = true;
        _lastBlockId = block.BlockId;
        _lastSymbolIndex = (ushort)(block.KActual - 1);
        _lastDataLength = block.DataLengths[block.KActual - 1];
        _unacked.Add(block);
        int repairCount = FecRedundancy.ChooseRepairCount(block.KActual, _lossEstimate, _options.TargetResidual, _rMax, _options.MaxOverheadRatio);
        LastPlannedParity = repairCount;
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
    }

    private void ThrowIfStopped()
    {
        if (_aborted) throw new InvalidOperationException("Sender is aborted.");
        if (_completed) throw new InvalidOperationException("Sender has completed its write direction.");
    }
}
