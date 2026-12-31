using System.Numerics;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// CDRL/HARQ receiver kernel for one TCP flow direction. Receives QUIC-FEC/1 DATA/REPAIR
/// DATAGRAM payloads, decodes Cauchy blocks as soon as enough distinct symbols arrive,
/// delivers bytes strictly in block/symbol order, and emits REPORT frames on a caller
/// driven clock. Malformed datagrams are bounded and rejected; they never throw out of
/// <see cref="OnDatagram"/> or <see cref="OnControlFrame"/>. Block buffers are accounted
/// before allocation against both the per-flow FlowWindowBytes and a shared <see cref="FecReceiveCredit"/>
/// connection ledger, including parity buffers.
/// Timers, QUIC I/O and application credit reporting are supplied by the production wrapper.
/// </summary>
public sealed class CodedDatagramReceiver : IDisposable
{
    private enum AllocationResult { Ok, SizeMismatch, BudgetExceeded }

    private sealed class ReceiveBlock
    {
        public ReceiveBlock(uint blockId) { BlockId = blockId; }
        public uint BlockId { get; }
        public int W;
        public int KActual;
        public byte[]? Data;
        public ushort[]? DataLengths;
        public ulong DataMask;
        public ulong DecodedDataMask;
        public byte[]? Parity;
        public int ParityCapacity;
        public int[]? ParityRows;
        public int ParityCount;
        public int ParityPlanned;
        public ulong RawParityMaskLow;
        public ulong RawParityMaskHigh;
        public bool MetadataKnown;
        public int NextDeliverSymbol;
        public long AllocatedBytes;
    }

    private sealed class CompletedSample
    {
        public uint BlockId;
        public ulong RawDataMask;
        public ulong RawParityMaskLow;
        public ulong RawParityMaskHigh;
        public int RawParityCount;
        public int ParityPlanned;
        public int KActual;
        public bool MetadataKnown;
        public long CapturedAtMs;
        public uint CapturedSyncEcho;
    }

    private readonly uint _flowId;
    private readonly QuicFecOptions _options;
    private readonly FecDataCallback _onData;
    private readonly Action? _onEndOfStream;
    private readonly FecControlSendCallback _sendControl;
    private readonly int _kMax;
    private readonly int _rMax;
    private readonly int _maxSymbolBytes;
    private readonly int _reportIntervalMs;
    private int _srtMs;
    private readonly int _maxBlocksAhead;
    private readonly long _receiveBlockBudgetBytes;
    private readonly long _nextBlockReserveBytes;
    private readonly FecReceiveCredit _connectionCredit;
    private readonly object _sync = new();
    private readonly byte[] _decodeWorkspace;
    private readonly Dictionary<uint, ReceiveBlock> _blocks = new();
    private readonly Dictionary<uint, CompletedSample> _shadowSamples = new();
    private readonly Queue<uint> _shadowOrder = new();
    private readonly List<CompletedSample> _readyCompletedSamples = new();
    private const int MaxShadowSamples = 1024;
    private const int MaxReadyCompletedSamples = 512;
    private uint _lastSyncedSentAtMs;
    private long _completedRawSamplesRecorded;
    private long _syncFramesReceived;
    private long _lastEventNowMs;
    private uint _nextDeliverBlockId;
    private long _highestSeenBlockId = -1;
    private FecFinFrame? _fin;
    private bool _eofDelivered;
    private bool _fatalProtocolError;
    private bool _peerAborted;
    private bool _reportNeeded;
    private bool _eofReportPending;
    private bool _deliveryBlocked;
    private long _lastReportAtMs = long.MinValue / 4;
    private uint _lastReportedCumBlockId;
    private long _deliveredBytes;
    private long _retainedBlockBytes;
    private int _disposed;

    /// <summary>Creates a receiver for one flow direction. Requires options.Enabled and negotiated TCP capability.</summary>
    public CodedDatagramReceiver(
        uint flowId,
        QuicFecOptions options,
        FecCapabilities negotiated,
        int srtMs,
        FecDataCallback onData,
        Action? onEndOfStream,
        FecControlSendCallback sendControl,
        FecReceiveCredit connectionCredit)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(onData);
        ArgumentNullException.ThrowIfNull(sendControl);
        ArgumentNullException.ThrowIfNull(connectionCredit);
        if (!options.Enabled) throw new InvalidOperationException("QUIC-FEC/1 is disabled by configuration (QuicFecOptions.Enabled=false).");
        options.Validate();
        if (negotiated.Validate() != FecProtocolError.None) throw new ArgumentException("Invalid negotiated capabilities.", nameof(negotiated));
        if (!negotiated.SupportsTcp) throw new InvalidOperationException("TCP FEC capability was not negotiated.");
        if (srtMs < 0) throw new ArgumentOutOfRangeException(nameof(srtMs));
        _flowId = flowId;
        _options = options;
        _onData = onData;
        _onEndOfStream = onEndOfStream;
        _sendControl = sendControl;
        _connectionCredit = connectionCredit;
        _kMax = Math.Min(options.MaxBlockK, negotiated.MaxBlockK);
        _rMax = Math.Min(options.MaxParityR, negotiated.MaxParityR);
        _maxSymbolBytes = Math.Min(options.MaxSymbolBytes, negotiated.MaxSymbolBytes);
        _reportIntervalMs = options.ReportIntervalMs;
        _srtMs = srtMs;
        _receiveBlockBudgetBytes = Math.Min(options.FlowWindowBytes, (int)Math.Min(connectionCredit.LimitBytes, int.MaxValue));
        // The sender's flow credit is measured in application bytes; reserve a little more
        // block-window slack than FlowWindowBytes / (kMax * maxSymbolBytes) to avoid dropping
        // the leading edge of a fully credited flight. Memory is still enforced by budget below.
        int byteBound = options.FlowWindowBytes / Math.Max(1, _kMax * _maxSymbolBytes) + 2;
        _maxBlocksAhead = Math.Min(options.MaxBlocksAhead, Math.Max(1, byteBound));
        _decodeWorkspace = new byte[_kMax * _maxSymbolBytes];
        // Keep enough shared/per-flow block budget free for the in-order block to be
        // allocated and delivered. Out-of-order blocks may otherwise pin the entire
        // ledger while the delivery cursor waits for a dropped leading block.
        _nextBlockReserveBytes = ((long)_kMax + _rMax) * _maxSymbolBytes
            + (long)_kMax * sizeof(ushort)
            + (long)_rMax * sizeof(int);
    }

    /// <summary>Total application bytes delivered in order to the callback.</summary>
    public long DeliveredBytes => _deliveredBytes;

    /// <summary>First block id that has not yet been delivered in order (the peer's cumulative report cursor).</summary>
    public uint NextDeliverBlockId => _nextDeliverBlockId;

    /// <summary>Hard accounting of block data, data-length, parity-row and parity buffers currently retained.</summary>
    public long RetainedBlockBytes => _retainedBlockBytes;

    /// <summary>Number of receive block states currently retained.</summary>
    public int RetainedBlockCount
    {
        get { lock (_sync) return _blocks.Count; }
    }

    /// <summary>Number of delivered blocks currently waiting in the raw-sample shadow ledger.</summary>
    public int PendingShadowSampleCount
    {
        get { lock (_sync) return _shadowSamples.Count; }
    }

    /// <summary>Number of ids in the shadow settle queue; must equal PendingShadowSampleCount.</summary>
    public int PendingShadowOrderCount
    {
        get { lock (_sync) return _shadowOrder.Count; }
    }

    /// <summary>Number of raw samples ready to be carried by a report.</summary>
    public int ReadyRawSampleCount
    {
        get { lock (_sync) return _readyCompletedSamples.Count; }
    }

    /// <summary>Configured per-flow hard block-memory budget (FlowWindowBytes, additionally capped by the shared connection ledger).</summary>
    public long ReceiveBlockBudgetBytes => _receiveBlockBudgetBytes;

    /// <summary>Shared connection-wide receive-memory ledger used by this receiver.</summary>
    public FecReceiveCredit ConnectionCredit => _connectionCredit;

    /// <summary>True after the final block was delivered and the EOF callback fired.</summary>
    public bool EndOfStreamDelivered => _eofDelivered;

    /// <summary>True when ordered delivery stopped because the data callback refused more data.</summary>
    public bool DeliveryBlocked => _deliveryBlocked;

    /// <summary>True while the final REPORT acknowledging EOF has not yet been emitted.</summary>
    public bool FinalReportPending => _eofReportPending;

    /// <summary>True when peer ABORT was received.</summary>
    public bool PeerAborted => _peerAborted;

    /// <summary>True when a protocol invariant failed; no further delivery occurs.</summary>
    public bool ProtocolViolation => _fatalProtocolError;

    /// <summary>True once a valid FIN control frame has been accepted, even if delivery is still waiting for late data symbols.</summary>
    public bool FinReceived => _fin is not null;

    /// <summary>Number of blocks completed for delivery.</summary>
    public long BlocksCompleted { get; private set; }

    /// <summary>Number of blocks recovered by Cauchy decoding (including partial erasures).</summary>
    public long BlocksDecoded { get; private set; }

    /// <summary>Number of decode attempts that returned false.</summary>
    public long DecodeFailures { get; private set; }

    /// <summary>Number of distinct DATA symbols received (including duplicates dropped separately).</summary>
    public long DataSymbolsReceived { get; private set; }

    /// <summary>Number of distinct REPAIR symbols received.</summary>
    public long ParitySymbolsReceived { get; private set; }

    /// <summary>Number of duplicate DATA/REPAIR symbols ignored.</summary>
    public long DuplicateDrops { get; private set; }

    /// <summary>Number of datagrams dropped because blockId was outside the receive window or flow was closed.</summary>
    public long OutOfWindowDrops { get; private set; }

    /// <summary>Number of malformed or inconsistent datagrams/frames dropped.</summary>
    public long MalformedDrops { get; private set; }

    /// <summary>Number of valid datagrams dropped because allocating their block would exceed the receive memory budget.</summary>
    public long MemoryDrops { get; private set; }

    /// <summary>Number of REPORT frames emitted.</summary>
    public long ReportCount { get; private set; }

    /// <summary>Current receiver clock estimate used in REPORT_V2 freshness arithmetic (diagnostics).</summary>
    public int CurrentSrtMs => _srtMs;

    /// <summary>Latest sender SYNC timestamp received, echoed in REPORT_V2 (diagnostics).</summary>
    public uint LastSyncedSentAtMs => _lastSyncedSentAtMs;

    /// <summary>Total completed raw block samples captured before block-buffer release (diagnostics).</summary>
    public long CompletedRawSamplesRecorded => _completedRawSamplesRecorded;

    /// <summary>Completed raw samples awaiting their next REPORT_V2 (diagnostics).</summary>
    public int CompletedRawSamplesPending => _shadowSamples.Count + _readyCompletedSamples.Count;

    /// <summary>Number of SYNC control frames received (diagnostics).</summary>
    public long SyncFramesReceived => _syncFramesReceived;

    /// <summary>Updates the measured connection RTT used for report freshness/RTT fields.</summary>
    public void UpdateRttMs(int srtMs)
    {
        if (srtMs < 0) throw new ArgumentOutOfRangeException(nameof(srtMs));
        lock (_sync) _srtMs = Math.Min(srtMs, ushort.MaxValue);
    }

    /// <summary>Processes one RFC 9221 DATAGRAM payload for this flow direction.</summary>
    public void OnDatagram(ReadOnlySpan<byte> datagram, long nowMs)
    {
        lock (_sync) OnDatagramCore(datagram, nowMs);
    }

    private void OnDatagramCore(ReadOnlySpan<byte> datagram, long nowMs)
    {
        _lastEventNowMs = nowMs;
        if (Volatile.Read(ref _disposed) != 0 || _peerAborted) return;
        if (_eofDelivered) { OutOfWindowDrops++; return; }
        if (!FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _))
        {
            MalformedDrops++;
            return;
        }
        if (_fatalProtocolError || header.Mode != FecDatagramMode.Tcp || header.FlowId != _flowId
            || header.SymbolBytes < 1 || header.SymbolBytes > _maxSymbolBytes)
        {
            MalformedDrops++;
            return;
        }
        if (header.Type == FecDatagramType.Data)
        {
            if (header.BlockK > _kMax || header.SymbolIndex >= _kMax || (header.BlockK != 0 && header.SymbolIndex >= header.BlockK))
            {
                MalformedDrops++;
                return;
            }
        }
        else
        {
            if (header.BlockK is < 1 || header.BlockK > _kMax)
            {
                MalformedDrops++;
                return;
            }
            int paritySeq = header.SymbolIndex - header.BlockK;
            if (paritySeq < 0 || paritySeq >= _rMax)
            {
                MalformedDrops++;
                return;
            }
        }
        if (header.BlockId < _nextDeliverBlockId)
        {
            // Late initial symbols for a just-delivered block still belong to the raw loss
            // observation. Count them in the bounded shadow without recreating block state.
            if (!TryAccumulateShadow(header)) OutOfWindowDrops++;
            return;
        }
        if ((long)header.BlockId > _nextDeliverBlockId + _maxBlocksAhead - 1)
        {
            OutOfWindowDrops++;
            return;
        }
        // Record that this in-window block has reached the receiver even when its allocation
        // is refused under memory pressure. A later report can then explicitly tell the sender
        // that the delivery cursor still has no symbols, instead of silently reporting nothing.
        if ((long)header.BlockId > _highestSeenBlockId) _highestSeenBlockId = header.BlockId;
        try
        {
            if (header.Type == FecDatagramType.Data)
                HandleData(datagram, header);
            else
                HandleRepair(datagram, header);
        }
        catch (Exception)
        {
            // Defense in depth: malformed input must never escape into the connection DATAGRAM pump.
            _fatalProtocolError = true;
            MalformedDrops++;
            return;
        }
        if (_fatalProtocolError) return;
        _reportNeeded = true;
        TryDeliver();
    }

    private void HandleData(ReadOnlySpan<byte> datagram, in FecDatagramHeader header)
    {
        ReceiveBlock block = GetOrCreateBlock(header.BlockId);
        if (header.BlockK != 0)
        {
            int learn = LearnK(block, header.BlockK);
            if (learn != 0)
            {
                if (learn == 2 || learn == 1) _fatalProtocolError = true;
                MalformedDrops++;
                return;
            }
        }
        AllocationResult allocation = EnsureSymbolBytes(block, header.SymbolBytes);
        if (allocation == AllocationResult.SizeMismatch)
        {
            MalformedDrops++;
            RemoveBlockIfEmpty(block);
            return;
        }
        if (allocation == AllocationResult.BudgetExceeded)
        {
            MemoryDrops++;
            RemoveBlockIfEmpty(block);
            return;
        }
        if (block.KActual > 0)
        {
            if (header.SymbolIndex >= block.KActual)
            {
                _fatalProtocolError = true;
                MalformedDrops++;
                return;
            }
            // Every symbol except the final data symbol of the block is exactly W bytes.
            if (header.SymbolIndex < block.KActual - 1 && header.DataLen != block.W)
            {
                MalformedDrops++;
                return;
            }
        }
        ulong bit = 1UL << header.SymbolIndex;
        if ((block.DataMask & bit) != 0)
        {
            DuplicateDrops++;
            return;
        }
        block.DataLengths![header.SymbolIndex] = header.DataLen;
        datagram.Slice(FecDatagramHeader.Length, header.DataLen).CopyTo(block.Data.AsSpan(header.SymbolIndex * block.W));
        block.DataMask |= bit;
        block.DecodedDataMask |= bit;
        if ((long)header.BlockId > _highestSeenBlockId) _highestSeenBlockId = header.BlockId;
        DataSymbolsReceived++;
        AttemptDecode(block);
    }

    private void HandleRepair(ReadOnlySpan<byte> datagram, in FecDatagramHeader header)
    {
        int paritySeq = header.SymbolIndex - header.BlockK;
        ReceiveBlock block = GetOrCreateBlock(header.BlockId);
        int learn = LearnK(block, header.BlockK);
        if (learn != 0)
        {
            _fatalProtocolError = true;
            MalformedDrops++;
            return;
        }
        AllocationResult allocation = EnsureSymbolBytes(block, header.SymbolBytes);
        if (allocation == AllocationResult.SizeMismatch)
        {
            MalformedDrops++;
            RemoveBlockIfEmpty(block);
            return;
        }
        if (allocation == AllocationResult.BudgetExceeded)
        {
            MemoryDrops++;
            RemoveBlockIfEmpty(block);
            return;
        }
        int k = block.KActual;
        ulong fullMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
        ulong parityBit = paritySeq < 64 ? 1UL << paritySeq : 0UL;
        ulong parityBitHigh = paritySeq >= 64 ? 1UL << (paritySeq - 64) : 0UL;
        bool rawParitySeen = parityBit != 0 ? (block.RawParityMaskLow & parityBit) != 0 : (block.RawParityMaskHigh & parityBitHigh) != 0;
        if ((block.DecodedDataMask & fullMask) == fullMask)
        {
            // The DATA equations already completed this block, but initial parity symbols may
            // still be in flight. Track their raw arrival for the unbiased loss sample without
            // allocating or decoding more parity.
            if (rawParitySeen) { DuplicateDrops++; return; }
            if (parityBit != 0) block.RawParityMaskLow |= parityBit; else block.RawParityMaskHigh |= parityBitHigh;
            if ((long)header.BlockId > _highestSeenBlockId) _highestSeenBlockId = header.BlockId;
            ParitySymbolsReceived++;
            return;
        }
        for (int i = 0; i < block.ParityCount; i++)
        {
            if (block.ParityRows![i] == paritySeq)
            {
                DuplicateDrops++;
                return;
            }
        }
        if (rawParitySeen) { DuplicateDrops++; return; }
        if (block.ParityCount >= _rMax) return;
        if (!EnsureParityCapacity(block, block.ParityCount + 1))
        {
            MemoryDrops++;
            RemoveBlockIfEmpty(block);
            return;
        }
        datagram.Slice(FecDatagramHeader.Length, block.W).CopyTo(block.Parity.AsSpan(block.ParityCount * block.W));
        block.ParityRows![block.ParityCount] = paritySeq;
        block.ParityCount++;
        if (parityBit != 0) block.RawParityMaskLow |= parityBit; else block.RawParityMaskHigh |= parityBitHigh;
        if ((long)header.BlockId > _highestSeenBlockId) _highestSeenBlockId = header.BlockId;
        ParitySymbolsReceived++;
        AttemptDecode(block);
    }

    private ReceiveBlock GetOrCreateBlock(uint blockId)
    {
        if (_blocks.TryGetValue(blockId, out ReceiveBlock? block)) return block;
        block = new ReceiveBlock(blockId);
        _blocks.Add(blockId, block);
        return block;
    }

    /// <summary>Returns 0 when accepted; 1 conflict with known K; 2 mask has bits outside k; 3 out of range.</summary>
    private int LearnK(ReceiveBlock block, int k)
    {
        if (k < 1 || k > _kMax) return 3;
        if (block.KActual == 0)
        {
            if (k < 64 && (block.DataMask >> k) != 0) return 2;
            block.KActual = k;
            return 0;
        }
        return block.KActual == k ? 0 : 1;
    }

    private AllocationResult EnsureSymbolBytes(ReceiveBlock block, int w)
    {
        if (w < 1 || w > _maxSymbolBytes) return AllocationResult.SizeMismatch;
        if (block.W != 0) return block.W == w ? AllocationResult.Ok : AllocationResult.SizeMismatch;
        int dataSlots = block.KActual > 0 ? block.KActual : _kMax;
        long dataBytes = (long)dataSlots * w;
        long lengthsBytes = (long)_kMax * sizeof(ushort);
        long rowsBytes = (long)_rMax * sizeof(int);
        long add = dataBytes + lengthsBytes + rowsBytes;
        if (block.BlockId != _nextDeliverBlockId
            && (_retainedBlockBytes + add + _nextBlockReserveBytes > _receiveBlockBudgetBytes
                || _connectionCredit.UsedBytes + add + _nextBlockReserveBytes > _connectionCredit.LimitBytes))
        {
            return AllocationResult.BudgetExceeded;
        }
        if (_retainedBlockBytes + add > _receiveBlockBudgetBytes) return AllocationResult.BudgetExceeded;
        int granted = _connectionCredit.TryAcquire(checked((int)add));
        if (granted != add)
        {
            if (granted > 0) _connectionCredit.Release(granted);
            return AllocationResult.BudgetExceeded;
        }
        block.W = w;
        try
        {
            block.Data = new byte[dataBytes];
            block.DataLengths = new ushort[_kMax];
            if (_rMax > 0) block.ParityRows = new int[_rMax];
        }
        catch
        {
            _connectionCredit.Release((int)add);
            throw;
        }
        block.AllocatedBytes = add;
        _retainedBlockBytes += add;
        return AllocationResult.Ok;
    }

    private bool EnsureParityCapacity(ReceiveBlock block, int required)
    {
        if (block.ParityCapacity >= required) return true;
        int newCapacity = Math.Min(_rMax, Math.Max(required, Math.Max(4, block.ParityCapacity * 2)));
        long add = (long)(newCapacity - block.ParityCapacity) * block.W;
        if (block.BlockId != _nextDeliverBlockId
            && (_retainedBlockBytes + add + _nextBlockReserveBytes > _receiveBlockBudgetBytes
                || _connectionCredit.UsedBytes + add + _nextBlockReserveBytes > _connectionCredit.LimitBytes))
        {
            return false;
        }
        if (_retainedBlockBytes + add > _receiveBlockBudgetBytes) return false;
        int granted = _connectionCredit.TryAcquire(checked((int)add));
        if (granted != add)
        {
            if (granted > 0) _connectionCredit.Release(granted);
            return false;
        }
        byte[] next;
        try
        {
            next = new byte[newCapacity * block.W];
            if (block.Parity is not null && block.ParityCount > 0)
                Buffer.BlockCopy(block.Parity, 0, next, 0, block.ParityCount * block.W);
        }
        catch
        {
            _connectionCredit.Release((int)add);
            throw;
        }
        block.Parity = next;
        block.ParityCapacity = newCapacity;
        block.AllocatedBytes += add;
        _retainedBlockBytes += add;
        return true;
    }

    private void RemoveBlockIfEmpty(ReceiveBlock block)
    {
        if (block.DataMask != 0 || block.ParityCount != 0) return;
        RemoveBlock(block);
    }

    private void RemoveBlock(ReceiveBlock block)
    {
        ReleaseBlockAllocation(block);
        _blocks.Remove(block.BlockId);
    }

    private void ReleaseBlockAllocation(ReceiveBlock block)
    {
        if (block.AllocatedBytes <= 0) return;
        int bytes = checked((int)block.AllocatedBytes);
        block.AllocatedBytes = 0;
        _retainedBlockBytes -= bytes;
        _connectionCredit.Release(bytes);
    }

    /// <summary>Releases every retained block allocation back to the shared connection receive ledger.</summary>
    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed != 0) return;
            _disposed = 1;
            foreach (ReceiveBlock block in _blocks.Values) ReleaseBlockAllocation(block);
            _blocks.Clear();
        }
    }

    private void AttemptDecode(ReceiveBlock block)
    {
        if (block.KActual <= 0 || block.W == 0 || block.Data is null || block.ParityRows is null) return;
        int k = block.KActual;
        if (k < 64 && (block.DataMask >> k) != 0)
        {
            _fatalProtocolError = true;
            return;
        }
        int missing = k - BitOperations.PopCount(block.DataMask);
        if (missing <= 0 || block.Parity is null || block.ParityCount < missing) return;
        bool ok;
        try
        {
            ok = CauchyReedSolomon.TryDecode(
                k,
                block.W,
                block.Data.AsSpan(0, k * block.W),
                block.DataMask,
                block.Parity.AsSpan(0, block.ParityCount * block.W),
                block.ParityRows.AsSpan(0, block.ParityCount),
                block.ParityCount,
                _decodeWorkspace.AsSpan(0, missing * block.W),
                out int recovered);
            if (ok && recovered == missing)
            {
                block.DecodedDataMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
                BlocksDecoded++;
            }
            else DecodeFailures++;
        }
        catch (Exception)
        {
            _fatalProtocolError = true;
            DecodeFailures++;
        }
    }

    /// <summary>Processes an incoming BLOCK, FIN or ABORT control frame.</summary>
    public void OnControlFrame(FecControlFrame frame, long nowMs)
    {
        lock (_sync) OnControlFrameCore(frame, nowMs);
    }

    private void OnControlFrameCore(FecControlFrame frame, long nowMs)
    {
        _lastEventNowMs = nowMs;
        ArgumentNullException.ThrowIfNull(frame);
        if (Volatile.Read(ref _disposed) != 0 || _peerAborted || _fatalProtocolError) return;
        switch (frame)
        {
            case FecAbortFrame:
                _peerAborted = true;
                break;
            case FecSyncFrame sync:
                _lastSyncedSentAtMs = sync.SentAtMs;
                _syncFramesReceived++;
                // Reply to each sender SYNC through the normal report path. This is a liveness
                // signal for the current delivery cursor even when the receiver holds no block
                // state at all (for example the final DATA datagram was dropped below QUIC).
                // The sender only sends SYNC while it has an open/unacked block or pending data,
                // so idle flows do not generate periodic traffic.
                _reportNeeded = true;
                break;
            case FecBlockFrame blockFrame:
                if (blockFrame.BlockK is < 1 or > 64 || blockFrame.BlockK > _kMax || blockFrame.ParityPlanned > _rMax)
                {
                    _fatalProtocolError = true;
                    MalformedDrops++;
                    break;
                }
                if (blockFrame.BlockId < _nextDeliverBlockId)
                {
                    if (UpdateCompletedSampleMetadata(blockFrame.BlockId, blockFrame.BlockK, blockFrame.ParityPlanned))
                        _reportNeeded = true;
                    break;
                }
                if ((long)blockFrame.BlockId > _nextDeliverBlockId + _maxBlocksAhead - 1) { OutOfWindowDrops++; break; }
                ReceiveBlock block = GetOrCreateBlock(blockFrame.BlockId);
                if (LearnK(block, blockFrame.BlockK) != 0) { _fatalProtocolError = true; MalformedDrops++; break; }
                if (block.KActual < 64 && (block.DataMask >> block.KActual) != 0) { _fatalProtocolError = true; MalformedDrops++; break; }
                block.ParityPlanned = blockFrame.ParityPlanned;
                block.MetadataKnown = true;
                if ((long)blockFrame.BlockId > _highestSeenBlockId) _highestSeenBlockId = blockFrame.BlockId;
                _reportNeeded = true;
                break;
            case FecFinFrame fin:
                if (_fin is not null) { _fatalProtocolError = true; MalformedDrops++; break; }
                if (IsEmptyFin(fin))
                {
                    if (_highestSeenBlockId >= 0 || _nextDeliverBlockId != 0 || _blocks.Count != 0) { _fatalProtocolError = true; MalformedDrops++; break; }
                    _fin = fin;
                    _reportNeeded = true;
                    break;
                }
                if (fin.LastSymbolIndex >= _kMax || fin.LastDataLen == 0 || fin.LastDataLen > _maxSymbolBytes)
                {
                    _fatalProtocolError = true;
                    MalformedDrops++;
                    break;
                }
                _fin = fin;
                if ((long)fin.LastBlockId > _highestSeenBlockId) _highestSeenBlockId = fin.LastBlockId;
                if (_blocks.TryGetValue(fin.LastBlockId, out ReceiveBlock? finalBlock))
                {
                    int expectedK = fin.LastSymbolIndex + 1;
                    if (expectedK > _kMax || LearnK(finalBlock, expectedK) != 0) { _fatalProtocolError = true; MalformedDrops++; break; }
                    if (finalBlock.W != 0 && fin.LastDataLen > finalBlock.W) { _fatalProtocolError = true; MalformedDrops++; break; }
                    ushort knownLen = finalBlock.DataLengths?[fin.LastSymbolIndex] ?? 0;
                    if (knownLen != 0 && knownLen != fin.LastDataLen) { _fatalProtocolError = true; MalformedDrops++; break; }
                }
                _reportNeeded = true;
                break;
        }
        if (!_fatalProtocolError) TryDeliver();
    }

    /// <summary>Caller-driven timer: emits periodic or rate-limited REPORT frames while blocks are pending.</summary>
    public void Tick(long nowMs)
    {
        lock (_sync) TickCore(nowMs);
    }

    private void TickCore(long nowMs)
    {
        _lastEventNowMs = nowMs;
        if (Volatile.Read(ref _disposed) != 0 || _fatalProtocolError || _peerAborted) return;
        if (!_eofDelivered && (_fin is not null || _deliveryBlocked)) TryDeliver();
        SettleCompletedSamples(nowMs);
        if (_eofDelivered)
        {
            if (_eofReportPending)
            {
                // No further datagrams are accepted after EOF delivery; finalize every raw
                // sample and drain all reportable samples across as many bounded reports as
                // needed (each REPORT_V2 carries at most MaxRawReportEntries).
                FlushShadowsToReady();
                for (int i = _readyCompletedSamples.Count - 1; i >= 0; i--)
                {
                    if (!_readyCompletedSamples[i].MetadataKnown) _readyCompletedSamples.RemoveAt(i);
                }
                do
                {
                    SendReport(nowMs);
                }
                while (_readyCompletedSamples.Count > 0 && _lastSyncedSentAtMs != 0);
                _eofReportPending = false;
                _lastReportAtMs = nowMs;
            }
            return;
        }
        bool pending = false;
        foreach (ReceiveBlock block in _blocks.Values)
        {
            if (block.BlockId >= _nextDeliverBlockId && (block.DataMask != 0 || block.ParityCount != 0 || block.KActual != 0))
            {
                pending = true;
                break;
            }
        }
        bool hasRawSample = false;
        if (!pending)
        {
            for (int i = 0; i < _readyCompletedSamples.Count; i++)
            {
                if (_readyCompletedSamples[i].MetadataKnown) { hasRawSample = true; break; }
            }
        }
        // A block that was observed but could not be retained (for example a memory drop at
        // the shared receive ledger) has no live entry. Keep reporting while the highest
        // observed block is still at or ahead of the delivery cursor so the sender learns that
        // this cursor has no symbols and can repair/retransmit it. Without this, an idle
        // receiver whose only remaining work is a dropped block never emits another report.
        bool missingCursorBlock = _highestSeenBlockId >= _nextDeliverBlockId;
        if (!pending && !hasRawSample && !missingCursorBlock && !_reportNeeded && _nextDeliverBlockId == _lastReportedCumBlockId) return;
        long elapsed = nowMs - _lastReportAtMs;
        if (elapsed >= _reportIntervalMs || ((_reportNeeded || hasRawSample) && elapsed >= 5))
        {
            SendReport(nowMs);
            _reportNeeded = false;
            _lastReportAtMs = nowMs;
        }
    }

    /// <summary>Emits a REPORT_V2 carrying a higher consumed-byte credit without waiting for a data tick.</summary>
    public void SendCreditReport(long nowMs, ulong consumedBytes)
    {
        lock (_sync)
        {
            _lastEventNowMs = nowMs;
            if (Volatile.Read(ref _disposed) != 0 || _fatalProtocolError || _peerAborted) return;
            SettleCompletedSamples(nowMs);
            SendReport(nowMs, consumedBytes, _nextDeliverBlockId);
            _reportNeeded = false;
            _lastReportAtMs = nowMs;
        }
    }

    private void SendReport(long nowMs, ulong? deliveredOverride = null, uint? cumulativeOverride = null)
    {
        _ = nowMs;
        uint cumulative = cumulativeOverride ?? _nextDeliverBlockId;
        _lastReportedCumBlockId = cumulative;
        var candidates = new List<ReceiveBlock>();
        foreach (ReceiveBlock block in _blocks.Values)
        {
            if (block.BlockId >= _nextDeliverBlockId && (block.DataMask != 0 || block.ParityCount != 0 || block.KActual != 0))
                candidates.Add(block);
        }
        candidates.Sort((a, b) => a.BlockId.CompareTo(b.BlockId));
        // If the delivery cursor block was seen but could not be retained at all, it has no
        // ReceiveBlock entry. Surface it as a zero-symbol live entry: absence alone cannot
        // distinguish a dropped block from one still queued locally, while this explicit
        // report lets the sender apply its normal settled/HARQ/direct-retransmit gates.
        bool syntheticCursorEntry = _highestSeenBlockId >= _nextDeliverBlockId
            && !_blocks.ContainsKey(_nextDeliverBlockId);
        int candidateLimit = Math.Min(candidates.Count,
            syntheticCursorEntry ? QuicFecProtocol.MaxReportEntries - 1 : QuicFecProtocol.MaxReportEntries);
        int count = candidateLimit + (syntheticCursorEntry ? 1 : 0);
        var entries = new FecReportV2Entry[count];
        int entryOffset = 0;
        if (syntheticCursorEntry)
        {
            entries[entryOffset++] = new FecReportV2Entry(_nextDeliverBlockId, 0, 0, 0, 0);
        }
        for (int i = 0; i < candidateLimit; i++)
        {
            ReceiveBlock block = candidates[i];
            int rawParity = block.MetadataKnown
                ? CountParityBelow(block.RawParityMaskLow, block.RawParityMaskHigh, block.ParityPlanned)
                : block.ParityCount;
            entries[entryOffset + i] = new FecReportV2Entry(
                block.BlockId,
                GetLiveReportMask(block),
                (ushort)Math.Min(block.ParityCount, _rMax),
                (byte)BitOperations.PopCount(block.DataMask),
                (byte)Math.Min(rawParity, CauchyReedSolomon.MaxParityR));
        }
        var rawEntries = new List<FecRawBlockReport>();
        uint reportEcho = _lastSyncedSentAtMs;
        // Each raw sample is stamped with the SYNC it had actually observed when the block
        // was delivered. Only samples captured at this report's live echo may share this
        // frame; older-capture samples are sent in raw-only frames below with their own echo,
        // never relabeled with a newer SYNC received while the sample was settling.
        for (int i = 0; i < _readyCompletedSamples.Count && rawEntries.Count < QuicFecProtocol.MaxRawReportEntries; )
        {
            CompletedSample sample = _readyCompletedSamples[i];
            if (!sample.MetadataKnown) { i++; continue; }
            if (sample.CapturedSyncEcho == 0)
            {
                // No SYNC existed at capture time, so the sample can never be bound to a
                // causal epoch; discard instead of burning reports or retaining it forever.
                _readyCompletedSamples.RemoveAt(i);
                continue;
            }
            if (sample.CapturedSyncEcho != reportEcho) { i++; continue; }
            rawEntries.Add(new FecRawBlockReport(
                sample.BlockId,
                sample.RawDataMask,
                (ushort)Math.Min(CountParityBelow(sample.RawParityMaskLow, sample.RawParityMaskHigh, sample.ParityPlanned), CauchyReedSolomon.MaxParityR)));
            _readyCompletedSamples.RemoveAt(i);
        }
        _sendControl(new FecReportV2Frame(
            deliveredOverride ?? (ulong)_deliveredBytes,
            cumulative,
            (ushort)Math.Clamp(_srtMs, 0, 65535),
            reportEcho,
            entries,
            rawEntries.ToArray()));
        ReportCount++;
        // Drain remaining completed raw samples in groups sharing their exact capture echo.
        // These frames carry no live entries (so an older echo cannot drive HARQ/absence) but
        // preserve credit/cumulative delivery and let the sender validate each group against
        // the per-block post-start epoch using the capture-time echo.
        int groupGuard = _readyCompletedSamples.Count + 1;
        while (_readyCompletedSamples.Count > 0 && groupGuard-- > 0)
        {
            uint groupEcho = 0;
            for (int i = 0; i < _readyCompletedSamples.Count; )
            {
                CompletedSample sample = _readyCompletedSamples[i];
                if (!sample.MetadataKnown) { i++; continue; }
                if (sample.CapturedSyncEcho == 0) { _readyCompletedSamples.RemoveAt(i); continue; }
                groupEcho = sample.CapturedSyncEcho;
                break;
            }
            if (groupEcho == 0) break;
            var groupEntries = new List<FecRawBlockReport>();
            for (int i = 0; i < _readyCompletedSamples.Count && groupEntries.Count < QuicFecProtocol.MaxRawReportEntries; )
            {
                CompletedSample sample = _readyCompletedSamples[i];
                if (!sample.MetadataKnown) { i++; continue; }
                if (sample.CapturedSyncEcho == 0) { _readyCompletedSamples.RemoveAt(i); continue; }
                if (sample.CapturedSyncEcho != groupEcho) { i++; continue; }
                groupEntries.Add(new FecRawBlockReport(
                    sample.BlockId,
                    sample.RawDataMask,
                    (ushort)Math.Min(CountParityBelow(sample.RawParityMaskLow, sample.RawParityMaskHigh, sample.ParityPlanned), CauchyReedSolomon.MaxParityR)));
                _readyCompletedSamples.RemoveAt(i);
            }
            if (groupEntries.Count == 0) break;
            _sendControl(new FecReportV2Frame(
                deliveredOverride ?? (ulong)_deliveredBytes,
                cumulative,
                (ushort)Math.Clamp(_srtMs, 0, 65535),
                groupEcho,
                Array.Empty<FecReportV2Entry>(),
                groupEntries.ToArray()));
            ReportCount++;
        }
    }

    // A recovered non-final last symbol has no length on the wire: only FIN or DATA carries it.
    // Until either the last symbol arrives, FIN names this block, or a later block proves this
    // one non-final, TryDeliver deliberately waits. Do not tell the sender that such a block is
    // fully decoded: it would drop the block from its unacknowledged set and never resend the
    // one DATA symbol whose length the receiver still needs. The completion counts above are
    // still raw/decoded masks; this only narrows the live delivery mask so direct retransmit
    // resends that symbol. Blocks blocked transiently by application backpressure have a known
    // length and remain fully acknowledged here.
    private ulong GetLiveReportMask(ReceiveBlock block)
    {
        ulong mask = block.DecodedDataMask;
        int k = block.KActual;
        if (k <= 1) return mask;
        int last = k - 1;
        if (block.DataLengths is null || block.DataLengths[last] != 0) return mask;
        bool finalKnown = _fin is not null && _fin.LastBlockId == block.BlockId;
        bool knownNotFinal = (_fin is not null && _fin.LastBlockId > block.BlockId)
            || _highestSeenBlockId > block.BlockId;
        if (!finalKnown && !knownNotFinal) mask &= ~(1UL << last);
        return mask;
    }

    private static int CountParityBelow(ulong low, ulong high, int planned)
    {
        if (planned <= 0) return 0;
        int count;
        if (planned >= 64)
        {
            count = BitOperations.PopCount(low);
            int remaining = Math.Min(planned - 64, 32);
            ulong highMask = remaining >= 32 ? 0xFFFFFFFFUL : (1UL << remaining) - 1UL;
            count += BitOperations.PopCount(high & highMask);
        }
        else
        {
            count = BitOperations.PopCount(low & ((1UL << planned) - 1UL));
        }
        return count;
    }

    private void RecordCompletedSample(ReceiveBlock block)
    {
        if (block.KActual <= 0 || _shadowSamples.ContainsKey(block.BlockId)) return;
        var sample = new CompletedSample
        {
            BlockId = block.BlockId,
            RawDataMask = block.DataMask,
            RawParityMaskLow = block.RawParityMaskLow,
            RawParityMaskHigh = block.RawParityMaskHigh,
            RawParityCount = block.ParityCount,
            ParityPlanned = block.ParityPlanned,
            KActual = block.KActual,
            MetadataKnown = block.MetadataKnown,
            CapturedAtMs = _lastEventNowMs,
            CapturedSyncEcho = _lastSyncedSentAtMs,
        };
        _shadowSamples.Add(sample.BlockId, sample);
        _shadowOrder.Enqueue(sample.BlockId);
        _completedRawSamplesRecorded++;
        while (_shadowSamples.Count > MaxShadowSamples)
        {
            uint oldest = _shadowOrder.Dequeue();
            if (_shadowSamples.Remove(oldest, out CompletedSample? old)) AddReadySample(old);
        }
    }

    private void AddReadySample(CompletedSample sample)
    {
        _readyCompletedSamples.Add(sample);
        if (_readyCompletedSamples.Count > MaxReadyCompletedSamples) _readyCompletedSamples.RemoveAt(0);
    }

    private void SettleCompletedSamples(long nowMs)
    {
        long settleDelay = Math.Min(3000L, Math.Max(30L, (long)_srtMs + _reportIntervalMs + 10L));
        // CapturedAtMs is non-decreasing because RecordCompletedSample runs in delivery
        // order. The queue stays exactly as long as the shadow dictionary: settled (or
        // otherwise missing) ids are dequeued at settle time instead of accumulating forever.
        while (_shadowOrder.Count > 0)
        {
            uint blockId = _shadowOrder.Peek();
            if (!_shadowSamples.TryGetValue(blockId, out CompletedSample? sample))
            {
                _shadowOrder.Dequeue();
                continue;
            }
            if (nowMs - sample.CapturedAtMs < settleDelay) break;
            _shadowOrder.Dequeue();
            if (_shadowSamples.Remove(blockId)) AddReadySample(sample);
        }
    }

    private void FlushShadowsToReady()
    {
        foreach (CompletedSample sample in _shadowSamples.Values) AddReadySample(sample);
        _shadowSamples.Clear();
        _shadowOrder.Clear();
    }

    private bool TryAccumulateShadow(in FecDatagramHeader header)
    {
        if (!_shadowSamples.TryGetValue(header.BlockId, out CompletedSample? sample)) return false;
        if (header.Type == FecDatagramType.Data)
        {
            if (header.SymbolIndex >= sample.KActual) return false;
            ulong bit = 1UL << header.SymbolIndex;
            if ((sample.RawDataMask & bit) == 0)
            {
                sample.RawDataMask |= bit;
                if (header.BlockId < _nextDeliverBlockId) { /* late initial DATA remains raw-only */ }
            }
            return true;
        }
        if (header.BlockK != sample.KActual) return false;
        int paritySeq = header.SymbolIndex - header.BlockK;
        if (paritySeq < 0 || paritySeq >= CauchyReedSolomon.MaxParityR) return false;
        if (paritySeq < 64)
        {
            ulong bit = 1UL << paritySeq;
            if ((sample.RawParityMaskLow & bit) == 0) { sample.RawParityMaskLow |= bit; sample.RawParityCount++; }
        }
        else
        {
            ulong bit = 1UL << (paritySeq - 64);
            if ((sample.RawParityMaskHigh & bit) == 0) { sample.RawParityMaskHigh |= bit; sample.RawParityCount++; }
        }
        return true;
    }

    private bool UpdateCompletedSampleMetadata(uint blockId, int k, int parityPlanned)
    {
        bool found = false;
        if (_shadowSamples.TryGetValue(blockId, out CompletedSample? shadow))
        {
            shadow.KActual = k;
            shadow.ParityPlanned = parityPlanned;
            shadow.MetadataKnown = true;
            found = true;
        }
        for (int i = 0; i < _readyCompletedSamples.Count; i++)
        {
            CompletedSample ready = _readyCompletedSamples[i];
            if (ready.BlockId != blockId) continue;
            ready.KActual = k;
            ready.ParityPlanned = parityPlanned;
            ready.MetadataKnown = true;
            found = true;
        }
        return found;
    }

    private void TryDeliver()
    {
        if (_fatalProtocolError || _peerAborted || _eofDelivered) return;
        _deliveryBlocked = false;
        if (_fin is not null && IsEmptyFin(_fin))
        {
            if (_highestSeenBlockId >= 0 || _nextDeliverBlockId != 0 || _blocks.Count != 0)
            {
                _fatalProtocolError = true;
                return;
            }
            _finishEndOfStream();
            return;
        }
        while (true)
        {
            if (_fin is not null && !_eofDelivered && _fin.LastBlockId < _nextDeliverBlockId)
            {
                _finishEndOfStream();
                break;
            }
            if (!_blocks.TryGetValue(_nextDeliverBlockId, out ReceiveBlock? block)) break;
            if (block.KActual <= 0 || block.W == 0 || block.Data is null || block.DataLengths is null) break;
            int k = block.KActual;
            ulong fullMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
            if ((block.DecodedDataMask & fullMask) != fullMask) break;
            bool isFinal = _fin is not null && _fin.LastBlockId == block.BlockId;
            // Validate every directly received non-final symbol before emitting any byte of this block.
            for (int s = 0; s < k - 1; s++)
            {
                ushort len = block.DataLengths[s];
                if (len != 0 && len != block.W)
                {
                    _fatalProtocolError = true;
                    return;
                }
            }
            if (isFinal)
            {
                if (_fin!.LastSymbolIndex != (ushort)(k - 1) || _fin.LastDataLen > block.W || _fin.LastDataLen == 0)
                {
                    _fatalProtocolError = true;
                    break;
                }
                if (block.DataLengths[k - 1] != 0 && block.DataLengths[k - 1] != _fin.LastDataLen)
                {
                    _fatalProtocolError = true;
                    break;
                }
                for (int s = block.NextDeliverSymbol; s < k; s++)
                {
                    int len = s == k - 1 ? _fin.LastDataLen : block.W;
                    if (!Deliver(block.Data.AsSpan(s * block.W, len))) return;
                    block.NextDeliverSymbol = s + 1;
                }
                RecordCompletedSample(block);
                RemoveBlock(block);
                _nextDeliverBlockId++;
                BlocksCompleted++;
                _finishEndOfStream();
                break;
            }
            if (_fin is not null && _fin.LastBlockId < block.BlockId)
            {
                _fatalProtocolError = true;
                break;
            }
            if (k == 1)
            {
                // Every closed one-symbol block carries exactly W bytes. A short single
                // symbol is emitted with block-local W equal to its length (timer flush or
                // a single-symbol EOF write), so a recovered symbol can be delivered
                // without waiting for FIN or a later block.
                ushort soleLength = block.DataLengths[0];
                if (soleLength != 0 && soleLength != block.W)
                {
                    _fatalProtocolError = true;
                    return;
                }
                if (!Deliver(block.Data.AsSpan(0, block.W))) return;
                RecordCompletedSample(block);
                RemoveBlock(block);
                _nextDeliverBlockId++;
                BlocksCompleted++;
                continue;
            }
            bool knownNotFinal = (_fin is not null && _fin.LastBlockId > block.BlockId) || _highestSeenBlockId > block.BlockId;
            ushort lastLength = block.DataLengths[k - 1];
            if (lastLength != 0 && lastLength != block.W && knownNotFinal)
            {
                _fatalProtocolError = true;
                break;
            }
            for (int s = block.NextDeliverSymbol; s < k - 1; s++)
            {
                if (!Deliver(block.Data.AsSpan(s * block.W, block.W))) return;
                block.NextDeliverSymbol = s + 1;
            }
            if (block.NextDeliverSymbol == k - 1)
            {
                if (lastLength != 0 && lastLength < block.W)
                {
                    if (knownNotFinal) { _fatalProtocolError = true; break; }
                    break;
                }
                if (knownNotFinal || lastLength == block.W)
                {
                    if (!Deliver(block.Data.AsSpan((k - 1) * block.W, block.W))) return;
                    block.NextDeliverSymbol = k;
                }
                else break;
            }
            if (block.NextDeliverSymbol >= k)
            {
                RecordCompletedSample(block);
                RemoveBlock(block);
                _nextDeliverBlockId++;
                BlocksCompleted++;
                continue;
            }
            break;
        }
    }

    private void _finishEndOfStream()
    {
        if (_eofDelivered) return;
        _eofDelivered = true;
        // A direction that never carried any coded block has nothing for the peer to release.
        // Sending an empty final REPORT there only races with the peer closing the control stream.
        _eofReportPending = _highestSeenBlockId >= 0 || _nextDeliverBlockId > 0 || _blocks.Count != 0;
        _onEndOfStream?.Invoke();
    }

    private bool Deliver(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty) return true;
        if (!_onData(bytes))
        {
            _deliveryBlocked = true;
            return false;
        }
        _deliveredBytes += bytes.Length;
        return true;
    }

    private static bool IsEmptyFin(FecFinFrame fin) =>
        fin.LastBlockId == 0 && fin.LastSymbolIndex == QuicFecProtocol.EmptyFinSymbolIndex && fin.LastDataLen == 0 && fin.Reserved == 0;
}
