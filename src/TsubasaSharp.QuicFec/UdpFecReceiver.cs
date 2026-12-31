using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// Best-effort QUIC-UDP-FEC/1 receiver for one flow direction. PLAIN and direct DATA payloads
/// are delivered immediately. Opt-in block mode retains bounded DATA/parity state until its
/// deadline, recovers only missing DATA symbols with the self-owned GF(256) Cauchy codec and
/// never retransmits or orders datagrams. Every retained buffer is charged at its ArrayPool
/// bucket size (rounded up to the power-of-two array the pool returns) and every tombstone to a
/// per-flow window and a shared per-connection ledger before allocation.
/// </summary>
public sealed class UdpFecReceiver : IDisposable
{
    private const int BaseBlockBytes = 1024;
    private const int PerStoredSymbolOverheadBytes = 32;
    private const int MinArrayPoolBucketBytes = 16;
    private const int DataLengthsArrayOverheadBytes = 24;
    private const int TombstoneBytes = 32;
    private const int MaxClosedBlockIds = 1024;
    private const int MaxDecodeAttempts = 2;
    private const int MinPurgeIntervalMs = 2;

    private readonly object _sync = new();
    private readonly uint _flowTag;
    private readonly UdpFecOptions _options;
    private readonly FecReceiveCredit _connectionCredit;
    private readonly UdpFecDeliverCallback _onData;
    private readonly int _kMax;
    private readonly int _rMax;
    private readonly int _maxSymbolBytes;
    private readonly int _maxBlocksAhead;
    private readonly int _blockReservationBytes;
    private readonly int _maxTombstones;
    private readonly long _flowWindowBytes;
    private readonly Dictionary<uint, BlockState> _blocks = new();
    private readonly Dictionary<uint, long> _tombstones = new();
    private readonly HashSet<uint> _closedBlocks = new();
    private readonly Queue<uint> _closedOrder = new();
    private int _srtMs;
    private int _tSmallMs;
    private long _nextPurgeMs = long.MinValue;
    private int _disposed;
    private long _highestSeenBlockId = -1;
    private long _retainedBytes;
    private long _plainDelivered;
    private long _directDelivered;
    private long _recoveredDelivered;
    private long _duplicateDrops;
    private long _malformedDrops;
    private long _foreignFlowTagDrops;
    private long _unsupportedBlockDrops;
    private long _capacityDrops;
    private long _memoryDrops;
    private long _tombstonesExpired;
    private long _blocksCompleted;
    private long _blocksDecoded;
    private long _blocksExpired;
    private long _blocksFailed;
    private long _decodeFailures;
    private long _blockConflicts;
    private long _dataSymbolsReceived;
    private long _paritySymbolsReceived;
    private long _outOfWindowDrops;

    /// <summary>
    /// Creates a receiver for one flow direction. <paramref name="connectionCredit"/> is the
    /// shared per-connection ledger; <paramref name="srtMs"/> initializes tail and block deadlines.
    /// </summary>
    public UdpFecReceiver(
        uint flowTag,
        UdpFecOptions options,
        FecCapabilities negotiated,
        int srtMs,
        FecReceiveCredit connectionCredit,
        UdpFecDeliverCallback onData)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        ArgumentNullException.ThrowIfNull(connectionCredit);
        ArgumentNullException.ThrowIfNull(onData);
        if (flowTag > UdpFecProtocol.MaxFlowTag) throw new ArgumentOutOfRangeException(nameof(flowTag));
        if (srtMs is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(srtMs));
        FecProtocolError error = negotiated.Validate();
        if (error != FecProtocolError.None || negotiated.Version != UdpFecProtocol.Version
            || negotiated.Flags != FecCapabilityFlags.UdpFec)
            throw new ArgumentException("The negotiated capability is not a QUIC-UDP-FEC/1 record.", nameof(negotiated));
        _flowTag = flowTag;
        _options = options;
        _connectionCredit = connectionCredit;
        _onData = onData;
        _kMax = Math.Min(options.MaxBlockK, negotiated.MaxBlockK);
        _rMax = Math.Min(options.MaxParityR, negotiated.MaxParityR);
        _maxSymbolBytes = Math.Min(options.MaxSymbolBytes, negotiated.MaxSymbolBytes);
        _maxBlocksAhead = options.MaxBlocksAhead;
        _blockReservationBytes = BaseBlockBytes + (_kMax + _rMax) * IntPtr.Size
            + DataLengthsArrayOverheadBytes + _kMax * sizeof(ushort);
        _maxTombstones = UdpFecProtocol.MaxTailTombstones;
        _flowWindowBytes = Math.Min(options.FlowWindowBytes, connectionCredit.LimitBytes);
        _srtMs = srtMs;
        _tSmallMs = UdpFecProtocol.GetTailDeadlineMs(srtMs);
    }

    /// <summary>Expected 24-bit flow tag; datagrams with another tag are counted and dropped.</summary>
    public uint FlowTag => _flowTag;
    /// <summary>Negotiated/configured maximum data symbols per block.</summary>
    public int EffectiveMaxBlockK => _kMax;
    /// <summary>Negotiated/configured maximum repair symbols per block.</summary>
    public int EffectiveMaxParityR => _rMax;
    /// <summary>Negotiated/configured maximum block symbol width.</summary>
    public int EffectiveMaxSymbolBytes => _maxSymbolBytes;
    /// <summary>Current tail deduplication window in milliseconds for newly created tombstones.</summary>
    public int RecoveryWindowMs { get { lock (_sync) return _tSmallMs; } }
    /// <summary>Bytes currently reserved by this receiver's blocks and tombstones in the shared ledger.</summary>
    public long RetainedBytes { get { lock (_sync) return _retainedBytes; } }
    /// <summary>Bytes currently reserved across all receivers sharing the connection ledger.</summary>
    public long ConnectionCreditUsed => _connectionCredit.UsedBytes;
    /// <summary>Number of active block-mode states currently retained.</summary>
    public int ActiveBlockCount { get { lock (_sync) return _blocks.Count; } }
    /// <summary>Number of live deduplication tombstones currently retained.</summary>
    public int TombstoneCount { get { lock (_sync) return _tombstones.Count; } }
    /// <summary>Number of PLAIN payloads delivered.</summary>
    public long PlainDelivered { get { lock (_sync) return _plainDelivered; } }
    /// <summary>Number of symbols delivered directly on DATA arrival (including DATA-only panic paths).</summary>
    public long DirectDelivered { get { lock (_sync) return _directDelivered; } }
    /// <summary>Number of missing symbols reconstructed from parity and delivered.</summary>
    public long RecoveredDelivered { get { lock (_sync) return _recoveredDelivered; } }
    /// <summary>Number of duplicate tail copies, duplicate symbols, or post-completion symbols suppressed.</summary>
    public long DuplicateDrops { get { lock (_sync) return _duplicateDrops; } }
    /// <summary>Number of datagrams rejected by strict decoding or internal consistency checks.</summary>
    public long MalformedDrops { get { lock (_sync) return _malformedDrops; } }
    /// <summary>Number of well-formed coded datagrams carrying a foreign flow tag.</summary>
    public long ForeignFlowTagDrops { get { lock (_sync) return _foreignFlowTagDrops; } }
    /// <summary>Number of coded datagrams dropped because their k exceeds the negotiated limit.</summary>
    public long UnsupportedBlockDrops { get { lock (_sync) return _unsupportedBlockDrops; } }
    /// <summary>Number of first copies dropped because the tombstone or active-block bound was full.</summary>
    public long CapacityDrops { get { lock (_sync) return _capacityDrops; } }
    /// <summary>Number of first copies or allocations dropped because the flow/connection byte ledger was exhausted.</summary>
    public long MemoryDrops { get { lock (_sync) return _memoryDrops; } }
    /// <summary>Number of tombstones removed after their deduplication window elapsed.</summary>
    public long TombstonesExpired { get { lock (_sync) return _tombstonesExpired; } }
    /// <summary>Number of blocks completed because all DATA arrived directly or parity decoded them.</summary>
    public long BlocksCompleted { get { lock (_sync) return _blocksCompleted; } }
    /// <summary>Number of blocks whose missing DATA symbols were recovered by parity decoding.</summary>
    public long BlocksDecoded { get { lock (_sync) return _blocksDecoded; } }
    /// <summary>Number of active blocks released at deadline without full delivery.</summary>
    public long BlocksExpired { get { lock (_sync) return _blocksExpired; } }
    /// <summary>Number of blocks abandoned after decode failures or irreconcilable shape conflicts.</summary>
    public long BlocksFailed { get { lock (_sync) return _blocksFailed; } }
    /// <summary>Number of Cauchy decode attempts that returned false.</summary>
    public long DecodeFailures { get { lock (_sync) return _decodeFailures; } }
    /// <summary>Number of blocks dropped for conflicting k/W or DATA length state.</summary>
    public long BlockConflicts { get { lock (_sync) return _blockConflicts; } }
    /// <summary>Number of DATA symbols stored in block state.</summary>
    public long DataSymbolsReceived { get { lock (_sync) return _dataSymbolsReceived; } }
    /// <summary>Number of distinct REPAIR rows stored in block state.</summary>
    public long ParitySymbolsReceived { get { lock (_sync) return _paritySymbolsReceived; } }
    /// <summary>Number of coded datagrams dropped because their block id fell behind the active window.</summary>
    public long OutOfWindowDrops { get { lock (_sync) return _outOfWindowDrops; } }

    /// <summary>Updates the SRTT used for tombstones and for deadlines of blocks created after this call.</summary>
    public void UpdateSmoothedRtt(int srtMs)
    {
        if (srtMs is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(srtMs));
        lock (_sync)
        {
            _srtMs = srtMs;
            _tSmallMs = UdpFecProtocol.GetTailDeadlineMs(srtMs);
        }
    }

    /// <summary>Processes one DATAGRAM frame. Never throws for malformed input and never retransmits.</summary>
    public void OnDatagram(ReadOnlySpan<byte> datagram, long nowMs)
    {
        lock (_sync)
        {
            if (_disposed != 0) return;
            // Bulk traffic arrives at ~100k datagrams/s. Scanning the tombstone and block tables on
            // every datagram is wasted work; Tick (5 ms pump) still drives expiry and this bounds
            // the extra latency of deadline cleanup on the receive path to MinPurgeIntervalMs.
            if (nowMs >= _nextPurgeMs)
            {
                PurgeExpired(nowMs);
                _nextPurgeMs = nowMs + MinPurgeIntervalMs;
            }
            if (!UdpFecDatagramCodec.TryDecode(datagram, out UdpFecDatagramHeader header, out int payloadOffset, out _))
            {
                _malformedDrops++;
                return;
            }
            if (header.Kind == 0)
            {
                if (header.FlowTag != _flowTag)
                {
                    _foreignFlowTagDrops++;
                    return;
                }
                _plainDelivered++;
                _onData(datagram.Slice(payloadOffset));
                return;
            }
            if (header.FlowTag != _flowTag)
            {
                _foreignFlowTagDrops++;
                return;
            }
            if (header.Kind == 1)
            {
                if (header.BlockK > _kMax) { _unsupportedBlockDrops++; return; }
                if (header.BlockW > _maxSymbolBytes || header.InnerLength + 2 > _maxSymbolBytes) { _malformedDrops++; return; }
                HandleData(header, datagram, payloadOffset, nowMs);
                return;
            }
            if (header.BlockK > _kMax) { _unsupportedBlockDrops++; return; }
            if (header.BlockW > _maxSymbolBytes || header.SymbolIndex >= _rMax) { _malformedDrops++; return; }
            HandleRepair(header, datagram.Slice(payloadOffset, header.BlockW), nowMs);
        }
    }

    /// <summary>Purges expired tombstones and block state and releases their ledger bytes.</summary>
    public void Tick(long nowMs)
    {
        lock (_sync)
        {
            if (_disposed != 0) return;
            PurgeExpired(nowMs);
            _nextPurgeMs = nowMs + MinPurgeIntervalMs;
        }
    }

    /// <summary>Releases every retained block and tombstone charge from the shared ledger. Idempotent.</summary>
    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed != 0) return;
            _disposed = 1;
            foreach (BlockState block in _blocks.Values) ReleaseBlockAllocation(block);
            _blocks.Clear();
            long tombstoneBytes = (long)_tombstones.Count * TombstoneBytes;
            if (tombstoneBytes > 0) ReleaseBytes(tombstoneBytes);
            _tombstones.Clear();
            _closedBlocks.Clear();
            _closedOrder.Clear();
        }
    }

    private void HandleData(in UdpFecDatagramHeader header, ReadOnlySpan<byte> datagram, int payloadOffset, long nowMs)
    {
        uint blockId = header.BlockId;
        bool knownK = header.BlockK > 0;
        bool kOne = header.BlockK == 1;
        if (HasActiveTombstone(blockId)) { _duplicateDrops++; return; }
        bool hasExisting = _blocks.TryGetValue(blockId, out BlockState? existingBlock);
        if (kOne && (header.SymbolIndex != 0 || header.BlockW != (ushort)(header.InnerLength + 2))) { _malformedDrops++; return; }
        if (IsTooOld(blockId))
        {
            _outOfWindowDrops++;
            DeliverDirectWithoutState(datagram.Slice(payloadOffset, header.InnerLength));
            return;
        }
        if (IsClosedBlock(blockId))
        {
            // Late DATA for a completed/expired/closed block is still delivered best-effort, but must not
            // recreate retained block state (which could later decode and re-deliver this symbol).
            DeliverDirectWithoutState(datagram.Slice(payloadOffset, header.InnerLength));
            return;
        }
        if (kOne && !hasExisting)
        {
            DeliverSingleSymbol(blockId, datagram.Slice(payloadOffset, header.InnerLength), nowMs, fromRepair: false);
            return;
        }
        NoteSeenBlock(blockId);
        BlockState? block = existingBlock;
        if (block is null && !TryCreateBlock(blockId, nowMs, out block))
        {
            // Remember that this block id was already delivered without retained state. Later REPAIR for the
            // same id must not allocate a fresh block and decode/deliver this symbol a second time.
            MarkClosedBlock(blockId);
            DeliverDirectWithoutState(datagram.Slice(payloadOffset, header.InnerLength));
            return;
        }
        if (knownK && !ApplyShape(block!, header.BlockK, header.BlockW, out bool dropBlock))
        {
            _malformedDrops++;
            if (dropBlock) DropInvalidBlock(block!);
            return;
        }
        int symbol = header.SymbolIndex;
        if (symbol >= _kMax || (block!.K > 0 && symbol >= block.K)) { _malformedDrops++; return; }
        int vectorLength = header.InnerLength + 2;
        if (block.W > 0 && vectorLength > block.W) { _malformedDrops++; return; }
        ulong bit = 1UL << symbol;
        if ((block.DataReceivedMask & bit) != 0) { _duplicateDrops++; return; }
        int symbolBucket = ArrayPoolBucketSize(vectorLength);
        if (!TryReserveForBlock(block, symbolBucket + PerStoredSymbolOverheadBytes))
        {
            _memoryDrops++;
            block.DecodeDisabled = true;
            if ((block.DataDeliveredMask & bit) == 0)
            {
                block.DataDeliveredMask |= bit;
                _directDelivered++;
                _onData(datagram.Slice(payloadOffset, header.InnerLength));
            }
            return;
        }
        byte[] symbolBuffer = ArrayPool<byte>.Shared.Rent(symbolBucket);
        datagram.Slice(payloadOffset - 2, vectorLength).CopyTo(symbolBuffer);
        block.Data[symbol] = symbolBuffer;
        block.DataLengths[symbol] = (ushort)vectorLength;
        block.DataReceivedMask |= bit;
        _dataSymbolsReceived++;
        if ((block.DataDeliveredMask & bit) == 0)
        {
            block.DataDeliveredMask |= bit;
            _directDelivered++;
            _onData(datagram.Slice(payloadOffset, header.InnerLength));
        }
        if (block.K > 0 && block.W > 0) TryDecodeOrComplete(block, nowMs);
    }

    private void HandleRepair(in UdpFecDatagramHeader header, ReadOnlySpan<byte> payload, long nowMs)
    {
        uint blockId = header.BlockId;
        int k = header.BlockK;
        int w = header.BlockW;
        int row = header.SymbolIndex;
        if (k == 1)
        {
            if (row != 0) { _malformedDrops++; return; }
            int innerLength = BinaryPrimitives.ReadUInt16BigEndian(payload);
            if (innerLength != w - 2) { _malformedDrops++; return; }
            if (HasActiveTombstone(blockId)) { _duplicateDrops++; return; }
            if (IsTooOld(blockId) || IsClosedBlock(blockId)) { _outOfWindowDrops++; return; }
            NoteSeenBlock(blockId);
            if (TryGetExistingBlock(blockId, out BlockState? existing))
            {
                if (existing!.K > 1 || (existing.K == 1 && existing.W != w) || existing.W > w)
                { _malformedDrops++; return; }
                if (!ApplyShape(existing, 1, w, out bool dropBlock))
                {
                    _malformedDrops++;
                    if (dropBlock) DropInvalidBlock(existing);
                    return;
                }
                if ((existing.DataDeliveredMask & 1UL) == 0)
                {
                    _recoveredDelivered++;
                    _onData(payload.Slice(2, innerLength));
                    _blocksDecoded++;
                }
                else _duplicateDrops++;
                CompleteBlock(existing, decoded: false, nowMs);
                return;
            }
            DeliverSingleSymbol(blockId, payload.Slice(2, innerLength), nowMs, fromRepair: true);
            return;
        }
        if (HasActiveTombstone(blockId)) { _duplicateDrops++; return; }
        if (IsTooOld(blockId) || IsClosedBlock(blockId)) { _outOfWindowDrops++; return; }
        NoteSeenBlock(blockId);
        BlockState? block = GetExistingBlock(blockId);
        if (block is null && !TryCreateBlock(blockId, nowMs, out block)) return;
        if (!ApplyShape(block!, k, w, out bool invalidBlock))
        {
            _malformedDrops++;
            if (invalidBlock) DropInvalidBlock(block!);
            return;
        }
        if (block!.Parity[row] is not null) { _duplicateDrops++; return; }
        int parityBucket = ArrayPoolBucketSize(w);
        if (!TryReserveForBlock(block, parityBucket + PerStoredSymbolOverheadBytes))
        {
            _memoryDrops++;
            return;
        }
        byte[] parityBuffer = ArrayPool<byte>.Shared.Rent(parityBucket);
        payload.CopyTo(parityBuffer);
        block.Parity[row] = parityBuffer;
        block.ParityCount++;
        _paritySymbolsReceived++;
        TryDecodeOrComplete(block, nowMs);
    }

    private void TryDecodeOrComplete(BlockState block, long nowMs)
    {
        if (block.DecodeDisabled || block.K <= 0 || block.W <= 0) return;
        int k = block.K;
        int w = block.W;
        ulong allMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
        ulong dataMask = block.DataReceivedMask & allMask;
        if (dataMask == allMask) { CompleteBlock(block, decoded: false, nowMs); return; }
        int equations = BitOperations.PopCount(dataMask) + block.ParityCount;
        if (equations < k) return;
        if (block.DecodeAttempts >= MaxDecodeAttempts) return;
        int missing = k - BitOperations.PopCount(dataMask);
        if (block.ParityCount < missing) return;
        int dataCompactBucket = ArrayPoolBucketSize(k * w);
        int parityCompactBucket = ArrayPoolBucketSize(missing * w);
        int workspaceBucket = ArrayPoolBucketSize(missing * w);
        int scratchBytes = dataCompactBucket + parityCompactBucket + workspaceBucket;
        if (!TryReserveBytes(scratchBytes))
        {
            _memoryDrops++;
            return;
        }
        block.DecodeAttempts++;
        Span<int> rows = stackalloc int[missing];
        int rowCount = 0;
        for (int row = 0; row < _rMax; row++)
        {
            if (block.Parity[row] is not null)
            {
                rows[rowCount++] = row;
                if (rowCount == missing) break;
            }
        }
        byte[]? dataCompact = null;
        byte[]? parityCompact = null;
        byte[]? workspace = null;
        bool decoded = false;
        int recovered = 0;
        try
        {
            dataCompact = ArrayPool<byte>.Shared.Rent(dataCompactBucket);
            parityCompact = ArrayPool<byte>.Shared.Rent(parityCompactBucket);
            workspace = ArrayPool<byte>.Shared.Rent(workspaceBucket);
            Span<byte> dataSpan = dataCompact.AsSpan(0, k * w);
            dataSpan.Clear();
            for (int i = 0; i < k; i++)
            {
                if (block.Data[i] is { } symbol)
                    symbol.AsSpan(0, block.DataLengths[i]).CopyTo(dataSpan.Slice(i * w, block.DataLengths[i]));
            }
            Span<byte> paritySpan = parityCompact.AsSpan(0, missing * w);
            for (int index = 0; index < rowCount; index++)
                block.Parity[rows[index]]!.AsSpan(0, w).CopyTo(paritySpan.Slice(index * w, w));
            decoded = CauchyReedSolomon.TryDecode(
                k, w, dataSpan, dataMask, paritySpan, rows, rowCount,
                workspace.AsSpan(0, missing * w), out recovered);
            if (decoded)
            {
                for (int i = 0; i < k; i++)
                {
                    if (((dataMask >> i) & 1UL) != 0) continue;
                    int innerLength = BinaryPrimitives.ReadUInt16BigEndian(dataSpan.Slice(i * w, 2));
                    if (innerLength > w - 2) { _malformedDrops++; continue; }
                    ulong bit = 1UL << i;
                    if ((block.DataDeliveredMask & bit) != 0) continue;
                    block.DataDeliveredMask |= bit;
                    _recoveredDelivered++;
                    _onData(dataSpan.Slice(i * w + 2, innerLength));
                }
            }
        }
        catch (ArgumentException)
        {
            decoded = false;
            recovered = 0;
        }
        finally
        {
            if (dataCompact is not null) ArrayPool<byte>.Shared.Return(dataCompact);
            if (parityCompact is not null) ArrayPool<byte>.Shared.Return(parityCompact);
            if (workspace is not null) ArrayPool<byte>.Shared.Return(workspace);
            ReleaseBytes(scratchBytes);
        }
        if (decoded)
        {
            _blocksDecoded++;
            CompleteBlock(block, decoded: true, nowMs);
            return;
        }
        _decodeFailures++;
        if (block.DecodeAttempts >= MaxDecodeAttempts)
        {
            _blocksFailed++;
            ReleaseBlockAllocation(block);
            _blocks.Remove(block.BlockId);
            MarkClosedBlock(block.BlockId);
        }
    }

    private void CompleteBlock(BlockState block, bool decoded, long nowMs)
    {
        if (!_blocks.Remove(block.BlockId)) return;
        _blocksCompleted++;
        MarkClosedBlock(block.BlockId);
        long expiry = block.DeadlineMs <= nowMs ? nowMs + 1 : block.DeadlineMs;
        ReleaseBlockAllocation(block);
        TryAddTombstone(block.BlockId, expiry, countDrop: false);
    }

    private void DropInvalidBlock(BlockState block)
    {
        if (!_blocks.Remove(block.BlockId)) return;
        _blockConflicts++;
        _blocksFailed++;
        MarkClosedBlock(block.BlockId);
        ReleaseBlockAllocation(block);
    }

    private bool ApplyShape(BlockState block, int k, int w, out bool dropBlock)
    {
        dropBlock = false;
        if (block.K == 0 && block.W == 0)
        {
            for (int i = 0; i < _kMax; i++)
            {
                if (block.Data[i] is not null && (i >= k || block.DataLengths[i] > w))
                {
                    dropBlock = true;
                    return false;
                }
            }
            block.K = k;
            block.W = w;
            return true;
        }
        return block.K == k && block.W == w;
    }

    private bool TryCreateBlock(uint blockId, long nowMs, out BlockState? block)
    {
        block = null;
        if (_blocks.Count >= _maxBlocksAhead)
        {
            _capacityDrops++;
            return false;
        }
        if (!TryReserveBytes(_blockReservationBytes))
        {
            _memoryDrops++;
            return false;
        }
        block = new BlockState(blockId, _kMax, _rMax, BaseBlockBytes,
            nowMs + UdpFecProtocol.GetBlockDeadlineMs(_srtMs, _options.BlockFlushMs));
        block.ReservedBytes = _blockReservationBytes;
        _blocks.Add(blockId, block);
        return true;
    }

    private void MarkClosedBlock(uint blockId)
    {
        if (!_closedBlocks.Add(blockId)) return;
        _closedOrder.Enqueue(blockId);
        while (_closedOrder.Count > MaxClosedBlockIds)
            _closedBlocks.Remove(_closedOrder.Dequeue());
    }

    private bool IsClosedBlock(uint blockId) => _closedBlocks.Contains(blockId);

    private bool IsTooOld(uint blockId)
        => _highestSeenBlockId >= 0 && (long)blockId + _maxBlocksAhead <= _highestSeenBlockId;

    private void NoteSeenBlock(uint blockId)
    {
        if ((long)blockId > _highestSeenBlockId) _highestSeenBlockId = blockId;
    }

    private BlockState? GetExistingBlock(uint blockId)
    {
        _blocks.TryGetValue(blockId, out BlockState? block);
        return block;
    }

    private bool TryGetExistingBlock(uint blockId, out BlockState? block)
        => _blocks.TryGetValue(blockId, out block);

    private void DeliverSingleSymbol(uint blockId, ReadOnlySpan<byte> payload, long nowMs, bool fromRepair)
    {
        if (!TryAddTombstone(blockId, nowMs + _tSmallMs, countDrop: true)) return;
        MarkClosedBlock(blockId);
        NoteSeenBlock(blockId);
        if (fromRepair) _recoveredDelivered++; else _directDelivered++;
        _onData(payload);
    }

    private void DeliverDirectWithoutState(ReadOnlySpan<byte> payload)
    {
        _directDelivered++;
        _onData(payload);
    }

    private bool HasActiveTombstone(uint blockId) => _tombstones.ContainsKey(blockId);

    private bool TryAddTombstone(uint blockId, long expiry, bool countDrop)
    {
        if (_tombstones.ContainsKey(blockId)) return true;
        if (_tombstones.Count >= _maxTombstones)
        {
            if (countDrop) _capacityDrops++;
            return false;
        }
        if (!TryReserveBytes(TombstoneBytes))
        {
            _memoryDrops++;
            return false;
        }
        _tombstones.Add(blockId, expiry);
        return true;
    }

    private void PurgeExpired(long nowMs)
    {
        if (_tombstones.Count > 0)
        {
            List<uint>? expired = null;
            foreach (KeyValuePair<uint, long> entry in _tombstones)
            {
                if (entry.Value <= nowMs) (expired ??= new List<uint>()).Add(entry.Key);
            }
            if (expired is not null)
            {
                foreach (uint blockId in expired) _tombstones.Remove(blockId);
                ReleaseBytes((long)expired.Count * TombstoneBytes);
                _tombstonesExpired += expired.Count;
            }
        }
        if (_blocks.Count > 0)
        {
            List<BlockState>? expiredBlocks = null;
            foreach (BlockState block in _blocks.Values)
            {
                if (block.DeadlineMs <= nowMs) (expiredBlocks ??= new List<BlockState>()).Add(block);
            }
            if (expiredBlocks is not null)
            {
                foreach (BlockState block in expiredBlocks)
                {
                    if (!_blocks.Remove(block.BlockId)) continue;
                    _blocksExpired++;
                    MarkClosedBlock(block.BlockId);
                    ReleaseBlockAllocation(block);
                }
            }
        }
    }

    private bool TryReserveForBlock(BlockState block, long bytes)
    {
        if (!TryReserveBytes(bytes)) return false;
        block.ReservedBytes += bytes;
        return true;
    }

    /// <summary>
    /// Size returned by <see cref="ArrayPool{T}.Shared"/> for these buckets: the next power
    /// of two at or above the request (minimum 16 bytes). Charging the bucket, not the logical
    /// symbol length, keeps the ledger above the actually retained array bytes.
    /// </summary>
    private static int ArrayPoolBucketSize(int requested)
    {
        if (requested <= MinArrayPoolBucketBytes) return MinArrayPoolBucketBytes;
        int bucket = MinArrayPoolBucketBytes;
        while (bucket < requested) bucket <<= 1;
        return bucket;
    }

    private bool TryReserveBytes(long bytes)
    {
        if (bytes <= 0) return true;
        if (bytes > int.MaxValue || _retainedBytes + bytes > _flowWindowBytes) return false;
        int granted = _connectionCredit.TryAcquire((int)bytes);
        if (granted != bytes)
        {
            if (granted > 0) _connectionCredit.Release(granted);
            return false;
        }
        _retainedBytes += bytes;
        return true;
    }

    private void ReleaseBlockAllocation(BlockState block)
    {
        for (int i = 0; i < block.Data.Length; i++)
        {
            if (block.Data[i] is { } data)
            {
                block.Data[i] = null;
                ArrayPool<byte>.Shared.Return(data);
            }
        }
        for (int i = 0; i < block.Parity.Length; i++)
        {
            if (block.Parity[i] is { } parity)
            {
                block.Parity[i] = null;
                ArrayPool<byte>.Shared.Return(parity);
            }
        }
        if (block.ReservedBytes <= 0) return;
        ReleaseBytes(block.ReservedBytes);
        block.ReservedBytes = 0;
    }

    private void ReleaseBytes(long bytes)
    {
        if (bytes <= 0) return;
        _retainedBytes -= bytes;
        _connectionCredit.Release((int)bytes);
    }

    private sealed class BlockState
    {
        internal BlockState(uint blockId, int maxK, int maxR, int reservedBytes, long deadlineMs)
        {
            BlockId = blockId;
            Data = new byte[]?[maxK];
            DataLengths = new ushort[maxK];
            Parity = new byte[]?[maxR];
            ReservedBytes = reservedBytes;
            DeadlineMs = deadlineMs;
        }

        internal uint BlockId { get; }
        internal byte[]?[] Data { get; }
        internal ushort[] DataLengths { get; }
        internal byte[]?[] Parity { get; }
        internal int K;
        internal int W;
        internal ulong DataReceivedMask;
        internal ulong DataDeliveredMask;
        internal int ParityCount;
        internal int DecodeAttempts;
        internal bool DecodeDisabled;
        internal long DeadlineMs;
        internal long ReservedBytes;
    }
}
