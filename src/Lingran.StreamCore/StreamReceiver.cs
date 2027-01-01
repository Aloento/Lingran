using System.Numerics;

namespace Lingran.StreamCore;

/// <summary>
/// Single-owner product receiver: validates wire v2 session/direction and exact per-block metadata, recovers blocks
/// with Cauchy FEC/HARQ, delivers in-order exact valid bytes into the bounded receive ring (backpressure aware),
/// learns the explicit END descriptor/gap metadata, and builds strictly validated cumulative reports.
/// </summary>
internal sealed class StreamReceiver
{
    private sealed class ReceiverSlot
    {
        public bool Active;
        public uint BlockId;
        public byte DataCount;
        public uint ValidAppBytes;
        public byte BaseRows;
        public ulong DataMask;
        public ulong AvailableMask;
        public uint ParityMask;
        public int ReceivedData;
        public int ReceivedParity;
        public bool Complete;
        public bool Recovered;
        public bool Delivered;
        public OwnFecBlock? Block;
    }

    private readonly struct PlanKey : IEquatable<PlanKey>
    {
        public ulong DataMask { get; init; }
        public uint ParityMask { get; init; }
        public byte DataCount { get; init; }
        public bool Equals(PlanKey other) => DataMask == other.DataMask && ParityMask == other.ParityMask && DataCount == other.DataCount;
        public override bool Equals(object? obj) => obj is PlanKey other && Equals(other);
        public override int GetHashCode() => HashCode.Combine(DataMask, ParityMask, DataCount);
    }

    private const int PlanCacheCapacity = 256;
    private const int MaxPooledBlocks = 8;

    private readonly ProtocolConfig _cfg;
    private readonly ByteRingBuffer _output;
    private readonly StreamCoreSessionContext _context;
    private readonly ReceiverSlot?[] _slots;
    private readonly Stack<OwnFecBlock> _freeBlocks = new();
    private long _blocksAllocated;
    private readonly bool[] _presentScratch;
    private readonly int[] _parityRowsScratch;
    private readonly ReportEntry[] _entryScratch;
    private readonly Dictionary<PlanKey, RecoveryPlan> _planCache = new(PlanCacheCapacity);
    private uint _nextDeliverBlockId;
    private long _deliveredAppBytes;
    private long _deliveredBlocks;
    private long _receivedPackets;
    private long _receivedBytes;
    private uint _largestPacketSeq;
    private uint _reportSeq;
    private long _blocksRecoveredWithFec;
    private long _blocksCompletedDirect;
    private long _duplicatePackets;
    private long _latePackets;
    private long _outOfWindowPackets;
    private long _invalidPackets;
    private long _windowEvictions;
    private long _extraRepairPacketsReceived;
    private long _harqRepairPacketsReceived;
    private long _harqRedundantRepairs;
    private long _reportsBuilt;
    private long _reportsWireBytes;
    private long _decodeFailures;
    private long _planCacheHits;
    private long _planCacheMisses;
    private int _incompleteBlocks;
    private uint _highestBlockIdSeen;
    private bool _haveHighestBlock;
    private long _rejectedForeign;
    private long _rejectedWrongDirection;
    private bool _endKnown;
    private bool _outputCompleted;
    private uint _endBlockIdExclusive;
    private byte _finalDataCount;
    private uint _finalValidAppBytes;
    private uint _lastDeliveredBlockId;
    private byte _lastDeliveredDataCount;
    private uint _lastDeliveredValidAppBytes;
    private bool _haveDeliveredBlock;
    private long _lateAfterEnd;
    private long _rejectedEnd;
    private readonly ulong _v3Tag;

    public StreamReceiver(ProtocolConfig config, ByteRingBuffer output, StreamCoreSessionContext context)
    {
        _cfg = config ?? throw new ArgumentNullException(nameof(config));
        _output = output ?? throw new ArgumentNullException(nameof(output));
        context.Validate();
        _context = context;
        _v3Tag = StreamCoreWire.DeriveSessionTag(context.SessionId);
        _cfg.Validate();
        _slots = new ReceiverSlot?[config.WindowBlocks];
        _presentScratch = new bool[config.K];
        _parityRowsScratch = new int[config.TotalParityRows];
        _entryScratch = new ReportEntry[config.MaxReportEntries];
    }

    public uint NextDeliverBlockId => _nextDeliverBlockId;
    public long DeliveredAppBytes => _deliveredAppBytes;
    public long DeliveredBlocks => _deliveredBlocks;
    public long ReceivedPackets => _receivedPackets;
    public long ReceivedBytes => _receivedBytes;
    public uint LargestPacketSeq => _largestPacketSeq;
    public long BlocksRecoveredWithFec => _blocksRecoveredWithFec;
    public long BlocksCompletedDirect => _blocksCompletedDirect;
    public long DuplicatePackets => _duplicatePackets;
    public long LatePackets => _latePackets;
    public long OutOfWindowPackets => _outOfWindowPackets;
    public long InvalidPackets => _invalidPackets;
    public long WindowEvictions => _windowEvictions;
    public long ExtraRepairPacketsReceived => _extraRepairPacketsReceived;
    public long HarqRepairPacketsReceived => _harqRepairPacketsReceived;
    public long HarqRedundantRepairs => _harqRedundantRepairs;
    public long ReportsBuilt => _reportsBuilt;
    public long ReportsWireBytes => _reportsWireBytes;
    public long DecodeFailures => _decodeFailures;
    public long PlanCacheHits => _planCacheHits;
    public long PlanCacheMisses => _planCacheMisses;
    public int IncompleteBlocks => _incompleteBlocks;
    public int PlanCacheCount => _planCache.Count;
    public uint HighestBlockIdSeen => _highestBlockIdSeen;
    public bool HasSeenBlocks => _haveHighestBlock;
    public long RejectedForeignPackets => _rejectedForeign;
    public long RejectedWrongDirection => _rejectedWrongDirection;
    public bool EndKnown => _endKnown;
    public uint EndBlockIdExclusive => _endBlockIdExclusive;
    public byte FinalDataCount => _finalDataCount;
    public uint FinalValidAppBytes => _finalValidAppBytes;
    public bool OutputCompleted => _outputCompleted;
    public bool EndAcknowledged => _endKnown && _nextDeliverBlockId >= _endBlockIdExclusive;
    public long LateAfterEnd => _lateAfterEnd;
    public long RejectedEnd => _rejectedEnd;
    public int ActiveSlots { get { int n = 0; foreach (ReceiverSlot? s in _slots) if (s is { Active: true }) n++; return n; } }

    private void RejectInvalid() => _invalidPackets++;

    public void OnPacket(ReadOnlySpan<byte> packet, long nowUs)
    {
        if (!WireFormat.TryParseHeader(packet, out PacketHeader h))
        {
            RejectInvalid();
            return;
        }
        if (h.Version == WireFormat.Version3)
        {
            if (_v3Tag == 0 || h.SessionTag != _v3Tag)
            {
                _rejectedForeign++;
                return;
            }
            // v3 carries no direction byte: the session binding (remote endpoint + derived tag) supplies it.
            h.Direction = _context.PeerRole;
        }
        else
        {
            if (h.SessionId != _context.SessionId)
            {
                _rejectedForeign++;
                return;
            }
            if (h.Direction != _context.PeerRole)
            {
                _rejectedWrongDirection++;
                return;
            }
        }
        OnPacket(packet, in h, nowUs);
    }

    /// <summary>Processes an already-parsed header whose session id and direction the session receive loop has
    /// validated, so each datagram header is parsed once rather than twice.</summary>
    public void OnPacket(ReadOnlySpan<byte> packet, in PacketHeader h, long nowUs)
    {
        _ = nowUs;
        if (h.Kind == StreamCorePacketKind.End)
        {
            HandleEnd(packet, h);
            return;
        }
        if (h.Kind != StreamCorePacketKind.Data && h.Kind != StreamCorePacketKind.Parity && h.Kind != StreamCorePacketKind.RepairData)
        {
            if (h.Kind != StreamCorePacketKind.KeepAlive) RejectInvalid();
            return;
        }
        if (h.PayloadLength != _cfg.SymbolBytes || h.Flags != 0)
        {
            RejectInvalid();
            return;
        }
        if (h.DataCount < 1 || h.DataCount > _cfg.K)
        {
            RejectInvalid();
            return;
        }
        if (h.Aux == 0 || h.Aux <= (uint)(h.DataCount - 1) * (uint)_cfg.SymbolBytes || h.Aux > (uint)h.DataCount * (uint)_cfg.SymbolBytes)
        {
            RejectInvalid();
            return;
        }
        if (_cfg.AdaptiveParity)
        {
            if (h.BaseParityRows > _cfg.AdaptiveMaxBaseParityRows) { RejectInvalid(); return; }
        }
        else if (h.BaseParityRows != _cfg.BaseParityRows)
        {
            RejectInvalid();
            return;
        }
        bool isData = h.Kind == StreamCorePacketKind.Data;
        bool isRepairData = h.Kind == StreamCorePacketKind.RepairData;
        if (isData || isRepairData)
        {
            if (h.Index >= h.DataCount) { RejectInvalid(); return; }
        }
        else
        {
            if (h.Index >= _cfg.TotalParityRows) { RejectInvalid(); return; }
        }
        if (h.Seq == 0)
        {
            RejectInvalid();
            return;
        }
        if (_endKnown && h.BlockId >= _endBlockIdExclusive)
        {
            RejectInvalid();
            _lateAfterEnd++;
            return;
        }
        uint blockId = h.BlockId;
        int slotIndex = (int)(blockId % (uint)_cfg.WindowBlocks);
        ReceiverSlot? existing = _slots[slotIndex];
        ReceiverSlot slot;
        if (blockId < _nextDeliverBlockId)
        {
            if (existing is not null && existing.BlockId == blockId && (existing.Delivered || existing.Complete) && existing.BaseRows == h.BaseParityRows)
            {
                if (h.DataCount != existing.DataCount || h.Aux != existing.ValidAppBytes) { RejectInvalid(); return; }
                AcceptLateOrDuplicate(existing, isData, isRepairData, h.Index, packet, h.Seq);
                return;
            }
            CountValidPacket(packet, h.Seq);
            _latePackets++;
            _outOfWindowPackets++;
            return;
        }
        if (existing is not null && existing.Active && existing.BlockId == blockId)
        {
            if (h.DataCount != existing.DataCount || existing.BaseRows != h.BaseParityRows || h.Aux != existing.ValidAppBytes) { RejectInvalid(); return; }
            slot = existing;
        }
        else
        {
            if (existing is not null && existing.Active && blockId < existing.BlockId)
            {
                CountValidPacket(packet, h.Seq);
                _outOfWindowPackets++;
                return;
            }
            if (existing is not null && existing.Active)
            {
                _windowEvictions++;
                if (!existing.Complete) _incompleteBlocks--;
                OwnFecBlock? evictedBlock = existing.Block;
                existing.Block = null;
                existing.Active = false;
                ReturnBlock(evictedBlock);
            }
            slot = existing ?? new ReceiverSlot();
            _slots[slotIndex] = slot;
            slot.Active = true;
            slot.BlockId = blockId;
            slot.DataCount = h.DataCount;
            slot.ValidAppBytes = h.Aux;
            slot.BaseRows = h.BaseParityRows;
            slot.DataMask = 0;
            slot.AvailableMask = 0;
            slot.ParityMask = 0;
            slot.ReceivedData = 0;
            slot.ReceivedParity = 0;
            slot.Complete = false;
            slot.Recovered = false;
            slot.Delivered = false;
            slot.Block ??= RentBlock();
            _incompleteBlocks++;
            if (!_haveHighestBlock || blockId > _highestBlockIdSeen)
            {
                _highestBlockIdSeen = blockId;
                _haveHighestBlock = true;
            }
        }
        if (isData)
        {
            ulong bit = 1UL << h.Index;
            if (slot.Complete)
            {
                AcceptLateOrDuplicate(slot, true, false, h.Index, packet, h.Seq);
                return;
            }
            if ((slot.DataMask & bit) != 0) { _duplicatePackets++; return; }
            CountValidPacket(packet, h.Seq);
            slot.DataMask |= bit;
            slot.AvailableMask |= bit;
            slot.ReceivedData++;
            int offset = h.Index * _cfg.Stride;
            packet.Slice(h.HeaderLength, _cfg.SymbolBytes).CopyTo(slot.Block!.Data.AsSpan(offset, _cfg.SymbolBytes));
            if (_cfg.Stride > _cfg.SymbolBytes) slot.Block.Data.AsSpan(offset + _cfg.SymbolBytes, _cfg.Stride - _cfg.SymbolBytes).Clear();
            if (slot.ReceivedData == slot.DataCount)
            {
                slot.Complete = true;
                _incompleteBlocks--;
                _blocksCompletedDirect++;
                TryDeliver();
            }
        }
        else if (isRepairData)
        {
            ulong bit = 1UL << h.Index;
            if (slot.Complete)
            {
                AcceptLateOrDuplicate(slot, false, true, h.Index, packet, h.Seq);
                return;
            }
            if ((slot.DataMask & bit) != 0)
            {
                _harqRedundantRepairs++;
                return;
            }
            // Count only unique symbols. A duplicate RepairData used to inflate ReceivedPackets, biasing both the
            // receiver-loss estimate used for adaptive parity and the controller's delivery-rate feedback upward.
            CountValidPacket(packet, h.Seq);
            slot.DataMask |= bit;
            slot.AvailableMask |= bit;
            slot.ReceivedData++;
            _harqRepairPacketsReceived++;
            int offset = h.Index * _cfg.Stride;
            packet.Slice(h.HeaderLength, _cfg.SymbolBytes).CopyTo(slot.Block!.Data.AsSpan(offset, _cfg.SymbolBytes));
            if (_cfg.Stride > _cfg.SymbolBytes) slot.Block.Data.AsSpan(offset + _cfg.SymbolBytes, _cfg.Stride - _cfg.SymbolBytes).Clear();
            if (slot.ReceivedData == slot.DataCount)
            {
                slot.Complete = true;
                _incompleteBlocks--;
                _blocksCompletedDirect++;
                TryDeliver();
            }
            else if (slot.ReceivedData + slot.ReceivedParity >= slot.DataCount)
            {
                if (TryDecode(slot))
                {
                    slot.Complete = true;
                    _incompleteBlocks--;
                    _blocksRecoveredWithFec++;
                    TryDeliver();
                }
            }
        }
        else
        {
            uint bit = 1u << h.Index;
            if (slot.Complete)
            {
                AcceptLateOrDuplicate(slot, false, false, h.Index, packet, h.Seq);
                return;
            }
            if ((slot.ParityMask & bit) != 0) { _duplicatePackets++; return; }
            CountValidPacket(packet, h.Seq);
            slot.ParityMask |= bit;
            slot.ReceivedParity++;
            int offset = h.Index * _cfg.Stride;
            packet.Slice(h.HeaderLength, _cfg.SymbolBytes).CopyTo(slot.Block!.Parity.AsSpan(offset, _cfg.SymbolBytes));
            if (_cfg.Stride > _cfg.SymbolBytes) slot.Block.Parity.AsSpan(offset + _cfg.SymbolBytes, _cfg.Stride - _cfg.SymbolBytes).Clear();
            if (h.Index >= slot.BaseRows) _extraRepairPacketsReceived++;
            if (!slot.Complete && slot.ReceivedData + slot.ReceivedParity >= slot.DataCount)
            {
                if (TryDecode(slot))
                {
                    slot.Complete = true;
                    _incompleteBlocks--;
                    _blocksRecoveredWithFec++;
                    TryDeliver();
                }
                else
                {
                    _decodeFailures++;
                }
            }
        }
    }

    private void HandleEnd(ReadOnlySpan<byte> packet, PacketHeader h)
    {
        if (h.PayloadLength != 0 || h.Index != 0 || h.BaseParityRows != 0 || h.Flags != 0)
        {
            RejectInvalid(); _rejectedEnd++; return;
        }
        uint endBlockId = h.BlockId;
        byte finalDataCount = h.DataCount;
        uint finalValidBytes = h.Aux;
        if (endBlockId == 0)
        {
            if (finalDataCount != 0 || finalValidBytes != 0) { RejectInvalid(); _rejectedEnd++; return; }
        }
        else
        {
            if (finalDataCount < 1 || finalDataCount > _cfg.K || finalValidBytes == 0
                || finalValidBytes <= (uint)(finalDataCount - 1) * (uint)_cfg.SymbolBytes
                || finalValidBytes > (uint)finalDataCount * (uint)_cfg.SymbolBytes)
            {
                RejectInvalid(); _rejectedEnd++; return;
            }
        }
        if (_endKnown)
        {
            if (endBlockId != _endBlockIdExclusive || finalDataCount != _finalDataCount || finalValidBytes != _finalValidAppBytes)
            {
                RejectInvalid(); _rejectedEnd++;
            }
            return;
        }
        if (endBlockId < _nextDeliverBlockId || endBlockId > _nextDeliverBlockId + (uint)_cfg.WindowBlocks)
        {
            RejectInvalid(); _rejectedEnd++; return;
        }
        if (_haveHighestBlock && endBlockId <= _highestBlockIdSeen)
        {
            RejectInvalid(); _rejectedEnd++; return;
        }
        if (endBlockId > 0)
        {
            uint finalBlockId = endBlockId - 1;
            ReceiverSlot? slot = _slots[(int)(finalBlockId % (uint)_cfg.WindowBlocks)];
            if (slot is not null && slot.Active && slot.BlockId == finalBlockId)
            {
                if (slot.DataCount != finalDataCount || slot.ValidAppBytes != finalValidBytes)
                {
                    RejectInvalid(); _rejectedEnd++; return;
                }
            }
            if (endBlockId == _nextDeliverBlockId)
            {
                if (!_haveDeliveredBlock || _lastDeliveredBlockId != finalBlockId || _lastDeliveredDataCount != finalDataCount || _lastDeliveredValidAppBytes != finalValidBytes)
                {
                    RejectInvalid(); _rejectedEnd++; return;
                }
            }
        }
        _endKnown = true;
        _endBlockIdExclusive = endBlockId;
        _finalDataCount = finalDataCount;
        _finalValidAppBytes = finalValidBytes;
        TryDeliver();
    }

    private void AcceptLateOrDuplicate(ReceiverSlot slot, bool isData, bool isRepairData, int index, ReadOnlySpan<byte> packet, uint seq)
    {
        if (isRepairData)
        {
            ulong repairBit = 1UL << index;
            CountValidPacket(packet, seq);
            if ((slot.DataMask & repairBit) != 0)
            {
                _harqRedundantRepairs++;
                return;
            }
            _latePackets++;
            slot.DataMask |= repairBit;
            slot.AvailableMask |= repairBit;
            slot.ReceivedData++;
            _harqRepairPacketsReceived++;
            return;
        }
        if (isData)
        {
            ulong bit = 1UL << index;
            if ((slot.DataMask & bit) != 0) { _duplicatePackets++; return; }
            CountValidPacket(packet, seq);
            _latePackets++;
            slot.DataMask |= bit;
            slot.AvailableMask |= bit;
            slot.ReceivedData++;
            return;
        }
        uint pbit = 1u << index;
        if ((slot.ParityMask & pbit) != 0) { _duplicatePackets++; return; }
        CountValidPacket(packet, seq);
        _latePackets++;
        slot.ParityMask |= pbit;
        slot.ReceivedParity++;
        if (index >= slot.BaseRows) _extraRepairPacketsReceived++;
    }

    private void CountValidPacket(ReadOnlySpan<byte> packet, uint seq)
    {
        _receivedPackets++;
        _receivedBytes += packet.Length;
        if (seq > _largestPacketSeq) _largestPacketSeq = seq;
    }

    private bool TryDecode(ReceiverSlot slot)
    {
        OwnFecBlock block = slot.Block!;
        for (int i = 0; i < _cfg.K; i++)
            _presentScratch[i] = i >= slot.DataCount || ((slot.AvailableMask >> i) & 1UL) != 0;
        int rowCount = 0;
        for (int row = 0; row < _cfg.TotalParityRows && row < 32; row++)
        {
            if ((slot.ParityMask & (1u << row)) != 0) _parityRowsScratch[rowCount++] = row;
        }
        if (slot.DataCount < _cfg.K)
        {
            Array.Clear(block.Data, slot.DataCount * block.Stride, (_cfg.K - slot.DataCount) * block.Stride);
        }
        // RecoveryPlan depends on which data symbols are missing and on the first missingCount received parity
        // rows (the only rows TryCreateRecoveryPlan selects), not on extraneous higher received parity bits. Keying on
        // the canonical selected-row mask lets blocks with different parity coverage but the same low rows share a plan.
        ulong validDataMask = slot.DataCount >= 64 ? ulong.MaxValue : (1UL << slot.DataCount) - 1UL;
        int missingCount = BitOperations.PopCount((~slot.DataMask) & validDataMask);
        uint selectedParityMask = 0;
        int needRows = missingCount;
        for (int row = 0; row < _cfg.TotalParityRows && row < 32 && needRows > 0; row++)
        {
            if ((slot.ParityMask & (1u << row)) != 0)
            {
                selectedParityMask |= 1u << row;
                needRows--;
            }
        }
        PlanKey key = new() { DataMask = slot.DataMask, ParityMask = selectedParityMask, DataCount = slot.DataCount };
        if (!_planCache.TryGetValue(key, out RecoveryPlan? plan))
        {
            plan = block.TryCreateRecoveryPlan(_presentScratch, _parityRowsScratch);
            if (plan is null) return false;
            if (_planCache.Count >= PlanCacheCapacity) _planCache.Clear();
            _planCache.Add(key, plan);
            _planCacheMisses++;
        }
        else
        {
            _planCacheHits++;
        }
        if (!block.Recover(plan)) return false;
        slot.AvailableMask = slot.DataCount >= 64 ? ulong.MaxValue : (1UL << slot.DataCount) - 1UL;
        slot.Recovered = true;
        return true;
    }

    private OwnFecBlock RentBlock()
    {
        if (_freeBlocks.Count == 0)
        {
            _blocksAllocated++;
            return new OwnFecBlock(_cfg.K, _cfg.TotalParityRows, _cfg.SymbolBytes);
        }
        // Reused blocks are safe without a full-area clear: every received symbol overwrites its full Stride
        // (the tail padding is cleared right after the payload copy), TryDecode zeroes unused source symbols beyond
        // DataCount before recovery, and Recover zeroes and rewrites each missing symbol from parity. Parity rows are
        // only ever read for rows whose mask bit was set by a full-symbol copy. Removing the old Data+Parity clear
        // saves ~130 KiB of memset per delivered block (~1.4x the application bytes at the default geometry).
        return _freeBlocks.Pop();
    }

    private void ReturnBlock(OwnFecBlock? block)
    {
        // Bounded per-session free list: avoids allocating and collecting ~130 KiB of Data+Parity per delivered
        // block (the default Data array is LOH-sized) while capping retention at MaxPooledBlocks per session.
        if (block is not null && _freeBlocks.Count < MaxPooledBlocks) _freeBlocks.Push(block);
    }

    internal long BlocksAllocated => _blocksAllocated;
    internal int PooledBlocks => _freeBlocks.Count;

    private void TryDeliver()
    {
        while (true)
        {
            ReceiverSlot? slot = _slots[(int)(_nextDeliverBlockId % (uint)_cfg.WindowBlocks)];
            if (slot is null || !slot.Active || slot.BlockId != _nextDeliverBlockId || !slot.Complete) break;
            if (!_output.TryAppendBlock(slot.Block!.Data, slot.Block.Stride, _cfg.SymbolBytes, slot.DataCount, slot.ValidAppBytes)) break;
            _lastDeliveredBlockId = slot.BlockId;
            _lastDeliveredDataCount = slot.DataCount;
            _lastDeliveredValidAppBytes = slot.ValidAppBytes;
            _haveDeliveredBlock = true;
            _deliveredAppBytes += slot.ValidAppBytes;
            _deliveredBlocks++;
            slot.Active = false;
            slot.Complete = true;
            slot.Delivered = true;
            OwnFecBlock? deliveredBlock = slot.Block;
            slot.Block = null;
            ReturnBlock(deliveredBlock);
            _nextDeliverBlockId++;
        }
        if (_endKnown && !_outputCompleted && _nextDeliverBlockId >= _endBlockIdExclusive)
        {
            _outputCompleted = true;
            _output.CompleteWriting();
        }
    }

    /// <summary>Called when the application drains receive bytes, so complete blocks blocked by ring backpressure can be delivered and reported.</summary>
    public void RetryDeliver() => TryDeliver();

    public int BuildReport(Span<byte> destination, byte wireVersion = WireFormat.Version, ulong sessionTag = 0)
    {
        int count = 0;
        int maxEntries = Math.Min(_cfg.MaxReportEntries, _entryScratch.Length);
        uint highestExclusive = _haveHighestBlock ? _highestBlockIdSeen + 1 : 0;
        if (_endKnown && _endBlockIdExclusive > highestExclusive) highestExclusive = _endBlockIdExclusive;
        for (uint offset = 0; offset < (uint)_cfg.WindowBlocks && count < maxEntries; offset++)
        {
            uint blockId = _nextDeliverBlockId + offset;
            if (blockId >= highestExclusive) break;
            ReceiverSlot? slot = _slots[(int)(blockId % (uint)_cfg.WindowBlocks)];
            bool active = slot is not null && slot.Active && slot.BlockId == blockId;
            if (active && slot!.Complete) continue;
            if (!active && !_haveHighestBlock && !_endKnown) continue;
            bool finalGap = !active && _endKnown && _endBlockIdExclusive > 0 && blockId == _endBlockIdExclusive - 1;
            _entryScratch[count] = new ReportEntry
            {
                BlockId = blockId,
                DataCount = active ? slot!.DataCount : (finalGap ? _finalDataCount : (byte)_cfg.K),
                ReceivedData = active ? (byte)slot!.ReceivedData : (byte)0,
                ReceivedParity = active ? (byte)slot!.ReceivedParity : (byte)0,
                Flags = active ? (byte)0 : WireFormat.EntryFlagGap,
                ValidAppBytes = active ? slot!.ValidAppBytes : 0u,
                DataMask = active ? slot!.DataMask : 0UL,
                ParityMask = active ? slot!.ParityMask : 0u,
            };
            count++;
        }
        int length = WireFormat.ReportLength(count, wireVersion);
        if (destination.Length < length) throw new ArgumentException("Report destination too small.", nameof(destination));
        Span<byte> report = destination.Slice(0, length);
        byte flags = EndAcknowledged ? WireFormat.FlagEndAcknowledged : (byte)0;
        WireFormat.WriteReportFixed(report, count, _context, flags, ++_reportSeq, _largestPacketSeq,
            (uint)Math.Min(_receivedPackets, uint.MaxValue), _nextDeliverBlockId, (ulong)_deliveredAppBytes, wireVersion, sessionTag);
        for (int i = 0; i < count; i++) WireFormat.WriteReportEntry(report, i, _entryScratch[i]);
        _reportsBuilt++;
        _reportsWireBytes += length;
        return length;
    }
}
