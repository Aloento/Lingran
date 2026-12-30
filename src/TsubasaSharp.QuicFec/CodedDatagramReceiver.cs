using System.Numerics;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// M1 CDRL/HARQ receiver kernel for one TCP flow direction. Receives QUIC-FEC/1 DATA/REPAIR
/// DATAGRAM payloads, decodes Cauchy blocks as soon as enough distinct symbols arrive,
/// delivers bytes strictly in block/symbol order, and emits REPORT frames on a caller
/// driven clock. It never delivers a recovered final short symbol until FIN fixes its
/// length. Timers, QUIC I/O, credit enforcement and production flow integration are
/// outside this M1 kernel.
/// </summary>
public sealed class CodedDatagramReceiver
{
    private sealed class ReceiveBlock
    {
        public ReceiveBlock(uint blockId) { BlockId = blockId; }
        public uint BlockId { get; }
        public int W;
        public int KActual;
        public byte[]? Data;
        public ushort[]? DataLengths;
        public ulong DataMask;
        public byte[]? Parity;
        public int[]? ParityRows;
        public int ParityCount;
        public int ParityPlanned;
        public int NextDeliverSymbol;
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
    private readonly int _srtMs;
    private readonly int _maxBlocksAhead;
    private readonly byte[] _decodeWorkspace;
    private readonly Dictionary<uint, ReceiveBlock> _blocks = new();
    private uint _nextDeliverBlockId;
    private long _highestSeenBlockId = -1;
    private FecFinFrame? _fin;
    private bool _eofDelivered;
    private bool _fatalProtocolError;
    private bool _peerAborted;
    private bool _reportNeeded;
    private bool _eofReportPending;
    private long _lastReportAtMs = long.MinValue / 4;
    private long _deliveredBytes;

    /// <summary>Creates a receiver for one flow direction. Requires options.Enabled and negotiated TCP capability.</summary>
    public CodedDatagramReceiver(
        uint flowId,
        QuicFecOptions options,
        FecCapabilities negotiated,
        int srtMs,
        FecDataCallback onData,
        Action? onEndOfStream,
        FecControlSendCallback sendControl)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(onData);
        ArgumentNullException.ThrowIfNull(sendControl);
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
        _kMax = Math.Min(options.MaxBlockK, negotiated.MaxBlockK);
        _rMax = Math.Min(options.MaxParityR, negotiated.MaxParityR);
        _maxSymbolBytes = Math.Min(options.MaxSymbolBytes, negotiated.MaxSymbolBytes);
        _reportIntervalMs = options.ReportIntervalMs;
        _srtMs = srtMs;
        int byteBound = Math.Max(1, options.FlowWindowBytes / Math.Max(1, _kMax * _maxSymbolBytes));
        _maxBlocksAhead = Math.Min(options.MaxBlocksAhead, byteBound);
        _decodeWorkspace = new byte[_kMax * _maxSymbolBytes];
    }

    /// <summary>Total application bytes delivered in order to the callback.</summary>
    public long DeliveredBytes => _deliveredBytes;

    /// <summary>True after the final block was delivered and the EOF callback fired.</summary>
    public bool EndOfStreamDelivered => _eofDelivered;

    /// <summary>True while the final REPORT acknowledging EOF has not yet been emitted.</summary>
    public bool FinalReportPending => _eofReportPending;

    /// <summary>True when peer ABORT was received.</summary>
    public bool PeerAborted => _peerAborted;

    /// <summary>True when a protocol invariant failed; no further delivery occurs.</summary>
    public bool ProtocolViolation => _fatalProtocolError;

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

    /// <summary>Number of REPORT frames emitted.</summary>
    public long ReportCount { get; private set; }

    /// <summary>Processes one RFC 9221 DATAGRAM payload for this flow direction.</summary>
    public void OnDatagram(ReadOnlySpan<byte> datagram, long nowMs)
    {
        if (_peerAborted) return;
        if (_eofDelivered) { OutOfWindowDrops++; return; }
        if (!FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader header, out _))
        {
            MalformedDrops++;
            return;
        }
        if (_fatalProtocolError || header.Mode != FecDatagramMode.Tcp || header.FlowId != _flowId || header.SymbolBytes > _maxSymbolBytes)
        {
            MalformedDrops++;
            return;
        }
        if (header.BlockId < _nextDeliverBlockId || (long)header.BlockId > _nextDeliverBlockId + _maxBlocksAhead - 1)
        {
            OutOfWindowDrops++;
            return;
        }
        if (header.Type == FecDatagramType.Data)
            HandleData(datagram, header);
        else
            HandleRepair(datagram, header);
        if (_fatalProtocolError) return;
        _reportNeeded = true;
        TryDeliver();
    }

    private void HandleData(ReadOnlySpan<byte> datagram, in FecDatagramHeader header)
    {
        ReceiveBlock? block = GetOrCreateBlock(header.BlockId);
        if (header.BlockK != 0 && !SetKnownK(block, header.BlockK))
        {
            MalformedDrops++;
            return;
        }
        if (!EnsureSymbolBytes(block, header.SymbolBytes))
        {
            MalformedDrops++;
            return;
        }
        int kLimit = block.KActual > 0 ? block.KActual : _kMax;
        if (header.SymbolIndex >= kLimit)
        {
            MalformedDrops++;
            return;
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
        DataSymbolsReceived++;
        AttemptDecode(block);
    }

    private void HandleRepair(ReadOnlySpan<byte> datagram, in FecDatagramHeader header)
    {
        if (header.BlockK is < 1 or > 64)
        {
            MalformedDrops++;
            return;
        }
        if (header.BlockK > _kMax)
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
        ReceiveBlock? block = GetOrCreateBlock(header.BlockId);
        if (!SetKnownK(block, header.BlockK))
        {
            MalformedDrops++;
            return;
        }
        if (!EnsureSymbolBytes(block, header.SymbolBytes))
        {
            MalformedDrops++;
            return;
        }
        int k = block.KActual;
        ulong fullMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
        if ((block.DataMask & fullMask) == fullMask) return;
        for (int i = 0; i < block.ParityCount; i++)
        {
            if (block.ParityRows![i] == paritySeq)
            {
                DuplicateDrops++;
                return;
            }
        }
        if (block.ParityCount >= _rMax) return;
        datagram.Slice(FecDatagramHeader.Length, block.W).CopyTo(block.Parity.AsSpan(block.ParityCount * block.W));
        block.ParityRows![block.ParityCount] = paritySeq;
        block.ParityCount++;
        ParitySymbolsReceived++;
        AttemptDecode(block);
    }

    private ReceiveBlock GetOrCreateBlock(uint blockId)
    {
        if (_blocks.TryGetValue(blockId, out ReceiveBlock? block)) return block;
        block = new ReceiveBlock(blockId);
        _blocks.Add(blockId, block);
        if ((long)blockId > _highestSeenBlockId) _highestSeenBlockId = blockId;
        return block;
    }

    private static bool SetKnownK(ReceiveBlock block, int k)
    {
        if (block.KActual == 0)
        {
            block.KActual = k;
            return k is >= 1 and <= CauchyReedSolomon.MaxBlockK;
        }
        return block.KActual == k;
    }

    private bool EnsureSymbolBytes(ReceiveBlock block, int w)
    {
        if (w < 1 || w > _maxSymbolBytes) return false;
        if (block.W == 0)
        {
            block.W = w;
            block.Data = new byte[_kMax * w];
            block.DataLengths = new ushort[_kMax];
            if (_rMax > 0)
            {
                block.Parity = new byte[_rMax * w];
                block.ParityRows = new int[_rMax];
            }
            return true;
        }
        return block.W == w;
    }

    private void AttemptDecode(ReceiveBlock block)
    {
        if (block.KActual <= 0 || block.W == 0 || block.Data is null || block.Parity is null || block.ParityRows is null) return;
        int k = block.KActual;
        int missing = k - BitOperations.PopCount(block.DataMask);
        if (missing <= 0 || block.ParityCount < missing) return;
        bool ok = CauchyReedSolomon.TryDecode(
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
            block.DataMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
            BlocksDecoded++;
        }
        else DecodeFailures++;
    }

    /// <summary>Processes an incoming BLOCK, FIN or ABORT control frame.</summary>
    public void OnControlFrame(FecControlFrame frame, long nowMs)
    {
        ArgumentNullException.ThrowIfNull(frame);
        if (_peerAborted || _fatalProtocolError) return;
        switch (frame)
        {
            case FecAbortFrame:
                _peerAborted = true;
                break;
            case FecBlockFrame blockFrame:
                if (blockFrame.BlockK is < 1 or > 64 || blockFrame.BlockK > _kMax || blockFrame.ParityPlanned > _rMax)
                {
                    _fatalProtocolError = true;
                    break;
                }
                if (blockFrame.BlockId < _nextDeliverBlockId) break;
                if ((long)blockFrame.BlockId > _nextDeliverBlockId + _maxBlocksAhead - 1) { OutOfWindowDrops++; break; }
                ReceiveBlock block = GetOrCreateBlock(blockFrame.BlockId);
                if (!SetKnownK(block, blockFrame.BlockK)) { _fatalProtocolError = true; break; }
                if (block.KActual < 64 && (block.DataMask >> block.KActual) != 0) { _fatalProtocolError = true; break; }
                block.ParityPlanned = blockFrame.ParityPlanned;
                _reportNeeded = true;
                break;
            case FecFinFrame fin:
                if (_fin is not null) { _fatalProtocolError = true; break; }
                if (IsEmptyFin(fin))
                {
                    if (_highestSeenBlockId >= 0 || _nextDeliverBlockId != 0) { _fatalProtocolError = true; break; }
                    _fin = fin;
                    _reportNeeded = true;
                    break;
                }
                _fin = fin;
                if ((long)fin.LastBlockId > _highestSeenBlockId) _highestSeenBlockId = fin.LastBlockId;
                if (_blocks.TryGetValue(fin.LastBlockId, out ReceiveBlock? finalBlock))
                {
                    int expectedK = fin.LastSymbolIndex + 1;
                    if (expectedK > _kMax || !SetKnownK(finalBlock, expectedK)) { _fatalProtocolError = true; break; }
                    if (finalBlock.W != 0 && fin.LastDataLen > finalBlock.W) { _fatalProtocolError = true; break; }
                    ushort knownLen = finalBlock.DataLengths?[fin.LastSymbolIndex] ?? 0;
                    if (knownLen != 0 && knownLen != fin.LastDataLen) { _fatalProtocolError = true; break; }
                }
                _reportNeeded = true;
                break;
        }
        if (!_fatalProtocolError) TryDeliver();
    }

    /// <summary>Caller-driven timer: emits periodic or rate-limited REPORT frames while blocks are pending.</summary>
    public void Tick(long nowMs)
    {
        if (_fatalProtocolError || _peerAborted) return;
        if (_fin is not null || _eofDelivered) TryDeliver();
        if (_eofDelivered)
        {
            if (_eofReportPending)
            {
                SendReport(nowMs);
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
        if (!pending) return;
        long elapsed = nowMs - _lastReportAtMs;
        if (elapsed >= _reportIntervalMs || (_reportNeeded && elapsed >= 5))
        {
            SendReport(nowMs);
            _reportNeeded = false;
            _lastReportAtMs = nowMs;
        }
    }

    private void SendReport(long nowMs)
    {
        _ = nowMs;
        var candidates = new List<ReceiveBlock>();
        foreach (ReceiveBlock block in _blocks.Values)
        {
            if (block.BlockId >= _nextDeliverBlockId && (block.DataMask != 0 || block.ParityCount != 0 || block.KActual != 0))
                candidates.Add(block);
        }
        candidates.Sort((a, b) => a.BlockId.CompareTo(b.BlockId));
        int count = Math.Min(candidates.Count, QuicFecProtocol.MaxReportEntries);
        var entries = new FecReportEntry[count];
        for (int i = 0; i < count; i++)
        {
            ReceiveBlock block = candidates[i];
            entries[i] = new FecReportEntry(block.BlockId, block.DataMask, (ushort)Math.Min(block.ParityCount, _rMax));
        }
        _sendControl(new FecReportFrame((ulong)_deliveredBytes, _nextDeliverBlockId, (ushort)Math.Clamp(_srtMs, 0, 65535), entries));
        ReportCount++;
    }

    private void TryDeliver()
    {
        if (_fatalProtocolError || _peerAborted) return;
        if (_fin is not null && IsEmptyFin(_fin))
        {
            if (_highestSeenBlockId >= 0 || _nextDeliverBlockId != 0 || _blocks.Count != 0)
            {
                _fatalProtocolError = true;
                return;
            }
            _eofDelivered = true;
            _eofReportPending = true;
            _onEndOfStream?.Invoke();
            return;
        }
        while (true)
        {
            if (_fin is not null && !_eofDelivered && _fin.LastBlockId < _nextDeliverBlockId)
            {
                _eofDelivered = true;
                _eofReportPending = true;
                _onEndOfStream?.Invoke();
                break;
            }
            if (!_blocks.TryGetValue(_nextDeliverBlockId, out ReceiveBlock? block)) break;
            if (block.KActual <= 0 || block.W == 0 || block.Data is null || block.DataLengths is null) break;
            int k = block.KActual;
            ulong fullMask = k == 64 ? ulong.MaxValue : (1UL << k) - 1;
            if ((block.DataMask & fullMask) != fullMask) break;
            bool isFinal = _fin is not null && _fin.LastBlockId == block.BlockId;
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
                    Deliver(block.Data.AsSpan(s * block.W, len));
                    block.NextDeliverSymbol = s + 1;
                }
                _blocks.Remove(block.BlockId);
                _nextDeliverBlockId++;
                BlocksCompleted++;
                _eofDelivered = true;
                _eofReportPending = true;
                _onEndOfStream?.Invoke();
                break;
            }
            if (_fin is not null && _fin.LastBlockId < block.BlockId)
            {
                _fatalProtocolError = true;
                break;
            }
            bool knownNotFinal = (_fin is not null && _fin.LastBlockId > block.BlockId) || _highestSeenBlockId > block.BlockId;
            for (int s = block.NextDeliverSymbol; s < k - 1; s++)
            {
                Deliver(block.Data.AsSpan(s * block.W, block.W));
                block.NextDeliverSymbol = s + 1;
            }
            if (block.NextDeliverSymbol == k - 1)
            {
                int last = k - 1;
                ushort dataLen = block.DataLengths[last];
                if (dataLen > 0 && dataLen < block.W)
                {
                    if (knownNotFinal) { _fatalProtocolError = true; break; }
                    break;
                }
                if (knownNotFinal || dataLen == block.W)
                {
                    Deliver(block.Data.AsSpan(last * block.W, block.W));
                    block.NextDeliverSymbol = k;
                }
                else break;
            }
            if (block.NextDeliverSymbol >= k)
            {
                _blocks.Remove(block.BlockId);
                _nextDeliverBlockId++;
                BlocksCompleted++;
                continue;
            }
            break;
        }
    }

    private void Deliver(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty) return;
        _deliveredBytes += bytes.Length;
        _onData(bytes);
    }

    private static bool IsEmptyFin(FecFinFrame fin) =>
        fin.LastBlockId == 0 && fin.LastSymbolIndex == QuicFecProtocol.EmptyFinSymbolIndex && fin.LastDataLen == 0 && fin.Reserved == 0;
}
