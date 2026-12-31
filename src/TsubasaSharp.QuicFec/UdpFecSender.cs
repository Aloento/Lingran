using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// Best-effort QUIC-UDP-FEC/1 sender for one flow direction. Supports tail repetition (k=1, r=1),
/// adaptive block parity (systematic Cauchy RS over GF(256)) and the combined mode. DATA symbols
/// are emitted immediately; REPAIR symbols are emitted once when a block reaches its data limit
/// or its flush delay elapses. There is no HARQ, retransmission buffer, ordering or ACK state.
/// </summary>
public sealed class UdpFecSender
{
    private readonly object _sync = new();
    private readonly uint _flowTag;
    private readonly UdpFecOptions _options;
    private readonly FecLossEstimator _loss;
    private double _lossEstimate;
    private readonly int _kMax;
    private readonly int _rMax;
    private readonly int _maxSymbolBytes;
    private readonly int _maxPlainPayload;
    private readonly int _maxCodedPayload;
    private readonly int _maxTailPayload;
    private readonly byte[] _blockBuffer;
    private readonly ushort[] _blockLengths;
    private readonly byte[] _parityScratch;
    private double _tokens;
    private long _lastTokenRefillMs;
    private uint _nextBlockId;
    private bool _hasOpenBlock;
    private uint _openBlockId;
    private int _openCount;
    private long _openStartedMs;
    private long _plainSent;
    private long _tailEncoded;
    private long _tailQuotaSuppressed;
    private long _dataSymbolsSent;
    private long _repairSymbolsSent;
    private long _blockEncoded;
    private long _blocksClosed;
    private long _blocksClosedByFlush;
    private long _blockParitySymbolsSent;
    private long _maxParitySentInBlock;
    private long _targetUnmetBlocks;

    /// <summary>
    /// Creates a sender for one flow direction with negotiated UDP-FEC capabilities.
    /// <paramref name="initialLossProbability"/> is used until the first observation.
    /// </summary>
    public UdpFecSender(
        uint flowTag,
        UdpFecOptions options,
        FecCapabilities negotiated,
        int maxDatagramSendSize,
        double initialLossProbability = 0.0,
        int lossWindowBlocks = 32)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (flowTag > UdpFecProtocol.MaxFlowTag) throw new ArgumentOutOfRangeException(nameof(flowTag));
        if (maxDatagramSendSize is < UdpFecProtocol.MinDatagramSendSize or > 65535)
            throw new ArgumentOutOfRangeException(nameof(maxDatagramSendSize));
        FecProtocolError error = negotiated.Validate();
        if (error != FecProtocolError.None || negotiated.Version != UdpFecProtocol.Version
            || negotiated.Flags != FecCapabilityFlags.UdpFec)
            throw new ArgumentException("The negotiated capability is not a QUIC-UDP-FEC/1 record.", nameof(negotiated));
        _flowTag = flowTag;
        _options = options;
        _kMax = Math.Min(options.MaxBlockK, negotiated.MaxBlockK);
        _rMax = Math.Min(options.MaxParityR, negotiated.MaxParityR);
        _maxSymbolBytes = Math.Min(options.MaxSymbolBytes, Math.Min(negotiated.MaxSymbolBytes, Math.Min(1400, maxDatagramSendSize - UdpFecProtocol.CodedHeaderLength)));
        if (_kMax < 1 || _maxSymbolBytes < 2)
            throw new ArgumentException("The negotiated datagram size cannot carry a UDP-FEC symbol.", nameof(maxDatagramSendSize));
        _maxPlainPayload = Math.Min(UdpFecProtocol.MaxPlainPayloadBytes, maxDatagramSendSize - UdpFecProtocol.PlainHeaderLength);
        _maxCodedPayload = _maxSymbolBytes - 2;
        _maxTailPayload = options.SmallDatagramBytes == 0 ? 0 : Math.Max(0, Math.Min(options.SmallDatagramBytes, _maxCodedPayload));
        _loss = new FecLossEstimator(initialLossProbability, lossWindowBlocks);
        _lossEstimate = _loss.Estimate;
        _blockBuffer = new byte[_kMax * _maxSymbolBytes];
        _blockLengths = new ushort[_kMax];
        _parityScratch = new byte[_maxSymbolBytes];
        _tokens = options.SmallMaxPacketsPerSecond;
    }

    /// <summary>24-bit flow tag written into every emitted datagram.</summary>
    public uint FlowTag => _flowTag;
    /// <summary>Current upper-bound loss estimate used for tail and block decisions.</summary>
    public double LossEstimate { get { lock (_sync) return _lossEstimate; } }
    /// <summary>Negotiated/configured maximum data symbols per block.</summary>
    public int EffectiveMaxBlockK => _kMax;
    /// <summary>Negotiated/configured maximum repair symbols per block.</summary>
    public int EffectiveMaxParityR => _rMax;
    /// <summary>Negotiated/configured maximum block symbol width after DATAGRAM size limits.</summary>
    public int EffectiveMaxSymbolBytes => _maxSymbolBytes;
    /// <summary>Largest UDP payload that can use a PLAIN datagram.</summary>
    public int MaxPlainPayload => _maxPlainPayload;
    /// <summary>Largest UDP payload that can be protected by a coded symbol.</summary>
    public int MaxCodedPayload => _maxCodedPayload;
    /// <summary>Number of PLAIN datagrams emitted.</summary>
    public long PlainSent { get { lock (_sync) return _plainSent; } }
    /// <summary>Number of small datagrams emitted as a k=1 DATA/REPAIR pair.</summary>
    public long TailEncoded { get { lock (_sync) return _tailEncoded; } }
    /// <summary>Number of small datagrams that would have qualified for tail repetition but lacked tokens.</summary>
    public long TailQuotaSuppressed { get { lock (_sync) return _tailQuotaSuppressed; } }
    /// <summary>Number of coded DATA symbols emitted (tail plus block).</summary>
    public long DataSymbolsSent { get { lock (_sync) return _dataSymbolsSent; } }
    /// <summary>Number of REPAIR symbols emitted (tail plus block).</summary>
    public long RepairSymbolsSent { get { lock (_sync) return _repairSymbolsSent; } }
    /// <summary>Number of UDP payloads admitted to block-mode coded blocks.</summary>
    public long BlockEncoded { get { lock (_sync) return _blockEncoded; } }
    /// <summary>Number of coded blocks closed (full or flushed), whether or not parity was emitted.</summary>
    public long BlocksClosed { get { lock (_sync) return _blocksClosed; } }
    /// <summary>Number of coded blocks closed by flush/full-k timer path rather than reaching full k.</summary>
    public long BlocksClosedByFlush { get { lock (_sync) return _blocksClosedByFlush; } }
    /// <summary>Number of block-mode REPAIR symbols emitted.</summary>
    public long BlockParitySymbolsSent { get { lock (_sync) return _blockParitySymbolsSent; } }
    /// <summary>Largest number of REPAIR symbols emitted for one closed block.</summary>
    public long MaxParitySentInBlock { get { lock (_sync) return _maxParitySentInBlock; } }
    /// <summary>
    /// Number of closed block-mode blocks whose bounded parity budget could not meet
    /// <see cref="UdpFecOptions.TargetResidual"/> (for example partial blocks at high loss or
    /// loss at or above the 1.25 overhead cap). Best-effort maximum parity is still emitted.
    /// </summary>
    public long TargetUnmetBlocks { get { lock (_sync) return _targetUnmetBlocks; } }

    /// <summary>Records one connection-level loss sample for future tail/block decisions.</summary>
    public void ObserveLossBlock(int lost, int total)
    {
        if (total <= 0) return;
        if (lost < 0 || lost > total) throw new ArgumentOutOfRangeException(nameof(lost), "Loss samples require 0 <= lost <= total.");
        lock (_sync)
        {
            _loss.ObserveBlock(lost, total);
            // Cache the Wilson upper bound once per 250 ms observation instead of recomputing its
            // square root inside every Send on the per-datagram hot path.
            _lossEstimate = _loss.Estimate;
        }
    }

    /// <summary>
    /// Emits one UDP payload immediately as PLAIN, tail repetition or a block DATA symbol.
    /// Returns <see langword="true"/> when tail duplication or a block-mode coded symbol was applied.
    /// Throws only when the payload cannot fit a PLAIN datagram at all.
    /// </summary>
    public bool Send(ReadOnlySpan<byte> payload, long nowMs, UdpFecSendCallback send)
    {
        ArgumentNullException.ThrowIfNull(send);
        if (payload.Length > _maxPlainPayload)
            throw new ArgumentOutOfRangeException(nameof(payload), "Payload exceeds the PLAIN datagram capacity.");
        lock (_sync)
        {
            if (_hasOpenBlock && nowMs - _openStartedMs >= _options.BlockFlushMs)
                CloseOpenBlock(nowMs, send, flush: true);
            bool tailCandidate = _maxTailPayload > 0 && payload.Length <= _maxTailPayload;
            if (_options.Mode == UdpFecMode.Tail || (_options.Mode == UdpFecMode.Both && tailCandidate))
                return SendTail(payload, nowMs, send);
            if (_options.Mode == UdpFecMode.Block || _options.Mode == UdpFecMode.Both)
                return SendBlock(payload, nowMs, send);
            EmitPlain(payload, send);
            return false;
        }
    }

    /// <summary>Flushes an open block when its configured delay elapsed. Caller supplies the current time and send callback.</summary>
    public void Tick(long nowMs, UdpFecSendCallback send)
    {
        ArgumentNullException.ThrowIfNull(send);
        lock (_sync)
        {
            if (_hasOpenBlock && nowMs - _openStartedMs >= _options.BlockFlushMs)
                CloseOpenBlock(nowMs, send, flush: true);
        }
    }

    private bool SendTail(ReadOnlySpan<byte> payload, long nowMs, UdpFecSendCallback send)
    {
        bool eligible = _maxTailPayload > 0 && payload.Length <= _maxTailPayload && _lossEstimate >= _options.TailMinLoss;
        if (!eligible)
        {
            EmitPlain(payload, send);
            return false;
        }
        if (!TryConsumeToken(nowMs))
        {
            _tailQuotaSuppressed++;
            EmitPlain(payload, send);
            return false;
        }
        uint blockId = _nextBlockId++;
        ushort width = (ushort)(payload.Length + 2);
        Span<byte> dataHeader = stackalloc byte[UdpFecProtocol.DataHeaderLength];
        UdpFecDatagramCodec.WriteDataHeader(dataHeader, _flowTag, blockId, 0,
            UdpFecProtocol.TailBlockK, width, (ushort)payload.Length);
        send(dataHeader, payload);
        BinaryPrimitives.WriteUInt16BigEndian(_parityScratch, (ushort)payload.Length);
        payload.CopyTo(_parityScratch.AsSpan(2));
        Span<byte> repairHeader = stackalloc byte[UdpFecProtocol.CodedHeaderLength];
        UdpFecDatagramCodec.WriteRepairHeader(repairHeader, _flowTag, blockId,
            UdpFecProtocol.TailParityRow, UdpFecProtocol.TailBlockK, width);
        send(repairHeader, _parityScratch.AsSpan(0, width));
        _dataSymbolsSent++;
        _repairSymbolsSent++;
        _tailEncoded++;
        return true;
    }

    private bool SendBlock(ReadOnlySpan<byte> payload, long nowMs, UdpFecSendCallback send)
    {
        if (payload.Length > _maxCodedPayload || _lossEstimate < _options.TailMinLoss)
        {
            EmitPlain(payload, send);
            return false;
        }
        if (!_hasOpenBlock)
        {
            _hasOpenBlock = true;
            _openBlockId = _nextBlockId++;
            _openCount = 0;
            _openStartedMs = nowMs;
        }
        int symbolIndex = _openCount;
        int vectorLength = payload.Length + 2;
        Span<byte> slot = _blockBuffer.AsSpan(symbolIndex * _maxSymbolBytes, vectorLength);
        BinaryPrimitives.WriteUInt16BigEndian(slot, (ushort)payload.Length);
        payload.CopyTo(slot.Slice(2));
        _blockLengths[symbolIndex] = (ushort)vectorLength;
        _openCount++;
        Span<byte> dataHeader = stackalloc byte[UdpFecProtocol.DataHeaderLength];
        UdpFecDatagramCodec.WriteDataHeader(dataHeader, _flowTag, _openBlockId, (byte)symbolIndex,
            blockK: 0, blockW: 0, (ushort)payload.Length);
        send(dataHeader, payload);
        _dataSymbolsSent++;
        _blockEncoded++;
        if (_openCount >= _kMax) CloseOpenBlock(nowMs, send, flush: false);
        return true;
    }

    private void CloseOpenBlock(long nowMs, UdpFecSendCallback send, bool flush)
    {
        if (!_hasOpenBlock || _openCount == 0)
        {
            _hasOpenBlock = false;
            _openCount = 0;
            return;
        }
        int k = _openCount;
        int width = 0;
        for (int i = 0; i < k; i++) width = Math.Max(width, _blockLengths[i]);
        for (int i = 0; i < k; i++)
            _blockBuffer.AsSpan(i * _maxSymbolBytes + _blockLengths[i], width - _blockLengths[i]).Clear();
        // Evaluate the policy even when _rMax is zero so zero-budget blocks are reported as
        // target-unmet under non-zero loss (ChooseRepairCount returns targetMet=(p==0)).
        int repairCount = FecRedundancy.ChooseRepairCount(
            k, _lossEstimate, _options.TargetResidual, _rMax, _options.MaxOverheadRatio, out bool targetMet);
        if (!targetMet) _targetUnmetBlocks++;
        Span<byte> repairHeader = stackalloc byte[UdpFecProtocol.CodedHeaderLength];
        for (int row = 0; row < repairCount; row++)
        {
            Span<byte> parity = _parityScratch.AsSpan(0, width);
            if (k == 1)
            {
                // The k=1 tail/block convention uses row 0 as a raw systematic copy so that the
                // REPAIR symbol is self-describing (innerLen + payload), matching the tail path.
                _blockBuffer.AsSpan(0, width).CopyTo(parity);
            }
            else
            {
                parity.Clear();
                for (int i = 0; i < k; i++)
                {
                    byte coefficient = CauchyReedSolomon.GetCoefficient(k, row, i);
                    GaloisField256.MultiplyAdd(coefficient, _blockBuffer.AsSpan(i * _maxSymbolBytes, width), parity);
                }
            }
            UdpFecDatagramCodec.WriteRepairHeader(repairHeader, _flowTag, _openBlockId,
                (byte)row, (byte)k, (ushort)width);
            send(repairHeader, parity);
            _repairSymbolsSent++;
            _blockParitySymbolsSent++;
        }
        _maxParitySentInBlock = Math.Max(_maxParitySentInBlock, repairCount);
        _blocksClosed++;
        if (flush && k < _kMax) _blocksClosedByFlush++;
        _hasOpenBlock = false;
        _openCount = 0;
    }

    private void EmitPlain(ReadOnlySpan<byte> payload, UdpFecSendCallback send)
    {
        Span<byte> header = stackalloc byte[UdpFecProtocol.PlainHeaderLength];
        UdpFecDatagramCodec.WritePlainHeader(header, _flowTag);
        send(header, payload);
        _plainSent++;
    }

    private bool TryConsumeToken(long nowMs)
    {
        if (nowMs > _lastTokenRefillMs)
        {
            long elapsed = nowMs - _lastTokenRefillMs;
            double refill = elapsed * _options.SmallMaxPacketsPerSecond / 1000.0;
            _tokens = Math.Min(_options.SmallMaxPacketsPerSecond, _tokens + refill);
            _lastTokenRefillMs = nowMs;
        }
        if (_tokens >= 1.0)
        {
            _tokens -= 1.0;
            return true;
        }
        return false;
    }

}
