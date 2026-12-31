using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// Best-effort UDP-FEC tail sender (M1). Small datagrams are duplicated with k=1, r=1
/// only while the upper-bound loss estimate reaches the configured threshold and the
/// per-flow token bucket has quota; all other traffic uses the four-byte PLAIN header.
/// No HARQ, retransmission buffer or block flush delay exists.
/// </summary>
public sealed class UdpFecTailSender
{
    private readonly object _sync = new();
    private readonly uint _flowTag;
    private readonly UdpFecOptions _options;
    private readonly FecLossEstimator _loss;
    private readonly int _maxPlainPayload;
    private readonly int _maxTailPayload;
    private readonly byte[] _symbolScratch;
    private double _tokens;
    private long _lastTokenRefillMs;
    private uint _nextBlockId;
    private long _plainSent;
    private long _tailEncoded;
    private long _tailQuotaSuppressed;
    private long _dataSymbolsSent;
    private long _repairSymbolsSent;

    /// <summary>
    /// Creates a tail sender for one flow direction. <paramref name="maxDatagramSendSize"/> is the
    /// QUIC connection limit; <paramref name="initialLossProbability"/> is used until the first observation.
    /// </summary>
    public UdpFecTailSender(
        uint flowTag,
        UdpFecOptions options,
        int maxDatagramSendSize,
        double initialLossProbability = 0.0,
        int lossWindowBlocks = 32)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (flowTag > UdpFecProtocol.MaxFlowTag) throw new ArgumentOutOfRangeException(nameof(flowTag));
        if (maxDatagramSendSize is < UdpFecProtocol.MinDatagramSendSize or > 65535) throw new ArgumentOutOfRangeException(nameof(maxDatagramSendSize));
        _flowTag = flowTag;
        _options = options;
        _loss = new FecLossEstimator(initialLossProbability, lossWindowBlocks);
        _maxPlainPayload = Math.Min(UdpFecProtocol.MaxPlainPayloadBytes, maxDatagramSendSize - UdpFecProtocol.PlainHeaderLength);
        int byDatagram = maxDatagramSendSize - UdpFecProtocol.DataHeaderLength;
        int bySymbol = QuicFecProtocol.DefaultMaxSymbolBytes - 2;
        _maxTailPayload = options.SmallDatagramBytes == 0 ? 0 : Math.Max(0, Math.Min(options.SmallDatagramBytes, Math.Min(byDatagram, bySymbol)));
        _symbolScratch = new byte[2 + _maxTailPayload];
        _tokens = options.SmallMaxPacketsPerSecond;
    }

    /// <summary>24-bit flow tag written into every emitted datagram.</summary>
    public uint FlowTag => _flowTag;

    /// <summary>Current upper-bound loss estimate used by the tail trigger.</summary>
    public double LossEstimate { get { lock (_sync) return _loss.Estimate; } }

    /// <summary>Number of PLAIN datagrams emitted, including quota-suppressed small datagrams.</summary>
    public long PlainSent { get { lock (_sync) return _plainSent; } }
    /// <summary>Number of small datagrams emitted as a DATA+REPAIR pair.</summary>
    public long TailEncoded { get { lock (_sync) return _tailEncoded; } }
    /// <summary>Number of small datagrams that would have qualified but lacked token-bucket quota.</summary>
    public long TailQuotaSuppressed { get { lock (_sync) return _tailQuotaSuppressed; } }
    /// <summary>Number of DATA symbols emitted (one per tail-encoded packet).</summary>
    public long DataSymbolsSent { get { lock (_sync) return _dataSymbolsSent; } }
    /// <summary>Number of REPAIR symbols emitted (one per tail-encoded packet).</summary>
    public long RepairSymbolsSent { get { lock (_sync) return _repairSymbolsSent; } }

    /// <summary>Records one connection-level loss sample for future tail decisions.</summary>
    public void ObserveLossBlock(int lost, int total)
    {
        lock (_sync) _loss.ObserveBlock(lost, total);
    }

    /// <summary>
    /// Sends one UDP payload as either a PLAIN datagram or an immediate DATA+REPAIR pair.
    /// Returns <see langword="true"/> when tail protection was applied. Throws only for
    /// payloads that cannot fit a PLAIN datagram at all; callers treat transport send failures as drop.
    /// </summary>
    public bool Send(ReadOnlySpan<byte> payload, long nowMs, UdpFecSendCallback send)
    {
        ArgumentNullException.ThrowIfNull(send);
        if (payload.Length > _maxPlainPayload)
            throw new ArgumentOutOfRangeException(nameof(payload), "Payload exceeds the PLAIN datagram capacity.");
        lock (_sync)
        {
            bool eligible = _options.SmallDatagramBytes > 0
                && payload.Length <= _maxTailPayload
                && _loss.Estimate >= _options.TailMinLoss;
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

            BinaryPrimitives.WriteUInt16BigEndian(_symbolScratch, (ushort)payload.Length);
            payload.CopyTo(_symbolScratch.AsSpan(2));
            Span<byte> repairHeader = stackalloc byte[UdpFecProtocol.CodedHeaderLength];
            UdpFecDatagramCodec.WriteRepairHeader(repairHeader, _flowTag, blockId,
                UdpFecProtocol.TailParityRow, UdpFecProtocol.TailBlockK, width);
            send(repairHeader, _symbolScratch.AsSpan(0, width));
            _dataSymbolsSent++;
            _repairSymbolsSent++;
            _tailEncoded++;
            return true;
        }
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