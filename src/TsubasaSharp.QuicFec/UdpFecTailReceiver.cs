using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// Best-effort UDP-FEC tail receiver (M1). PLAIN payloads are delivered immediately.
/// k=1 DATA or REPAIR symbols are independently deliverable; the first valid copy is
/// delivered and later copies are suppressed by a bounded, time-limited tombstone map.
/// There is no ordering, no retransmission and no bulk block state in this milestone.
/// </summary>
public sealed class UdpFecTailReceiver
{
    private readonly object _sync = new();
    private readonly uint _flowTag;
    private readonly UdpFecDeliverCallback _onData;
    private readonly int _maxTombstones;
    private readonly Dictionary<uint, long> _tombstones = new();
    private int _tSmallMs;
    private long _plainDelivered;
    private long _directDelivered;
    private long _recoveredDelivered;
    private long _duplicateDrops;
    private long _malformedDrops;
    private long _foreignFlowTagDrops;
    private long _unsupportedBlockDrops;
    private long _capacityDrops;
    private long _tombstonesExpired;

    /// <summary>
    /// Creates a tail receiver for one flow direction. <paramref name="srtMs"/> sets the initial
    /// deduplication window through <see cref="UdpFecProtocol.GetTailDeadlineMs"/>.
    /// </summary>
    public UdpFecTailReceiver(
        uint flowTag,
        int srtMs,
        UdpFecDeliverCallback onData,
        int maxTombstones = UdpFecProtocol.MaxTailTombstones)
    {
        ArgumentNullException.ThrowIfNull(onData);
        if (flowTag > UdpFecProtocol.MaxFlowTag) throw new ArgumentOutOfRangeException(nameof(flowTag));
        if (srtMs is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(srtMs));
        if (maxTombstones is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(maxTombstones));
        _flowTag = flowTag;
        _onData = onData;
        _maxTombstones = maxTombstones;
        _tSmallMs = UdpFecProtocol.GetTailDeadlineMs(srtMs);
    }

    /// <summary>Expected 24-bit flow tag; datagrams with another tag are counted and dropped.</summary>
    public uint FlowTag => _flowTag;
    /// <summary>Current deduplication window in milliseconds for newly created tombstones.</summary>
    public int RecoveryWindowMs { get { lock (_sync) return _tSmallMs; } }
    /// <summary>Number of live tombstones currently retained.</summary>
    public int TombstoneCount { get { lock (_sync) return _tombstones.Count; } }
    /// <summary>Number of PLAIN payloads delivered.</summary>
    public long PlainDelivered { get { lock (_sync) return _plainDelivered; } }
    /// <summary>Number of k=1 blocks delivered by their DATA symbol first.</summary>
    public long DirectDelivered { get { lock (_sync) return _directDelivered; } }
    /// <summary>Number of k=1 blocks recovered and delivered from the REPAIR symbol first.</summary>
    public long RecoveredDelivered { get { lock (_sync) return _recoveredDelivered; } }
    /// <summary>Number of duplicate tail symbols suppressed by an unexpired tombstone.</summary>
    public long DuplicateDrops { get { lock (_sync) return _duplicateDrops; } }
    /// <summary>Number of datagrams rejected by strict decoding or internal consistency checks.</summary>
    public long MalformedDrops { get { lock (_sync) return _malformedDrops; } }
    /// <summary>Number of well-formed coded datagrams carrying a foreign flow tag.</summary>
    public long ForeignFlowTagDrops { get { lock (_sync) return _foreignFlowTagDrops; } }
    /// <summary>Number of coded datagrams dropped because this milestone only handles k=1 tail blocks.</summary>
    public long UnsupportedBlockDrops { get { lock (_sync) return _unsupportedBlockDrops; } }
    /// <summary>Number of first-copy tail symbols dropped because the tombstone bound was full.</summary>
    public long CapacityDrops { get { lock (_sync) return _capacityDrops; } }
    /// <summary>Number of tombstones purged after their deduplication window elapsed.</summary>
    public long TombstonesExpired { get { lock (_sync) return _tombstonesExpired; } }

    /// <summary>Updates the deduplication window for tombstones created after this call.</summary>
    public void UpdateSmoothedRtt(int srtMs)
    {
        if (srtMs is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(srtMs));
        lock (_sync) _tSmallMs = UdpFecProtocol.GetTailDeadlineMs(srtMs);
    }

    /// <summary>Processes one DATAGRAM frame. Never throws for malformed input and never blocks for repair.</summary>
    public void OnDatagram(ReadOnlySpan<byte> datagram, long nowMs)
    {
        lock (_sync)
        {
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
            if (header.BlockK != 1)
            {
                _unsupportedBlockDrops++;
                return;
            }
            ReadOnlySpan<byte> payload;
            if (header.Kind == 1)
            {
                if (header.SymbolIndex != 0 || header.BlockW != (ushort)(header.InnerLength + 2))
                {
                    _malformedDrops++;
                    return;
                }
                payload = datagram.Slice(payloadOffset, header.InnerLength);
            }
            else
            {
                if (header.SymbolIndex != 0 || header.BlockW < 2)
                {
                    _malformedDrops++;
                    return;
                }
                int innerLength = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(payloadOffset, 2));
                if (innerLength != header.BlockW - 2)
                {
                    _malformedDrops++;
                    return;
                }
                payload = datagram.Slice(payloadOffset + 2, innerLength);
            }

            PurgeExpired(nowMs);
            if (_tombstones.TryGetValue(header.BlockId, out long expiry))
            {
                if (nowMs < expiry)
                {
                    _duplicateDrops++;
                    return;
                }
                _tombstones.Remove(header.BlockId);
            }
            if (_tombstones.Count >= _maxTombstones)
            {
                PurgeExpired(nowMs);
                if (_tombstones.Count >= _maxTombstones)
                {
                    _capacityDrops++;
                    return;
                }
            }
            _tombstones.Add(header.BlockId, nowMs + _tSmallMs);
            if (header.Kind == 1) _directDelivered++;
            else _recoveredDelivered++;
            _onData(payload);
        }
    }

    /// <summary>Purges expired deduplication tombstones; reception correctness does not require calling this.</summary>
    public void Tick(long nowMs)
    {
        lock (_sync) PurgeExpired(nowMs);
    }

    private void PurgeExpired(long nowMs)
    {
        if (_tombstones.Count == 0) return;
        List<uint>? expired = null;
        foreach (KeyValuePair<uint, long> entry in _tombstones)
        {
            if (entry.Value <= nowMs) (expired ??= new List<uint>()).Add(entry.Key);
        }
        if (expired is null) return;
        foreach (uint blockId in expired) _tombstones.Remove(blockId);
        _tombstonesExpired += expired.Count;
    }
}
