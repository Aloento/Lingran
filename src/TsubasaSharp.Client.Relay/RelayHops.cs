using TsubasaSharp.RelayPaths;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Client.Relay;

/// <summary>Thread-safe latest relay hop picture: peer-relative Hops replies shifted one hop and paired with this link's measured hop 0.</summary>
public sealed class RelayHopTracker
{
    private readonly object _gate = new();
    private readonly RelayHopChain _beyond = new();
    private HopStatus? _own;

    public int CachedBeyond { get { lock (_gate) return _beyond.CachedCount; } }

    /// <summary>Replaces the cached hops beyond this link from a relay's relative Hops field value.</summary>
    public bool ReplacePeerReply(ReadOnlySpan<byte> hopsValue)
    {
        if (hopsValue.Length % RelayWireConstants.HopStatusLength != 0 || hopsValue.Length / RelayWireConstants.HopStatusLength > RelayWireConstants.MaxHopsPerField) return false;
        IReadOnlyList<HopStatus> decoded = RelayWireCodec.DecodeHops(hopsValue);
        ReplacePeerReply(decoded);
        return true;
    }

    public void ReplacePeerReply(IReadOnlyList<HopStatus> relayReply)
    {
        ArgumentNullException.ThrowIfNull(relayReply);
        if (relayReply.Count > RelayWireConstants.MaxHopsPerField) throw new ArgumentOutOfRangeException(nameof(relayReply));
        lock (_gate) _beyond.ReplaceBeyond(relayReply);
    }

    public void SetOwn(HopStatus? own)
    {
        lock (_gate) _own = own;
    }

    /// <summary>Own measured hop 0 followed by every hop reported by the relay, shifted by one.</summary>
    public IReadOnlyList<HopStatus> Snapshot()
    {
        lock (_gate) return _beyond.Snapshot(_own);
    }

    public void Clear()
    {
        lock (_gate)
        {
            _beyond.ReplaceBeyond([]);
            _own = null;
        }
    }
}

/// <summary>Raw latest relay TLV fields used by relay hop requests and replies; independent of session encryption.</summary>
public static class RelayHopFields
{
    public const byte WantHops = 0x03;
    public const byte Hops = 0x04;

    /// <summary>The complete TLV for asking the peer relay for its hop picture.</summary>
    public static byte[] Request() => [WantHops, 0];

    /// <summary>The complete Hops TLV carrying this endpoint's own onward hop 0 and any reported hops beyond it.</summary>
    public static byte[] Reply(IReadOnlyList<HopStatus> hops)
    {
        ArgumentNullException.ThrowIfNull(hops);
        if (hops.Count > RelayWireConstants.MaxHopsPerField) throw new ArgumentOutOfRangeException(nameof(hops));
        byte[] value = RelayWireCodec.EncodeHops(hops);
        byte[] field = new byte[2 + value.Length];
        field[0] = Hops;
        field[1] = (byte)value.Length;
        value.CopyTo(field.AsSpan(2));
        return field;
    }

    /// <summary>The authenticated Transport field array for a Hops reply.</summary>
    public static TransportField[] ReplyTransportFields(IReadOnlyList<HopStatus> hops)
    {
        ArgumentNullException.ThrowIfNull(hops);
        if (hops.Count > RelayWireConstants.MaxHopsPerField) throw new ArgumentOutOfRangeException(nameof(hops));
        return [new TransportField(Hops, RelayWireCodec.EncodeHops(hops))];
    }

    /// <summary>The authenticated Transport field for asking the relay for its hop picture.</summary>
    public static TransportField[] RequestTransportFields() => [new TransportField(WantHops, [])];

    public static bool ContainsRequest(IReadOnlyList<TransportField> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        foreach (TransportField field in fields)
            if (field.Tag == WantHops && field.Value.Length == 0) return true;
        return false;
    }

    public static bool TryReadReply(IReadOnlyList<TransportField> fields, out IReadOnlyList<HopStatus> hops)
    {
        ArgumentNullException.ThrowIfNull(fields);
        hops = [];
        bool found = false;
        foreach (TransportField field in fields)
        {
            if (field.Tag != Hops || field.Value.Length % RelayWireConstants.HopStatusLength != 0) continue;
            hops = RelayWireCodec.DecodeHops(field.Value);
            found = true;
        }
        return found;
    }

    public static bool ContainsRequest(ReadOnlySpan<byte> fields)
    {
        int offset = 0;
        while (TryTake(fields, ref offset, out byte tag, out ReadOnlySpan<byte> value))
            if (tag == WantHops && value.IsEmpty) return true;
        return false;
    }

    /// <summary>Extracts the last valid Hops reply from a fields block; an empty list is a valid reply.</summary>
    public static bool TryReadReply(ReadOnlySpan<byte> fields, out IReadOnlyList<HopStatus> hops)
    {
        hops = [];
        bool found = false;
        int offset = 0;
        while (TryTake(fields, ref offset, out byte tag, out ReadOnlySpan<byte> value))
        {
            if (tag != Hops || value.Length % RelayWireConstants.HopStatusLength != 0) continue;
            hops = RelayWireCodec.DecodeHops(value);
            found = true;
        }
        return found;
    }

    /// <summary>Enumerates well-formed tag/length/value items; malformed trailing bytes end the scan.</summary>
    public static bool TryTake(ReadOnlySpan<byte> fields, ref int offset, out byte tag, out ReadOnlySpan<byte> value)
    {
        tag = 0;
        value = default;
        if (offset < 0 || offset + 2 > fields.Length) return false;
        tag = fields[offset];
        int length = fields[offset + 1];
        if (offset + 2 + length > fields.Length) return false;
        value = fields.Slice(offset + 2, length);
        offset += 2 + length;
        return true;
    }
}

/// <summary>Builds hop 0 for a relay's own onward Transport link from observed path reports.</summary>
public sealed class RelayHopSampler
{
    private readonly int _maxWire;
    private TransportPathStatistics? _previous;
    private DateTime _sampledAt;
    private double _rateBytesPerSecond;

    public RelayHopSampler(int maxWireDatagram = 1452)
    {
        if (maxWireDatagram < 128 || maxWireDatagram > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(maxWireDatagram));
        _maxWire = maxWireDatagram;
    }

    /// <summary>Updates the moving absolutely-unaware throughput estimate and returns own hop 0, or null before any live measured path exists.</summary>
    public HopStatus? Sample(IReadOnlyList<TransportPathStatistics> paths, DateTime utcNow)
    {
        ArgumentNullException.ThrowIfNull(paths);
        TransportPathStatistics? best = null;
        foreach (TransportPathStatistics path in paths)
        {
            if (!path.Enabled || path.Dead || !path.HasReport) continue;
            if (best is null || Better(path, best)) best = path;
        }
        if (best is null) return null;
        if (_previous is { } prior && prior.Path == best.Path && best.PeerReceivedBytes >= prior.PeerReceivedBytes)
        {
            double seconds = (utcNow - _sampledAt).TotalSeconds;
            if (seconds > 0)
            {
                double sample = (best.PeerReceivedBytes - prior.PeerReceivedBytes) / seconds;
                _rateBytesPerSecond = _rateBytesPerSecond <= 0 ? sample : _rateBytesPerSecond * 0.75 + sample * 0.25;
            }
        }
        else
        {
            _rateBytesPerSecond = 0;
        }
        _previous = best;
        _sampledAt = utcNow;
        return new HopStatus(0,
            TimeSpan.FromMilliseconds(best.RttMilliseconds ?? 0),
            best.Loss ?? 0,
            _rateBytesPerSecond,
            0,
            _maxWire);
    }

    private static bool Better(TransportPathStatistics candidate, TransportPathStatistics current)
    {
        if (candidate.HasReport != current.HasReport) return candidate.HasReport;
        double cr = candidate.RttMilliseconds ?? double.MaxValue;
        double br = current.RttMilliseconds ?? double.MaxValue;
        if (cr != br) return cr < br;
        if (candidate.PeerReceivedBytes != current.PeerReceivedBytes) return candidate.PeerReceivedBytes > current.PeerReceivedBytes;
        return candidate.Path < current.Path;
    }
}
