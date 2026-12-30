namespace TsubasaSharp.L3;

/// <summary>Local per-session/per-direction packet and byte rate limits (no wire CREDIT frame in QUIC-L3/1 v1).</summary>
public sealed record L3CreditLimits
{
    public const long MaxPacketsPerSecond = 1_000_000;
    public const long MaxBytesPerSecond = 1_000_000_000;
    public const int MaxBurstPackets = 65_536;
    public const int MaxBurstBytes = 16_777_216;

    public L3CreditLimits(long packetsPerSecond, long bytesPerSecond, int burstPackets, int burstBytes)
    {
        if (packetsPerSecond <= 0 || packetsPerSecond > MaxPacketsPerSecond) throw new ArgumentOutOfRangeException(nameof(packetsPerSecond));
        if (bytesPerSecond <= 0 || bytesPerSecond > MaxBytesPerSecond) throw new ArgumentOutOfRangeException(nameof(bytesPerSecond));
        if (burstPackets <= 0 || burstPackets > MaxBurstPackets) throw new ArgumentOutOfRangeException(nameof(burstPackets));
        if (burstBytes <= 0 || burstBytes > MaxBurstBytes) throw new ArgumentOutOfRangeException(nameof(burstBytes));
        PacketsPerSecond = packetsPerSecond;
        BytesPerSecond = bytesPerSecond;
        BurstPackets = burstPackets;
        BurstBytes = burstBytes;
    }

    /// <summary>200 Mbit/s, 25,000 pps, 1 MiB / 4096 packet burst from the L3 baseline section 10.</summary>
    public static L3CreditLimits Default { get; } = new(25_000, 25_000_000, 4096, 1_048_576);

    public long PacketsPerSecond { get; }
    public long BytesPerSecond { get; }
    public int BurstPackets { get; }
    public int BurstBytes { get; }
}

public enum L3CreditDenyReason
{
    None,
    PacketRate,
    ByteRate,
    Both,
}

/// <summary>
/// Token bucket holding both packet credits and byte credits; a packet is admitted only when both are available,
/// and a denied packet consumes neither. Initial tokens equal the burst. The clock is supplied by the caller.
/// </summary>
public sealed class L3CreditBucket
{
    private const double Epsilon = 1e-9;
    private readonly L3CreditLimits _limits;
    private double _packets;
    private double _bytes;
    private TimeSpan _lastRefill;

    public L3CreditBucket(L3CreditLimits? limits = null)
    {
        _limits = limits ?? L3CreditLimits.Default;
        _packets = _limits.BurstPackets;
        _bytes = _limits.BurstBytes;
        _lastRefill = TimeSpan.Zero;
    }

    public L3CreditLimits Limits => _limits;

    public double AvailablePackets => _packets;

    public double AvailableBytes => _bytes;

    /// <summary>Accrues tokens up to the burst ceilings. Calls at earlier timestamps do not accrue or move time backwards.</summary>
    public void AdvanceTo(TimeSpan now)
    {
        if (now < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(now));
        }

        if (now <= _lastRefill)
        {
            return;
        }

        double seconds = (now - _lastRefill).Ticks / (double)TimeSpan.TicksPerSecond;
        _lastRefill = now;
        _packets = Math.Min(_limits.BurstPackets, _packets + (seconds * _limits.PacketsPerSecond));
        _bytes = Math.Min(_limits.BurstBytes, _bytes + (seconds * _limits.BytesPerSecond));
    }

    /// <summary>Attempts to admit one packet of packetBytes bytes at time now. Denial consumes no credits.</summary>
    public bool TryConsume(int packetBytes, TimeSpan now, out L3CreditDenyReason denyReason)
    {
        if (packetBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(packetBytes));
        }

        AdvanceTo(now);
        bool packetShort = _packets + Epsilon < 1.0;
        bool byteShort = _bytes + Epsilon < packetBytes;
        if (packetShort || byteShort)
        {
            denyReason = (packetShort, byteShort) switch
            {
                (true, true) => L3CreditDenyReason.Both,
                (true, false) => L3CreditDenyReason.PacketRate,
                _ => L3CreditDenyReason.ByteRate,
            };
            return false;
        }

        _packets = Math.Max(0.0, _packets - 1.0);
        _bytes = Math.Max(0.0, _bytes - packetBytes);
        denyReason = L3CreditDenyReason.None;
        return true;
    }
}
