namespace TsubasaSharp.V1.HttpLane.Bond;

/// <summary>Explicit, bounded policy for an experimental bond over independent T1 carrier lanes.</summary>
public sealed record BondCarrierOptions
{
    /// <summary>Exact number of independently connected lanes. Only one, two, four, or eight are supported.</summary>
    public required int LaneCount { get; init; }

    /// <summary>
    /// Maximum number of complete inbound TS1 packets retained while waiting for delivery or a missing sequence.
    /// A packet that would exceed this bound fails the bond closed instead of growing memory without limit.
    /// </summary>
    public int InboundWindowPackets { get; init; } = 64;

    internal void Validate()
    {
        if (LaneCount is not (1 or 2 or 4 or 8))
        {
            throw new ArgumentOutOfRangeException(
                nameof(LaneCount), LaneCount, "A bond supports exactly 1, 2, 4, or 8 lanes.");
        }

        if (InboundWindowPackets is < 1 or > 1024)
        {
            throw new ArgumentOutOfRangeException(
                nameof(InboundWindowPackets), InboundWindowPackets, "The inbound packet window must be in 1..1024.");
        }
    }
}
