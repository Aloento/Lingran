namespace TsubasaSharp.HttpLane.Bond;

/// <summary>Explicit, bounded policy for an experimental bond over independent T1 carrier lanes.</summary>
public sealed record BondCarrierOptions
{
    /// <summary>Default complete-packet bound for the inbound reorder buffer (independent of <see cref="InboundWindowBytes"/>).</summary>
    public const int DefaultInboundWindowPackets = 8192;

    /// <summary>Largest configurable complete-packet bound for the inbound reorder buffer.</summary>
    public const int MaxInboundWindowPackets = 65536;

    /// <summary>Default byte bound for retained complete inbound packets (pending plus ready queues).</summary>
    public const long DefaultInboundWindowBytes = 16L * 1024 * 1024;

    /// <summary>Largest configurable byte bound for retained complete inbound packets.</summary>
    public const long MaxInboundWindowBytes = 64L * 1024 * 1024;

    /// <summary>Largest configurable bounded gap expiry, in milliseconds.</summary>
    public const int MaxGapExpiryMs = 60000;

    /// <summary>Exact number of independently connected lanes. Only one, two, four, or eight are supported.</summary>
    public required int LaneCount { get; init; }

    /// <summary>
    /// Maximum number of complete inbound TS1 packets retained while waiting for delivery or a missing sequence.
    /// A packet that would exceed this bound fails the bond closed instead of growing memory without limit.
    /// The total retained bytes are independently bounded by <see cref="InboundWindowBytes"/>.
    /// </summary>
    public int InboundWindowPackets { get; init; } = DefaultInboundWindowPackets;

    /// <summary>
    /// Maximum total wire bytes of complete inbound packets retained in the pending and ready queues. Counts queued
    /// ready packets until the observer drain dequeues them. Exceeding either bound fails the bond with PROTOCOL_ERROR.
    /// </summary>
    public long InboundWindowBytes { get; init; } = DefaultInboundWindowBytes;

    /// <summary>
    /// Experimental opt-in bounded gap expiry in milliseconds. Zero (the default) keeps strict fail-closed ordering.
    /// When positive, the oldest missing packet sequence is skipped after this delay and later real buffered packets are
    /// delivered in order without fabricating a packet. TS1 sees the resulting loss and retransmits its own units.
    /// </summary>
    public int GapExpiryMs { get; init; }

    /// <summary>
    /// Experimental opt-in retirement of one child lane after a transport failure or timeout. Requires a positive
    /// <see cref="GapExpiryMs"/>. The bond remains open while another lane is healthy; authentication, protocol and
    /// ordinary local/peer closures still close the whole bond. The last lane failure always closes the bond.
    /// </summary>
    public bool RetireFailedLanes { get; init; }

    /// <summary>Validates this opt-in policy against the fixed bounds before any carrier is created.</summary>
    public void Validate()
    {
        if (LaneCount is not (1 or 2 or 4 or 8))
        {
            throw new ArgumentOutOfRangeException(
                nameof(LaneCount), LaneCount, "A bond supports exactly 1, 2, 4, or 8 lanes.");
        }

        if (InboundWindowPackets is < 1 or > MaxInboundWindowPackets)
        {
            throw new ArgumentOutOfRangeException(nameof(InboundWindowPackets), InboundWindowPackets,
                $"The inbound packet window must be in 1..{MaxInboundWindowPackets}.");
        }

        if (InboundWindowBytes is < 1 or > MaxInboundWindowBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(InboundWindowBytes), InboundWindowBytes,
                $"The inbound byte window must be in 1..{MaxInboundWindowBytes}.");
        }

        if (GapExpiryMs is < 0 or > MaxGapExpiryMs)
        {
            throw new ArgumentOutOfRangeException(nameof(GapExpiryMs), GapExpiryMs,
                $"Gap expiry must be in 0..{MaxGapExpiryMs} milliseconds.");
        }

        if (RetireFailedLanes && GapExpiryMs == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(RetireFailedLanes), RetireFailedLanes,
                "Retiring a failed lane requires a positive GapExpiryMs so TS1 can recover skipped packet sequences.");
        }
    }
}
