namespace TsubasaSharp.HttpLane.Bond;

/// <summary>
/// Redacted operational snapshot for one bonded carrier. It contains only bounded sizes and counters;
/// it never includes packet payloads, credentials, group identifiers or capabilities.
/// </summary>
public sealed record BondCarrierStatus(
    int LaneCount,
    int HealthyLaneCount,
    int InboundBufferedPackets,
    int MaxInboundBufferedPackets,
    long InboundBufferedBytes,
    long MaxInboundBufferedBytes,
    long ReorderedInboundPackets,
    long ExpiredGaps,
    long SkippedGapPackets,
    long LateDuplicatePackets,
    int RetiredLaneCount);
