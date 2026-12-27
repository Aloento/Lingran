namespace TsubasaSharp.Transport;

/// <summary>Counters for the server-wide stream wire-rate shaper. Wire bytes include the outer UDP and IP headers charged at enqueue time.</summary>
public sealed record StreamWireShaperStatistics(
    bool Enabled,
    long MaxBitsPerSecond,
    int MaxQueuedPackets,
    int MaxQueuedPacketsPerSession,
    int QueuedPackets,
    int QueuedSessions,
    long EnqueuedPackets,
    long EnqueuedWireBytes,
    long SentPackets,
    long SentWireBytes,
    long DroppedQueueFull,
    long DroppedSessionClosed)
{
    /// <summary>Snapshot used when no stream wire cap is configured.</summary>
    public static StreamWireShaperStatistics Disabled { get; } = new(false, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}
