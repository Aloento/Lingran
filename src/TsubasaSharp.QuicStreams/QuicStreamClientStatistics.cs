namespace TsubasaSharp.QuicStreams;

/// <summary>Snapshot of one QUIC-STREAM/1 client session's UDP DATAGRAM counters.</summary>
public sealed record QuicStreamClientStatistics
{
    /// <summary>Server-to-client UDP DATAGRAMs accepted into a flow queue.</summary>
    public long DatagramsReceived { get; init; }

    /// <summary>Server-to-client UDP DATAGRAMs dropped at ingress (malformed, unknown/closed flow, oversized or flow rejected).</summary>
    public long DatagramIngressDropped { get; init; }

    /// <summary>Server-to-client UDP DATAGRAMs that replaced the oldest queued datagram because the flow queue was full.</summary>
    public long DatagramQueueDropped { get; init; }
}
