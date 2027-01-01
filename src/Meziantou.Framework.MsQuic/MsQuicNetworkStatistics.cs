namespace Meziantou.Framework.MsQuic;

/// <summary>
/// Sender-side congestion-control estimates of a live connection, see <see cref="MsQuicConnection.GetNetworkStatistics"/>.
/// Values are reported by the active MsQuic congestion-control algorithm; an implementation that does not publish
/// network statistics fails the native query rather than returning synthetic values.
/// </summary>
public readonly record struct MsQuicNetworkStatistics
{
    /// <summary>Gets the retransmittable bytes sent on the wire and not yet acknowledged.</summary>
    public long BytesInFlight { get; init; }

    /// <summary>Gets the bytes queued in the MsQuic send buffer.</summary>
    public long PostedBytes { get; init; }

    /// <summary>Gets the send-buffer target that avoids limiting throughput.</summary>
    public long IdealBytes { get; init; }

    /// <summary>Gets the sender's smoothed round-trip time.</summary>
    public TimeSpan SmoothedRoundTripTime { get; init; }

    /// <summary>Gets the current congestion window, in bytes.</summary>
    public long CongestionWindow { get; init; }

    /// <summary>Gets the estimated delivery rate in bytes per second.</summary>
    public long BandwidthBytesPerSecond { get; init; }
}
