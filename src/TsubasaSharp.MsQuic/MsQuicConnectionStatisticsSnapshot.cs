using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.MsQuic;

/// <summary>
/// Immutable point-in-time copy of the native QUIC connection statistics returned by
/// <see cref="MsQuicConnection.GetStatistics"/> (<c>QUIC_PARAM_CONN_STATISTICS_V2</c>).
/// Diagnostics only: it does not change connection behavior and has no wire representation.
/// A snapshot can be captured while the connection is alive; after close or dispose no new
/// snapshot is produced.
/// </summary>
public sealed record MsQuicConnectionStatisticsSnapshot
{
    /// <summary>Server- or client-factory-assigned connection number; <see langword="null"/> for a direct carrier snapshot.</summary>
    public long? ConnectionId { get; init; }

    /// <summary>UTC instant at which the native counters were read.</summary>
    public DateTimeOffset CapturedAt { get; init; }

    /// <summary>Smoothed round-trip time.</summary>
    public TimeSpan SmoothedRoundTripTime { get; init; }

    /// <summary>Minimum round-trip time observed.</summary>
    public TimeSpan MinRoundTripTime { get; init; }

    /// <summary>Maximum round-trip time observed.</summary>
    public TimeSpan MaxRoundTripTime { get; init; }

    /// <summary>Variation of the round-trip time.</summary>
    public TimeSpan RoundTripTimeVariation { get; init; }

    /// <summary>Current maximum transmission unit of the path, in bytes.</summary>
    public int PathMtu { get; init; }

    /// <summary>Bytes sent in UDP payloads, including the QUIC overhead.</summary>
    public long BytesSent { get; init; }

    /// <summary>QUIC packets sent.</summary>
    public long PacketsSent { get; init; }

    /// <summary>Stream bytes sent.</summary>
    public long StreamBytesSent { get; init; }

    /// <summary>Bytes received in UDP payloads, including the QUIC overhead.</summary>
    public long BytesReceived { get; init; }

    /// <summary>QUIC packets received.</summary>
    public long PacketsReceived { get; init; }

    /// <summary>Stream bytes received.</summary>
    public long StreamBytesReceived { get; init; }

    /// <summary>Packets considered lost, excluding the ones acknowledged later.</summary>
    public long PacketsLost { get; init; }

    /// <summary>Received packets dropped, duplicates included.</summary>
    public long PacketsDropped { get; init; }

    /// <summary>Number of congestion events.</summary>
    public long CongestionEvents { get; init; }

    /// <summary>Size of the congestion window, in bytes.</summary>
    public long CongestionWindow { get; init; }

    /// <summary>Copies the wrapper statistics into a timestamped snapshot.</summary>
    /// <param name="statistics">The value returned by <see cref="MsQuicConnection.GetStatistics"/>.</param>
    /// <param name="connectionId">Optional server- or client-assigned connection number.</param>
    /// <param name="capturedAt">Capture instant; <see langword="null"/> uses the current UTC time.</param>
    public static MsQuicConnectionStatisticsSnapshot Capture(
        MsQuicConnectionStatistics statistics,
        long? connectionId = null,
        DateTimeOffset? capturedAt = null) => new()
        {
            ConnectionId = connectionId,
            CapturedAt = capturedAt ?? DateTimeOffset.UtcNow,
            SmoothedRoundTripTime = statistics.SmoothedRoundTripTime,
            MinRoundTripTime = statistics.MinRoundTripTime,
            MaxRoundTripTime = statistics.MaxRoundTripTime,
            RoundTripTimeVariation = statistics.RoundTripTimeVariation,
            PathMtu = statistics.PathMtu,
            BytesSent = statistics.BytesSent,
            PacketsSent = statistics.PacketsSent,
            StreamBytesSent = statistics.StreamBytesSent,
            BytesReceived = statistics.BytesReceived,
            PacketsReceived = statistics.PacketsReceived,
            StreamBytesReceived = statistics.StreamBytesReceived,
            PacketsLost = statistics.PacketsLost,
            PacketsDropped = statistics.PacketsDropped,
            CongestionEvents = statistics.CongestionEvents,
            CongestionWindow = statistics.CongestionWindow,
        };
}
