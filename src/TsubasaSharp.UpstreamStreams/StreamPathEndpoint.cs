namespace TsubasaSharp.UpstreamStreams;

/// <summary>
/// One transport route offered to a stream connection. Path ids are shared between both peers
/// (0..15), so WAYS/COPY progress names the same route on each side. The provider can change
/// Available, Doubt, and Send between turns; accumulated estimator and pacing state is retained
/// for a path id while it is absent and resumes if it is offered again.
/// </summary>
public sealed record StreamPathEndpoint(byte PathId, Action<ReadOnlyMemory<byte>> Send)
{
    /// <summary>False while the route cannot currently carry packets.</summary>
    public bool Available { get; init; } = true;

    /// <summary>True when another path reaches the peer and this route is suspected of a failure.</summary>
    public bool Doubt { get; init; }
}

/// <summary>Sender-local congestion, pacing, and traffic snapshot for one stream path.</summary>
public sealed record StreamPathStatistics(
    byte PathId,
    bool Available,
    bool Doubt,
    double SmoothedRoundTripMilliseconds,
    double MinimumRoundTripMilliseconds,
    double EstimatedBandwidthBytesPerSecond,
    double BdpBytes,
    double PacingGain,
    double PacingRateBytesPerSecond,
    long CongestionWindowBytes,
    long InFlightBytes,
    int UrgentInFlightPackets,
    long UrgentInFlightBytes,
    long PacketsSent,
    long WireBytesSent,
    long CopiesSent)
{
    /// <summary>True while this lane is the currently preferred main route.</summary>
    public bool IsMainPath { get; init; }

    /// <summary>True once a trial showed this lane as a useful helper beside the main route.</summary>
    public bool IsHelpingPath { get; init; }

    /// <summary>True while the lane may receive a bounded trial as a secondary route.</summary>
    public bool IsTrialPath { get; init; }

    /// <summary>Pacing share after subtracting queue shared with the main route (1 means full rate).</summary>
    public double YieldFraction { get; init; } = 1.0;

    /// <summary>True when queue-delay samples indicate this helper waits in the main route's line.</summary>
    public bool SharedLine { get; init; }
}
