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

    /// <summary>True after WIDEN selected this lane as the route currently being tried.</summary>
    public bool IsTrialActive { get; init; }

    /// <summary>True while paired beside/top intervals are being measured for the trial.</summary>
    public bool IsTrialMeasuring { get; init; }

    /// <summary>True during a measured interval where the trial is sent above the main rate.</summary>
    public bool TrialIsOnTop { get; init; }

    /// <summary>Rate cap while the trial substitutes for the main route, or zero when uncapped.</summary>
    public double TrialRateShareBytesPerSecond { get; init; }

    /// <summary>Pacing share after subtracting queue shared with the main route (1 means full rate).</summary>
    public double YieldFraction { get; init; } = 1.0;

    /// <summary>True when queue-delay samples indicate this helper waits in the main route's line.</summary>
    public bool SharedLine { get; init; }

    /// <summary>Rate remembered from completed short bursts on this lane.</summary>
    public double HasteLearnedRateBytesPerSecond { get; init; }

    /// <summary>True while a short post-rest flight is using its own exploratory pace.</summary>
    public bool HasteBurstActive { get; init; }

    /// <summary>True once the current burst's packet set has ended while its fates are still arriving.</summary>
    public bool HasteBurstComplete { get; init; }

    /// <summary>Pace assigned to the current short flight, or the last learned burst pace when idle.</summary>
    public double HastePaceBytesPerSecond { get; init; }

    /// <summary>True when repeated burst overrun holds this lane to its measured rate.</summary>
    public bool HasteHeld { get; init; }

    /// <summary>Loss recently observed at paces comparable to the current burst pace.</summary>
    public double HasteWorstLossFraction { get; init; }
}
