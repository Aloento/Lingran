namespace TsubasaSharp.Transport;

/// <summary>
/// Snapshot of the latest session's adaptive path sizing state and probe accounting.
/// All values describe the local end: a client calibrates and a server applies the client's
/// SIZES declaration; both answer probe requests. Counters are cumulative for the session.
/// </summary>
public sealed record TransportPathMtuStatistics
{
    /// <summary>True when this client runs calibration rounds. False on a server and when disabled.</summary>
    public bool Enabled { get; init; }
    /// <summary>True when calibration rounds include path-MTU discovery.</summary>
    public bool DiscoveryEnabled { get; init; }
    /// <summary>True when the path family is IPv6 and the wire ceiling is reduced by 20 bytes.</summary>
    public bool Ipv6Path { get; init; }
    /// <summary>Calibrator phase: Idle, Coarse, Confirm, LowerEdge, UpperEdge, MtuCeiling, MtuFloor, MtuSearch or Disabled.</summary>
    public string Phase { get; init; } = "Disabled";
    /// <summary>True when calibration found a non-default dropping path.</summary>
    public bool Found { get; init; }
    public bool WindowActive { get; init; }
    public int WindowLow { get; init; }
    public int WindowHigh { get; init; }
    /// <summary>The configured UDP payload ceiling before the IPv6 adjustment.</summary>
    public int ConfiguredMaxWire { get; init; }
    /// <summary>The currently accepted raw wire ceiling, including any SIZES update.</summary>
    public int MaxWire { get; init; }
    /// <summary>The largest source DATA/FRAG wire size after holding back room for repairs.</summary>
    public int EffectiveMaxWire { get; init; }
    public int FecReserve { get; init; }
    public PathMtuPolicy SizingPolicy { get; init; }
    public long CompletedRuns { get; init; }
    /// <summary>Next scheduled calibration or retry in UTC, or null when only Look wakes the calibrator.</summary>
    public DateTime? NextDueUtc { get; init; }
    public string? LastSendFailure { get; init; }
    public long ProbeRequestsSent { get; init; }
    public long ProbeRequestsReceived { get; init; }
    public long ProbesSent { get; init; }
    public long ProbesReceived { get; init; }
    public long LookNoticesSent { get; init; }
    public long ShapeDeclarationsSent { get; init; }
    public long ShapeApplied { get; init; }
    public long ShapeRejected { get; init; }
    public long CalibrationApplied { get; init; }
    public long CalibrationRejected { get; init; }
    public long LossLooks { get; init; }
}
