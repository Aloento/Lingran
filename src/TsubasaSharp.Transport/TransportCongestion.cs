namespace TsubasaSharp.Transport;

/// <summary>Opt-in congestion-control and pacing diagnostics for one latest session path.</summary>
public sealed record TransportCongestionPathStatistics
{
    public byte Path { get; init; }
    public bool PathEnabled { get; init; }
    public bool HasReport { get; init; }
    public bool HasLoss { get; init; }
    public bool AppLimited { get; init; }
    public string Mode { get; init; } = "";
    public long Round { get; init; }
    public int InFlight { get; init; }
    public int CongestionWindow { get; init; }
    public int InitialWindow { get; init; }
    public int Bdp { get; init; }
    public double PacingRate { get; init; }
    public double Bandwidth { get; init; }
    public double PacingGain { get; init; }
    public double CwndGain { get; init; }
    public double LossFactor { get; init; }
    public TimeSpan Srtt { get; init; }
    public TimeSpan RttVar { get; init; }
    public TimeSpan MinRtt { get; init; }
    public TimeSpan QueueDelay { get; init; }
    public double Loss { get; init; }
    public double OwnLoss { get; init; }
}

/// <summary>Send-side congestion state for one session. Disabled by default; no state allocates until opted in.</summary>
public sealed record TransportCongestionStatistics
{
    public bool Enabled { get; init; }
    public int QueuedDatagrams { get; init; }
    public long QueuedBytes { get; init; }
    public IReadOnlyList<TransportCongestionPathStatistics> Paths { get; init; } = Array.Empty<TransportCongestionPathStatistics>();
}
