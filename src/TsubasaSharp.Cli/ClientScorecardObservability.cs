using TsubasaSharp.Client.Relay;
using TsubasaSharp.Telemetry;
using TsubasaSharp.Telemetry.Report;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// Projects one live latest-session client into the scorecard's measured accounts. Fields the
/// transport does not measure stay null; this adapter never substitutes a zero for a gap.
/// </summary>
internal sealed class ClientScorecardObservability
{
    private readonly Func<Snapshot> _source;
    private object? _lastClient;
    private uint _lastSessionId;
    private long _sessionGeneration;

    public ClientScorecardObservability(Func<UdpTransportClient> client) => _source = () =>
    {
        UdpTransportClient value = client();
        return new Snapshot(value, value.SessionId, value.PathStatistics, value.CongestionStatistics, value.Statistics, value.PathMtuStatistics);
    };

    public ClientScorecardObservability(Func<RelayStreamClient> client) => _source = () =>
    {
        RelayStreamClient value = client();
        return new Snapshot(value, value.SessionId, value.PathStatistics, value.CongestionStatistics, value.Statistics, value.PathMtuStatistics);
    };

    public ScorecardSample Sample(DateTimeOffset at)
    {
        Snapshot snapshot = _source();
        if (!ReferenceEquals(_lastClient, snapshot.Client) || _lastSessionId != snapshot.SessionId)
        {
            _lastClient = snapshot.Client;
            _lastSessionId = snapshot.SessionId;
            _sessionGeneration++;
        }
        IReadOnlyList<TransportPathStatistics> paths = snapshot.Paths;
        TransportCongestionStatistics congestion = snapshot.Congestion;
        var congestionByPath = new Dictionary<byte, TransportCongestionPathStatistics>();
        if (congestion.Enabled)
            foreach (TransportCongestionPathStatistics item in congestion.Paths) congestionByPath[item.Path] = item;

        var samples = new List<ScorecardPathSample>(paths.Count);
        bool anyEnabled = false, allDead = true;
        foreach (TransportPathStatistics path in paths)
        {
            if (path.Enabled) anyEnabled = true;
            if (path.Enabled && !path.Dead) allDead = false;
            congestionByPath.TryGetValue(path.Path, out TransportCongestionPathStatistics? control);
            bool controlMeasured = control is not null && control.HasReport;
            TimeSpan? srtt = controlMeasured && control!.Srtt > TimeSpan.Zero ? control.Srtt
                : path.RttMilliseconds is double rtt && double.IsFinite(rtt) && rtt >= 0 ? TimeSpan.FromMilliseconds(rtt) : null;
            TimeSpan? variation = controlMeasured ? control!.RttVar
                : path.RttVariationMilliseconds is double var && double.IsFinite(var) && var >= 0 ? TimeSpan.FromMilliseconds(var) : null;
            TimeSpan? queue = controlMeasured ? control!.QueueDelay
                : path.QueueMilliseconds is double q && double.IsFinite(q) && q >= 0 ? TimeSpan.FromMilliseconds(q) : null;
            double? capacity = controlMeasured && control!.Bandwidth > 0 ? control.Bandwidth : null;
            samples.Add(new ScorecardPathSample
            {
                Id = path.Path,
                Active = path.Enabled && !path.Dead,
                CarriesIn = path.ReceivedPackets > 0,
                Srtt = srtt,
                RttVariation = variation,
                Queue = queue,
                CapacityBytesPerSecond = capacity,
                CapacityIsFull = capacity.HasValue && !control!.AppLimited,
                LossOut = path.HasLoss && path.Loss is double loss && double.IsFinite(loss) ? Math.Clamp(loss, 0, 1) : null,
                LossIn = path.LossInbound is double inbound && double.IsFinite(inbound) ? Math.Clamp(inbound, 0, 1) : null,
                Came = ToUnsigned(path.ReceivedBytes),
                Went = ToUnsigned(path.SentBytes),
            });
        }
        TransportCounters counters = snapshot.Counters;
        TransportPathMtuStatistics mtu = snapshot.Mtu;
        return new ScorecardSample
        {
            At = at,
            SessionGeneration = _sessionGeneration,
            Paths = samples,
            Silent = anyEnabled && allDead,
            Datagrams = new ScorecardDatagramSample
            {
                PeerSent = ToUnsigned(counters.PeerApplicationDatagramsSent),
                Delivered = ToUnsigned(counters.ApplicationDatagramsReceived),
                Rebuilt = ToUnsigned(counters.ApplicationDatagramsRebuilt),
            },
            Window = mtu.WindowActive ? new WindowRange(mtu.WindowLow, mtu.WindowHigh) : default,
        };
    }

    private static ulong ToUnsigned(long value) => value > 0 ? (ulong)value : 0;

    private sealed record Snapshot(object Client, uint SessionId, IReadOnlyList<TransportPathStatistics> Paths,
        TransportCongestionStatistics Congestion, TransportCounters Counters, TransportPathMtuStatistics Mtu);
}
