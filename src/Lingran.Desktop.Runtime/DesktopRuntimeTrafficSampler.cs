using Lingran.ClientHost;

namespace Lingran.Desktop.Runtime;

/// <summary>
/// Computes windowed upload and download speeds from cumulative <see cref="ClientHostTrafficSnapshot"/>
/// counters using the monotonic clock of an injected <see cref="TimeProvider"/>. Samples older than
/// the window are discarded, so an idle or disconnected stream decays to zero speed.
/// </summary>
public sealed class DesktopRuntimeTrafficSampler
{
    /// <summary>The default sliding window used for current speed.</summary>
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromSeconds(3);

    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _window;
    private readonly List<Sample> _samples = [];

    private readonly record struct Sample(long Timestamp, ClientHostTrafficSnapshot Counters);

    /// <summary>Creates a sampler over the supplied time source and optional sliding window.</summary>
    public DesktopRuntimeTrafficSampler(TimeProvider timeProvider, TimeSpan? window = null)
    {
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
        _window = window ?? DefaultWindow;
        if (_window <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(window), "The sampling window must be positive.");
    }

    /// <summary>The sliding window used to average current speeds.</summary>
    public TimeSpan Window => _window;

    /// <summary>The snapshot produced by the most recent observation, or null before the first or after a reset.</summary>
    public DesktopRuntimeTrafficSnapshot? Current { get; private set; }

    /// <summary>Discards all samples, for example when the connection or host is replaced.</summary>
    public void Reset()
    {
        _samples.Clear();
        Current = null;
    }

    /// <summary>Records cumulative counters and returns totals with current windowed speeds.</summary>
    public DesktopRuntimeTrafficSnapshot Observe(ClientHostTrafficSnapshot counters)
    {
        ArgumentNullException.ThrowIfNull(counters);
        long timestamp = _timeProvider.GetTimestamp();
        if (_samples.Count > 0 && _samples[^1].Timestamp == timestamp)
            _samples[^1] = new Sample(timestamp, counters);
        else
            _samples.Add(new Sample(timestamp, counters));

        while (_samples.Count > 1 && _timeProvider.GetElapsedTime(_samples[0].Timestamp, timestamp) > _window)
            _samples.RemoveAt(0);

        Sample oldest = _samples[0];
        Sample newest = _samples[^1];
        double elapsedSeconds = newest.Timestamp == oldest.Timestamp
            ? 0
            : _timeProvider.GetElapsedTime(oldest.Timestamp, newest.Timestamp).TotalSeconds;

        var currentNodes = newest.Counters.Nodes;
        var nodes = new DesktopRuntimeNodeTrafficSnapshot[currentNodes.Count];
        for (int index = 0; index < currentNodes.Count; index++)
        {
            ClientHostNodeTraffic node = currentNodes[index];
            ClientHostNodeTraffic? baseline = FindNode(oldest.Counters.Nodes, node.NodeId);
            nodes[index] = new DesktopRuntimeNodeTrafficSnapshot
            {
                NodeId = node.NodeId,
                UploadedBytes = node.UploadedBytes,
                DownloadedBytes = node.DownloadedBytes,
                UploadBytesPerSecond = WindowedRate(baseline?.UploadedBytes ?? node.UploadedBytes, node.UploadedBytes, elapsedSeconds),
                DownloadBytesPerSecond = WindowedRate(baseline?.DownloadedBytes ?? node.DownloadedBytes, node.DownloadedBytes, elapsedSeconds),
                ActiveFlows = node.ActiveFlows,
                TotalConnections = node.TotalConnections,
            };
        }

        Current = new DesktopRuntimeTrafficSnapshot
        {
            UploadedBytes = newest.Counters.UploadedBytes,
            DownloadedBytes = newest.Counters.DownloadedBytes,
            UploadBytesPerSecond = WindowedRate(oldest.Counters.UploadedBytes, newest.Counters.UploadedBytes, elapsedSeconds),
            DownloadBytesPerSecond = WindowedRate(oldest.Counters.DownloadedBytes, newest.Counters.DownloadedBytes, elapsedSeconds),
            ActiveFlows = newest.Counters.ActiveFlows,
            TotalConnections = newest.Counters.TotalConnections,
            Window = _window,
            Nodes = nodes,
        };
        return Current;
    }

    private static ClientHostNodeTraffic? FindNode(IReadOnlyList<ClientHostNodeTraffic> nodes, string nodeId)
    {
        for (int index = 0; index < nodes.Count; index++)
        {
            if (string.Equals(nodes[index].NodeId, nodeId, StringComparison.Ordinal))
                return nodes[index];
        }
        return null;
    }

    private static double WindowedRate(long baseline, long current, double elapsedSeconds)
    {
        if (elapsedSeconds <= 0 || current <= baseline)
            return 0;
        return (current - baseline) / elapsedSeconds;
    }
}
