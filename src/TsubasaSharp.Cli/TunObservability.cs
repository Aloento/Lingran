using TsubasaSharp.Telemetry;
using TsubasaSharp.Telemetry.Report;
using TsubasaSharp.Transport;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Cli;

/// <summary>
/// Projects the live raw-IP client into the telemetry values used by the link report.
/// Every value comes from a transport measurement or tunnel counter that exists in this build;
/// quantities the transport does not measure (bottleneck rate, drop window, RTT variation, queue,
/// inbound loss and a peer-sent datagram count) stay zero instead of being estimated.
/// </summary>
internal sealed class TunObservability
{
    private readonly object _gate = new();
    private readonly TransportOptions _transportOptions;
    private readonly Func<UdpTransportClient> _client;
    private readonly Func<RawIpTunnelStatistics> _tunnelStatistics;
    private readonly Func<bool> _isRunning;
    private readonly Dictionary<byte, double> _minRttMilliseconds = new();
    private readonly Dictionary<byte, long> _previousSentBytes = new();
    private DateTimeOffset _previousSampleAt;
    private bool _sampled;

    public TunObservability(TransportOptions transportOptions, UdpTransportClient client,
        Func<RawIpTunnelStatistics> tunnelStatistics, Func<bool> isRunning)
        : this(transportOptions, () => client, tunnelStatistics, isRunning)
    {
        ArgumentNullException.ThrowIfNull(client);
    }

    public TunObservability(TransportOptions transportOptions, Func<UdpTransportClient> client,
        Func<RawIpTunnelStatistics> tunnelStatistics, Func<bool> isRunning)
    {
        ArgumentNullException.ThrowIfNull(transportOptions);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(tunnelStatistics);
        ArgumentNullException.ThrowIfNull(isRunning);
        _transportOptions = transportOptions;
        _client = () => client();
        _tunnelStatistics = tunnelStatistics;
        _isRunning = isRunning;
    }

    /// <summary>Builds the point-in-time snapshot served as JSON and Prometheus text.</summary>
    public TelemetrySnapshot Snapshot()
    {
        UdpTransportClient client = _client();
        IReadOnlyList<TransportPathStatistics> paths = client.PathStatistics;
        TransportCounters counters = client.Statistics;
        RawIpTunnelStatistics tunnel = _tunnelStatistics();
        bool secured = client.IsEstablished;
        lock (_gate)
        {
            double minRtt = double.PositiveInfinity;
            double lastRtt = 0;
            DateTime lastReport = DateTime.MinValue;
            double lossSum = 0;
            int lossCount = 0;
            foreach (TransportPathStatistics path in paths)
            {
                if (path.RttMilliseconds is double rtt && double.IsFinite(rtt) && rtt >= 0)
                {
                    UpdateMinRttLocked(path, rtt);
                    DateTime reportAt = path.LastReportAt ?? DateTime.MinValue;
                    if (reportAt >= lastReport)
                    {
                        lastReport = reportAt;
                        lastRtt = rtt;
                    }
                }
                if (path.Enabled && !path.Dead && path.HasLoss && path.Loss is double loss && double.IsFinite(loss))
                {
                    lossSum += Math.Clamp(loss, 0, 1);
                    lossCount++;
                }
            }
            foreach (double tracked in _minRttMilliseconds.Values)
                if (tracked < minRtt) minRtt = tracked;
            return new TelemetrySnapshot
            {
                MinRtt = Milliseconds(minRtt),
                LastRtt = Milliseconds(lastRtt),
                BottleneckBytesPerSecond = 0,
                Loss = lossCount == 0 ? 0 : lossSum / lossCount,
                Window = default,
                MaxWire = _transportOptions.MaxWireDatagram,
                Delivered = Delivered(counters),
                Recovered = ToUnsigned(counters.FecRecovered),
                BytesUp = ToUnsigned(tunnel.BytesUp),
                BytesDown = ToUnsigned(tunnel.BytesDown),
                Secured = secured,
            };
        }
    }

    /// <summary>This transport exposes no per-hop chain, so there are no hop-labelled series.</summary>
    public IReadOnlyList<HopStatus>? Hops() => null;

    /// <summary>Liveness is the tunnel host state; readiness additionally requires an established session.</summary>
    public HealthReport Health()
    {
        if (!_isRunning()) return HealthReport.Down("the raw-IP tunnel is not running");
        if (!_client().IsEstablished) return HealthReport.NotReady("the latest transport session is not yet established");
        return HealthReport.Healthy;
    }

    /// <summary>Takes one link-report sample from the current counters and per-path measurements.</summary>
    public ReportSample Sample(DateTimeOffset at)
    {
        UdpTransportClient client = _client();
        IReadOnlyList<TransportPathStatistics> paths = client.PathStatistics;
        TransportCounters counters = client.Statistics;
        lock (_gate)
        {
            double seconds = _sampled ? Math.Max((at - _previousSampleAt).TotalSeconds, 0) : 0;
            var samples = new List<PathSample>(paths.Count);
            foreach (TransportPathStatistics path in paths)
            {
                double? measured = path.RttMilliseconds is double rtt && double.IsFinite(rtt) && rtt >= 0 ? rtt : null;
                double minRtt = 0;
                if (measured is { } rttValue)
                {
                    UpdateMinRttLocked(path, rttValue);
                    minRtt = _minRttMilliseconds[path.Path];
                }
                long sent = Math.Max(0, path.SentBytes);
                double rate = 0;
                if (_sampled && seconds > 0 && _previousSentBytes.TryGetValue(path.Path, out long previous))
                    rate = Math.Max(0, sent - previous) / seconds;
                _previousSentBytes[path.Path] = sent;
                double loss = path.HasLoss && path.Loss is double value && double.IsFinite(value) ? Math.Clamp(value, 0, 1) : 0;
                samples.Add(new PathSample
                {
                    Id = path.Path,
                    Active = path.Enabled && !path.Dead,
                    CarriesIn = true,
                    MinRtt = Milliseconds(minRtt),
                    Srtt = Milliseconds(measured ?? 0),
                    RttVar = TimeSpan.Zero,
                    Queue = TimeSpan.Zero,
                    Rate = rate,
                    Pressed = false,
                    LossOut = loss,
                    OutKnown = path.HasLoss && path.Loss is not null,
                    LossIn = 0,
                    InKnown = false,
                    Came = ToUnsigned(path.ReceivedBytes),
                    Went = ToUnsigned(path.SentBytes),
                });
            }
            _previousSampleAt = at;
            _sampled = true;
            ulong delivered = Delivered(counters);
            return new ReportSample
            {
                At = at,
                Paths = samples,
                Silent = false,
                // The transport counts delivered and repaired frames but not what the peer sent, so
                // Sent mirrors Delivered; the post-repair loss line is not a measured quantity here.
                Sent = delivered,
                Delivered = delivered,
                Recovered = ToUnsigned(counters.FecRecovered),
                Window = default,
            };
        }
    }

    private void UpdateMinRttLocked(TransportPathStatistics path, double rttMilliseconds)
    {
        if (!_minRttMilliseconds.TryGetValue(path.Path, out double known) || rttMilliseconds < known)
            _minRttMilliseconds[path.Path] = rttMilliseconds;
    }

    private static ulong Delivered(TransportCounters counters) => ToUnsigned(counters.DataFramesReceived)
        + ToUnsigned(counters.FragsReassembled);

    private static ulong ToUnsigned(long value) => value > 0 ? (ulong)value : 0;

    private static TimeSpan Milliseconds(double value) =>
        value > 0 && double.IsFinite(value) ? TimeSpan.FromMilliseconds(value) : TimeSpan.Zero;
}

/// <summary>
/// Emits a path link report on a fixed interval while sampling once a second (twice per
/// interval for sub-second periods), then renders the final partial report when the run stops.
/// Each interval starts a fresh report card.
/// </summary>
internal static class TunScorecardRunner
{
    /// <summary>Sampling period used inside a report interval.</summary>
    public static TimeSpan Cadence(TimeSpan interval) => interval < TimeSpan.FromSeconds(1)
        ? TimeSpan.FromMilliseconds(Math.Max(25, interval.TotalMilliseconds / 2))
        : TimeSpan.FromSeconds(1);

    /// <summary>Runs the report loop until cancellation and always emits the final report.</summary>
    public static async Task RunAsync(Func<DateTimeOffset, ReportSample> observe, TimeSpan interval,
        TextWriter output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(observe);
        ArgumentNullException.ThrowIfNull(output);
        DateTimeOffset started = DateTimeOffset.UtcNow;
        var card = new ScoreCard(started);
        card.Observe(observe(started));
        DateTimeOffset lastEmitted = started;
        try
        {
            using var timer = new PeriodicTimer(Cadence(interval));
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                card.Observe(observe(now));
                if (now - lastEmitted >= interval)
                {
                    await WriteAsync(output, card.Render(now)).ConfigureAwait(false);
                    card = new ScoreCard(now);
                    lastEmitted = now;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            card.Observe(observe(now));
            await WriteAsync(output, card.Render(now)).ConfigureAwait(false);
        }
    }

    private static async Task WriteAsync(TextWriter output, string text)
    {
        await output.WriteAsync(text).ConfigureAwait(false);
        await output.FlushAsync().ConfigureAwait(false);
    }
}
