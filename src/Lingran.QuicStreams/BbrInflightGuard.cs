using System.Diagnostics;
using Meziantou.Framework.MsQuic;

namespace Lingran.QuicStreams;

/// <summary>
/// Sender-side outstanding-byte guard for the MsQuic BBR implementation. MsQuic's BBRv1 keeps a
/// ProbeBW congestion window of twice the measured BDP and can release a burst up to a quarter of
/// that window after an idle or recovery period; on high-RTT paths with a shallow bottleneck queue
/// this repeatedly overflows the queue even though its delivery-rate estimate is correct. The guard
/// keeps application bytes queued in MsQuic within a configurable multiple of BBR's own bandwidth
/// estimate times the path's minimum RTT, so the outstanding window cannot exceed the estimated BDP
/// plus a bounded queue allowance. It changes no wire format and never changes the native
/// congestion-control algorithm. It only engages once the estimated BDP reaches
/// <see cref="QuicStreamProtocol.BbrInflightGuardActivationBdpBytes"/>; below that threshold the
/// target is the maximum and the fast path does not throttle. When native estimates are not yet
/// available it fails open by allowing the write without reservation.
/// </summary>
internal sealed class BbrInflightGuard
{
    private readonly Func<MsQuicNetworkStatistics> _getNetworkStatistics;
    private readonly Func<MsQuicConnectionStatistics> _getStatistics;
    private readonly object _gate = new();
    private readonly double _gain;
    private readonly long _minimumBytes;
    private readonly long _maximumBytes;
    private readonly long _activationBdpBytes;
    private readonly long _sampleIntervalTicks;
    private readonly long _minimumRttRefreshTicks;
    private long _reservedBytes;
    private long _committedSinceSample;
    private long _cachedPostedBytes;
    private long _cachedTargetBytes;
    private long _cachedMinRttTicks;
    private long _lastSampleTicks;
    private long _lastMinimumRttQueryTicks;
    private bool _hasSample;

    internal BbrInflightGuard(
        MsQuicConnection connection,
        double gain,
        long minimumBytes,
        long maximumBytes,
        long activationBdpBytes = QuicStreamProtocol.BbrInflightGuardActivationBdpBytes)
        : this(
            NetworkSampler(connection),
            StatisticsSampler(connection),
            gain,
            minimumBytes,
            maximumBytes,
            activationBdpBytes,
            TimeSpan.FromMilliseconds(10),
            TimeSpan.FromMilliseconds(100))
    {
    }

    /// <summary>Test seam: samples the same two native statistics through caller-provided delegates.</summary>
    internal BbrInflightGuard(
        Func<MsQuicNetworkStatistics> getNetworkStatistics,
        Func<MsQuicConnectionStatistics> getStatistics,
        double gain,
        long minimumBytes,
        long maximumBytes,
        long activationBdpBytes,
        TimeSpan sampleInterval,
        TimeSpan minimumRttRefresh)
    {
        ArgumentNullException.ThrowIfNull(getNetworkStatistics);
        ArgumentNullException.ThrowIfNull(getStatistics);
        if (!double.IsFinite(gain) || gain < QuicStreamProtocol.MinimumBbrInflightGain || gain > QuicStreamProtocol.MaximumBbrInflightGain)
            throw new ArgumentOutOfRangeException(nameof(gain));
        if (minimumBytes < 0 || maximumBytes < minimumBytes)
            throw new ArgumentOutOfRangeException(nameof(minimumBytes));
        if (activationBdpBytes < 0 || activationBdpBytes > maximumBytes)
            throw new ArgumentOutOfRangeException(nameof(activationBdpBytes));
        if (sampleInterval <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(sampleInterval));
        if (minimumRttRefresh <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(minimumRttRefresh));
        _getNetworkStatistics = getNetworkStatistics;
        _getStatistics = getStatistics;
        _gain = gain;
        _minimumBytes = minimumBytes;
        _maximumBytes = maximumBytes;
        _activationBdpBytes = activationBdpBytes;
        _sampleIntervalTicks = Math.Max(1, (long)(sampleInterval.TotalSeconds * Stopwatch.Frequency));
        _minimumRttRefreshTicks = Math.Max(1, (long)(minimumRttRefresh.TotalSeconds * Stopwatch.Frequency));
    }

    /// <summary>Computes the outstanding-byte target from BBR's delivery-rate and minimum-RTT estimates.</summary>
    internal static long ComputeTargetBytes(long bandwidthBytesPerSecond, TimeSpan minRtt, double gain, long minimumBytes, long maximumBytes)
    {
        if (bandwidthBytesPerSecond <= 0 || minRtt <= TimeSpan.Zero) return maximumBytes;
        double computed = bandwidthBytesPerSecond * minRtt.TotalSeconds * gain;
        if (!double.IsFinite(computed) || computed >= maximumBytes) return maximumBytes;
        return Math.Max(minimumBytes, (long)computed);
    }

    /// <summary>True when the estimated BDP is large enough that a BBRv1 startup or ProbeBW burst can exceed a typical bottleneck queue.</summary>
    internal static bool ShouldThrottle(long bandwidthBytesPerSecond, TimeSpan minRtt, long activationBdpBytes)
        => bandwidthBytesPerSecond > 0 && minRtt > TimeSpan.Zero
            && bandwidthBytesPerSecond * minRtt.TotalSeconds >= activationBdpBytes;

    /// <summary>Waits until the application may hand at least <paramref name="bytes"/> more bytes to the connection.</summary>
    internal async ValueTask<Lease> AcquireAsync(int bytes, CancellationToken cancellationToken)
    {
        if (bytes <= 0) return default;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate)
            {
                long now = Stopwatch.GetTimestamp();
                if (!_hasSample || now - _lastSampleTicks >= _sampleIntervalTicks)
                {
                    if (!TryRefresh(now)) return default;
                }

                long outstanding = _cachedPostedBytes + _committedSinceSample + _reservedBytes;
                // An application write larger than the target cannot be split here. Let it through
                // once (reserving it so subsequent writes wait) instead of waiting forever.
                if (bytes > _cachedTargetBytes || outstanding + bytes <= _cachedTargetBytes)
                {
                    _reservedBytes += bytes;
                    return new Lease(this, bytes);
                }
            }

            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
        }
    }

    private bool TryRefresh(long now)
    {
        MsQuicNetworkStatistics network;
        try
        {
            network = _getNetworkStatistics();
        }
        catch (Exception exception) when (exception is ObjectDisposedException or MsQuicException or InvalidOperationException)
        {
            // Closed connections and algorithms without a native estimate are not throttled.
            _hasSample = false;
            return false;
        }

        long bandwidth = network.BandwidthBytesPerSecond;
        long minRttTicks = _cachedMinRttTicks;
        if (minRttTicks <= 0 || now - _lastMinimumRttQueryTicks >= _minimumRttRefreshTicks)
        {
            _lastMinimumRttQueryTicks = now;
            try
            {
                minRttTicks = _getStatistics().MinRoundTripTime.Ticks;
                _cachedMinRttTicks = minRttTicks;
            }
            catch (Exception exception) when (exception is ObjectDisposedException or MsQuicException or InvalidOperationException)
            {
                minRttTicks = 0;
            }
        }

        TimeSpan minRtt = minRttTicks > 0 ? TimeSpan.FromTicks(minRttTicks) : network.SmoothedRoundTripTime;
        if (bandwidth <= 0 || minRtt <= TimeSpan.Zero)
        {
            _cachedTargetBytes = _maximumBytes;
            _cachedPostedBytes = Math.Max(0, network.PostedBytes);
            _committedSinceSample = 0;
            _hasSample = true;
            _lastSampleTicks = now;
            return true;
        }

        _cachedTargetBytes = ShouldThrottle(bandwidth, minRtt, _activationBdpBytes)
            ? ComputeTargetBytes(bandwidth, minRtt, _gain, _minimumBytes, _maximumBytes)
            : _maximumBytes;
        _cachedPostedBytes = Math.Max(0, network.PostedBytes);
        _committedSinceSample = 0;
        _hasSample = true;
        _lastSampleTicks = now;
        return true;
    }

    private void Release(long bytes, bool committed)
    {
        if (bytes <= 0) return;
        lock (_gate)
        {
            _reservedBytes -= bytes;
            if (_reservedBytes < 0) _reservedBytes = 0;
            if (committed) _committedSinceSample += bytes;
        }
    }

    private static Func<MsQuicNetworkStatistics> NetworkSampler(MsQuicConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return connection.GetNetworkStatistics;
    }

    private static Func<MsQuicConnectionStatistics> StatisticsSampler(MsQuicConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return connection.GetStatistics;
    }

    internal struct Lease : IDisposable
    {
        private readonly BbrInflightGuard? _owner;
        private readonly long _bytes;
        private bool _committed;

        internal Lease(BbrInflightGuard owner, long bytes, bool committed = false)
        {
            _owner = owner;
            _bytes = bytes;
            _committed = committed;
        }

        /// <summary>Records that the write copied the reserved bytes into the MsQuic send buffer; call after a successful write.</summary>
        internal void Commit() => _committed = true;

        public void Dispose() => _owner?.Release(_bytes, _committed);
    }
}
