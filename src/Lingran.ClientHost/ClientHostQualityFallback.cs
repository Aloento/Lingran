using Lingran.Config;

namespace Lingran.ClientHost;

/// <summary>
/// Immutable snapshot of real, carrier-measured runtime quality telemetry for the active tier.
/// The values are measured by the carrier (for StreamCoreV1 they come from per-flow
/// <c>StreamCoreSessionStats</c>); ClientHost never fabricates or estimates a sample. <see cref="Available"/>
/// is false when the carrier has no fresh telemetry, in which case quality-based switching is skipped.
/// </summary>
public readonly record struct ClientHostCarrierQualitySample
{
    /// <summary>True when the values below are real, fresh runtime telemetry from the carrier.</summary>
    public bool Available { get; init; }

    /// <summary>Carrier-measured packet-loss EWMA in [0, 1].</summary>
    public double LossEwma { get; init; }

    /// <summary>Carrier-measured wire delivery rate in Mbps (receiver-reported delivered packets over its window); 0 means not reported.</summary>
    public double DeliveryRateMbps { get; init; }

    /// <summary>Cumulative application bytes delivered to the local application (inbound) across the carrier's active flows.</summary>
    public long DeliveredApplicationBytes { get; init; }

    /// <summary>Cumulative application bytes handed to the carrier (outbound) across the carrier's active flows.</summary>
    public long SentApplicationBytes { get; init; }

    /// <summary>Cumulative carrier datagrams sent (used only as an activity gate for idle windows).</summary>
    public long DatagramsSent { get; init; }

    /// <summary>Cumulative carrier datagrams received (used only as an activity gate for idle windows).</summary>
    public long DatagramsReceived { get; init; }
}

/// <summary>
/// Implemented by a direct carrier exit that exposes real runtime quality telemetry. ClientHost
/// consults it only for the currently active tier and only when an explicit quality policy is configured.
/// </summary>
public interface IClientHostQualityTelemetry
{
    /// <summary>Returns the current cumulative quality sample, or false when no fresh telemetry exists.</summary>
    bool TryGetQualitySample(out ClientHostCarrierQualitySample sample);
}

/// <summary>
/// Bounded, opt-in quality-triggered tier selection policy for <see cref="ClientHostCompositeExit"/>.
/// Null on <see cref="ClientHostCompositeExitOptions.Quality"/> keeps the legacy state-only switching.
/// A quality window is judged only when the carrier supplied fresh telemetry and the window saw activity;
/// idle windows and missing telemetry never trigger a switch. A window is quality-degraded when the
/// smoothed loss EWMA is at or above <see cref="LossThreshold"/> AND either the smoothed wire delivery
/// rate is at or below <see cref="MinDeliveryMbps"/> or the smoothed application goodput is at or below
/// <see cref="MinGoodputMbps"/>. A carrier that reports no delivery rate (0) is corroborated by goodput only, so
/// loss without a measured delivery/goodput shortfall never downgrades a healthy link. <see cref="DegradedWindowsToFailover"/> consecutive degraded active
/// windows demote the active tier and select the next healthy lower tier for new flows only.
/// Recovery of a demoted tier is a cooldown-gated trial: <see cref="InitialCooldown"/> is doubled
/// (bounded by <see cref="MaxCooldown"/>) each time a trial still degrades, and only
/// <see cref="HealthyWindowsToRecover"/> consecutive healthy active windows end the trial.
/// </summary>
public sealed class ClientHostQualityPolicy
{
    /// <summary>Duration of one measurement window; defaults to one second.</summary>
    public TimeSpan Window { get; init; } = TimeSpan.FromSeconds(1);
    /// <summary>Smoothed packet-loss EWMA at or above which the loss condition is met (default 0.10 = 10%).</summary>
    public double LossThreshold { get; init; } = 0.10;
    /// <summary>Smoothed application goodput (Mbps) at or below which the goodput condition is met (default 2.0).</summary>
    public double MinGoodputMbps { get; init; } = 2.0;
    /// <summary>Smoothed wire delivery rate (Mbps) at or below which the delivery condition is met (default 1.0); evaluated only while the carrier reports a positive rate.</summary>
    public double MinDeliveryMbps { get; init; } = 1.0;
    /// <summary>EWMA smoothing factor (0, 1] applied per measured active window (default 0.35).</summary>
    public double EwmaAlpha { get; init; } = 0.35;
    /// <summary>Consecutive degraded active windows required before demoting the active tier (default 3).</summary>
    public int DegradedWindowsToFailover { get; init; } = 3;
    /// <summary>Consecutive healthy active windows required to complete a recovery trial (default 3).</summary>
    public int HealthyWindowsToRecover { get; init; } = 3;
    /// <summary>Cooldown before the first recovery trial of a quality-demoted tier (default 30 s).</summary>
    public TimeSpan InitialCooldown { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Exponential multiplier applied to the cooldown after each failed trial (default 2.0).</summary>
    public double CooldownBackoffMultiplier { get; init; } = 2.0;
    /// <summary>Upper bound for the quality recovery cooldown (default 5 minutes).</summary>
    public TimeSpan MaxCooldown { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Maps an explicit config block to a validated policy; null keeps quality switching disabled.</summary>
    public static ClientHostQualityPolicy? FromConfig(ClientQualityFallbackConfig? config)
    {
        if (config is null) return null;
        var policy = new ClientHostQualityPolicy
        {
            Window = TimeSpan.FromMilliseconds(config.WindowMs),
            LossThreshold = config.LossThreshold,
            MinGoodputMbps = config.MinGoodputMbps,
            MinDeliveryMbps = config.MinDeliveryMbps,
            EwmaAlpha = config.EwmaAlpha,
            DegradedWindowsToFailover = config.DegradedWindows,
            HealthyWindowsToRecover = config.HealthyWindows,
            InitialCooldown = TimeSpan.FromSeconds(config.InitialCooldownSeconds),
            CooldownBackoffMultiplier = config.CooldownBackoffMultiplier,
            MaxCooldown = TimeSpan.FromSeconds(config.MaxCooldownSeconds),
        };
        policy.Validate();
        return policy;
    }

    public void Validate()
    {
        if (Window < TimeSpan.FromMilliseconds(50) || Window > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(Window));
        if (double.IsNaN(LossThreshold) || LossThreshold < 0 || LossThreshold > 1)
            throw new ArgumentOutOfRangeException(nameof(LossThreshold));
        if (double.IsNaN(MinGoodputMbps) || MinGoodputMbps < 0 || MinGoodputMbps > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MinGoodputMbps));
        if (double.IsNaN(MinDeliveryMbps) || MinDeliveryMbps < 0 || MinDeliveryMbps > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(MinDeliveryMbps));
        if (double.IsNaN(EwmaAlpha) || EwmaAlpha <= 0 || EwmaAlpha > 1)
            throw new ArgumentOutOfRangeException(nameof(EwmaAlpha));
        if (DegradedWindowsToFailover < 1 || DegradedWindowsToFailover > 1000)
            throw new ArgumentOutOfRangeException(nameof(DegradedWindowsToFailover));
        if (HealthyWindowsToRecover < 1 || HealthyWindowsToRecover > 1000)
            throw new ArgumentOutOfRangeException(nameof(HealthyWindowsToRecover));
        if (InitialCooldown <= TimeSpan.Zero || InitialCooldown > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(InitialCooldown));
        if (double.IsNaN(CooldownBackoffMultiplier) || CooldownBackoffMultiplier < 1.0 || CooldownBackoffMultiplier > 10.0)
            throw new ArgumentOutOfRangeException(nameof(CooldownBackoffMultiplier));
        if (MaxCooldown < InitialCooldown || MaxCooldown > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(MaxCooldown));
    }
}

internal enum ClientHostQualityVerdict { None, Degrade, Recover }

internal readonly record struct ClientHostQualityMetrics(double LossEwma, double DeliveryMbps, double GoodputMbps);

/// <summary>
/// Windowed EWMA evaluator for the opt-in quality policy. It is driven by the composite supervisor
/// under the composite lock; it performs no I/O, never fabricates telemetry and treats missing,
/// non-finite or resetting counters as no evidence rather than as a degraded link.
/// </summary>
internal sealed class ClientHostQualityMonitor
{
    private readonly ClientHostQualityPolicy _policy;
    private bool _hasBaseline;
    private ClientHostCarrierQualitySample _baseline;
    private DateTimeOffset _windowStart;
    private bool _hasMetrics;
    private double _lossEwma;
    private double _deliveryEwma;
    private double _goodputEwma;
    private bool _hasDeliveryTelemetry;
    private int _degradedConsecutive;
    private int _healthyConsecutive;

    public ClientHostQualityMonitor(ClientHostQualityPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        policy.Validate();
        _policy = policy;
    }

    public bool HasFreshTelemetry => _hasBaseline;
    public bool HasMetrics => _hasMetrics;
    public int ConsecutiveDegradedWindows => _degradedConsecutive;
    public int ConsecutiveHealthyWindows => _healthyConsecutive;
    public ClientHostQualityMetrics? Metrics => _hasMetrics ? new(_lossEwma, _deliveryEwma, _goodputEwma) : null;

    /// <summary>Forgets the in-flight window, metrics and consecutive counters (tier change or reset).</summary>
    public void Reset()
    {
        _hasBaseline = false;
        _baseline = default;
        _windowStart = default;
        _hasMetrics = false;
        _lossEwma = 0;
        _deliveryEwma = 0;
        _goodputEwma = 0;
        _hasDeliveryTelemetry = false;
        _degradedConsecutive = 0;
        _healthyConsecutive = 0;
    }

    /// <summary>Drops the in-flight window when the carrier has no fresh telemetry; absence is not evidence of degradation.</summary>
    public void OnTelemetryUnavailable()
    {
        _hasBaseline = false;
        _degradedConsecutive = 0;
        _healthyConsecutive = 0;
    }

    public ClientHostQualityVerdict OnSample(DateTimeOffset now, ClientHostCarrierQualitySample sample, bool trial = false)
    {
        if (!IsUsable(sample))
        {
            OnTelemetryUnavailable();
            return ClientHostQualityVerdict.None;
        }
        if (!_hasBaseline)
        {
            _baseline = sample;
            _windowStart = now;
            _hasBaseline = true;
            return ClientHostQualityVerdict.None;
        }
        if (now < _windowStart
            || sample.DeliveredApplicationBytes < _baseline.DeliveredApplicationBytes
            || sample.SentApplicationBytes < _baseline.SentApplicationBytes
            || sample.DatagramsSent < _baseline.DatagramsSent
            || sample.DatagramsReceived < _baseline.DatagramsReceived)
        {
            // Counters reset (for example because the active flow set changed) or the clock moved backwards:
            // restart the window without judging the carrier on a partial/unknown interval.
            _baseline = sample;
            _windowStart = now;
            return ClientHostQualityVerdict.None;
        }
        TimeSpan elapsed = now - _windowStart;
        if (elapsed < _policy.Window) return ClientHostQualityVerdict.None;
        double seconds = elapsed.TotalSeconds;
        long deliveredDelta = sample.DeliveredApplicationBytes - _baseline.DeliveredApplicationBytes;
        long sentDelta = sample.SentApplicationBytes - _baseline.SentApplicationBytes;
        long datagramDelta = (sample.DatagramsReceived - _baseline.DatagramsReceived)
            + (sample.DatagramsSent - _baseline.DatagramsSent);
        _baseline = sample;
        _windowStart = now;
        if (deliveredDelta == 0 && sentDelta == 0 && datagramDelta == 0)
        {
            // An idle carrier carries no quality evidence; idle windows never count toward failover or recovery.
            _degradedConsecutive = 0;
            return ClientHostQualityVerdict.None;
        }
        double goodputMbps = deliveredDelta * 8.0 / seconds / 1_000_000.0;
        double deliveryMbps = sample.DeliveryRateMbps;
        bool hasDelivery = double.IsFinite(deliveryMbps) && deliveryMbps > 0;
        double loss = Math.Clamp(sample.LossEwma, 0.0, 1.0);
        if (!_hasMetrics)
        {
            _lossEwma = loss;
            _goodputEwma = goodputMbps;
            if (hasDelivery) { _deliveryEwma = deliveryMbps; _hasDeliveryTelemetry = true; }
            _hasMetrics = true;
        }
        else
        {
            double alpha = _policy.EwmaAlpha;
            _lossEwma = (alpha * loss) + ((1.0 - alpha) * _lossEwma);
            _goodputEwma = (alpha * goodputMbps) + ((1.0 - alpha) * _goodputEwma);
            if (hasDelivery)
            {
                _deliveryEwma = _hasDeliveryTelemetry
                    ? (alpha * deliveryMbps) + ((1.0 - alpha) * _deliveryEwma)
                    : deliveryMbps;
                _hasDeliveryTelemetry = true;
            }
        }
        bool deliveryLow = _hasDeliveryTelemetry && _deliveryEwma <= _policy.MinDeliveryMbps;
        bool degraded = _lossEwma >= _policy.LossThreshold
            && (deliveryLow || _goodputEwma <= _policy.MinGoodputMbps);
        if (degraded)
        {
            _degradedConsecutive++;
            _healthyConsecutive = 0;
            if (_degradedConsecutive >= _policy.DegradedWindowsToFailover)
                return ClientHostQualityVerdict.Degrade;
        }
        else
        {
            _degradedConsecutive = 0;
            _healthyConsecutive++;
            if (trial && _healthyConsecutive >= _policy.HealthyWindowsToRecover)
                return ClientHostQualityVerdict.Recover;
        }
        return ClientHostQualityVerdict.None;
    }

    private static bool IsUsable(ClientHostCarrierQualitySample sample) =>
        sample.Available
        && double.IsFinite(sample.LossEwma) && sample.LossEwma is >= 0 and <= 1
        && double.IsFinite(sample.DeliveryRateMbps) && sample.DeliveryRateMbps >= 0
        && sample.DeliveredApplicationBytes >= 0
        && sample.SentApplicationBytes >= 0
        && sample.DatagramsSent >= 0
        && sample.DatagramsReceived >= 0;
}
