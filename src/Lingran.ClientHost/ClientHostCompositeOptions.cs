namespace Lingran.ClientHost;

/// <summary>Safe structured observation of a composite primary/fallback exit transition.</summary>
public sealed record ClientHostCompositeEvent(
    DateTimeOffset Timestamp,
    string NodeId,
    string Kind,
    ClientCarrierKind? CarrierKind,
    string ReasonCode);

/// <summary>Point-in-time diagnostic snapshot; never contains credentials, endpoint secrets or raw exceptions.</summary>
public sealed record ClientHostCompositeSnapshot(
    string NodeId,
    ClientRuntimeState EffectiveState,
    ClientCarrierKind? ActiveCarrier,
    bool UsingPrimary,
    ClientRuntimeState? PrimaryState,
    ClientRuntimeState? FallbackState,
    long FailoverCount,
    long PrimaryProbeCount,
    long FallbackAttemptCount,
    string LastTransitionCode,
    DateTimeOffset? NextPrimaryProbeAt)
{
    /// <summary>Number of ordered fallback tiers in this composite (2 for the legacy primary/fallback wiring).</summary>
    public int TierCount { get; init; } = 2;

    /// <summary>Zero-based index of the active tier; -1 when no carrier is active. Tier 0 is the best (primary) tier.</summary>
    public int ActiveTier { get; init; } = -1;

    /// <summary>Per-tier carrier state in preference order (index 0 = primary, last index = final fallback).</summary>
    public IReadOnlyList<ClientRuntimeState?> TierStates { get; init; } = [];

    /// <summary>Per-tier maintenance attempt counters (probes/failover starts after initial startup) in preference order.</summary>
    public IReadOnlyList<long> TierAttemptCounts { get; init; } = [];

    /// <summary>True when an explicit quality-triggered fallback policy is attached to the composite.</summary>
    public bool QualityMonitoringEnabled { get; init; }

    /// <summary>Observable quality state: disabled, waiting_for_telemetry, steady, trial, or fail_closed.</summary>
    public string QualityState { get; init; } = "disabled";
    /// <summary>Smoothed carrier loss EWMA from the last measured active window on the current tier; null without telemetry.</summary>
    public double? QualityLossEwma { get; init; }
    /// <summary>Smoothed wire delivery rate in Mbps from the last measured active windows; null without telemetry.</summary>
    public double? QualityDeliveryMbps { get; init; }
    /// <summary>Smoothed application goodput in Mbps from the last measured active windows; null without telemetry.</summary>
    public double? QualityGoodputMbps { get; init; }
    /// <summary>Consecutive degraded active windows counted toward the failover threshold.</summary>
    public int QualityDegradedWindows { get; init; }
    /// <summary>Consecutive healthy active windows counted toward recovery of a trial tier.</summary>
    public int QualityHealthyWindows { get; init; }
    /// <summary>Number of tier demotions caused by sustained measured quality degradation.</summary>
    public long QualityFailoverCount { get; init; }
    /// <summary>Last quality-related transition code (for example primary_quality_degraded or primary_quality_recovered).</summary>
    public string? QualityLastReason { get; init; }
}

/// <summary>Bounded failover and recovery policy for <see cref="ClientHostCompositeExit"/>.</summary>
public sealed class ClientHostCompositeExitOptions
{
    /// <summary>How often the background supervisor observes carrier state and runs due probes.</summary>
    public TimeSpan MaintenanceInterval { get; init; } = TimeSpan.FromMilliseconds(100);
    /// <summary>Delay before the first primary recovery probe after failing over to the fallback.</summary>
    public TimeSpan InitialProbeDelay { get; init; } = TimeSpan.FromSeconds(1);
    /// <summary>Exponential multiplier applied after each failed primary recovery probe.</summary>
    public double ProbeBackoffMultiplier { get; init; } = 2.0;
    /// <summary>Upper bound for the primary probe delay and fallback restart delay.</summary>
    public TimeSpan MaxProbeDelay { get; init; } = TimeSpan.FromSeconds(60);
    /// <summary>Per-attempt bound for a background recovery probe or fallback restart.</summary>
    public TimeSpan AttemptTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Maximum number of attempts that may run concurrently; currently always one supervisor loop.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
    /// <summary>Optional observer; exceptions thrown by it are swallowed so observation never breaks data flow.</summary>
    public Action<ClientHostCompositeEvent>? Observer { get; init; }
    /// <summary>Carrier kind reported before first activation (the fallback is the final safety net).</summary>
    public ClientCarrierKind InitialCarrierKindHint { get; init; } = ClientCarrierKind.TlsTcp;
    /// <summary>
    /// Explicit opt-in quality-triggered fallback policy. Null disables quality monitoring entirely,
    /// preserving the legacy behavior in which tiers switch only when a carrier leaves Connected.
    /// </summary>
    public ClientHostQualityPolicy? Quality { get; init; }

    public void Validate()
    {
        if (MaintenanceInterval < TimeSpan.FromMilliseconds(5) || MaintenanceInterval > TimeSpan.FromSeconds(5))
            throw new ArgumentOutOfRangeException(nameof(MaintenanceInterval));
        if (InitialProbeDelay <= TimeSpan.Zero || InitialProbeDelay > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(InitialProbeDelay));
        if (double.IsNaN(ProbeBackoffMultiplier) || ProbeBackoffMultiplier < 1.0 || ProbeBackoffMultiplier > 10.0)
            throw new ArgumentOutOfRangeException(nameof(ProbeBackoffMultiplier));
        if (MaxProbeDelay < InitialProbeDelay || MaxProbeDelay > TimeSpan.FromHours(1))
            throw new ArgumentOutOfRangeException(nameof(MaxProbeDelay));
        if (AttemptTimeout <= TimeSpan.Zero || AttemptTimeout > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(AttemptTimeout));
        if (TimeProvider is null) throw new ArgumentNullException(nameof(TimeProvider));
        Quality?.Validate();
    }
}
