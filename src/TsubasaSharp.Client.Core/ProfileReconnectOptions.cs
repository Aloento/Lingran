using System.Text.Json.Serialization;

namespace TsubasaSharp.Client.Core;

/// <summary>
/// Optional client profile reconnect/roam policy. Omitted profile reconnect objects keep the
/// tun command's historical defaults: enabled with bounded exponential backoff and no attempt cap.
/// Values use milliseconds so the persisted profile is independent of runtime TimeSpans.
/// </summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record ProfileReconnectOptions
{
    public const int DefaultInitialDelayMs = 1000;
    public const int DefaultMaxDelayMs = 30000;
    public const int DefaultMaxAttempts = 0;
    public const int DefaultAttemptTimeoutMs = 30000;
    public const int DefaultHealthCheckIntervalMs = 2000;

    /// <summary>Whether raw-IP recovery and ordered relay failover are enabled.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>Delay before the first recovery attempt, in milliseconds.</summary>
    public int InitialDelayMs { get; init; } = DefaultInitialDelayMs;

    /// <summary>Upper bound for exponential backoff, in milliseconds.</summary>
    public int MaxDelayMs { get; init; } = DefaultMaxDelayMs;

    /// <summary>Maximum recovery attempts; zero means unlimited.</summary>
    public int MaxAttempts { get; init; } = DefaultMaxAttempts;

    /// <summary>Timeout for one reconnect attempt, in milliseconds.</summary>
    public int AttemptTimeoutMs { get; init; } = DefaultAttemptTimeoutMs;

    /// <summary>Liveness and relay-name change polling interval, in milliseconds.</summary>
    public int HealthCheckIntervalMs { get; init; } = DefaultHealthCheckIntervalMs;

    public void Validate()
    {
        if (InitialDelayMs < 1)
            throw new ClientProfileValidationException(nameof(InitialDelayMs), "initialDelayMs must be a positive integer number of milliseconds.");
        if (MaxDelayMs < InitialDelayMs)
            throw new ClientProfileValidationException(nameof(MaxDelayMs), "maxDelayMs must be at least initialDelayMs.");
        if (MaxAttempts < 0)
            throw new ClientProfileValidationException(nameof(MaxAttempts), "maxAttempts must be zero (unlimited) or positive.");
        if (AttemptTimeoutMs < 1)
            throw new ClientProfileValidationException(nameof(AttemptTimeoutMs), "attemptTimeoutMs must be a positive integer number of milliseconds.");
        if (HealthCheckIntervalMs < 1)
            throw new ClientProfileValidationException(nameof(HealthCheckIntervalMs), "healthCheckIntervalMs must be a positive integer number of milliseconds.");
    }
}
