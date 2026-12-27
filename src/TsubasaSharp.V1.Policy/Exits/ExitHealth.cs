using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

/// <summary>Externally supplied health classification. Unknown is the default and is never treated as healthy.</summary>
public enum ExitHealth
{
    Unknown = 0,
    Healthy = 1,
    Degraded = 2,
    Unhealthy = 3,
}

/// <summary>One external measurement sample. No real probes are performed by this library.</summary>
public sealed record ExitObservation
{
    public ExitObservation(
        string exitNodeId,
        ExitHealth health = ExitHealth.Unknown,
        TimeSpan? latency = null,
        double? successRate = null,
        DateTimeOffset? observedAt = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(exitNodeId);
        if (!Enum.IsDefined(health))
        {
            throw new ArgumentOutOfRangeException(nameof(health));
        }

        if (latency is { } value && value < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(latency), "Latency must be non-negative.");
        }

        if (successRate is { } rate && (!double.IsFinite(rate) || rate is < 0 or > 1))
        {
            throw new ArgumentOutOfRangeException(nameof(successRate), "Success rate must be finite and between 0 and 1.");
        }

        ExitNodeId = exitNodeId;
        Health = health;
        Latency = latency;
        SuccessRate = successRate;
        ObservedAt = observedAt;
    }

    public string ExitNodeId { get; }
    public ExitHealth Health { get; init; }
    public TimeSpan? Latency { get; init; }
    public double? SuccessRate { get; init; }

    /// <summary>Caller-supplied sample time. Missing means freshness cannot be established.</summary>
    public DateTimeOffset? ObservedAt { get; init; }
}

/// <summary>Immutable, externally produced health and measurement view. Missing nodes are Unknown with no measurements.</summary>
public sealed class ExitHealthSnapshot
{
    public static ExitHealthSnapshot Empty { get; } = new([]);

    private readonly ImmutableDictionary<string, ExitObservation> _observations;

    public ExitHealthSnapshot(IEnumerable<ExitObservation> observations)
    {
        ArgumentNullException.ThrowIfNull(observations);
        ImmutableDictionary<string, ExitObservation>.Builder builder = ImmutableDictionary.CreateBuilder<string, ExitObservation>(StringComparer.Ordinal);
        foreach (ExitObservation observation in observations)
        {
            ArgumentNullException.ThrowIfNull(observation);
            if (!builder.TryAdd(observation.ExitNodeId, observation))
            {
                throw new ArgumentException($"Duplicate exit observation for '{observation.ExitNodeId}'.", nameof(observations));
            }
        }

        _observations = builder.ToImmutable();
        Observations = [.. _observations.Values.OrderBy(o => o.ExitNodeId, StringComparer.Ordinal)];
    }

    public ImmutableArray<ExitObservation> Observations { get; }

    public bool TryGetObservation(string exitNodeId, out ExitObservation observation)
    {
        ArgumentNullException.ThrowIfNull(exitNodeId);
        return _observations.TryGetValue(exitNodeId, out observation!);
    }

    /// <summary>Returns the observation for a node or an explicit all-unknown placeholder.</summary>
    public ExitObservation GetOrUnknown(string exitNodeId) =>
        _observations.TryGetValue(exitNodeId, out ExitObservation? observation)
            ? observation
            : new ExitObservation(exitNodeId);

    public static ExitHealthSnapshot From(params ExitObservation[] observations) => new(observations);
}
