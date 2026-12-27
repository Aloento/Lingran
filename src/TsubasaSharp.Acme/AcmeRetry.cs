using System.Globalization;

namespace TsubasaSharp.Acme;

public sealed record AcmeRetryOptions
{
    /// <summary>Retries after HTTP 429/503 or an ACME rateLimited problem. Set to 0 to disable.</summary>
    public int MaxRetryAfterRetries { get; init; } = 3;

    /// <summary>Base delay for exponential backoff when the CA does not send Retry-After.</summary>
    public TimeSpan BaseDelay { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Strict upper bound for exponential backoff including jitter (Retry-After delays are honoured separately).</summary>
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Fraction used for jitter. For exponential delays the result is in
    /// [exp * (1 - fraction), exp * (1 + fraction)]. For Retry-After it is additive:
    /// [retryAfter, retryAfter * (1 + fraction)], so a client never retries earlier than the CA asked.
    /// </summary>
    public double JitterFraction { get; init; } = 0.2;
}

public sealed record AcmePollingOptions
{
    public TimeSpan DefaultInterval { get; init; } = TimeSpan.FromSeconds(2);
    public TimeSpan MaxDelay { get; init; } = TimeSpan.FromSeconds(30);
    public int MaxPolls { get; init; } = 30;
}

/// <summary>Testable waiting seam. Production uses real delays; tests record delays without sleeping.</summary>
public interface IAcmeWaiter
{
    Task WaitAsync(TimeSpan delay, CancellationToken cancellationToken);
}

public sealed class SystemAcmeWaiter : IAcmeWaiter
{
    public static readonly SystemAcmeWaiter Instance = new();

    private SystemAcmeWaiter()
    {
    }

    public Task WaitAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        return delay <= TimeSpan.Zero ? Task.CompletedTask : Task.Delay(delay, cancellationToken);
    }
}

public sealed class AcmeRetryPolicy
{
    public AcmeRetryPolicy(AcmeRetryOptions? options = null)
    {
        _options = options ?? new AcmeRetryOptions();
        if (_options.MaxRetryAfterRetries < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxRetryAfterRetries must be non-negative.");
        }

        if (_options.BaseDelay < TimeSpan.Zero || _options.MaxDelay < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Delays must be non-negative.");
        }

        if (_options.JitterFraction is < 0 or > 1 || double.IsNaN(_options.JitterFraction))
        {
            throw new ArgumentOutOfRangeException(nameof(options), "JitterFraction must be in [0, 1].");
        }
    }

    private readonly AcmeRetryOptions _options;

    public AcmeRetryOptions Options => _options;

    /// <summary>
    /// Computes a retry delay for a 1-based attempt number. jitterSample must be in [0, 1]
    /// (for example Random.Shared.NextDouble()). Values outside the range are clamped.
    /// </summary>
    public TimeSpan ComputeDelay(int attempt, TimeSpan? retryAfter, double jitterSample)
    {
        if (attempt < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(attempt), "Attempt numbers start at 1.");
        }

        double jitter = double.IsFinite(jitterSample) ? Math.Clamp(jitterSample, 0.0, 1.0) : 0.0;
        double fraction = Math.Clamp(_options.JitterFraction, 0.0, 1.0);
        double milliseconds;
        if (retryAfter is { } serverDelay)
        {
            // Honour the CA's minimum delay and only add a de-synchronising upward jitter.
            double serverMs = Math.Max(0.0, serverDelay.TotalMilliseconds);
            milliseconds = serverMs + serverMs * fraction * jitter;
        }
        else
        {
            double exponent = Math.Min(attempt - 1, 30);
            double exponential = Math.Min(_options.MaxDelay.TotalMilliseconds, _options.BaseDelay.TotalMilliseconds * Math.Pow(2.0, exponent));
            milliseconds = exponential * (1.0 - fraction + 2.0 * fraction * jitter);
            milliseconds = Math.Min(milliseconds, _options.MaxDelay.TotalMilliseconds);
        }

        if (double.IsNaN(milliseconds) || milliseconds < 0.0)
        {
            milliseconds = 0.0;
        }

        return TimeSpan.FromMilliseconds(Math.Min(milliseconds, TimeSpan.MaxValue.TotalMilliseconds));
    }

    public TimeSpan ClampPollingDelay(TimeSpan delay, TimeSpan maxDelay)
    {
        if (delay < TimeSpan.Zero)
        {
            return TimeSpan.Zero;
        }

        return delay > maxDelay ? maxDelay : delay;
    }

    /// <summary>Parses Retry-After as delay-seconds or an HTTP-date relative to now (RFC 9110 section 10.2.3).</summary>
    public static bool TryParseRetryAfter(string? headerValue, DateTimeOffset now, out TimeSpan delay)
    {
        delay = default;
        if (string.IsNullOrWhiteSpace(headerValue))
        {
            return false;
        }

        string value = headerValue.Trim();
        if (long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds))
        {
            if (seconds < 0 || seconds > (long)TimeSpan.MaxValue.TotalSeconds)
            {
                return false;
            }

            delay = TimeSpan.FromSeconds(seconds);
            return true;
        }

        if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset when))
        {
            TimeSpan candidate = when - now;
            delay = candidate < TimeSpan.Zero ? TimeSpan.Zero : candidate;
            return true;
        }

        return false;
    }
}
