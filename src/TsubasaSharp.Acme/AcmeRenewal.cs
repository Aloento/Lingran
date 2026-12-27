namespace TsubasaSharp.Acme;

/// <summary>Renewal timing plan derived purely from certificate validity and the current clock.</summary>
public sealed record RenewalPlan
{
    public bool IsDue { get; init; }
    public bool IsExpired { get; init; }
    public DateTimeOffset RenewAt { get; init; }
    public TimeSpan Remaining { get; init; }
    public string Reason { get; init; } = string.Empty;
}

public static class RenewalSchedule
{
    public const double DefaultRenewBeforeFraction = 1.0 / 3.0;

    /// <summary>
    /// Start renewing when the remaining validity reaches renewBeforeFraction of the certificate's
    /// total lifetime (default: the final third). For a 90-day certificate this is day 60.
    /// </summary>
    public static DateTimeOffset GetRenewalStart(DateTimeOffset notBefore, DateTimeOffset notAfter, double renewBeforeFraction = DefaultRenewBeforeFraction)
    {
        ValidateFraction(renewBeforeFraction);
        if (notAfter <= notBefore)
        {
            throw new ArgumentException("notAfter must be later than notBefore.", nameof(notAfter));
        }

        TimeSpan lifetime = notAfter - notBefore;
        return notAfter - lifetime * renewBeforeFraction;
    }

    public static RenewalPlan Evaluate(DateTimeOffset notBefore, DateTimeOffset notAfter, DateTimeOffset now, double renewBeforeFraction = DefaultRenewBeforeFraction)
    {
        DateTimeOffset renewAt = GetRenewalStart(notBefore, notAfter, renewBeforeFraction);
        bool expired = now >= notAfter;
        bool due = now >= renewAt;
        return new RenewalPlan
        {
            IsDue = due,
            IsExpired = expired,
            RenewAt = renewAt,
            Remaining = notAfter - now,
            Reason = expired ? "expired" : due ? "renewal_window" : "not_due",
        };
    }

    private static void ValidateFraction(double fraction)
    {
        if (fraction is <= 0 or > 1 || double.IsNaN(fraction))
        {
            throw new ArgumentOutOfRangeException(nameof(fraction), "renewBeforeFraction must be in (0, 1].");
        }
    }
}

public enum AcmeRenewalAction
{
    NotDue,
    Installed,
    FailedRetained,
    FailedNonRetryable,
    AlreadyRunning,
}

public sealed record AcmeRenewalOutcome
{
    public AcmeRenewalAction Action { get; init; }
    public bool Succeeded => Action == AcmeRenewalAction.Installed;
    public DateTimeOffset? NextAttemptAt { get; init; }
    public TimeSpan? RetryDelay { get; init; }
    public AcmeObtainResult? ObtainResult { get; init; }
    public string? Message { get; init; }
}

/// <summary>
/// Renewal scheduler abstraction. A host timer calls RunOnceAsync when due (or at NextAttemptAt).
/// On failure the old certificate stays installed and the next attempt uses CA Retry-After when
/// present, otherwise exponential backoff with jitter. On success the counter resets and the next
/// attempt is the new certificate's final-third renewal start.
/// </summary>
public sealed class AcmeRenewalRunner
{
    private readonly AcmeCertificateManager _manager;
    private readonly Func<TlsCertificateBundle?> _currentCertificate;
    private readonly IReadOnlyList<string> _domains;
    private readonly IReadOnlyList<AcmeChallengeType> _allowedChallengeTypes;
    private readonly AcmeRetryPolicy _retryPolicy;
    private readonly TimeProvider _timeProvider;
    private readonly IAcmeLogger _logger;
    private readonly Func<double> _jitterSource;
    private readonly double _renewBeforeFraction;
    private readonly SemaphoreSlim _runGate = new(1, 1);
    private int _consecutiveFailures;

    public AcmeRenewalRunner(
        AcmeCertificateManager manager,
        Func<TlsCertificateBundle?> currentCertificate,
        IReadOnlyList<string> domains,
        IReadOnlyList<AcmeChallengeType> allowedChallengeTypes,
        AcmeRetryOptions? retryOptions = null,
        TimeProvider? timeProvider = null,
        IAcmeLogger? logger = null,
        Func<double>? jitterSource = null,
        double renewBeforeFraction = RenewalSchedule.DefaultRenewBeforeFraction)
    {
        ArgumentNullException.ThrowIfNull(manager);
        ArgumentNullException.ThrowIfNull(currentCertificate);
        ArgumentNullException.ThrowIfNull(domains);
        ArgumentNullException.ThrowIfNull(allowedChallengeTypes);
        _manager = manager;
        _currentCertificate = currentCertificate;
        _domains = domains;
        _allowedChallengeTypes = allowedChallengeTypes;
        _retryPolicy = new AcmeRetryPolicy(retryOptions);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullAcmeLogger.Instance;
        _jitterSource = jitterSource ?? Random.Shared.NextDouble;
        _renewBeforeFraction = renewBeforeFraction;
        _ = RenewalSchedule.GetRenewalStart(DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddDays(1), renewBeforeFraction);
    }

    public int ConsecutiveFailures => Volatile.Read(ref _consecutiveFailures);

    public async Task<AcmeRenewalOutcome> RunOnceAsync(CancellationToken cancellationToken = default)
    {
        if (!await _runGate.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            return new AcmeRenewalOutcome { Action = AcmeRenewalAction.AlreadyRunning, Message = "A renewal attempt is already running." };
        }

        try
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            TlsCertificateBundle? current = _currentCertificate();
            if (current is not null)
            {
                RenewalPlan plan = RenewalSchedule.Evaluate(current.NotBefore, current.NotAfter, now, _renewBeforeFraction);
                if (!plan.IsDue)
                {
                    return new AcmeRenewalOutcome
                    {
                        Action = AcmeRenewalAction.NotDue,
                        NextAttemptAt = plan.RenewAt,
                        Message = $"Certificate is valid until {current.NotAfter:O}; renewal starts at {plan.RenewAt:O}.",
                    };
                }
            }

            AcmeObtainResult result = await _manager.ObtainAsync(_domains, _allowedChallengeTypes, cancellationToken).ConfigureAwait(false);
            if (result.Succeeded && result.Certificate is not null)
            {
                Volatile.Write(ref _consecutiveFailures, 0);
                DateTimeOffset next = RenewalSchedule.GetRenewalStart(result.Certificate.NotBefore, result.Certificate.NotAfter, _renewBeforeFraction);
                _logger.Information("acme.renewal.scheduled", $"Certificate renewed; next renewal window opens at {next:O}.");
                return new AcmeRenewalOutcome
                {
                    Action = AcmeRenewalAction.Installed,
                    NextAttemptAt = next,
                    ObtainResult = result,
                };
            }

            if (result.Failure is { Retryable: false } permanent)
            {
                _logger.Error("acme.renewal.failed_nonretryable", $"Renewal failed permanently ({permanent.Stage}: {permanent.Code}): {permanent.Message}");
                return new AcmeRenewalOutcome
                {
                    Action = AcmeRenewalAction.FailedNonRetryable,
                    ObtainResult = result,
                    Message = permanent.Message,
                };
            }

            int attempt = Interlocked.Increment(ref _consecutiveFailures);
            double jitterSample = _jitterSource();
            TimeSpan delay = _retryPolicy.ComputeDelay(attempt, result.Failure?.RetryAfter, jitterSample);
            DateTimeOffset nextAttempt = now + delay;
            _logger.Warning(
                "acme.renewal.failed_retained",
                $"Renewal attempt {attempt} failed ({result.Failure?.Stage}: {result.Failure?.Code}); keeping the existing certificate, next attempt at {nextAttempt:O} (in {delay.TotalSeconds:0.###}s).");
            return new AcmeRenewalOutcome
            {
                Action = AcmeRenewalAction.FailedRetained,
                NextAttemptAt = nextAttempt,
                RetryDelay = delay,
                ObtainResult = result,
                Message = result.Failure?.Message,
            };
        }
        finally
        {
            _runGate.Release();
        }
    }
}
