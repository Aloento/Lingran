using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class RenewalTests
{
    [Fact]
    public void RenewalSchedule_StartsInTheFinalThird_AndFlagsExpiry()
    {
        DateTimeOffset start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        DateTimeOffset end = start.AddDays(90);

        Assert.Equal(start.AddDays(60), RenewalSchedule.GetRenewalStart(start, end));
        Assert.Equal(start.AddDays(45), RenewalSchedule.GetRenewalStart(start, end, 0.5));

        RenewalPlan before = RenewalSchedule.Evaluate(start, end, start.AddDays(59));
        Assert.False(before.IsDue);
        Assert.False(before.IsExpired);
        Assert.Equal("not_due", before.Reason);

        RenewalPlan atWindow = RenewalSchedule.Evaluate(start, end, start.AddDays(60));
        Assert.True(atWindow.IsDue);
        Assert.False(atWindow.IsExpired);
        Assert.Equal("renewal_window", atWindow.Reason);

        RenewalPlan expired = RenewalSchedule.Evaluate(start, end, end.AddSeconds(1));
        Assert.True(expired.IsDue);
        Assert.True(expired.IsExpired);
        Assert.Equal("expired", expired.Reason);

        Assert.Throws<ArgumentOutOfRangeException>(() => RenewalSchedule.GetRenewalStart(start, end, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => RenewalSchedule.GetRenewalStart(start, end, 1.1));
        Assert.Throws<ArgumentException>(() => RenewalSchedule.GetRenewalStart(end, start, 0.5));
    }

    [Fact]
    public async Task RenewalRunner_NotDue_DoesNotContactCa_ThenRenewsWhenWindowOpens()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        TlsCertificateBundle initial = await harness.IssueInitialAsync("example.com");
        AcmeRenewalRunner runner = new(
            harness.Manager,
            () => harness.Holder.Current,
            ["example.com"],
            [AcmeChallengeType.Http01],
            timeProvider: harness.Clock,
            logger: harness.Logger,
            jitterSource: () => 0.5);

        AcmeRenewalOutcome first = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.NotDue, first.Action);
        Assert.Equal(RenewalSchedule.GetRenewalStart(initial.NotBefore, initial.NotAfter), first.NextAttemptAt);
        Assert.Equal(1, harness.Server.NewOrderRequests);
        Assert.Equal(1, harness.Holder.Generation);

        harness.Clock.Set(first.NextAttemptAt!.Value);
        AcmeRenewalOutcome second = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.Installed, second.Action);
        Assert.Equal(0, runner.ConsecutiveFailures);
        Assert.Equal(2, harness.Holder.Generation);
        Assert.Equal(2, harness.Server.NewOrderRequests);
        TlsCertificateBundle renewed = Assert.IsType<TlsCertificateBundle>(harness.Holder.Current);
        Assert.NotSame(initial, renewed);
        Assert.Equal(RenewalSchedule.GetRenewalStart(renewed.NotBefore, renewed.NotAfter), second.NextAttemptAt);
    }

    [Fact]
    public async Task RenewalRunner_StartsImmediatelyWhenNoCertificateIsInstalled()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        AcmeRenewalRunner runner = new(
            harness.Manager,
            () => harness.Holder.Current,
            ["example.com"],
            [AcmeChallengeType.Http01],
            timeProvider: harness.Clock,
            logger: harness.Logger,
            jitterSource: () => 0.5);

        AcmeRenewalOutcome outcome = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.Installed, outcome.Action);
        Assert.NotNull(harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);
        Assert.NotNull(outcome.NextAttemptAt);
    }

    [Fact]
    public async Task RenewalRunner_Failure_RetainsOldCertificate_AndBacksOffExponentiallyWithJitter()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        TlsCertificateBundle initial = await harness.IssueInitialAsync("example.com");
        AcmeRetryOptions retry = new()
        {
            BaseDelay = TimeSpan.FromSeconds(30),
            MaxDelay = TimeSpan.FromMinutes(10),
            JitterFraction = 0.2,
        };
        AcmeRenewalRunner runner = new(
            harness.Manager,
            () => harness.Holder.Current,
            ["example.com"],
            [AcmeChallengeType.Http01],
            retry,
            harness.Clock,
            harness.Logger,
            () => 0.5);
        harness.Clock.Set(RenewalSchedule.GetRenewalStart(initial.NotBefore, initial.NotAfter));
        DateTimeOffset now = harness.Clock.Now;
        harness.Server.FinalizeFailuresRemaining = 2;

        AcmeRenewalOutcome fail1 = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.FailedRetained, fail1.Action);
        Assert.Equal(TimeSpan.FromSeconds(30), fail1.RetryDelay);
        Assert.Equal(now.AddSeconds(30), fail1.NextAttemptAt);
        Assert.Equal(1, runner.ConsecutiveFailures);
        Assert.Equal(AcmeOperationStage.Finalize, fail1.ObtainResult!.Failure!.Stage);
        Assert.Same(initial, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);

        AcmeRenewalOutcome fail2 = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.FailedRetained, fail2.Action);
        Assert.Equal(TimeSpan.FromSeconds(60), fail2.RetryDelay);
        Assert.Equal(now.AddSeconds(60), fail2.NextAttemptAt);
        Assert.Equal(2, runner.ConsecutiveFailures);
        Assert.Same(initial, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);

        AcmeRenewalOutcome ok = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.Installed, ok.Action);
        Assert.Equal(0, runner.ConsecutiveFailures);
        Assert.Equal(2, harness.Holder.Generation);
        Assert.Equal(4, harness.Server.NewOrderRequests); // initial issue + three renewal attempts
        Assert.NotSame(initial, harness.Holder.Current);
    }

    [Fact]
    public async Task RenewalRunner_NonRetryableFailure_DoesNotScheduleARetry()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        AcmeRenewalRunner runner = new(
            harness.Manager,
            () => harness.Holder.Current,
            ["*.example.com"],
            [AcmeChallengeType.Http01],
            timeProvider: harness.Clock,
            logger: harness.Logger,
            jitterSource: () => 0.5);

        AcmeRenewalOutcome outcome = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.FailedNonRetryable, outcome.Action);
        Assert.Null(outcome.NextAttemptAt);
        Assert.Null(outcome.RetryDelay);
        Assert.Equal("wildcard_requires_dns01", outcome.ObtainResult!.Failure!.Code);
        Assert.Equal(0, runner.ConsecutiveFailures);
        Assert.Equal(0, harness.Server.RequestsTotal);
        Assert.Null(harness.Holder.Current);
    }

    [Fact]
    public async Task RenewalRunner_HonoursCaRetryAfter_WhenClientLevelRetryIsDisabled()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01];
            options.Retry = new AcmeRetryOptions { MaxRetryAfterRetries = 0 };
        });
        TlsCertificateBundle initial = await harness.IssueInitialAsync("example.com");
        AcmeRenewalRunner runner = new(
            harness.Manager,
            () => harness.Holder.Current,
            ["example.com"],
            [AcmeChallengeType.Http01],
            new AcmeRetryOptions { BaseDelay = TimeSpan.FromSeconds(30), JitterFraction = 0.2 },
            harness.Clock,
            harness.Logger,
            () => 0.5);
        harness.Clock.Set(RenewalSchedule.GetRenewalStart(initial.NotBefore, initial.NotAfter));
        DateTimeOffset now = harness.Clock.Now;
        harness.Server.RateLimitNewOrderResponses = 1;
        harness.Server.RateLimitRetryAfterSeconds = 12;

        AcmeRenewalOutcome failed = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.FailedRetained, failed.Action);
        Assert.Equal(TimeSpan.FromSeconds(13.2), failed.RetryDelay); // 12s Retry-After + 10% additive jitter
        Assert.Equal(now + failed.RetryDelay!.Value, failed.NextAttemptAt);
        Assert.Equal(AcmeOperationStage.Order, failed.ObtainResult!.Failure!.Stage);
        Assert.Equal("rateLimited", failed.ObtainResult.Failure.Code);
        Assert.Equal(TimeSpan.FromSeconds(12), failed.ObtainResult.Failure.RetryAfter);
        Assert.True(failed.ObtainResult.Failure.Retryable);
        Assert.Same(initial, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);

        harness.Clock.Set(failed.NextAttemptAt!.Value);
        AcmeRenewalOutcome ok = await runner.RunOnceAsync();

        Assert.Equal(AcmeRenewalAction.Installed, ok.Action);
        Assert.Equal(2, harness.Holder.Generation);
    }
}
