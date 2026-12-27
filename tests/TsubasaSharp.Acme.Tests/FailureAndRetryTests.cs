using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class FailureAndRetryTests
{
    [Fact]
    public async Task FinalizeFailure_ReturnsFailure_KeepsOldCertificate_AndDoesNotReinstall()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        TlsCertificateBundle original = await harness.IssueInitialAsync("example.com");
        int downloadsAfterInitialIssue = harness.Server.CertificateDownloads;

        harness.Server.FinalizeFailuresRemaining = 1;
        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Finalize, failure.Stage);
        Assert.Equal("serverInternal", failure.Code);
        Assert.True(failure.Retryable);
        Assert.Null(result.Certificate);
        Assert.Same(original, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);
        Assert.Equal(downloadsAfterInitialIssue, harness.Server.CertificateDownloads);
        Assert.Equal(2, harness.Server.FinalizeRequests);
        Assert.Equal(2, harness.Http01Solver.CleanupCalls); // challenge route cleaned up even on failure
        Assert.Null(harness.Stores.GetHttp01(harness.Http01Solver.Served[0].Path.Split('/').Last()));

        // The next attempt succeeds and replaces the old bundle only now.
        AcmeObtainResult retry = await harness.ObtainAsync("example.com");
        Assert.True(retry.Succeeded, retry.Failure?.Message);
        Assert.Equal(2, harness.Holder.Generation);
        Assert.Same(retry.Certificate, harness.Holder.Current);
        Assert.NotSame(original, harness.Holder.Current);
    }

    [Fact]
    public async Task BadNonce_IsRetriedWithFreshNonceWithoutExtraNonceFetch()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        harness.Server.BadNonceInjections = 1;

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}: {result.Failure.Message}");
        Assert.Equal(0, harness.Server.BadNonceInjections);
        Assert.Equal(1, harness.Server.AccountCreations);
        Assert.Equal(1, harness.Server.NonceHeadRequests);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(1, harness.Server.FinalizeRequests);
        Assert.True(harness.Logger.HasEvent("acme.nonce.retry"));
        Assert.Equal(2, harness.Server.RequestLog.Count(static entry => entry == "POST /acme/new-account"));
    }

    [Fact]
    public async Task RateLimitedNewOrder_HonoursRetryAfterWithAdditiveJitterAndRetries()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Http01]);
        harness.Options.JitterSample = 0.5; // JitterFraction defaults to 0.2 -> +10% on server-directed delays
        harness.Server.RateLimitNewOrderResponses = 1;
        harness.Server.RateLimitRetryAfterSeconds = 7;

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}: {result.Failure.Message}");
        Assert.Equal(2, harness.Server.NewOrderRequests);
        Assert.Equal([TimeSpan.FromSeconds(7.7)], harness.Waiter.Delays);
        Assert.True(harness.Logger.HasEvent("acme.request.backoff"));
        Assert.Equal(1, harness.Server.AccountCreations);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(0.5)]
    [InlineData(1.0)]
    public async Task ServiceUnavailableNewOrder_RetriesWithExponentialBackoffAndJitter(double jitterSample)
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01];
            options.JitterSample = jitterSample;
            options.Retry = new AcmeRetryOptions
            {
                BaseDelay = TimeSpan.FromSeconds(1),
                MaxDelay = TimeSpan.FromSeconds(10),
                JitterFraction = 0.2,
            };
        });
        harness.Server.ServiceUnavailableNewOrderResponses = 3;

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}: {result.Failure.Message}");
        Assert.Equal(4, harness.Server.NewOrderRequests);
        IReadOnlyList<TimeSpan> delays = harness.Waiter.Delays;
        Assert.Equal(3, delays.Count);
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            double expectedMilliseconds = 1000.0 * Math.Pow(2, attempt - 1) * (1.0 - 0.2 + 2.0 * 0.2 * jitterSample);
            Assert.Equal(expectedMilliseconds, delays[attempt - 1].TotalMilliseconds, precision: 3);
        }
    }

    [Fact]
    public async Task ServiceUnavailable_StopsAfterConfiguredRetries_AndReturnsRetryableFailure()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01];
            options.Retry = new AcmeRetryOptions { MaxRetryAfterRetries = 2 };
        });
        harness.Server.ServiceUnavailableNewOrderResponses = 5;

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Order, failure.Stage);
        Assert.Equal("serverInternal", failure.Code);
        Assert.True(failure.Retryable);
        Assert.Equal(3, harness.Server.NewOrderRequests); // one initial request plus two retries
        Assert.Equal(2, harness.Waiter.Delays.Count);
        Assert.Null(harness.Holder.Current);
        Assert.Equal(0, harness.Holder.Generation);
        Assert.Equal(1, harness.Server.AccountCreations);
    }

    [Fact]
    public async Task Polling_StopsAtMaxPolls_AndReportsRetryableTimeoutWithoutInstalling()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01];
            options.Polling = new AcmePollingOptions { MaxPolls = 2, DefaultInterval = TimeSpan.FromSeconds(2), MaxDelay = TimeSpan.FromSeconds(30) };
        });
        harness.Server.PendingValidationPolls = 10; // never becomes valid within the budget
        harness.Server.PendingRetryAfterSeconds = 1;

        AcmeObtainResult result = await harness.ObtainAsync("example.com");

        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Challenge, failure.Stage);
        Assert.Equal("poll_timeout", failure.Code);
        Assert.True(failure.Retryable);
        Assert.Equal([TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)], harness.Waiter.Delays);
        Assert.Null(harness.Holder.Current);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(1, harness.Server.NewOrderRequests);
        Assert.Equal(1, harness.Http01Solver.CleanupCalls);
    }
}
