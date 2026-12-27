using System.Globalization;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class RetryPolicyTests
{
    [Fact]
    public void RetryAfter_ParsesDeltaSecondsAndHttpDate_RejectsInvalidValues()
    {
        DateTimeOffset now = new(2026, 12, 27, 12, 0, 0, TimeSpan.Zero);

        Assert.True(AcmeRetryPolicy.TryParseRetryAfter("7", now, out TimeSpan deltaSeconds));
        Assert.Equal(TimeSpan.FromSeconds(7), deltaSeconds);
        Assert.True(AcmeRetryPolicy.TryParseRetryAfter(" 0 ", now, out TimeSpan zero));
        Assert.Equal(TimeSpan.Zero, zero);

        string futureHttpDate = now.AddSeconds(90).ToString("R", CultureInfo.InvariantCulture);
        Assert.True(AcmeRetryPolicy.TryParseRetryAfter(futureHttpDate, now, out TimeSpan fromDate));
        Assert.Equal(TimeSpan.FromSeconds(90), fromDate);

        string pastHttpDate = now.AddSeconds(-30).ToString("R", CultureInfo.InvariantCulture);
        Assert.True(AcmeRetryPolicy.TryParseRetryAfter(pastHttpDate, now, out TimeSpan past));
        Assert.Equal(TimeSpan.Zero, past);

        Assert.False(AcmeRetryPolicy.TryParseRetryAfter(null, now, out _));
        Assert.False(AcmeRetryPolicy.TryParseRetryAfter("", now, out _));
        Assert.False(AcmeRetryPolicy.TryParseRetryAfter("-5", now, out _));
        Assert.False(AcmeRetryPolicy.TryParseRetryAfter("not a date", now, out _));
    }

    [Theory]
    [InlineData(1, 0.0, 800.0)]
    [InlineData(1, 0.5, 1000.0)]
    [InlineData(1, 1.0, 1200.0)]
    [InlineData(2, 0.0, 1600.0)]
    [InlineData(2, 0.5, 2000.0)]
    [InlineData(2, 1.0, 2400.0)]
    [InlineData(4, 0.0, 6400.0)]
    [InlineData(4, 0.5, 8000.0)]
    [InlineData(4, 1.0, 9600.0)]
    [InlineData(5, 0.0, 8000.0)]
    [InlineData(5, 0.5, 10000.0)]
    [InlineData(5, 1.0, 10000.0)]
    [InlineData(20, 1.0, 10000.0)]
    public void ComputeDelay_Exponential_UsesBoundedJitterAndNeverExceedsMaxDelay(int attempt, double jitterSample, double expectedMilliseconds)
    {
        AcmeRetryPolicy policy = new(new AcmeRetryOptions
        {
            BaseDelay = TimeSpan.FromSeconds(1),
            MaxDelay = TimeSpan.FromSeconds(10),
            JitterFraction = 0.2,
        });

        TimeSpan delay = policy.ComputeDelay(attempt, retryAfter: null, jitterSample);

        Assert.Equal(expectedMilliseconds, delay.TotalMilliseconds, precision: 3);
        Assert.True(delay <= TimeSpan.FromSeconds(10));
    }

    [Theory]
    [InlineData(0.0, 7000.0)]
    [InlineData(0.5, 7700.0)]
    [InlineData(1.0, 8400.0)]
    public void ComputeDelay_WithRetryAfter_AddsOnlyUpwardJitter(double jitterSample, double expectedMilliseconds)
    {
        AcmeRetryPolicy policy = new(new AcmeRetryOptions { JitterFraction = 0.2 });

        TimeSpan delay = policy.ComputeDelay(1, TimeSpan.FromSeconds(7), jitterSample);

        Assert.Equal(expectedMilliseconds, delay.TotalMilliseconds, precision: 3);
        Assert.True(delay >= TimeSpan.FromSeconds(7));
    }

    [Fact]
    public void ComputeDelay_WithRetryAfter_IsNotClampedByExponentialMaxDelay()
    {
        AcmeRetryPolicy policy = new(new AcmeRetryOptions { MaxDelay = TimeSpan.FromSeconds(10), JitterFraction = 0.0 });

        TimeSpan delay = policy.ComputeDelay(attempt: 5, TimeSpan.FromHours(1), jitterSample: 0.5);

        Assert.Equal(TimeSpan.FromHours(1), delay);
    }

    [Fact]
    public void ComputeDelay_OutOfRangeJitterIsClamped_AndAttemptMustBePositive()
    {
        AcmeRetryPolicy policy = new(new AcmeRetryOptions { BaseDelay = TimeSpan.FromSeconds(1), MaxDelay = TimeSpan.FromSeconds(10), JitterFraction = 0.2 });

        Assert.Equal(policy.ComputeDelay(1, null, 0.0), policy.ComputeDelay(1, null, -3.0));
        Assert.Equal(policy.ComputeDelay(1, null, 1.0), policy.ComputeDelay(1, null, 3.0));
        Assert.Throws<ArgumentOutOfRangeException>(() => policy.ComputeDelay(0, null, 0.5));
    }

    [Fact]
    public void ClampPollingDelay_BoundsNegativeAndExcessiveValues()
    {
        AcmeRetryPolicy policy = new();
        TimeSpan max = TimeSpan.FromSeconds(30);

        Assert.Equal(TimeSpan.Zero, policy.ClampPollingDelay(TimeSpan.FromSeconds(-1), max));
        Assert.Equal(max, policy.ClampPollingDelay(TimeSpan.FromMinutes(5), max));
        Assert.Equal(TimeSpan.FromSeconds(2), policy.ClampPollingDelay(TimeSpan.FromSeconds(2), max));
    }
}
