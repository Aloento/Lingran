using System.Net;
using Microsoft.AspNetCore.Http;
using TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

namespace TsubasaSharp.V1.RuleSets.Update.Tests;

public sealed class PolicyAndScheduleTests
{
    private sealed class FixedRandom(double value) : Random
    {
        public override double NextDouble() => value;
    }

    private static RuleSetUpdateOptions ValidOptions() => TestOptions.Fast(new Uri("https://example.test/manifest.json"));

    [Fact]
    public void RetryBackoff_IsExponentialCappedAndJitteredDownward()
    {
        var policy = new RuleSetUpdateRetryPolicy
        {
            MaxAttempts = 3,
            BaseDelay = TimeSpan.FromSeconds(2),
            MaxDelay = TimeSpan.FromSeconds(10),
            JitterFraction = 0.25,
        };
        policy.Validate();
        var half = new FixedRandom(0.5);
        Assert.Equal(TimeSpan.FromSeconds(1.75), policy.ComputeBackoffDelay(0, half));
        Assert.Equal(TimeSpan.FromSeconds(3.5), policy.ComputeBackoffDelay(1, half));
        Assert.Equal(TimeSpan.FromSeconds(7), policy.ComputeBackoffDelay(2, half));
        Assert.Equal(TimeSpan.FromSeconds(8.75), policy.ComputeBackoffDelay(3, half));
        Assert.Equal(TimeSpan.FromSeconds(8.75), policy.ComputeBackoffDelay(30, half));

        var zero = new FixedRandom(0);
        Assert.Equal(TimeSpan.FromSeconds(2), policy.ComputeBackoffDelay(0, zero));
        Assert.Equal(TimeSpan.FromSeconds(10), policy.ComputeBackoffDelay(3, zero));
        Assert.Equal(TimeSpan.FromSeconds(10), policy.ComputeBackoffDelay(100, zero));

        TimeSpan jittered = policy.ComputeBackoffDelay(1, new FixedRandom(0.999));
        Assert.True(jittered < TimeSpan.FromSeconds(4));
        Assert.True(jittered >= TimeSpan.FromSeconds(3));
        Assert.Throws<ArgumentOutOfRangeException>(() => policy.ComputeBackoffDelay(-1, half));
    }

    [Fact]
    public void RetryPolicyValidation_RejectsOutOfRangeSettings()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { MaxAttempts = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { MaxAttempts = 11 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { BaseDelay = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { BaseDelay = TimeSpan.FromMinutes(5) + TimeSpan.FromTicks(1) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { MaxDelay = TimeSpan.FromTicks(1) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { MaxDelay = TimeSpan.FromHours(1) + TimeSpan.FromTicks(1) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { JitterFraction = double.NaN }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { JitterFraction = -0.01 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateRetryPolicy { JitterFraction = 0.91 }.Validate());
        new RuleSetUpdateRetryPolicy
        {
            MaxAttempts = 10,
            BaseDelay = TimeSpan.FromMinutes(5),
            MaxDelay = TimeSpan.FromHours(1),
            JitterFraction = 0.9,
        }.Validate();
    }

    [Fact]
    public void ScheduleBackoff_DoublesToCapAndJittersDownward()
    {
        var policy = new RuleSetUpdateSchedulePolicy
        {
            CheckInterval = TimeSpan.FromHours(9),
            FailureBackoffBase = TimeSpan.FromSeconds(10),
            FailureBackoffMaximum = TimeSpan.FromSeconds(60),
            JitterFraction = 0.2,
        };
        policy.Validate();
        var half = new FixedRandom(0.5);
        Assert.Equal(TimeSpan.FromTicks(291_600_000_000), policy.ComputeDelay(0, half)); // 8.1 hours
        Assert.Equal(TimeSpan.FromTicks(90_000_000), policy.ComputeDelay(1, half)); // 9 seconds
        Assert.Equal(TimeSpan.FromTicks(180_000_000), policy.ComputeDelay(2, half)); // 18 seconds
        Assert.Equal(TimeSpan.FromTicks(360_000_000), policy.ComputeDelay(3, half)); // 36 seconds
        Assert.Equal(TimeSpan.FromTicks(540_000_000), policy.ComputeDelay(4, half)); // capped 60s, jittered to 54s
        Assert.Equal(TimeSpan.FromTicks(540_000_000), policy.ComputeDelay(100, half));

        var zero = new FixedRandom(0);
        Assert.Equal(TimeSpan.FromSeconds(10), policy.ComputeDelay(1, zero));
        Assert.Equal(TimeSpan.FromSeconds(20), policy.ComputeDelay(2, zero));
        Assert.Equal(TimeSpan.FromSeconds(40), policy.ComputeDelay(3, zero));
        Assert.Equal(TimeSpan.FromSeconds(60), policy.ComputeDelay(4, zero));
        Assert.Equal(TimeSpan.FromSeconds(60), policy.ComputeDelay(100, zero));
        Assert.Equal(TimeSpan.FromHours(9), policy.ComputeDelay(0, zero));
        Assert.Equal(TimeSpan.FromHours(9), policy.ComputeDelay(-1, zero));

        TimeSpan jittered = policy.ComputeDelay(2, new FixedRandom(0.999));
        Assert.True(jittered < TimeSpan.FromSeconds(20));
        Assert.True(jittered >= TimeSpan.FromSeconds(16));
    }

    [Fact]
    public void SchedulePolicyValidation_RejectsOutOfRangeSettings()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { CheckInterval = TimeSpan.FromSeconds(59) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { CheckInterval = TimeSpan.FromDays(31) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { FailureBackoffBase = TimeSpan.FromMilliseconds(999) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { FailureBackoffBase = TimeSpan.FromDays(1) + TimeSpan.FromTicks(1) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { FailureBackoffMaximum = TimeSpan.FromSeconds(14) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { FailureBackoffMaximum = TimeSpan.FromDays(31) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { JitterFraction = double.NaN }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetUpdateSchedulePolicy { JitterFraction = 0.91 }.Validate());
        new RuleSetUpdateSchedulePolicy
        {
            CheckInterval = TimeSpan.FromDays(30),
            FailureBackoffBase = TimeSpan.FromDays(1),
            FailureBackoffMaximum = TimeSpan.FromDays(30),
            JitterFraction = 0.9,
        }.Validate();
    }

    [Fact]
    public void RuleCountGuard_DetectsLargeDropsAndGrowth_AndHonorsExplicitOverride()
    {
        var guard = new RuleSetCountGuard();
        guard.Validate();
        Assert.True(guard.IsAbnormal(100, 49));
        Assert.False(guard.IsAbnormal(100, 50));
        Assert.False(guard.IsAbnormal(100, 400));
        Assert.True(guard.IsAbnormal(100, 401));
        Assert.True(guard.IsAbnormal(100, 0));
        Assert.False(guard.IsAbnormal(100, 100));
        Assert.True(guard.IsAbnormal(1, 0));
        Assert.False(guard.IsAbnormal(1, 4));
        Assert.True(guard.IsAbnormal(1, 5));

        var overrideGuard = guard with { AllowAbnormalChange = true };
        Assert.False(overrideGuard.IsAbnormal(100, 1));
        Assert.False(overrideGuard.IsAbnormal(100, 10_000));

        var tight = new RuleSetCountGuard { MaxDropFraction = 0.1, MaxGrowthFactor = 2 };
        Assert.True(tight.IsAbnormal(100, 89));
        Assert.False(tight.IsAbnormal(100, 90));
        Assert.False(tight.IsAbnormal(100, 200));
        Assert.True(tight.IsAbnormal(100, 201));

        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetCountGuard { MaxDropFraction = -0.01 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetCountGuard { MaxDropFraction = 0.995 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetCountGuard { MaxDropFraction = double.NaN }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetCountGuard { MaxGrowthFactor = 0.9 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetCountGuard { MaxGrowthFactor = 1001 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new RuleSetCountGuard { MaxGrowthFactor = double.NaN }.Validate());
    }

    [Fact]
    public void OptionsValidation_RejectsNonHttpsRelativeUserInfoAndMalformedLabelsOrVersions()
    {
        ValidOptions().Validate();
        Assert.Throws<ArgumentException>(() => (ValidOptions() with { FeedUri = new Uri("http://example.test/manifest.json") }).Validate());
        Assert.Throws<ArgumentException>(() => (ValidOptions() with { FeedUri = new Uri("manifest.json", UriKind.Relative) }).Validate());
        Uri withUserInfo = new UriBuilder("https") { Host = "example.test", Path = "/manifest.json", UserName = "dummy-user", Password = "dummy" }.Uri; // constructed, not a credential
        Assert.Throws<ArgumentException>(() => (ValidOptions() with { FeedUri = withUserInfo }).Validate());

        string?[] badLabels = [null, "", "bad label", "bad:label", new string('a', 101)];
        foreach (string? label in badLabels)
        {
            Assert.Throws<ArgumentException>(() => (ValidOptions() with { ExpectedSource = label! }).Validate());
            Assert.Throws<ArgumentException>(() => (ValidOptions() with { ExpectedChannel = label! }).Validate());
        }
        (ValidOptions() with { ExpectedSource = "tests/stable-v5", ExpectedChannel = "test_channel.1" }).Validate();

        string[] invalidVersions = ["1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.x", "1.2.-3", "1.2.3 ", "2147483648.0.0"];
        foreach (string version in invalidVersions)
        {
            Assert.False(RuleSetUpdateVersion.TryParse(version, out _));
            Assert.Throws<ArgumentException>(() => (ValidOptions() with { ClientVersion = version }).Validate());
        }
        foreach (string version in new[] { "0.0.0", "1.0.0", "2026.12.27", "2147483647.2147483647.2147483647" })
        {
            Assert.True(RuleSetUpdateVersion.TryParse(version, out _));
            (ValidOptions() with { ClientVersion = version }).Validate();
        }
    }

    [Fact]
    public void OptionsValidation_RejectsInvalidLimitsAndNullPolicies()
    {
        RuleSetUpdateOptions baseline = ValidOptions();
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { RequestTimeout = TimeSpan.Zero }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { RequestTimeout = TimeSpan.FromMinutes(5) + TimeSpan.FromTicks(1) }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxRedirects = -1 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxRedirects = 11 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxManifestBytes = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxManifestBytes = 16 * 1024 * 1024 + 1 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxSetBytes = 0 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxTotalBytes = baseline.MaxSetBytes - 1 }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxPublishedAtSkew = TimeSpan.FromTicks(-1) }).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => (baseline with { MaxPublishedAtSkew = TimeSpan.FromDays(7) + TimeSpan.FromTicks(1) }).Validate());
        Assert.Throws<ArgumentNullException>(() => (baseline with { Retry = null! }).Validate());
        Assert.Throws<ArgumentNullException>(() => (baseline with { Schedule = null! }).Validate());
        Assert.Throws<ArgumentNullException>(() => (baseline with { RuleCountGuard = null! }).Validate());
        Assert.Throws<ArgumentNullException>(() => (baseline with { PinnedPublisherKeys = null! }).Validate());
        Assert.Throws<ArgumentNullException>(() => (baseline with { RuleSetLimits = null! }).Validate());
    }

    [Fact]
    public async Task Unconditional304_IsAnUnexpectedNotModifiedFailure_NotNoUpdate()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        await using var server = await LoopbackHttpsServer.StartAsync(context =>
        {
            context.Response.StatusCode = 304;
            context.Response.Headers.ETag = "\"untrusted-304\"";
            return Task.CompletedTask;
        });
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);

        RuleSetUpdateResult result = await service.CheckAndApplyAsync(CancellationToken.None);

        TestAssert.Failed(result, RuleSetUpdateReason.UnexpectedNotModified);
        Assert.Equal(304, result.HttpStatusCode);
        Assert.Equal(1, store.State.Current!.BundleVersion);
        Assert.Single(server.Requests);
        Assert.Null(server.Requests[0].Header("If-None-Match"));
        Assert.Null(store.State.ManifestETag);
        Assert.Equal(1, store.State.ConsecutiveFailures);
        Assert.Equal(clock.UtcNow.AddMinutes(15), store.State.NextEarliestAttemptAt);
    }

    [Fact]
    public async Task CheckIfDue_IsOpportunisticAndOnlyRunsAfterPersistedNextEarliest()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(TestHttp.StaticFeed(candidate, etag: "\"v2\"", honorConditional: true));
        using var temp = new TempDirectory();
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);
        using var clock = new ManualTimeProvider(Fixture.Now);
        using var service = TestScenario.CreateService(store, TestOptions.Fast(server.BaseUri), clock, server);
        Assert.Null(store.State.NextEarliestAttemptAt);

        RuleSetUpdateResult? first = await service.CheckIfDueAsync(CancellationToken.None);
        Assert.NotNull(first);
        TestAssert.Updated(first!);
        Assert.Equal(Fixture.Now.AddHours(12), store.State.NextEarliestAttemptAt);
        Assert.Equal(17, server.Requests.Count);
        Assert.Null(await service.CheckIfDueAsync(CancellationToken.None));
        Assert.Equal(17, server.Requests.Count);

        clock.Advance(TimeSpan.FromHours(12) - TimeSpan.FromTicks(1));
        Assert.Null(await service.CheckIfDueAsync(CancellationToken.None));
        Assert.Equal(17, server.Requests.Count);
        clock.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(store.State.NextEarliestAttemptAt, clock.UtcNow);
        RuleSetUpdateResult? atDue = await service.CheckIfDueAsync(CancellationToken.None);
        Assert.NotNull(atDue);
        TestAssert.NoUpdate(atDue!, RuleSetUpdateReason.NotModified304);
        Assert.Equal(18, server.Requests.Count);
        Assert.Equal("\"v2\"", server.Requests[^1].Header("If-None-Match"));
        Assert.Equal(clock.UtcNow.AddHours(12), store.State.NextEarliestAttemptAt);
        Assert.Null(await service.CheckIfDueAsync(CancellationToken.None));
        Assert.Equal(18, server.Requests.Count);

        var restarted = new RuleSetBundleStore(temp.RootPath);
        using var clock2 = new ManualTimeProvider(clock.UtcNow);
        using var service2 = TestScenario.CreateService(restarted, TestOptions.Fast(server.BaseUri), clock2, server);
        Assert.Equal(clock.UtcNow.AddHours(12), restarted.State.NextEarliestAttemptAt);
        Assert.Null(await service2.CheckIfDueAsync(CancellationToken.None));
        Assert.Equal(18, server.Requests.Count);
        clock2.Advance(TimeSpan.FromHours(12));
        RuleSetUpdateResult? afterRestart = await service2.CheckIfDueAsync(CancellationToken.None);
        Assert.NotNull(afterRestart);
        TestAssert.NoUpdate(afterRestart!, RuleSetUpdateReason.NotModified304);
        Assert.Equal(19, server.Requests.Count);
    }

    [Fact]
    public async Task FailedChecks_BackOffExponentiallyAcrossRestart_ThenSuccessResetsSchedule()
    {
        SyntheticBundle builtin = Fixture.SyntheticBundle(1);
        SyntheticBundle candidate = Fixture.SyntheticBundle(2);
        await using var server = await LoopbackHttpsServer.StartAsync(context =>
        {
            context.Response.StatusCode = 503;
            return Task.CompletedTask;
        });
        using var temp = new TempDirectory();
        var options = TestOptions.Fast(server.BaseUri) with
        {
            Schedule = new RuleSetUpdateSchedulePolicy
            {
                CheckInterval = TimeSpan.FromHours(2),
                FailureBackoffBase = TimeSpan.FromMinutes(15),
                FailureBackoffMaximum = TimeSpan.FromHours(1),
                JitterFraction = 0,
            },
        };
        using var clock = new ManualTimeProvider(Fixture.Now);
        RuleSetBundleStore store = await TestScenario.CreateStoreAsync(temp.RootPath, builtin);

        using (var service = TestScenario.CreateService(store, options, clock, server))
        {
            RuleSetUpdateResult? first = await service.CheckIfDueAsync(CancellationToken.None);
            Assert.NotNull(first);
            TestAssert.Failed(first!, RuleSetUpdateReason.HttpStatusError);
            Assert.Equal(503, first!.HttpStatusCode);
            Assert.Equal(1, store.State.ConsecutiveFailures);
            Assert.Equal(clock.UtcNow.AddMinutes(15), store.State.NextEarliestAttemptAt);
            Assert.Null(await service.CheckIfDueAsync(CancellationToken.None));
            Assert.Single(server.Requests);
        }

        clock.Advance(TimeSpan.FromMinutes(15));
        store = new RuleSetBundleStore(temp.RootPath);
        using (var service = TestScenario.CreateService(store, options, clock, server))
        {
            RuleSetUpdateResult? second = await service.CheckIfDueAsync(CancellationToken.None);
            Assert.NotNull(second);
            TestAssert.Failed(second!, RuleSetUpdateReason.HttpStatusError);
            Assert.Equal(2, store.State.ConsecutiveFailures);
            Assert.Equal(clock.UtcNow.AddMinutes(30), store.State.NextEarliestAttemptAt);
            Assert.Null(await service.CheckIfDueAsync(CancellationToken.None));
            Assert.Equal(2, server.Requests.Count);
        }

        clock.Advance(TimeSpan.FromMinutes(30));
        store = new RuleSetBundleStore(temp.RootPath);
        using (var service = TestScenario.CreateService(store, options, clock, server))
        {
            RuleSetUpdateResult? third = await service.CheckIfDueAsync(CancellationToken.None);
            Assert.NotNull(third);
            TestAssert.Failed(third!, RuleSetUpdateReason.HttpStatusError);
            Assert.Equal(3, store.State.ConsecutiveFailures);
            Assert.Equal(clock.UtcNow.AddMinutes(60), store.State.NextEarliestAttemptAt);
            Assert.Null(await service.CheckIfDueAsync(CancellationToken.None));
            Assert.Equal(3, server.Requests.Count);
        }

        clock.Advance(TimeSpan.FromMinutes(60));
        store = new RuleSetBundleStore(temp.RootPath);
        server.Handler = TestHttp.StaticFeed(candidate);
        using (var service = TestScenario.CreateService(store, options, clock, server))
        {
            Assert.Equal(store.State.NextEarliestAttemptAt, clock.UtcNow);
            RuleSetUpdateResult? recovered = await service.CheckIfDueAsync(CancellationToken.None);
            Assert.NotNull(recovered);
            TestAssert.Updated(recovered!);
            Assert.Equal(2, store.State.Current!.BundleVersion);
            Assert.Equal(0, store.State.ConsecutiveFailures);
            Assert.Equal(clock.UtcNow.AddHours(2), store.State.NextEarliestAttemptAt);
            Assert.Null(await service.CheckIfDueAsync(CancellationToken.None));
            Assert.Equal(20, server.Requests.Count); // three failed manifest checks plus one full 17-request upgrade
            RuleSetBundle active = await store.LoadActiveAsync(CancellationToken.None);
            Assert.Equal(16, active.Sets.Count);
        }
    }
}
