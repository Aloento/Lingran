using Xunit;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// Exercises the provider-backed DNS-01 solver end-to-end against the in-memory ACME CA.
/// The provider and the CA's view of DNS are both local test doubles; no network or real DNS is used.
/// </summary>
public sealed class DnsProviderChallengeSolverTests
{
    private static Dns01ProviderChallengeSolver CreateSolver(
        AcmeHarness harness,
        FakeDns01Provider provider,
        int maxPolls = 5,
        TimeSpan? pollInterval = null,
        bool waitForRecord = true,
        TimeSpan? recordTtl = null)
    {
        return new Dns01ProviderChallengeSolver(
            provider,
            new Dns01PropagationOptions
            {
                WaitForRecord = waitForRecord,
                MaxPolls = maxPolls,
                PollInterval = pollInterval ?? TimeSpan.FromSeconds(5),
                RecordTtl = recordTtl ?? TimeSpan.FromSeconds(60),
            },
            harness.Logger,
            harness.Waiter);
    }

    [Fact]
    public async Task ProviderSolver_PollsUntilVisible_TriggersValidation_ThenDeletesRecord()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Dns01]);
        FakeDns01Provider provider = new() { PollsBeforeVisible = 2 };
        harness.Server.ExternalDnsTxtLookup = provider.HasRecord;
        AcmeCertificateManager manager = Phase2TestSupport.CreateManager(
            harness,
            [CreateSolver(harness, provider, maxPolls: 5, pollInterval: TimeSpan.FromSeconds(5), recordTtl: TimeSpan.FromSeconds(120))]);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com"], [AcmeChallengeType.Dns01]);

        Assert.True(result.Succeeded, result.Failure?.Message);
        Assert.NotNull(result.Certificate);
        Assert.Equal(1, harness.Server.NewOrderRequests);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(0, provider.RecordCount);
        Assert.Equal(1, provider.CreateCalls);
        Assert.Equal(1, provider.DeleteCalls);
        Assert.Equal(3, provider.GetCalls);
        Assert.Equal(TimeSpan.FromSeconds(120), provider.LastTtl);
        Assert.Equal([TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5)], harness.Waiter.TakeDelays());
        Assert.True(harness.Logger.HasEvent("acme.dns01.zone_selected"));
        Assert.True(harness.Logger.HasEvent("acme.dns01.txt_created"));
        Assert.True(harness.Logger.HasEvent("acme.dns01.txt_visible"));
        Assert.True(harness.Logger.HasEvent("acme.dns01.txt_deleted"));
        Assert.Equal("_acme-challenge.example.com", Assert.Single(provider.Operations.FindAll(op => op.StartsWith("create:", StringComparison.Ordinal)))[7..]);
    }

    [Fact]
    public async Task ProviderSolver_Timeout_DeletesRecord_FailsRetryably_AndNeverTriggersValidation()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Dns01]);
        FakeDns01Provider provider = new() { PollsBeforeVisible = 100 };
        harness.Server.ExternalDnsTxtLookup = provider.HasRecord;
        AcmeCertificateManager manager = Phase2TestSupport.CreateManager(
            harness,
            [CreateSolver(harness, provider, maxPolls: 2, pollInterval: TimeSpan.FromSeconds(1))]);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com"], [AcmeChallengeType.Dns01]);

        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Challenge, failure.Stage);
        Assert.Equal("challenge_provisioning_failed", failure.Code);
        Assert.True(failure.Retryable);
        Assert.Contains("was not visible", failure.Message);
        Assert.Equal(0, provider.RecordCount);
        Assert.Equal(1, provider.CreateCalls);
        Assert.Equal(1, provider.DeleteCalls);
        Assert.Equal(3, provider.GetCalls);
        Assert.Equal([TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)], harness.Waiter.TakeDelays());
        Assert.Equal(0, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(0, harness.Server.FinalizeRequests);
        Assert.Null(harness.Holder.Current);
        Assert.True(harness.Logger.HasEvent("acme.dns01.cleanup"));
        Assert.False(harness.Logger.HasEvent("acme.dns01.txt_visible"));
    }

    [Fact]
    public async Task ProviderSolver_ZoneLookupFailure_IsNonRetryable_AndNeverCreatesRecord()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Dns01]);
        FakeDns01Provider provider = new()
        {
            FindZoneError = new DnsProviderApiException("FakeDNS", "find zone", 403, "10000", ["forbidden for this zone"], retryable: false),
        };
        AcmeCertificateManager manager = Phase2TestSupport.CreateManager(harness, [CreateSolver(harness, provider)]);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com"], [AcmeChallengeType.Dns01]);

        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Challenge, failure.Stage);
        Assert.Equal("challenge_provisioning_failed", failure.Code);
        Assert.False(failure.Retryable);
        Assert.Equal(0, provider.CreateCalls);
        Assert.Equal(0, provider.DeleteCalls);
        Assert.Equal(0, provider.GetCalls);
        Assert.Equal(0, harness.Server.ChallengeTriggerRequests);
        Assert.Null(harness.Holder.Current);
    }

    [Fact]
    public async Task ProviderSolver_ValidationRejected_DeletesRecord_AndDoesNotInstall()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Dns01]);
        FakeDns01Provider provider = new();
        harness.Server.ExternalDnsTxtLookup = (_, _) => false;
        AcmeCertificateManager manager = Phase2TestSupport.CreateManager(
            harness,
            [CreateSolver(harness, provider, waitForRecord: false)]);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com"], [AcmeChallengeType.Dns01]);

        Assert.False(result.Succeeded);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(1, provider.CreateCalls);
        Assert.Equal(1, provider.DeleteCalls);
        Assert.Equal(0, provider.RecordCount);
        Assert.Null(harness.Holder.Current);
        Assert.Equal(0, harness.Server.FinalizeRequests);
    }

    [Fact]
    public async Task ProviderSolver_RejectsHttp01Context()
    {
        using AcmeHarness harness = new();
        FakeDns01Provider provider = new();
        Dns01ProviderChallengeSolver solver = CreateSolver(harness, provider);
        Assert.False(solver.CanSolve(AcmeChallengeType.Http01, wildcard: false));
        // DNS-01 is the one challenge type that also covers wildcard identifiers.
        Assert.True(solver.CanSolve(AcmeChallengeType.Dns01, wildcard: true));
        Assert.True(solver.CanSolve(AcmeChallengeType.Dns01, wildcard: false));
        Assert.False(solver.CanSolve(AcmeChallengeType.TlsAlpn01, wildcard: false));
    }
}
