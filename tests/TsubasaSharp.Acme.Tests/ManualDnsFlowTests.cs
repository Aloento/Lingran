using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class ManualDnsFlowTests
{
    private static CancellationTokenSource CreateTimeout() => new(TimeSpan.FromSeconds(20));

    [Fact]
    public async Task ManualDns01_WaitsForTxtRecord_ThenResumesAndInstalls()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Dns01];
            options.AutoDns01Solver = false;
        });
        using CancellationTokenSource timeout = CreateTimeout();

        Task<AcmeObtainResult> obtainTask = harness.ObtainAsync("*.example.com");
        ManualDnsTxtRequest request = await harness.ManualPrompt.ReadNextRequestAsync(timeout.Token);

        Assert.Equal("_acme-challenge.example.com", request.RecordName);
        Assert.Equal("example.com", request.BaseDomain);
        Assert.True(request.IsWildcard);
        Assert.Contains("/acme/order/", request.OrderUrl, StringComparison.Ordinal);
        Assert.Contains("/acme/challenge/", request.ChallengeUrl, StringComparison.Ordinal);
        Assert.True(Base64Url.IsValid(request.RecordValue));

        // The flow is paused at the operator prompt: no challenge has been triggered yet.
        Assert.False(obtainTask.IsCompleted);
        Assert.Equal(0, harness.Server.ChallengeTriggerRequests);
        Assert.DoesNotContain(harness.Server.RequestLog, static entry => entry.Contains("/challenge/", StringComparison.Ordinal));
        Assert.Null(harness.Holder.Current);

        // Simulate the operator adding the TXT record to the authoritative zone and pressing Continue.
        harness.Stores.AddDnsTxt(request.RecordName, request.RecordValue);
        harness.ManualPrompt.Continue(request);

        AcmeObtainResult result = await obtainTask.WaitAsync(timeout.Token);
        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}: {result.Failure.Message}");
        TlsCertificateBundle bundle = Assert.IsType<TlsCertificateBundle>(harness.Holder.Current);
        Assert.Same(result.Certificate, bundle);
        Assert.Equal(["*.example.com"], bundle.Domains);
        Assert.Equal(["*.example.com"], CertificateTestHelpers.GetSanDnsNames(bundle.LeafCertificate));
        Assert.Equal(1, harness.Holder.Generation);

        ManualDnsTxtCleanup cleanup = await harness.ManualPrompt.ReadNextCleanupAsync(timeout.Token);
        Assert.Equal(request.RecordName, cleanup.RecordName);
        Assert.Equal(request.RecordValue, cleanup.RecordValue);
        Assert.True(cleanup.IsWildcard);

        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(1, harness.Server.FinalizeRequests);
        Assert.Equal(1, harness.Server.CertificateDownloads);
        Assert.True(harness.Logger.HasEvent("acme.challenge.provisioned"));
        Assert.True(harness.Logger.HasEvent("acme.certificate.installed"));
        // Manual DNS records are not deleted by the library; the cleanup prompt asks the operator to do it.
        Assert.True(harness.Stores.HasDnsTxt(request.RecordName, request.RecordValue));
    }

    [Fact]
    public async Task ManualDns01_Declined_DoesNotTriggerOrReplaceExistingCertificate()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01, AcmeChallengeType.Dns01];
            options.AutoDns01Solver = false;
        });
        using CancellationTokenSource timeout = CreateTimeout();
        TlsCertificateBundle original = await harness.IssueInitialAsync("example.com");
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(1, harness.Holder.Generation);

        Task<AcmeObtainResult> obtainTask = harness.ObtainAsync("*.example.com");
        ManualDnsTxtRequest request = await harness.ManualPrompt.ReadNextRequestAsync(timeout.Token);
        harness.ManualPrompt.Decline(request);

        AcmeObtainResult result = await obtainTask.WaitAsync(timeout.Token);
        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Challenge, failure.Stage);
        Assert.Equal("manual_challenge_declined", failure.Code);
        Assert.False(failure.Retryable);
        Assert.Null(result.Certificate);
        Assert.Same(original, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);
        Assert.Equal(1, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(1, harness.Server.FinalizeRequests);
        Assert.False(harness.ManualPrompt.HasPendingCleanup);
    }

    [Fact]
    public async Task ManualDns01_ContinueWithoutTxt_FailsValidationAndKeepsOldCertificate()
    {
        using AcmeHarness harness = new(options =>
        {
            options.AllowedTypes = [AcmeChallengeType.Http01, AcmeChallengeType.Dns01];
            options.AutoDns01Solver = false;
        });
        using CancellationTokenSource timeout = CreateTimeout();
        TlsCertificateBundle original = await harness.IssueInitialAsync("example.com");

        Task<AcmeObtainResult> obtainTask = harness.ObtainAsync("*.example.com");
        ManualDnsTxtRequest request = await harness.ManualPrompt.ReadNextRequestAsync(timeout.Token);
        harness.ManualPrompt.Continue(request); // operator proceeds without adding the TXT record
        ManualDnsTxtCleanup cleanup = await harness.ManualPrompt.ReadNextCleanupAsync(timeout.Token);

        AcmeObtainResult result = await obtainTask.WaitAsync(timeout.Token);
        Assert.False(result.Succeeded);
        AcmeFailure failure = Assert.IsType<AcmeFailure>(result.Failure);
        Assert.Equal(AcmeOperationStage.Challenge, failure.Stage);
        Assert.Equal("challenge_failed", failure.Code);
        Assert.True(failure.Retryable);
        Assert.Equal(AcmeProblemTypes.Unauthorized, failure.Problem?.Type);
        Assert.Contains("DNS-01 TXT record", failure.Message, StringComparison.Ordinal);
        Assert.Equal(request.RecordName, cleanup.RecordName);
        Assert.Same(original, harness.Holder.Current);
        Assert.Equal(1, harness.Holder.Generation);
        Assert.Equal(1, harness.Server.CertificateDownloads);
        Assert.Equal(1, harness.Server.FinalizeRequests);
    }

    [Fact]
    public async Task ApexAndWildcard_Dns01_UseDistinctTxtValuesAtSameRecordName()
    {
        using AcmeHarness harness = new(options => options.AllowedTypes = [AcmeChallengeType.Dns01]);

        AcmeObtainResult result = await harness.ObtainAsync("example.com", "*.example.com");

        Assert.True(result.Succeeded, result.Failure is null ? "obtain failed" : $"{result.Failure.Stage}/{result.Failure.Code}: {result.Failure.Message}");
        Assert.Equal(2, harness.Dns01Solver.ProvisionCalls);
        Assert.Equal(2, harness.Dns01Solver.CleanupCalls);
        Assert.Equal(2, harness.Server.ChallengeTriggerRequests);
        Assert.Equal(2, harness.Dns01Solver.Records.Count);
        Assert.All(harness.Dns01Solver.Records, static record => Assert.Equal("_acme-challenge.example.com", record.RecordName));
        Assert.Equal(2, harness.Dns01Solver.Records.Select(static record => record.RecordValue).Distinct(StringComparer.Ordinal).Count());

        IReadOnlyList<string> names = CertificateTestHelpers.GetSanDnsNames(result.Certificate!.LeafCertificate);
        Assert.Contains("example.com", names);
        Assert.Contains("*.example.com", names);
    }
}
