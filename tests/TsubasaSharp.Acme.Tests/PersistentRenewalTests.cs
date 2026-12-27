using Xunit;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// Renewal tests for the persistent workflow: real file stores, the in-memory ACME CA whose
/// clock is the harness clock, and synthetic certificates. Failed renewals must keep the old
/// certificate in both the installer and the certificate store.
/// </summary>
public sealed class PersistentRenewalTests
{
    private static AcmePersistentOrderRunner CreateWorkflow(
        AcmeHarness harness,
        IEnumerable<IAcmeChallengeSolver> solvers,
        IOrderStore orders,
        ICertificateStore certificates)
    {
        return new AcmePersistentOrderRunner(
            harness.Client,
            Phase2TestSupport.Registration,
            solvers,
            orders,
            certificates,
            harness.Holder,
            harness.Server.CreateTrustRoots(),
            harness.Logger,
            harness.Clock);
    }

    private static AcmePersistentRenewalRunner CreateRenewal(
        AcmeHarness harness,
        AcmePersistentOrderRunner workflow,
        IOrderStore orders,
        ICertificateStore certificates,
        AcmeRetryOptions retryOptions,
        IReadOnlyList<AcmeChallengeType> allowedChallengeTypes,
        params string[] domains)
    {
        return new AcmePersistentRenewalRunner(
            workflow,
            orders,
            certificates,
            domains,
            allowedChallengeTypes,
            retryOptions,
            harness.Clock,
            harness.Logger,
            () => harness.Options.JitterSample);
    }

    [Fact]
    public async Task RenewalRunner_NotDueThenDue_InstallsNewCertificate_AndSchedulesNextWindow()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renew-notdue");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle initialBundle = harness.Holder.Current!;
            AcmePersistentOrderRunner workflow = CreateWorkflow(harness, harness.Solvers, orders, certificates);
            AcmePersistentRenewalRunner renewal = CreateRenewal(
                harness,
                workflow,
                orders,
                certificates,
                new AcmeRetryOptions { BaseDelay = TimeSpan.FromSeconds(30), JitterFraction = 0.2 },
                [AcmeChallengeType.Http01],
                "example.com");
            DateTimeOffset renewAt = RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter);
            int newOrdersAtStart = harness.Server.NewOrderRequests;

            AcmePersistentRenewalOutcome notDue = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.NotDue, notDue.Action);
            Assert.Equal(renewAt, notDue.NextAttemptAt);
            Assert.Equal(0, notDue.ConsecutiveFailures);
            Assert.Null(notDue.Workflow);
            Assert.Equal(newOrdersAtStart, harness.Server.NewOrderRequests);
            Assert.Same(initialBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Null(await orders.LoadAsync());
            Assert.Equal(seed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);

            harness.Clock.Set(renewAt);
            AcmePersistentRenewalOutcome installed = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.Installed, installed.Action);
            Assert.True(installed.Succeeded);
            Assert.Equal(0, installed.ConsecutiveFailures);
            AcmeOrderWorkflowResult workflowResult = Assert.IsType<AcmeOrderWorkflowResult>(installed.Workflow);
            TlsCertificateBundle renewed = Assert.IsType<TlsCertificateBundle>(workflowResult.Certificate);
            Assert.Same(renewed, harness.Holder.Current);
            Assert.NotSame(initialBundle, harness.Holder.Current);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.Equal(newOrdersAtStart + 1, harness.Server.NewOrderRequests);
            AcmeStoredCertificate stored = (await certificates.LoadAsync())!;
            Assert.Equal(workflowResult.OrderId, stored.OrderId);
            Assert.Equal(renewed.CertificateChainPem, stored.CertificateChainPem);
            Assert.True(stored.NotAfter > seed.NotAfter);
            DateTimeOffset expectedNext = RenewalSchedule.GetRenewalStart(renewed.NotBefore, renewed.NotAfter);
            Assert.True(expectedNext > harness.Clock.Now);
            Assert.Equal(expectedNext, installed.NextAttemptAt);
            Assert.Null(installed.RetryDelay);
            Assert.Null(await orders.LoadAsync());

            // After a successful renewal the runner is not due again until the new window opens.
            AcmePersistentRenewalOutcome again = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.NotDue, again.Action);
            Assert.Equal(expectedNext, again.NextAttemptAt);
            Assert.Equal(newOrdersAtStart + 1, harness.Server.NewOrderRequests);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task RenewalRunner_RateLimited_HonoursRetryAfterBackoff_RetainsOldCertificate_ThenRecovers()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renew-ratelimit");
        try
        {
            using AcmeHarness harness = new(options => options.Retry = new AcmeRetryOptions { MaxRetryAfterRetries = 0 });
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            AcmeRetryOptions renewalRetry = new() { BaseDelay = TimeSpan.FromSeconds(30), JitterFraction = 0.2 };
            AcmePersistentOrderRunner workflow = CreateWorkflow(harness, harness.Solvers, orders, certificates);
            AcmePersistentRenewalRunner renewal = CreateRenewal(harness, workflow, orders, certificates, renewalRetry, [AcmeChallengeType.Http01], "example.com");
            harness.Clock.Set(RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter));
            DateTimeOffset dueAt = harness.Clock.Now;
            harness.Server.RateLimitNewOrderResponses = 1;
            harness.Server.RateLimitRetryAfterSeconds = 12;

            AcmePersistentRenewalOutcome failed = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, failed.Action);
            Assert.Equal(1, failed.ConsecutiveFailures);
            AcmeOrderWorkflowResult failedWorkflow = Assert.IsType<AcmeOrderWorkflowResult>(failed.Workflow);
            AcmeFailure failure = Assert.IsType<AcmeFailure>(failedWorkflow.Failure);
            Assert.Equal(AcmeOperationStage.Order, failure.Stage);
            Assert.Equal("rateLimited", failure.Code);
            Assert.True(failure.Retryable);
            Assert.Equal(TimeSpan.FromSeconds(12), failure.RetryAfter);
            TimeSpan expectedDelay = new AcmeRetryPolicy(renewalRetry).ComputeDelay(1, TimeSpan.FromSeconds(12), harness.Options.JitterSample);
            Assert.Equal(expectedDelay, failed.RetryDelay);
            Assert.Equal(dueAt + expectedDelay, failed.NextAttemptAt);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Equal(seed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            Assert.Null(await orders.LoadAsync());
            int newOrdersAtFailure = harness.Server.NewOrderRequests;
            Assert.Equal(2, newOrdersAtFailure); // initial issuance + the rate-limited attempt

            // Calling again before NextAttemptAt must not contact the CA or count another failure.
            AcmePersistentRenewalOutcome gated = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.NotDue, gated.Action);
            Assert.Equal(failed.NextAttemptAt, gated.NextAttemptAt);
            Assert.NotNull(gated.RetryDelay);
            Assert.Equal(1, gated.ConsecutiveFailures);
            Assert.Null(gated.Workflow);
            Assert.Equal(newOrdersAtFailure, harness.Server.NewOrderRequests);
            Assert.Same(oldBundle, harness.Holder.Current);

            harness.Clock.Set(failed.NextAttemptAt!.Value - TimeSpan.FromMilliseconds(1));
            AcmePersistentRenewalOutcome stillGated = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.NotDue, stillGated.Action);
            Assert.Equal(newOrdersAtFailure, harness.Server.NewOrderRequests);

            harness.Clock.Set(failed.NextAttemptAt.Value);
            AcmePersistentRenewalOutcome installed = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.Installed, installed.Action);
            Assert.True(installed.Succeeded);
            Assert.Equal(0, installed.ConsecutiveFailures);
            Assert.Equal(newOrdersAtFailure + 1, harness.Server.NewOrderRequests);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            TlsCertificateBundle renewed = Assert.IsType<TlsCertificateBundle>(installed.Workflow!.Certificate);
            Assert.Same(renewed, harness.Holder.Current);
            Assert.Equal(renewed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            Assert.Equal(RenewalSchedule.GetRenewalStart(renewed.NotBefore, renewed.NotAfter), installed.NextAttemptAt);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task RenewalRunner_ServiceUnavailable_UsesExponentialBackoffWithJitter_ThenRecovers()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renew-503");
        try
        {
            using AcmeHarness harness = new(options => options.Retry = new AcmeRetryOptions { MaxRetryAfterRetries = 0 });
            harness.Options.JitterSample = 0.5;
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            AcmeRetryOptions renewalRetry = new() { BaseDelay = TimeSpan.FromSeconds(30), MaxDelay = TimeSpan.FromMinutes(10), JitterFraction = 0.2 };
            AcmeRetryPolicy policy = new(renewalRetry);
            AcmePersistentOrderRunner workflow = CreateWorkflow(harness, harness.Solvers, orders, certificates);
            AcmePersistentRenewalRunner renewal = CreateRenewal(harness, workflow, orders, certificates, renewalRetry, [AcmeChallengeType.Http01], "example.com");
            harness.Clock.Set(RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter));
            harness.Server.ServiceUnavailableNewOrderResponses = 2;
            int newOrdersAtStart = harness.Server.NewOrderRequests;

            AcmePersistentRenewalOutcome first = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, first.Action);
            Assert.Equal(1, first.ConsecutiveFailures);
            AcmeFailure firstFailure = Assert.IsType<AcmeFailure>(first.Workflow!.Failure);
            Assert.Equal(AcmeOperationStage.Order, firstFailure.Stage);
            Assert.Equal("serverInternal", firstFailure.Code);
            Assert.True(firstFailure.Retryable);
            Assert.Null(firstFailure.RetryAfter);
            Assert.Equal(policy.ComputeDelay(1, retryAfter: null, harness.Options.JitterSample), first.RetryDelay);
            Assert.Equal(TimeSpan.FromSeconds(30), first.RetryDelay); // 30s * 2^0 * (1 - 0.2 + 2*0.2*0.5)
            Assert.Equal(harness.Clock.Now + first.RetryDelay!.Value, first.NextAttemptAt);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Equal(seed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            Assert.Null(await orders.LoadAsync());
            Assert.Equal(newOrdersAtStart + 1, harness.Server.NewOrderRequests);

            AcmePersistentRenewalOutcome gated = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.NotDue, gated.Action);
            Assert.Equal(first.NextAttemptAt, gated.NextAttemptAt);
            Assert.Equal(newOrdersAtStart + 1, harness.Server.NewOrderRequests);

            harness.Clock.Set(first.NextAttemptAt!.Value);
            AcmePersistentRenewalOutcome second = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, second.Action);
            Assert.Equal(2, second.ConsecutiveFailures);
            Assert.Equal(policy.ComputeDelay(2, retryAfter: null, harness.Options.JitterSample), second.RetryDelay);
            Assert.Equal(TimeSpan.FromSeconds(60), second.RetryDelay); // doubled exponential delay, same jitter sample
            // The second attempt starts from first.NextAttemptAt, so the next gate moves out by the doubled delay.
            Assert.Equal(first.NextAttemptAt!.Value + second.RetryDelay!.Value, second.NextAttemptAt);
            Assert.True(second.NextAttemptAt > first.NextAttemptAt);
            Assert.Equal(newOrdersAtStart + 2, harness.Server.NewOrderRequests);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);

            harness.Clock.Set(second.NextAttemptAt!.Value);
            AcmePersistentRenewalOutcome installed = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.Installed, installed.Action);
            Assert.True(installed.Succeeded, installed.Message);
            Assert.Equal(0, installed.ConsecutiveFailures);
            Assert.Equal(newOrdersAtStart + 3, harness.Server.NewOrderRequests);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            TlsCertificateBundle renewed = Assert.IsType<TlsCertificateBundle>(installed.Workflow!.Certificate);
            Assert.Same(renewed, harness.Holder.Current);
            Assert.Equal(renewed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            Assert.Equal(RenewalSchedule.GetRenewalStart(renewed.NotBefore, renewed.NotAfter), installed.NextAttemptAt);
            Assert.True(installed.NextAttemptAt > harness.Clock.Now);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task RenewalRunner_FinalizeFailure_RetainsPendingOrder_SchedulesRetry_ResumeInstallsWithoutNewOrder()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renew-finalize");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            AcmeRetryOptions renewalRetry = new() { BaseDelay = TimeSpan.FromSeconds(30), JitterFraction = 0.2 };
            AcmePersistentOrderRunner workflow = CreateWorkflow(harness, harness.Solvers, orders, certificates);
            AcmePersistentRenewalRunner renewal = CreateRenewal(harness, workflow, orders, certificates, renewalRetry, [AcmeChallengeType.Http01], "example.com");
            harness.Clock.Set(RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter));
            DateTimeOffset dueAt = harness.Clock.Now;
            harness.Server.FinalizeFailuresRemaining = 1;
            int newOrdersAtStart = harness.Server.NewOrderRequests;
            int finalizesAtStart = harness.Server.FinalizeRequests;

            AcmePersistentRenewalOutcome failed = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, failed.Action);
            Assert.Equal(1, failed.ConsecutiveFailures);
            AcmeFailure failure = Assert.IsType<AcmeFailure>(failed.Workflow!.Failure);
            Assert.Equal(AcmeOperationStage.Finalize, failure.Stage);
            Assert.Equal("serverInternal", failure.Code);
            Assert.True(failure.Retryable);
            Assert.Equal(dueAt + new AcmeRetryPolicy(renewalRetry).ComputeDelay(1, null, harness.Options.JitterSample), failed.NextAttemptAt);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Equal(seed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            AcmePendingOrder? pending = await orders.LoadAsync();
            Assert.NotNull(pending);
            Assert.Empty(pending!.Plans);
            Assert.Equal(newOrdersAtStart + 1, harness.Server.NewOrderRequests);
            Assert.Equal(finalizesAtStart + 1, harness.Server.FinalizeRequests);

            // While the backoff is active nothing happens, not even resuming the pending order.
            AcmePersistentRenewalOutcome gated = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.NotDue, gated.Action);
            Assert.Equal(failed.NextAttemptAt, gated.NextAttemptAt);
            Assert.Equal(finalizesAtStart + 1, harness.Server.FinalizeRequests);

            harness.Clock.Set(failed.NextAttemptAt!.Value);
            AcmePersistentRenewalOutcome resumed = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.Installed, resumed.Action);
            Assert.True(resumed.Succeeded, resumed.Message);
            Assert.Equal(0, resumed.ConsecutiveFailures);
            // Resuming the pending order must not create a new order.
            Assert.Equal(newOrdersAtStart + 1, harness.Server.NewOrderRequests);
            Assert.Equal(finalizesAtStart + 2, harness.Server.FinalizeRequests);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            TlsCertificateBundle renewed = Assert.IsType<TlsCertificateBundle>(resumed.Workflow!.Certificate);
            Assert.Same(renewed, harness.Holder.Current);
            Assert.Null(await orders.LoadAsync());
            Assert.Equal(renewed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            Assert.Equal(RenewalSchedule.GetRenewalStart(renewed.NotBefore, renewed.NotAfter), resumed.NextAttemptAt);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task RenewalRunner_NonRetryableFailure_HasNoNextAttempt_KeepsOldCertificate_AndDiscardsPendingOrder()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renew-nonretry");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            // Only an HTTP-01 solver is available, but only TLS-ALPN-01 is allowed: no solver can handle it.
            AcmePersistentOrderRunner workflow = CreateWorkflow(harness, [new InMemoryHttp01Solver(harness.Stores)], orders, certificates);
            AcmePersistentRenewalRunner renewal = CreateRenewal(harness, workflow, orders, certificates, new AcmeRetryOptions(), [AcmeChallengeType.TlsAlpn01], "example.com");
            harness.Clock.Set(RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter));

            AcmePersistentRenewalOutcome outcome = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.FailedNonRetryable, outcome.Action);
            Assert.Null(outcome.NextAttemptAt);
            Assert.Null(outcome.RetryDelay);
            Assert.Equal(0, outcome.ConsecutiveFailures);
            AcmeFailure failure = Assert.IsType<AcmeFailure>(outcome.Workflow!.Failure);
            Assert.Equal(AcmeOperationStage.Challenge, failure.Stage);
            Assert.Equal("no_challenge_solver", failure.Code);
            Assert.False(failure.Retryable);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Equal(seed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            Assert.Null(await orders.LoadAsync());
            Assert.Equal(1, harness.Server.CertificateDownloads);
            Assert.Equal(2, harness.Server.NewOrderRequests);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task RenewalRunner_ManualDns_AwaitsOperator_NeverAutoValidates_ThenExplicitResumeInstalls()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renew-manual");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            AcmePersistentOrderRunner workflow = CreateWorkflow(
                harness,
                [new ManualDns01ChallengeSolver(harness.ManualPrompt)],
                orders,
                certificates);
            AcmePersistentRenewalRunner renewal = CreateRenewal(
                harness,
                workflow,
                orders,
                certificates,
                new AcmeRetryOptions { BaseDelay = TimeSpan.FromSeconds(30), JitterFraction = 0.2 },
                [AcmeChallengeType.Dns01],
                "example.com");
            harness.Clock.Set(RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter));
            int triggersAtStart = harness.Server.ChallengeTriggerRequests;

            AcmePersistentRenewalOutcome awaiting = await renewal.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.AwaitingManualDns, awaiting.Action);
            Assert.Null(awaiting.NextAttemptAt);
            Assert.Equal(0, awaiting.ConsecutiveFailures);
            AcmeOrderWorkflowResult begun = Assert.IsType<AcmeOrderWorkflowResult>(awaiting.Workflow);
            ManualDnsTxtRequest request = Assert.Single(begun.ManualDnsRequests);
            Assert.Equal("_acme-challenge.example.com", request.RecordName);
            Assert.Equal(2, harness.Server.NewOrderRequests);
            Assert.Equal(triggersAtStart, harness.Server.ChallengeTriggerRequests);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Equal(seed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            AcmePendingOrder? pending = await orders.LoadAsync();
            Assert.NotNull(pending);
            Assert.Single(pending!.Plans);

            // Running the scheduler again must not validate automatically or create another order.
            AcmePersistentRenewalOutcome stillWaiting = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.PendingOrderExists, stillWaiting.Action);
            Assert.Equal(AcmeOrderWorkflowStatus.PendingOrderExists, stillWaiting.Workflow!.Status);
            Assert.Equal(2, harness.Server.NewOrderRequests);
            Assert.Equal(triggersAtStart, harness.Server.ChallengeTriggerRequests);
            Assert.Same(oldBundle, harness.Holder.Current);

            // The operator publishes the TXT record and explicitly resumes the persisted order.
            harness.Stores.AddDnsTxt(request.RecordName, request.RecordValue);
            AcmeOrderWorkflowResult resumed = await workflow.ResumeAsync();

            Assert.True(resumed.Succeeded, resumed.Failure?.Message);
            Assert.Same(resumed.Certificate, harness.Holder.Current);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.Equal(triggersAtStart + 1, harness.Server.ChallengeTriggerRequests);
            Assert.Null(await orders.LoadAsync());
            Assert.Equal(resumed.OrderId, (await certificates.LoadAsync())!.OrderId);
            ManualDnsTxtCleanup cleanup = await harness.ManualPrompt.ReadNextCleanupAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(request.RecordName, cleanup.RecordName);
            Assert.Equal(request.RecordValue, cleanup.RecordValue);
            Assert.False(harness.ManualPrompt.HasPendingRequest);

            // Now the certificate is fresh and the renewal runner reports the next window.
            AcmePersistentRenewalOutcome afterRenewal = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.NotDue, afterRenewal.Action);
            Assert.Equal(RenewalSchedule.GetRenewalStart(resumed.Certificate!.NotBefore, resumed.Certificate.NotAfter), afterRenewal.NextAttemptAt);
            Assert.Equal(2, harness.Server.NewOrderRequests);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }
}
