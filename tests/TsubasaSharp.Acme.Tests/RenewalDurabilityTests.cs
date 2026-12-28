using Xunit;

namespace TsubasaSharp.Acme.Tests;

public sealed class RenewalDurabilityTests
{
    private static AcmePersistentOrderRunner CreateWorkflow(AcmeHarness harness, IOrderStore orders, ICertificateStore certificates)
    {
        return new AcmePersistentOrderRunner(
            harness.Client,
            Phase2TestSupport.Registration,
            harness.Solvers,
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
        IAcmeRenewalStateStore stateStore,
        IAcmeRenewalLeaseProvider leaseProvider)
    {
        return new AcmePersistentRenewalRunner(
            workflow,
            orders,
            certificates,
            ["example.com"],
            [AcmeChallengeType.Http01],
            new AcmeRetryOptions { BaseDelay = TimeSpan.FromSeconds(30), MaxDelay = TimeSpan.FromMinutes(10), JitterFraction = 0.2 },
            harness.Clock,
            harness.Logger,
            () => harness.Options.JitterSample,
            RenewalSchedule.DefaultRenewBeforeFraction,
            stateStore,
            leaseProvider);
    }

    [Fact]
    public async Task FileRenewalStateStore_RoundTripsMetadata_RejectsUnknownOrCorruptContent_AndDeletes()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renewal-state");
        try
        {
            FileRenewalStateStore store = new(dir);
            Assert.Null(await store.LoadAsync());
            DateTimeOffset now = new(2030, 1, 2, 3, 4, 5, TimeSpan.Zero);
            AcmeRenewalState state = new()
            {
                Domains = ["example.com"],
                ConsecutiveFailures = 2,
                NextAttemptAt = now.AddMinutes(5),
                LastAttemptAt = now,
                LastSuccessAt = now.AddDays(-30),
                LastFailureAt = now,
                LastOutcome = AcmePersistentRenewalAction.FailedRetained,
                LastErrorStage = AcmeOperationStage.Order,
                LastErrorCode = "rateLimited",
            };

            await store.SaveAsync(state);
            AcmeRenewalState? loaded = await store.LoadAsync();

            Assert.NotNull(loaded);
            Assert.Equal(AcmeRenewalState.CurrentVersion, loaded.Version);
            Assert.Equal(state.Domains, loaded.Domains);
            Assert.Equal(2, loaded.ConsecutiveFailures);
            Assert.Equal(state.NextAttemptAt, loaded.NextAttemptAt);
            Assert.Equal(state.LastAttemptAt, loaded.LastAttemptAt);
            Assert.Equal(state.LastSuccessAt, loaded.LastSuccessAt);
            Assert.Equal(state.LastFailureAt, loaded.LastFailureAt);
            Assert.Equal(state.LastOutcome, loaded.LastOutcome);
            Assert.Equal(state.LastErrorStage, loaded.LastErrorStage);
            Assert.Equal(state.LastErrorCode, loaded.LastErrorCode);

            string json = await File.ReadAllTextAsync(store.FilePath);
            Assert.DoesNotContain("PRIVATE", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("token", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("challenge", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("key", json, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("\"rateLimited\"", json, StringComparison.Ordinal);

            // Unknown fields (for example someone accidentally adding key material) must fail closed.
            await File.WriteAllTextAsync(store.FilePath, json.TrimEnd('}') + ",\"certificatePrivateKey\":\"unexpected\"}");
            await Assert.ThrowsAnyAsync<AcmeStateException>(async () => await store.LoadAsync());
            await Assert.ThrowsAnyAsync<AcmeStateException>(async () => await store.SaveAsync(state));
            Assert.Contains("unexpected", await File.ReadAllTextAsync(store.FilePath), StringComparison.Ordinal);

            await store.DeleteAsync();
            Assert.Null(await store.LoadAsync());
            Assert.False(File.Exists(store.FilePath));
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FileRenewalLeaseProvider_IsExclusiveAcrossProviders_AndReleasesWithoutDeletingLockFile()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renewal-lease");
        try
        {
            FileRenewalLeaseProvider first = new(dir);
            FileRenewalLeaseProvider second = new(dir);
            using (IAcmeRenewalLease? held = first.TryAcquire())
            {
                Assert.NotNull(held);
                Assert.Null(first.TryAcquire());
                Assert.Null(second.TryAcquire());
                Assert.True(File.Exists(first.LockFilePath));
            }

            using (IAcmeRenewalLease? reacquired = second.TryAcquire())
            {
                Assert.NotNull(reacquired);
                Assert.Null(first.TryAcquire());
            }

            Assert.True(File.Exists(first.LockFilePath));
            using (IAcmeRenewalLease? final = first.TryAcquire())
            {
                Assert.NotNull(final);
                final.Dispose();
                final.Dispose();
                using IAcmeRenewalLease? afterRelease = second.TryAcquire();
                Assert.NotNull(afterRelease);
                Assert.Null(first.TryAcquire());
            }
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task Renewal_RateLimitBackoffSurvivesNewRunnerInstances_ThenRecoversAndPersistsSuccess()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renewal-restart");
        try
        {
            using AcmeHarness harness = new(options => options.Retry = new AcmeRetryOptions { MaxRetryAfterRetries = 0 });
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            harness.Clock.Set(RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter));
            DateTimeOffset dueAt = harness.Clock.Now;
            harness.Server.RateLimitNewOrderResponses = 1;
            harness.Server.RateLimitRetryAfterSeconds = 12;
            FileRenewalStateStore stateStore = new(dir);
            FileRenewalLeaseProvider leaseProvider = new(dir);
            AcmePersistentRenewalRunner first = CreateRenewal(harness, CreateWorkflow(harness, orders, certificates), orders, certificates, stateStore, leaseProvider);

            AcmePersistentRenewalOutcome failed = await first.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, failed.Action);
            Assert.Equal(1, failed.ConsecutiveFailures);
            AcmeFailure failure = Assert.IsType<AcmeFailure>(failed.Workflow!.Failure);
            Assert.Equal("rateLimited", failure.Code);
            TimeSpan expectedDelay = new AcmeRetryPolicy(new AcmeRetryOptions { BaseDelay = TimeSpan.FromSeconds(30), MaxDelay = TimeSpan.FromMinutes(10), JitterFraction = 0.2 })
                .ComputeDelay(1, TimeSpan.FromSeconds(12), harness.Options.JitterSample);
            Assert.Equal(expectedDelay, failed.RetryDelay);
            DateTimeOffset expectedNext = dueAt + expectedDelay;
            Assert.Equal(expectedNext, failed.NextAttemptAt);
            AcmeRenewalState? persistedFailure = await stateStore.LoadAsync();
            Assert.NotNull(persistedFailure);
            Assert.Equal(1, persistedFailure.ConsecutiveFailures);
            Assert.Equal(expectedNext, persistedFailure.NextAttemptAt);
            Assert.Equal(dueAt, persistedFailure.LastAttemptAt);
            Assert.Equal(dueAt, persistedFailure.LastFailureAt);
            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, persistedFailure.LastOutcome);
            Assert.Equal(AcmeOperationStage.Order, persistedFailure.LastErrorStage);
            Assert.Equal("rateLimited", persistedFailure.LastErrorCode);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Equal(seed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            int ordersAfterFailure = harness.Server.NewOrderRequests;

            // Simulate a process restart: fresh workflow, store wrappers, lease and renewal runner.
            AcmePersistentRenewalRunner restarted = CreateRenewal(
                harness,
                CreateWorkflow(harness, new FilePendingOrderStore(dir), new FileCertificateStore(dir)),
                new FilePendingOrderStore(dir),
                new FileCertificateStore(dir),
                new FileRenewalStateStore(dir),
                new FileRenewalLeaseProvider(dir));
            AcmePersistentRenewalOutcome gated = await restarted.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.NotDue, gated.Action);
            Assert.Equal(1, gated.ConsecutiveFailures);
            Assert.Equal(expectedNext, gated.NextAttemptAt);
            Assert.Null(gated.Workflow);
            Assert.Equal(ordersAfterFailure, harness.Server.NewOrderRequests);
            Assert.Same(oldBundle, harness.Holder.Current);
            IAcmeRenewalLease? freeLease = leaseProvider.TryAcquire();
            Assert.NotNull(freeLease);
            freeLease.Dispose();

            harness.Clock.Set(expectedNext);
            AcmePersistentRenewalOutcome recovered = await restarted.RunOnceAsync();

            Assert.Equal(AcmePersistentRenewalAction.Installed, recovered.Action);
            Assert.Equal(0, recovered.ConsecutiveFailures);
            Assert.Equal(ordersAfterFailure + 1, harness.Server.NewOrderRequests);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            TlsCertificateBundle renewed = Assert.IsType<TlsCertificateBundle>(recovered.Workflow!.Certificate);
            Assert.Same(renewed, harness.Holder.Current);
            Assert.Equal(renewed.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            DateTimeOffset expectedRenewal = RenewalSchedule.GetRenewalStart(renewed.NotBefore, renewed.NotAfter);
            Assert.Equal(expectedRenewal, recovered.NextAttemptAt);
            AcmeRenewalState? persistedSuccess = await stateStore.LoadAsync();
            Assert.NotNull(persistedSuccess);
            Assert.Equal(0, persistedSuccess.ConsecutiveFailures);
            Assert.Equal(expectedRenewal, persistedSuccess.NextAttemptAt);
            Assert.Equal(harness.Clock.Now, persistedSuccess.LastAttemptAt);
            Assert.Equal(harness.Clock.Now, persistedSuccess.LastSuccessAt);
            Assert.Equal(AcmePersistentRenewalAction.Installed, persistedSuccess.LastOutcome);
            Assert.Null(persistedSuccess.LastErrorStage);
            Assert.Null(persistedSuccess.LastErrorCode);
            Assert.Equal(dueAt, persistedSuccess.LastFailureAt);

            // A third runner instance sees the persisted schedule and does not contact the CA early.
            AcmePersistentRenewalRunner afterRestart = CreateRenewal(
                harness, CreateWorkflow(harness, orders, certificates), orders, certificates, new FileRenewalStateStore(dir), leaseProvider);
            AcmePersistentRenewalOutcome notDue = await afterRestart.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.NotDue, notDue.Action);
            Assert.Equal(expectedRenewal, notDue.NextAttemptAt);
            Assert.Equal(ordersAfterFailure + 1, harness.Server.NewOrderRequests);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task Renewal_LeaseHeldByAnotherProcess_ReturnsAlreadyRunning_WithoutTouchingStateOrCertificate()
    {
        string dir = Phase2TestSupport.NewStateDirectory("renewal-busy");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate seed = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            harness.Clock.Set(RenewalSchedule.GetRenewalStart(seed.NotBefore, seed.NotAfter));
            FileRenewalStateStore stateStore = new(dir);
            FileRenewalLeaseProvider leaseProvider = new(dir);
            AcmeRenewalState seededState = new()
            {
                Domains = ["example.com"],
                ConsecutiveFailures = 3,
                NextAttemptAt = harness.Clock.Now.AddMinutes(-1),
                LastOutcome = AcmePersistentRenewalAction.FailedRetained,
                LastErrorStage = AcmeOperationStage.Order,
                LastErrorCode = "serverInternal",
            };
            await stateStore.SaveAsync(seededState);
            AcmePersistentRenewalRunner renewal = CreateRenewal(harness, CreateWorkflow(harness, orders, certificates), orders, certificates, stateStore, leaseProvider);
            int newOrdersBefore = harness.Server.NewOrderRequests;

            using (IAcmeRenewalLease? externalOwner = leaseProvider.TryAcquire())
            {
                Assert.NotNull(externalOwner);
                AcmePersistentRenewalOutcome busy = await renewal.RunOnceAsync();
                Assert.Equal(AcmePersistentRenewalAction.AlreadyRunning, busy.Action);
                Assert.False(busy.Succeeded);
                Assert.Null(busy.Workflow);
                Assert.Null(busy.NextAttemptAt);
                Assert.Null(busy.RetryDelay);
                Assert.Equal(0, busy.ConsecutiveFailures);
                Assert.Equal(newOrdersBefore, harness.Server.NewOrderRequests);
                Assert.Same(oldBundle, harness.Holder.Current);
                Assert.Equal(1, harness.Holder.Generation);
                AcmeRenewalState? untouched = await stateStore.LoadAsync();
                Assert.NotNull(untouched);
                Assert.Equal(3, untouched.ConsecutiveFailures);
                Assert.Equal(seededState.NextAttemptAt, untouched.NextAttemptAt);
            }

            AcmePersistentRenewalOutcome afterRelease = await renewal.RunOnceAsync();
            Assert.Equal(AcmePersistentRenewalAction.Installed, afterRelease.Action);
            Assert.Equal(2, harness.Holder.Generation);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }
}
