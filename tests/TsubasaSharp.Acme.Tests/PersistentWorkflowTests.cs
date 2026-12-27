using Xunit;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// Exercises the persistent order workflow with real file stores in a per-test directory under
/// the test output folder. "Another process" is simulated by disposing the first client/key
/// handles and building a fresh account-key store, client and workflow over the same directory.
/// Only the in-memory ACME test CA and synthetic keys are used.
/// </summary>
public sealed class PersistentWorkflowTests
{
    private static AcmePersistentOrderRunner CreateWorkflow(
        AcmeHarness harness,
        IEnumerable<IAcmeChallengeSolver> solvers,
        IOrderStore orders,
        ICertificateStore certificates,
        ITlsCertificateInstaller? installer = null,
        AcmeClient? client = null)
    {
        return new AcmePersistentOrderRunner(
            client ?? harness.Client,
            Phase2TestSupport.Registration,
            solvers,
            orders,
            certificates,
            installer ?? harness.Holder,
            harness.Server.CreateTrustRoots(),
            harness.Logger,
            harness.Clock);
    }

    private static async Task<ManualDnsTxtCleanup> ReadCleanupAsync(FakeManualDnsPrompt prompt)
    {
        return await prompt.ReadNextCleanupAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ManualDns_BeginPersistsPlan_NewClientResumes_InstallsAndNotifiesCleanup()
    {
        string dir = Phase2TestSupport.NewStateDirectory("persist-manual");
        try
        {
            using AcmeHarness harness = new();
            using FileAccountKeyStore accountKeys1 = new(dir);
            AcmeAccountKey key1 = await accountKeys1.GetOrCreateAsync(AcmeAccountKey.Generate);
            FilePendingOrderStore orders1 = new(dir);
            FileCertificateStore certificates1 = new(dir);
            AcmeClient client1 = Phase2TestSupport.CreateClient(harness, key1);
            AcmePersistentOrderRunner workflow1 = CreateWorkflow(
                harness,
                [new ManualDns01ChallengeSolver(harness.ManualPrompt)],
                orders1,
                certificates1,
                client: client1);

            AcmeOrderWorkflowResult begun = await workflow1.BeginAsync(["example.com", "www.example.com"], [AcmeChallengeType.Dns01]);

            Assert.Equal(AcmeOrderWorkflowStatus.AwaitingManualDns, begun.Status);
            Assert.Equal(2, begun.ManualDnsRequests.Count);
            Assert.Contains(begun.ManualDnsRequests, request => request.RecordName == "_acme-challenge.example.com");
            Assert.Contains(begun.ManualDnsRequests, request => request.RecordName == "_acme-challenge.www.example.com");
            Assert.All(begun.ManualDnsRequests, request => Assert.False(string.IsNullOrWhiteSpace(request.RecordValue)));
            Assert.Equal(0, harness.Server.ChallengeTriggerRequests);
            Assert.Equal(1, harness.Server.NewOrderRequests);
            Assert.Equal(0, harness.ManualPrompt.WaitCalls);
            Assert.Null(harness.Holder.Current);
            Assert.Null(await certificates1.LoadAsync());

            AcmePendingOrder? pending = await orders1.LoadAsync();
            Assert.NotNull(pending);
            Assert.Equal(begun.OrderId, pending!.OrderId);
            Assert.Equal(key1.Thumbprint, pending.AccountThumbprint);
            Assert.Equal(["example.com", "www.example.com"], pending.Domains);
            Assert.Equal([AcmeChallengeType.Dns01], pending.AllowedChallengeTypes);
            Assert.Equal(2, pending.Plans.Length);
            Assert.All(pending.Plans, plan => Assert.Equal(AcmeChallengeType.Dns01, plan.Type));

            // Starting again while an order is pending must not create a second order.
            AcmeOrderWorkflowResult duplicate = await workflow1.BeginAsync(["example.com"], [AcmeChallengeType.Dns01]);
            Assert.Equal(AcmeOrderWorkflowStatus.PendingOrderExists, duplicate.Status);
            Assert.Equal(begun.OrderId, duplicate.OrderId);
            Assert.Equal(1, harness.Server.NewOrderRequests);

            // The operator publishes the TXT records and the original process goes away.
            foreach (ManualDnsTxtRequest request in begun.ManualDnsRequests)
            {
                harness.Stores.AddDnsTxt(request.RecordName, request.RecordValue);
            }

            key1.Dispose();

            // A second process only has the state directory: it reloads the account key, builds a new
            // ACME client (empty nonce cache), new stores and a new workflow instance.
            using FileAccountKeyStore accountKeys2 = new(dir);
            AcmeAccountKey key2 = await accountKeys2.GetOrCreateAsync(() => throw new InvalidOperationException("A stored account key must be reused."));
            using (key2)
            {
                AcmeClient client2 = Phase2TestSupport.CreateClient(harness, key2);
                FilePendingOrderStore orders2 = new(dir);
                FileCertificateStore certificates2 = new(dir);
                AcmePersistentOrderRunner workflow2 = CreateWorkflow(
                    harness,
                    [new ManualDns01ChallengeSolver(harness.ManualPrompt)],
                    orders2,
                    certificates2,
                    client: client2);

                AcmeOrderWorkflowResult resumed = await workflow2.ResumeAsync();

                Assert.True(resumed.Succeeded, resumed.Failure?.Message);
                Assert.Equal(AcmeOrderWorkflowStatus.Installed, resumed.Status);
                Assert.Equal(begun.OrderId, resumed.OrderId);
                Assert.Same(resumed.Certificate, harness.Holder.Current);
                Assert.Equal(2, harness.Server.ChallengeTriggerRequests);
                Assert.Equal(1, harness.Server.FinalizeRequests);
                Assert.Equal(1, harness.Server.CertificateDownloads);
                Assert.Equal(0, harness.ManualPrompt.WaitCalls);
                Assert.Null(await orders2.LoadAsync());

                AcmeStoredCertificate? stored = await certificates2.LoadAsync();
                Assert.NotNull(stored);
                Assert.Equal(begun.OrderId, stored!.OrderId);
                Assert.Equal(["example.com", "www.example.com"], stored.Domains);
                using TlsCertificateBundle restored = stored.CreateBundle(harness.Clock.Now, harness.Server.CreateTrustRoots());
                Assert.Equal(resumed.Certificate!.Sha256Fingerprint, restored.Sha256Fingerprint);

                ManualDnsTxtCleanup cleanupA = await ReadCleanupAsync(harness.ManualPrompt);
                ManualDnsTxtCleanup cleanupB = await ReadCleanupAsync(harness.ManualPrompt);
                string[] cleanedNames = [cleanupA.RecordName, cleanupB.RecordName];
                Array.Sort(cleanedNames, StringComparer.Ordinal);
                Assert.Equal(["_acme-challenge.example.com", "_acme-challenge.www.example.com"], cleanedNames);
            }
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task FinalizeFailure_RetainsPendingOrderAndOldCertificate_ThenResumeSucceeds()
    {
        string dir = Phase2TestSupport.NewStateDirectory("persist-finalize");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate oldStored = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            AcmePersistentOrderRunner workflow = CreateWorkflow(harness, harness.Solvers, orders, certificates);

            harness.Server.FinalizeFailuresRemaining = 1;
            AcmeOrderWorkflowResult failed = await workflow.BeginAsync(["example.com"], [AcmeChallengeType.Http01]);

            Assert.Equal(AcmeOrderWorkflowStatus.Failed, failed.Status);
            Assert.NotNull(failed.Failure);
            Assert.Equal(AcmeOperationStage.Finalize, failed.Failure!.Stage);
            Assert.Equal("serverInternal", failed.Failure.Code);
            Assert.True(failed.Failure.Retryable);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            Assert.Equal(oldStored.OrderId, (await certificates.LoadAsync())!.OrderId);
            Assert.Equal(oldStored.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            AcmePendingOrder? pending = await orders.LoadAsync();
            Assert.NotNull(pending);
            Assert.Equal(failed.OrderId, pending!.OrderId);
            Assert.Empty(pending.Plans);
            Assert.Equal(2, harness.Server.FinalizeRequests);
            Assert.Equal(1, harness.Server.CertificateDownloads);

            AcmeOrderWorkflowResult resumed = await workflow.ResumeAsync();

            Assert.True(resumed.Succeeded, resumed.Failure?.Message);
            Assert.Equal(failed.OrderId, resumed.OrderId);
            Assert.Equal(3, harness.Server.FinalizeRequests);
            Assert.Equal(2, harness.Server.CertificateDownloads);
            Assert.Same(resumed.Certificate, harness.Holder.Current);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.Null(await orders.LoadAsync());
            AcmeStoredCertificate storedAfterSuccess = (await certificates.LoadAsync())!;
            Assert.Equal(resumed.OrderId, storedAfterSuccess.OrderId);
            Assert.NotEqual(oldStored.CertificateChainPem, storedAfterSuccess.CertificateChainPem);
            Assert.Equal(resumed.Certificate!.Sha256Fingerprint, storedAfterSuccess.CreateBundle(harness.Clock.Now, harness.Server.CreateTrustRoots()).Sha256Fingerprint);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task InstallerRejection_RollsBackStoreAndKeepsOldCertificate_ThenResumeInstalls()
    {
        string dir = Phase2TestSupport.NewStateDirectory("persist-reject");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate oldStored = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            int downloadsBefore = harness.Server.CertificateDownloads;
            bool accept = false;
            DelegateInstaller installer = new(bundle =>
                ValueTask.FromResult(accept ? CertificateInstallResult.Success() : CertificateInstallResult.Rejected("synthetic listener rejection")));
            DelegateInstaller holderInstaller = new(bundle => harness.Holder.InstallAsync(bundle));
            AcmePersistentOrderRunner rejecting = CreateWorkflow(harness, harness.Solvers, orders, certificates, installer: installer);
            AcmePersistentOrderRunner accepting = CreateWorkflow(harness, harness.Solvers, orders, certificates, installer: holderInstaller);

            AcmeOrderWorkflowResult failed = await rejecting.BeginAsync(["example.com"], [AcmeChallengeType.Http01]);

            Assert.Equal(AcmeOrderWorkflowStatus.Failed, failed.Status);
            Assert.Equal(AcmeOperationStage.Install, failed.Failure!.Stage);
            Assert.Equal("install_rejected", failed.Failure.Code);
            Assert.True(failed.Failure.Retryable);
            Assert.Equal(1, installer.Calls);
            Assert.Equal(0, holderInstaller.Calls);
            Assert.Equal(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            AcmeStoredCertificate storedAfterFailure = (await certificates.LoadAsync())!;
            Assert.Equal(oldStored.OrderId, storedAfterFailure.OrderId);
            Assert.Equal(oldStored.CertificateChainPem, storedAfterFailure.CertificateChainPem);
            Assert.Equal(oldStored.PrivateKeyPkcs8Base64, storedAfterFailure.PrivateKeyPkcs8Base64);
            AcmePendingOrder? pending = await orders.LoadAsync();
            Assert.NotNull(pending);
            Assert.Equal(failed.OrderId, pending!.OrderId);
            Assert.Equal(downloadsBefore + 1, harness.Server.CertificateDownloads);

            accept = true;
            AcmeOrderWorkflowResult resumed = await accepting.ResumeAsync();

            Assert.True(resumed.Succeeded, resumed.Failure?.Message);
            Assert.Equal(1, installer.Calls);
            Assert.Equal(1, holderInstaller.Calls);
            Assert.Same(resumed.Certificate, harness.Holder.Current);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.Equal(resumed.OrderId, (await certificates.LoadAsync())!.OrderId);
            Assert.Null(await orders.LoadAsync());
            Assert.Equal(downloadsBefore + 2, harness.Server.CertificateDownloads);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task InstallerException_RollsBackStoreAndKeepsOldCertificate_ThenResumeInstalls()
    {
        string dir = Phase2TestSupport.NewStateDirectory("persist-install-throw");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate oldStored = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            bool crash = true;
            DelegateInstaller crashing = new(bundle => crash
                ? throw new InvalidOperationException("synthetic listener crash")
                : harness.Holder.InstallAsync(bundle));
            AcmePersistentOrderRunner failing = CreateWorkflow(harness, harness.Solvers, orders, certificates, installer: crashing);
            AcmePersistentOrderRunner succeeding = CreateWorkflow(harness, harness.Solvers, orders, certificates);

            AcmeOrderWorkflowResult failed = await failing.BeginAsync(["example.com"], [AcmeChallengeType.Http01]);

            Assert.Equal(AcmeOrderWorkflowStatus.Failed, failed.Status);
            Assert.Equal(AcmeOperationStage.Install, failed.Failure!.Stage);
            Assert.Equal("install_error", failed.Failure.Code);
            Assert.True(failed.Failure.Retryable);
            Assert.Equal(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            AcmeStoredCertificate storedAfterFailure = (await certificates.LoadAsync())!;
            Assert.Equal(oldStored.OrderId, storedAfterFailure.OrderId);
            Assert.Equal(oldStored.CertificateChainPem, storedAfterFailure.CertificateChainPem);
            Assert.NotNull(await orders.LoadAsync());

            crash = false;
            AcmeOrderWorkflowResult resumed = await succeeding.ResumeAsync();

            Assert.True(resumed.Succeeded, resumed.Failure?.Message);
            Assert.Same(resumed.Certificate, harness.Holder.Current);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.Equal(resumed.OrderId, (await certificates.LoadAsync())!.OrderId);
            Assert.Null(await orders.LoadAsync());
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task ManualDns_WrongTxtDuringResume_KeepsOldCertificate_DeletesPendingOrder_AndRetryLaterSucceeds()
    {
        string dir = Phase2TestSupport.NewStateDirectory("persist-manual-fail");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate oldStored = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            int triggersBefore = harness.Server.ChallengeTriggerRequests;
            int finalizesBefore = harness.Server.FinalizeRequests;
            AcmePersistentOrderRunner workflow = CreateWorkflow(
                harness,
                [new ManualDns01ChallengeSolver(harness.ManualPrompt)],
                orders,
                certificates);

            AcmeOrderWorkflowResult begun = await workflow.BeginAsync(["example.com"], [AcmeChallengeType.Dns01]);
            Assert.Equal(AcmeOrderWorkflowStatus.AwaitingManualDns, begun.Status);
            Assert.Same(oldBundle, harness.Holder.Current);

            // The operator forgot to publish the TXT record (or published the wrong value): validation fails.
            AcmeOrderWorkflowResult failed = await workflow.ResumeAsync();

            Assert.Equal(AcmeOrderWorkflowStatus.Failed, failed.Status);
            Assert.Equal(AcmeOperationStage.Challenge, failed.Failure!.Stage);
            Assert.Equal("challenge_failed", failed.Failure.Code);
            Assert.True(failed.Failure.Retryable);
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(1, harness.Holder.Generation);
            AcmeStoredCertificate storedAfterFailure = (await certificates.LoadAsync())!;
            Assert.Equal(oldStored.OrderId, storedAfterFailure.OrderId);
            Assert.Equal(oldStored.CertificateChainPem, storedAfterFailure.CertificateChainPem);
            Assert.Equal(triggersBefore + 1, harness.Server.ChallengeTriggerRequests);
            Assert.Equal(finalizesBefore, harness.Server.FinalizeRequests);
            Assert.Null(await orders.LoadAsync());
            ManualDnsTxtCleanup cleanup = await ReadCleanupAsync(harness.ManualPrompt);
            Assert.Equal(begun.ManualDnsRequests[0].RecordName, cleanup.RecordName);
            Assert.Equal(begun.ManualDnsRequests[0].RecordValue, cleanup.RecordValue);

            // Retry later from scratch after publishing the new TXT value.
            AcmeOrderWorkflowResult second = await workflow.BeginAsync(["example.com"], [AcmeChallengeType.Dns01]);
            Assert.Equal(AcmeOrderWorkflowStatus.AwaitingManualDns, second.Status);
            Assert.NotEqual(begun.OrderId, second.OrderId);
            harness.Stores.AddDnsTxt(second.ManualDnsRequests[0].RecordName, second.ManualDnsRequests[0].RecordValue);

            AcmeOrderWorkflowResult succeeded = await workflow.ResumeAsync();

            Assert.True(succeeded.Succeeded, succeeded.Failure?.Message);
            Assert.Same(succeeded.Certificate, harness.Holder.Current);
            Assert.NotSame(oldBundle, harness.Holder.Current);
            Assert.Equal(2, harness.Holder.Generation);
            Assert.Equal(second.OrderId, (await certificates.LoadAsync())!.OrderId);
            Assert.Null(await orders.LoadAsync());
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task DiscardPendingOrder_NotifiesManualCleanup_KeepsCertificateAndIsIdempotent()
    {
        string dir = Phase2TestSupport.NewStateDirectory("persist-discard");
        try
        {
            using AcmeHarness harness = new();
            FilePendingOrderStore orders = new(dir);
            FileCertificateStore certificates = new(dir);
            AcmeStoredCertificate oldStored = await Phase2TestSupport.SeedCertificateAsync(harness, certificates, "example.com");
            TlsCertificateBundle oldBundle = harness.Holder.Current!;
            int triggersBefore = harness.Server.ChallengeTriggerRequests;
            AcmePersistentOrderRunner workflow = CreateWorkflow(
                harness,
                [new ManualDns01ChallengeSolver(harness.ManualPrompt)],
                orders,
                certificates);

            AcmeOrderWorkflowResult begun = await workflow.BeginAsync(["example.com"], [AcmeChallengeType.Dns01]);
            Assert.Equal(AcmeOrderWorkflowStatus.AwaitingManualDns, begun.Status);
            Assert.True(await workflow.DiscardPendingOrderAsync());
            // The call above discarded it; the next call must be a no-op that returns false.
            Assert.False(await workflow.DiscardPendingOrderAsync());
            ManualDnsTxtCleanup cleanup = await ReadCleanupAsync(harness.ManualPrompt);
            Assert.Equal(begun.ManualDnsRequests[0].RecordName, cleanup.RecordName);
            Assert.Null(await orders.LoadAsync());
            Assert.Same(oldBundle, harness.Holder.Current);
            Assert.Equal(oldStored.CertificateChainPem, (await certificates.LoadAsync())!.CertificateChainPem);
            Assert.Equal(triggersBefore, harness.Server.ChallengeTriggerRequests);
            Assert.False(harness.ManualPrompt.HasPendingCleanup);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }

    [Fact]
    public async Task Resume_WithoutPendingOrder_ReturnsNoPendingOrder_AndTouchesNothing()
    {
        string dir = Phase2TestSupport.NewStateDirectory("persist-empty");
        try
        {
            using AcmeHarness harness = new();
            AcmePersistentOrderRunner workflow = CreateWorkflow(harness, harness.Solvers, new FilePendingOrderStore(dir), new FileCertificateStore(dir));
            AcmeOrderWorkflowResult result = await workflow.ResumeAsync();
            Assert.Equal(AcmeOrderWorkflowStatus.NoPendingOrder, result.Status);
            Assert.Null(result.Failure);
            Assert.Null(harness.Holder.Current);
            Assert.Equal(0, harness.Server.NewOrderRequests);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(dir);
        }
    }
}
