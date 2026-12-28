using System.Net;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Acme.Hosting;
using Xunit;

namespace TsubasaSharp.Acme.Tests;

/// <summary>
/// Opt-in end-to-end tests against a real, isolated Pebble v2.10.3 ACME test CA and
/// pebble-challtestsrv. Set TSUBASA_PEBBLE_EXE and TSUBASA_CHALLTESTSRV_EXE to run them;
/// without those variables the facts are reported as skipped. Only loopback listeners,
/// example.com names, synthetic keys, and Pebble's throwaway CA are used. No production CA, DNS
/// provider, VPN node, or system trust store is touched.
/// </summary>
public sealed class PebbleIntegrationTests
{
    private const string TestUserAgent = "TsubasaSharp.Acme.PebbleTests/0.1";

    private static AcmeAccountRegistration Registration => new()
    {
        ContactEmail = "admin@example.com",
        TermsOfServiceAgreed = true,
    };

    private static AcmeClient CreateClient(PebbleTestEnvironment environment, AcmeAccountKey accountKey)
    {
        return CreateClient(environment.DirectoryUrl, accountKey, environment.HttpClient, TimeProvider.System);
    }

    private static AcmeClient CreateClient(
        Uri directoryUrl,
        AcmeAccountKey accountKey,
        HttpClient httpClient,
        TimeProvider timeProvider)
    {
        return new AcmeClient(new AcmeClientOptions
        {
            DirectoryUrl = directoryUrl,
            AccountKey = accountKey,
            Transport = new HttpClientAcmeTransport(httpClient),
            Waiter = SystemAcmeWaiter.Instance,
            TimeProvider = timeProvider,
            Retry = new AcmeRetryOptions
            {
                MaxRetryAfterRetries = 1,
                BaseDelay = TimeSpan.FromMilliseconds(100),
                MaxDelay = TimeSpan.FromSeconds(2),
                JitterFraction = 0.1,
            },
            Polling = new AcmePollingOptions
            {
                DefaultInterval = TimeSpan.FromMilliseconds(150),
                MaxDelay = TimeSpan.FromSeconds(1),
                MaxPolls = 80,
            },
            JitterSource = () => 0.5,
            RequestTimeout = TimeSpan.FromSeconds(10),
            UserAgent = TestUserAgent,
        });
    }

    private static string DescribeFailure(AcmeFailure? failure)
    {
        return failure is null ? "The ACME operation did not produce a certificate." : $"{failure.Stage}/{failure.Code} (retryable={failure.Retryable}): {failure.Message}";
    }

    private static X509Certificate2Collection Trust(PebbleTestEnvironment environment)
    {
        // Keep an independent certificate handle so a test may stop Pebble before restoring a
        // stored bundle from disk at a later clock value.
        return [X509CertificateLoader.LoadCertificate(environment.RootCertificate.RawData)];
    }

    [PebbleFact]
    public async Task Http01_RealPebble_OrderChallengeFinalizeDownloadAndInstall()
    {
        using AcmeChallengeRegistry registry = new();
        await using AcmeHttp01Server listener = new(registry, IPAddress.Loopback);
        await listener.StartAsync();
        int httpPort = Assert.Single(listener.Endpoints).Port;
        await using PebbleTestEnvironment environment = await PebbleTestEnvironment.StartAsync(httpPort, PebbleTestEnvironment.FindFreePort());
        using AcmeAccountKey accountKey = AcmeAccountKey.Generate();
        AcmeClient client = CreateClient(environment, accountKey);
        using TlsCertificateHolder holder = new();
        X509Certificate2Collection roots = Trust(environment);
        RecordingLogger logger = new();
        AcmeCertificateManager manager = new(
            client,
            Registration,
            [new Http01RegistryChallengeSolver(registry)],
            holder,
            trustedRoots: roots,
            logger: logger,
            timeProvider: TimeProvider.System);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com", "www.example.com"], [AcmeChallengeType.Http01])
            .WaitAsync(TimeSpan.FromSeconds(60));

        Assert.True(result.Succeeded, DescribeFailure(result.Failure));
        Assert.Equal(AcmeOrderStatus.Valid, result.Order?.Status);
        Assert.NotNull(result.Certificate);
        Assert.Same(result.Certificate, holder.Current);
        Assert.Equal(1, holder.Generation);
        Assert.Equal(
            ["example.com", "www.example.com"],
            result.Certificate!.Domains.OrderBy(domain => domain, StringComparer.Ordinal).ToArray());
        Assert.Equal("valid", result.Order!.Status.ToString().ToLowerInvariant());
        Assert.Equal(0, registry.ActiveHttp01Count);
        Assert.NotNull(result.CertificateUrl);
        Assert.NotNull(result.OrderUrl);
        Assert.NotNull(result.AccountUrl);
    }

    [PebbleFact]
    public async Task TlsAlpn01_RealPebble_ValidatesNegotiatedCertificateOverAcmeTlsAlpn()
    {
        using AcmeChallengeRegistry registry = new();
        await using AcmeTlsAlpn01Server listener = new(registry, IPAddress.Loopback);
        await listener.StartAsync();
        int tlsPort = listener.Endpoint!.Port;
        await using PebbleTestEnvironment environment = await PebbleTestEnvironment.StartAsync(PebbleTestEnvironment.FindFreePort(), tlsPort);
        using AcmeAccountKey accountKey = AcmeAccountKey.Generate();
        AcmeClient client = CreateClient(environment, accountKey);
        using TlsCertificateHolder holder = new();
        X509Certificate2Collection roots = Trust(environment);
        AcmeCertificateManager manager = new(
            client,
            Registration,
            [new TlsAlpn01RegistryChallengeSolver(registry)],
            holder,
            trustedRoots: roots,
            logger: new RecordingLogger(),
            timeProvider: TimeProvider.System);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com"], [AcmeChallengeType.TlsAlpn01])
            .WaitAsync(TimeSpan.FromSeconds(60));

        Assert.True(result.Succeeded, DescribeFailure(result.Failure));
        Assert.NotNull(result.Certificate);
        Assert.Same(result.Certificate, holder.Current);
        Assert.Equal(["example.com"], result.Certificate!.Domains);
        Assert.Equal(AcmeOrderStatus.Valid, result.Order?.Status);
        Assert.Equal(0, registry.ActiveTlsAlpn01Count);
    }

    [PebbleFact]
    public async Task Dns01_WildcardAndApex_ThroughCloudflareAdapterAndLocalChallengeDns()
    {
        await using PebbleTestEnvironment environment = await PebbleTestEnvironment.StartAsync(
            PebbleTestEnvironment.FindFreePort(),
            PebbleTestEnvironment.FindFreePort());
        using FakeCloudflareDnsApi cloudflareApi = new(environment.SetTxtAsync, environment.ClearTxtAsync);
        using HttpClient cloudflareHttp = new(cloudflareApi, disposeHandler: false);
        EnvironmentCloudflareCredentialProvider credentials = new(
            "TSUBASA_TEST_CLOUDFLARE_PEBBLE_TOKEN",
            _ => FakeCloudflareDnsApi.ApiToken);
        CloudflareDns01Provider dnsProvider = new(
            cloudflareHttp,
            credentials,
            new CloudflareDns01ProviderOptions
            {
                ApiBaseUrl = new Uri(FakeCloudflareDnsApi.ApiBaseUrl),
                RequestTimeout = TimeSpan.FromSeconds(5),
                MaxRetryAttempts = 0,
                UserAgent = TestUserAgent,
            },
            SystemAcmeWaiter.Instance,
            new RecordingLogger(),
            () => 0.5,
            TimeProvider.System);
        Dns01ProviderChallengeSolver dnsSolver = new(
            dnsProvider,
            new Dns01PropagationOptions
            {
                WaitForRecord = true,
                PollInterval = TimeSpan.FromMilliseconds(40),
                MaxPolls = 50,
                RecordTtl = TimeSpan.FromSeconds(60),
            },
            new RecordingLogger(),
            SystemAcmeWaiter.Instance);
        using AcmeAccountKey accountKey = AcmeAccountKey.Generate();
        AcmeClient client = CreateClient(environment, accountKey);
        using TlsCertificateHolder holder = new();
        X509Certificate2Collection roots = Trust(environment);
        AcmeCertificateManager manager = new(
            client,
            Registration,
            [dnsSolver],
            holder,
            trustedRoots: roots,
            logger: new RecordingLogger(),
            timeProvider: TimeProvider.System);

        AcmeObtainResult result = await manager.ObtainAsync(["example.com", "*.example.com"], [AcmeChallengeType.Dns01])
            .WaitAsync(TimeSpan.FromSeconds(60));

        Assert.True(result.Succeeded, DescribeFailure(result.Failure));
        Assert.NotNull(result.Certificate);
        Assert.Same(result.Certificate, holder.Current);
        Assert.Contains("example.com", result.Certificate!.Domains);
        Assert.Contains("*.example.com", result.Certificate.Domains);
        Assert.Equal(0, cloudflareApi.UnauthorizedRequests);
        Assert.True(cloudflareApi.ZoneRequests >= 1);
        Assert.True(cloudflareApi.CreateRequests >= 2, "Expected one TXT create per DNS-01 authorization.");
        Assert.Equal(cloudflareApi.CreateRequests, cloudflareApi.DeleteRequests);
        Assert.Equal(0, cloudflareApi.RecordCount);
    }

    [PebbleFact]
    public async Task PersistentManualDns_RestartResumesPendingOrder_InstallsAndRequestsCleanup()
    {
        string stateDirectory = Phase2TestSupport.NewStateDirectory("pebble-manual");
        try
        {
            await using PebbleTestEnvironment environment = await PebbleTestEnvironment.StartAsync(
                PebbleTestEnvironment.FindFreePort(),
                PebbleTestEnvironment.FindFreePort());
            string orderId;
            ManualDnsTxtRequest[] requests;

            // First process: create the order and persist the TXT plan, then exit with no
            // certificate installed and no challenge triggered.
            using (FileAccountKeyStore accountKeys = new(stateDirectory))
            {
                AcmeAccountKey firstKey = await accountKeys.GetOrCreateAsync(AcmeAccountKey.Generate);
                try
                {
                    AcmeClient firstClient = CreateClient(environment, firstKey);
                    using TlsCertificateHolder firstHolder = new();
                    X509Certificate2Collection firstRoots = Trust(environment);
                    FakeManualDnsPrompt firstPrompt = new();
                    FilePendingOrderStore firstOrders = new(stateDirectory);
                    FileCertificateStore firstCertificates = new(stateDirectory);
                    AcmePersistentOrderRunner firstWorkflow = new(
                        firstClient,
                        Registration,
                        [new ManualDns01ChallengeSolver(firstPrompt)],
                        firstOrders,
                        firstCertificates,
                        firstHolder,
                        firstRoots,
                        new RecordingLogger(),
                        TimeProvider.System);

                    AcmeOrderWorkflowResult begun = await firstWorkflow.BeginAsync(
                        ["example.com", "www.example.com"],
                        [AcmeChallengeType.Dns01]).WaitAsync(TimeSpan.FromSeconds(60));

                    Assert.Equal(AcmeOrderWorkflowStatus.AwaitingManualDns, begun.Status);
                    Assert.True(begun.Failure is null, DescribeFailure(begun.Failure));
                    Assert.Equal(2, begun.ManualDnsRequests.Count);
                    Assert.Equal(0, firstPrompt.WaitCalls);
                    Assert.Null(firstHolder.Current);
                    Assert.Null(await firstCertificates.LoadAsync());
                    AcmePendingOrder? pending = await firstOrders.LoadAsync();
                    Assert.NotNull(pending);
                    Assert.Equal(begun.OrderId, pending!.OrderId);
                    Assert.Equal(2, pending.Plans.Length);
                    orderId = begun.OrderId!;
                    requests = begun.ManualDnsRequests.ToArray();
                }
                finally
                {
                    firstKey.Dispose();
                }
            }

            // The operator publishes exactly the persisted TXT values in test DNS.
            foreach (ManualDnsTxtRequest request in requests)
            {
                await environment.SetTxtAsync(request.RecordName, request.RecordValue);
            }

            // Second process: only the state directory and the published TXT records survive.
            using (FileAccountKeyStore accountKeys = new(stateDirectory))
            {
                AcmeAccountKey secondKey = await accountKeys.GetOrCreateAsync(
                    () => throw new InvalidOperationException("A saved account key must be reused."));
                try
                {
                    AcmeClient secondClient = CreateClient(environment, secondKey);
                    using TlsCertificateHolder secondHolder = new();
                    X509Certificate2Collection secondRoots = Trust(environment);
                    FakeManualDnsPrompt secondPrompt = new();
                    FilePendingOrderStore secondOrders = new(stateDirectory);
                    FileCertificateStore secondCertificates = new(stateDirectory);
                    AcmePersistentOrderRunner secondWorkflow = new(
                        secondClient,
                        Registration,
                        [new ManualDns01ChallengeSolver(secondPrompt)],
                        secondOrders,
                        secondCertificates,
                        secondHolder,
                        secondRoots,
                        new RecordingLogger(),
                        TimeProvider.System);

                    AcmeOrderWorkflowResult resumed = await secondWorkflow.ResumeAsync()
                        .WaitAsync(TimeSpan.FromSeconds(60));

                    Assert.True(resumed.Succeeded, DescribeFailure(resumed.Failure));
                    Assert.Equal(AcmeOrderWorkflowStatus.Installed, resumed.Status);
                    Assert.Equal(orderId, resumed.OrderId);
                    Assert.NotNull(resumed.Certificate);
                    Assert.Same(resumed.Certificate, secondHolder.Current);
                    Assert.Equal(0, secondPrompt.WaitCalls);
                    Assert.Null(await secondOrders.LoadAsync());
                    AcmeStoredCertificate? stored = await secondCertificates.LoadAsync();
                    Assert.NotNull(stored);
                    Assert.Equal(orderId, stored!.OrderId);
                    Assert.Equal(
                        ["example.com", "www.example.com"],
                        stored.Domains.OrderBy(domain => domain, StringComparer.Ordinal).ToArray());

                    List<ManualDnsTxtCleanup> cleanups = [];
                    for (int index = 0; index < requests.Length; index++)
                    {
                        cleanups.Add(await secondPrompt.ReadNextCleanupAsync().AsTask()
                            .WaitAsync(TimeSpan.FromSeconds(5)));
                    }

                    Assert.Equal(
                        requests.Select(request => request.RecordName).OrderBy(name => name, StringComparer.Ordinal),
                        cleanups.Select(cleanup => cleanup.RecordName).OrderBy(name => name, StringComparer.Ordinal));
                    Assert.False(secondPrompt.HasPendingRequest);
                }
                finally
                {
                    secondKey.Dispose();
                }
            }

            foreach (ManualDnsTxtRequest request in requests)
            {
                await environment.ClearTxtAsync(request.RecordName);
            }
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(stateDirectory);
        }
    }

    [PebbleFact]
    public async Task Renewal_WhenCaUnavailable_RetainsOldCertificate_AndPersistsBackoffAcrossRestart()
    {
        string stateDirectory = Phase2TestSupport.NewStateDirectory("pebble-renewal");
        try
        {
            using AcmeChallengeRegistry registry = new();
            await using AcmeHttp01Server listener = new(registry, IPAddress.Loopback);
            await listener.StartAsync();
            int httpPort = Assert.Single(listener.Endpoints).Port;
            PebbleTestEnvironment environment = await PebbleTestEnvironment.StartAsync(
                httpPort,
                PebbleTestEnvironment.FindFreePort());
            Uri directoryUrl = environment.DirectoryUrl;
            using AcmeAccountKey accountKey = AcmeAccountKey.Generate();
            using TlsCertificateHolder holder = new();
            X509Certificate2Collection roots = [];
            TlsCertificateBundle oldCertificate = null!;
            FixedTimeProvider clock = null!;
            string initialOrderId = string.Empty;
            try
            {
                roots = Trust(environment);
                AcmeClient initialClient = CreateClient(environment, accountKey);
                AcmeCertificateManager initialManager = new(
                    initialClient,
                    Registration,
                    [new Http01RegistryChallengeSolver(registry)],
                    holder,
                    trustedRoots: roots,
                    logger: new RecordingLogger(),
                    timeProvider: TimeProvider.System);
                AcmeObtainResult initial = await initialManager.ObtainAsync(["example.com"], [AcmeChallengeType.Http01])
                    .WaitAsync(TimeSpan.FromSeconds(60));

                Assert.True(initial.Succeeded, DescribeFailure(initial.Failure));
                Assert.NotNull(initial.Certificate);
                Assert.Same(initial.Certificate, holder.Current);
                oldCertificate = holder.Current!;
                initialOrderId = new Uri(Assert.IsType<string>(initial.OrderUrl)).Segments[^1].Trim('/');
                clock = new FixedTimeProvider(oldCertificate.NotAfter - TimeSpan.FromMinutes(1));
            }
            finally
            {
                await environment.DisposeAsync();
            }

            // Time is now inside the renewal window with fraction 1.0. Pebble is gone, so the
            // next ACME call targets a closed loopback port and fails at the transport layer.
            Assert.True(oldCertificate.NotBefore < clock.Now);
            Assert.True(clock.Now < oldCertificate.NotAfter);
            FileCertificateStore certificates = new(stateDirectory);
            AcmeStoredCertificate storedOld = AcmeStoredCertificate.FromBundle(
                oldCertificate,
                initialOrderId,
                DateTimeOffset.UtcNow);
            await certificates.SaveAsync(storedOld);
            FilePendingOrderStore orders = new(stateDirectory);
            FileRenewalStateStore states = new(stateDirectory);
            AcmeRetryOptions retry = new()
            {
                BaseDelay = TimeSpan.FromSeconds(30),
                MaxDelay = TimeSpan.FromMinutes(10),
                JitterFraction = 0.2,
            };

            AcmePersistentRenewalOutcome first;
            using (HttpClient unavailableHttp = new(new HttpClientHandler { UseProxy = false })
            {
                Timeout = TimeSpan.FromSeconds(5),
            })
            {
                AcmeClient unavailableClient = CreateClient(directoryUrl, accountKey, unavailableHttp, clock);
                AcmePersistentOrderRunner workflow = new(
                    unavailableClient,
                    Registration,
                    [new Http01RegistryChallengeSolver(registry)],
                    orders,
                    certificates,
                    holder,
                    roots,
                    new RecordingLogger(),
                    clock);
                AcmePersistentRenewalRunner renewal = new(
                    workflow,
                    orders,
                    certificates,
                    ["example.com"],
                    [AcmeChallengeType.Http01],
                    retry,
                    clock,
                    new RecordingLogger(),
                    () => 0.5,
                    renewBeforeFraction: 1.0,
                    states,
                    new FileRenewalLeaseProvider(stateDirectory));
                first = await renewal.RunOnceAsync().WaitAsync(TimeSpan.FromSeconds(60));
            }

            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, first.Action);
            Assert.Equal(1, first.ConsecutiveFailures);
            Assert.NotNull(first.NextAttemptAt);
            Assert.True(first.NextAttemptAt > clock.Now);
            Assert.NotNull(first.RetryDelay);
            Assert.Equal(first.NextAttemptAt!.Value - clock.Now, first.RetryDelay!.Value);
            Assert.NotNull(first.Workflow);
            Assert.Equal(AcmeOrderWorkflowStatus.Failed, first.Workflow!.Status);
            Assert.NotNull(first.Workflow.Failure);
            Assert.True(first.Workflow.Failure!.Retryable);
            Assert.Null(await orders.LoadAsync());
            Assert.Same(oldCertificate, holder.Current);
            Assert.Equal(1, holder.Generation);
            AcmeStoredCertificate? afterFailure = await certificates.LoadAsync();
            Assert.NotNull(afterFailure);
            Assert.Equal(initialOrderId, afterFailure!.OrderId);
            Assert.Equal(oldCertificate.CertificateChainPem, afterFailure.CertificateChainPem);
            AcmeRenewalState? persistedFailure = await states.LoadAsync();
            Assert.NotNull(persistedFailure);
            Assert.Equal(1, persistedFailure!.ConsecutiveFailures);
            Assert.Equal(first.NextAttemptAt, persistedFailure.NextAttemptAt);
            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, persistedFailure.LastOutcome);
            Assert.Equal(clock.Now, persistedFailure.LastFailureAt);
            Assert.Equal(clock.Now, persistedFailure.LastAttemptAt);
            Assert.Null(persistedFailure.LastSuccessAt);

            // Simulate a new process: rebuild the old bundle from disk, a fresh holder, client,
            // workflow, renewal runner, state store and lease provider, all at the same clock.
            AcmeStoredCertificate reloaded = (await certificates.LoadAsync())!;
            TlsCertificateBundle restoredOld = reloaded.CreateBundle(clock.Now, roots);
            using TlsCertificateHolder restartedHolder = new();
            await restartedHolder.InstallAsync(restoredOld);
            AcmePersistentRenewalOutcome second;
            using (HttpClient unavailableHttp2 = new(new HttpClientHandler { UseProxy = false })
            {
                Timeout = TimeSpan.FromSeconds(5),
            })
            {
                AcmeClient unavailableClient2 = CreateClient(directoryUrl, accountKey, unavailableHttp2, clock);
                AcmePersistentOrderRunner workflow2 = new(
                    unavailableClient2,
                    Registration,
                    [new Http01RegistryChallengeSolver(registry)],
                    new FilePendingOrderStore(stateDirectory),
                    new FileCertificateStore(stateDirectory),
                    restartedHolder,
                    roots,
                    new RecordingLogger(),
                    clock);
                AcmePersistentRenewalRunner renewal2 = new(
                    workflow2,
                    new FilePendingOrderStore(stateDirectory),
                    new FileCertificateStore(stateDirectory),
                    ["example.com"],
                    [AcmeChallengeType.Http01],
                    retry,
                    clock,
                    new RecordingLogger(),
                    () => 0.5,
                    1.0,
                    new FileRenewalStateStore(stateDirectory),
                    new FileRenewalLeaseProvider(stateDirectory));
                second = await renewal2.RunOnceAsync().WaitAsync(TimeSpan.FromSeconds(60));
            }

            Assert.Equal(AcmePersistentRenewalAction.NotDue, second.Action);
            Assert.Equal(1, second.ConsecutiveFailures);
            Assert.Equal(first.NextAttemptAt, second.NextAttemptAt);
            Assert.Equal(first.NextAttemptAt!.Value - clock.Now, second.RetryDelay);
            Assert.Null(second.Workflow);
            Assert.Same(restoredOld, restartedHolder.Current);
            Assert.Equal(1, restartedHolder.Generation);
            Assert.Equal(oldCertificate.Sha256Fingerprint, restartedHolder.Current!.Sha256Fingerprint);
            Assert.Equal(initialOrderId, (await certificates.LoadAsync())!.OrderId);
            Assert.Null(await orders.LoadAsync());
            AcmeRenewalState? unchanged = await states.LoadAsync();
            Assert.NotNull(unchanged);
            Assert.Equal(1, unchanged!.ConsecutiveFailures);
            Assert.Equal(first.NextAttemptAt, unchanged.NextAttemptAt);
        }
        finally
        {
            Phase2TestSupport.DeleteDirectoryIfExists(stateDirectory);
        }
    }
}
