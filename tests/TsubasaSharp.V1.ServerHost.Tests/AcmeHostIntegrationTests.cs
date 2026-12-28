using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Acme;
using TsubasaSharp.Acme.Tests;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;

namespace TsubasaSharp.V1.ServerHost.Tests;

public sealed class AcmeHostIntegrationTests
{
    private const string AccountSecretName = "ACME_HOST_TEST_ACCOUNT";

    private static int FreePort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static (AcmeCertificateConfig Certificate, InMemorySecretResolver Resolver) CreateAcmeConfig(TestDirectory directory, AcmeChallengeConfig challenges)
    {
        using AcmeAccountKey key = AcmeAccountKey.Generate();
        string secret = Convert.ToBase64String(key.ExportPkcs8());
        var resolver = new InMemorySecretResolver().AddEnvironment(AccountSecretName, secret);
        var config = new AcmeCertificateConfig
        {
            Account = new SecretReference(SecretReferenceKind.Environment, new SecretValue(AccountSecretName)),
            DirectoryUrl = MockAcmeServer.DirectoryUrl.ToString(),
            ContactEmail = "acme-host-test@example.invalid",
            TermsOfServiceAgreed = true,
            AllowIssuance = true,
            StateDirectory = Path.Combine(directory.Root, "state"),
            Challenges = challenges,
            Renewal = new AcmeRenewalConfig { CheckIntervalSeconds = 3600, RenewBeforeFraction = 1.0 / 3.0 },
        };
        return (config, resolver);
    }

    private static ServerHostOptions Options(MockAcmeServer server, InMemorySecretResolver resolver) => new()
    {
        EnvironmentSecretResolver = resolver,
        FileSecretResolver = resolver,
        UseEphemeralPortsForTesting = true,
        AllowTls12Compatibility = true,
        Acme = new ServerHostAcmeOptions
        {
            AcmeHttpMessageHandler = server,
            TrustedRoots = server.CreateTrustRoots(),
        },
    };

    [Fact]
    public async Task Coordinator_Prepare_IssuesFromInMemoryMockCa_UsingConfiguredHttp01Listener()
    {
        using var directory = new TestDirectory();
        var server = new MockAcmeServer();
        int port = FreePort();
        server.ExternalHttp01Response = token =>
        {
            try
            {
                using var client = new HttpClient();
                return client.GetStringAsync("http://127.0.0.1:" + port + "/.well-known/acme-challenge/" + token).GetAwaiter().GetResult();
            }
            catch (Exception) { return null; }
        };
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig { Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = port } });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };

        ServerHostPlan plan = await ServerHostPlanBuilder.BuildAsync(config, Options(server, resolver));
        Assert.True(plan.Succeeded, string.Join(" | ", plan.Diagnostics));
        try
        {
            await plan.Acme!.PrepareAsync(CancellationToken.None);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(1, server.CertificateDownloads);
            ServerHostAcmeStatus status = plan.Acme.Snapshot();
            Assert.Equal(ServerHostAcmeState.Prepared, status.State);
            Assert.Equal("Installed", status.LastAction);
            Assert.True(status.ChallengeServersRunning);
            CertificateLoadResult loaded = await plan.Acme.LoadAsync(CancellationToken.None);
            Assert.True(loaded.Succeeded, loaded.Error);
            try
            {
                Assert.NotNull(loaded.Certificate);
                Assert.True(loaded.Certificate!.HasPrivateKey);
                Assert.Contains("cover.example", loaded.Certificate.Subject, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                loaded.Certificate?.Dispose();
                foreach (X509Certificate2 item in loaded.Chain) item.Dispose();
            }
        }
        finally
        {
            await plan.Acme!.DisposeAsync();
            if (plan.HttpLaneSessions is not null) await plan.HttpLaneSessions.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_ManualDns01_ReturnsTypedRequests_AndResumeInstallsThenCleansUp()
    {
        using var directory = new TestDirectory();
        var server = new MockAcmeServer();
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig { Dns01 = new AcmeDns01ChallengeConfig { Provider = AcmeDnsProviderKind.Manual } });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        var created = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            ServerHostStartException startError = await Assert.ThrowsAsync<ServerHostStartException>(() => host.StartAsync());
            Assert.Equal(HostErrorCodes.AcmeCertificateUnavailable, startError.Diagnostic.Code);
            Assert.True(host.AcmeEnabled);
            ServerHostAcmeStatus waiting = host.AcmeStatus!;
            ManualDnsTxtRequest request = Assert.Single(waiting.ManualDnsRequests);
            Assert.NotEmpty(request.RecordName);
            Assert.NotEmpty(request.RecordValue);
            Assert.Equal("AwaitingManualDns", waiting.LastAction);

            server.ExternalDnsTxtLookup = (name, value) => name == request.RecordName && value == request.RecordValue;
            AcmeOrderWorkflowResult resumed = await host.ResumeAcmeManualDnsAsync();
            Assert.Equal(AcmeOrderWorkflowStatus.Installed, resumed.Status);
            Assert.True(resumed.Succeeded);
            Assert.Empty(host.AcmeStatus!.ManualDnsRequests);
            ManualDnsTxtCleanup cleanup = Assert.Single(host.AcmeStatus.ManualDnsCleanups);
            Assert.Equal(request.RecordName, cleanup.RecordName);
            Assert.Equal("Installed", host.AcmeStatus.LastAction);
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task Create_InvalidAccountKeyAndMissingSecret_FailClosedWithoutNetwork()
    {
        using var directory = new TestDirectory();
        var (certificate, _) = CreateAcmeConfig(directory, new AcmeChallengeConfig { Dns01 = new AcmeDns01ChallengeConfig { Provider = AcmeDnsProviderKind.Manual } });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        var server = new MockAcmeServer();
        try
        {
            ServerHostCreateResult missing = await ServerHost.CreateAsync(config, Options(server, new InMemorySecretResolver()));
            Assert.False(missing.Succeeded);
            Assert.Equal(HostErrorCodes.AcmeAccountSecretUnavailable, Assert.Single(missing.Diagnostics).Code);
            Assert.Equal(0, server.RequestsTotal);
            var badResolver = new InMemorySecretResolver().AddEnvironment(AccountSecretName, "not-a-key");
            ServerHostCreateResult invalid = await ServerHost.CreateAsync(config, Options(server, badResolver));
            Assert.False(invalid.Succeeded);
            Assert.Equal(HostErrorCodes.AcmeAccountKeyInvalid, Assert.Single(invalid.Diagnostics).Code);
            Assert.Equal(0, server.RequestsTotal);
        }
        finally { server.Dispose(); }
    }

    private sealed class MutableTimeProvider : TimeProvider
    {
        private DateTimeOffset _now;
        public MutableTimeProvider(DateTimeOffset now) => _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    [Fact]
    public async Task Host_StartWithAcmeCertificate_ServesCover_AndAcceptedRenewalHotSwapsRunningListener()
    {
        using var directory = new TestDirectory();
        var clock = new MutableTimeProvider(DateTimeOffset.UtcNow);
        var server = new MockAcmeServer { TimeProvider = clock };
        int challengePort = FreePort();
        server.ExternalHttp01Response = token =>
        {
            try
            {
                using var client = new HttpClient();
                return client.GetStringAsync("http://127.0.0.1:" + challengePort + "/.well-known/acme-challenge/" + token).GetAwaiter().GetResult();
            }
            catch (Exception) { return null; }
        };
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig { Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = challengePort } });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        ServerHostOptions options = new()
        {
            EnvironmentSecretResolver = resolver,
            FileSecretResolver = resolver,
            UseEphemeralPortsForTesting = true,
            AllowTls12Compatibility = true,
            Acme = new ServerHostAcmeOptions
            {
                AcmeHttpMessageHandler = server,
                TrustedRoots = server.CreateTrustRoots(),
                TimeProvider = clock,
            },
        };

        var created = await ServerHost.CreateAsync(config, options);
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            await host.StartAsync();
            Assert.True(host.GetStatus().Running);
            Assert.Equal(CertificateSourceKind.Acme, host.CertificateStatus.SourceKind);
            string oldFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            Assert.False(string.IsNullOrEmpty(oldFingerprint));
            Assert.Equal("Installed", host.AcmeStatus!.LastAction);
            await AssertCoverServesAsync(host, oldFingerprint);

            server.FinalizeFailuresRemaining = 1;
            AcmeOrderWorkflowResult failed = await host.RenewAcmeNowAsync();
            Assert.Equal(AcmeOrderWorkflowStatus.Failed, failed.Status);
            Assert.Equal(oldFingerprint, host.CertificateStatus.Sha256Fingerprint);
            await AssertCoverServesAsync(host, oldFingerprint);

            AcmeOrderWorkflowResult renewal = await host.ResumeAcmeManualDnsAsync();
            Assert.True(renewal.Succeeded, renewal.Status + " " + renewal.Message + " " + host.AcmeStatus!.LastFailure);
            string newFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            Assert.NotEqual(oldFingerprint, newFingerprint);
            await AssertCoverServesAsync(host, newFingerprint);
            Assert.Equal(2, server.CertificateDownloads);
            await host.StopAsync();
        }
        finally { await host.DisposeAsync(); }
    }

    private static async Task AssertCoverServesAsync(ServerHost host, string expectedFingerprint)
    {
        await using RawTlsConnection tls = await RawTlsConnection.ConnectAsync(
            host.BoundPort, HostConfigJson.Domain, System.Security.Authentication.SslProtocols.Tls12, "http/1.1");
        await tls.SendRequestAsync("GET", "/", HostConfigJson.Domain);
        var response = await tls.ReadResponseAsync();
        Assert.Equal(200, response.StatusCode);
        Assert.NotNull(tls.RemoteLeaf);
        string served = Convert.ToHexStringLower(
            System.Security.Cryptography.SHA256.HashData(tls.RemoteLeaf!.RawData));
        Assert.Equal(expectedFingerprint, served);
    }
}
