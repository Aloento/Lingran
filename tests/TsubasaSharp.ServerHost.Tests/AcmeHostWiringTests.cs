using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Acme;
using TsubasaSharp.Acme.Tests;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>Host-level wiring coverage for the ACME coordinator and its real challenge listeners.</summary>
public sealed class AcmeHostWiringTests
{
    private const string AccountSecretName = "ACME_HOST_TEST_ACCOUNT";
    private const string CloudflareTokenSecretName = "ACME_HOST_TEST_CLOUDFLARE_TOKEN";

    // The mock CA mints its root and intermediate at real system time. Keep the validation/scheduling
    // clock near that time so Linux X509Chain accepts every certificate at both timestamps. A 5-hour
    // leaf backdated 30 minutes is due for renewal in 3 minutes, and the renewed leaf's NotBefore stays
    // in the past even after a 120-second Retry-After delay, so Cover's system-time check also accepts it.
    private static readonly TimeSpan SyntheticLeafLifetime = TimeSpan.FromHours(5);
    private static readonly TimeSpan SyntheticLeafNotBeforeSkew = TimeSpan.FromMinutes(30);

    // Test-only fixed-port reservations. A port-0 probe is only a snapshot: another
    // test assembly or a client connection running in parallel can claim the freed
    // ephemeral port before the host binds it or before this test probes that it was
    // released. Keep reservations outside the OS ephemeral range (Linux starts at
    // 32768; Windows and macOS at 49152) and unused by other fixed-port tests, and
    // hold an inter-process lock for the lifetime of this test process.
    private const int ReservedPortRangeStart = 24000;
    private const int ReservedPortRangeCount = 2000;
    private static readonly object s_portGate = new();
    private static readonly HashSet<int> s_reservedPorts = [];
    private static readonly List<FileStream> s_portLeaseStreams = [];
    private static int s_nextPortOffset = Random.Shared.Next(ReservedPortRangeCount);

    private static int FreePort()
    {
        lock (s_portGate)
        {
            string leaseDirectory = Path.Combine(Path.GetTempPath(), "tsubasa-acme-host-wiring-ports");
            Directory.CreateDirectory(leaseDirectory);
            for (int attempt = 0; attempt < ReservedPortRangeCount; attempt++)
            {
                int port = ReservedPortRangeStart + ((s_nextPortOffset + attempt) % ReservedPortRangeCount);
                if (s_reservedPorts.Contains(port)) continue;
                FileStream lease;
                try
                {
                    lease = new FileStream(
                        Path.Combine(leaseDirectory, port.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".lock"),
                        FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                try
                {
                    using TcpListener probe = new(IPAddress.Loopback, port);
                    probe.Start();
                }
                catch (SocketException)
                {
                    lease.Dispose();
                    continue;
                }

                s_reservedPorts.Add(port);
                s_portLeaseStreams.Add(lease);
                s_nextPortOffset = (port - ReservedPortRangeStart + 1) % ReservedPortRangeCount;
                return port;
            }

            throw new InvalidOperationException("No reserved non-ephemeral loopback test port is available.");
        }
    }

    private static (AcmeCertificateConfig Certificate, InMemorySecretResolver Resolver) CreateAcmeConfig(
        TestDirectory directory,
        AcmeChallengeConfig challenges,
        int checkIntervalSeconds = 3600,
        double renewBeforeFraction = 1.0 / 3.0,
        bool cloudflareCredential = false,
        Uri? directoryUrl = null)
    {
        using AcmeAccountKey key = AcmeAccountKey.Generate();
        string secret = Convert.ToBase64String(key.ExportPkcs8());
        var resolver = new InMemorySecretResolver().AddEnvironment(AccountSecretName, secret);
        if (cloudflareCredential) resolver.AddEnvironment(CloudflareTokenSecretName, FakeCloudflareDnsApi.ApiToken);
        var config = new AcmeCertificateConfig
        {
            Account = new SecretReference(SecretReferenceKind.Environment, new SecretValue(AccountSecretName)),
            DirectoryUrl = (directoryUrl ?? MockAcmeServer.DirectoryUrl).ToString(),
            ContactEmail = "acme-host-test@example.invalid",
            TermsOfServiceAgreed = true,
            AllowIssuance = true,
            StateDirectory = Path.Combine(directory.Root, "state"),
            Challenges = challenges,
            Renewal = new AcmeRenewalConfig
            {
                CheckIntervalSeconds = checkIntervalSeconds,
                RenewBeforeFraction = renewBeforeFraction,
            },
        };
        return (config, resolver);
    }

    private static ServerHostOptions Options(
        MockAcmeServer server,
        InMemorySecretResolver resolver,
        ServerHostAcmeOptions? acme = null) => new()
    {
        EnvironmentSecretResolver = resolver,
        FileSecretResolver = resolver,
        UseEphemeralPortsForTesting = true,
        AllowTls12Compatibility = true,
        Acme = acme ?? new ServerHostAcmeOptions
        {
            AcmeHttpMessageHandler = new NonDisposingHandler(server),
            TrustedRoots = server.CreateTrustRoots(),
        },
    };

    private static string? FetchHttp01Challenge(int port, string token)
    {
        try
        {
            using var client = new HttpClient();
            return client.GetStringAsync("http://127.0.0.1:" + port + "/.well-known/acme-challenge/" + token).GetAwaiter().GetResult();
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static async Task AssertCoverCertificateAsync(
        ServerHost host, string expectedFingerprint, string serverName = HostConfigJson.Domain)
    {
        await using RawTlsConnection tls = await RawTlsConnection.ConnectAsync(
            host.BoundPort, serverName, SslProtocols.Tls12, "http/1.1");
        await tls.SendRequestAsync("GET", "/", serverName);
        RawHttpResponse response = await tls.ReadResponseAsync();
        Assert.Equal(200, response.StatusCode);
        Assert.NotNull(tls.RemoteLeaf);
        string served = Convert.ToHexStringLower(SHA256.HashData(tls.RemoteLeaf!.RawData));
        Assert.Equal(expectedFingerprint, served);
    }

    private static async Task AssertStoredCertificateTimeValidAsync(
        string stateDirectory, X509Certificate2 root, DateTimeOffset validationTime)
    {
        AcmeStoredCertificate? stored = await new FileCertificateStore(stateDirectory).LoadAsync();
        Assert.NotNull(stored);
        using TlsCertificateBundle bundle = stored!.CreateBundle(validationTime, new X509Certificate2Collection { root });
        DateTimeOffset systemNow = DateTimeOffset.UtcNow;
        List<X509Certificate2> chain = [bundle.LeafCertificate, .. bundle.IntermediateCertificates, root];
        foreach (X509Certificate2 certificate in chain)
        {
            DateTimeOffset notBefore = new(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
            DateTimeOffset notAfter = new(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);
            Assert.True(notBefore <= validationTime && validationTime < notAfter,
                $"Certificate '{certificate.Subject}' ({notBefore:O}..{notAfter:O}) is not valid at the injected validation time {validationTime:O}.");
            Assert.True(notBefore <= systemNow && systemNow < notAfter,
                $"Certificate '{certificate.Subject}' ({notBefore:O}..{notAfter:O}) is not valid at the operating system time {systemNow:O}.");
        }
    }

    [Fact]
    public async Task Host_TlsAlpn01_UsesConfiguredLoopbackListener_AndServesIssuedCertificate()
    {
        using var directory = new TestDirectory();
        using var server = new MockAcmeServer();
        int port = FreePort();
        string? observedAlpn = null;
        string? observedIdentifier = null;
        server.ExternalTlsAlpnCertificate = identifier =>
        {
            observedIdentifier = identifier;
            return ProbeTlsAlpn(port, out observedAlpn);
        };
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                TlsAlpn01 = new AcmeTlsAlpn01ChallengeConfig { Bind = "127.0.0.1", Port = port },
            });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            await host.StartAsync();
            Assert.Equal("acme-tls/1", observedAlpn);
            Assert.Equal(HostConfigJson.Domain, observedIdentifier);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(1, server.ChallengeTriggerRequests);
            Assert.Equal(1, server.CertificateDownloads);
            Assert.Equal("Installed", host.AcmeStatus!.LastAction);
            Assert.True(host.AcmeStatus.ChallengeServersRunning);
            Assert.True(host.AcmeStatus.RenewalLoopRunning);
            Assert.Equal(CertificateSourceKind.Acme, host.CertificateStatus.SourceKind);
            string fingerprint = host.CertificateStatus.Sha256Fingerprint!;
            await AssertCoverCertificateAsync(host, fingerprint);
            await host.StopAsync();
            ServerHostAcmeStatus stopped = host.AcmeStatus!;
            Assert.False(stopped.ChallengeServersRunning);
            Assert.False(stopped.RenewalLoopRunning);
            using TcpListener probe = new(IPAddress.Loopback, port);
            probe.Start();
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_TlsAlpn01_RenewalFailureKeepsServingOldCertificate_ThenRecovers()
    {
        using var directory = new TestDirectory();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        using var server = new MockAcmeServer
        {
            TimeProvider = clock,
            LeafLifetime = SyntheticLeafLifetime,
            LeafNotBeforeSkew = SyntheticLeafNotBeforeSkew,
        };
        int port = FreePort();
        int handshakes = 0;
        server.ExternalTlsAlpnCertificate = identifier =>
        {
            byte[]? certificate = ProbeTlsAlpn(port, out string? alpn);
            if (certificate is not null && alpn == "acme-tls/1") Interlocked.Increment(ref handshakes);
            return certificate;
        };
        var (certificateConfig, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                TlsAlpn01 = new AcmeTlsAlpn01ChallengeConfig { Bind = "127.0.0.1", Port = port },
            },
            checkIntervalSeconds: 3600,
            renewBeforeFraction: 0.9);
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificateConfig };
        var acme = new ServerHostAcmeOptions
        {
            AcmeHttpMessageHandler = new NonDisposingHandler(server),
            TrustedRoots = server.CreateTrustRoots(),
            TimeProvider = clock,
            JitterSource = static () => 0.5,
            Retry = new AcmeRetryOptions
            {
                MaxRetryAfterRetries = 0,
                BaseDelay = TimeSpan.FromSeconds(5),
                MaxDelay = TimeSpan.FromHours(1),
                JitterFraction = 0.2,
            },
            Polling = new AcmePollingOptions
            {
                DefaultInterval = TimeSpan.FromMilliseconds(50),
                MaxDelay = TimeSpan.FromMilliseconds(250),
                MaxPolls = 80,
            },
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, Options(server, resolver, acme));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            await host.StartAsync();
            Assert.Equal(1, server.CertificateDownloads);
            Assert.Equal(1, handshakes);
            Assert.Equal("Installed", host.AcmeStatus!.LastAction);
            string oldFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            await AssertCoverCertificateAsync(host, oldFingerprint);
            await AssertStoredCertificateTimeValidAsync(certificateConfig.StateDirectory, server.RootCertificate, clock.GetUtcNow());
            DateTimeOffset dueAt = host.AcmeStatus.NextAttemptAt!.Value;
            Assert.Equal(RenewalSchedule.GetRenewalStart(
                host.CertificateStatus.NotBefore!.Value, host.CertificateStatus.NotAfter!.Value, 0.9), dueAt);

            clock.Set(dueAt);
            server.ServiceUnavailableNewOrderResponses = 1;
            AcmePersistentRenewalOutcome failed = await host.RunAcmeRenewalAsync();
            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, failed.Action);
            Assert.Equal(1, failed.ConsecutiveFailures);
            AcmeFailure failure = Assert.IsType<AcmeFailure>(failed.Workflow!.Failure);
            Assert.Equal(AcmeOperationStage.Order, failure.Stage);
            Assert.Equal("serverInternal", failure.Code);
            Assert.True(failure.Retryable);
            Assert.NotNull(failed.NextAttemptAt);
            Assert.Equal(oldFingerprint, host.CertificateStatus.Sha256Fingerprint);
            await AssertCoverCertificateAsync(host, oldFingerprint);
            Assert.True(host.AcmeStatus.ChallengeServersRunning);
            Assert.True(host.AcmeStatus.RenewalLoopRunning);
            Assert.Equal(1, server.CertificateDownloads);
            Assert.Equal(1, handshakes);

            clock.Set(failed.NextAttemptAt!.Value);
            AcmePersistentRenewalOutcome recovered = await host.RunAcmeRenewalAsync();
            Assert.True(recovered.Succeeded,
                recovered.Action + " " + recovered.Message + " " + host.AcmeStatus.LastFailure);
            Assert.Equal(AcmePersistentRenewalAction.Installed, recovered.Action);
            Assert.Equal(0, recovered.ConsecutiveFailures);
            Assert.Equal(2, server.CertificateDownloads);
            string renewedFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            Assert.NotEqual(oldFingerprint, renewedFingerprint);
            await AssertCoverCertificateAsync(host, renewedFingerprint);
            await AssertStoredCertificateTimeValidAsync(certificateConfig.StateDirectory, server.RootCertificate, clock.GetUtcNow());
            Assert.Equal(2, handshakes);
            Assert.Equal("Installed", host.AcmeStatus.LastAction);
            Assert.Equal(0, host.AcmeStatus.ConsecutiveFailures);
            Assert.True(host.AcmeStatus.NextAttemptAt > clock.GetUtcNow());
            await host.StopAsync();
            Assert.False(host.AcmeStatus.RenewalLoopRunning);
            Assert.False(host.AcmeStatus.ChallengeServersRunning);
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    private static byte[]? ProbeTlsAlpn(int port, out string? negotiatedAlpn)
    {
        RawTlsConnection? tls = null;
        try
        {
            tls = RawTlsConnection.ConnectAsync(
                port, HostConfigJson.Domain, SslProtocols.Tls12 | SslProtocols.Tls13, "acme-tls/1").GetAwaiter().GetResult();
            negotiatedAlpn = tls.NegotiatedApplicationProtocol.ToString();
            return tls.RemoteLeaf?.RawData;
        }
        catch (Exception)
        {
            negotiatedAlpn = null;
            return null;
        }
        finally
        {
            tls?.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }
    }

    [Fact]
    public async Task Host_StartFailure_PartialChallengeListenerStart_ReleasesHttpListener()
    {
        using var directory = new TestDirectory();
        using var server = new MockAcmeServer();
        int httpPort = FreePort();
        int tlsPort = FreePort();
        while (tlsPort == httpPort) tlsPort = FreePort();
        using TcpListener occupied = new(IPAddress.Loopback, tlsPort);
        occupied.Start();
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = httpPort },
                TlsAlpn01 = new AcmeTlsAlpn01ChallengeConfig { Bind = "127.0.0.1", Port = tlsPort },
            });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            ServerHostStartException failure = await Assert.ThrowsAsync<ServerHostStartException>(() => host.StartAsync());
            Assert.Equal(HostErrorCodes.AcmeChallengeServerFailed, failure.Diagnostic.Code);
            Assert.Equal(0, server.RequestsTotal);
            Assert.False(host.AcmeStatus!.ChallengeServersRunning);
            using TcpListener probe = new(IPAddress.Loopback, httpPort);
            probe.Start();
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_StartFailure_AfterChallengeBind_503_ReleasesListeners_AndRetriesOnSameHost()
    {
        using var directory = new TestDirectory();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        using var server = new MockAcmeServer
        {
            TimeProvider = clock,
            ServiceUnavailableNewOrderResponses = 1,
        };
        int httpPort = FreePort();
        int tlsPort = FreePort();
        while (tlsPort == httpPort) tlsPort = FreePort();
        server.ExternalHttp01Response = token => FetchHttp01Challenge(httpPort, token);
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = httpPort },
                TlsAlpn01 = new AcmeTlsAlpn01ChallengeConfig { Bind = "127.0.0.1", Port = tlsPort },
            });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        var acme = new ServerHostAcmeOptions
        {
            AcmeHttpMessageHandler = new NonDisposingHandler(server),
            TrustedRoots = server.CreateTrustRoots(),
            TimeProvider = clock,
            JitterSource = static () => 0.5,
            Retry = new AcmeRetryOptions
            {
                MaxRetryAfterRetries = 0,
                BaseDelay = TimeSpan.FromMilliseconds(100),
                MaxDelay = TimeSpan.FromSeconds(2),
                JitterFraction = 0.2,
            },
            Polling = new AcmePollingOptions
            {
                DefaultInterval = TimeSpan.FromMilliseconds(20),
                MaxDelay = TimeSpan.FromMilliseconds(100),
                MaxPolls = 80,
            },
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, Options(server, resolver, acme));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            ServerHostStartException failure = await Assert.ThrowsAsync<ServerHostStartException>(() => host.StartAsync());
            Assert.Equal(HostErrorCodes.AcmeCertificateUnavailable, failure.Diagnostic.Code);
            ServerHostAcmeStatus failed = host.AcmeStatus!;
            Assert.Equal("FailedRetained", failed.LastAction);
            Assert.Equal(1, failed.ConsecutiveFailures);
            Assert.Equal(ServerHostAcmeState.Failed, failed.State);
            Assert.False(failed.ChallengeServersRunning);
            Assert.False(failed.RenewalLoopRunning);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(0, server.CertificateDownloads);
            Assert.False(host.CertificateStatus.HasActiveCertificate);
            AssertPortCanBind(httpPort);
            AssertPortCanBind(tlsPort);

            DateTimeOffset retryAt = failed.NextAttemptAt!.Value;
            Assert.True(retryAt > clock.GetUtcNow());
            clock.Set(retryAt);
            await host.StartAsync();
            ServerHostAcmeStatus recovered = host.AcmeStatus!;
            Assert.Equal("Installed", recovered.LastAction);
            Assert.Equal(ServerHostAcmeState.Serving, recovered.State);
            Assert.True(recovered.ChallengeServersRunning);
            Assert.True(recovered.RenewalLoopRunning);
            Assert.Equal(0, recovered.ConsecutiveFailures);
            Assert.Equal(2, server.NewOrderRequests);
            Assert.Equal(1, server.CertificateDownloads);
            string fingerprint = host.CertificateStatus.Sha256Fingerprint!;
            await AssertCoverCertificateAsync(host, fingerprint);
            AssertPortIsBound(httpPort);
            AssertPortIsBound(tlsPort);

            await host.StopAsync();
            await host.StopAsync();
            Assert.False(host.AcmeStatus!.ChallengeServersRunning);
            Assert.False(host.AcmeStatus.RenewalLoopRunning);
            AssertPortCanBind(httpPort);
            AssertPortCanBind(tlsPort);
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_StartCancellation_AfterNewOrder_ReleasesListeners_AndRetriesOnSameHost()
    {
        using var directory = new TestDirectory();
        using var server = new MockAcmeServer();
        int httpPort = FreePort();
        int tlsPort = FreePort();
        while (tlsPort == httpPort) tlsPort = FreePort();
        server.ExternalHttp01Response = token => FetchHttp01Challenge(httpPort, token);
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = httpPort },
                TlsAlpn01 = new AcmeTlsAlpn01ChallengeConfig { Bind = "127.0.0.1", Port = tlsPort },
            });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        using var firstAttempt = new CancellationTokenSource();
        var handler = new CancelOnNewOrderHandler(new NonDisposingHandler(server), firstAttempt);
        bool httpBoundAtNewOrder = false;
        bool tlsBoundAtNewOrder = false;
        handler.OnTriggered = () =>
        {
            httpBoundAtNewOrder = IsPortBound(httpPort);
            tlsBoundAtNewOrder = IsPortBound(tlsPort);
        };
        var acme = new ServerHostAcmeOptions
        {
            AcmeHttpMessageHandler = handler,
            TrustedRoots = server.CreateTrustRoots(),
            Polling = new AcmePollingOptions
            {
                DefaultInterval = TimeSpan.FromMilliseconds(20),
                MaxDelay = TimeSpan.FromMilliseconds(100),
                MaxPolls = 80,
            },
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, Options(server, resolver, acme));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => host.StartAsync(firstAttempt.Token));
            Assert.True(handler.Triggered);
            Assert.True(httpBoundAtNewOrder);
            Assert.True(tlsBoundAtNewOrder);
            Assert.Equal(0, server.NewOrderRequests);
            ServerHostAcmeStatus cancelled = host.AcmeStatus!;
            Assert.Equal(ServerHostAcmeState.Failed, cancelled.State);
            Assert.False(cancelled.ChallengeServersRunning);
            Assert.False(cancelled.RenewalLoopRunning);
            Assert.False(host.CertificateStatus.HasActiveCertificate);
            AssertPortCanBind(httpPort);
            AssertPortCanBind(tlsPort);

            using var secondAttempt = new CancellationTokenSource();
            await host.StartAsync(secondAttempt.Token);
            ServerHostAcmeStatus installed = host.AcmeStatus!;
            Assert.Equal("Installed", installed.LastAction);
            Assert.Equal(ServerHostAcmeState.Serving, installed.State);
            Assert.True(installed.ChallengeServersRunning);
            Assert.True(installed.RenewalLoopRunning);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(1, server.CertificateDownloads);
            string fingerprint = host.CertificateStatus.Sha256Fingerprint!;
            await AssertCoverCertificateAsync(host, fingerprint);
            AssertPortIsBound(httpPort);
            AssertPortIsBound(tlsPort);
            await host.StopAsync();
            Assert.False(host.AcmeStatus!.ChallengeServersRunning);
            Assert.False(host.AcmeStatus.RenewalLoopRunning);
            AssertPortCanBind(httpPort);
            AssertPortCanBind(tlsPort);
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_ManualDnsPending_AfterChallengeBind_ReleasesListeners_AndRearmsAfterResume()
    {
        using var directory = new TestDirectory();
        using var server = new MockAcmeServer();
        int httpPort = FreePort();
        int tlsPort = FreePort();
        while (tlsPort == httpPort) tlsPort = FreePort();
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = httpPort },
                TlsAlpn01 = new AcmeTlsAlpn01ChallengeConfig { Bind = "127.0.0.1", Port = tlsPort },
                Dns01 = new AcmeDns01ChallengeConfig { Provider = AcmeDnsProviderKind.Manual },
            });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        ServerConfig manualConfig = config with
        {
            Certificate = certificate with
            {
                Challenges = new AcmeChallengeConfig
                {
                    Dns01 = new AcmeDns01ChallengeConfig { Provider = AcmeDnsProviderKind.Manual },
                },
            },
        };

        ManualDnsTxtRequest request;
        ServerHostCreateResult firstCreated = await ServerHost.CreateAsync(manualConfig, Options(server, resolver));
        Assert.True(firstCreated.Succeeded, string.Join(" | ", firstCreated.Diagnostics));
        ServerHost first = firstCreated.Host!;
        try
        {
            ServerHostStartException initial = await Assert.ThrowsAsync<ServerHostStartException>(() => first.StartAsync());
            Assert.Equal(HostErrorCodes.AcmeCertificateUnavailable, initial.Diagnostic.Code);
            Assert.Equal("AwaitingManualDns", first.AcmeStatus!.LastAction);
            request = Assert.Single(first.AcmeStatus.ManualDnsRequests);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(0, server.CertificateDownloads);
        }
        finally
        {
            await first.DisposeAsync();
        }

        ServerHostCreateResult secondCreated = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(secondCreated.Succeeded, string.Join(" | ", secondCreated.Diagnostics));
        ServerHost second = secondCreated.Host!;
        try
        {
            ServerHostStartException pending = await Assert.ThrowsAsync<ServerHostStartException>(() => second.StartAsync());
            Assert.Equal(HostErrorCodes.AcmeCertificateUnavailable, pending.Diagnostic.Code);
            ServerHostAcmeStatus waiting = second.AcmeStatus!;
            Assert.Equal("PendingOrderExists", waiting.LastAction);
            Assert.Equal(ServerHostAcmeState.Failed, waiting.State);
            ManualDnsTxtRequest persisted = Assert.Single(waiting.ManualDnsRequests);
            Assert.Equal(request.RecordName, persisted.RecordName);
            Assert.Equal(request.RecordValue, persisted.RecordValue);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(0, server.CertificateDownloads);
            Assert.False(waiting.ChallengeServersRunning);
            Assert.False(waiting.RenewalLoopRunning);
            AssertPortCanBind(httpPort);
            AssertPortCanBind(tlsPort);

            server.ExternalDnsTxtLookup = (name, value) =>
                name == request.RecordName && value == request.RecordValue;
            AcmeOrderWorkflowResult resumed = await second.ResumeAcmeManualDnsAsync();
            Assert.True(resumed.Succeeded, resumed.Status + " " + second.AcmeStatus!.LastFailure);
            Assert.Equal(AcmeOrderWorkflowStatus.Installed, resumed.Status);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(1, server.CertificateDownloads);
            Assert.Single(second.AcmeStatus.ManualDnsCleanups);
            Assert.False(second.AcmeStatus.ChallengeServersRunning);
            AssertPortCanBind(httpPort);
            AssertPortCanBind(tlsPort);

            await second.StartAsync();
            ServerHostAcmeStatus armed = second.AcmeStatus!;
            Assert.True(armed.ChallengeServersRunning);
            Assert.True(armed.RenewalLoopRunning);
            Assert.Equal(0, armed.ConsecutiveFailures);
            Assert.Equal("NotDue", armed.LastAction);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(1, server.CertificateDownloads);
            string fingerprint = second.CertificateStatus.Sha256Fingerprint!;
            Assert.Equal(CertificateSourceKind.Acme, second.CertificateStatus.SourceKind);
            await AssertCoverCertificateAsync(second, fingerprint);
            AssertPortIsBound(httpPort);
            AssertPortIsBound(tlsPort);

            await second.StopAsync();
            await second.StopAsync();
            Assert.False(second.AcmeStatus!.ChallengeServersRunning);
            Assert.False(second.AcmeStatus.RenewalLoopRunning);
            AssertPortCanBind(httpPort);
            AssertPortCanBind(tlsPort);
        }
        finally
        {
            await second.DisposeAsync();
        }
    }


    [Fact]
    public async Task Host_CloudflareDns01_ProvisionsAndCleansTxt_ThenRetainsOldCertificateOnFailureAndRecovers()
    {
        using var directory = new TestDirectory();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        using var server = new MockAcmeServer
        {
            TimeProvider = clock,
            LeafLifetime = SyntheticLeafLifetime,
            LeafNotBeforeSkew = SyntheticLeafNotBeforeSkew,
        };
        var fake = new FakeCloudflareDnsApi(
            (host, value, _) =>
            {
                server.Stores.AddDnsTxt(host, value);
                return Task.CompletedTask;
            },
            (host, _) =>
            {
                foreach (string value in server.Stores.GetDnsTxt(host))
                {
                    server.Stores.RemoveDnsTxt(host, value);
                }

                return Task.CompletedTask;
            });
        var cloudflareHandler = new FailingCloudflareHandler(fake);
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Dns01 = new AcmeDns01ChallengeConfig
                {
                    Provider = AcmeDnsProviderKind.Cloudflare,
                    Credential = new SecretReference(SecretReferenceKind.Environment, new SecretValue(CloudflareTokenSecretName)),
                },
            },
            checkIntervalSeconds: 3600,
            renewBeforeFraction: 0.9,
            cloudflareCredential: true);
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with
        {
            Domains = ["example.com", "www.example.com"],
            Certificate = certificate,
        };
        var acme = new ServerHostAcmeOptions
        {
            AcmeHttpMessageHandler = new NonDisposingHandler(server),
            CloudflareHttpMessageHandler = cloudflareHandler,
            TrustedRoots = server.CreateTrustRoots(),
            TimeProvider = clock,
            JitterSource = static () => 0.5,
            Retry = new AcmeRetryOptions
            {
                MaxRetryAfterRetries = 0,
                BaseDelay = TimeSpan.FromSeconds(1),
                MaxDelay = TimeSpan.FromMinutes(10),
                JitterFraction = 0.2,
            },
            Cloudflare = new CloudflareDns01ProviderOptions
            {
                ApiBaseUrl = new Uri(FakeCloudflareDnsApi.ApiBaseUrl),
                MaxRetryAttempts = 0,
                RequestTimeout = TimeSpan.FromSeconds(5),
            },
            Dns01Propagation = new Dns01PropagationOptions
            {
                WaitForRecord = true,
                PollInterval = TimeSpan.FromMilliseconds(20),
                MaxPolls = 100,
                RecordTtl = TimeSpan.FromSeconds(60),
            },
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, Options(server, resolver, acme));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            await host.StartAsync();
            string oldFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            Assert.Equal(CertificateSourceKind.Acme, host.CertificateStatus.SourceKind);
            Assert.Equal(1, server.CertificateDownloads);
            Assert.Equal(2, fake.CreateRequests);
            Assert.Equal(2, fake.DeleteRequests);
            Assert.Equal(0, fake.RecordCount);
            Assert.Equal(0, fake.UnauthorizedRequests);
            Assert.Empty(server.Stores.GetDnsTxt("_acme-challenge.example.com"));
            Assert.Empty(server.Stores.GetDnsTxt("_acme-challenge.www.example.com"));
            await AssertCoverCertificateAsync(host, oldFingerprint, "example.com");
            await AssertStoredCertificateTimeValidAsync(certificate.StateDirectory, server.RootCertificate, clock.GetUtcNow());
            DateTimeOffset dueAt = host.AcmeStatus!.NextAttemptAt!.Value;
            Assert.Equal(RenewalSchedule.GetRenewalStart(
                host.CertificateStatus.NotBefore!.Value, host.CertificateStatus.NotAfter!.Value, 0.9), dueAt);

            clock.Set(dueAt);
            cloudflareHandler.FailWrites = true;
            AcmePersistentRenewalOutcome failed = await host.RunAcmeRenewalAsync();
            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, failed.Action);
            Assert.Equal(1, failed.ConsecutiveFailures);
            AcmeFailure failure = Assert.IsType<AcmeFailure>(failed.Workflow!.Failure);
            Assert.Equal(AcmeOperationStage.Challenge, failure.Stage);
            Assert.Equal("challenge_provisioning_failed", failure.Code);
            Assert.True(failure.Retryable);
            Assert.NotNull(failed.NextAttemptAt);
            Assert.Equal(oldFingerprint, host.CertificateStatus.Sha256Fingerprint);
            await AssertCoverCertificateAsync(host, oldFingerprint, "example.com");
            ServerHostAcmeStatus failedStatus = host.AcmeStatus!;
            Assert.Equal("FailedRetained", failedStatus.LastAction);
            Assert.Equal(1, failedStatus.ConsecutiveFailures);
            Assert.Contains("challenge_provisioning_failed", failedStatus.LastFailure);
            Assert.DoesNotContain(FakeCloudflareDnsApi.ApiToken, failedStatus.LastFailure);
            Assert.Equal(2, fake.CreateRequests);
            Assert.Equal(2, fake.DeleteRequests);
            Assert.Equal(0, fake.RecordCount);
            Assert.Equal(0, fake.UnauthorizedRequests);

            cloudflareHandler.FailWrites = false;
            clock.Set(failed.NextAttemptAt!.Value);
            AcmePersistentRenewalOutcome recovered = await host.RunAcmeRenewalAsync();
            Assert.True(recovered.Succeeded, recovered.Action + " " + host.AcmeStatus!.LastFailure);
            Assert.Equal(AcmePersistentRenewalAction.Installed, recovered.Action);
            Assert.Equal(0, recovered.ConsecutiveFailures);
            Assert.Equal(2, server.CertificateDownloads);
            string newFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            Assert.NotEqual(oldFingerprint, newFingerprint);
            await AssertCoverCertificateAsync(host, newFingerprint, "example.com");
            await AssertStoredCertificateTimeValidAsync(certificate.StateDirectory, server.RootCertificate, clock.GetUtcNow());
            Assert.Equal(4, fake.CreateRequests);
            Assert.Equal(4, fake.DeleteRequests);
            Assert.Equal(0, fake.RecordCount);
            Assert.Equal(0, fake.UnauthorizedRequests);
            Assert.Empty(server.Stores.GetDnsTxt("_acme-challenge.example.com"));
            Assert.Empty(server.Stores.GetDnsTxt("_acme-challenge.www.example.com"));
            Assert.False(File.Exists(Path.Combine(certificate.StateDirectory, "pending-order.json")));
            Assert.Empty(host.AcmeStatus!.ManualDnsRequests);
            Assert.Equal("Installed", host.AcmeStatus.LastAction);
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_ManualDns01_AcrossNewHostInstances_ResumesPersistedOrderAfterTxtIsPublished()
    {
        using var directory = new TestDirectory();
        using var server = new MockAcmeServer();
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Dns01 = new AcmeDns01ChallengeConfig { Provider = AcmeDnsProviderKind.Manual },
            });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        string pendingOrderPath = Path.Combine(certificate.StateDirectory, "pending-order.json");

        ManualDnsTxtRequest firstRequest;
        ServerHostCreateResult firstCreated = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(firstCreated.Succeeded, string.Join(" | ", firstCreated.Diagnostics));
        ServerHost first = firstCreated.Host!;
        try
        {
            ServerHostStartException start = await Assert.ThrowsAsync<ServerHostStartException>(() => first.StartAsync());
            Assert.Equal(HostErrorCodes.AcmeCertificateUnavailable, start.Diagnostic.Code);
            Assert.Equal("AwaitingManualDns", first.AcmeStatus!.LastAction);
            firstRequest = Assert.Single(first.AcmeStatus.ManualDnsRequests);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(0, server.CertificateDownloads);
            Assert.True(File.Exists(pendingOrderPath));
            Assert.False(first.AcmeStatus.RenewalLoopRunning);
        }
        finally
        {
            await first.DisposeAsync();
        }

        ServerHostCreateResult secondCreated = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(secondCreated.Succeeded, string.Join(" | ", secondCreated.Diagnostics));
        ServerHost second = secondCreated.Host!;
        try
        {
            await Assert.ThrowsAsync<ServerHostStartException>(() => second.StartAsync());
            ServerHostAcmeStatus waiting = second.AcmeStatus!;
            Assert.Equal("PendingOrderExists", waiting.LastAction);
            ManualDnsTxtRequest secondRequest = Assert.Single(waiting.ManualDnsRequests);
            Assert.Equal(firstRequest.OrderUrl, secondRequest.OrderUrl);
            Assert.Equal(firstRequest.AuthorizationUrl, secondRequest.AuthorizationUrl);
            Assert.Equal(firstRequest.ChallengeUrl, secondRequest.ChallengeUrl);
            Assert.Equal(firstRequest.RecordName, secondRequest.RecordName);
            Assert.Equal(firstRequest.RecordValue, secondRequest.RecordValue);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(0, server.CertificateDownloads);
            Assert.Equal(0, server.ChallengeTriggerRequests);
            Assert.True(File.Exists(pendingOrderPath));
        }
        finally
        {
            await second.DisposeAsync();
        }

        server.ExternalDnsTxtLookup = (name, value) =>
            name == firstRequest.RecordName && value == firstRequest.RecordValue;
        ServerHostCreateResult thirdCreated = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(thirdCreated.Succeeded, string.Join(" | ", thirdCreated.Diagnostics));
        ServerHost third = thirdCreated.Host!;
        try
        {
            await Assert.ThrowsAsync<ServerHostStartException>(() => third.StartAsync());
            Assert.Equal("PendingOrderExists", third.AcmeStatus!.LastAction);
            Assert.Equal(1, server.NewOrderRequests);
            AcmeOrderWorkflowResult resumed = await third.ResumeAcmeManualDnsAsync();
            Assert.True(resumed.Succeeded, resumed.Status + " " + third.AcmeStatus!.LastFailure);
            Assert.Equal(AcmeOrderWorkflowStatus.Installed, resumed.Status);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.Equal(1, server.ChallengeTriggerRequests);
            Assert.Equal(1, server.CertificateDownloads);
            ServerHostAcmeStatus installed = third.AcmeStatus!;
            Assert.Equal("Installed", installed.LastAction);
            Assert.Empty(installed.ManualDnsRequests);
            ManualDnsTxtCleanup cleanup = Assert.Single(installed.ManualDnsCleanups);
            Assert.Equal(firstRequest.RecordName, cleanup.RecordName);
            Assert.Equal(firstRequest.RecordValue, cleanup.RecordValue);
            Assert.False(File.Exists(pendingOrderPath));
            await third.StartAsync();
            string fingerprint = third.CertificateStatus.Sha256Fingerprint!;
            Assert.Equal(CertificateSourceKind.Acme, third.CertificateStatus.SourceKind);
            await AssertCoverCertificateAsync(third, fingerprint);
            await third.StopAsync();
            Assert.False(third.AcmeStatus!.RenewalLoopRunning);
        }
        finally
        {
            await third.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_DiscardPendingManualDnsOrder_RemovesStaleState_AndAllowsFreshOrder()
    {
        using var directory = new TestDirectory();
        using var server = new MockAcmeServer();
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Dns01 = new AcmeDns01ChallengeConfig { Provider = AcmeDnsProviderKind.Manual },
            });
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        string pendingOrderPath = Path.Combine(certificate.StateDirectory, "pending-order.json");

        ServerHostCreateResult firstCreated = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(firstCreated.Succeeded, string.Join(" | ", firstCreated.Diagnostics));
        ServerHost first = firstCreated.Host!;
        try
        {
            await Assert.ThrowsAsync<ServerHostStartException>(() => first.StartAsync());
            Assert.Equal("AwaitingManualDns", first.AcmeStatus!.LastAction);
            Assert.Single(first.AcmeStatus.ManualDnsRequests);
            Assert.Equal(1, server.NewOrderRequests);
            Assert.True(await first.DiscardAcmePendingOrderAsync());
            ServerHostAcmeStatus discarded = first.AcmeStatus!;
            Assert.Equal("DiscardedPendingOrder", discarded.LastAction);
            Assert.Contains("discarded", discarded.LastMessage, StringComparison.OrdinalIgnoreCase);
            Assert.Empty(discarded.ManualDnsRequests);
            Assert.False(File.Exists(pendingOrderPath));
        }
        finally
        {
            await first.DisposeAsync();
        }

        ServerHostCreateResult secondCreated = await ServerHost.CreateAsync(config, Options(server, resolver));
        Assert.True(secondCreated.Succeeded, string.Join(" | ", secondCreated.Diagnostics));
        ServerHost second = secondCreated.Host!;
        try
        {
            await Assert.ThrowsAsync<ServerHostStartException>(() => second.StartAsync());
            Assert.Equal("AwaitingManualDns", second.AcmeStatus!.LastAction);
            Assert.Equal(2, server.NewOrderRequests);
            ManualDnsTxtRequest fresh = Assert.Single(second.AcmeStatus.ManualDnsRequests);
            Assert.True(File.Exists(pendingOrderPath));
            server.ExternalDnsTxtLookup = (name, value) => name == fresh.RecordName && value == fresh.RecordValue;
            AcmeOrderWorkflowResult resumed = await second.ResumeAcmeManualDnsAsync();
            Assert.True(resumed.Succeeded, resumed.Status + " " + second.AcmeStatus!.LastFailure);
            Assert.Equal(2, server.NewOrderRequests);
            Assert.Equal(1, server.CertificateDownloads);
            Assert.Equal("Installed", second.AcmeStatus.LastAction);
            Assert.Contains(second.AcmeStatus.ManualDnsCleanups, cleanup =>
                cleanup.RecordName == fresh.RecordName && cleanup.RecordValue == fresh.RecordValue);
            Assert.False(File.Exists(pendingOrderPath));
        }
        finally
        {
            await second.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_BackgroundRenewal_RenewsShortLivedCertificate_WhenDue_AndStopsCleanly()
    {
        using var directory = new TestDirectory();
        using var server = new MockAcmeServer
        {
            LeafLifetime = TimeSpan.FromSeconds(60),
            LeafNotBeforeSkew = TimeSpan.FromMilliseconds(500),
        };
        int port = FreePort();
        server.ExternalHttp01Response = token =>
        {
            try
            {
                using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
                return client.GetStringAsync("http://127.0.0.1:" + port + "/.well-known/acme-challenge/" + token).GetAwaiter().GetResult();
            }
            catch (Exception)
            {
                return null;
            }
        };
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = port },
            },
            checkIntervalSeconds: 1,
            renewBeforeFraction: 0.9);
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        var acme = new ServerHostAcmeOptions
        {
            AcmeHttpMessageHandler = new NonDisposingHandler(server),
            TrustedRoots = server.CreateTrustRoots(),
            Retry = new AcmeRetryOptions
            {
                MaxRetryAfterRetries = 0,
                BaseDelay = TimeSpan.FromMilliseconds(100),
                MaxDelay = TimeSpan.FromSeconds(1),
                JitterFraction = 0.1,
            },
            Polling = new AcmePollingOptions
            {
                DefaultInterval = TimeSpan.FromMilliseconds(50),
                MaxDelay = TimeSpan.FromMilliseconds(250),
                MaxPolls = 80,
            },
            JitterSource = static () => 0.5,
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, Options(server, resolver, acme));
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            await host.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));
            Assert.Equal(1, server.CertificateDownloads);
            Assert.Equal("Installed", host.AcmeStatus!.LastAction);
            ServerHostAcmeStatus initial = host.AcmeStatus;
            Assert.Equal(RenewalSchedule.GetRenewalStart(
                host.CertificateStatus.NotBefore!.Value, host.CertificateStatus.NotAfter!.Value, 0.9), initial.NextAttemptAt);
            Assert.True(initial.NextAttemptAt!.Value - initial.LastSuccessAt!.Value > TimeSpan.FromSeconds(3),
                "The short-lived certificate should not be due immediately after issuance.");
            string oldFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            await AssertCoverCertificateAsync(host, oldFingerprint);
            Assert.True(host.AcmeStatus.RenewalLoopRunning);
            // Cover reload and the coordinator's status snapshot are separate observations.
            // Wait until both show the renewal outcome; the next poll tick reports NotDue.
            bool renewalSettled = false;
            await WaitUntilAsync(
                () =>
                {
                    bool settled = server.CertificateDownloads >= 2 &&
                        host.CertificateStatus.Sha256Fingerprint is { } fingerprint &&
                        !string.Equals(fingerprint, oldFingerprint, StringComparison.Ordinal) &&
                        host.AcmeStatus is { LastAction: "Installed", ConsecutiveFailures: 0 };
                    if (settled) renewalSettled = true;
                    return settled;
                },
                TimeSpan.FromSeconds(25),
                "the background loop to install and report the renewed short-lived certificate");
            Assert.True(renewalSettled);
            string renewedFingerprint = host.CertificateStatus.Sha256Fingerprint!;
            Assert.NotEqual(oldFingerprint, renewedFingerprint);
            Assert.Equal(0, host.AcmeStatus!.ConsecutiveFailures);
            Assert.True(server.NewOrderRequests >= 2);
            await AssertCoverCertificateAsync(host, renewedFingerprint);

            await host.StopAsync();
            int downloadsAfterStop = server.CertificateDownloads;
            Assert.False(host.AcmeStatus!.RenewalLoopRunning);
            Assert.False(host.AcmeStatus.ChallengeServersRunning);
            await Task.Delay(TimeSpan.FromMilliseconds(1500));
            Assert.Equal(downloadsAfterStop, server.CertificateDownloads);
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    [Fact]
    public async Task Host_RenewalBackoffAndLease_SurviveRestart_AndLeaseContentionRetainsOldCertificate()
    {
        using var directory = new TestDirectory();
        var clock = new TestClock(DateTimeOffset.UtcNow);
        using var server = new MockAcmeServer
        {
            TimeProvider = clock,
            LeafLifetime = SyntheticLeafLifetime,
            LeafNotBeforeSkew = SyntheticLeafNotBeforeSkew,
        };
        int port = FreePort();
        server.ExternalHttp01Response = token =>
        {
            try
            {
                using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
                return client.GetStringAsync("http://127.0.0.1:" + port + "/.well-known/acme-challenge/" + token).GetAwaiter().GetResult();
            }
            catch (Exception)
            {
                return null;
            }
        };
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                Http01 = new AcmeHttp01ChallengeConfig { Bind = "127.0.0.1", Port = port },
            },
            checkIntervalSeconds: 3600,
            renewBeforeFraction: 0.9);
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        ServerHostAcmeOptions NewAcmeOptions() => new()
        {
            AcmeHttpMessageHandler = new NonDisposingHandler(server),
            TrustedRoots = server.CreateTrustRoots(),
            TimeProvider = clock,
            JitterSource = static () => 0.5,
            Retry = new AcmeRetryOptions
            {
                MaxRetryAfterRetries = 0,
                BaseDelay = TimeSpan.FromSeconds(5),
                MaxDelay = TimeSpan.FromHours(1),
                JitterFraction = 0.2,
            },
        };

        string oldFingerprint;
        DateTimeOffset expectedNext;
        ServerHostCreateResult firstCreated = await ServerHost.CreateAsync(config, Options(server, resolver, NewAcmeOptions()));
        Assert.True(firstCreated.Succeeded, string.Join(" | ", firstCreated.Diagnostics));
        ServerHost first = firstCreated.Host!;
        try
        {
            await first.StartAsync();
            Assert.Equal(1, server.CertificateDownloads);
            oldFingerprint = first.CertificateStatus.Sha256Fingerprint!;
            DateTimeOffset dueAt = first.AcmeStatus!.NextAttemptAt!.Value;
            Assert.Equal(RenewalSchedule.GetRenewalStart(
                first.CertificateStatus.NotBefore!.Value, first.CertificateStatus.NotAfter!.Value, 0.9), dueAt);
            clock.Set(dueAt);
            server.RateLimitNewOrderResponses = 1;
            server.RateLimitRetryAfterSeconds = 120;
            AcmePersistentRenewalOutcome failed = await first.RunAcmeRenewalAsync();
            Assert.Equal(AcmePersistentRenewalAction.FailedRetained, failed.Action);
            Assert.Equal(1, failed.ConsecutiveFailures);
            Assert.Equal(TimeSpan.FromSeconds(132), failed.RetryDelay);
            expectedNext = dueAt + TimeSpan.FromSeconds(132);
            Assert.Equal(expectedNext, failed.NextAttemptAt);
            AcmeFailure failure = Assert.IsType<AcmeFailure>(failed.Workflow!.Failure);
            Assert.Equal("rateLimited", failure.Code);
            Assert.True(failure.Retryable);
            Assert.Equal(TimeSpan.FromSeconds(120), failure.RetryAfter);
            ServerHostAcmeStatus failedStatus = first.AcmeStatus!;
            Assert.Equal("FailedRetained", failedStatus.LastAction);
            Assert.Equal(1, failedStatus.ConsecutiveFailures);
            Assert.Equal(expectedNext, failedStatus.NextAttemptAt);
            Assert.Contains("rateLimited", failedStatus.LastFailure);
            Assert.Equal(oldFingerprint, first.CertificateStatus.Sha256Fingerprint);
            await AssertCoverCertificateAsync(first, oldFingerprint);
            await AssertStoredCertificateTimeValidAsync(certificate.StateDirectory, server.RootCertificate, clock.GetUtcNow());
            Assert.Equal(1, server.CertificateDownloads);
        }
        finally
        {
            await first.DisposeAsync();
        }

        int requestsBeforeRestart = server.RequestsTotal;
        int ordersBeforeRestart = server.NewOrderRequests;
        ServerHostCreateResult secondCreated = await ServerHost.CreateAsync(config, Options(server, resolver, NewAcmeOptions()));
        Assert.True(secondCreated.Succeeded, string.Join(" | ", secondCreated.Diagnostics));
        ServerHost second = secondCreated.Host!;
        try
        {
            await second.StartAsync();
            ServerHostAcmeStatus restored = second.AcmeStatus!;
            Assert.Equal("NotDue", restored.LastAction);
            Assert.Equal(1, restored.ConsecutiveFailures);
            Assert.Equal(expectedNext, restored.NextAttemptAt);
            Assert.Equal(requestsBeforeRestart, server.RequestsTotal);
            Assert.Equal(ordersBeforeRestart, server.NewOrderRequests);
            Assert.Equal(oldFingerprint, second.CertificateStatus.Sha256Fingerprint);
            Assert.Equal(CertificateSourceKind.Acme, second.CertificateStatus.SourceKind);
            await AssertCoverCertificateAsync(second, oldFingerprint);

            var leaseProvider = new FileRenewalLeaseProvider(certificate.StateDirectory);
            IAcmeRenewalLease? externalLease = leaseProvider.TryAcquire();
            Assert.NotNull(externalLease);
            try
            {
                clock.Set(expectedNext);
                AcmePersistentRenewalOutcome blocked = await second.RunAcmeRenewalAsync();
                Assert.Equal(AcmePersistentRenewalAction.AlreadyRunning, blocked.Action);
                Assert.Null(blocked.Workflow);
                ServerHostAcmeStatus blockedStatus = second.AcmeStatus!;
                Assert.Equal("AlreadyRunning", blockedStatus.LastAction);
                Assert.Equal(1, blockedStatus.ConsecutiveFailures);
                Assert.Equal(expectedNext, blockedStatus.NextAttemptAt);
                Assert.Equal(restored.LastAttemptAt, blockedStatus.LastAttemptAt);
                Assert.Equal(restored.LastSuccessAt, blockedStatus.LastSuccessAt);
                Assert.Equal(restored.LastFailure, blockedStatus.LastFailure);
                Assert.Equal(requestsBeforeRestart, server.RequestsTotal);
                Assert.Equal(ordersBeforeRestart, server.NewOrderRequests);
                Assert.Equal(oldFingerprint, second.CertificateStatus.Sha256Fingerprint);
                await AssertCoverCertificateAsync(second, oldFingerprint);
                AcmeRenewalState? persisted = await new FileRenewalStateStore(certificate.StateDirectory).LoadAsync();
                Assert.NotNull(persisted);
                Assert.Equal(1, persisted!.ConsecutiveFailures);
                Assert.Equal(expectedNext, persisted.NextAttemptAt);
                Assert.Equal(AcmePersistentRenewalAction.FailedRetained, persisted.LastOutcome);
                Assert.Equal("rateLimited", persisted.LastErrorCode);
            }
            finally
            {
                externalLease!.Dispose();
            }

            AcmePersistentRenewalOutcome installed = await second.RunAcmeRenewalAsync();
            Assert.True(installed.Succeeded,
                installed.Action + " " + installed.Message + " " + second.AcmeStatus!.LastFailure);
            Assert.Equal(AcmePersistentRenewalAction.Installed, installed.Action);
            Assert.Equal(0, installed.ConsecutiveFailures);
            Assert.Equal(2, server.CertificateDownloads);
            Assert.Equal(3, server.NewOrderRequests);
            string renewedFingerprint = second.CertificateStatus.Sha256Fingerprint!;
            Assert.NotEqual(oldFingerprint, renewedFingerprint);
            Assert.Equal("Installed", second.AcmeStatus!.LastAction);
            Assert.Equal(0, second.AcmeStatus.ConsecutiveFailures);
            Assert.True(second.AcmeStatus.NextAttemptAt > clock.GetUtcNow());
            await AssertCoverCertificateAsync(second, renewedFingerprint);
            await AssertStoredCertificateTimeValidAsync(certificate.StateDirectory, server.RootCertificate, clock.GetUtcNow());
            AcmeRenewalState? completed = await new FileRenewalStateStore(certificate.StateDirectory).LoadAsync();
            Assert.NotNull(completed);
            Assert.Equal(0, completed!.ConsecutiveFailures);
            Assert.Equal(AcmePersistentRenewalAction.Installed, completed.LastOutcome);
            Assert.Equal(second.AcmeStatus.NextAttemptAt, completed.NextAttemptAt);
        }
        finally
        {
            await second.DisposeAsync();
        }

        using IAcmeRenewalLease? finalLease = new FileRenewalLeaseProvider(certificate.StateDirectory).TryAcquire();
        Assert.NotNull(finalLease);
    }

    [PebbleFact]
    public async Task Host_TlsAlpn01_RealPebble_ValidatesConfiguredListener_AndInstallsCertificate()
    {
        using var directory = new TestDirectory();
        int tlsPort = FreePort();
        int unusedHttpPort = FreePort();
        await using PebbleTestEnvironment pebble = await PebbleTestEnvironment.StartAsync(unusedHttpPort, tlsPort);
        var (certificate, resolver) = CreateAcmeConfig(directory,
            new AcmeChallengeConfig
            {
                TlsAlpn01 = new AcmeTlsAlpn01ChallengeConfig { Bind = "127.0.0.1", Port = tlsPort },
            },
            directoryUrl: pebble.DirectoryUrl);
        ServerConfig config = HostConfigJson.Parse(HostConfigJson.SelfSigned()) with { Certificate = certificate };
        var acme = new ServerHostAcmeOptions
        {
            Transport = new HttpClientAcmeTransport(pebble.HttpClient),
            TrustedRoots = new X509Certificate2Collection { pebble.RootCertificate },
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
            JitterSource = static () => 0.5,
        };
        var options = new ServerHostOptions
        {
            EnvironmentSecretResolver = resolver,
            FileSecretResolver = resolver,
            UseEphemeralPortsForTesting = true,
            AllowTls12Compatibility = true,
            Acme = acme,
        };
        ServerHostCreateResult created = await ServerHost.CreateAsync(config, options);
        Assert.True(created.Succeeded, string.Join(" | ", created.Diagnostics));
        ServerHost host = created.Host!;
        try
        {
            await host.StartAsync().WaitAsync(TimeSpan.FromSeconds(60));
            Assert.Equal(CertificateSourceKind.Acme, host.CertificateStatus.SourceKind);
            Assert.Equal(CertificateTrustLevel.UntrustedChain, host.CertificateStatus.TrustLevel);
            Assert.Equal("Installed", host.AcmeStatus!.LastAction);
            Assert.True(host.AcmeStatus.ChallengeServersRunning);
            Assert.True(host.AcmeStatus.RenewalLoopRunning);
            Assert.Equal(0, host.AcmeStatus.ConsecutiveFailures);
            string fingerprint = host.CertificateStatus.Sha256Fingerprint!;
            Assert.False(string.IsNullOrWhiteSpace(fingerprint));
            await AssertCoverCertificateAsync(host, fingerprint);
            await host.StopAsync();
            Assert.False(host.AcmeStatus!.RenewalLoopRunning);
            Assert.False(host.AcmeStatus.ChallengeServersRunning);
            using TcpListener probe = new(IPAddress.Loopback, tlsPort);
            probe.Start();
        }
        finally
        {
            await host.DisposeAsync();
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string description)
    {
        DateTimeOffset deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (condition()) return;
            await Task.Delay(TimeSpan.FromMilliseconds(25));
        }

        Assert.True(condition(), "Timed out waiting for " + description + ".");
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now;

        public TestClock(DateTimeOffset now)
        {
            _now = now;
        }

        public override DateTimeOffset GetUtcNow() => _now;

        public void Set(DateTimeOffset now) => _now = now;
    }

    private static void AssertPortCanBind(int port)
    {
        using TcpListener probe = new(IPAddress.Loopback, port);
        probe.Start();
    }

    private static bool IsPortBound(int port)
    {
        try
        {
            using TcpListener probe = new(IPAddress.Loopback, port);
            probe.Start();
            return false;
        }
        catch (SocketException)
        {
            return true;
        }
    }

    private static void AssertPortIsBound(int port)
    {
        Assert.True(IsPortBound(port), "Expected loopback port " + port + " to be bound.");
    }

    private sealed class CancelOnNewOrderHandler : DelegatingHandler
    {
        private readonly CancellationTokenSource _cts;
        private int _triggered;

        public CancelOnNewOrderHandler(HttpMessageHandler inner, CancellationTokenSource cts)
        {
            InnerHandler = inner;
            _cts = cts;
        }

        public bool Triggered => Volatile.Read(ref _triggered) != 0;

        public Action? OnTriggered { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post &&
                request.RequestUri?.AbsolutePath.EndsWith("/new-order", StringComparison.Ordinal) == true &&
                Interlocked.Exchange(ref _triggered, 1) == 0)
            {
                OnTriggered?.Invoke();
                _cts.Cancel();
                cancellationToken.ThrowIfCancellationRequested();
            }
            return base.SendAsync(request, cancellationToken);
        }
    }

    private sealed class NonDisposingHandler : DelegatingHandler
    {
        public NonDisposingHandler(HttpMessageHandler inner)
        {
            InnerHandler = inner;
        }

        // Hosts own and dispose their HttpClient. Keep the shared in-memory test CA alive
        // when a test simulates a process restart with a second ServerHost instance.
        protected override void Dispose(bool disposing)
        {
        }
    }

    private sealed class FailingCloudflareHandler : DelegatingHandler
    {
        public FailingCloudflareHandler(HttpMessageHandler inner)
            : base(inner)
        {
        }

        public bool FailWrites { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (FailWrites && request.Method != HttpMethod.Get)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                {
                    Content = new StringContent(
                        "{\"success\":false,\"result\":null,\"errors\":[{\"code\":10000,\"message\":\"synthetic outage\"}]}",
                        System.Text.Encoding.UTF8, "application/json"),
                });
            }

            return base.SendAsync(request, cancellationToken);
        }
    }
}
