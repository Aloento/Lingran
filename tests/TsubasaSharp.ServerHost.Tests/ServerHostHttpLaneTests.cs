using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.Auth;
using TsubasaSharp.Config;
using TsubasaSharp.HttpLane;
using TsubasaSharp.HttpLane.Hosting;
using TsubasaSharp.HttpLane.Bond;

namespace TsubasaSharp.ServerHost.Tests;

/// <summary>
/// Server-host functional evidence for the opt-in HTTP lane beside cover. These tests exercise the composed
/// ServerHost, not ClientHost, a complete VPN gateway, or a hard-gate pass. The positive authenticated lane
/// tests require TLS 1.3 and are skipped only on platforms that cannot negotiate it.
/// </summary>
public sealed class ServerHostHttpLaneTests
{
    private const string LanePath = "/api/stream";
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(20);

    private static ServerConfig Config() => HostConfigJson.Parse(HostConfigJson.SelfSigned());

    private static ServerHostHttpLaneOptions ValidLaneOptions(
        HttpLaneSessionHandler? handler = null, IBearerTokenStore? store = null)
        => new()
        {
            Handler = handler ?? ((_, _, _) => ValueTask.CompletedTask),
            BearerTokenStore = store ?? new InMemoryBearerTokenStore(),
        };

    private static StubCertificateMaterialProvider UnexpectedProvider()
        => new(_ => throw new InvalidOperationException(
            "Certificate material must not be requested for invalid HTTP lane options."));

    private static async Task<HostDiagnostic> AssertCreateFailureAsync(
        ServerConfig config, ServerHostOptions options, string code, string path)
    {
        var result = await ServerHost.CreateAsync(config, options);
        Assert.False(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Null(result.Host);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(code, diagnostic.Code);
        Assert.Equal(path, diagnostic.Path);
        Assert.False(string.IsNullOrWhiteSpace(diagnostic.Message));
        return diagnostic;
    }

    [Fact]
    public async Task CreateAsync_HttpLaneWithoutHandler_FailsBeforeCertificateProvider()
    {
        var provider = UnexpectedProvider();
        var options = new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            HttpLane = new ServerHostHttpLaneOptions { BearerTokenStore = new InMemoryBearerTokenStore() },
        };

        await AssertCreateFailureAsync(Config(), options,
            HostErrorCodes.HttpLaneHandlerRequired, "$.httpLane.handler");

        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_HttpLaneHandlerWithoutCallerOwnedStore_FailsBeforeCertificateProvider()
    {
        var provider = UnexpectedProvider();
        var options = new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            HttpLane = new ServerHostHttpLaneOptions { Handler = (_, _, _) => ValueTask.CompletedTask },
        };

        await AssertCreateFailureAsync(Config(), options,
            HostErrorCodes.HttpLaneBearerTokenStoreRequired, "$.httpLane.bearerTokenStore");

        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_HttpLaneWithNullLaneOptions_FailsBeforeCertificateProvider()
    {
        var provider = UnexpectedProvider();
        var options = new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            HttpLane = new ServerHostHttpLaneOptions
            {
                Handler = (_, _, _) => ValueTask.CompletedTask,
                BearerTokenStore = new InMemoryBearerTokenStore(),
                LaneOptions = null,
            },
        };

        await AssertCreateFailureAsync(Config(), options,
            HostErrorCodes.HttpLaneOptionsInvalid, "$.httpLane.laneOptions");

        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_HttpLaneUnusableSettings_FailWithFieldDiagnosticsBeforeCertificateProvider()
    {
        var cases = new (string Name, HttpLaneServerOptions Options, string Field)[]
        {
            ("null path", new HttpLaneServerOptions { Path = null! }, "path"),
            ("empty path", new HttpLaneServerOptions { Path = "" }, "path"),
            ("relative path", new HttpLaneServerOptions { Path = "api/stream" }, "path"),
            ("query path", new HttpLaneServerOptions { Path = "/api/stream?x=1" }, "path"),
            ("fragment path", new HttpLaneServerOptions { Path = "/api/stream#x" }, "path"),
            ("control path", new HttpLaneServerOptions { Path = "/api/" + (char)7 }, "path"),
            ("path over 2048 characters", new HttpLaneServerOptions { Path = "/" + new string('a', 2048) }, "path"),
            ("packet size too small", new HttpLaneServerOptions { MaxPacketSize = 63 }, "maxPacketSize"),
            ("packet size too large", new HttpLaneServerOptions { MaxPacketSize = 65536 }, "maxPacketSize"),
            ("concurrency zero", new HttpLaneServerOptions { MaxConcurrentLanes = 0 }, "maxConcurrentLanes"),
            ("concurrency over 1024", new HttpLaneServerOptions { MaxConcurrentLanes = 1025 }, "maxConcurrentLanes"),
            ("queue zero", new HttpLaneServerOptions { OutboundQueueCapacity = 0 }, "outboundQueueCapacity"),
            ("queue over 1024", new HttpLaneServerOptions { OutboundQueueCapacity = 1025 }, "outboundQueueCapacity"),
            ("batch smaller than one frame", new HttpLaneServerOptions { MaxWriteBatchBytes = 16388 }, "maxWriteBatchBytes"),
            ("batch over 16 MiB", new HttpLaneServerOptions { MaxWriteBatchBytes = 16 * 1024 * 1024 + 1 }, "maxWriteBatchBytes"),
            ("revalidation below 50 ms", new HttpLaneServerOptions { TokenRevalidationInterval = TimeSpan.FromMilliseconds(49) }, "tokenRevalidationInterval"),
            ("revalidation over five minutes", new HttpLaneServerOptions { TokenRevalidationInterval = TimeSpan.FromMinutes(5) + TimeSpan.FromTicks(1) }, "tokenRevalidationInterval"),
        };

        foreach (var (name, laneOptions, field) in cases)
        {
            var provider = UnexpectedProvider();
            var options = new ServerHostOptions
            {
                CertificateMaterialProvider = provider,
                HttpLane = new ServerHostHttpLaneOptions
                {
                    Handler = (_, _, _) => ValueTask.CompletedTask,
                    BearerTokenStore = new InMemoryBearerTokenStore(),
                    LaneOptions = laneOptions,
                },
            };

            var diagnostic = await AssertCreateFailureAsync(Config(), options,
                HostErrorCodes.HttpLaneOptionsInvalid, "$.httpLane.laneOptions." + field);
            Assert.True(diagnostic.Message.Length > 0, name);
            Assert.Equal(0, provider.Calls);
        }
    }

    [Fact]
    public async Task CreateAsync_HttpLaneRejectsOwnedCallbackInsecureSettingAndTls12Conflict()
    {
        var provider = UnexpectedProvider();
        var callbackOptions = new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            HttpLane = new ServerHostHttpLaneOptions
            {
                Handler = (_, _, _) => ValueTask.CompletedTask,
                BearerTokenStore = new InMemoryBearerTokenStore(),
                LaneOptions = new HttpLaneServerOptions { OnLaneStartedAsync = (_, _) => ValueTask.CompletedTask },
            },
        };
        await AssertCreateFailureAsync(Config(), callbackOptions,
            HostErrorCodes.HttpLaneOptionsInvalid, "$.httpLane.laneOptions.onLaneStartedAsync");

        var insecureOptions = new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            HttpLane = new ServerHostHttpLaneOptions
            {
                Handler = (_, _, _) => ValueTask.CompletedTask,
                BearerTokenStore = new InMemoryBearerTokenStore(),
                LaneOptions = new HttpLaneServerOptions { RequireHttps = false },
            },
        };
        await AssertCreateFailureAsync(Config(), insecureOptions,
            HostErrorCodes.HttpLaneOptionsInvalid, "$.httpLane.laneOptions.requireHttps");

        var tls12Options = new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            AllowTls12Compatibility = true,
            HttpLane = ValidLaneOptions(),
        };
        await AssertCreateFailureAsync(Config(), tls12Options,
            HostErrorCodes.HttpLaneTls12Conflict, "$.httpLane");

        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CreateAsync_HttpLaneDefaultSettings_ComposesLaneWithoutBindingOrEnablingHttpsOptOut()
    {
        var result = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            HttpLane = ValidLaneOptions(),
        });

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        await using var host = result.Host!;
        Assert.True(host.HttpLaneEnabled);
        Assert.False(host.HttpLaneGroupedEnabled);
        Assert.Null(host.HttpLaneBondOptions);
        Assert.Empty(host.ActiveHttpLaneBondStatuses);
        Assert.Equal(0, host.PendingHttpLaneGroups);
        Assert.NotNull(host.HttpLaneSessions);
        Assert.False(host.GetStatus().Running);
        Assert.Equal(0, host.ActiveHttpLaneSessions);
        Assert.Equal(0, host.ActiveHttpLanes);
        var options = host.HttpLaneSessions!.Lane.Options;
        Assert.Equal(LanePath, options.Path);
        Assert.True(options.RequireHttps);
        Assert.NotNull(options.OnLaneStartedAsync);
        Assert.Equal(Ts1FrameCodec.DefaultMaxPacketSize, options.MaxPacketSize);
        Assert.Equal(4, options.MaxConcurrentLanes);
        Assert.Equal(256, options.OutboundQueueCapacity);
        Assert.Equal(256 * 1024, options.MaxWriteBatchBytes);
    }

    [Fact]
    public async Task CreateAsync_HttpLaneBondOptions_ComposesGroupedHostAndForwardsPolicyWithoutClamp()
    {
        var policy = new BondCarrierOptions
        {
            LaneCount = 4,
            InboundWindowPackets = 2048,
            InboundWindowBytes = 2 * 1024 * 1024,
            GapExpiryMs = 175,
            RetireFailedLanes = true,
        };
        var result = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            HttpLane = new ServerHostHttpLaneOptions
            {
                Handler = (_, _, _) => ValueTask.CompletedTask,
                BearerTokenStore = new InMemoryBearerTokenStore(),
                LaneOptions = new HttpLaneServerOptions { MaxConcurrentLanes = 4 },
                BondOptions = policy,
            },
        });

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        await using var host = result.Host!;
        Assert.True(host.HttpLaneEnabled);
        Assert.True(host.HttpLaneGroupedEnabled);
        Assert.Same(policy, host.HttpLaneBondOptions);
        Assert.Equal(0, host.ActiveHttpLaneSessions);
        Assert.Equal(0, host.ActiveHttpLanes);
        Assert.Equal(0, host.PendingHttpLaneGroups);
        Assert.Empty(host.ActiveHttpLaneBondStatuses);
        var sessions = Assert.IsType<HttpLaneBondSessionServer>(host.HttpLaneSessions);
        Assert.Same(policy, sessions.BondOptions);
        Assert.Equal(2048, sessions.BondOptions.InboundWindowPackets);
        Assert.Equal(2 * 1024 * 1024, sessions.BondOptions.InboundWindowBytes);
        Assert.Equal(175, sessions.BondOptions.GapExpiryMs);
        Assert.True(sessions.BondOptions.RetireFailedLanes);
        Assert.True(sessions.Lane.Options.AllowGroupedLanes);
        Assert.True(sessions.Lane.Options.RequireGroupedLanes);
        Assert.True(sessions.Lane.Options.RequireHttps);
        Assert.Equal(4, sessions.Lane.Options.MaxConcurrentLanes);
        Assert.NotNull(sessions.Lane.Options.OnLaneStartedAsync);
    }

    [Fact]
    public async Task CreateAsync_HttpLaneInvalidBondOptions_FailBeforeCertificateProvider()
    {
        var cases = new (BondCarrierOptions Policy, HttpLaneServerOptions Lane, string Path)[]
        {
            (new BondCarrierOptions { LaneCount = 1 }, new HttpLaneServerOptions(), "$.httpLane.bondOptions.laneCount"),
            (new BondCarrierOptions { LaneCount = 3 }, new HttpLaneServerOptions(), "$.httpLane.bondOptions.laneCount"),
            (new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 0 }, new HttpLaneServerOptions(), "$.httpLane.bondOptions"),
            (new BondCarrierOptions { LaneCount = 2, InboundWindowPackets = 65537 }, new HttpLaneServerOptions(), "$.httpLane.bondOptions"),
            (new BondCarrierOptions { LaneCount = 2, InboundWindowBytes = 64L * 1024 * 1024 + 1 }, new HttpLaneServerOptions(), "$.httpLane.bondOptions"),
            (new BondCarrierOptions { LaneCount = 2, GapExpiryMs = 60001 }, new HttpLaneServerOptions(), "$.httpLane.bondOptions"),
            (new BondCarrierOptions { LaneCount = 2, GapExpiryMs = 0, RetireFailedLanes = true }, new HttpLaneServerOptions(), "$.httpLane.bondOptions"),
            (new BondCarrierOptions { LaneCount = 8 }, new HttpLaneServerOptions { MaxConcurrentLanes = 4 }, "$.httpLane.laneOptions.maxConcurrentLanes"),
        };
        foreach (var item in cases)
        {
            var provider = UnexpectedProvider();
            var options = new ServerHostOptions
            {
                CertificateMaterialProvider = provider,
                HttpLane = new ServerHostHttpLaneOptions
                {
                    Handler = (_, _, _) => ValueTask.CompletedTask,
                    BearerTokenStore = new InMemoryBearerTokenStore(),
                    LaneOptions = item.Lane,
                    BondOptions = item.Policy,
                },
            };
            await AssertCreateFailureAsync(Config(), options, HostErrorCodes.HttpLaneOptionsInvalid, item.Path);
            Assert.Equal(0, provider.Calls);
        }
    }

    [Fact]
    public async Task CreateAsync_HttpLaneCustomSettings_CopiesSafeSettingsAndKeepsHttpsRequired()
    {
        var configured = new HttpLaneServerOptions
        {
            Path = "/custom/lane",
            MaxPacketSize = 4096,
            MaxConcurrentLanes = 2,
            OutboundQueueCapacity = 3,
            MaxWriteBatchBytes = 64 * 1024,
            TokenRevalidationInterval = TimeSpan.FromMilliseconds(750),
            RequireHttps = true,
        };
        var result = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            HttpLane = new ServerHostHttpLaneOptions
            {
                Handler = (_, _, _) => ValueTask.CompletedTask,
                BearerTokenStore = new InMemoryBearerTokenStore(),
                LaneOptions = configured,
            },
        });

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        await using var host = result.Host!;
        var actual = host.HttpLaneSessions!.Lane.Options;
        Assert.NotSame(configured, actual);
        Assert.Equal(configured.Path, actual.Path);
        Assert.Equal(configured.MaxPacketSize, actual.MaxPacketSize);
        Assert.Equal(configured.MaxConcurrentLanes, actual.MaxConcurrentLanes);
        Assert.Equal(configured.OutboundQueueCapacity, actual.OutboundQueueCapacity);
        Assert.Equal(configured.MaxWriteBatchBytes, actual.MaxWriteBatchBytes);
        Assert.Equal(configured.TokenRevalidationInterval, actual.TokenRevalidationInterval);
        Assert.True(actual.RequireHttps);
        Assert.NotNull(actual.OnLaneStartedAsync);
    }

    [Fact]
    public async Task BuildAsync_CoverOnly_DoesNotEnableTheHttpLaneWindowOptIn()
    {
        var plan = await ServerHostPlanBuilder.BuildAsync(Config(), new ServerHostOptions(), CancellationToken.None);

        Assert.True(plan.Succeeded, HostConfigJson.Describe(plan.Diagnostics));
        var coverOptions = plan.CoverOptions!;
        try
        {
            Assert.Null(plan.HttpLaneSessions);
            Assert.Null(coverOptions.Preprocessor);
            Assert.False(coverOptions.EnableHttpLaneHttp2Tuning);
        }
        finally
        {
            await ServerHostPlanBuilder.DisposeQuietlyAsync(coverOptions.Certificates.Source!);
        }
    }

    [Fact]
    public async Task BuildAsync_HttpLane_WiresOnePreprocessorAndCallerOwnedOpaqueBearerServices()
    {
        var store = new InMemoryBearerTokenStore();
        var options = new ServerHostOptions { HttpLane = ValidLaneOptions(store: store) };
        var plan = await ServerHostPlanBuilder.BuildAsync(Config(), options, CancellationToken.None);

        Assert.True(plan.Succeeded, HostConfigJson.Describe(plan.Diagnostics));
        var coverOptions = plan.CoverOptions!;
        var sessions = plan.HttpLaneSessions!;
        try
        {
            Assert.NotNull(coverOptions.Preprocessor);
            Assert.Same(sessions.Lane, coverOptions.Preprocessor.Target);
            Assert.Equal(nameof(HttpLaneServer.TryHandleAsync), coverOptions.Preprocessor.Method.Name);
            Assert.NotNull(coverOptions.ConfigureServices);
            Assert.True(coverOptions.EnableHttpLaneHttp2Tuning);

            var services = new ServiceCollection();
            coverOptions.ConfigureServices(services);
            await using var provider = services.BuildServiceProvider();
            Assert.Same(store, provider.GetRequiredService<IBearerTokenStore>());
            var schemeProvider = provider.GetRequiredService<IAuthenticationSchemeProvider>();
            var scheme = await schemeProvider.GetSchemeAsync(BearerTokenDefaults.AuthenticationScheme);
            Assert.NotNull(scheme);
            Assert.Equal(typeof(BearerTokenAuthenticationHandler), scheme.HandlerType);
        }
        finally
        {
            await sessions.DisposeAsync();
            await ServerHostPlanBuilder.DisposeQuietlyAsync(coverOptions.Certificates.Source!);
        }
    }

    [Fact]
    public async Task CheckAsync_HttpLaneMissingStore_FailsClosedBeforeCertificatePreflight()
    {
        var provider = UnexpectedProvider();
        var result = await ServerHostCheck.CheckAsync(Config(), new ServerHostOptions
        {
            CertificateMaterialProvider = provider,
            HttpLane = new ServerHostHttpLaneOptions { Handler = (_, _, _) => ValueTask.CompletedTask },
        });

        Assert.False(result.Succeeded);
        Assert.Null(result.Certificate);
        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Equal(HostErrorCodes.HttpLaneBearerTokenStoreRequired, diagnostic.Code);
        Assert.Equal("$.httpLane.bearerTokenStore", diagnostic.Path);
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task CheckAsync_HttpLaneValidOptions_ReportsTls13Only()
    {
        var result = await ServerHostCheck.CheckAsync(Config(), new ServerHostOptions
        {
            HttpLane = ValidLaneOptions(),
        });

        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        Assert.Equal(["TLS 1.3"], result.TlsProtocols);
        Assert.DoesNotContain(HostWarnings.Tls12Compatibility, result.Warnings);
        Assert.NotNull(result.Certificate);
        Assert.True(result.Certificate!.HasActiveCertificate);
    }

    // ---------------------------------------------------------------------
    // Real Kestrel tests follow below.
    // ---------------------------------------------------------------------
    private static HttpClient CreateTls13PinnedHttpClient(ServerHost host)
    {
        string fingerprint = host.CertificateStatus.Sha256Fingerprint
            ?? throw new InvalidOperationException("The host did not report a SHA-256 certificate fingerprint.");
        var handler = new SocketsHttpHandler
        {
            EnableMultipleHttp2Connections = false,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            ConnectTimeout = TestTimeout,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, certificate, _, errors) =>
                {
                    // Test-only pinning for a loopback connection to a self-signed cover.example certificate.
                    if (errors != SslPolicyErrors.None
                        && (errors & ~(SslPolicyErrors.RemoteCertificateChainErrors | SslPolicyErrors.RemoteCertificateNameMismatch)) != 0)
                    {
                        return false;
                    }
                    return certificate is not null
                        && string.Equals(
                            Convert.ToHexStringLower(SHA256.HashData(certificate.GetRawCertData())),
                            fingerprint, StringComparison.Ordinal);
                },
            },
        };
        return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    private static async Task<HttpResponseMessage> GetCoverAsync(HttpClient client, int port, string path = "/")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get,
            new Uri("https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + path, UriKind.Absolute))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
    }

    private static HttpRequestMessage CreateLanePostRequest(int port, string? authorization)
    {
        var request = new HttpRequestMessage(HttpMethod.Post,
            new Uri("https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + LanePath, UriKind.Absolute))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent([]),
        };
        if (authorization is not null) request.Headers.TryAddWithoutValidation("Authorization", authorization);
        return request;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string because)
    {
        DateTime deadline = DateTime.UtcNow + TestTimeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                Assert.True(condition(), because);
                return;
            }
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    [Fact]
    public async Task CoverOnlyHost_WithTls12Compatibility_StillServesCoverAndAdvertisesHttp2Alpn()
    {
        var result = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            AllowTls12Compatibility = true,
            UseEphemeralPortsForTesting = true,
        });
        Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
        await using var host = result.Host!;
        await host.StartAsync();
        Assert.False(host.HttpLaneEnabled);
        Assert.Null(host.HttpLaneSessions);
        Assert.Equal(0, host.ActiveHttpLaneSessions);
        Assert.Equal(0, host.ActiveHttpLanes);

        await using (var alpn = await RawTlsConnection.ConnectAsync(
                         host.BoundPort, HostConfigJson.Domain, SslProtocols.Tls12, alpn: "h2"))
        {
            Assert.Equal(SslProtocols.Tls12, alpn.SslProtocol);
            Assert.Equal("h2", alpn.NegotiatedApplicationProtocol.ToString());
        }

        await using (var tls = await RawTlsConnection.ConnectAsync(
                         host.BoundPort, HostConfigJson.Domain, SslProtocols.Tls12, alpn: "http/1.1"))
        {
            await tls.SendRequestAsync("GET", "/", HostConfigJson.Domain);
            var home = await tls.ReadResponseAsync();
            Assert.Equal(200, home.StatusCode);
            Assert.Contains(HostConfigJson.BrandName, home.BodyText, StringComparison.Ordinal);

            await tls.SendRequestAsync("GET", LanePath, HostConfigJson.Domain);
            var notOwned = await tls.ReadResponseAsync();
            Assert.Equal(404, notOwned.StatusCode);
            Assert.Equal(string.Empty, notOwned.Header("WWW-Authenticate"));
        }

        await host.StopAsync();
        Assert.False(host.GetStatus().Running);
    }

    [Fact]
    public async Task StartAsync_HttpLaneListenerBindFailure_DisposesLaneServerAndReportsSanitizedDiagnostic()
    {
        using var occupied = new TcpListener(IPAddress.Loopback, 0);
        occupied.Start();
        int port = ((IPEndPoint)occupied.LocalEndpoint).Port;
        try
        {
            var result = await ServerHost.CreateAsync(
                HostConfigJson.Parse(HostConfigJson.SelfSigned(port: port)),
                new ServerHostOptions { HttpLane = ValidLaneOptions() });
            Assert.True(result.Succeeded, HostConfigJson.Describe(result.Diagnostics));
            await using var host = result.Host!;
            var sessions = host.HttpLaneSessions;
            Assert.NotNull(sessions);

            var exception = await Assert.ThrowsAsync<ServerHostStartException>(() => host.StartAsync());
            Assert.Equal(HostErrorCodes.ListenerBindFailed, exception.Diagnostic.Code);
            Assert.Equal("$.listeners", exception.Diagnostic.Path);
            Assert.DoesNotContain(port.ToString(CultureInfo.InvariantCulture), exception.Diagnostic.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("127.0.0.1", exception.Diagnostic.Message, StringComparison.Ordinal);
            Assert.False(host.GetStatus().Running);
            Assert.Equal(0, host.ActiveHttpLaneSessions);
            Assert.Equal(0, host.ActiveHttpLanes);

            var disposeTask = typeof(HttpLaneSessionServer).GetField(
                "_disposeTask", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(disposeTask);
            Task? pendingDispose = Assert.IsAssignableFrom<Task>(disposeTask.GetValue(sessions));
            Assert.NotNull(pendingDispose);
        }
        finally
        {
            occupied.Stop();
        }
        HostProcess.WaitUntilPortCanBindAsync(port);
    }

    [Tls13PlatformFact]
    public async Task HttpLane_AuthenticatedClientTls13_InvokesHandlerBesideCoverAndStopCancelsBeforeKestrel()
    {
        var store = new InMemoryBearerTokenStore();
        using var issued = await new BearerTokenService(store).IssueAsync("server-host-functional");
        var admitted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handlerCanceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int handlerCalls = 0;
        ServerHost? started = null;
        HttpLaneSessionHandler handler = async (_, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            admitted.TrySetResult(lane);
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                handlerCanceled.TrySetResult(started is not null && started.GetStatus().Running);
                throw;
            }
        };

        var created = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            HttpLane = ValidLaneOptions(handler, store),
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        started = host;
        await host.StartAsync();
        int port = host.BoundPort;
        using var httpClient = CreateTls13PinnedHttpClient(host);

        await using (HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + LanePath, UriKind.Absolute),
            BearerToken = issued.RevealSecret(),
        }, httpClient).AsTask().WaitAsync(TestTimeout))
        {
            HttpLaneServerLane lane = await admitted.Task.WaitAsync(TestTimeout);
            var closed = client.WaitForClosedAsync();

            Assert.Equal(1, Volatile.Read(ref handlerCalls));
            Assert.Equal(1, host.ActiveHttpLaneSessions);
            Assert.Equal(1, host.ActiveHttpLanes);
            Assert.Equal(issued.TokenId.ToString(), lane.TokenId);
            Assert.Equal(issued.DeviceId.ToString(), lane.DeviceId);
            Assert.Equal(issued.Label, lane.DeviceLabel);
            Assert.True(lane.User.Identity?.IsAuthenticated == true);

            using (HttpResponseMessage cover = await GetCoverAsync(httpClient, port))
            {
                Assert.Equal(HttpStatusCode.OK, cover.StatusCode);
                Assert.Equal(HttpVersion.Version20, cover.Version);
                string body = await cover.Content.ReadAsStringAsync().WaitAsync(TestTimeout);
                Assert.Contains(HostConfigJson.BrandName, body, StringComparison.Ordinal);
            }

            await host.StopAsync();

            Assert.False(host.GetStatus().Running);
            Assert.True(await handlerCanceled.Task.WaitAsync(TestTimeout),
                "The lane handler was not canceled while Kestrel was still running.");
            Assert.Equal(0, host.ActiveHttpLaneSessions);
            Assert.Equal(0, host.ActiveHttpLanes);
            HostProcess.WaitUntilPortCanBindAsync(port);

            HttpLaneClosure closure = await closed.WaitAsync(TestTimeout);
            Assert.NotEqual(HttpLaneCloseReason.Completed, closure.Reason);
        }
    }

    [Tls13PlatformFact]
    public async Task HttpLane_MissingOrInvalidBearer_RejectsWith401ChallengeAndNeverInvokesHandler()
    {
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = (_, _, _) =>
        {
            Interlocked.Increment(ref handlerCalls);
            return ValueTask.CompletedTask;
        };
        var created = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            HttpLane = ValidLaneOptions(handler, new InMemoryBearerTokenStore()),
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        using var httpClient = CreateTls13PinnedHttpClient(host);
        string invalid = new('A', 43);

        foreach (string? authorization in new string?[] { null, "Bearer " + invalid })
        {
            using var request = CreateLanePostRequest(host.BoundPort, authorization);
            using HttpResponseMessage response = await httpClient.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead).WaitAsync(TestTimeout);
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal(HttpVersion.Version20, response.Version);
            string challenge = Assert.Single(response.Headers.GetValues("WWW-Authenticate"));
            Assert.Equal("Bearer", challenge);
            Assert.Contains("no-store", response.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.Null(response.Content.Headers.ContentType);
            byte[] body = await response.Content.ReadAsByteArrayAsync().WaitAsync(TestTimeout);
            Assert.Empty(body);
        }

        Assert.Equal(0, Volatile.Read(ref handlerCalls));
        Assert.Equal(0, host.ActiveHttpLaneSessions);
        Assert.Equal(0, host.ActiveHttpLanes);
        await host.StopAsync();
    }

    [Tls13PlatformFact]
    public async Task HttpLane_HandlerException_ClosesOnlyItsLaneAndCoverStillServes()
    {
        var store = new InMemoryBearerTokenStore();
        using var issued = await new BearerTokenService(store).IssueAsync("server-host-functional");
        var admitted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (_, _, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            admitted.TrySetResult();
            await release.Task.WaitAsync(cancellationToken);
            throw new InvalidOperationException("Synthetic application handler failure.");
        };
        var created = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            HttpLane = ValidLaneOptions(handler, store),
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        int port = host.BoundPort;
        using var httpClient = CreateTls13PinnedHttpClient(host);

        await using (HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = new Uri("https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + LanePath, UriKind.Absolute),
            BearerToken = issued.RevealSecret(),
        }, httpClient).AsTask().WaitAsync(TestTimeout))
        {
            await admitted.Task.WaitAsync(TestTimeout);
            var closed = client.WaitForClosedAsync();
            release.TrySetResult();

            HttpLaneClosure closure = await closed.WaitAsync(TestTimeout);
            Assert.NotEqual(HttpLaneCloseReason.Completed, closure.Reason);
            await WaitUntilAsync(
                () => host.ActiveHttpLaneSessions == 0 && host.ActiveHttpLanes == 0,
                "The failed handler lane did not release its active counts.");
            Assert.Equal(1, Volatile.Read(ref handlerCalls));

            using HttpResponseMessage cover = await GetCoverAsync(httpClient, port);
            Assert.Equal(HttpStatusCode.OK, cover.StatusCode);
            Assert.Equal(HttpVersion.Version20, cover.Version);
            string body = await cover.Content.ReadAsStringAsync().WaitAsync(TestTimeout);
            Assert.Contains(HostConfigJson.BrandName, body, StringComparison.Ordinal);
        }

        await host.StopAsync();
    }

    [Tls13PlatformFact]
    public async Task HttpLane_Tls13Listener_AdvertisesHttp2Alpn()
    {
        var created = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            HttpLane = ValidLaneOptions(),
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        Assert.Equal(["TLS 1.3"], host.GetStatus().TlsProtocols);
        Assert.Contains("HTTP/2", Assert.Single(host.BoundListeners).HttpProtocols);

        await using var tls = await RawTlsConnection.ConnectAsync(
            host.BoundPort, HostConfigJson.Domain, SslProtocols.Tls13, alpn: "h2");
        Assert.Equal(SslProtocols.Tls13, tls.SslProtocol);
        Assert.Equal("h2", tls.NegotiatedApplicationProtocol.ToString());
        await host.StopAsync();
    }

    private enum LaneCredentialEnding
    {
        Revoked,
        Rotated,
        Expired,
    }

    [Tls13PlatformFact]
    public Task HttpLane_RevokedBearer_HardClosesEstablishedLaneAndReleasesServerHostCounts()
        => AssertEstablishedLaneIsHardClosedAsync(LaneCredentialEnding.Revoked);

    [Tls13PlatformFact]
    public Task HttpLane_RotatedBearer_HardClosesEstablishedLaneAndSuccessorOpensFreshLane()
        => AssertEstablishedLaneIsHardClosedAsync(LaneCredentialEnding.Rotated);

    [Tls13PlatformFact]
    public Task HttpLane_ExpiredBearer_HardClosesEstablishedLaneAndReleasesServerHostCounts()
        => AssertEstablishedLaneIsHardClosedAsync(LaneCredentialEnding.Expired);

    private static async Task AssertEstablishedLaneIsHardClosedAsync(LaneCredentialEnding ending)
    {
        var store = new InMemoryBearerTokenStore();
        var admitted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        Channel<byte[]> serverReceived = Channel.CreateUnbounded<byte[]>();
        Channel<byte[]> clientReceived = Channel.CreateUnbounded<byte[]>();
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (_, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            lane.PacketReceived += (_, packet) => serverReceived.Writer.TryWrite(packet.ToArray());
            lane.Closed += (_, closure) => serverClosed.TrySetResult(closure);
            admitted.TrySetResult(lane);
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        };
        var created = await ServerHost.CreateAsync(Config(), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            HttpLane = new ServerHostHttpLaneOptions
            {
                Handler = handler,
                BearerTokenStore = store,
                LaneOptions = new HttpLaneServerOptions
                {
                    TokenRevalidationInterval = TimeSpan.FromMilliseconds(50),
                },
            },
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        int port = host.BoundPort;
        Uri endpoint = ServerLaneEndpoint(port);
        var tokenService = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokenService.IssueAsync(
            "server-host-credential-ending",
            ending == LaneCredentialEnding.Expired ? TimeSpan.FromSeconds(5) : null);

        using HttpClient httpClient = CreateTls13PinnedHttpClient(host);
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = endpoint,
            BearerToken = issued.RevealSecret(),
            OnPacketReceived = (_, packet) => clientReceived.Writer.TryWrite(packet.ToArray()),
            OnClosed = (_, closure) => clientClosed.TrySetResult(closure),
        }, httpClient).AsTask().WaitAsync(TestTimeout);

        HttpLaneServerLane lane = await admitted.Task.WaitAsync(TestTimeout);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));
        Assert.Equal(1, host.ActiveHttpLaneSessions);
        Assert.Equal(1, host.ActiveHttpLanes);
        Assert.True(lane.IsOpen);
        await client.SendPacketAsync("before credential ending"u8.ToArray()).AsTask().WaitAsync(TestTimeout);
        Assert.Equal("before credential ending"u8.ToArray(),
            await serverReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));

        // ServerHost wraps the lane in a real TS1 server session. These deliberately opaque bytes are not a
        // TS1 packet, so that session synchronously emits its one terminal ERROR(UNSUPPORTED_VERSION) before
        // the credential ending. Consume and verify it first: otherwise this legitimate pre-invalidation frame
        // races the raw lane reply below and makes the post-invalidation silence assertion nondeterministic.
        byte[] ts1ErrorFrame = await clientReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout);
        DecodedPacket decodedError = PacketCodec.Decode(ts1ErrorFrame, 16_384);
        Assert.Equal(PacketDecodeStatus.Ok, decodedError.Status);
        ErrorRecord protocolError = Assert.IsType<ErrorRecord>(Assert.Single(decodedError.Records));
        Assert.Equal((ushort)Ts1ErrorCode.UnsupportedVersion, protocolError.Code);
        Assert.True(lane.IsOpen);

        await lane.SendPacketAsync("reply before credential ending"u8.ToArray()).AsTask().WaitAsync(TestTimeout);
        Assert.Equal("reply before credential ending"u8.ToArray(),
            await clientReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));

        IssuedBearerToken? successor = null;
        try
        {
            switch (ending)
            {
                case LaneCredentialEnding.Revoked:
                    Assert.True(await tokenService.RevokeAsync(issued.TokenId));
                    break;
                case LaneCredentialEnding.Rotated:
                    BearerTokenRotationResult rotation = await tokenService.RotateAsync(issued.TokenId);
                    Assert.True(rotation.Succeeded);
                    successor = rotation.Issued ?? throw new InvalidOperationException("Successful rotation did not return a successor.");
                    break;
                case LaneCredentialEnding.Expired:
                    Assert.False(serverClosed.Task.IsCompleted, "The lane closed before the credential's lifetime elapsed.");
                    TimeSpan untilExpiry = issued.ExpiresAt - DateTimeOffset.UtcNow;
                    if (untilExpiry > TimeSpan.Zero)
                    {
                        await Task.Delay(untilExpiry + TimeSpan.FromMilliseconds(25)).WaitAsync(TestTimeout);
                    }
                    break;
                default:
                    throw new InvalidOperationException("Unknown credential ending.");
            }

            HttpLaneClosure serverClosure = await serverClosed.Task.WaitAsync(TestTimeout);
            HttpLaneClosure clientClosure = await clientClosed.Task.WaitAsync(TestTimeout);
            Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverClosure.Reason);
            Assert.NotEqual(HttpLaneCloseReason.Completed, clientClosure.Reason);
            Assert.False(lane.IsOpen);
            await WaitUntilAsync(
                () => host.ActiveHttpLanes == 0 && host.ActiveHttpLaneSessions == 0,
                "The invalidated lane did not release its active counts.");
            Assert.Equal(1, Volatile.Read(ref handlerCalls));

            HttpLaneClosedException serverSend = await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
                await lane.SendPacketAsync("server send after ending"u8.ToArray()).AsTask().WaitAsync(TestTimeout));
            Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverSend.Reason);
            await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
                await client.SendPacketAsync("client send after ending"u8.ToArray()).AsTask().WaitAsync(TestTimeout));
            Assert.Equal(0, serverReceived.Reader.Count);
            Assert.Equal(0, clientReceived.Reader.Count);

            HttpLaneRejectedException rejection = await AssertLaneRejectedAsync(host, port, issued.RevealSecret());
            Assert.Equal(401, rejection.StatusCode);
            Assert.Equal(1, Volatile.Read(ref handlerCalls));
            Assert.Equal(0, host.ActiveHttpLanes);
            Assert.Equal(0, host.ActiveHttpLaneSessions);

            if (successor is not null)
            {
                using HttpClient successorHttpClient = CreateTls13PinnedHttpClient(host);
                await using (HttpLaneClient successorClient = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
                {
                    Endpoint = endpoint,
                    BearerToken = successor.RevealSecret(),
                }, successorHttpClient).AsTask().WaitAsync(TestTimeout))
                {
                    await successorClient.SendPacketAsync("successor opens a new lane"u8.ToArray()).AsTask().WaitAsync(TestTimeout);
                    Assert.Equal("successor opens a new lane"u8.ToArray(),
                        await serverReceived.Reader.ReadAsync().AsTask().WaitAsync(TestTimeout));
                    await WaitUntilAsync(
                        () => Volatile.Read(ref handlerCalls) == 2 && host.ActiveHttpLanes == 1 && host.ActiveHttpLaneSessions == 1,
                        "The rotated successor did not open exactly one replacement lane.");
                }
                await WaitUntilAsync(
                    () => host.ActiveHttpLanes == 0 && host.ActiveHttpLaneSessions == 0,
                    "The successor lane did not release its active counts.");
                Assert.Equal(2, Volatile.Read(ref handlerCalls));
            }
        }
        finally
        {
            successor?.Dispose();
        }

        await host.StopAsync();
    }

    private static Uri ServerLaneEndpoint(int port)
        => new("https://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture) + LanePath, UriKind.Absolute);

    private static async Task<HttpLaneRejectedException> AssertLaneRejectedAsync(ServerHost host, int port, string token)
    {
        using HttpClient httpClient = CreateTls13PinnedHttpClient(host);
        HttpLaneClient? unexpected = null;
        try
        {
            unexpected = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = ServerLaneEndpoint(port),
                BearerToken = token,
            }, httpClient).AsTask().WaitAsync(TestTimeout);
            throw new InvalidOperationException("The server admitted a lane for an ended credential.");
        }
        catch (HttpLaneRejectedException exception)
        {
            return exception;
        }
        finally
        {
            if (unexpected is not null) await unexpected.DisposeAsync();
        }
    }
}
