using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Cover.Certificates;
using Lingran.Exit;
using Lingran.QuicStreams;
using Lingran.StreamCore;
using Lingran.StreamCore.Carrier;
using Lingran.StreamCore.Security;

namespace Lingran.ServerHost.Tests;

public sealed class StreamCoreServerHostTests
{
    private static ProtocolConfig TestProtocolConfig() => new()
    {
        AdaptiveParity = true,
        AdaptiveMaxBaseParityRows = 20,
        K = 64,
        SymbolBytes = 1400,
        TailFlushMs = 2,
        KeepAliveIntervalMs = 20,
        WarmupDurationMs = 60,
        ReportIntervalMs = 5,
        BurstPackets = 128,
        MaxSendBufferBytes = 4 << 20,
        MaxReceiveBufferBytes = 4 << 20,
        FlowWindowBytes = 32L << 20,
        CloseTimeoutMs = 1000,
    };

    private static async Task<(string Store, string Token)> CreateStoreAsync(TestDirectory workspace)
    {
        string store = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(store);
        var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await service.IssueAsync("streamcore-loopback", TimeSpan.FromMinutes(10));
        return (store, issued.RevealSecret());
    }

    private static JsonObject StreamCoreDocument(string store, int exitPort, string? certificateJson = null)
    {
        JsonObject document = ServerHostQuicStreamConfigurationTests.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, bind: "127.0.0.1", port: 4443, exitPort);
        JsonObject quic = document["quicStream"]!.AsObject();
        quic["profile"] = "streamCoreV1";
        quic["maxConcurrentFlows"] = 64;
        if (certificateJson is not null) document["certificate"] = JsonNode.Parse(certificateJson);
        return document;
    }

    private static async Task<(int ExitCode, string StandardOutput, string StandardError)> CheckConfigAsync(
        TestDirectory workspace, JsonObject document, params string[] extraArguments)
    {
        string path = HostConfigJson.Write(workspace, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path, .. extraArguments], output, error);
        return (exit, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task Check_config_accepts_streamcore_profile_and_reports_carrier_without_store_path()
    {
        using var workspace = new TestDirectory();
        (string store, string token) = await CreateStoreAsync(workspace);
        JsonObject document = StreamCoreDocument(store, 443);
        (int exit, string stdout, string stderr) = await CheckConfigAsync(workspace, document);

        Assert.Equal(0, exit);
        Assert.Equal(string.Empty, stderr);
        Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
        Assert.Contains("profile: streamCoreV1", stdout, StringComparison.Ordinal);
        Assert.Contains("carrier: StreamCoreV1", stdout, StringComparison.Ordinal);
        Assert.Contains("streamcore: bind=127.0.0.1 port=4443 alpn=ts1-streamcore/1 tls=TLS 1.3 allowRules=1 maxConcurrentFlows=64 tlsBackend=auto", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("carrier: QUIC-STREAM/1", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(store, stdout + stderr, StringComparison.Ordinal);
        Assert.DoesNotContain(token, stdout + stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_streamcore_does_not_bind_the_udp_port()
    {
        using var workspace = new TestDirectory();
        (string store, _) = await CreateStoreAsync(workspace);
        using var occupied = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)occupied.Client.LocalEndPoint!).Port;
        JsonObject document = StreamCoreDocument(store, 443);
        document["quicStream"]!["port"] = port;
        (int exit, string stdout, string stderr) = await CheckConfigAsync(workspace, document);

        Assert.Equal(0, exit);
        Assert.Equal(string.Empty, stderr);
        Assert.Contains("port=" + port, stdout, StringComparison.Ordinal);
        Assert.Contains("carrier: StreamCoreV1", stdout, StringComparison.Ordinal);
        Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_streamcore_accepts_rate_control_flags_and_rejects_invalid_combinations()
    {
        using var workspace = new TestDirectory();
        (string store, _) = await CreateStoreAsync(workspace);
        JsonObject document = StreamCoreDocument(store, 443);

        (int bbrExit, string bbrOut, string bbrErr) = await CheckConfigAsync(workspace, document,
            "--streamcore-rate-control", "bbr");
        Assert.Equal(0, bbrExit);
        Assert.Equal(string.Empty, bbrErr);
        Assert.Contains("check-config: accepted", bbrOut, StringComparison.Ordinal);
        Assert.Contains("carrier: StreamCoreV1", bbrOut, StringComparison.Ordinal);

        (int brutalExit, string brutalOut, string brutalErr) = await CheckConfigAsync(workspace, document,
            "--streamcore-rate-control", "brutal", "--streamcore-rate-mbps", "50");
        Assert.Equal(0, brutalExit);
        Assert.Equal(string.Empty, brutalErr);
        Assert.Contains("check-config: accepted", brutalOut, StringComparison.Ordinal);

        (int missingExit, _, string missingErr) = await CheckConfigAsync(workspace, document,
            "--streamcore-rate-control", "brutal");
        // ServerHost parse/usage errors exit 2; config semantic validation errors exit 1.
        Assert.Equal(2, missingExit);
        Assert.Contains("--streamcore-rate-control brutal requires --streamcore-rate-mbps", missingErr, StringComparison.Ordinal);

        (int wrongExit, _, string wrongErr) = await CheckConfigAsync(workspace, document,
            "--streamcore-rate-control", "bbr", "--streamcore-rate-mbps", "50");
        Assert.Equal(2, wrongExit);
        Assert.Contains("--streamcore-rate-mbps is valid only with --streamcore-rate-control brutal", wrongErr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_streamcore_rejects_missing_token_store_without_echoing_its_path()
    {
        using var workspace = new TestDirectory();
        string missing = workspace.PathOf("missing-tokens");
        JsonObject document = StreamCoreDocument(missing, 443);
        (int exit, string stdout, string stderr) = await CheckConfigAsync(workspace, document);

        Assert.Equal(1, exit);
        Assert.Contains("check-config: rejected", stdout, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamCredentialStoreUnavailable, stderr, StringComparison.Ordinal);
        Assert.DoesNotContain(missing, stdout + stderr, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("--quic-fec")]
    [InlineData("--no-quic-fec")]
    [InlineData("--quic-udp-fec")]
    [InlineData("--quic-fec-parity-r 8")]
    public async Task Check_config_and_serve_reject_streamcore_quic_fec_overrides_before_accepting_or_listening(string flags)
    {
        using var workspace = new TestDirectory();
        (string store, _) = await CreateStoreAsync(workspace);
        JsonObject document = StreamCoreDocument(store, 443);
        string path = HostConfigJson.Write(workspace, document);
        string[] extra = flags.Split(' ');

        (int defaultExit, string defaultOut, string defaultErr) = await CheckConfigAsync(workspace, document);
        Assert.Equal(0, defaultExit);
        Assert.Equal(string.Empty, defaultErr);
        Assert.Contains("check-config: accepted", defaultOut, StringComparison.Ordinal);

        (int checkExit, string checkOut, string checkErr) = await CheckConfigAsync(workspace, document, extra);
        Assert.Equal(1, checkExit);
        Assert.Contains("check-config: rejected", checkOut, StringComparison.Ordinal);
        Assert.DoesNotContain("check-config: accepted", checkOut, StringComparison.Ordinal);
        Assert.DoesNotContain("streamcore:", checkOut, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamOptionsInvalid, checkErr, StringComparison.Ordinal);
        Assert.Contains("$.quicStream", checkErr, StringComparison.Ordinal);
        Assert.Contains("QUIC-FEC/QUIC-UDP-FEC", checkErr, StringComparison.Ordinal);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var output = new StringWriter();
        using var error = new StringWriter();
        int serveExit = await ServerHostCommandLine.RunAsync(["serve", "--config", path, .. extra], output, error, timeout.Token);
        string serveOut = output.ToString();
        string serveErr = error.ToString();
        Assert.Equal(1, serveExit);
        Assert.Contains("serve: rejected", serveOut, StringComparison.Ordinal);
        Assert.DoesNotContain("serve: listening", serveOut, StringComparison.Ordinal);
        Assert.DoesNotContain("listener:", serveOut, StringComparison.Ordinal);
        Assert.DoesNotContain("streamcore:", serveOut, StringComparison.Ordinal);
        Assert.Contains(HostErrorCodes.QuicStreamOptionsInvalid, serveErr, StringComparison.Ordinal);
        Assert.Contains("$.quicStream", serveErr, StringComparison.Ordinal);
        Assert.Contains("QUIC-FEC/QUIC-UDP-FEC", serveErr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StreamCore_server_configuration_maps_explicit_profile_and_fails_closed()
    {
        using var workspace = new TestDirectory();
        (string store, _) = await CreateStoreAsync(workspace);
        ServerConfig config = HostConfigJson.Parse(StreamCoreDocument(store, 443));
        StreamCoreConfiguredSettings mapped = await StreamCoreServerConfiguration.CreateAsync(
            config, new ServerHostOptions(), CancellationToken.None);
        Assert.True(mapped.Succeeded, HostConfigJson.Describe(mapped.Diagnostics));
        StreamCoreServerSettings settings = mapped.Settings!;
        Assert.Equal(IPAddress.Loopback, settings.BindAddress);
        Assert.Equal(4443, settings.Port);
        Assert.Equal(64, settings.MaxConcurrentFlows);
        Assert.IsType<TcpExitAllowlistAuthorizer>(settings.Authorizer);
        Assert.IsType<SocketTcpExitConnector>(settings.Connector);
        Assert.Equal(TimeSpan.FromSeconds(10), settings.ConnectTimeout);
        Assert.Equal(StreamCoreTlsBackend.Auto, settings.TlsBackend);
        Assert.Equal(StreamCoreTlsBackend.Platform, (await StreamCoreServerConfiguration.CreateAsync(config with { QuicStream = config.QuicStream! with { TlsBackend = QuicStreamTlsBackend.Platform } }, new ServerHostOptions(), CancellationToken.None)).Settings!.TlsBackend);
        Assert.Equal(StreamCoreTlsBackend.Portable, (await StreamCoreServerConfiguration.CreateAsync(config with { QuicStream = config.QuicStream! with { TlsBackend = QuicStreamTlsBackend.Portable } }, new ServerHostOptions(), CancellationToken.None)).Settings!.TlsBackend);
        StreamCoreConfiguredSettings badBackend = await StreamCoreServerConfiguration.CreateAsync(config with { QuicStream = config.QuicStream! with { TlsBackend = (QuicStreamTlsBackend)7 } }, new ServerHostOptions(), CancellationToken.None);
        Assert.False(badBackend.Succeeded);
        HostDiagnostic badBackendDiagnostic = Assert.Single(badBackend.Diagnostics);
        Assert.Equal(HostErrorCodes.QuicStreamOptionsInvalid, badBackendDiagnostic.Code);
        Assert.Equal("$.quicStream.tlsBackend", badBackendDiagnostic.Path);

        StreamCoreConfiguredSettings ephemeral = await StreamCoreServerConfiguration.CreateAsync(
            config, new ServerHostOptions { UseEphemeralPortsForTesting = true }, CancellationToken.None);
        Assert.True(ephemeral.Succeeded, HostConfigJson.Describe(ephemeral.Diagnostics));
        Assert.Equal(0, ephemeral.Settings!.Port);

        foreach (ServerHostOptions fecOptions in new ServerHostOptions[]
        {
            new() { EnableQuicFec = false },
            new() { EnableQuicFec = true },
            new() { QuicFec = new QuicFecOverrides() },
            new() { UdpFec = new UdpFecOverrides() },
        })
        {
            StreamCoreConfiguredSettings rejected = await StreamCoreServerConfiguration.CreateAsync(
                config, fecOptions, CancellationToken.None);
            Assert.False(rejected.Succeeded);
            HostDiagnostic diagnostic = Assert.Single(rejected.Diagnostics);
            Assert.Equal(HostErrorCodes.QuicStreamOptionsInvalid, diagnostic.Code);
            Assert.Equal("$.quicStream", diagnostic.Path);
        }

        StreamCoreConfiguredSettings tls12 = await StreamCoreServerConfiguration.CreateAsync(
            config, new ServerHostOptions { AllowTls12Compatibility = true }, CancellationToken.None);
        Assert.False(tls12.Succeeded);
        Assert.Equal(HostErrorCodes.QuicStreamTls12Conflict, Assert.Single(tls12.Diagnostics).Code);

        ServerConfig missingStore = config with
        {
            QuicStream = config.QuicStream! with { TokenStoreDirectory = workspace.PathOf("absent-store") },
        };
        StreamCoreConfiguredSettings missing = await StreamCoreServerConfiguration.CreateAsync(
            missingStore, new ServerHostOptions(), CancellationToken.None);
        Assert.Equal(HostErrorCodes.QuicStreamCredentialStoreUnavailable, Assert.Single(missing.Diagnostics).Code);

        ServerConfig withUdpExit = config with
        {
            QuicStream = config.QuicStream! with
            {
                UdpExit = new ServerQuicStreamUdpExitConfig
                {
                    Allow = [new ExitAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [53] }],
                },
            },
        };
        Assert.False((await StreamCoreServerConfiguration.CreateAsync(withUdpExit, new ServerHostOptions(), CancellationToken.None)).Succeeded);

        ServerConfig withFec = config with { QuicStream = config.QuicStream! with { Fec = new QuicStreamFecConfig { Enabled = true } } };
        Assert.Equal("$.quicStream.fec", Assert.Single((await StreamCoreServerConfiguration.CreateAsync(withFec, new ServerHostOptions(), CancellationToken.None)).Diagnostics).Path);

        ServerConfig withTooManyFlows = config with { QuicStream = config.QuicStream! with { MaxConcurrentFlows = 1025 } };
        Assert.Equal("$.quicStream.maxConcurrentFlows", Assert.Single((await StreamCoreServerConfiguration.CreateAsync(withTooManyFlows, new ServerHostOptions(), CancellationToken.None)).Diagnostics).Path);

        ServerConfig legacy = HostConfigJson.Parse(
            ServerHostQuicStreamConfigurationTests.WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443));
        Assert.Equal("$.quicStream.profile", Assert.Single((await StreamCoreServerConfiguration.CreateAsync(legacy, new ServerHostOptions(), CancellationToken.None)).Diagnostics).Path);
    }

    [Fact]
    public async Task StreamCore_fingerprint_reports_only_the_held_clone_and_refreshes_with_the_next_selected_cover_snapshot()
    {
        using var workspace = new TestDirectory();
        (string store, _) = await CreateStoreAsync(workspace);
        var initial = await ScriptedCertificates.CreateSelfSignedAsync();
        var replacement = await ScriptedCertificates.CreateSelfSignedAsync();
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial, "scripted-synthetic");
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        ServerConfig config = HostConfigJson.Parse(StreamCoreDocument(store, 443));
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        };
        await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);
        string? initialFingerprint = host.CurrentCertificateFingerprint;
        Assert.False(string.IsNullOrWhiteSpace(initialFingerprint));
        Assert.Equal(initialFingerprint, host.Host.CoverServer.CurrentCertificateSnapshot?.Sha256Fingerprint);

        await using var held = new StreamCoreCoverCertificateSource(host.Host.CoverServer);
        StreamCoreServerCertificate first = await held.GetCurrentAsync(CancellationToken.None);
        StreamCoreServerCertificate again = await held.GetCurrentAsync(CancellationToken.None);
        Assert.Same(first, again);
        Assert.Equal(initialFingerprint, held.CurrentFingerprint);

        source.SetNext(replacement);
        var reloaded = await host.ReloadCertificateAsync();
        Assert.True(reloaded.HasActiveCertificate);
        string? replacementFingerprint = reloaded.Sha256Fingerprint;
        Assert.NotNull(replacementFingerprint);
        Assert.NotEqual(initialFingerprint, replacementFingerprint);
        Assert.Equal(replacementFingerprint, host.Host.CoverServer.CurrentCertificateSnapshot?.Sha256Fingerprint);

        // The host and any other certificate source report the clone they actually hold until the
        // next StreamCore session selects the reloaded cover snapshot.
        Assert.Equal(initialFingerprint, host.CurrentCertificateFingerprint);
        Assert.Equal(initialFingerprint, held.CurrentFingerprint);
        StreamCoreServerCertificate refreshed = await held.GetCurrentAsync(CancellationToken.None);
        Assert.NotSame(first, refreshed);
        Assert.Equal(replacementFingerprint, refreshed.Fingerprint);
        Assert.Equal(replacementFingerprint, held.CurrentFingerprint);
    }

    [Fact]
    public async Task StreamCore_server_host_rejects_non_streamcore_or_conflicting_options_before_binding()
    {
        using var workspace = new TestDirectory();
        (string store, _) = await CreateStoreAsync(workspace);
        ServerConfig streamCore = HostConfigJson.Parse(StreamCoreDocument(store, 443));
        ServerConfig legacy = HostConfigJson.Parse(
            ServerHostQuicStreamConfigurationTests.WithQuicStream(HostConfigJson.SelfSigned(port: 18443), store, port: 4443));

        await Assert.ThrowsAsync<ArgumentException>(() => StreamCoreServerHost.StartAsync(legacy));
        var conflict = await Assert.ThrowsAsync<InvalidOperationException>(() => StreamCoreServerHost.StartAsync(
            streamCore, new ServerHostOptions { AllowTls12Compatibility = true, UseEphemeralPortsForTesting = true }));
        Assert.Contains(HostErrorCodes.QuicStreamTls12Conflict, conflict.Message, StringComparison.Ordinal);
        var absentStore = await Assert.ThrowsAsync<InvalidOperationException>(() => StreamCoreServerHost.StartAsync(
            streamCore with { QuicStream = streamCore.QuicStream! with { TokenStoreDirectory = workspace.PathOf("nope") } },
            new ServerHostOptions { UseEphemeralPortsForTesting = true }));
        Assert.Contains(HostErrorCodes.QuicStreamCredentialStoreUnavailable, absentStore.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StreamCore_shared_listener_relays_tcp_exit_over_real_engine_handshake_and_strict_demux()
    {
        using var workspace = new TestDirectory();
        await using var echo = new EchoTcpServer();
        (string store, _) = await CreateStoreAsync(workspace);
        ServerConfig config = HostConfigJson.Parse(StreamCoreDocument(store, echo.Port));
        ProtocolConfig protocol = TestProtocolConfig();
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            StreamCoreSessionFactory = (transport, context, _, _) =>
                ValueTask.FromResult<IStreamCoreHostSession>(new DuplexHostSession(
                    new StreamCoreDuplexSession(transport, context, protocol, leaveTransportOpen: true))),
        };
        await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);
        Assert.Equal(IPAddress.Loopback, host.TunnelEndpoint.Address);
        Assert.NotEqual(0, host.TunnelEndpoint.Port);
        Assert.False(string.IsNullOrEmpty(host.CurrentCertificateFingerprint));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await using StreamCoreTestClient client = await StreamCoreTestClient.ConnectAsync(host.TunnelEndpoint, protocol, cts.Token);
        TcpExitStatus status = await OpenExitAsync(client.Stream, new TcpExitRequest(IPAddress.Loopback, echo.Port), cts.Token);
        Assert.Equal(TcpExitStatus.Success, status);

        // A different UDP source port that copies the victim's SessionId must be dropped by the shared listener.
        using (var rogue = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            rogue.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            byte[] forged = RogueDataPacket(client.Context.SessionId, Encoding.ASCII.GetBytes("forged-never-delivered"));
            await rogue.SendToAsync(forged, SocketFlags.None, host.TunnelEndpoint, cts.Token);
        }
        await WaitUntilAsync(() => host.GetStats().DroppedForeignSession >= 1, "foreign session drop", cts.Token);

        byte[] payload = new byte[24 * 1024 + 37];
        for (int index = 0; index < payload.Length; index++) payload[index] = (byte)(index * 31 + 7);
        await client.Stream.WriteAsync(payload, cts.Token);
        await client.Stream.FlushAsync(cts.Token);
        await client.Stream.CompleteWritingAsync(cts.Token);
        byte[] received = await ReadToEndAsync(client.Stream, cts.Token);
        Assert.Equal(payload, received);
        await WaitUntilAsync(() => host.GetStats().ActiveSessions == 0, "first session closure", cts.Token);
        Assert.True(host.GetStats().SessionsAccepted >= 1);

        // A denied destination is answered with Denied before any TCP connect is attempted.
        await using StreamCoreTestClient denied = await StreamCoreTestClient.ConnectAsync(host.TunnelEndpoint, protocol, cts.Token);
        int deniedPort = echo.Port == 65535 ? 1 : echo.Port + 1;
        TcpExitStatus deniedStatus = await OpenExitAsync(denied.Stream, new TcpExitRequest(IPAddress.Loopback, deniedPort), cts.Token);
        Assert.Equal(TcpExitStatus.Denied, deniedStatus);
        Assert.Empty(await ReadToEndAsync(denied.Stream, cts.Token));

        // A malformed open header receives InvalidRequest and the session is closed.
        await using StreamCoreTestClient invalid = await StreamCoreTestClient.ConnectAsync(host.TunnelEndpoint, protocol, cts.Token);
        await invalid.Stream.WriteAsync(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9 }, cts.Token);
        await invalid.Stream.FlushAsync(cts.Token);
        byte[] invalidResponse = new byte[2];
        await ReadExactlyAsync(invalid.Stream, invalidResponse, cts.Token);
        Assert.True(TcpExitProtocol.TryDecodeResponse(invalidResponse, out TcpExitStatus invalidStatus, out TcpExitProtocolError invalidError));
        Assert.Equal(TcpExitProtocolError.None, invalidError);
        Assert.Equal(TcpExitStatus.InvalidRequest, invalidStatus);
        Assert.Empty(await ReadToEndAsync(invalid.Stream, cts.Token));

        await WaitUntilAsync(() => host.GetStats() is { ActiveSessions: 0, SessionsAccepted: 3 }, "three accepted sessions", cts.Token);
        StreamCoreUdpServerStats stats = host.GetStats();
        Assert.True(stats.DroppedForeignSession >= 1);
    }

    [Theory]
    [InlineData("auto")]
    [InlineData("portable")]
    public async Task StreamCore_tls13_loopback_admits_ts1q_and_relays_tcp_exit_end_to_end(string tlsBackend)
    {
        using var workspace = new TestDirectory();
        await using var echo = new EchoTcpServer();
        (string store, string token) = await CreateStoreAsync(workspace);
        using var authority = TestCertificateAuthority.CreateRoot();
        using IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
        string certificate = new JsonObject
        {
            ["kind"] = "manualPem",
            ["certificate"] = HostConfigJson.PathReference(pki.CertificatePath),
            ["privateKey"] = HostConfigJson.PathReference(pki.KeyPath),
        }.ToJsonString();
        JsonObject document = StreamCoreDocument(store, echo.Port, certificate);
        document["quicStream"]!["tlsBackend"] = tlsBackend;
        ServerConfig config = HostConfigJson.Parse(document);
        StreamCoreTlsBackend clientBackend = tlsBackend == "portable" ? StreamCoreTlsBackend.Portable : StreamCoreTlsBackend.Auto;
        var options = new ServerHostOptions
        {
            AllowExternalCertificateFiles = true,
            UseEphemeralPortsForTesting = true,
        };
        await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));

        using Socket socket = ConnectUdp(host.TunnelEndpoint);
        await using StreamCoreTlsSession session = await StreamCoreTlsSecurity.CreateClientAsync(socket, new StreamCoreTlsClientOptions
        {
            TargetHost = HostConfigJson.Domain,
            TrustRoots = new X509Certificate2Collection { authority.Certificate },
            BearerToken = token,
            ProtocolConfig = TestProtocolConfig(),
            HandshakeTimeout = TimeSpan.FromSeconds(15),
            AdmissionTimeout = TimeSpan.FromSeconds(15),
            TlsBackend = clientBackend,
        }, cts.Token);
        Assert.True(session.IsAuthenticated);
        Assert.Equal(System.Security.Authentication.SslProtocols.Tls13, session.SslProtocol);
        Assert.Equal(StreamCoreTlsProtocol.Alpn, session.NegotiatedApplicationProtocol);

        await session.WriteAsync(TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, echo.Port)), cts.Token);
        await session.FlushAsync(cts.Token);
        byte[] statusBytes = new byte[2];
        await ReadExactlyAsync(session, statusBytes, cts.Token);
        Assert.True(TcpExitProtocol.TryDecodeResponse(statusBytes, out TcpExitStatus status, out TcpExitProtocolError error));
        Assert.Equal(TcpExitProtocolError.None, error);
        Assert.Equal(TcpExitStatus.Success, status);

        byte[] payload = Encoding.ASCII.GetBytes("StreamCoreV1 TLS 1.3 + TS1Q + TcpExit loopback payload");
        await session.WriteAsync(payload, cts.Token);
        await session.FlushAsync(cts.Token);
        await session.CompleteWritingAsync(cts.Token);
        using var received = new MemoryStream();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await session.ReadAsync(buffer, cts.Token);
            if (read == 0) break;
            received.Write(buffer, 0, read);
        }
        Assert.Equal(payload, received.ToArray());

        using Socket wrongSocket = ConnectUdp(host.TunnelEndpoint);
        var rejected = await Assert.ThrowsAsync<StreamCoreTlsException>(() => StreamCoreTlsSecurity.CreateClientAsync(wrongSocket, new StreamCoreTlsClientOptions
        {
            TargetHost = HostConfigJson.Domain,
            TrustRoots = new X509Certificate2Collection { authority.Certificate },
            BearerToken = new string('A', 43),
            HandshakeTimeout = TimeSpan.FromSeconds(15),
            AdmissionTimeout = TimeSpan.FromSeconds(15),
            TlsBackend = clientBackend,
        }, cts.Token));
        Assert.Equal(StreamCoreTlsFailureKind.AdmissionRejected, rejected.Kind);
    }

    private static Socket ConnectUdp(IPEndPoint endpoint)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            socket.Connect(endpoint);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task<TcpExitStatus> OpenExitAsync(StreamCoreStream stream, TcpExitRequest request, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(TcpExitProtocol.EncodeRequest(request), cancellationToken);
        await stream.FlushAsync(cancellationToken);
        byte[] response = new byte[2];
        await ReadExactlyAsync(stream, response, cancellationToken);
        Assert.True(TcpExitProtocol.TryDecodeResponse(response, out TcpExitStatus status, out TcpExitProtocolError error));
        Assert.Equal(TcpExitProtocolError.None, error);
        return status;
    }

    private static async Task ReadExactlyAsync(StreamCoreStream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (read == 0) throw new EndOfStreamException("The StreamCore stream ended before the expected bytes arrived.");
            offset += read;
        }
    }

    private static async Task ReadExactlyAsync(StreamCoreTlsSession session, byte[] buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await session.ReadAsync(buffer.AsMemory(offset), cancellationToken);
            if (read == 0) throw new EndOfStreamException("The TLS session ended before the expected bytes arrived.");
            offset += read;
        }
    }

    private static async Task<byte[]> ReadToEndAsync(StreamCoreStream stream, CancellationToken cancellationToken)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    private static byte[] RogueDataPacket(StreamCoreSessionId sessionId, byte[] payload)
    {
        byte[] packet = new byte[StreamCoreWire.HeaderBytes + payload.Length];
        packet[0] = (byte)'T';
        packet[1] = (byte)'S';
        packet[2] = StreamCoreWire.Version;
        packet[3] = (byte)StreamCorePacketKind.Data;
        sessionId.WriteTo(packet.AsSpan(4, StreamCoreWire.SessionIdBytes));
        packet[20] = (byte)StreamCoreRole.Initiator;
        BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(22, 2), (ushort)payload.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(24, 4), 9001u);
        packet[38] = 1;
        payload.CopyTo(packet.AsSpan(StreamCoreWire.HeaderBytes));
        Assert.True(StreamCoreWire.TryParsePacketInfo(packet, out _));
        return packet;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string what, CancellationToken cancellationToken)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed > TimeSpan.FromSeconds(10)) throw new TimeoutException("Timed out waiting for " + what + ".");
            await Task.Delay(10, cancellationToken);
        }
    }

    private sealed class DuplexHostSession : IStreamCoreHostSession
    {
        private readonly StreamCoreDuplexSession _session;

        internal DuplexHostSession(StreamCoreDuplexSession session) => _session = session;

        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => _session.Stream.ReadAsync(buffer, cancellationToken);

        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            => _session.Stream.WriteAsync(buffer, cancellationToken);

        public ValueTask FlushAsync(CancellationToken cancellationToken = default)
            => new(_session.Stream.FlushAsync(cancellationToken));

        public ValueTask CompleteWritingAsync(CancellationToken cancellationToken = default)
            => new(_session.CompleteWritingAsync(cancellationToken));

        public ValueTask DisposeAsync() => _session.DisposeAsync();
    }

    private sealed class StreamCoreTestClient : IAsyncDisposable
    {
        private StreamCoreTestClient(StreamCoreDuplexSession session) => Session = session;

        internal StreamCoreDuplexSession Session { get; }
        internal StreamCoreStream Stream => Session.Stream;
        internal StreamCoreSessionContext Context => Session.Context;

        internal static async Task<StreamCoreTestClient> ConnectAsync(
            IPEndPoint endpoint, ProtocolConfig protocol, CancellationToken cancellationToken)
        {
            Socket socket = ConnectUdp(endpoint);
            try
            {
                StreamCoreSessionContext context = await StreamCoreHandshake.ConnectAsync(
                    socket, new StreamCoreHandshakeOptions { HandshakeTimeoutMs = 5000 }, cancellationToken).ConfigureAwait(false);
                var session = new StreamCoreDuplexSession(socket, context, protocol, leaveOpen: false);
                return new StreamCoreTestClient(session);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        public ValueTask DisposeAsync() => Session.DisposeAsync();
    }

    private sealed class EchoTcpServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptTask;

        internal EchoTcpServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            _acceptTask = AcceptLoopAsync();
        }

        internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }
                _ = ServeAsync(client);
            }
        }

        private static async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[4096];
                try
                {
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer).ConfigureAwait(false);
                        if (read == 0) break;
                        await stream.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
                        await stream.FlushAsync().ConfigureAwait(false);
                    }
                    client.Client.Shutdown(SocketShutdown.Send);
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch (Exception) { }
            try { await _acceptTask.ConfigureAwait(false); } catch (Exception) { }
            _cts.Dispose();
        }
    }
}
