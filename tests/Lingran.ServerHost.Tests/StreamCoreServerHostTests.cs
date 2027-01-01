using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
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
        Assert.Contains("streamcore: bind=127.0.0.1 port=4443 alpn=ts1-streamcore/1 tls=TLS 1.3 allowRules=1 maxConcurrentFlows=64", stdout, StringComparison.Ordinal);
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

        StreamCoreConfiguredSettings ephemeral = await StreamCoreServerConfiguration.CreateAsync(
            config, new ServerHostOptions { UseEphemeralPortsForTesting = true }, CancellationToken.None);
        Assert.True(ephemeral.Succeeded, HostConfigJson.Describe(ephemeral.Diagnostics));
        Assert.Equal(0, ephemeral.Settings!.Port);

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

    [Tls13PlatformFact]
    public async Task StreamCore_tls13_loopback_admits_ts1q_and_relays_tcp_exit_end_to_end()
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
        ServerConfig config = HostConfigJson.Parse(StreamCoreDocument(store, echo.Port, certificate));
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
