using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Exit;
using TsubasaSharp.ServerHost;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using ClientHostType = TsubasaSharp.ClientHost.ClientHost;

namespace TsubasaSharp.MsQuic.Hosting.Tests;

[Collection(MsQuicHostCollection.Name)]
public sealed class MsQuicHostLoopbackTests
{
    private static readonly TimeSpan ScenarioTimeout = TimeSpan.FromSeconds(90);
    private static readonly IPAddress DestinationAddress = IPAddress.Parse("203.0.113.10");
    private const int DestinationPort = 443;

    [MsQuicHostFact]
    public async Task Authenticated_direct_quic_hosts_roundtrip_ts1_tcp_exit_echo_and_half_close()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);

        await using ClientHostType host = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root);
        await host.StartAsync(ct);

        ClientHostStatus status = host.Status;
        Assert.Equal(ClientHostState.Running, status.State);
        ClientHostExitStatus exit = Assert.Single(status.Exits);
        Assert.Equal(MsQuicHostTestData.NodeA, exit.NodeId);
        Assert.Equal(Ts1RuntimeState.Connected, exit.State);
        Assert.Equal(Ts1CarrierKind.QuicNative, exit.CurrentCarrier);
        Assert.NotNull(status.LocalProxyEndPoint);
        Assert.Equal(0, status.ActiveConnections);

        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => harness.Server.DirectServer.AcceptedSessions == 1 && harness.Server.DirectServer.ActiveSessions == 1,
            TimeSpan.FromSeconds(5)));
        Assert.Equal(0, harness.Server.DirectServer.DeniedConnections);
        Assert.Equal(1, Volatile.Read(ref harness.HandlerCalls));
        Ts1Session session = await harness.SessionSeen.Task.WaitAsync(ct);
        Assert.Equal(Ts1CarrierKind.QuicNative, session.CarrierKind);

        using TcpClient client = await ConnectSocks5Async(status.LocalProxyEndPoint!.Port, ct);
        byte[] payload = CreatePayload(1024 * 1024 + 257);
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync(payload, ct);
        client.Client.Shutdown(SocketShutdown.Send);
        byte[] echoed = await ReadToEndAsync(stream, ct);

        Assert.Equal(payload.Length, echoed.Length);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The direct MsQuic TS1 echo changed at least one byte.");
        TcpExitRequest request = await harness.LastRequest.Task.WaitAsync(ct);
        Assert.Equal(DestinationAddress, request.DestinationAddress);
        Assert.Equal(DestinationPort, request.DestinationPort);
        Assert.Equal(1, Volatile.Read(ref harness.AcceptedFlows));
        Assert.Equal(payload.Length, Volatile.Read(ref harness.EchoedBytes));
        Assert.Empty(harness.HandlerErrors);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => host.Status.ActiveConnections == 0, TimeSpan.FromSeconds(5)),
            "The client-host TCP entry did not observe the echoed half-close.");

        await host.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(ClientHostState.Stopped, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        Assert.Equal(0, host.Status.ActiveConnections);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => session.IsClosed && harness.Server.DirectServer.ActiveSessions == 0,
            TimeSpan.FromSeconds(10)));
        Assert.Equal(1, harness.Server.DirectServer.AcceptedSessions);
        Assert.Equal(0, harness.Server.DirectServer.DeniedConnections);
        Assert.Equal(1, Volatile.Read(ref harness.HandlerCalls));
        Assert.Equal(1, Volatile.Read(ref harness.AcceptedFlows));
        Assert.Empty(harness.HandlerErrors);

        await host.DisposeAsync();
    }

    [MsQuicHostFact]
    public async Task Direct_host_rejects_bad_bearer_token_and_wrong_server_name_before_any_ts1_admission()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);

        await AssertClientStartFailsAsync(
            harness,
            "msquic-host-rejected-bearer",
            ServerHarness.Hostname,
            MsQuicHostTestData.SyntheticToken(seed: 9),
            harness.Certificates.Root,
            ct);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => harness.Server.DirectServer.DeniedConnections >= 1, TimeSpan.FromSeconds(5)),
            "The server did not account for a rejected bearer admission.");

        await AssertClientStartFailsAsync(
            harness,
            "msquic-host-wrong-server-name",
            "wrong." + ServerHarness.Hostname,
            harness.Token,
            harness.Certificates.Root,
            ct);

        Assert.Equal(0, Volatile.Read(ref harness.HandlerCalls));
        Assert.Equal(0, harness.Server.DirectServer.AcceptedSessions);
        Assert.Equal(0, harness.Server.DirectServer.ActiveSessions);
        Assert.Equal(0, Volatile.Read(ref harness.AcceptedFlows));
        Assert.Empty(harness.HandlerErrors);
        Assert.False(sessionSeen(harness));
    }

    [MsQuicHostFact]
    public async Task Accepted_response_is_written_before_the_authenticated_ts1_session_is_created()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);
        MsQuicSessionServer server = harness.Server.DirectServer;
        var gateEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.BeforeAcceptedResponse = async token =>
        {
            gateEntered.TrySetResult();
            await releaseGate.Task.WaitAsync(token);
        };

        var validator = new MsQuicStrictCertificateValidator([harness.Certificates.Root], ServerHarness.Hostname, TimeProvider.System);
        var options = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = harness.Server.DirectEndPoint,
            IdleTimeout = TimeSpan.FromSeconds(30),
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = ServerHarness.Hostname,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [MsQuicHostProtocol.Alpn],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };

        MsQuicConnection? connection = null;
        MsQuicStream? stream = null;
        try
        {
            connection = await MsQuicConnection.ConnectAsync(options, ct);
            Assert.Equal(MsQuicHostProtocol.AlpnText, connection.NegotiatedApplicationProtocol.ToString());
            stream = await connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, ct);
            await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, harness.Token, ct);
            await gateEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

            // Authentication succeeded, but the Accepted byte has not been handed to the
            // stream writer yet. No Ts1ServerSession/carrier/receive loop may exist.
            Assert.Equal(0, server.AcceptedSessions);
            Assert.Equal(0, server.ActiveSessions);
            Assert.Equal(0, Volatile.Read(ref harness.HandlerCalls));
            Assert.False(harness.SessionSeen.Task.IsCompleted);

            releaseGate.TrySetResult();
            Assert.Equal(MsQuicHostProtocol.Accepted, await MsQuicHostProtocol.ReadAdmissionResponseAsync(stream, ct));
            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => server.AcceptedSessions == 1 && Volatile.Read(ref harness.HandlerCalls) == 1,
                TimeSpan.FromSeconds(10)), "The server did not create the TS1 session after writing Accepted.");
            Assert.Equal(0, server.DeniedConnections);
        }
        finally
        {
            releaseGate.TrySetResult();
            if (stream is not null) await stream.DisposeAsync();
            if (connection is not null) await connection.DisposeAsync();
        }
    }

    [MsQuicHostFact]
    public async Task Disposing_server_with_a_live_peer_escalates_to_native_silent_shutdown()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(ct);
        MsQuicSessionServer server = harness.Server.DirectServer;
        await using ClientHostType host = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root);
        await host.StartAsync(ct);
        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => server.AcceptedSessions == 1 && server.ActiveSessions == 1,
            TimeSpan.FromSeconds(10)));

        Stopwatch clock = Stopwatch.StartNew();
        await server.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(15), ct);
        clock.Stop();
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), "Server disposal with a live direct peer exceeded the bounded test window.");
        Assert.True(server.SilentEscalations >= 1,
            "The server closed a live direct peer without using the native SILENT escalation. " +
            $"escalations={server.SilentEscalations}, fallbacks={server.SilentEscalationFallbacks}.");
        Assert.Equal(0, server.SilentEscalationFallbacks);
        Assert.Equal(0, server.ActiveAdmissionSlots);
        Assert.Equal(0, server.WaitingForDrain);
        Assert.Equal(0, server.ConnectionRunCount);
        Assert.Equal(0, server.TrackedTaskCount);
    }

    [MsQuicHostFact]
    public async Task Stalled_teardown_does_not_block_recovered_admission_capacity_and_dispose_reports_timeout()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ServerHarness harness = await ServerHarness.StartAsync(
            ct, maxConcurrentSessions: 1, shutdownTimeout: TimeSpan.FromSeconds(5));
        harness.TolerateDisposalFailure = true;
        MsQuicSessionServer server = harness.Server.DirectServer;
        Task? disposalTask = null;
        var firstTeardownEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseTeardown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int interceptions = 0;
        server.CloseConnectionInterceptor = async (connection, closeCode, proceed) =>
        {
            Interlocked.Increment(ref interceptions);
            firstTeardownEntered.TrySetResult();
            await releaseTeardown.Task.WaitAsync(ct);
            await proceed();
        };

        try
        {
            await using (ClientHostType host1 = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root))
            {
                await host1.StartAsync(ct);
                Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                    () => server.AcceptedSessions == 1 && server.ActiveSessions == 1,
                    TimeSpan.FromSeconds(10)));
                await host1.StopAsync().WaitAsync(TimeSpan.FromSeconds(15), ct);
            }

            await firstTeardownEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => server.ActiveAdmissionSlots == 0 && server.ActiveSessions == 0 && server.AvailableDrainSlots == 0,
                TimeSpan.FromSeconds(5)));
            Assert.Equal(0, server.ActiveAdmissionSlots);
            Assert.Equal(0, server.AvailableDrainSlots);

            // The first teardown slot is pinned by the interceptor. The admission slot was
            // already released, so a fresh authenticated TS1 session can still connect and echo.
            await using (ClientHostType host2 = CreateClientHost(harness, harness.Token, ServerHarness.Hostname, harness.Certificates.Root))
            {
                await host2.StartAsync(ct);
                Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                    () => server.AcceptedSessions == 2 && Volatile.Read(ref harness.HandlerCalls) == 2,
                    TimeSpan.FromSeconds(10)), "Stalled teardown prevented capacity recovery for a valid direct session.");
                Assert.Equal(0, server.AvailableDrainSlots);

                using (TcpClient tcp = await ConnectSocks5Async(host2.Status.LocalProxyEndPoint!.Port, ct))
                {
                    byte[] payload = CreatePayload(4096 + 11);
                    NetworkStream stream = tcp.GetStream();
                    await stream.WriteAsync(payload, ct);
                    tcp.Client.Shutdown(SocketShutdown.Send);
                    byte[] echoed = await ReadToEndAsync(stream, ct);
                    Assert.True(payload.AsSpan().SequenceEqual(echoed), "The recovered direct session could not carry the TS1 echo.");
                }
                Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                    () => host2.Status.ActiveConnections == 0, TimeSpan.FromSeconds(5)));
                await host2.StopAsync().WaitAsync(TimeSpan.FromSeconds(15), ct);
            }

            Assert.True(await MsQuicHostTestData.WaitUntilAsync(
                () => server.WaitingForDrain == 1 && server.ActiveAdmissionSlots == 0 && server.ActiveSessions == 0,
                TimeSpan.FromSeconds(10)), "The second completed handler did not enter the bounded teardown wait.");
            Assert.Equal(0, server.AvailableDrainSlots);
            Assert.Equal(1, server.WaitingForDrain);
            Assert.Equal(0, server.ActiveAdmissionSlots);
            Assert.Equal(2, server.AcceptedSessions);
            Assert.Equal(2, Volatile.Read(ref harness.HandlerCalls));
            Assert.Equal(0, server.DeniedConnections);
            Assert.Equal(2, server.ConnectionRunCount);
            Assert.Equal(2, server.TrackedTaskCount);
            Assert.True(Volatile.Read(ref interceptions) >= 1);

            // Shutdown must return at its deadline with a report, not wait forever for the
            // gated teardown or silently claim success while owned state remains.
            Stopwatch clock = Stopwatch.StartNew();
            disposalTask = server.DisposeAsync().AsTask();
            Assert.Same(disposalTask, server.DisposeAsync().AsTask());
            TimeoutException expired = await Assert.ThrowsAsync<TimeoutException>(() => disposalTask);
            clock.Stop();
            Assert.InRange(clock.Elapsed, TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(20));
            Assert.Contains("ShutdownTimeout", expired.Message, StringComparison.Ordinal);
            Assert.Contains("tracked task", expired.Message, StringComparison.Ordinal);
            Assert.Equal(0, server.ActiveAdmissionSlots);
            Assert.Equal(1, server.WaitingForDrain);
            Assert.Equal(0, server.AvailableDrainSlots);

            // A second DisposeAsync (also what await using issues) must re-observe the same
            // faulted disposal task instead of reporting success while tasks remain.
            Task repeatedDisposal = server.DisposeAsync().AsTask();
            Assert.Same(disposalTask, repeatedDisposal);
            TimeoutException repeated = await Assert.ThrowsAsync<TimeoutException>(() => repeatedDisposal);
            Assert.Same(expired, repeated);
            Assert.Equal(1, server.WaitingForDrain);
            Assert.Equal(0, server.AvailableDrainSlots);
        }
        finally
        {
            releaseTeardown.TrySetResult();
        }

        Assert.True(await MsQuicHostTestData.WaitUntilAsync(
            () => server.WaitingForDrain == 0 && server.AvailableDrainSlots == 1 &&
                  server.ActiveAdmissionSlots == 0 && server.ConnectionRunCount == 0 && server.TrackedTaskCount == 0,
            TimeSpan.FromSeconds(20)), "Owned teardown did not finish after its gate was released.");

        // The cached outcome remains the same after background cleanup finishes.
        Task cachedDisposal = server.DisposeAsync().AsTask();
        Assert.Same(disposalTask, cachedDisposal);
        await Assert.ThrowsAsync<TimeoutException>(() => cachedDisposal);
    }

    private static bool sessionSeen(ServerHarness harness) => harness.SessionSeen.Task.IsCompleted;

    private static async Task AssertClientStartFailsAsync(
        ServerHarness harness,
        string context,
        string serverName,
        string token,
        X509Certificate2 trustRoot,
        CancellationToken ct)
    {
        await using ClientHostType host = CreateClientHost(harness, token, serverName, trustRoot);
        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(() => host.StartAsync(ct));
        Assert.Equal("client_host.authentication_or_security_fault", exception.Code);
        Assert.DoesNotContain(token, exception.ToString(), StringComparison.Ordinal);
        Assert.Equal(ClientHostState.Faulted, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        Assert.Equal(0, host.Status.ActiveConnections);
        await host.DisposeAsync();
    }

    private static ClientHostType CreateClientHost(
        ServerHarness harness,
        string token,
        string serverName,
        X509Certificate2 trustRoot)
    {
        int proxyPort = MsQuicHostTestData.ReserveLoopbackPort();
        var node = new ClientHostNode(
            MsQuicHostTestData.NodeA,
            "Synthetic direct node",
            new Uri("https://127.0.0.1:" + harness.Server.DirectEndPoint.Port + "/", UriKind.Absolute),
            serverName,
            MsQuicHostTestData.Reference(MsQuicHostTestData.NodeA));
        ClientHostPlan template = MsQuicHostTestData.Plan(node);
        var plan = new ClientHostPlan(
            new IPEndPoint(IPAddress.Loopback, proxyPort),
            template.Nodes,
            template.Pools,
            template.DefaultPoolId,
            template.RuleSetIds,
            template.Rules);
        ClientHostSecrets secrets = MsQuicHostTestData.CreateSecrets((MsQuicHostTestData.NodeA, token, null));
        return MsQuicClientHostComposer.CreateHost(
            plan,
            MsQuicHostTestData.CompilePolicy(),
            secrets,
            new MsQuicClientHostOptions
            {
                MaxPacketSize = MsQuicClientHostOptions.DefaultMaxPacketSize,
                HandshakeTimeout = TimeSpan.FromSeconds(10),
                IdleTimeout = TimeSpan.FromSeconds(30),
                TrustRoots = [trustRoot],
            },
            MsQuicHostTestData.ClientHostOptions());
    }

    private static async Task<TcpClient> ConnectSocks5Async(int proxyPort, CancellationToken ct)
    {
        var client = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            await client.ConnectAsync(IPAddress.Loopback, proxyPort, ct);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct);
            byte[] selected = new byte[2];
            await ReadExactlyAsync(stream, selected, ct);
            Assert.Equal(new byte[] { 5, 0 }, selected);

            byte[] address = DestinationAddress.GetAddressBytes();
            byte[] request = new byte[10];
            request[0] = 5;
            request[1] = 1;
            request[2] = 0;
            request[3] = 1;
            address.CopyTo(request, 4);
            request[8] = (byte)(DestinationPort >> 8);
            request[9] = unchecked((byte)DestinationPort);
            await stream.WriteAsync(request, ct);

            byte[] head = new byte[4];
            await ReadExactlyAsync(stream, head, ct);
            Assert.Equal((byte)5, head[0]);
            Assert.Equal((byte)1, head[3]);
            byte[] trailer = new byte[6];
            await ReadExactlyAsync(stream, trailer, ct);
            Assert.Equal((byte)0, head[1]);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static async Task ReadExactlyAsync(NetworkStream stream, Memory<byte> buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[offset..], ct);
            if (read == 0)
                throw new EndOfStreamException("The local proxy closed before sending the expected bytes.");
            offset += read;
        }
    }

    private static async Task<byte[]> ReadToEndAsync(NetworkStream stream, CancellationToken ct)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[8192];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, ct);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    private static byte[] CreatePayload(int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++)
            payload[i] = (byte)((i * 31 + 7) % 251);
        return payload;
    }

    private sealed class ServerHarness : IAsyncDisposable
    {
        public const string Hostname = "direct.test";
        public required SyntheticCertFixture Certificates { get; init; }
        public required string PfxDirectory { get; init; }
        public required InMemoryBearerTokenStore TokenStore { get; init; }
        public required BearerTokenService Tokens { get; init; }
        public required IssuedBearerToken Issued { get; init; }
        public MsQuicServerHost Server { get; set; } = null!;
        public bool TolerateDisposalFailure { get; set; }
        public int HandlerCalls;
        public int AcceptedFlows;
        public int EchoedBytes;
        public readonly ConcurrentQueue<Exception> HandlerErrors = new();
        public readonly TaskCompletionSource<Ts1Session> SessionSeen = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource<TcpExitRequest> LastRequest = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _disposed;
        public string Token => Issued.RevealSecret();

        public static async Task<ServerHarness> StartAsync(CancellationToken ct, int maxConcurrentSessions = 4, TimeSpan? shutdownTimeout = null)
        {
            SyntheticCertFixture certificates = SyntheticCertFixture.Create(Hostname);
            string directory = Path.Combine(Path.GetTempPath(), "tsubasa-msquic-host-" + Guid.NewGuid().ToString("N"));
            string pfxPath = Path.Combine(directory, "direct.pfx");
            var harness = new ServerHarness
            {
                Certificates = certificates,
                PfxDirectory = directory,
                TokenStore = new InMemoryBearerTokenStore(),
                Tokens = null!,
                Issued = null!,
            };
            try
            {
                Directory.CreateDirectory(directory);
                File.WriteAllBytes(pfxPath, certificates.Leaf.Export(X509ContentType.Pkcs12));
                var tokens = new BearerTokenService(harness.TokenStore);
                IssuedBearerToken issued = await tokens.IssueAsync("msquic-host-integration", cancellationToken: ct);
                harness = new ServerHarness
                {
                    Certificates = certificates,
                    PfxDirectory = directory,
                    TokenStore = harness.TokenStore,
                    Tokens = tokens,
                    Issued = issued,
                };
                var options = new MsQuicServerOptions
                {
                    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    Authenticator = tokens,
                    Handler = harness.HandleSessionAsync,
                    MaxPacketSize = 16384,
                    MaxConcurrentSessions = maxConcurrentSessions,
                    AuthenticationTimeout = TimeSpan.FromSeconds(10),
                    IdleTimeout = TimeSpan.FromSeconds(30),
                    ShutdownTimeout = shutdownTimeout ?? TimeSpan.FromSeconds(10),
                    TickIntervalMs = 10,
                    SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
                };
                harness.Server = await MsQuicServerHost.StartAsync(
                    MsQuicHostTestData.ServerConfig(pfxPath, Hostname),
                    options,
                    new ServerHostOptions
                    {
                        AllowExternalCertificateFiles = true,
                        UseEphemeralPortsForTesting = true,
                    },
                    ct);
                return harness;
            }
            catch
            {
                try { await harness.DisposeAsync(); } catch { }
                certificates.Dispose();
                throw;
            }
        }

        private async ValueTask HandleSessionAsync(Ts1Session session, CancellationToken ct)
        {
            Interlocked.Increment(ref HandlerCalls);
            SessionSeen.TrySetResult(session);
            try
            {
                while (!ct.IsCancellationRequested && !session.IsClosed)
                {
                    foreach (Ts1PendingFlow pending in session.PendingAcceptFlows)
                    {
                        Ts1Flow? flow = await session.TryAcceptFlowAsync(
                            pending.FlowId, FlowKind.ReliableBytes, cancellationToken: ct);
                        if (flow is null) continue;
                        Interlocked.Increment(ref AcceptedFlows);
                        _ = Task.Run(async () =>
                        {
                            try { await EchoFlowAsync(flow, ct); }
                            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                            catch (Exception exception) { HandlerErrors.Enqueue(exception); }
                        }, CancellationToken.None);
                    }
                    await Task.Delay(5, ct);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        }

        private async Task EchoFlowAsync(Ts1Flow flow, CancellationToken ct)
        {
            byte[] request = new byte[TcpExitProtocol.MinRequestLength];
            int received = 0;
            while (received < request.Length)
            {
                int read = await flow.ReadAsync(request.AsMemory(received), ct);
                if (read > 0) { received += read; continue; }
                if (flow.IsClosed)
                    throw new EndOfStreamException("The TS1 flow closed before its TcpExit request was complete.");
                await Task.Delay(5, ct);
            }
            if (!TcpExitProtocol.TryDecodeRequest(request, out TcpExitRequest? decoded, out TcpExitProtocolError error) || decoded is null)
                throw new InvalidDataException("The TS1 flow carried an invalid TcpExit request: " + error + ".");
            LastRequest.TrySetResult(decoded);

            await WriteAllAsync(flow, TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), ct);
            byte[] buffer = new byte[64 * 1024];
            while (true)
            {
                int read = await flow.ReadAsync(buffer, ct);
                if (read > 0)
                {
                    await WriteAllAsync(flow, buffer.AsMemory(0, read), ct);
                    Interlocked.Add(ref EchoedBytes, read);
                    continue;
                }
                if (flow.PeerFinReceived)
                {
                    await flow.FinishAsync(ct);
                    return;
                }
                if (flow.IsClosed) return;
                await Task.Delay(5, ct);
            }
        }

        private static async Task WriteAllAsync(Ts1Flow flow, ReadOnlyMemory<byte> data, CancellationToken ct)
        {
            int offset = 0;
            while (offset < data.Length)
            {
                int written = await flow.WriteAsync(data[offset..], ct);
                if (written > 0) { offset += written; continue; }
                if (flow.IsClosed)
                    throw new IOException("The TS1 flow closed before the echo data was written.");
                await Task.Delay(5, ct);
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try
            {
                if (Server is not null) await Server.DisposeAsync();
            }
            catch (TimeoutException) when (TolerateDisposalFailure)
            {
                // The stalled-teardown regression asserts and retains the cached timeout on
                // the direct server; harness cleanup still releases its owned fixtures.
            }
            finally
            {
                Issued.Dispose();
                Certificates.Dispose();
                try { Directory.Delete(PfxDirectory, recursive: true); } catch { }
            }
        }
    }
}
