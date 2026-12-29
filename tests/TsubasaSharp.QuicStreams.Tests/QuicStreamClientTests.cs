using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.ServerHost;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using ClientHostType = TsubasaSharp.ClientHost.ClientHost;

namespace TsubasaSharp.QuicStreams.Tests;

/// <summary>
/// Product-path contract tests for the QUIC-STREAM/1 session, ClientHost direct exit, SOCKS5
/// entry wiring and ALPN-only legacy fallback. Native tests are gated by
/// TSUBASHARP_MSQUIC_INTEGRATION=1 and run against the official MsQuic 2.6.5 native DLL.
/// </summary>
[Collection(QuicStreamCollection.Name)]
public sealed class QuicStreamClientTests
{
    private static readonly TimeSpan ScenarioTimeout = TimeSpan.FromSeconds(90);
    private static readonly IPAddress DestinationAddress = IPAddress.Parse("203.0.113.10");
    private const int DestinationPort = 443;

    [ThinQuicFact]
    public async Task Thin_client_session_admits_and_relays_echo_with_half_close()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using QuicStreamExitSession session = harness.CreateSession(harness.Token, options: harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(15)));

        await session.StartAsync(ct);

        Assert.Equal(Ts1RuntimeState.Connected, session.State);
        Assert.Equal(Ts1CarrierKind.QuicStream, session.CarrierKind);
        Assert.False(session.AllowsLegacyFallback);
        Assert.NotEmpty(session.GetConnectionStatisticsSnapshots());
        Assert.Equal(1, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);

        IEntryTcpFlow flow = await session.OpenTcpExitAsync(new TcpExitRequest(DestinationAddress, DestinationPort), ct);
        byte[] payload = ThinQuicTestData.Payload(48 * 1024 + 11);
        await flow.WriteAsync(payload, ct);
        await flow.CompleteWritesAsync(ct);
        byte[] echoed = await ReadToEndAsync(flow, ct);
        Assert.True(payload.AsSpan().SequenceEqual(echoed), "The QUIC-STREAM/1 echo changed at least one byte.");
        await flow.DisposeAsync();

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.AcceptedFlows == 1 && harness.Server.Statistics.CompletedFlows == 1 && harness.Server.Statistics.ActiveFlows == 0,
            TimeSpan.FromSeconds(5)),
            "The server did not account for the completed flow.");
        Assert.Equal(1, harness.Authorizer.Calls);
        Assert.Equal(1, harness.Connector.Calls);
        Assert.Equal(1, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.AuthenticationRejections);

        await session.CloseAsync();
        Assert.Equal(Ts1RuntimeState.Closed, session.State);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(5)),
            "The server did not release the closed client session.");
    }

    [ThinQuicFact]
    public async Task Thin_client_session_faults_on_rejected_token_wrong_server_name_and_unknown_root()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);

        await using (QuicStreamExitSession rejected = harness.CreateSession(
            ThinQuicTestData.SyntheticToken(77),
            options: harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(5))))
        {
            await rejected.StartAsync(ct);
            Assert.Equal(Ts1RuntimeState.Faulted, rejected.State);
            Assert.False(rejected.AllowsLegacyFallback);
            Assert.Empty(rejected.GetConnectionStatisticsSnapshots());
        }
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.DeniedConnections >= 1, TimeSpan.FromSeconds(5)),
            "The server did not record the rejected bearer admission.");

        await using (QuicStreamExitSession wrongName = harness.CreateSession(
            harness.Token, "wrong." + ThinServerHarness.Hostname,
            harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(5))))
        {
            await wrongName.StartAsync(ct);
            Assert.Equal(Ts1RuntimeState.Faulted, wrongName.State);
            Assert.False(wrongName.AllowsLegacyFallback);
        }

        using SyntheticCertFixture unknownRoots = SyntheticCertFixture.Create(ThinServerHarness.Hostname);
        var wrongRootOptions = new QuicStreamClientOptions
        {
            TrustRoots = [unknownRoots.Root],
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AuthenticationTimeout = TimeSpan.FromSeconds(10),
            IdleTimeout = TimeSpan.FromSeconds(5),
            ShutdownTimeout = TimeSpan.FromSeconds(5),
        };
        await using (QuicStreamExitSession wrongRoot = harness.CreateSession(harness.Token, options: wrongRootOptions))
        {
            await wrongRoot.StartAsync(ct);
            Assert.Equal(Ts1RuntimeState.Faulted, wrongRoot.State);
            Assert.False(wrongRoot.AllowsLegacyFallback);
        }

        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Thin_client_session_marks_alpn_only_refusal_as_legacy_fallback_eligible()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using LegacyThinFallbackServer legacy = await LegacyThinFallbackServer.StartAsync(harness.Certificates, harness.Tokens, harness.Token, ct);

        await using var session = new QuicStreamExitSession(
            ThinQuicTestData.NodeA,
            legacy.EndpointUri,
            ThinServerHarness.Hostname,
            Ts1Credential.FromToken(ThinQuicTestData.NodeA, harness.Token),
            harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(5)));
        await session.StartAsync(ct);

        Assert.Equal(Ts1RuntimeState.Unavailable, session.State);
        Assert.True(session.AllowsLegacyFallback, "An ALPN refusal before any bearer must allow the legacy TS1 carrier.");
        Assert.Equal(0, legacy.HandlerCalls);
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.DeniedConnections);
    }

    [ThinQuicFact]
    public async Task Thin_client_host_composes_direct_exit_and_relays_socks5_tcp_through_quic_streams()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        ClientHostPlan plan = ThinQuicTestData.Plan(
            ThinQuicTestData.Node(ThinQuicTestData.NodeA, harness.EndpointUri, ThinServerHarness.Hostname));
        ClientHostSecrets secrets = ThinQuicTestData.CreateSecrets((ThinQuicTestData.NodeA, harness.Token, null));
        await using ClientHostType host = QuicStreamClientHostComposer.CreateHost(
            plan, ThinQuicTestData.CompilePolicy(), secrets,
            harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(30)),
            ThinQuicTestData.ClientHostOptions());

        await host.StartAsync(ct);

        ClientHostStatus status = host.Status;
        Assert.Equal(ClientHostState.Running, status.State);
        ClientHostExitStatus exit = Assert.Single(status.Exits);
        Assert.Equal(ThinQuicTestData.NodeA, exit.NodeId);
        Assert.Equal(Ts1RuntimeState.Connected, exit.State);
        Assert.Equal(Ts1CarrierKind.QuicStream, exit.CurrentCarrier);
        Assert.Equal(ExitHealth.Healthy, exit.Health);
        Assert.NotNull(status.LocalProxyEndPoint);
        Assert.Equal(0, status.ActiveConnections);
        ExitHealthSnapshot healthSnapshot = host.CaptureExitHealth();
        ExitObservation observation = Assert.Single(healthSnapshot.Observations);
        Assert.Equal(ThinQuicTestData.NodeA, observation.ExitNodeId);
        Assert.Equal(ExitHealth.Healthy, observation.Health);

        byte[] payload = ThinQuicTestData.Payload(256 * 1024 + 257);
        using (TcpClient client = await ConnectSocks5Async(status.LocalProxyEndPoint!.Port, ct))
        {
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, ct);
            client.Client.Shutdown(SocketShutdown.Send);
            byte[] echoed = await ReadToEndAsync(stream, ct);
            Assert.True(payload.AsSpan().SequenceEqual(echoed), "The SOCKS5 echo through QUIC-STREAM/1 changed at least one byte.");
        }

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.AcceptedFlows == 1 && harness.Server.Statistics.CompletedFlows == 1
                && harness.Server.Statistics.ActiveFlows == 0 && host.Status.ActiveConnections == 0,
            TimeSpan.FromSeconds(5)),
            "The host or server did not observe the completed echoed flow.");
        Assert.Equal(1, harness.Authorizer.Calls);
        Assert.Equal(1, harness.Connector.Calls);
        TcpExitRequest request = Assert.Single(harness.Connector.Requests);
        Assert.Equal(DestinationAddress, request.DestinationAddress);
        Assert.Equal(DestinationPort, request.DestinationPort);
        TcpExitAuthorizationContext context = Assert.Single(harness.Authorizer.Contexts);
        Assert.Equal(4u, context.FlowId);
        Assert.Equal(DestinationAddress, context.Request.DestinationAddress);
        Assert.Equal(DestinationPort, context.Request.DestinationPort);
        Assert.Null(context.Session);
        Assert.Equal(1, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(1, harness.Server.Statistics.ActiveConnections);
        Assert.Equal(0, harness.Server.Statistics.DeniedConnections);

        await host.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(ClientHostState.Stopped, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.ActiveConnections == 0, TimeSpan.FromSeconds(10)),
            "Stopping the host did not close the QUIC-STREAM/1 connection.");
    }

    [ThinQuicFact]
    public async Task Thin_client_host_start_faults_on_bad_bearer_and_does_not_bind_the_proxy()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        ClientHostPlan plan = ThinQuicTestData.Plan(
            ThinQuicTestData.Node(ThinQuicTestData.NodeA, harness.EndpointUri, ThinServerHarness.Hostname));
        ClientHostSecrets secrets = ThinQuicTestData.CreateSecrets(
            (ThinQuicTestData.NodeA, ThinQuicTestData.SyntheticToken(91), null));
        await using ClientHostType host = QuicStreamClientHostComposer.CreateHost(
            plan, ThinQuicTestData.CompilePolicy(), secrets,
            harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(5)),
            ThinQuicTestData.ClientHostOptions());

        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(() => host.StartAsync(ct));

        Assert.Equal("client_host.authentication_or_security_fault", exception.Code);
        Assert.Equal(ClientHostState.Faulted, host.Status.State);
        Assert.Null(host.Status.LocalProxyEndPoint);
        ClientHostExitStatus exit = Assert.Single(host.Status.Exits);
        // A failed start disposes every exit (the legacy runtime also ends Closed), while the host itself stays Faulted.
        Assert.Equal(Ts1RuntimeState.Closed, exit.State);
        Assert.Equal(Ts1CarrierKind.QuicStream, exit.CurrentCarrier);
        Assert.Equal(ExitHealth.Unhealthy, exit.Health);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => harness.Server.Statistics.DeniedConnections >= 1, TimeSpan.FromSeconds(5)),
            "The server did not record the rejected bearer admission.");
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
    }

    [ThinQuicFact]
    public async Task Fallback_capable_host_uses_legacy_ts1_carrier_only_after_thin_alpn_refusal()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using LegacyThinFallbackServer legacy = await LegacyThinFallbackServer.StartAsync(harness.Certificates, harness.Tokens, harness.Token, ct);
        ClientHostPlan plan = ThinQuicTestData.Plan(
            ThinQuicTestData.Node(ThinQuicTestData.NodeA, legacy.EndpointUri, ThinServerHarness.Hostname));
        ClientHostSecrets secrets = ThinQuicTestData.CreateSecrets((ThinQuicTestData.NodeA, harness.Token, null));
        var legacyOptions = new MsQuicClientHostOptions
        {
            TrustRoots = [harness.Certificates.Root],
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            IdleTimeout = TimeSpan.FromSeconds(30),
            EnableUnreliableDatagrams = false,
        };
        await using ClientHostType host = QuicStreamClientHostComposer.CreateHostWithLegacyFallback(
            plan, ThinQuicTestData.CompilePolicy(), secrets,
            harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(30)),
            legacyOptions,
            ThinQuicTestData.ClientHostOptions());

        await host.StartAsync(ct);

        ClientHostStatus status = host.Status;
        Assert.Equal(ClientHostState.Running, status.State);
        Assert.NotNull(status.LocalProxyEndPoint);
        ClientHostExitStatus exit = Assert.Single(status.Exits);
        Assert.Equal(Ts1RuntimeState.Connected, exit.State);
        Assert.Equal(Ts1CarrierKind.QuicNative, exit.CurrentCarrier);
        Assert.Equal(ExitHealth.Healthy, exit.Health);
        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => legacy.HandlerCalls == 1, TimeSpan.FromSeconds(5)),
            "The legacy TS1 carrier did not establish its session after the thin ALPN refusal.");

        byte[] payload = ThinQuicTestData.Payload(64 * 1024 + 13);
        using (TcpClient client = await ConnectSocks5Async(status.LocalProxyEndPoint!.Port, ct))
        {
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, ct);
            client.Client.Shutdown(SocketShutdown.Send);
            byte[] echoed = await ReadToEndAsync(stream, ct);
            Assert.True(payload.AsSpan().SequenceEqual(echoed), "The fallback legacy TS1 echo changed at least one byte.");
        }

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => legacy.AcceptedFlows == 1 && legacy.EchoedBytes == payload.Length && host.Status.ActiveConnections == 0,
            TimeSpan.FromSeconds(10)),
            "The legacy fallback flow did not complete the echoed half-close.");
        Assert.Equal(0, harness.Server.Statistics.AcceptedConnections);
        Assert.Equal(0, harness.Server.Statistics.DeniedConnections);
        Assert.Empty(legacy.HandlerErrors);

        await host.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.Equal(ClientHostState.Stopped, host.Status.State);
    }

    [ThinQuicFact]
    public async Task Server_shutdown_moves_connected_thin_session_to_unavailable_and_refuses_new_flows()
    {
        using var timeout = new CancellationTokenSource(ScenarioTimeout);
        CancellationToken ct = timeout.Token;
        await using ThinServerHarness harness = await ThinServerHarness.StartAsync(cancellationToken: ct);
        await using var session = harness.CreateSession(harness.Token, options: harness.ClientOptions(idleTimeout: TimeSpan.FromSeconds(30)));
        await session.StartAsync(ct);
        Assert.Equal(Ts1RuntimeState.Connected, session.State);

        await harness.Server.DisposeAsync();

        Assert.True(await ThinQuicTestData.WaitUntilAsync(
            () => session.State == Ts1RuntimeState.Unavailable, TimeSpan.FromSeconds(10)),
            "The client session did not leave Connected after the server closed with ServerShutdown (0x1004).");
        EntryFlowDispatchException dispatch = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => await session.OpenTcpExitAsync(new TcpExitRequest(DestinationAddress, DestinationPort), ct));
        Assert.Equal(EntryFlowFailure.Unavailable, dispatch.Failure);
        Assert.Equal(0, harness.Authorizer.Calls);
        Assert.Equal(0, harness.Connector.Calls);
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
            if (read == 0) throw new EndOfStreamException("The local proxy closed before sending the expected bytes.");
            offset += read;
        }
    }

    private static async Task<byte[]> ReadToEndAsync(Stream stream, CancellationToken ct)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, ct);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    private static async Task<byte[]> ReadToEndAsync(IEntryTcpFlow flow, CancellationToken ct)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int read = await flow.ReadAsync(buffer, ct);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    /// <summary>A minimal legacy MsQuicServerHost that only offers the existing direct TS1 ALPN.</summary>
    private sealed class LegacyThinFallbackServer : IAsyncDisposable
    {
        public required string PfxDirectory { get; init; }
        public MsQuicServerHost Server { get; set; } = null!;
        public int HandlerCalls;
        public int AcceptedFlows;
        public int EchoedBytes;
        public readonly System.Collections.Concurrent.ConcurrentQueue<Exception> HandlerErrors = new();

        public int Port => Server.DirectEndPoint.Port;
        public Uri EndpointUri => new("https://127.0.0.1:" + Port + "/", UriKind.Absolute);

        public static async Task<LegacyThinFallbackServer> StartAsync(
            SyntheticCertFixture certificates, BearerTokenService tokens, string token, CancellationToken ct)
        {
            string directory = Path.Combine(Path.GetTempPath(), "tsubasa-thin-legacy-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            string pfxPath = Path.Combine(directory, "legacy.pfx");
            File.WriteAllBytes(pfxPath, certificates.Leaf.Export(X509ContentType.Pkcs12));
            var harness = new LegacyThinFallbackServer { PfxDirectory = directory };
            try
            {
                var options = new MsQuicServerOptions
                {
                    ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                    Authenticator = tokens,
                    Handler = harness.HandleSessionAsync,
                    MaxPacketSize = 16384,
                    MaxConcurrentSessions = 4,
                    AuthenticationTimeout = TimeSpan.FromSeconds(10),
                    IdleTimeout = TimeSpan.FromSeconds(30),
                    ShutdownTimeout = TimeSpan.FromSeconds(10),
                    TickIntervalMs = 10,
                    SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
                };
                harness.Server = await MsQuicServerHost.StartAsync(
                    ThinQuicTestData.ServerConfig(pfxPath, ThinServerHarness.Hostname),
                    options,
                    new ServerHostOptions { AllowExternalCertificateFiles = true, UseEphemeralPortsForTesting = true },
                    ct);
                return harness;
            }
            catch
            {
                try { await harness.DisposeAsync(); } catch { }
                throw;
            }
        }

        private async ValueTask HandleSessionAsync(Ts1Session session, CancellationToken ct)
        {
            Interlocked.Increment(ref HandlerCalls);
            try
            {
                while (!ct.IsCancellationRequested && !session.IsClosed)
                {
                    foreach (Ts1PendingFlow pending in session.PendingAcceptFlows)
                    {
                        if (pending.Kind != FlowKind.ReliableBytes) continue;
                        Ts1Flow? flow = await session.TryAcceptFlowAsync(pending.FlowId, FlowKind.ReliableBytes, cancellationToken: ct);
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
                if (flow.IsClosed) throw new EndOfStreamException("The TS1 flow closed before its TcpExit request was complete.");
                await Task.Delay(5, ct);
            }
            if (!TcpExitProtocol.TryDecodeRequest(request, out TcpExitRequest? decoded, out TcpExitProtocolError error) || decoded is null)
                throw new InvalidDataException("The TS1 flow carried an invalid TcpExit request: " + error + ".");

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
                if (flow.IsClosed) throw new IOException("The TS1 flow closed before the echo data was written.");
                await Task.Delay(5, ct);
            }
        }

        public async ValueTask DisposeAsync()
        {
            try
            {
                if (Server is not null) await Server.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                try { if (System.IO.Directory.Exists(PfxDirectory)) System.IO.Directory.Delete(PfxDirectory, recursive: true); } catch { }
            }
        }
    }
}
