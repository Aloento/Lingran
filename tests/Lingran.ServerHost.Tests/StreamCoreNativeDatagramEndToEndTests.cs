using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;
using Xunit.Abstractions;

namespace Lingran.ServerHost.Tests;

public sealed class StreamCoreNativeDatagramEndToEndTests
{
    private readonly ITestOutputHelper _output;

    public StreamCoreNativeDatagramEndToEndTests(ITestOutputHelper output) => _output = output;

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string message)
    {
        long start = Stopwatch.GetTimestamp();
        while (!condition())
        {
            if (Stopwatch.GetElapsedTime(start) >= timeout) throw new TimeoutException(message);
            await Task.Delay(20);
        }
    }

    private sealed class UdpEchoLoopbackServer : IAsyncDisposable
    {
        private readonly Socket _server = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public UdpEchoLoopbackServer()
        {
            _server.ReceiveBufferSize = 8 << 20;
            _server.SendBufferSize = 8 << 20;
            _server.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            Port = ((IPEndPoint)_server.LocalEndPoint!).Port;
            _loop = Task.Run(EchoLoopAsync);
        }

        public int Port { get; }

        private async Task EchoLoopAsync()
        {
            byte[] buffer = new byte[65535];
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    SocketReceiveFromResult received = await _server.ReceiveFromAsync(
                        buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), _cts.Token);
                    await _server.SendToAsync(
                        buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, received.RemoteEndPoint, _cts.Token);
                }
            }
            catch (Exception) when (_cts.IsCancellationRequested)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _server.Dispose();
            try { await _loop; } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class TestEnvironment : IAsyncDisposable
    {
        public required StreamCoreServerHost Host { get; init; }
        public required UdpEchoLoopbackServer Echo { get; init; }
        public required TestCertificateAuthority Authority { get; init; }
        public required IssuedTestCertificate Leaf { get; init; }
        public required X509Certificate2 TrustRoot { get; init; }
        public required TestDirectory Workspace { get; init; }
        public required string Token { get; init; }

        public async ValueTask DisposeAsync()
        {
            await Host.DisposeAsync();
            await Echo.DisposeAsync();
            Leaf.Dispose();
            Authority.Dispose();
            TrustRoot.Dispose();
            Workspace.Dispose();
        }
    }

    private static async Task<TestEnvironment> CreateEnvironmentAsync(IIcmpExitConnector? icmpConnectorOverride = null, StreamCoreUdpAssociationServerOptions? associationOptionsOverride = null)
    {
        var workspace = new TestDirectory();
        var echo = new UdpEchoLoopbackServer();
        var authority = TestCertificateAuthority.CreateRoot();
        IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        X509Certificate2 trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        try
        {
            TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);
            string store = workspace.PathOf("tokens");
            _ = new JsonFileBearerTokenStore(store);
            var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
            using IssuedBearerToken issued = await service.IssueAsync("streamcore-datagram-e2e", TimeSpan.FromMinutes(10));
            string token = issued.RevealSecret();
            var allow = new JsonArray
            {
                new JsonObject { ["cidr"] = "127.0.0.1/32", ["ports"] = new JsonArray(echo.Port) },
                new JsonObject { ["cidr"] = "::1/128", ["ports"] = new JsonArray(1) },
            };
            var serverDocument = new JsonObject
            {
                ["version"] = 1,
                ["domains"] = new JsonArray(HostConfigJson.Domain),
                ["listeners"] = new JsonArray(new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 }),
                ["certificate"] = new JsonObject
                {
                    ["kind"] = "manualPem",
                    ["certificate"] = HostConfigJson.PathReference(pki.CertificatePath),
                    ["privateKey"] = HostConfigJson.PathReference(pki.KeyPath),
                },
                ["cover"] = new JsonObject
                {
                    ["mode"] = "welcome",
                    ["welcome"] = new JsonObject { ["brandName"] = "StreamCore Datagram E2E" },
                },
                ["quicStream"] = new JsonObject
                {
                    ["bind"] = "127.0.0.1",
                    ["port"] = 443,
                    ["profile"] = "streamCore",
                    ["tlsBackend"] = "portable",
                    ["tokenStoreDirectory"] = store,
                    ["allow"] = allow,
                },
            };
            ServerConfig config = HostConfigJson.Parse(serverDocument);
            var serverOptions = new ServerHostOptions
            {
                AllowExternalCertificateFiles = true,
                UseEphemeralPortsForTesting = true,
            };
            StreamCoreServerHost host = associationOptionsOverride is null
                ? (icmpConnectorOverride is null
                    ? await StreamCoreServerHost.StartAsync(config, serverOptions)
                    : await StreamCoreServerHost.StartAsync(config, serverOptions, icmpConnectorOverride))
                : await StreamCoreServerHost.StartAsync(config, serverOptions, icmpConnectorOverride, associationOptionsOverride);
            return new TestEnvironment
            {
                Host = host, Echo = echo, Authority = authority, Leaf = leaf, TrustRoot = trustRoot, Workspace = workspace, Token = token,
            };
        }
        catch
        {
            await echo.DisposeAsync();
            leaf.Dispose();
            authority.Dispose();
            trustRoot.Dispose();
            workspace.Dispose();
            throw;
        }
    }

    private static async Task<(StreamCoreExitSession Session, LingranCredential Credential)> CreateSessionAsync(
        TestEnvironment environment, TimeSpan? icmpEchoTimeout, CancellationToken cancellationToken, int queueCapacity = 128,
        TimeSpan? icmpAssociationIdleTimeout = null)
    {
        LingranCredential credential = LingranCredential.FromToken(
            "node-a", environment.Token, "e2e", DateTimeOffset.UtcNow.AddMinutes(10));
        try
        {
            var options = new StreamCoreClientOptions
            {
                TrustRoots = [environment.TrustRoot],
                HandshakeTimeout = TimeSpan.FromSeconds(15),
                AdmissionTimeout = TimeSpan.FromSeconds(15),
                TlsBackend = StreamCoreTlsBackend.Portable,
                DatagramSendQueueCapacity = queueCapacity,
                DatagramReceiveQueueCapacity = queueCapacity,
                IcmpEchoTimeout = icmpEchoTimeout ?? TimeSpan.FromSeconds(5),
                MaxPendingIcmpEchoes = 16,
                IcmpAssociationIdleTimeout = icmpAssociationIdleTimeout ?? TimeSpan.FromSeconds(3),
            };
            var endpoint = new Uri("https://127.0.0.1:" + environment.Host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) + "/");
            var session = new StreamCoreExitSession("node-a", endpoint, HostConfigJson.Domain, credential, options);
            await session.StartAsync(cancellationToken);
            if (session.State != ClientRuntimeState.Connected)
            {
                await session.DisposeAsync();
                throw new InvalidOperationException("The StreamCore client session failed to start (" + session.State + ").");
            }
            return (session, credential);
        }
        catch
        {
            credential.Dispose();
            throw;
        }
    }

    private sealed class NoReplyIcmpConnector : IIcmpExitConnector
    {
        private int _connectCount;
        public int ConnectCount => Volatile.Read(ref _connectCount);
        public ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _connectCount);
            return ValueTask.FromResult<IIcmpExitConnection>(new NoReplyConnection());
        }
        private sealed class NoReplyConnection : IIcmpExitConnection
        {
            public ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
                => ValueTask.FromResult(new IcmpEchoReply(false, ReadOnlyMemory<byte>.Empty));
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private static byte[] Pattern(int length, int seed)
    {
        byte[] value = new byte[length];
        for (int index = 0; index < length; index++) value[index] = (byte)(index * 37 + seed);
        return value;
    }

    [Fact]
    public async Task Native_udp_association_roundtrips_datagrams_over_real_loopback_streamcore()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using TestEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(environment, null, cts.Token);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        Assert.True(session.IsUdpEnabled);
        Assert.True(session.IsIcmpEnabled);
        byte[][] payloads =
        [
            "streamcore-native-udp"u8.ToArray(),
            [],
            Pattern(1200, 11),
            Pattern(16 * 1024, 5),
        ];
        await using (IEntryUdpFlow flow = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Echo.Port), cts.Token))
        {
            foreach (byte[] payload in payloads)
            {
                await flow.SendAsync(payload, cts.Token);
                EntryDatagram? received = await flow.ReceiveAsync(cts.Token);
                Assert.NotNull(received);
                Assert.Equal(payload, received!.Value.Payload.ToArray());
            }
            StreamCoreDatagramStats live = session.GetDatagramStats();
            Assert.True(live.DatagramsSent >= payloads.Length);
            Assert.True(live.DatagramsReceived >= payloads.Length);
            Assert.True(live.SentPayloadBytes >= payloads.Sum(static p => (long)p.Length));
            Assert.True(live.ReceivedPayloadBytes >= payloads.Sum(static p => (long)p.Length));
            Assert.Equal(0, live.SendFailures);
            Assert.Equal(0, live.DroppedMalformed);
            Assert.Equal(0, live.DroppedAuthenticationFailed);
            Assert.Equal(0, live.DroppedReplay);
            Assert.Equal(0, live.DroppedOversized);
            Assert.Equal(0, live.DroppedUnmatchedReply);
            Assert.Equal(0, live.EchoTimeouts);
            Assert.True(live.PeakSendQueueDepth >= 1);
            Assert.True(live.PeakReceiveQueueDepth >= 1);
        }
        await WaitUntilAsync(() => session.GetDatagramStats().AssociationsClosed >= 1, TimeSpan.FromSeconds(8), "client association closed");
        await WaitUntilAsync(() => environment.Host.GetUdpAssociationStats() is
            { ActiveAssociations: 0, ClosedAssociations: >= 1, DatagramsToExit: >= 4, DatagramsFromExit: >= 4 },
            TimeSpan.FromSeconds(8), "server UDP association cleanup");
        StreamCoreUdpAssociationStats hostStats = environment.Host.GetUdpAssociationStats()!;
        Assert.Equal(0, hostStats.DroppedWrongEndpoint);
        Assert.Equal(0, hostStats.DroppedReplay);
        Assert.Equal(0, hostStats.DroppedAuthFailed);
        Assert.True(hostStats.PeakQueuedDatagrams >= 1);
    }

    [Fact]
    public async Task Native_icmp_echo_association_roundtrips_sequential_and_concurrent_echoes_via_system_connector()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await using TestEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(environment, null, cts.Token);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        Assert.True(session.IsIcmpEnabled);
        byte[][] sequential =
        [
            "streamcore-native-icmp"u8.ToArray(),
            [],
            Pattern(1200, 23),
        ];
        await using (IEntryIcmpFlow flow = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token))
        {
            foreach (byte[] payload in sequential)
            {
                ReadOnlyMemory<byte>? reply = await flow.EchoAsync(payload, cts.Token);
                Assert.True(reply.HasValue, "No ICMP echo reply arrived.");
                Assert.Equal(payload, reply!.Value.ToArray());
            }
            byte[][] concurrent = [Pattern(32, 1), Pattern(64, 2), Pattern(128, 3), Pattern(256, 4)];
            Task<ReadOnlyMemory<byte>?>[] tasks = [EchoTask(concurrent[0]), EchoTask(concurrent[1]), EchoTask(concurrent[2]), EchoTask(concurrent[3])];
            ReadOnlyMemory<byte>?[] replies = await Task.WhenAll(tasks);
            for (int index = 0; index < concurrent.Length; index++)
            {
                Assert.True(replies[index].HasValue, "A concurrent ICMP echo timed out.");
                Assert.Equal(concurrent[index], replies[index]!.Value.ToArray());
            }

            async Task<ReadOnlyMemory<byte>?> EchoTask(byte[] payload)
                => await flow.EchoAsync(payload, cts.Token);

            StreamCoreDatagramStats live = session.GetDatagramStats();
            Assert.True(live.EchoRequests >= 7);
            Assert.True(live.EchoReplies >= 7);
            Assert.Equal(0, live.EchoTimeouts);
            Assert.Equal(0, live.DroppedUnmatchedReply);
            Assert.Equal(0, live.DroppedAuthenticationFailed);
            Assert.Equal(0, live.DroppedReplay);
            Assert.Equal(0, live.DroppedMalformed);
            Assert.True(live.DatagramsSent >= 7);
            Assert.True(live.DatagramsReceived >= 7);
        }
        await WaitUntilAsync(() => session.GetDatagramStats().AssociationsClosed >= 1, TimeSpan.FromSeconds(8), "client ICMP association closed");
        await WaitUntilAsync(() => environment.Host.GetUdpAssociationStats() is
            { ActiveAssociations: 0, ClosedAssociations: >= 1, EchoRequests: >= 7, EchoReplies: >= 7, EchoTimeouts: 0 },
            TimeSpan.FromSeconds(8), "server ICMP association cleanup");
        StreamCoreUdpAssociationStats hostStats = environment.Host.GetUdpAssociationStats()!;
        Assert.Equal(0, hostStats.DroppedWrongEndpoint);
        Assert.Equal(0, hostStats.DroppedAuthFailed);
    }

    [Fact]
    public async Task Native_icmp_echo_flows_reuse_one_association_until_idle_expiry()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        await using TestEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(
            environment, null, cts.Token, icmpAssociationIdleTimeout: TimeSpan.FromMilliseconds(300));
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        for (int index = 0; index < 4; index++)
        {
            await using IEntryIcmpFlow flow = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token);
            byte[] payload = Pattern(48, index);
            ReadOnlyMemory<byte>? reply = await flow.EchoAsync(payload, cts.Token);
            Assert.True(reply.HasValue);
            Assert.Equal(payload, reply!.Value.ToArray());
        }
        StreamCoreDatagramStats stats = session.GetDatagramStats();
        Assert.Equal(1, stats.AssociationsOpened);
        Assert.True(stats.EchoRequests >= 4);
        Assert.True(stats.EchoReplies >= 4);
        Assert.Equal(0, stats.EchoTimeouts);
        await WaitUntilAsync(() => session.GetDatagramStats().AssociationsClosed >= 1, TimeSpan.FromSeconds(6), "cached client ICMP association closed after idle timeout");
        Assert.Equal(1, session.GetDatagramStats().AssociationsClosed);
        await WaitUntilAsync(() => environment.Host.GetUdpAssociationStats() is
            { ActiveAssociations: 0, ClosedAssociations: >= 1, EchoRequests: >= 4, EchoReplies: >= 4 },
            TimeSpan.FromSeconds(6), "server ICMP association cleanup after idle timeout");
    }

    [Fact]
    public async Task Native_icmp_concurrent_flows_share_one_association()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        await using TestEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(environment, null, cts.Token);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        const int flows = 6;
        Task<byte[]>[] tasks = new Task<byte[]>[flows];
        for (int index = 0; index < flows; index++)
        {
            int seed = index;
            tasks[index] = Task.Run(async () =>
            {
                byte[] payload = Pattern(64, seed);
                await using IEntryIcmpFlow flow = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token);
                ReadOnlyMemory<byte>? reply = await flow.EchoAsync(payload, cts.Token);
                Assert.True(reply.HasValue);
                return reply!.Value.ToArray();
            }, cts.Token);
        }
        byte[][] replies = await Task.WhenAll(tasks);
        for (int index = 0; index < flows; index++) Assert.Equal(Pattern(64, index), replies[index]);
        StreamCoreDatagramStats stats = session.GetDatagramStats();
        Assert.Equal(1, stats.AssociationsOpened);
        Assert.True(stats.EchoRequests >= flows);
        Assert.Equal(0, stats.EchoTimeouts);
    }

    [Fact]
    public async Task CloseAsync_disposes_udp_and_cached_icmp_associations()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        await using TestEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(environment, null, cts.Token);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        await using (IEntryUdpFlow udp = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Echo.Port), cts.Token))
        {
            byte[] payload = Pattern(96, 5);
            await udp.SendAsync(payload, cts.Token);
            EntryDatagram? received = await udp.ReceiveAsync(cts.Token);
            Assert.NotNull(received);
            Assert.Equal(payload, received!.Value.Payload.ToArray());
        }
        await using (IEntryIcmpFlow icmp = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token))
        {
            byte[] payload = Pattern(48, 9);
            ReadOnlyMemory<byte>? reply = await icmp.EchoAsync(payload, cts.Token);
            Assert.True(reply.HasValue);
            Assert.Equal(payload, reply!.Value.ToArray());
        }
        StreamCoreDatagramStats beforeClose = session.GetDatagramStats();
        Assert.Equal(2, beforeClose.AssociationsOpened);
        await session.CloseAsync();
        StreamCoreDatagramStats afterClose = session.GetDatagramStats();
        Assert.Equal(2, afterClose.AssociationsOpened);
        Assert.Equal(2, afterClose.AssociationsClosed);
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token));
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Echo.Port), cts.Token));
        await WaitUntilAsync(() => environment.Host.GetUdpAssociationStats() is
            { ActiveAssociations: 0, ClosedAssociations: >= 2, DatagramsToExit: >= 1, EchoRequests: >= 1, EchoReplies: >= 1 },
            TimeSpan.FromSeconds(8), "server association cleanup after CloseAsync");
    }

    [Fact]
    public async Task Native_icmp_echo_times_out_to_null_and_denied_destination_never_calls_connector()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var connector = new NoReplyIcmpConnector();
        await using TestEnvironment environment = await CreateEnvironmentAsync(connector);
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(
            environment, TimeSpan.FromMilliseconds(300), cts.Token);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        await using (IEntryIcmpFlow flow = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token))
        {
            ReadOnlyMemory<byte>? reply = await flow.EchoAsync("no-reply"u8.ToArray(), cts.Token);
            Assert.Null(reply);
            StreamCoreDatagramStats stats = session.GetDatagramStats();
            Assert.True(stats.EchoRequests >= 1);
            Assert.Equal(0, stats.EchoReplies);
            Assert.True(stats.EchoTimeouts >= 1);
            Assert.Equal(1, connector.ConnectCount);
        }
        EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Parse("192.0.2.1")), cts.Token));
        Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
        Assert.Equal(1, connector.ConnectCount);
        await WaitUntilAsync(() => environment.Host.GetUdpAssociationStats() is
            { DeniedAssociations: >= 1, EchoTimeouts: >= 1, EchoReplies: 0, ActiveAssociations: 0, ClosedAssociations: >= 1 },
            TimeSpan.FromSeconds(8), "server denial and timeout counters");
    }

    [Fact]
    public async Task Native_icmpv6_loopback_echo_roundtrips_when_ipv6_loopback_is_available()
    {
        try
        {
            using var probe = new Ping();
            PingReply probeReply = await probe.SendPingAsync(IPAddress.IPv6Loopback, 1000);
            if (probeReply.Status != IPStatus.Success) return;
        }
        catch (Exception)
        {
            return;
        }
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        await using TestEnvironment environment = await CreateEnvironmentAsync();
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(environment, null, cts.Token);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;
        byte[] payload = "streamcore-native-icmpv6"u8.ToArray();
        await using IEntryIcmpFlow flow = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.IPv6Loopback), cts.Token);
        ReadOnlyMemory<byte>? reply = await flow.EchoAsync(payload, cts.Token);
        Assert.True(reply.HasValue, "No ICMPv6 echo reply arrived.");
        Assert.Equal(payload, reply!.Value.ToArray());
        StreamCoreDatagramStats stats = session.GetDatagramStats();
        Assert.True(stats.EchoReplies >= 1);
        Assert.Equal(0, stats.EchoTimeouts);
    }

    [Fact]
    public async Task Native_datagram_synthetic_loopback_performance_diagnostics()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        await using TestEnvironment environment = await CreateEnvironmentAsync(associationOptionsOverride: new StreamCoreUdpAssociationServerOptions
        {
            MaxQueuedDatagrams = 4096,
            MaxPacketsPerSecond = 100000,
            MaxAssociations = 64,
            MaxAssociationsPerIp = 64,
        });
        (StreamCoreExitSession session, LingranCredential credential) = await CreateSessionAsync(environment, null, cts.Token, 4096);
        using var credentialLifetime = credential;
        await using var sessionLifetime = session;

        const int udpPingPayloadBytes = 256;
        byte[] udpPingPayload = Pattern(udpPingPayloadBytes, 7);
        const int udpPingSamples = 300;
        await using (IEntryUdpFlow flow = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Echo.Port), cts.Token))
        {
            for (int warmup = 0; warmup < 20; warmup++)
            {
                await flow.SendAsync(udpPingPayload, cts.Token);
                EntryDatagram? warmupReply = await flow.ReceiveAsync(cts.Token);
                Assert.NotNull(warmupReply);
            }
            long[] ticks = new long[udpPingSamples];
            for (int sample = 0; sample < udpPingSamples; sample++)
            {
                long started = Stopwatch.GetTimestamp();
                await flow.SendAsync(udpPingPayload, cts.Token);
                EntryDatagram? reply = await flow.ReceiveAsync(cts.Token);
                ticks[sample] = Stopwatch.GetTimestamp() - started;
                Assert.NotNull(reply);
                Assert.Equal(udpPingPayload.Length, reply!.Value.Payload.Length);
            }
            Array.Sort(ticks);
            double mean = ticks.Average() * 1000.0 / Stopwatch.Frequency;
            double p50 = ticks[ticks.Length / 2] * 1000.0 / Stopwatch.Frequency;
            double p95 = ticks[(int)(ticks.Length * 0.95)] * 1000.0 / Stopwatch.Frequency;
            double p99 = ticks[(int)(ticks.Length * 0.99)] * 1000.0 / Stopwatch.Frequency;
            _output.WriteLine($"UDP loopback ping-pong ({udpPingPayloadBytes}B payload, {udpPingSamples} samples): mean={mean:F3} ms p50={p50:F3} ms p95={p95:F3} ms p99={p99:F3} ms");
        }

        const int udpBurstDatagrams = 2000;
        const int udpBurstPayloadBytes = 1024;
        byte[] burstPayload = Pattern(udpBurstPayloadBytes, 13);
        await using (IEntryUdpFlow flow = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, environment.Echo.Port), cts.Token))
        {
            long started = Stopwatch.GetTimestamp();
            for (int index = 0; index < udpBurstDatagrams; index++)
                await flow.SendAsync(burstPayload, cts.Token);
            int received = 0;
            long lastReply = started;
            while (received < udpBurstDatagrams)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
                idle.CancelAfter(TimeSpan.FromMilliseconds(750));
                EntryDatagram? reply;
                try
                {
                    reply = await flow.ReceiveAsync(idle.Token);
                }
                catch (OperationCanceledException) when (!cts.Token.IsCancellationRequested)
                {
                    break;
                }
                if (reply is null) break;
                if (reply.Value.Payload.Length != udpBurstPayloadBytes) throw new InvalidOperationException("Unexpected echo payload length.");
                received++;
                lastReply = Stopwatch.GetTimestamp();
            }
            double seconds = Stopwatch.GetElapsedTime(started, lastReply).TotalSeconds;
            Assert.InRange(received, 1, udpBurstDatagrams);
            int lost = udpBurstDatagrams - received;
            double mib = received * (double)udpBurstPayloadBytes / (1024.0 * 1024.0);
            _output.WriteLine($"UDP loopback burst ({udpBurstPayloadBytes}B payload, {udpBurstDatagrams} sent, {received} received, {lost} lost): {seconds:F3} s to last reply, {received / seconds:F0} delivered datagrams/s, {mib / seconds:F2} MiB/s payload");
        }

        const int icmpSamples = 100;
        byte[] icmpPayload = Pattern(64, 3);
        await using (IEntryIcmpFlow flow = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token))
        {
            for (int warmup = 0; warmup < 5; warmup++)
            {
                ReadOnlyMemory<byte>? warmupReply = await flow.EchoAsync(icmpPayload, cts.Token);
                Assert.True(warmupReply.HasValue);
            }
            long[] ticks = new long[icmpSamples];
            for (int sample = 0; sample < icmpSamples; sample++)
            {
                long started = Stopwatch.GetTimestamp();
                ReadOnlyMemory<byte>? reply = await flow.EchoAsync(icmpPayload, cts.Token);
                ticks[sample] = Stopwatch.GetTimestamp() - started;
                Assert.True(reply.HasValue);
                Assert.Equal(icmpPayload.Length, reply!.Value.Length);
            }
            Array.Sort(ticks);
            double mean = ticks.Average() * 1000.0 / Stopwatch.Frequency;
            double p50 = ticks[ticks.Length / 2] * 1000.0 / Stopwatch.Frequency;
            double p95 = ticks[(int)(ticks.Length * 0.95)] * 1000.0 / Stopwatch.Frequency;
            double p99 = ticks[(int)(ticks.Length * 0.99)] * 1000.0 / Stopwatch.Frequency;
            _output.WriteLine($"ICMPv4 loopback echo (64B payload, {icmpSamples} sequential samples): mean={mean:F3} ms p50={p50:F3} ms p95={p95:F3} ms p99={p99:F3} ms");
        }
        _output.WriteLine("Datagram stats: " + session.GetDatagramStats());
    }
}

