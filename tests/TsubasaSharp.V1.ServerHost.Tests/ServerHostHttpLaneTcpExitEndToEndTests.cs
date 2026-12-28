using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Cover.Certificates;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ServerHost.Tests;

/// <summary>
/// Configuration-driven, real-socket TLS 1.3 HTTP/2 authentication, TS1 flows, and TCP exit evidence.
/// These tests require TLS 1.3 and are skipped only on platforms that cannot negotiate it.
/// </summary>
public sealed class ServerHostHttpLaneTcpExitEndToEndTests
{
    private const string LanePath = "/api/stream";
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(25);

    [Tls13PlatformFact]
    public async Task Configured_http_lane_tls13_authenticated_ts1_flow_echoes_only_through_allowlisted_tcp_exit()
    {
        using var workspace = new TestDirectory();
        string storeDirectory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));
        using var issued = await tokens.IssueAsync("synthetic-lane-client", TimeSpan.FromMinutes(5));
        string secret = issued.RevealSecret();

        using var allowedListener = new TcpListener(IPAddress.Loopback, 0);
        allowedListener.Start();
        int allowedPort = ((IPEndPoint)allowedListener.LocalEndpoint).Port;
        using var deniedListener = new TcpListener(IPAddress.Loopback, 0);
        deniedListener.Start();
        int deniedPort = ((IPEndPoint)deniedListener.LocalEndpoint).Port;
        Assert.NotEqual(allowedPort, deniedPort);

        using var echoCancel = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        Task echoTask = EchoOneConnectionAsync(allowedListener, echoCancel.Token);

        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain, "127.0.0.1"]);
        using var trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        var source = new ScriptedCertificateSource(
            CertificateSourceKind.SelfSigned,
            CertificateLoadResult.Success(leaf.Certificate, new X509Certificate2Collection { authority.Certificate }));
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var document = WithHttpLane(HostConfigJson.SelfSigned(), storeDirectory, allowedPort);

        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        Assert.NotNull(created.Host);
        Assert.True(created.Host!.HttpLaneEnabled);
        await using var host = created.Host;
        await host.StartAsync();

        HttpLaneClientOptions laneOptions = LaneOptions(host.BoundPort, secret, trustRoot);
        await using var runtime = CreateRuntime(laneOptions);
        await runtime.StartAsync().WaitAsync(TestTimeout);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.IsType<Ts1Session>(runtime.CurrentSession);

        Ts1Flow allowedFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TestTimeout);
        await allowedFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        await WriteAllAsync(allowedFlow, TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, allowedPort)));
        Assert.Equal(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), await ReadExactAsync(allowedFlow, 2));

        byte[] payload = "authenticated TLS 1.3 TS1 loopback echo"u8.ToArray();
        await WriteAllAsync(allowedFlow, payload);
        Assert.Equal(payload, await ReadExactAsync(allowedFlow, payload.Length));
        await allowedFlow.FinishAsync();
        await allowedFlow.WaitUntilClosedAsync().WaitAsync(TestTimeout);
        await echoTask.WaitAsync(TestTimeout);

        Assert.False(deniedListener.Pending(), "An unauthorized TCP exit target received a connection.");
        Ts1Flow deniedFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TestTimeout);
        await deniedFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        await WriteAllAsync(deniedFlow, TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, deniedPort)));
        Assert.Equal(TcpExitProtocol.EncodeResponse(TcpExitStatus.Denied), await ReadExactAsync(deniedFlow, 2));
        await deniedFlow.FinishAsync();
        await deniedFlow.WaitUntilClosedAsync().WaitAsync(TestTimeout);
        await Task.Delay(100);
        Assert.False(deniedListener.Pending(), "The TCP exit connector opened a socket for an unauthorized destination.");

        await runtime.CloseAsync().WaitAsync(TestTimeout);
        await host.StopAsync();
    }

    [Tls13PlatformFact]
    public async Task Configured_http_lane_tls13_serves_tcp_and_udp_exit_on_one_session_with_independent_policies_and_releases_port()
    {
        using var workspace = new TestDirectory();
        string storeDirectory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));
        using var issued = await tokens.IssueAsync("synthetic-lane-client", TimeSpan.FromMinutes(5));
        string secret = issued.RevealSecret();

        await using var tcpEcho = LoopbackTcpEchoServer.Start();
        await using var udpEcho = LoopbackUdpEchoServer.Start(IPAddress.Loopback);
        await using var deniedUdpEcho = LoopbackUdpEchoServer.Start(IPAddress.Loopback);

        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain, "127.0.0.1"]);
        using var trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        var source = new ScriptedCertificateSource(
            CertificateSourceKind.SelfSigned,
            CertificateLoadResult.Success(leaf.Certificate, new X509Certificate2Collection { authority.Certificate }));
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var document = WithHttpLaneAndUdpExit(
            HostConfigJson.SelfSigned(), storeDirectory, [tcpEcho.Port, deniedUdpEcho.EndPoint.Port], [udpEcho.EndPoint.Port]);

        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();
        int hostPort = host.BoundPort;
        Assert.True(host.HttpLaneEnabled);

        await using var runtime = CreateRuntime(LaneOptions(hostPort, secret, trustRoot));
        await runtime.StartAsync().WaitAsync(TestTimeout);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.IsType<Ts1Session>(runtime.CurrentSession);

        Task<Ts1Flow> tcpOpening = runtime.OpenReliableBytesAsync();
        Task<Ts1Flow> udpOpening = runtime.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000));
        Ts1Flow tcpFlow = await tcpOpening.WaitAsync(TestTimeout);
        Ts1Flow udpFlow = await udpOpening.WaitAsync(TestTimeout);
        await tcpFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        await udpFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);

        await WriteAllAsync(tcpFlow, TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, tcpEcho.Port)));
        await SendUnreliableAsync(udpFlow, UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Loopback, udpEcho.EndPoint.Port)));
        Assert.Equal(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), await ReadExactAsync(tcpFlow, 2));
        Assert.Equal(UdpExitStatus.Success,
            Assert.IsType<UdpExitServerMessage.StatusMessage>(await ReceiveUdpMessageAsync(udpFlow)).Status);

        byte[] tcpPayload = "authenticated TLS 1.3 TS1 TCP exit echo"u8.ToArray();
        byte[] udpPayload = "authenticated TLS 1.3 TS1 UDP exit echo"u8.ToArray();
        await WriteAllAsync(tcpFlow, tcpPayload);
        await SendUnreliableAsync(udpFlow, UdpExitProtocol.EncodeData(udpPayload));
        Assert.Equal(tcpPayload, await ReadExactAsync(tcpFlow, tcpPayload.Length));
        var udpData = Assert.IsType<UdpExitServerMessage.Data>(await ReceiveUdpMessageAsync(udpFlow));
        Assert.Equal(udpPayload, udpData.Payload.ToArray());
        Assert.Equal(1, tcpEcho.AcceptedConnections);
        Assert.True(udpEcho.ReceivedDatagrams >= 1);
        int udpSourcePort = Assert.IsAssignableFrom<IPEndPoint>(udpEcho.LastRemoteEndPoint).Port;
        using (var heldProbe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            SocketException held = Assert.Throws<SocketException>(() =>
                heldProbe.Bind(new IPEndPoint(IPAddress.Any, udpSourcePort)));
            Assert.Equal(SocketError.AddressAlreadyInUse, held.SocketErrorCode);
        }

        Ts1Flow deniedFlow = await runtime.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000)).WaitAsync(TestTimeout);
        await deniedFlow.WaitUntilEstablishedAsync().WaitAsync(TestTimeout);
        await SendUnreliableAsync(deniedFlow, UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Loopback, deniedUdpEcho.EndPoint.Port)));
        Assert.Equal(UdpExitStatus.Denied,
            Assert.IsType<UdpExitServerMessage.StatusMessage>(await ReceiveUdpMessageAsync(deniedFlow)).Status);
        await Task.Delay(100);
        Assert.Equal(0, deniedUdpEcho.ReceivedDatagrams);

        await SendUnreliableAsync(udpFlow, UdpExitProtocol.EncodeClose());
        await udpFlow.FinishAsync();
        await udpFlow.WaitUntilClosedAsync().WaitAsync(TestTimeout);
        await tcpFlow.FinishAsync();
        await tcpFlow.WaitUntilClosedAsync().WaitAsync(TestTimeout);
        await deniedFlow.FinishAsync();
        await deniedFlow.WaitUntilClosedAsync().WaitAsync(TestTimeout);

        await AssertUdpPortReleasedAsync(udpSourcePort);

        await runtime.CloseAsync().WaitAsync(TestTimeout);
        await host.StopAsync();
        HostProcess.WaitUntilPortCanBindAsync(hostPort);
    }

    [Tls13PlatformFact]
    public async Task Configured_http_lane_rejects_revoked_rotated_expired_and_unknown_tokens_without_tcp_exit_sockets()
    {
        using var workspace = new TestDirectory();
        string storeDirectory = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(storeDirectory);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(storeDirectory));

        using var targetListener = new TcpListener(IPAddress.Loopback, 0);
        targetListener.Start();
        int targetPort = ((IPEndPoint)targetListener.LocalEndpoint).Port;

        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain, "127.0.0.1"]);
        using var trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        var source = new ScriptedCertificateSource(
            CertificateSourceKind.SelfSigned,
            CertificateLoadResult.Success(leaf.Certificate, new X509Certificate2Collection { authority.Certificate }));
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var document = WithHttpLane(HostConfigJson.SelfSigned(), storeDirectory, targetPort);

        var created = await ServerHost.CreateAsync(HostConfigJson.Parse(document), new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
        });
        Assert.True(created.Succeeded, HostConfigJson.Describe(created.Diagnostics));
        await using var host = created.Host!;
        await host.StartAsync();

        using var revoked = await tokens.IssueAsync("synthetic-revoked-client", TimeSpan.FromMinutes(5));
        Assert.True(await tokens.RevokeAsync(revoked.TokenId));
        await AssertLaneRejectedAsync(host.BoundPort, revoked.RevealSecret(), trustRoot);
        Assert.False(targetListener.Pending());

        using var rotating = await tokens.IssueAsync("synthetic-rotated-client", TimeSpan.FromMinutes(5));
        BearerTokenRotationResult rotation = await tokens.RotateAsync(rotating.TokenId, TimeSpan.FromMinutes(5));
        Assert.True(rotation.Succeeded);
        using var successor = rotation.Issued!;
        await AssertLaneRejectedAsync(host.BoundPort, rotating.RevealSecret(), trustRoot);
        Assert.False(targetListener.Pending());
        await AssertLaneAcceptedAsync(host.BoundPort, successor.RevealSecret(), trustRoot);
        Assert.False(targetListener.Pending());

        using var expiring = await tokens.IssueAsync("synthetic-expired-client", TimeSpan.FromMilliseconds(150));
        string expiringSecret = expiring.RevealSecret();
        while (DateTimeOffset.UtcNow < expiring.ExpiresAt)
            await Task.Delay(20);
        Assert.False((await tokens.AuthenticateAsync(expiringSecret)).Succeeded);
        await AssertLaneRejectedAsync(host.BoundPort, expiringSecret, trustRoot);
        Assert.False(targetListener.Pending());

        await AssertLaneRejectedAsync(host.BoundPort, new string('A', 43), trustRoot);
        Assert.False(targetListener.Pending());
        await host.StopAsync();
    }

    private static JsonObject WithHttpLane(JsonObject document, string storeDirectory, int allowedPort)
    {
        document["httpLane"] = new JsonObject
        {
            ["path"] = LanePath,
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = new JsonArray
            {
                new JsonObject
                {
                    ["cidr"] = "127.0.0.1/32",
                    ["ports"] = new JsonArray { allowedPort },
                },
            },
        };
        return document;
    }

    private static JsonObject WithHttpLaneAndUdpExit(JsonObject document, string storeDirectory, int[] tcpPorts, int[] udpPorts)
    {
        var tcpAllowed = new JsonArray();
        foreach (int port in tcpPorts) tcpAllowed.Add(port);
        var udpAllowed = new JsonArray();
        foreach (int port in udpPorts) udpAllowed.Add(port);
        document["httpLane"] = new JsonObject
        {
            ["path"] = LanePath,
            ["tokenStoreDirectory"] = storeDirectory,
            ["allow"] = new JsonArray(new JsonObject
            {
                ["cidr"] = "127.0.0.1/32",
                ["ports"] = tcpAllowed,
            }),
            ["udpExit"] = new JsonObject
            {
                ["allow"] = new JsonArray(new JsonObject
                {
                    ["cidr"] = "127.0.0.1/32",
                    ["ports"] = udpAllowed,
                }),
            },
        };
        return document;
    }

    private static HttpLaneClientOptions LaneOptions(int port, string secret, X509Certificate2 trustRoot)
        => new()
        {
            Endpoint = new Uri("https://127.0.0.1:" + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + LanePath),
            BearerToken = secret,
            TrustRoots = [trustRoot],
        };

    private static Ts1SessionRuntime CreateRuntime(HttpLaneClientOptions laneOptions)
        => new(
            new ITs1CarrierFactory[] { new HttpLaneCarrierFactory(laneOptions) },
            new NoopAuthenticationGate(),
            new Ts1SessionRuntimeOptions
            {
                PreferredCarrier = Ts1CarrierKind.T1TlsHttp2,
                SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
                TickIntervalMs = 25,
                NoProgressTimeoutMs = 30_000,
                MaxConnectRounds = 1,
                ConnectTimeoutMs = 5_000,
                InitialBackoffMs = 100,
                MaxBackoffMs = 1_000,
            });

    private sealed class NoopAuthenticationGate : ITs1AuthenticationGate
    {
        public ValueTask AuthorizeAsync(Ts1AuthenticationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.CompletedTask;
        }
    }

    private static async Task AssertLaneRejectedAsync(int port, string token, X509Certificate2 trustRoot)
    {
        HttpLaneClient? unexpected = null;
        try
        {
            unexpected = await HttpLaneClient.ConnectAsync(LaneOptions(port, token, trustRoot)).AsTask().WaitAsync(TestTimeout);
            throw new InvalidOperationException("The server admitted an HTTP lane for a refused credential.");
        }
        catch (HttpLaneRejectedException exception)
        {
            Assert.Equal(401, exception.StatusCode);
        }
        finally
        {
            if (unexpected is not null) await unexpected.DisposeAsync();
        }
    }

    private static async Task AssertLaneAcceptedAsync(int port, string token, X509Certificate2 trustRoot)
    {
        await using HttpLaneClient lane = await HttpLaneClient.ConnectAsync(LaneOptions(port, token, trustRoot))
            .AsTask().WaitAsync(TestTimeout);
        Assert.NotNull(lane);
    }

    private static async Task SendUnreliableAsync(Ts1Flow flow, byte[] message)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        Assert.True(await flow.TrySendMessageAsync(message, timeout.Token), "The test peer could not queue an unreliable TS1 message.");
    }

    private static async Task<UdpExitServerMessage> ReceiveUdpMessageAsync(Ts1Flow flow)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        while (true)
        {
            byte[]? raw = await flow.ReceiveMessageAsync(timeout.Token);
            if (raw is not null)
            {
                Assert.True(UdpExitProtocol.TryDecodeServerMessage(raw, out UdpExitServerMessage? message, out UdpExitProtocolError error),
                    $"The server sent an invalid UDP exit message: {error}.");
                Assert.NotNull(message);
                return message!;
            }
            if (flow.IsClosed)
                throw new IOException("The TS1 flow closed before the expected unreliable message arrived.");
            await Task.Delay(5, timeout.Token);
        }
    }

    private static async Task EchoOneConnectionAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        try
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
            await using NetworkStream stream = client.GetStream();
            byte[] buffer = new byte[4096];
            while (true)
            {
                int read = await stream.ReadAsync(buffer, cancellationToken);
                if (read == 0) return;
                await stream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private sealed class LoopbackTcpEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _lifetime = new();
        private readonly Task _acceptLoop;
        private int _accepted;
        private int _disposed;

        private LoopbackTcpEchoServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }
        public int AcceptedConnections => Volatile.Read(ref _accepted);

        public static LoopbackTcpEchoServer Start() => new();

        private async Task AcceptLoopAsync()
        {
            while (!_lifetime.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_lifetime.Token);
                }
                catch (OperationCanceledException) { return; }
                catch (SocketException) when (_lifetime.IsCancellationRequested) { return; }
                Interlocked.Increment(ref _accepted);
                _ = EchoAsync(client);
            }
        }

        private async Task EchoAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    await using NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[4096];
                    while (true)
                    {
                        int read = await stream.ReadAsync(buffer, _lifetime.Token);
                        if (read == 0) return;
                        await stream.WriteAsync(buffer.AsMemory(0, read), _lifetime.Token);
                    }
                }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { }
                catch (IOException) { }
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _lifetime.Cancel();
            _listener.Stop();
            try { await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)); }
            catch (OperationCanceledException) { }
            catch (SocketException) { }
            finally { _lifetime.Dispose(); }
        }
    }

    private sealed class LoopbackUdpEchoServer : IAsyncDisposable
    {
        private readonly Socket _socket;
        private readonly IPEndPoint _any;
        private readonly CancellationTokenSource _lifetime = new();
        private readonly Task _echoTask;
        private int _received;
        private int _disposed;
        private IPEndPoint? _lastRemote;

        private LoopbackUdpEchoServer(Socket socket, IPAddress loopback)
        {
            _socket = socket;
            EndPoint = (IPEndPoint)socket.LocalEndPoint!;
            _any = new IPEndPoint(loopback.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            _echoTask = Task.Run(EchoLoopAsync);
        }

        public IPEndPoint EndPoint { get; }
        public int ReceivedDatagrams => Volatile.Read(ref _received);
        public IPEndPoint? LastRemoteEndPoint => Volatile.Read(ref _lastRemote);

        public static LoopbackUdpEchoServer Start(IPAddress loopback)
        {
            var socket = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                socket.Bind(new IPEndPoint(loopback, 0));
                return new LoopbackUdpEchoServer(socket, loopback);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        private async Task EchoLoopAsync()
        {
            byte[] buffer = new byte[65536];
            try
            {
                while (true)
                {
                    var received = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, _any, _lifetime.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref _received);
                    Volatile.Write(ref _lastRemote, (IPEndPoint)received.RemoteEndPoint!);
                    await _socket.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, received.RemoteEndPoint!, _lifetime.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (SocketException) when (_lifetime.IsCancellationRequested) { }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _lifetime.Cancel();
            _socket.Dispose();
            try { await _echoTask.WaitAsync(TimeSpan.FromSeconds(5)); }
            finally { _lifetime.Dispose(); }
        }
    }

    private static async Task AssertUdpPortReleasedAsync(int port)
    {
        // SocketUdpExitConnector binds the IPv4 wildcard address. On Windows a fresh bind to
        // loopback can succeed while that wildcard socket is still held, so probe the exact
        // wildcard endpoint without SO_REUSEADDR/SO_EXCLUSIVEADDRUSE or any other reuse option.
        var watch = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                probe.Bind(new IPEndPoint(IPAddress.Any, port));
                Assert.Equal(port, ((IPEndPoint)probe.LocalEndPoint!).Port);
                return;
            }
            catch (SocketException exception) when (exception.SocketErrorCode == SocketError.AddressAlreadyInUse)
            {
                if (watch.Elapsed >= TimeSpan.FromSeconds(5))
                    throw new TimeoutException($"The UDP exit connector's wildcard-bound source port {port} was not released after its flow closed.", exception);
                await Task.Delay(25);
            }
        }
    }

    private static async Task WriteAllAsync(Ts1Flow flow, byte[] data)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        int written = 0;
        while (written < data.Length)
        {
            int count = await flow.WriteAsync(data.AsMemory(written), timeout.Token);
            if (count == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }
            Assert.InRange(count, 1, data.Length - written);
            written += count;
        }
    }

    private static async Task<byte[]> ReadExactAsync(Ts1Flow flow, int count)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        byte[] data = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await flow.ReadAsync(data.AsMemory(read), timeout.Token);
            if (n == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }
            Assert.InRange(n, 1, count - read);
            read += n;
        }
        return data;
    }
}
