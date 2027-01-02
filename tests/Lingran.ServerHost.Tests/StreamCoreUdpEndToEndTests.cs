using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.ClientHost;
using ClientHostRuntime = Lingran.ClientHost.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.Policy;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;

namespace Lingran.ServerHost.Tests;

public sealed class StreamCoreUdpEndToEndTests
{
    private static readonly string ServerName = HostConfigJson.Domain;
    private const string DomainTarget = "udp.example.test";
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(30);

    private static IPAddress FindNonLoopbackIPv4()
    {
        foreach (NetworkInterface networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (networkInterface.OperationalStatus != OperationalStatus.Up
                || networkInterface.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            foreach (UnicastIPAddressInformation unicast in networkInterface.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(unicast.Address))
                    continue;
                if (unicast.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal))
                    continue;
                return unicast.Address;
            }
        }
        throw new InvalidOperationException("The UDP E2E test needs one active non-loopback IPv4 interface for an exit target.");
    }

    private static int ReserveTcpLoopbackPort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string failureMessage)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed > timeout) throw new TimeoutException(failureMessage);
            await Task.Delay(25);
        }
    }

    private static async Task<(string Store, string Token)> CreateStoreAsync(TestDirectory workspace)
    {
        string store = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(store);
        var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await service.IssueAsync("streamcore-udp-e2e", TimeSpan.FromMinutes(10));
        return (store, issued.RevealSecret());
    }

    private sealed class StaticClientSecretResolver(string token) : IClientSecretResolver
    {
        public ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<Secret?>(Secret.FromString(token));
        }
    }

    private sealed class FixedDomainResolver(IPAddress address) : IClientHostDomainResolver
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<ClientHostDomainResolution> ResolveAsync(string domain, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            Assert.Equal(DomainTarget, domain);
            return ValueTask.FromResult(ClientHostDomainResolution.Resolved([address]));
        }
    }

    private sealed class UdpEchoServer : IAsyncDisposable
    {
        private readonly Socket _server = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public UdpEchoServer()
        {
            _server.Bind(new IPEndPoint(IPAddress.Any, 0));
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
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _server.Dispose();
            try { await _loop; } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private static byte[] BuildUdpPacket(byte[] destinationHeader, byte[] payload)
    {
        byte[] packet = new byte[3 + destinationHeader.Length + payload.Length];
        destinationHeader.CopyTo(packet, 3);
        payload.CopyTo(packet, 3 + destinationHeader.Length);
        return packet;
    }

    private static byte[] NumericDestination(IPAddress address, int port)
    {
        byte[] bytes = address.GetAddressBytes();
        byte[] header = new byte[1 + bytes.Length + 2];
        header[0] = (byte)(bytes.Length == 4 ? 1 : 4);
        bytes.CopyTo(header, 1);
        header[^2] = (byte)(port >> 8);
        header[^1] = (byte)port;
        return header;
    }

    private static byte[] DomainDestination(string domain, int port)
    {
        byte[] name = Encoding.ASCII.GetBytes(domain);
        byte[] header = new byte[1 + 1 + name.Length + 2];
        header[0] = 3;
        header[1] = (byte)name.Length;
        name.CopyTo(header, 2);
        header[^2] = (byte)(port >> 8);
        header[^1] = (byte)port;
        return header;
    }

    private static async Task<(byte[] Header, byte[] Payload)> ExchangeUdpAsync(
        Socket client, IPEndPoint relay, byte[] destinationHeader, byte[] payload, CancellationToken ct)
    {
        byte[] packet = BuildUdpPacket(destinationHeader, payload);
        await client.SendToAsync(packet, SocketFlags.None, relay, ct);
        byte[] buffer = new byte[65535];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        SocketReceiveFromResult received = await client.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);
        Assert.Equal(relay, received.RemoteEndPoint);
        byte[] datagram = buffer.AsSpan(0, received.ReceivedBytes).ToArray();
        Assert.True(datagram.Length >= 4);
        Assert.Equal(0, datagram[2]);
        int headerLength = DestinationHeaderLength(datagram, 3);
        byte[] header = datagram.AsSpan(3, headerLength).ToArray();
        return (header, datagram.AsSpan(3 + headerLength).ToArray());
    }

    private static int DestinationHeaderLength(byte[] datagram, int offset)
    {
        int addressLength = datagram[offset] switch
        {
            1 => 4,
            4 => 16,
            3 => datagram[offset + 1] + 1,
            _ => throw new Xunit.Sdk.XunitException("Unexpected SOCKS5 reply ATYP: " + datagram[offset]),
        };
        return 1 + addressLength + 2;
    }

    private static async Task<(TcpClient Control, Socket Udp, IPEndPoint Relay)> Socks5UdpAssociateAsync(int proxyPort, CancellationToken ct)
    {
        var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, proxyPort, ct);
        NetworkStream stream = tcp.GetStream();
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct);
        byte[] greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, ct);
        Assert.Equal(new byte[] { 0x05, 0x00 }, greeting);
        await stream.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct);
        byte[] head = new byte[4];
        await stream.ReadExactlyAsync(head, ct);
        Assert.Equal((byte)5, head[0]);
        Assert.Equal((byte)0, head[1]);
        int addressLength = head[3] switch
        {
            1 => 4,
            4 => 16,
            _ => throw new Xunit.Sdk.XunitException("Unexpected SOCKS5 UDP ASSOCIATE reply ATYP: " + head[3]),
        };
        byte[] rest = new byte[addressLength + 2];
        await stream.ReadExactlyAsync(rest, ct);
        int port = (rest[addressLength] << 8) | rest[addressLength + 1];
        var relay = new IPEndPoint(new IPAddress(rest.AsSpan(0, addressLength)), port);
        var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return (tcp, udp, relay);
    }

    private static async Task<(StreamCoreServerHost Host, ClientHostRuntime ClientHost, FixedDomainResolver Resolver, IPAddress TargetAddress, UdpEchoServer Echo, X509Certificate2 TrustRoot)> CreateEnvironmentAsync(
        TestDirectory workspace)
    {
        IPAddress targetAddress = FindNonLoopbackIPv4();
        var echo = new UdpEchoServer();
        (string store, string token) = await CreateStoreAsync(workspace);
        using var authority = TestCertificateAuthority.CreateRoot();
        using IssuedTestCertificate leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        X509Certificate2 trustRoot = X509CertificateLoader.LoadCertificate(authority.Certificate.RawData);
        TestPkiFiles pki = TestPkiFilesFactory.Write(workspace, authority, leaf);

        var allow = new JsonArray
        {
            new JsonObject { ["cidr"] = targetAddress + "/32", ["ports"] = new JsonArray { echo.Port } },
        };

        var serverDocument = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray(ServerName),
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
                ["welcome"] = new JsonObject { ["brandName"] = "StreamCore UDP E2E" },
            },
            ["quicStream"] = new JsonObject
            {
                ["bind"] = "127.0.0.1",
                ["port"] = 443,
                ["profile"] = "streamCoreV1",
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
        StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, serverOptions);
        try
        {
            int proxyPort = ReserveTcpLoopbackPort();
            var clientDocument = new JsonObject
            {
                ["version"] = 1,
                ["localProxy"] = new JsonObject { ["bind"] = "127.0.0.1", ["port"] = proxyPort },
                ["nodes"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["id"] = "edge-a",
                        ["name"] = "Edge A",
                        ["endpoint"] = "https://127.0.0.1:" + host.TunnelEndpoint.Port.ToString(CultureInfo.InvariantCulture) + "/",
                        ["serverName"] = ServerName,
                        ["credential"] = new JsonObject { ["kind"] = "environment", ["name"] = "LINGRAN_UDP_E2E_TOKEN" },
                    },
                },
                ["pools"] = new JsonArray
                {
                    new JsonObject { ["id"] = "primary", ["members"] = new JsonArray("edge-a"), ["selector"] = "auto" },
                },
                ["policy"] = new JsonObject { ["defaultPool"] = "primary" },
            };
            ClientHostConfigResult parsed = ClientHostConfigLoader.Parse(clientDocument.ToJsonString());
            Assert.True(parsed.IsValid, string.Join(" | ", parsed.Diagnostics));
            ClientHostPlan plan = parsed.GetPlanOrThrow();
            ClientHostSecretResult secretsResult = await ClientHostSecretLoader.ResolveAsync(plan, new StaticClientSecretResolver(token));
            Assert.True(secretsResult.IsValid, string.Join(" | ", secretsResult.Diagnostics));
            ClientHostSecrets secrets = secretsResult.GetSecretsOrThrow();

            var policy = new PolicyDocument
            {
                Id = "udp-e2e-policy",
                Mode = PolicyMode.RuleBased,
                Rules =
                [
                    new PolicyRuleDefinition(
                        PolicyMatcher.And(
                            PolicyMatcher.Transport(TransportProtocol.Udp),
                            PolicyMatcher.Or(
                                PolicyMatcher.DomainExact(DomainTarget),
                                PolicyMatcher.DestinationPrefix(targetAddress + "/32"))),
                        PolicyActionDefinition.Route("route-primary"),
                        "udp-route"),
                    new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Block(), "default-block"),
                ],
                ExitPools = [new ExitPoolDefinition("primary", [new ExitCandidateDefinition("edge-a")])],
                RoutePolicies = [new RoutePolicyDefinition("route-primary", "primary", ExitSelector.Auto())],
            };
            PolicyCompilationResult compiled = PolicyCompiler.Compile(policy);
            Assert.True(compiled.Succeeded, string.Join(" | ", compiled.Diagnostics));
            var resolver = new FixedDomainResolver(targetAddress);
            var clientOptions = new ClientHostOptions
            {
                PolicyContext = new PolicyEvaluationContext
                {
                    Health = new ExitHealthSnapshot([new ExitObservation("edge-a", ExitHealth.Healthy, TimeSpan.FromMilliseconds(5), 1.0)]),
                },
                FlowEstablishTimeout = TimeSpan.FromSeconds(10),
                RelayPollInterval = TimeSpan.FromMilliseconds(5),
                RelayBufferSize = 4096,
                MaxConnections = 16,
                MaxConnectionsPerSource = 8,
                HandshakeTimeout = TimeSpan.FromSeconds(10),
                DomainResolver = resolver,
            };
            var streamCoreOptions = new StreamCoreClientOptions
            {
                TrustRoots = [trustRoot],
                HandshakeTimeout = TimeSpan.FromSeconds(15),
                AdmissionTimeout = TimeSpan.FromSeconds(15),
                TlsBackend = StreamCoreTlsBackend.Portable,
            };
            ClientHostRuntime clientHost = StreamCoreClientHostComposer.CreateHost(
                plan, compiled.Snapshot!, secrets, streamCoreOptions, clientOptions, out _);
            await clientHost.StartAsync();
            return (host, clientHost, resolver, targetAddress, echo, trustRoot);
        }
        catch
        {
            await host.DisposeAsync();
            throw;
        }
    }

    [Fact]
    public async Task Socks5_udp_associate_roundtrips_numeric_and_domain_targets_through_real_StreamCore_tunnel()
    {
        using var workspace = new TestDirectory();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        (StreamCoreServerHost host, ClientHostRuntime clientHost, FixedDomainResolver resolver, IPAddress targetAddress, UdpEchoServer echo, X509Certificate2 trustRoot) =
            await CreateEnvironmentAsync(workspace);
        using X509Certificate2 rootCertificate = trustRoot;
        await using (host)
        await using (clientHost)
        await using (echo)
        {
            Assert.Equal(ClientHostState.Running, clientHost.Status.State);
            int proxyPort = clientHost.Status.LocalProxyEndPoint!.Port;

            (TcpClient control, Socket udp, IPEndPoint relay) = await Socks5UdpAssociateAsync(proxyPort, ct);
            using (control)
            using (udp)
            {
                byte[] numericPayload = Encoding.ASCII.GetBytes("streamcore-native-udp-echo-1");
                (byte[] numericHeader, byte[] numericReply) = await ExchangeUdpAsync(
                    udp, relay, NumericDestination(targetAddress, echo.Port), numericPayload, ct);
                Assert.Equal(NumericDestination(targetAddress, echo.Port), numericHeader);
                Assert.Equal(numericPayload, numericReply);

                byte[] domainPayload = Encoding.ASCII.GetBytes("streamcore-native-udp-echo-domain");
                (byte[] domainHeader, byte[] domainReply) = await ExchangeUdpAsync(
                    udp, relay, DomainDestination(DomainTarget, echo.Port), domainPayload, ct);
                Assert.Equal(DomainDestination(DomainTarget, echo.Port), domainHeader);
                Assert.Equal(domainPayload, domainReply);
                Assert.True(resolver.Calls >= 1);
            }

            StreamCoreUdpAssociationStats? stats = null;
            try
            {
                await WaitUntilAsync(
                    () => (stats = host.GetUdpAssociationStats()) is { ActiveAssociations: 0, ClosedAssociations: >= 2, DatagramsToExit: >= 2, DatagramsFromExit: >= 2 },
                    TimeSpan.FromSeconds(8),
                    "Closing the SOCKS5 control connection did not retire both server UDP associations.");
            }
            catch (TimeoutException exception)
            {
                throw new TimeoutException("UDP cleanup wait failed; stats=" + host.GetUdpAssociationStats(), exception);
            }
            Assert.True(stats!.AcceptedAssociations >= 2);
            Assert.Equal(0, stats.DeniedAssociations);
            Assert.True(stats.DatagramsToExit >= 2);
            Assert.True(stats.DatagramsFromExit >= 2);
            Assert.True(stats.DatagramsFromClient >= 2);
            Assert.Equal(0, stats.DroppedWrongEndpoint);
            Assert.Equal(0, stats.DroppedReplay);
        }
    }

    [Fact]
    public async Task Streamcore_udp_exit_allowlist_denies_a_disallowed_destination_before_any_datagram_is_forwarded()
    {
        using var workspace = new TestDirectory();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        (StreamCoreServerHost host, ClientHostRuntime clientHost, _, IPAddress targetAddress, UdpEchoServer echo, X509Certificate2 trustRoot) =
            await CreateEnvironmentAsync(workspace);
        using X509Certificate2 rootCertificate = trustRoot;
        await using (host)
        await using (clientHost)
        await using (echo)
        {
            Assert.Equal(ClientHostState.Running, clientHost.Status.State);
            int proxyPort = clientHost.Status.LocalProxyEndPoint!.Port;
            int disallowedPort;
            using (var probe = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
            {
                probe.Bind(new IPEndPoint(IPAddress.Any, 0));
                disallowedPort = ((IPEndPoint)probe.LocalEndPoint!).Port;
            }
            if (disallowedPort == echo.Port)
                throw new InvalidOperationException("Expected a distinct UDP port.");

            for (int attempt = 0; attempt < 3; attempt++)
            {
                (TcpClient control, Socket udp, IPEndPoint relay) = await Socks5UdpAssociateAsync(proxyPort, ct);
                using (control)
                using (udp)
                {
                    byte[] packet = BuildUdpPacket(
                        NumericDestination(targetAddress, disallowedPort), "must-not-be-forwarded"u8.ToArray());
                    await udp.SendToAsync(packet, SocketFlags.None, relay, ct);
                    using var silent = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    silent.CancelAfter(TimeSpan.FromMilliseconds(700));
                    byte[] buffer = new byte[2048];
                    await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                        await udp.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), silent.Token));
                }
                try
                {
                    await WaitUntilAsync(
                        () => host.GetUdpAssociationStats() is { DeniedAssociations: >= 1, ActiveAssociations: 0 },
                        TimeSpan.FromSeconds(3),
                        "The exit allowlist denial was not counted by the association server.");
                    break;
                }
                catch (TimeoutException) when (attempt < 2)
                {
                    // A transient TLS handshake failure retires only that SOCKS5 association; retry with a fresh one.
                }
            }

            StreamCoreUdpAssociationStats? stats = null;
            await WaitUntilAsync(
                () => (stats = host.GetUdpAssociationStats()) is { DeniedAssociations: >= 1, ActiveAssociations: 0 },
                TimeSpan.FromSeconds(10),
                "The exit allowlist denial was not counted by the association server.");
            Assert.Equal(0, stats!.AcceptedAssociations);
            Assert.Equal(0, stats.DatagramsToExit);
        }
    }
}
