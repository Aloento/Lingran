// privacy-scan: allow-file ip.private reason="Synthetic documentation/private TUN fixtures and local echo services; not deployed hosts"
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.Client.Net;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.Policy;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Protection;
using Lingran.SplitTun.Routing;
using Lingran.TcpStack;
using Lingran.Tun.Host;
using ClientIpAddress = Lingran.Client.Net.IpAddress;
using SplitIpPrefix = Lingran.SplitTun.Addressing.IpPrefix;
using ClientHostService = Lingran.ClientHost.ClientHost;

namespace Lingran.Tun.Host.Tests;

/// <summary>Real local TCP echo service used behind every carrier exit connector.</summary>
internal sealed class TcpEchoService : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Any, 0);
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentDictionary<int, Task> _connections = new();
    private int _accepted;
    private long _bytesReceived;
    private long _bytesSent;
    private int _connectionId;

    public TcpEchoService()
    {
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }
    public int Accepted => Volatile.Read(ref _accepted);
    public long BytesReceived => Interlocked.Read(ref _bytesReceived);
    public long BytesSent => Interlocked.Read(ref _bytesSent);

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _accepted);
                int id = Interlocked.Increment(ref _connectionId);
                _connections[id] = Task.Run(() => HandleAsync(client));
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }
    }

    private async Task HandleAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[16 * 1024];
                while (true)
                {
                    int read = await stream.ReadAsync(buffer, _cts.Token).ConfigureAwait(false);
                    if (read <= 0) break;
                    Interlocked.Add(ref _bytesReceived, read);
                    await stream.WriteAsync(buffer.AsMemory(0, read), _cts.Token).ConfigureAwait(false);
                    Interlocked.Add(ref _bytesSent, read);
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or IOException or SocketException or ObjectDisposedException)
            {
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        try { await _acceptLoop.ConfigureAwait(false); } catch (Exception) { }
        Task[] connections = _connections.Values.ToArray();
        if (connections.Length != 0)
        {
            try { await Task.WhenAll(connections).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); } catch (Exception) { }
        }
        _cts.Dispose();
    }
}

/// <summary>Real local UDP echo service used behind every carrier exit connector.</summary>
internal sealed class UdpEchoService : IAsyncDisposable
{
    private readonly UdpClient _server = new(new IPEndPoint(IPAddress.Any, 0));
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private int _received;
    private int _replied;
    private long _bytesReceived;
    private long _bytesSent;

    public UdpEchoService()
    {
        Port = ((IPEndPoint)_server.Client.LocalEndPoint!).Port;
        _loop = Task.Run(LoopAsync);
    }

    public int Port { get; }
    public int Received => Volatile.Read(ref _received);
    public int Replied => Volatile.Read(ref _replied);
    public long BytesReceived => Interlocked.Read(ref _bytesReceived);
    public long BytesSent => Interlocked.Read(ref _bytesSent);

    private async Task LoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                UdpReceiveResult received = await _server.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _received);
                Interlocked.Add(ref _bytesReceived, received.Buffer.Length);
                await _server.SendAsync(received.Buffer, received.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _replied);
                Interlocked.Add(ref _bytesSent, received.Buffer.Length);
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _server.Dispose();
        try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}

internal sealed class TestCertificatePair(X509Certificate2 root, X509Certificate2 leaf) : IDisposable
{
    public X509Certificate2 Root => root;
    public X509Certificate2 Leaf => leaf;
    public void Dispose() { root.Dispose(); leaf.Dispose(); }
}

internal static class TunCarrierPki
{
    public static TestCertificatePair Create()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Lingran TUN Carrier Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(7));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddDnsName("cover.example");
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 issuedLeaf = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(1), serial);
        using X509Certificate2 leafWithKey = issuedLeaf.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        return new TestCertificatePair(root, leaf);
    }
}

internal sealed class TempTestDirectory : IDisposable
{
    public TempTestDirectory()
    {
        Root = Path.Combine(Path.GetTempPath(), "lingran-tun-carrier-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    public string Root { get; }
    public string PathOf(string name) => Path.Combine(Root, name);

    public void Dispose()
    {
        try { if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { }
    }
}

internal static class TunCarrierServerFiles
{
    public static (string CertificatePath, string KeyPath) WritePem(TempTestDirectory directory, TestCertificatePair pki, string prefix = "cover")
    {
        string certificatePath = directory.PathOf(prefix + ".pem");
        File.WriteAllText(certificatePath, pki.Leaf.ExportCertificatePem().TrimEnd() + "\n" + pki.Root.ExportCertificatePem().TrimEnd() + "\n");
        string keyPath = directory.PathOf(prefix + "-key.pem");
        using ECDsa key = pki.Leaf.GetECDsaPrivateKey() ?? throw new InvalidOperationException("The test leaf has no ECDSA private key.");
        File.WriteAllText(keyPath, key.ExportPkcs8PrivateKeyPem());
        return (certificatePath, keyPath);
    }
}

internal sealed class SyntheticSecretResolver(string token) : IClientSecretResolver
{
    public ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<Secret?>(Secret.FromString(token));
    }
}

internal static class TunCarrierClientHostFactory
{
    public const string NodeId = "edge-a";

    public static string SyntheticToken()
    {
        Span<byte> bytes = stackalloc byte[32];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)(i + 1);
        return LingranTokenFormat.Encode(bytes);
    }

    private static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    private static ClientHostPlan LoadPlan(int port)
    {
        string json = "{\n"
            + "  \"version\": 1,\n"
            + "  \"localProxy\": { \"bind\": \"127.0.0.1\", \"port\": " + port.ToString(System.Globalization.CultureInfo.InvariantCulture) + " },\n"
            + "  \"nodes\": [{\"id\": \"edge-a\", \"name\": \"Edge A\", \"endpoint\": \"https://edge-a.example.com:8443/lingran\", \"serverName\": \"edge-a.example.com\", \"credential\": { \"kind\": \"environment\", \"name\": \"tun_carrier_synthetic_reference\" }}],\n"
            + "  \"pools\": [{\"id\": \"primary\", \"members\": [\"edge-a\"], \"selector\": \"auto\"}],\n"
            + "  \"policy\": { \"defaultPool\": \"primary\", \"ruleSetIds\": [\"baseline\"] }\n"
            + "}";
        ClientHostConfigResult result = ClientHostConfigLoader.Parse(json);
        if (!result.IsValid) throw new InvalidOperationException("Invalid test client config: " + string.Join(" | ", result.Diagnostics));
        return result.GetPlanOrThrow();
    }

    private static CompiledPolicySnapshot CompileRouteAllPolicy()
    {
        var document = new PolicyDocument
        {
            Id = "clienthost-test-policy",
            // RuleBased mode permits explicitly routing private destinations, while a terminal
            // match-all would keep them Direct. The harness maps the documentation destination to
            // a private local echo address, so route RFC1918 explicitly before the terminal rule.
            Rules =
            [
                new PolicyRuleDefinition(PolicyMatcher.DestinationPrefix("10.0.0.0/8"), PolicyActionDefinition.Route("route-primary"), "route-rfc1918-10"),
                new PolicyRuleDefinition(PolicyMatcher.DestinationPrefix("172.16.0.0/12"), PolicyActionDefinition.Route("route-primary"), "route-rfc1918-172"),
                new PolicyRuleDefinition(PolicyMatcher.DestinationPrefix("192.168.0.0/16"), PolicyActionDefinition.Route("route-primary"), "route-rfc1918-192"),
                new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-primary"), "match-all"),
            ],
            ExitPools = [new ExitPoolDefinition("primary", [new ExitCandidateDefinition(NodeId)])],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", "primary", ExitSelector.Auto())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        if (!compiled.Succeeded) throw new InvalidOperationException("Policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }

    public static async Task<(ClientHostService Host, ClientHostSecrets Secrets)> CreateAsync(
        IClientHostDirectTcpExit exit, ClientHostFastTcpBootstrapOptions? fastTcpBootstrap = null, CancellationToken cancellationToken = default)
    {
        ClientHostPlan plan = LoadPlan(ReserveLoopbackPort());
        var resolver = new SyntheticSecretResolver(SyntheticToken());
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver, cancellationToken).ConfigureAwait(false);
        if (!secretResult.IsValid) throw new InvalidOperationException("Test secret resolution failed: " + string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();
        try
        {
            var policyContext = new PolicyEvaluationContext
            {
                Health = new ExitHealthSnapshot([new ExitObservation(NodeId, ExitHealth.Healthy, TimeSpan.FromMilliseconds(5), 1.0)]),
            };
            var options = new ClientHostOptions
            {
                PolicyContext = policyContext,
                FlowEstablishTimeout = TimeSpan.FromSeconds(10),
                RelayPollInterval = TimeSpan.FromMilliseconds(5),
                RelayBufferSize = 4096,
                MaxConnections = 16,
                MaxConnectionsPerSource = 8,
                HandshakeTimeout = TimeSpan.FromSeconds(5),
                FastTcpBootstrap = fastTcpBootstrap,
            };
            ClientHostService host = ClientHostService.Create(plan, CompileRouteAllPolicy(), [new ClientHostExit(NodeId, exit)], secrets, options);
            return (host, secrets);
        }
        catch
        {
            secrets.Dispose();
            throw;
        }
    }
}

/// <summary>Reads every packet the shared pipeline writes back to the in-memory TUN device.</summary>
internal sealed class DevicePacketPump : IAsyncDisposable
{
    private readonly ProxyFakeDevice _device;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _lock = new();
    private readonly List<byte[]> _packets = [];
    private readonly Task _task;
    private int _disposed;

    public DevicePacketPump(ProxyFakeDevice device)
    {
        _device = device;
        _task = Task.Run(PumpAsync);
    }

    private async Task PumpAsync()
    {
        try
        {
            while (true)
            {
                byte[] packet = await _device.ReadWrittenAsync(_cts.Token).ConfigureAwait(false);
                lock (_lock) _packets.Add(packet);
            }
        }
        catch (Exception exception) when (exception is OperationCanceledException or ChannelClosedException or ObjectDisposedException)
        {
        }
    }

    public byte[][] Snapshot()
    {
        lock (_lock) return _packets.ToArray();
    }

    public async Task<byte[]> WaitForAsync(Func<byte[], bool> predicate, TimeSpan timeout, string description)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (true)
        {
            byte[][] snapshot = Snapshot();
            for (int i = 0; i < snapshot.Length; i++)
            {
                if (predicate(snapshot[i])) return snapshot[i];
            }
            if (Environment.TickCount64 >= deadline) throw new TimeoutException("No TUN packet matched: " + description + ". Packets seen: " + Describe(snapshot));
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    public async Task<(byte[] Packet, int NextIndex)> WaitForAfterAsync(int startIndex, Func<byte[], bool> predicate, TimeSpan timeout, string description)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (true)
        {
            byte[][] snapshot = Snapshot();
            for (int i = startIndex; i < snapshot.Length; i++)
            {
                if (predicate(snapshot[i])) return (snapshot[i], i + 1);
            }
            if (Environment.TickCount64 >= deadline) throw new TimeoutException("No TUN packet matched: " + description + ". Packets seen: " + Describe(snapshot));
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    private static string Describe(byte[][] packets)
    {
        var text = new StringBuilder();
        foreach (byte[] packet in packets)
        {
            if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _)) { text.Append("[malformed] "); continue; }
            text.Append('[').Append(ip.Version).Append(' ').Append(ip.Source).Append("->").Append(ip.Destination).Append(' ').Append(ip.Protocol);
            if (ip.Protocol == IpProtocol.Tcp && TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _))
                text.Append(" ports ").Append(tcp.SourcePort).Append('>').Append(tcp.DestinationPort).Append(" flags ").Append(tcp.Flags).Append(" len ").Append(tcp.PayloadLength);
            if (ip.Protocol == IpProtocol.Udp && UdpCodec.TryParse(packet, ip, out ParsedUdpDatagram udp, out _))
                text.Append(" ports ").Append(udp.SourcePort).Append('>').Append(udp.DestinationPort).Append(" len ").Append(udp.PayloadLength);
            text.Append("] ");
        }
        return text.Length == 0 ? "<none>" : text.ToString();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        try { await _task.ConfigureAwait(false); } catch (Exception) { }
        _cts.Dispose();
    }
}

/// <summary>Chooses a private IPv4 address assigned to this machine so real exit connectors can reach local echo services.</summary>
internal static class TunCarrierLocalAddress
{
    public static IPAddress Resolve()
    {
        var preferred = new List<IPAddress>();
        var fallback = new List<IPAddress>();
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                continue;
            foreach (UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
            {
                IPAddress address = unicast.Address;
                if (address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal)
                    continue;
                byte[] bytes = address.GetAddressBytes();
                bool rfc1918 = bytes[0] == 10
                    || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                    || (bytes[0] == 192 && bytes[1] == 168);
                if (!rfc1918) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211)
                    preferred.Add(address);
                else
                    fallback.Add(address);
            }
        }
        if (preferred.Count > 0) return preferred[0];
        if (fallback.Count > 0) return fallback[0];
        throw new InvalidOperationException("The real-carrier TUN end-to-end tests require an up non-loopback RFC1918 IPv4 interface on this machine.");
    }
}

/// <summary>Full shared ProxyTunHost + real ClientHost + real carrier exit harness for local end-to-end tests.</summary>
internal sealed class ProxyTunCarrierHarness : IAsyncDisposable
{
    public static readonly IPAddress TunClientAddress = IPAddress.Parse("10.77.0.1");
    public static readonly IPAddress TunDestinationAddress = IPAddress.Parse("203.0.113.10");
    public static readonly ClientIpAddress TunClientIp = ClientIpAddress.Parse("10.77.0.1");
    public static readonly ClientIpAddress TunDestinationIp = ClientIpAddress.Parse("203.0.113.10");
    private readonly ClientHostService _clientHost;
    private readonly ProxyRecordingBackend _backend;
    private readonly ProxyFakeDevice _device;
    private readonly DevicePacketPump _pump;
    private readonly IPAddress _targetAddress;
    private int _nextSequence = 1000;
    private int _disposed;

    private ProxyTunCarrierHarness(ClientHostService clientHost, ProxyRecordingBackend backend, ProxyFakeDevice device, DevicePacketPump pump, ProxyTunHost host, IPAddress targetAddress)
    {
        _clientHost = clientHost;
        _backend = backend;
        _device = device;
        _pump = pump;
        _targetAddress = targetAddress;
        Host = host;
    }

    public ProxyTunHost Host { get; }
    public ProxyFakeDevice Device => _device;
    public ProxyRecordingBackend Backend => _backend;
    public ClientHostService HostClientHost => _clientHost;
    public DevicePacketPump Pump => _pump;

    public static async Task<ProxyTunCarrierHarness> StartAsync(ClientHostService clientHost, CancellationToken cancellationToken = default)
    {
        var backend = new ProxyRecordingBackend();
        var device = new ProxyFakeDevice("ts-carrier-e2e");
        var pump = new DevicePacketPump(device);
        IPAddress targetAddress = TunCarrierLocalAddress.Resolve();
        ClientHostService hostRef = clientHost;
        ProxyTunHost? host = null;
        try
        {
            var options = new ProxyTunHostOptions
            {
                InterfaceName = null,
                Mtu = 1400,
                IPv4Address = TunClientAddress,
                EnableIpv6 = false,
                Capture = CaptureConfiguration.Split(SplitIpPrefix.Parse("203.0.113.0/24")),
                RelayEndpoints = [IPAddress.Parse("198.51.100.10")],
                LocalInterfaces = [new LocalInterface(IPAddress.Parse("192.168.1.20"), 24)],
                Backend = backend,
                OpenDevice = _ => device,
                JournalStore = new InMemoryPlatformJournalStore(),
                OpenTcpFlow = (source, destination, token) => hostRef.DispatchTunTcpAsync(source, MapDestination(destination, targetAddress), token),
                OpenUdpFlow = (source, destination, token) => hostRef.DispatchTunUdpAsync(source, MapDestination(destination, targetAddress), token),
                OpenIcmpFlow = (source, destination, token) => hostRef.DispatchTunIcmpAsync(source, MapIcmpDestination(destination, targetAddress), token),
                TcpOptions = new VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(10) },
                IcmpTimeout = TimeSpan.FromSeconds(5),
                FlowOpenTimeout = TimeSpan.FromSeconds(10),
            };
            host = new ProxyTunHost(options);
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
            var harness = new ProxyTunCarrierHarness(clientHost, backend, device, pump, host, targetAddress);
            host = null;
            return harness;
        }
        catch
        {
            if (host is not null) { try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            await pump.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // The TUN protection and Policy layers never proxy loopback. The documentation destination
    // 203.0.113.10 is translated after the shared TUN gate to a private address owned by this machine,
    // and the test policy explicitly routes private destinations so the real exit connectors reach
    // the real local echo services without changing any product protection policy.
    private static IPEndPoint MapDestination(IPEndPoint destination, IPAddress targetAddress)
    {
        if (!destination.Address.Equals(TunDestinationAddress))
            throw new InvalidOperationException("Unexpected test TUN destination: " + destination);
        return new IPEndPoint(targetAddress, destination.Port);
    }

    private static IPAddress MapIcmpDestination(IPAddress destination, IPAddress targetAddress)
    {
        if (!destination.Equals(TunDestinationAddress))
            throw new InvalidOperationException("Unexpected test TUN ICMP destination: " + destination);
        return targetAddress;
    }

    public async Task<byte[]> TcpEchoAsync(int clientPort, int serverPort, byte[] payload, TimeSpan timeout)
    {
        uint clientInitial = (uint)(Interlocked.Add(ref _nextSequence, payload.Length + 10) - payload.Length - 10);
        byte[] syn = IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, clientPort, TunDestinationIp, serverPort, clientInitial, 0, TcpFlags.Syn);
        _device.Inject(syn);
        byte[] synAckPacket = await _pump.WaitForAsync(packet => MatchesTcp(packet, clientPort, serverPort, TcpFlags.Syn | TcpFlags.Ack, requireAck: false), timeout, "TCP SYN-ACK").ConfigureAwait(false);
        PacketError ipError = default, tcpError = default;
        if (!IpPacketCodec.TryParse(synAckPacket, out ParsedIpPacket synAckIp, out ipError) || !TcpCodec.TryParse(synAckPacket, synAckIp, out ParsedTcpSegment synAck, out tcpError))
            throw new InvalidOperationException("Could not parse SYN-ACK: " + ipError + " " + tcpError);
        uint serverInitial = synAck.SequenceNumber;
        if (synAck.AcknowledgmentNumber != clientInitial + 1)
            throw new InvalidOperationException("Unexpected SYN-ACK acknowledgment number: " + synAck.AcknowledgmentNumber);
        uint clientNext = clientInitial + 1;
        uint serverNext = serverInitial + 1;
        _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, clientPort, TunDestinationIp, serverPort, clientNext, serverNext, TcpFlags.Ack));
        _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, clientPort, TunDestinationIp, serverPort, clientNext, serverNext, TcpFlags.Psh | TcpFlags.Ack, payload: payload));
        clientNext += (uint)payload.Length;
        using var received = new MemoryStream();
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        int scanIndex = 0;
        while (received.Length < payload.Length)
        {
            long remaining = deadline - Environment.TickCount64;
            if (remaining <= 0) throw new TimeoutException("Timed out waiting for TCP echo payload; got " + received.Length + " of " + payload.Length + " bytes.");
            byte[] packet;
            try
            {
                (packet, scanIndex) = await _pump.WaitForAfterAsync(scanIndex, candidate => MatchesTcpPayload(candidate, clientPort, serverPort), TimeSpan.FromMilliseconds(Math.Max(1, remaining)),
                    "TCP echo payload").ConfigureAwait(false);
            }
            catch (TimeoutException exception)
            {
                PipelineSnapshot pipelineNow = Host.Status.Pipeline!.Value;
                throw new TimeoutException(exception.Message + " | FINAL adapter=" + Host.Status.TcpAdapter + " tcp=" + Host.Status.Tcp
                    + " pins=" + pipelineNow.PacketsIn + " pouts=" + pipelineNow.PacketsOut + " delegated=" + pipelineNow.TcpDelegated
                    + " replies=" + pipelineNow.TcpReplyPackets + " dropped=" + pipelineNow.Dropped + " badck=" + pipelineNow.BadChecksum
                    + " tcpfail=" + pipelineNow.TcpFailed + " tcpunavail=" + pipelineNow.TcpUnavailable, exception);
            }
            PacketError payloadParseError = default;
            if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || !TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out payloadParseError))
                throw new InvalidOperationException("Could not parse TCP payload: " + payloadParseError);
            byte[] chunk = tcp.GetPayload(packet).ToArray();
            received.Write(chunk);
        }
        byte[] response = received.ToArray();
        if (!response.AsSpan().SequenceEqual(payload)) throw new InvalidOperationException("TCP echo payload mismatch.");
        serverNext += (uint)response.Length;
        _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, clientPort, TunDestinationIp, serverPort, clientNext, serverNext, TcpFlags.Ack));
        await WaitUntilAsync(() => Host.Status.Tcp!.Value.BytesUpstreamToClient == response.Length, timeout, () => "TCP stats: " + Host.Status.Tcp).ConfigureAwait(false);
        // Graceful FIN from the emulated client, then acknowledge any outstanding FIN from the terminator.
        _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, clientPort, TunDestinationIp, serverPort, clientNext, serverNext, TcpFlags.Fin | TcpFlags.Ack));
        byte[] closePacket = await _pump.WaitForAsync(candidate => MatchesTcp(candidate, clientPort, serverPort, TcpFlags.Fin | TcpFlags.Ack, requireAck: false) || MatchesTcp(candidate, clientPort, serverPort, TcpFlags.Ack, requireAck: false) && MatchesAck(candidate, clientNext + 1), timeout, "TCP close acknowledgment").ConfigureAwait(false);
        if (IpPacketCodec.TryParse(closePacket, out ParsedIpPacket closeIp, out _) && TcpCodec.TryParse(closePacket, closeIp, out ParsedTcpSegment closeTcp, out _) && (closeTcp.Flags & TcpFlags.Fin) != 0)
        {
            _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, clientPort, TunDestinationIp, serverPort, clientNext + 1, serverNext + 1, TcpFlags.Ack));
        }
        await WaitUntilAsync(() => Host.Status.Tcp!.Value.ActiveConnections == 0 || Host.Status.Tcp!.Value.CompletedConnections + Host.Status.Tcp!.Value.FailedConnections >= 1, timeout, () => "TCP close stats: " + Host.Status.Tcp).ConfigureAwait(false);
        return response;
    }

    public async Task<byte[]> UdpEchoAsync(int clientPort, int serverPort, byte[] payload, TimeSpan timeout)
    {
        _device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv4, TunClientIp, clientPort, TunDestinationIp, serverPort, payload));
        byte[] reply = await _pump.WaitForAsync(packet => MatchesUdp(packet, clientPort, serverPort, payload), timeout, "UDP echo reply").ConfigureAwait(false);
        return ExtractUdpPayload(reply);
    }

    public async Task<byte[]> IcmpEchoAsync(ushort identifier, ushort sequence, byte[] payload, TimeSpan timeout)
    {
        _device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, TunClientIp, TunDestinationIp, identifier, sequence, payload));
        byte[] reply = await _pump.WaitForAsync(packet => MatchesIcmpReply(packet, identifier, sequence, payload), timeout, "ICMP echo reply").ConfigureAwait(false);
        return ExtractIcmpPayload(reply);
    }

    private static bool MatchesTcp(byte[] packet, int clientPort, int serverPort, TcpFlags flags, bool requireAck)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Protocol != IpProtocol.Tcp) return false;
        if (ip.Version != IpVersion.IPv4 || ip.Source != TunDestinationIp || ip.Destination != TunClientIp) return false;
        if (!TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _)) return false;
        if (tcp.SourcePort != serverPort || tcp.DestinationPort != clientPort) return false;
        return (tcp.Flags & flags) == flags && (!requireAck || tcp.AcknowledgmentNumber != 0);
    }

    private static bool MatchesAck(byte[] packet, uint acknowledgmentNumber)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Protocol != IpProtocol.Tcp) return false;
        return TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _) && tcp.AcknowledgmentNumber == acknowledgmentNumber;
    }

    private static bool MatchesTcpPayload(byte[] packet, int clientPort, int serverPort)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Protocol != IpProtocol.Tcp) return false;
        if (ip.Version != IpVersion.IPv4 || ip.Source != TunDestinationIp || ip.Destination != TunClientIp) return false;
        return TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _)
            && tcp.SourcePort == serverPort && tcp.DestinationPort == clientPort && tcp.PayloadLength > 0;
    }

    private static bool MatchesUdp(byte[] packet, int clientPort, int serverPort, byte[] payload)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Protocol != IpProtocol.Udp) return false;
        if (ip.Version != IpVersion.IPv4 || ip.Source != TunDestinationIp || ip.Destination != TunClientIp) return false;
        return UdpCodec.TryParse(packet, ip, out ParsedUdpDatagram udp, out _)
            && udp.SourcePort == serverPort && udp.DestinationPort == clientPort
            && udp.GetPayload(packet).SequenceEqual(payload);
    }

    private static bool MatchesIcmpReply(byte[] packet, ushort identifier, ushort sequence, byte[] payload)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || ip.Version != IpVersion.IPv4 || ip.Protocol != IpProtocol.Icmp) return false;
        if (ip.Source != TunDestinationIp || ip.Destination != TunClientIp) return false;
        return IcmpCodec.TryParse(packet, ip, out ParsedIcmpMessage icmp, out _)
            && icmp.IsEchoReply && icmp.Identifier == identifier && icmp.SequenceNumber == sequence
            && icmp.GetPayload(packet).SequenceEqual(payload);
    }

    private static byte[] ExtractUdpPayload(byte[] packet)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || !UdpCodec.TryParse(packet, ip, out ParsedUdpDatagram udp, out _))
            throw new InvalidOperationException("UDP reply packet could not be parsed.");
        return udp.GetPayload(packet).ToArray();
    }

    private static byte[] ExtractIcmpPayload(byte[] packet)
    {
        if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _) || !IcmpCodec.TryParse(packet, ip, out ParsedIcmpMessage icmp, out _))
            throw new InvalidOperationException("ICMP reply packet could not be parsed.");
        return icmp.GetPayload(packet).ToArray();
    }

    public static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, Func<string>? describe = null)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (!condition())
        {
            if (Environment.TickCount64 >= deadline)
                throw new TimeoutException("The expected condition was not reached in time." + (describe is null ? string.Empty : " " + describe()));
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    /// <summary>After the real exit is closed, injected flows must fail closed without reaching direct echo sockets.</summary>
    public async Task AssertNoDirectFallbackAsync(IClientHostDirectTcpExit exit, TcpEchoService tcpEcho, UdpEchoService udpEcho, int tcpServerPort, int udpServerPort, TimeSpan timeout)
    {
        int tcpBefore = tcpEcho.Accepted;
        int udpBefore = udpEcho.Received;
        long tcpConnectionsBefore = _clientHost.CaptureTraffic().TotalConnections;
        await exit.CloseAsync().ConfigureAwait(false);
        await WaitUntilAsync(() => exit.State != ClientRuntimeState.Connected, timeout, () => "exit state: " + exit.State).ConfigureAwait(false);

        const int blockedUdpPort = 59401, blockedTcpPort = 59402;
        byte[] blockedUdp = Encoding.ASCII.GetBytes("blocked-udp");
        _device.Inject(IpPacketWriter.BuildUdp(IpVersion.IPv4, TunClientIp, blockedUdpPort, TunDestinationIp, udpServerPort, blockedUdp));
        await WaitUntilAsync(() => Host.Status.Udp!.FlowOpenFailures >= 1, timeout, () => "UDP open failures: " + Host.Status.Udp).ConfigureAwait(false);

        byte[] blockedIcmp = Encoding.ASCII.GetBytes("blocked-icmp");
        _device.Inject(IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, TunClientIp, TunDestinationIp, 0x5151, 1, blockedIcmp));
        await WaitUntilAsync(() => Host.Status.Icmp!.OpenFailures >= 1, timeout, () => "ICMP open failures: " + Host.Status.Icmp).ConfigureAwait(false);

        uint tcpInitial = (uint)Interlocked.Add(ref _nextSequence, 100);
        _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, blockedTcpPort, TunDestinationIp, tcpServerPort, tcpInitial, 0, TcpFlags.Syn));
        byte[] synAckPacket = await _pump.WaitForAsync(packet => MatchesTcp(packet, blockedTcpPort, tcpServerPort, TcpFlags.Syn | TcpFlags.Ack, requireAck: false), timeout, "blocked TCP SYN-ACK").ConfigureAwait(false);
        if (!IpPacketCodec.TryParse(synAckPacket, out ParsedIpPacket synAckIp, out _) || !TcpCodec.TryParse(synAckPacket, synAckIp, out ParsedTcpSegment synAck, out _))
            throw new InvalidOperationException("Could not parse blocked SYN-ACK.");
        _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, blockedTcpPort, TunDestinationIp, tcpServerPort, tcpInitial + 1, synAck.SequenceNumber + 1, TcpFlags.Ack));
        _device.Inject(IpPacketWriter.BuildTcp(IpVersion.IPv4, TunClientIp, blockedTcpPort, TunDestinationIp, tcpServerPort, tcpInitial + 1, synAck.SequenceNumber + 1, TcpFlags.Psh | TcpFlags.Ack, payload: blockedUdp));
        await WaitUntilAsync(() => Host.Status.TcpAdapter!.FlowOpenFailures >= 1, timeout, () => "TCP open failures: " + Host.Status.TcpAdapter).ConfigureAwait(false);

        await Task.Delay(200).ConfigureAwait(false);
        byte[][] packets = _pump.Snapshot();
        foreach (byte[] packet in packets)
        {
            if (!IpPacketCodec.TryParse(packet, out ParsedIpPacket ip, out _)) continue;
            if (ip.Protocol == IpProtocol.Udp && UdpCodec.TryParse(packet, ip, out ParsedUdpDatagram udp, out _) && udp.DestinationPort == blockedUdpPort)
                throw new InvalidOperationException("A blocked UDP flow emitted a direct reply.");
            if (ip.Protocol == IpProtocol.Icmp && IcmpCodec.TryParse(packet, ip, out ParsedIcmpMessage icmp, out _) && icmp.IsEchoReply && icmp.Identifier == 0x5151)
                throw new InvalidOperationException("A blocked ICMP flow emitted a direct echo reply.");
            if (ip.Protocol == IpProtocol.Tcp && TcpCodec.TryParse(packet, ip, out ParsedTcpSegment tcp, out _) && tcp.DestinationPort == blockedTcpPort && tcp.PayloadLength > 0)
                throw new InvalidOperationException("A blocked TCP flow emitted echoed payload.");
        }
        if (tcpEcho.Accepted != tcpBefore || udpEcho.Received != udpBefore)
            throw new InvalidOperationException("A blocked flow reached a direct echo service.");
        if (_clientHost.CaptureTraffic().TotalConnections != tcpConnectionsBefore)
            throw new InvalidOperationException("A blocked TCP flow was counted as an established exit flow.");
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await Host.DisposeAsync().ConfigureAwait(false);
        await _pump.DisposeAsync().ConfigureAwait(false);
    }
}
