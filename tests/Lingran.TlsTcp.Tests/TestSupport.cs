using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.Policy;
using System.Runtime.InteropServices;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;
using ExitSelectorKind = Lingran.Config.ExitSelectorKind;

namespace Lingran.TlsTcp.Tests;

internal sealed class SyntheticCertFixture : IDisposable
{
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Leaf { get; init; }
    public required string Hostname { get; init; }

    public static SyntheticCertFixture Create(string hostname = "localhost")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq = new CertificateRequest("CN=TLS-TCP Synthetic Root", rootKey, HashAlgorithmName.SHA256);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using X509Certificate2 rootWithKey = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(14));
        X509Certificate2 rootPublic = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafReq = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(hostname);
        leafReq.CertificateExtensions.Add(san.Build());
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = leafReq.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(2), serial);
        using X509Certificate2 leafWithKeyRaw = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKeyRaw.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return new SyntheticCertFixture { Root = rootPublic, Leaf = leaf, Hostname = hostname };
    }

    public TlsTcpServerCertificate ServerCertificate() => new()
    {
        Certificate = Leaf,
        IntermediateCertificates = [Root],
    };

    public void Dispose() { Leaf.Dispose(); Root.Dispose(); }
}

/// <summary>In-memory full-duplex stream over two bounded channels: the fake TLS factory seam.</summary>
internal sealed class DuplexStream : Stream
{
    private readonly ChannelWriter<byte[]> _out;
    private readonly ChannelReader<byte[]> _in;
    private byte[]? _current;
    private int _offset;

    public DuplexStream(ChannelWriter<byte[]> output, ChannelReader<byte[]> input)
    {
        _out = output; _in = input;
    }

    public static (Stream A, Stream B) CreatePair()
    {
        var aToB = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { SingleReader = true, SingleWriter = true });
        var bToA = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(64) { SingleReader = true, SingleWriter = true });
        return (new DuplexStream(aToB.Writer, bToA.Reader), new DuplexStream(bToA.Writer, aToB.Reader));
    }

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(destination.Length, 1);
        while (_current is null || _offset >= _current.Length)
        {
            if (_current is not null) { _current = null; _offset = 0; }
            if (!await _in.WaitToReadAsync(cancellationToken).ConfigureAwait(false)) return 0;
            if (_in.TryRead(out byte[]? next)) _current = next;
        }
        int count = Math.Min(destination.Length, _current.Length - _offset);
        _current.AsSpan(_offset, count).CopyTo(destination.Span);
        _offset += count;
        return count;
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        if (source.Length == 0) return;
        byte[] copy = source.ToArray();
        await _out.WriteAsync(copy, cancellationToken).ConfigureAwait(false);
    }

    public Task CompleteWritesAsync()
    {
        _out.TryComplete();
        return Task.CompletedTask;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            _out.TryComplete();
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        await CompleteWritesAsync().ConfigureAwait(false);
        Dispose(false);
        GC.SuppressFinalize(this);
    }
}

internal sealed class PassthroughStreamFactory : ITlsTcpStreamFactory
{
    public static PassthroughStreamFactory Instance { get; } = new();
    public ValueTask<Stream> AuthenticateAsClientAsync(Stream transport, TlsTcpClientAuthenticationOptions options, CancellationToken cancellationToken) => ValueTask.FromResult(transport);
    public ValueTask<Stream> AuthenticateAsServerAsync(Stream transport, TlsTcpServerAuthenticationOptions options, CancellationToken cancellationToken) => ValueTask.FromResult(transport);
}

internal sealed class TestAuthorizer : ITcpExitAuthorizer
{
    public Func<TcpExitAuthorizationContext, CancellationToken, ValueTask<bool>> Handler { get; set; } = static (_, _) => ValueTask.FromResult(true);
    public int Calls;
    public async ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        return await Handler(context, cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class EchoConnector : ITcpExitConnector
{
    public int Calls;
    public int Disposed;
    public Func<TcpExitRequest, CancellationToken, ValueTask<ITcpExitConnection>>? Handler { get; set; }
    public async ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        if (Handler is not null) return await Handler(request, cancellationToken).ConfigureAwait(false);
        return new EchoExitConnection(this);
    }
    internal void NoteDisposed() => Interlocked.Increment(ref Disposed);
}

internal sealed class EchoExitConnection : ITcpExitConnection
{
    private readonly EchoConnector _owner;
    private readonly Channel<byte[]> _data = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
    private byte[]? _current; private int _offset;
    public EchoExitConnection(EchoConnector owner) => _owner = owner;
    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
    {
        while (_current is null || _offset >= _current.Length)
        {
            _current = null; _offset = 0;
            if (!await _data.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false)) return 0;
            if (_data.Reader.TryRead(out byte[]? next)) _current = next;
        }
        int count = Math.Min(destination.Length, _current.Length - _offset);
        _current.AsSpan(_offset, count).CopyTo(destination.Span); _offset += count; return count;
    }
    public async ValueTask<int> WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        if (source.Length == 0) return 0;
        await _data.Writer.WriteAsync(source.ToArray(), cancellationToken).ConfigureAwait(false);
        return source.Length;
    }
    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default) { cancellationToken.ThrowIfCancellationRequested(); _data.Writer.TryComplete(); return ValueTask.CompletedTask; }
    public ValueTask DisposeAsync() { _data.Writer.TryComplete(); _owner.NoteDisposed(); return ValueTask.CompletedTask; }
}

internal sealed class TlsTcpTestServer : IAsyncDisposable
{
    public required TlsTcpServer Server { get; init; }
    public required BearerTokenService Tokens { get; init; }
    public required string Token { get; init; }
    public required TestAuthorizer Authorizer { get; init; }
    public required EchoConnector Connector { get; init; }
    public IUdpExitConnector? UdpConnector { get; init; }
    public IIcmpExitConnector? IcmpConnector { get; init; }
    public IPEndPoint EndPoint => Server.LocalEndPoint!;

    public static async Task<TlsTcpTestServer> StartAsync(
        SyntheticCertFixture cert, ITlsTcpStreamFactory factory, ITcpExitConnector? connector = null,
        ITcpExitAuthorizer? authorizer = null, int maxSessions = 4, int maxFlowsPerConnection = 64, int maxFlows = 64,
        int flowWindow = 64 * 1024, TimeSpan? idleTimeout = null, int port = 0,
        IUdpExitAuthorizer? udpAuthorizer = null, IUdpExitConnector? udpConnector = null,
        IIcmpExitAuthorizer? icmpAuthorizer = null, IIcmpExitConnector? icmpConnector = null,
        TimeSpan? datagramIdleTimeout = null, TimeSpan? datagramLifetimeTimeout = null,
        TimeSpan? icmpEchoTimeout = null, int icmpMaxConcurrentEchoes = 64, TimeSpan? icmpMinEchoInterval = null,
        TlsTcpCoverFallback? coverFallback = null, TimeSpan? coverFallbackIdleTimeout = null)
    {
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("tlsTcp-test-device");
        string token = issued.RevealSecret();
        var auth = authorizer as TestAuthorizer ?? new TestAuthorizer();
        var conn = connector as EchoConnector ?? new EchoConnector();
        ITcpExitConnector serverConnector = connector ?? conn;
        var server = new TlsTcpServer(new TlsTcpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = port,
            CertificateProvider = _ => ValueTask.FromResult(cert.ServerCertificate()),
            StreamFactory = factory,
            MaxConcurrentSessions = maxSessions,
            MaxConcurrentFlowsPerConnection = maxFlowsPerConnection,
            MaxConcurrentFlows = maxFlows,
            FlowReceiveWindowBytes = flowWindow,
            IdleTimeout = idleTimeout ?? TimeSpan.FromSeconds(120),
            UdpAuthorizer = udpAuthorizer ?? DenyAllUdpExitAuthorizer.Instance,
            UdpConnector = udpConnector,
            IcmpAuthorizer = icmpAuthorizer ?? DenyAllIcmpExitAuthorizer.Instance,
            IcmpConnector = icmpConnector,
            DatagramFlowIdleTimeout = datagramIdleTimeout ?? TimeSpan.FromSeconds(120),
            DatagramFlowLifetimeTimeout = datagramLifetimeTimeout ?? TimeSpan.FromMinutes(10),
            IcmpEchoTimeout = icmpEchoTimeout ?? TimeSpan.FromSeconds(5),
            IcmpMaxConcurrentEchoes = icmpMaxConcurrentEchoes,
            IcmpMinEchoInterval = icmpMinEchoInterval ?? TimeSpan.FromMilliseconds(50),
            CoverFallback = coverFallback,
            CoverFallbackIdleTimeout = coverFallbackIdleTimeout ?? TimeSpan.FromSeconds(120),
        }, tokens, auth, serverConnector);
        await server.StartAsync();
        return new TlsTcpTestServer { Server = server, Tokens = tokens, Token = token, Authorizer = auth, Connector = conn, UdpConnector = udpConnector, IcmpConnector = icmpConnector };
    }

    public async ValueTask DisposeAsync() => await Server.DisposeAsync().ConfigureAwait(false);
}

internal static class TlsTcpTestData
{
    /// <summary>Real TLS 1.3 factory for this host: platform SslStream where TLS 1.3 is available, else the portable pure-C# backend.</summary>
    public static ITlsTcpStreamFactory RealStreamFactory => PortableTlsTcpStreamFactory.CreateForCurrentPlatform();

    public const string NodeId = "edge-a";
    public const string PoolId = "primary";
    public const string PolicyId = "tlsTcp-clienthost-test-policy";

    public static ClientHostNode Node(IPEndPoint endpoint, string serverName = "localhost") =>
        new(NodeId, "Synthetic TLS-TCP node", new Uri($"https://{endpoint.Address}:{endpoint.Port}"), serverName,
            new SecretReference(SecretReferenceKind.Environment, new SecretValue("synthetic_tls_tcp_clienthost_token")));

    public static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    public static ClientHostPlan Plan(ClientHostNode node, int proxyPort = -1) =>
        new(new IPEndPoint(IPAddress.Loopback, proxyPort < 0 ? ReserveLoopbackPort() : proxyPort), [node], [new ClientHostPool(PoolId, [node.Id], ExitSelectorKind.Auto, null)], PoolId, []);

    public static ClientHostSecrets Secrets(string token)
    {
        ConstructorInfo ctor = typeof(ClientHostSecrets).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic, binder: null, [typeof(Dictionary<string, LingranCredential>)], modifiers: null)!;
        return (ClientHostSecrets)ctor.Invoke([new Dictionary<string, LingranCredential>(StringComparer.Ordinal) { [NodeId] = LingranCredential.FromToken(NodeId, token) }]);
    }

    public static CompiledPolicySnapshot CompilePolicy()
    {
        var document = new PolicyDocument
        {
            Id = PolicyId,
            Rules =
            [
                // Explicit address rules route private/test destinations through the selected exit instead of
                // taking the built-in PrivateDefaultDirect shortcut for a terminal match-all rule.
                new PolicyRuleDefinition(PolicyMatcher.DestinationPrefix("0.0.0.0/0"), PolicyActionDefinition.Route("route-primary"), "route-ipv4"),
                new PolicyRuleDefinition(PolicyMatcher.DestinationPrefix("::/0"), PolicyActionDefinition.Route("route-primary"), "route-ipv6"),
                new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-primary"), "match-all"),
            ],
            ExitPools = [new ExitPoolDefinition(PoolId, [new ExitCandidateDefinition(NodeId)])],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", PoolId, ExitSelector.Auto())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded, string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }

    public static TlsTcpClientOptions ClientOptions(SyntheticCertFixture cert, ITlsTcpStreamFactory factory, int flowWindow = 64 * 1024, int maxFlows = 64, TimeSpan? flowOpenTimeout = null,
        TimeSpan? icmpEchoTimeout = null, int udpSendQueueCapacity = 128, int udpReceiveQueueCapacity = 128) => new()
    {
        TrustRoots = [cert.Root],
        StreamFactory = factory,
        FlowReceiveWindowBytes = flowWindow,
        MaxConcurrentFlows = maxFlows,
        FlowOpenTimeout = flowOpenTimeout ?? TimeSpan.FromSeconds(10),
        IcmpEchoTimeout = icmpEchoTimeout ?? TimeSpan.FromSeconds(5),
        UdpSendQueueCapacity = udpSendQueueCapacity,
        UdpReceiveQueueCapacity = udpReceiveQueueCapacity,
    };

    public static TlsTcpExitSession Session(TlsTcpTestServer server, SyntheticCertFixture cert, ITlsTcpStreamFactory factory, int flowWindow = 64 * 1024, int maxFlows = 64, TimeSpan? flowOpenTimeout = null,
        TimeSpan? icmpEchoTimeout = null, int udpSendQueueCapacity = 128, int udpReceiveQueueCapacity = 128)
    {
        string token = server.Token;
        return new TlsTcpExitSession(NodeId, new Uri($"https://localhost:{server.EndPoint.Port}"), "localhost",
            LingranCredential.FromToken(NodeId, token), ClientOptions(cert, factory, flowWindow, maxFlows, flowOpenTimeout, icmpEchoTimeout, udpSendQueueCapacity, udpReceiveQueueCapacity));
    }

    public static IPAddress LocalNonLoopbackIPv4()
    {
        foreach (System.Net.NetworkInformation.NetworkInterface adapter in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up ||
                adapter.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
            foreach (System.Net.NetworkInformation.UnicastIPAddressInformation address in adapter.GetIPProperties().UnicastAddresses)
            {
                if (address.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(address.Address) &&
                    !address.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal)) return address.Address;
            }
        }
        throw new InvalidOperationException("A non-loopback local IPv4 interface is required for the policy-routed SOCKS target test.");
    }

    public static string RandomInvalidToken() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Payload(int length, byte seed = 0)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 37 + seed * 17 + 11) % 251);
        return payload;
    }

    public static async Task<byte[]> ReadExactlyAsync(Stream stream, int length, CancellationToken ct)
    {
        byte[] result = new byte[length];
        int read = 0;
        while (read < length)
        {
            int count = await stream.ReadAsync(result.AsMemory(read, length - read), ct).ConfigureAwait(false);
            if (count == 0) throw new EndOfStreamException($"Expected {length} bytes, got {read}.");
            read += count;
        }
        return result;
    }

    public static async Task<byte[]> ReadToEndAsync(Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int count = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (count == 0) return ms.ToArray();
            ms.Write(buffer, 0, count);
        }
    }

    public static async Task WriteAllAsync(Stream stream, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int chunk = Math.Min(4096, data.Length - offset);
            await stream.WriteAsync(data.Slice(offset, chunk), ct).ConfigureAwait(false);
            offset += chunk;
        }
    }

    public static async Task WriteAllFlowAsync(IEntryTcpFlow flow, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        int offset = 0;
        while (offset < data.Length)
        {
            int chunk = Math.Min(4096, data.Length - offset);
            await flow.WriteAsync(data.Slice(offset, chunk), ct).ConfigureAwait(false);
            offset += chunk;
        }
    }

    public static async Task<byte[]> ReadExactlyFlowAsync(IEntryTcpFlow flow, int length, CancellationToken ct)
    {
        byte[] result = new byte[length];
        int read = 0;
        while (read < length)
        {
            int count = await flow.ReadAsync(result.AsMemory(read, length - read), ct).ConfigureAwait(false);
            if (count == 0) throw new EndOfStreamException($"Expected {length} bytes, got {read}.");
            read += count;
        }
        return result;
    }

    public static async Task<byte[]> ReadToEndFlowAsync(IEntryTcpFlow flow, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int count = await flow.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (count == 0) return ms.ToArray();
            ms.Write(buffer, 0, count);
        }
    }

    public static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            if (condition()) return true;
            await Task.Delay(10).ConfigureAwait(false);
        }
        return condition();
    }
}
