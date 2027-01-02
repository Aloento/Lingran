using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;
using Lingran.TunnelCore;

namespace Lingran.TunnelCore.Tests;

/// <summary>
/// In-memory paired StreamCore datagram transport + TLS 1.3/StreamCore admission/REPORT handshake + TunnelCore shared-session smoke.
/// No sockets, no DNS, no external network; proves one long-lived StreamCore TLS session carries multiple TcpExit flows.
/// </summary>
public sealed class StreamCoreSharedSessionSmokeTests
{
    [Fact]
    public async Task Two_flows_share_one_real_StreamCore_TLS_session_and_one_TcpExit_admission()
    {
        var tokens = new BearerTokenService(new InMemoryBearerTokenStore());
        using IssuedBearerToken issued = await tokens.IssueAsync("tunnelcore-smoke-device");
        string token = issued.RevealSecret();
        using TunnelTestCertificate certificate = TunnelTestCertificate.Create("localhost");
        var config = new ProtocolConfig
        {
            RateControlMode = RateControlMode.Fate,
            TailFlushMs = 2,
            KeepAliveIntervalMs = 20,
            WarmupDurationMs = 60,
            ReportIntervalMs = 5,
            MaxSendBufferBytes = 4 << 20,
            MaxReceiveBufferBytes = 4 << 20,
            FlowWindowBytes = 32L << 20,
            CloseTimeoutMs = 250,
        };
        config.Validate();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        (MemoryDatagramTransport clientTransport, MemoryDatagramTransport serverTransport) = MemoryDatagramTransport.CreatePair();
        StreamCoreSessionId sessionId = StreamCoreSessionId.CreateRandom();
        var clientDuplex = new StreamCoreDuplexSession(clientTransport, new StreamCoreSessionContext(sessionId, StreamCoreRole.Initiator), config);
        var serverDuplex = new StreamCoreDuplexSession(serverTransport, new StreamCoreSessionContext(sessionId, StreamCoreRole.Responder), config);
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost",
            TrustRoots = certificate.Roots(),
            BearerToken = token,
            ProtocolConfig = config,
            TlsBackend = StreamCoreTlsBackend.Portable,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = certificate.Leaf,
            Authenticator = tokens,
            ProtocolConfig = config,
            TlsBackend = StreamCoreTlsBackend.Portable,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        StreamCoreTlsSession? clientTls = null;
        StreamCoreTlsSession? serverTls = null;
        TunnelClientSession? client = null;
        TunnelSessionServer? server = null;
        try
        {
            Task<StreamCoreTlsSession> clientAuth = StreamCoreTlsSecurity.AuthenticateAsClientAsync(clientDuplex, clientTlsOptions, timeout.Token);
            Task<StreamCoreTlsSession> serverAuth = StreamCoreTlsSecurity.AuthenticateAsServerAsync(serverDuplex, serverTlsOptions, timeout.Token);
            clientTls = await clientAuth.WaitAsync(timeout.Token);
            serverTls = await serverAuth.WaitAsync(timeout.Token);
            Assert.Equal(SslProtocols.Tls13, clientTls.SslProtocol);
            Assert.Equal(StreamCoreTlsProtocol.Alpn, clientTls.NegotiatedApplicationProtocol);
            Assert.Equal(SslProtocols.Tls13, serverTls.SslProtocol);
            Assert.Equal(StreamCoreTlsProtocol.Alpn, serverTls.NegotiatedApplicationProtocol);
            Assert.True(clientTls.ReportAuthenticationEnabled);
            Assert.True(serverTls.ReportAuthenticationEnabled);
            Assert.NotNull(serverTls.Identity);
            Assert.Equal(issued.TokenId, serverTls.Identity!.TokenId);

            var muxOptions = new TunnelFlowMuxOptions
            {
                FlowReceiveWindowBytes = 64 * 1024,
                MaxConcurrentFlows = 8,
                FlowOpenTimeout = TimeSpan.FromSeconds(5),
                IdleTimeout = TimeSpan.FromSeconds(20),
            };
            var authorizer = new TunnelCountingAuthorizer();
            var connector = new TunnelEchoConnector();
            server = new TunnelSessionServer(new TunnelEstablishedServerOptions
            {
                Authorizer = authorizer,
                Connector = connector,
                MuxOptions = muxOptions,
                MaxConcurrentSessions = 2,
                MaxConcurrentFlows = 8,
                RelayBufferSize = 4096,
                ConnectTimeout = TimeSpan.FromSeconds(5),
            });
            Assert.True(server.TryStartAdmittedSession(serverTls));
            serverTls = null;
            int closeCallbacks = 0;
            Exception? closeReason = null;
            client = TunnelClientSession.CreateAdmitted(clientTls, muxOptions, exception =>
            {
                Interlocked.Increment(ref closeCallbacks);
                closeReason = exception;
            });
            clientTls = null;
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.StartAsync(token, timeout.Token));

            byte[] openPayload = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));
            Task<TunnelFlow> openA = client.OpenFlowAsync(openPayload, timeout.Token).AsTask();
            Task<TunnelFlow> openB = client.OpenFlowAsync(openPayload, timeout.Token).AsTask();
            TunnelFlow[] flows = await Task.WhenAll(openA, openB).WaitAsync(timeout.Token);
            Assert.Equal(2, client.ActiveFlows);
            Assert.Equal(2, (int)client.FlowsOpened);
            Assert.Equal(0, (int)client.FlowsRejected);
            Assert.Equal(1, server.GetStats().AcceptedSessions);
            Assert.Equal(1, server.GetStats().ActiveSessions);
            Assert.Equal(2, server.GetStats().ActiveFlows);
            Assert.Equal(2, authorizer.Calls);
            Assert.Equal(2, authorizer.AuthorizationCalls);

            byte[] first = Pattern(64 * 1024 + 37, 17);
            byte[] second = Pattern(48 * 1024 + 19, 91);
            Task writerA = Task.Run(async () =>
            {
                await WriteAllAsync(flows[0], first, timeout.Token);
                await flows[0].CompleteWritesAsync(timeout.Token);
            }, timeout.Token);
            Task writerB = Task.Run(async () =>
            {
                await WriteAllAsync(flows[1], second, timeout.Token);
                await flows[1].CompleteWritesAsync(timeout.Token);
            }, timeout.Token);
            Task<byte[]> readerA = ReadExactlyAsync(flows[0], first.Length, timeout.Token);
            Task<byte[]> readerB = ReadExactlyAsync(flows[1], second.Length, timeout.Token);
            await Task.WhenAll(writerA, writerB, readerA, readerB).WaitAsync(timeout.Token);
            Assert.Equal(first, await readerA);
            Assert.Equal(second, await readerB);
            Assert.Equal(0, await flows[0].ReadAsync(new byte[1], timeout.Token));
            Assert.Equal(0, await flows[1].ReadAsync(new byte[1], timeout.Token));

            await flows[0].DisposeAsync();
            await flows[1].DisposeAsync();
            await WaitUntilAsync(() => client.ActiveFlows == 0 && server.GetStats().ActiveFlows == 0, TimeSpan.FromSeconds(5));
            TunnelServerSessionStats stats = server.GetStats();
            Assert.Equal(1, stats.AcceptedSessions);
            Assert.Equal(1, stats.ActiveSessions);
            Assert.Equal(2, stats.FlowsOpened);
            Assert.Equal(0, stats.FlowsRefused);
            Assert.True(stats.BytesToExit >= first.Length + second.Length);
            Assert.True(stats.BytesToClient >= first.Length + second.Length);
            Assert.Equal(0, stats.ProtocolViolations);
            Assert.Equal(0, stats.TransportFailures);
            Assert.Equal(2, connector.Calls);

            await client.DisposeAsync();
            await client.DisposeAsync();
            Assert.Equal(1, closeCallbacks);
            Assert.IsType<IOException>(closeReason);
            await using (server)
            {
                await WaitUntilAsync(() => server.GetStats().ActiveSessions == 0, TimeSpan.FromSeconds(5));
                Assert.Equal(0, server.GetStats().ActiveFlows);
                Assert.Equal(1, server.GetStats().AcceptedSessions);
            }
            server = null;
            Assert.True(clientTransport.DisposeCalls >= 1);
            Assert.True(serverTransport.DisposeCalls >= 1);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
            if (clientTls is not null) await clientTls.DisposeAsync();
            if (serverTls is not null) await serverTls.DisposeAsync();
            if (server is not null) await server.DisposeAsync();
        }
    }

    private static byte[] Pattern(int length, int seed)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++) data[i] = (byte)((i * 31 + seed * 7 + 13) & 0xff);
        return data;
    }

    private static async Task WriteAllAsync(TunnelFlow flow, byte[] payload, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < payload.Length)
        {
            int take = Math.Min(8192, payload.Length - offset);
            await flow.WriteAsync(payload.AsMemory(offset, take), cancellationToken).ConfigureAwait(false);
            offset += take;
        }
    }

    private static async Task<byte[]> ReadExactlyAsync(TunnelFlow flow, int length, CancellationToken cancellationToken)
    {
        byte[] result = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await flow.ReadAsync(result.AsMemory(offset, length - offset), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new IOException("Unexpected EOF after " + offset + " bytes.");
            offset += read;
        }
        return result;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        while (!condition()) await Task.Delay(10, cts.Token).ConfigureAwait(false);
    }

    private sealed class TunnelCountingAuthorizer : ITcpExitAuthorizer
    {
        public int Calls;
        public int AuthorizationCalls;
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Calls);
            if (context.FlowId > 0) Interlocked.Increment(ref AuthorizationCalls);
            return ValueTask.FromResult(true);
        }
    }

    private sealed class TunnelEchoConnector : ITcpExitConnector
    {
        public int Calls;
        public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Calls);
            return ValueTask.FromResult<ITcpExitConnection>(new TunnelEchoConnection());
        }
    }

    private sealed class TunnelEchoConnection : ITcpExitConnection
    {
        private readonly Channel<byte[]> _data = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
        private byte[]? _current;
        private int _offset;
        public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default)
        {
            while (_current is null || _offset >= _current.Length)
            {
                _current = null;
                _offset = 0;
                if (!await _data.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false)) return 0;
                if (_data.Reader.TryRead(out byte[]? next)) _current = next;
            }
            int count = Math.Min(destination.Length, _current.Length - _offset);
            _current.AsSpan(_offset, count).CopyTo(destination.Span);
            _offset += count;
            return count;
        }
        public async ValueTask<int> WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
        {
            if (source.Length == 0) return 0;
            await _data.Writer.WriteAsync(source.ToArray(), cancellationToken).ConfigureAwait(false);
            return source.Length;
        }
        public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _data.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
        public ValueTask DisposeAsync()
        {
            _data.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }
}

internal sealed class MemoryDatagramTransport : IStreamCoreDatagramTransport
{
    private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = false, AllowSynchronousContinuations = false });
    private MemoryDatagramTransport? _peer;
    private int _disposeCalls;

    public int DisposeCalls => Volatile.Read(ref _disposeCalls);

    public static (MemoryDatagramTransport Client, MemoryDatagramTransport Server) CreatePair()
    {
        var client = new MemoryDatagramTransport();
        var server = new MemoryDatagramTransport();
        client._peer = server;
        server._peer = client;
        return (client, server);
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        byte[] datagram = await _inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        int count = Math.Min(buffer.Length, datagram.Length);
        datagram.AsSpan(0, count).CopyTo(buffer.Span);
        return count;
    }

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        MemoryDatagramTransport? peer = Volatile.Read(ref _peer);
        if (peer is null || Volatile.Read(ref peer._disposeCalls) != 0 || !peer._inbound.Writer.TryWrite(datagram.ToArray()))
            return ValueTask.FromException(new IOException("The in-memory datagram peer is closed."));
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Increment(ref _disposeCalls) == 1) _inbound.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}

internal sealed class TunnelTestCertificate : IDisposable
{
    private readonly ECDsa _rootKey;
    private readonly X509Certificate2 _rootWithKey;

    private TunnelTestCertificate(ECDsa rootKey, X509Certificate2 rootWithKey, X509Certificate2 root, X509Certificate2 leaf)
    {
        _rootKey = rootKey;
        _rootWithKey = rootWithKey;
        Root = root;
        Leaf = leaf;
    }

    public X509Certificate2 Root { get; }
    public X509Certificate2 Leaf { get; }
    public X509Certificate2Collection Roots() => [Root];

    public static TunnelTestCertificate Create(string hostname = "localhost")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Lingran TunnelCore Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-30), now.AddDays(365));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(hostname);
        request.CertificateExtensions.Add(names.Build());
        var usages = new OidCollection();
        usages.Add(new Oid(StreamCoreTlsProtocol.ServerAuthOid));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, false));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = request.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(30), serial);
        using X509Certificate2 leafWithKey = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return new TunnelTestCertificate(rootKey, rootWithKey, root, leaf);
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
        _rootWithKey.Dispose();
        _rootKey.Dispose();
    }
}
