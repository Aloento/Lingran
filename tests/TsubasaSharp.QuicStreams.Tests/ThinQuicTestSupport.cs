using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Exit;
using TsubasaSharp.MsQuic.Hosting;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.QuicFec;
using ExitSelectorKind = TsubasaSharp.Config.ExitSelectorKind;

namespace TsubasaSharp.QuicStreams.Tests;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class ThinQuicFactAttribute : FactAttribute
{
    public const string EnableEnvironmentVariable = "TSUBASHARP_MSQUIC_INTEGRATION";

    public ThinQuicFactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal))
        {
            Skip = "Native QUIC-STREAM/1 loopback contract test. Set " + EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<path-to-MsQuic-2.6.5-library> to run.";
        }
    }
}

[CollectionDefinition("Direct MsQuic QUIC-STREAM/1 loopback", DisableParallelization = true)]
public sealed class QuicStreamCollection
{
    public const string Name = "Direct MsQuic QUIC-STREAM/1 loopback";
}

/// <summary>Synthetic test CA and leaf certificate generated in-memory per run. Not a production trust anchor.</summary>
internal sealed class SyntheticCertFixture : IDisposable
{
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Leaf { get; init; }
    public required string Hostname { get; init; }

    public static SyntheticCertFixture Create(string hostname = "localhost")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq = new CertificateRequest("CN=QUIC-STREAM/1 Synthetic Root", rootKey, HashAlgorithmName.SHA256);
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

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
    }
}

internal static class ThinQuicTestData
{
    public const string NodeA = "edge-a";
    public const string PoolId = "primary";
    public const string PolicyId = "clienthost-quic-stream-test-policy";

    public static SecretReference Reference(string name) =>
        new(SecretReferenceKind.Environment, new SecretValue("synthetic_clienthost_quic_stream_" + name));

    public static ClientHostNode Node(string id, Uri endpoint, string serverName) =>
        new(id, "Synthetic QUIC-STREAM/1 node", endpoint, serverName, Reference(id));

    public static ClientHostPlan Plan(params ClientHostNode[] nodes)
    {
        string[] members = nodes.Select(node => node.Id).ToArray();
        var pool = new ClientHostPool(PoolId, members, ExitSelectorKind.Auto, null);
        return new ClientHostPlan(new IPEndPoint(IPAddress.Loopback, ReserveLoopbackPort()), nodes, [pool], PoolId, []);
    }

    public static ClientHostSecrets CreateSecrets(params (string NodeId, string Token, DateTimeOffset? ExpiresAt)[] entries)
    {
        ConstructorInfo? ctor = typeof(ClientHostSecrets).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic, binder: null,
            [typeof(Dictionary<string, Ts1Credential>)], modifiers: null);
        Assert.NotNull(ctor);
        var credentials = new Dictionary<string, Ts1Credential>(StringComparer.Ordinal);
        foreach ((string nodeId, string token, DateTimeOffset? expiresAt) in entries)
            credentials.Add(nodeId, Ts1Credential.FromToken(nodeId, token, expiresAt: expiresAt));
        return (ClientHostSecrets)ctor!.Invoke([credentials]);
    }

    public static CompiledPolicySnapshot CompilePolicy(params string[] nodeIds)
    {
        string[] candidates = nodeIds.Length == 0 ? [NodeA] : nodeIds;
        var document = new PolicyDocument
        {
            Id = PolicyId,
            Rules = [new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-primary"), "match-all")],
            ExitPools = [new ExitPoolDefinition(PoolId, candidates.Select(id => new ExitCandidateDefinition(id)).ToArray())],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", PoolId, ExitSelector.Auto())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded, "Policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }

    public static PolicyEvaluationContext HealthyContext() => new()
    {
        Health = new ExitHealthSnapshot([
            new ExitObservation(NodeA, ExitHealth.Healthy, TimeSpan.FromMilliseconds(5), 1.0),
        ]),
    };

    public static ClientHostOptions ClientHostOptions() => new()
    {
        PolicyContext = HealthyContext(),
        RuntimeOptions = new ClientRuntimeOptions
        {
            TickIntervalMs = 10,
            NoProgressTimeoutMs = 60_000,
            ConnectTimeoutMs = 5_000,
            InitialBackoffMs = 100,
            MaxBackoffMs = 400,
            MaxConnectRounds = 3,
            StableConnectionMs = 600_000,
        },
        FlowEstablishTimeout = TimeSpan.FromSeconds(10),
        RelayPollInterval = TimeSpan.FromMilliseconds(5),
        RelayBufferSize = 4096,
        MaxConnections = 16,
        MaxConnectionsPerSource = 8,
        HandshakeTimeout = TimeSpan.FromSeconds(15),
    };

    public static ServerConfig ServerConfig(string pfxPath, string hostname)
    {
        var document = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray { hostname },
            ["listeners"] = new JsonArray
            {
                new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 },
            },
            ["certificate"] = new JsonObject
            {
                ["kind"] = "manualPfx",
                ["file"] = new JsonObject { ["path"] = pfxPath },
            },
            ["cover"] = new JsonObject
            {
                ["mode"] = "welcome",
                ["welcome"] = new JsonObject { ["brandName"] = "Direct MsQuic Host Test" },
            },
        };
        ConfigResult<ServerConfig> result = ConfigCodec.ParseServer(document.ToJsonString());
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics.Select(static d => d.ToString())));
        return result.GetDocumentOrThrow();
    }

    public static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            if (condition()) return true;
            await Task.Delay(10);
        }
        return condition();
    }

    public static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }

    public static string SyntheticToken(byte seed)
    {
        byte[] bytes = new byte[32];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)(seed + i * 17);
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static byte[] Payload(int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 37 + 11) % 251);
        return payload;
    }
}

internal sealed class TestAuthorizer : ITcpExitAuthorizer
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);
    public ConcurrentQueue<TcpExitAuthorizationContext> Contexts { get; } = new();
    public Func<TcpExitAuthorizationContext, CancellationToken, ValueTask<bool>> Handler { get; set; } =
        static (_, ct) => { ct.ThrowIfCancellationRequested(); return ValueTask.FromResult(true); };

    public async ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        Contexts.Enqueue(context);
        return await Handler(context, cancellationToken);
    }
}

internal sealed class TestConnector : ITcpExitConnector
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);
    public ConcurrentQueue<TcpExitRequest> Requests { get; } = new();
    public Func<TcpExitRequest, CancellationToken, ValueTask<ITcpExitConnection>>? Handler { get; set; }
    public Func<TcpExitRequest, CancellationToken, ValueTask<ITcpExitConnection>> DefaultHandler { get; set; } =
        static (_, _) => ValueTask.FromResult<ITcpExitConnection>(new ScriptedExitConnection(echo: true));

    public async ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _calls);
        Requests.Enqueue(request);
        Func<TcpExitRequest, CancellationToken, ValueTask<ITcpExitConnection>> handler = Handler ?? DefaultHandler;
        return await handler(request, cancellationToken);
    }
}

/// <summary>In-memory upstream TCP stand-in with scripted reads, echo mode and observable teardown.</summary>
internal sealed class ScriptedExitConnection : ITcpExitConnection
{
    private sealed record Item(byte[]? Data, Exception? Error, bool Eof);

    private readonly Channel<Item> _reads = Channel.CreateUnbounded<Item>();
    private readonly object _gate = new();
    private readonly MemoryStream _received = new();
    private readonly bool _echo;
    private byte[] _leftover = [];
    private int _leftoverOffset;
    private int _disposed;
    private int _readCalls;
    private long _bytesReadFromTarget;

    public ScriptedExitConnection(bool echo = false) => _echo = echo;

    public Exception? WriteFailure { get; set; }
    public Func<byte[], CancellationToken, ValueTask>? OnWrite { get; set; }
    public TaskCompletionSource ReadStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource ClientFin { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Disposed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Written { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;
    public bool ClientFinSeen => ClientFin.Task.IsCompleted;
    public int ReadCalls => Volatile.Read(ref _readCalls);
    public long BytesReadFromTarget => Interlocked.Read(ref _bytesReadFromTarget);
    public byte[] ReceivedBytes { get { lock (_gate) return _received.ToArray(); } }

    public void EnqueueData(byte[] data) => _reads.Writer.TryWrite(new Item(data, null, false));
    public void EnqueueError(Exception error) => _reads.Writer.TryWrite(new Item(null, error, false));
    public void CompleteTargetWrites() => _reads.Writer.TryWrite(new Item(null, null, true));

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref _readCalls);
        ReadStarted.TrySetResult();
        if (buffer.Length == 0) return 0;
        if (_leftoverOffset < _leftover.Length)
        {
            int n = Math.Min(buffer.Length, _leftover.Length - _leftoverOffset);
            _leftover.AsSpan(_leftoverOffset, n).CopyTo(buffer.Span);
            _leftoverOffset += n;
            Interlocked.Add(ref _bytesReadFromTarget, n);
            return n;
        }
        while (await _reads.Reader.WaitToReadAsync(cancellationToken))
        {
            if (!_reads.Reader.TryRead(out Item? item)) continue;
            if (item.Error is not null) throw item.Error;
            if (item.Eof) return 0;
            byte[] data = item.Data!;
            int n = Math.Min(buffer.Length, data.Length);
            data.AsSpan(0, n).CopyTo(buffer.Span);
            if (n < data.Length)
            {
                _leftover = data;
                _leftoverOffset = n;
            }
            Interlocked.Add(ref _bytesReadFromTarget, n);
            return n;
        }
        return 0;
    }

    public async ValueTask<int> WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (IsDisposed) throw new ObjectDisposedException(nameof(ScriptedExitConnection));
        if (WriteFailure is { } failure) throw failure;
        byte[] copy = buffer.ToArray();
        if (OnWrite is not null) await OnWrite(copy, cancellationToken);
        lock (_gate) _received.Write(copy, 0, copy.Length);
        Written.TrySetResult();
        if (_echo) _reads.Writer.TryWrite(new Item(copy, null, false));
        return copy.Length;
    }

    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ClientFin.TrySetResult();
        if (_echo) _reads.Writer.TryWrite(new Item(null, null, true));
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Disposed.TrySetResult();
            _reads.Writer.TryComplete(new ObjectDisposedException(nameof(ScriptedExitConnection)));
        }
        return ValueTask.CompletedTask;
    }
}

internal sealed class ThinServerSpec
{
    public bool EnableDatagrams { get; init; }
    public QuicFecOptions? Fec { get; init; }
    public QuicStreamUdpOptions UdpOptions { get; init; } = new();
    public int MaxConcurrentSessions { get; init; } = QuicStreamProtocol.DefaultMaxConcurrentSessions;
    public int MaxConcurrentFlowsPerConnection { get; init; } = QuicStreamProtocol.DefaultMaxConcurrentFlowsPerConnection;
    public int MaxConcurrentFlows { get; init; } = QuicStreamProtocol.DefaultMaxConcurrentFlows;
    public int MaxMalformedOpenHeaders { get; init; } = QuicStreamProtocol.DefaultMaxMalformedOpenHeaders;
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan AuthenticationTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan HeaderReadTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan CleanupTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    public TimeSpan ShutdownTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public int StreamReceiveWindowBytes { get; init; } = QuicStreamProtocol.DefaultStreamReceiveWindowBytes;
    public int StreamReceiveBufferBytes { get; init; } = QuicStreamProtocol.DefaultStreamReceiveBufferBytes;
    public int ConnectionFlowControlWindowBytes { get; init; } = QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes;
    public long ReceiveWindowBudgetBytes { get; init; } = QuicStreamProtocol.DefaultReceiveWindowBudgetBytes;
    public int StreamBufferSize { get; init; } = QuicStreamProtocol.DefaultStreamBufferSize;
    public MsQuicCongestionControlAlgorithm CongestionControlAlgorithm { get; init; } = MsQuicCongestionControlAlgorithm.Cubic;
}

internal sealed class ThinServerHarness : IAsyncDisposable
{
    public const string Hostname = "thin.test";
    public required SyntheticCertFixture Certificates { get; init; }
    public required InMemoryBearerTokenStore TokenStore { get; init; }
    public required BearerTokenService Tokens { get; init; }
    public required IssuedBearerToken Issued { get; init; }
    public required QuicStreamSessionServer Server { get; init; }
    public required TestAuthorizer Authorizer { get; init; }
    public required TestConnector Connector { get; init; }
    public required TestUdpAuthorizer UdpAuthorizer { get; init; }
    public required TestUdpExitConnector UdpConnector { get; init; }

    public string Token => Issued.RevealSecret();
    public IPEndPoint EndPoint => Server.LocalEndPoint;
    public int Port => Server.LocalEndPoint.Port;
    public Uri EndpointUri => new("https://127.0.0.1:" + Port + "/", UriKind.Absolute);

    public static async Task<ThinServerHarness> StartAsync(
        ThinServerSpec? spec = null,
        TestConnector? connector = null,
        TestAuthorizer? authorizer = null,
        TimeSpan? tokenLifetime = null,
        CancellationToken cancellationToken = default,
        TestUdpAuthorizer? udpAuthorizer = null,
        TestUdpExitConnector? udpConnector = null)
    {
        spec ??= new ThinServerSpec();
        SyntheticCertFixture certificates = SyntheticCertFixture.Create(Hostname);
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        IssuedBearerToken issued = await tokens.IssueAsync("thin-quic-integration", tokenLifetime, cancellationToken).ConfigureAwait(false);
        var effectiveAuthorizer = authorizer ?? new TestAuthorizer();
        var effectiveConnector = connector ?? new TestConnector();
        var effectiveUdpAuthorizer = udpAuthorizer ?? new TestUdpAuthorizer();
        var effectiveUdpConnector = udpConnector ?? new TestUdpExitConnector();
        try
        {
            MsQuicHostRuntime.EnsureSupported();
            var options = new QuicStreamServerOptions
            {
                ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
                ServerCertificate = certificates.Leaf,
                Authenticator = tokens,
                Authorizer = effectiveAuthorizer,
                Connector = effectiveConnector,
                EnableDatagrams = spec.EnableDatagrams || (spec.Fec?.Enabled ?? false),
                Fec = spec.Fec ?? new QuicFecOptions(),
                UdpOptions = spec.UdpOptions,
                UdpAuthorizer = effectiveUdpAuthorizer,
                UdpConnector = effectiveUdpConnector,
                StreamReceiveWindowBytes = spec.StreamReceiveWindowBytes,
                StreamReceiveBufferBytes = spec.StreamReceiveBufferBytes,
                ConnectionFlowControlWindowBytes = spec.ConnectionFlowControlWindowBytes,
                ReceiveWindowBudgetBytes = spec.ReceiveWindowBudgetBytes,
                CongestionControlAlgorithm = spec.CongestionControlAlgorithm,
                MaxConcurrentSessions = spec.MaxConcurrentSessions,
                MaxConcurrentFlowsPerConnection = spec.MaxConcurrentFlowsPerConnection,
                MaxConcurrentFlows = spec.MaxConcurrentFlows,
                MaxMalformedOpenHeaders = spec.MaxMalformedOpenHeaders,
                HandshakeTimeout = spec.HandshakeTimeout,
                AuthenticationTimeout = spec.AuthenticationTimeout,
                HeaderReadTimeout = spec.HeaderReadTimeout,
                ConnectTimeout = spec.ConnectTimeout,
                CleanupTimeout = spec.CleanupTimeout,
                IdleTimeout = spec.IdleTimeout,
                ShutdownTimeout = spec.ShutdownTimeout,
                StreamBufferSize = spec.StreamBufferSize,
            };
            QuicStreamSessionServer server = await QuicStreamSessionServer.StartAsync(options, cancellationToken).ConfigureAwait(false);
            return new ThinServerHarness
            {
                Certificates = certificates,
                TokenStore = store,
                Tokens = tokens,
                Issued = issued,
                Server = server,
                Authorizer = effectiveAuthorizer,
                Connector = effectiveConnector,
                UdpAuthorizer = effectiveUdpAuthorizer,
                UdpConnector = effectiveUdpConnector,
            };
        }
        catch
        {
            issued.Dispose();
            certificates.Dispose();
            throw;
        }
    }

    public QuicStreamClientOptions ClientOptions(
        int streamWindow = QuicStreamProtocol.DefaultStreamReceiveWindowBytes,
        int streamBuffer = QuicStreamProtocol.DefaultStreamReceiveBufferBytes,
        int connectionWindow = QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes,
        TimeSpan? handshakeTimeout = null,
        TimeSpan? authenticationTimeout = null,
        TimeSpan? idleTimeout = null,
        TimeSpan? shutdownTimeout = null,
        bool enableDatagrams = false,
        QuicStreamUdpOptions? udpOptions = null,
        QuicFecOptions? fec = null) => new()
    {
        TrustRoots = [Certificates.Root],
        StreamReceiveWindowBytes = streamWindow,
        StreamReceiveBufferBytes = streamBuffer,
        ConnectionFlowControlWindowBytes = connectionWindow,
        HandshakeTimeout = handshakeTimeout ?? TimeSpan.FromSeconds(10),
        AuthenticationTimeout = authenticationTimeout ?? TimeSpan.FromSeconds(10),
        IdleTimeout = idleTimeout ?? TimeSpan.FromSeconds(30),
        ShutdownTimeout = shutdownTimeout ?? TimeSpan.FromSeconds(5),
        EnableDatagrams = enableDatagrams || (fec?.Enabled ?? false),
        Fec = fec ?? new QuicFecOptions(),
        UdpOptions = udpOptions ?? new QuicStreamUdpOptions(),
    };

    public QuicStreamExitSession CreateSession(string token, string serverName = Hostname, QuicStreamClientOptions? options = null) =>
        new(ThinQuicTestData.NodeA, EndpointUri, serverName, Ts1Credential.FromToken(ThinQuicTestData.NodeA, token), options ?? ClientOptions());

    public async Task<RawThinClient> ConnectRawAsync(
        string serverName = Hostname,
        string alpn = QuicStreamProtocol.AlpnText,
        bool enableDatagrams = false,
        CancellationToken cancellationToken = default) =>
        await RawThinClient.ConnectAsync(EndPoint, serverName, Certificates.Root, alpn, cancellationToken, enableDatagrams).ConfigureAwait(false);

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Server.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            Issued.Dispose();
            Certificates.Dispose();
        }
    }
}

/// <summary>Raw native MsQuic client used to drive wire-level negative and ordering cases.</summary>
internal sealed class RawThinClient : IAsyncDisposable
{
    private RawThinClient(MsQuicConnection connection) => Connection = connection;

    public MsQuicConnection Connection { get; }

    public static async Task<RawThinClient> ConnectAsync(
        IPEndPoint endpoint,
        string serverName,
        X509Certificate2 root,
        string alpn = QuicStreamProtocol.AlpnText,
        CancellationToken cancellationToken = default,
        bool enableDatagrams = false,
        int idleSeconds = 30)
    {
        var validator = new MsQuicStrictCertificateValidator([root], serverName, TimeProvider.System);
        var options = new MsQuicClientConnectionOptions
        {
            RemoteEndPoint = endpoint,
            MaxInboundBidirectionalStreams = QuicStreamProtocol.ClientMaxInboundBidirectionalStreams,
            MaxInboundUnidirectionalStreams = QuicStreamProtocol.MaxInboundUnidirectionalStreams,
            EnableDatagrams = enableDatagrams,
            IdleTimeout = TimeSpan.FromSeconds(idleSeconds),
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            StreamReceiveWindowBytes = QuicStreamProtocol.DefaultStreamReceiveWindowBytes,
            StreamReceiveBufferBytes = QuicStreamProtocol.DefaultStreamReceiveBufferBytes,
            ConnectionFlowControlWindowBytes = QuicStreamProtocol.DefaultConnectionFlowControlWindowBytes,
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
            DefaultStreamErrorCode = QuicStreamProtocol.ClientAbortCode,
            DefaultCloseErrorCode = 0,
            ClientAuthenticationOptions = new SslClientAuthenticationOptions
            {
                TargetHost = serverName,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(alpn)],
                RemoteCertificateValidationCallback = validator.Callback,
            },
        };
        MsQuicConnection connection = await MsQuicConnection.ConnectAsync(options, cancellationToken).ConfigureAwait(false);
        return new RawThinClient(connection);
    }

    public string NegotiatedAlpn => Connection.NegotiatedApplicationProtocol.ToString();

    public ValueTask<MsQuicStream> OpenBidiAsync(CancellationToken cancellationToken = default) =>
        Connection.OpenOutboundStreamAsync(MsQuicStreamType.Bidirectional, cancellationToken);

    public ValueTask<MsQuicStream> OpenUniAsync(CancellationToken cancellationToken = default) =>
        Connection.OpenOutboundStreamAsync(MsQuicStreamType.Unidirectional, cancellationToken);

    public async Task<MsQuicStream> AdmitAsync(string token, CancellationToken cancellationToken = default)
    {
        MsQuicStream stream = await OpenBidiAsync(cancellationToken).ConfigureAwait(false);
        Assert.Equal(QuicStreamProtocol.AdmissionStreamId, stream.Id);
        await MsQuicHostProtocol.WriteAdmissionRequestAsync(stream, token, cancellationToken).ConfigureAwait(false);
        byte response = await MsQuicHostProtocol.ReadAdmissionResponseAsync(stream, cancellationToken).ConfigureAwait(false);
        Assert.Equal(MsQuicHostProtocol.Accepted, response);
        stream.CompleteWrites();
        return stream;
    }

    public async Task<MsQuicException> WaitClosedAsync(CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        return await Connection.Closed.WaitAsync(timeout.Token).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync() => Connection.DisposeAsync();
}

internal static class RawIo
{
    public static readonly byte[] OpenIpv4 = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Parse("203.0.113.10"), 443));

    public static async Task WriteAsync(MsQuicStream stream, ReadOnlyMemory<byte> data, bool completeWrites = false, CancellationToken cancellationToken = default)
    {
        if (data.Length > 0) await stream.WriteAsync(data, completeWrites: false, cancellationToken).ConfigureAwait(false);
        if (completeWrites) stream.CompleteWrites();
    }

    public static async Task<byte[]> ReadExactlyAsync(MsQuicStream stream, int count, CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException("The peer ended the stream before " + count + " bytes were received (got " + offset + ").");
            offset += read;
        }
        return buffer;
    }

    public static async Task<byte[]> ReadToEndAsync(MsQuicStream stream, CancellationToken cancellationToken = default)
    {
        using var received = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0) return received.ToArray();
            received.Write(buffer, 0, read);
        }
    }

    /// <summary>Reads until the peer reset the stream and asserts the application reset code.</summary>
    public static async Task<MsQuicException> ExpectResetCodeAsync(MsQuicStream stream, long expectedCode, CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[4096];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        while (true)
        {
            try
            {
                int read = await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
                if (read == 0) throw new Xunit.Sdk.XunitException("The peer finished the stream cleanly instead of resetting it with 0x" + expectedCode.ToString("X") + ".");
            }
            catch (MsQuicException exception)
            {
                Assert.Equal(expectedCode, exception.ApplicationErrorCode);
                return exception;
            }
        }
    }

    /// <summary>Writes until the peer stops reading and asserts the STOP_SENDING error code.</summary>
    public static async Task<MsQuicException> ExpectSendStoppedAsync(MsQuicStream stream, long expectedCode, CancellationToken cancellationToken = default)
    {
        byte[] payload = new byte[1024];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        while (true)
        {
            try
            {
                await stream.WriteAsync(payload, completeWrites: false, timeout.Token).ConfigureAwait(false);
            }
            catch (MsQuicException exception)
            {
                Assert.Equal(expectedCode, exception.ApplicationErrorCode);
                return exception;
            }
        }
    }
}
