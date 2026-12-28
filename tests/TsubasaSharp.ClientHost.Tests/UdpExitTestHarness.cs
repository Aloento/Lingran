using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.Exit;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost.Tests;

/// <summary>Test authorizer for both exit services. Denial remains the default; tests opt in explicitly.</summary>
internal sealed class RealExitTestAuthorizer : ITcpExitAuthorizer, IUdpExitAuthorizer
{
    private readonly object _sync = new();
    private readonly List<TcpExitRequest> _tcpRequests = new();
    private readonly List<UdpExitRequest> _udpRequests = new();
    private int _allowTcp;
    private int _allowUdp;
    private int _tcpCalls;
    private int _udpCalls;

    public bool AllowTcp
    {
        get => Volatile.Read(ref _allowTcp) != 0;
        set => Volatile.Write(ref _allowTcp, value ? 1 : 0);
    }

    public bool AllowUdp
    {
        get => Volatile.Read(ref _allowUdp) != 0;
        set => Volatile.Write(ref _allowUdp, value ? 1 : 0);
    }

    public int TcpCalls => Volatile.Read(ref _tcpCalls);
    public int UdpCalls => Volatile.Read(ref _udpCalls);

    public IReadOnlyList<TcpExitRequest> TcpRequests
    {
        get { lock (_sync) return _tcpRequests.ToArray(); }
    }

    public IReadOnlyList<UdpExitRequest> UdpRequests
    {
        get { lock (_sync) return _udpRequests.ToArray(); }
    }

    ValueTask<bool> ITcpExitAuthorizer.AuthorizeAsync(
        TcpExitAuthorizationContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
            _tcpRequests.Add(context.Request);
        Interlocked.Increment(ref _tcpCalls);
        return ValueTask.FromResult(AllowTcp);
    }

    ValueTask<bool> IUdpExitAuthorizer.AuthorizeAsync(
        UdpExitAuthorizationContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
            _udpRequests.Add(context.Request);
        Interlocked.Increment(ref _udpCalls);
        return ValueTask.FromResult(AllowUdp);
    }
}

/// <summary>Counts connector calls before delegating to the real loopback socket connector.</summary>
internal sealed class CountingUdpExitConnector : IUdpExitConnector
{
    private readonly SocketUdpExitConnector _inner = new();
    private readonly object _sync = new();
    private readonly List<UdpExitRequest> _requests = new();
    private int _calls;
    private int _openedConnections;
    private int _disposedConnections;

    public int Calls => Volatile.Read(ref _calls);
    public int OpenedConnections => Volatile.Read(ref _openedConnections);
    public int DisposedConnections => Volatile.Read(ref _disposedConnections);
    public int OpenConnections => OpenedConnections - DisposedConnections;

    public IReadOnlyList<UdpExitRequest> Requests
    {
        get { lock (_sync) return _requests.ToArray(); }
    }

    /// <summary>
    /// Optional test-only destination mapping. Policy protects loopback/private addresses as Direct,
    /// so real relay tests route documentation prefixes and use this seam to reach the loopback echo.
    /// The original request is still what is recorded and authorized/logged by the exit protocol.
    /// </summary>
    public Func<UdpExitRequest, UdpExitRequest>? MapRequest { get; set; }

    /// <summary>Optional test-only failure injection before any socket is created for the destination.</summary>
    public Func<UdpExitRequest, Exception?>? ConnectFailure { get; set; }

    public async ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _calls);
        lock (_sync)
            _requests.Add(request);
        Func<UdpExitRequest, Exception?>? failure = ConnectFailure;
        Exception? injected = failure?.Invoke(request);
        if (injected is not null)
            throw injected;
        Func<UdpExitRequest, UdpExitRequest>? map = MapRequest;
        IUdpExitConnection connection = await _inner.ConnectAsync(map is null ? request : map(request), cancellationToken)
            .ConfigureAwait(false);
        Interlocked.Increment(ref _openedConnections);
        return new CountingUdpExitConnection(connection, () => Interlocked.Increment(ref _disposedConnections));
    }
}

/// <summary>Tracks whether the real loopback UDP socket connection was disposed by its owner.</summary>
internal sealed class CountingUdpExitConnection : IUdpExitConnection
{
    private readonly IUdpExitConnection _inner;
    private readonly Action _onDisposed;
    private int _disposed;

    public CountingUdpExitConnection(IUdpExitConnection inner, Action onDisposed)
    {
        _inner = inner;
        _onDisposed = onDisposed;
    }

    public EndPoint LocalEndPoint => _inner.LocalEndPoint;

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        => _inner.SendAsync(datagram, cancellationToken);

    public ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _inner.ReceiveAsync(buffer, cancellationToken);

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return ValueTask.CompletedTask;
        _onDisposed();
        return _inner.DisposeAsync();
    }
}

/// <summary>Counts connector calls before delegating to the real loopback socket connector.</summary>
internal sealed class CountingTcpExitConnector : ITcpExitConnector
{
    private readonly SocketTcpExitConnector _inner = new();
    private readonly object _sync = new();
    private readonly List<TcpExitRequest> _requests = new();
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);

    public IReadOnlyList<TcpExitRequest> Requests
    {
        get { lock (_sync) return _requests.ToArray(); }
    }

    /// <summary>Optional test-only destination mapping; the original request is still the recorded request.</summary>
    public Func<TcpExitRequest, TcpExitRequest>? MapRequest { get; set; }

    public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _calls);
        lock (_sync)
            _requests.Add(request);
        Func<TcpExitRequest, TcpExitRequest>? map = MapRequest;
        return _inner.ConnectAsync(map is null ? request : map(request), cancellationToken);
    }
}

/// <summary>
/// Test-only in-process carrier seam for a real ClientHost session paired with real TCP and UDP exit services.
/// It deliberately has no TLS or HTTP/3 production transport; it only supplies two in-memory TS1 carrier connections.
/// </summary>
internal sealed class RealExitTestCarrierFactory : ITs1CarrierFactory, IAsyncDisposable
{
    private readonly object _sync = new();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly List<Ts1Session> _sessions = new();
    private readonly List<IAsyncDisposable> _services = new();
    private readonly List<Task> _observedTasks = new();
    private readonly List<TestOnlyCarrierConnection> _clientConnections = new();
    private readonly ConcurrentQueue<Exception> _errors = new();
    private TestOnlyCarrierConnection? _lastClientConnection;
    private Ts1Session? _lastServerSession;
    private TcpExitService? _lastTcpService;
    private UdpExitService? _lastUdpService;
    private int _connectCalls;
    private int _healthCalls;
    private int _disposed;
    private int _healthy = 1;

    public RealExitTestCarrierFactory(
        TcpExitServiceOptions? tcpOptions = null,
        UdpExitServiceOptions? udpOptions = null,
        Ts1SessionOptions? serverOptions = null)
    {
        TcpOptions = tcpOptions ?? new TcpExitServiceOptions
        {
            CleanupTimeout = TimeSpan.FromSeconds(2),
            PollInterval = TimeSpan.FromMilliseconds(2),
        };
        UdpOptions = udpOptions ?? new UdpExitServiceOptions
        {
            OpenTimeout = TimeSpan.FromSeconds(5),
            AuthorizationTimeout = TimeSpan.FromSeconds(2),
            ConnectTimeout = TimeSpan.FromSeconds(3),
            IdleTimeout = TimeSpan.FromSeconds(30),
            MaxFlowLifetime = TimeSpan.FromSeconds(30),
            CleanupTimeout = TimeSpan.FromSeconds(2),
            PollInterval = TimeSpan.FromMilliseconds(2),
        };
        ServerOptions = serverOptions ?? new Ts1SessionOptions
        {
            PingIdleMs = 600_000,
            PingTimeoutMs = 600_000,
        };
    }

    public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;
    public Ts1SessionOptions ServerOptions { get; }
    public TcpExitServiceOptions TcpOptions { get; }
    public UdpExitServiceOptions UdpOptions { get; }
    public RealExitTestAuthorizer Authorizer { get; } = new();
    public CountingUdpExitConnector UdpConnector { get; } = new();
    public CountingTcpExitConnector TcpConnector { get; } = new();
    public Action<TestOnlyCarrierConnection>? ConfigureClientConnection { get; set; }
    public bool Healthy
    {
        get => Volatile.Read(ref _healthy) != 0;
        set => Volatile.Write(ref _healthy, value ? 1 : 0);
    }
    public int ConnectCalls => Volatile.Read(ref _connectCalls);
    public int HealthCalls => Volatile.Read(ref _healthCalls);
    public IReadOnlyList<Exception> ServerErrors => _errors.ToArray();

    public TestOnlyCarrierConnection? LastClientConnection
    {
        get { lock (_sync) return _lastClientConnection; }
    }

    public Ts1Session? LastServerSession
    {
        get { lock (_sync) return _lastServerSession; }
    }

    public TcpExitService? LastTcpService
    {
        get { lock (_sync) return _lastTcpService; }
    }

    public UdpExitService? LastUdpService
    {
        get { lock (_sync) return _lastUdpService; }
    }

    public IReadOnlyList<TestOnlyCarrierConnection> ClientConnections
    {
        get { lock (_sync) return _clientConnections.ToArray(); }
    }

    public ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _healthCalls);
        return ValueTask.FromResult(Healthy);
    }

    public ValueTask<ITs1CarrierConnection> ConnectAsync(
        Ts1CarrierConnectContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        Interlocked.Increment(ref _connectCalls);

        var client = new TestOnlyCarrierConnection(Kind);
        var server = new TestOnlyCarrierConnection(Kind);
        client.Peer = server;
        server.Peer = client;
        ConfigureClientConnection?.Invoke(client);
        Ts1Session serverSession = Ts1ServerSession.Create(server, ServerOptions, null, tickIntervalMs: 10);
        var tcpService = new TcpExitService(serverSession, Authorizer, TcpConnector, TcpOptions);
        // Construct both services before running either so their kind claims exist before the first accept poll.
        var udpService = new UdpExitService(serverSession, Authorizer, UdpConnector, UdpOptions);
        Task tcpRun = tcpService.RunAsync(_lifetime.Token);
        Task udpRun = udpService.RunAsync(_lifetime.Token);

        lock (_sync)
        {
            _clientConnections.Add(client);
            _lastClientConnection = client;
            _lastServerSession = serverSession;
            _lastTcpService = tcpService;
            _lastUdpService = udpService;
            _sessions.Add(serverSession);
            _services.Add(tcpService);
            _services.Add(udpService);
            _observedTasks.Add(ObserveAsync(tcpRun));
            _observedTasks.Add(ObserveAsync(udpRun));
        }
        return ValueTask.FromResult<ITs1CarrierConnection>(client);
    }

    private async Task ObserveAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            _errors.Enqueue(ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _lifetime.Cancel();

        List<IAsyncDisposable> services;
        List<Ts1Session> sessions;
        List<Task> observed;
        lock (_sync)
        {
            services = _services.ToList();
            sessions = _sessions.ToList();
            observed = _observedTasks.ToList();
        }

        try
        {
            foreach (IAsyncDisposable service in services)
                await service.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(8)).ConfigureAwait(false);
            foreach (Ts1Session session in sessions)
                await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            await Task.WhenAll(observed).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        finally
        {
            _lifetime.Dispose();
        }
    }
}

internal sealed class RealExitHostBuild : IAsyncDisposable
{
    public required ClientHost Host { get; init; }
    public required RealExitTestCarrierFactory Factory { get; init; }
    public required TestOnlyAuthenticationGate Gate { get; init; }
    public required TestOnlySecretResolver Resolver { get; init; }
    public required ClientHostSecrets Secrets { get; init; }
    public required ClientHostPlan Plan { get; init; }
    public required int Port { get; init; }

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync();
        await Factory.DisposeAsync();
    }
}

/// <summary>Builds a real ClientHost over the shared-session in-process exit carrier seam.</summary>
internal static class RealExitTestHost
{
    public static Task<RealExitHostBuild> CreateAsync(
        TestPolicyKind policyKind = TestPolicyKind.RouteAll,
        ClientHostOptions? options = null,
        RealExitTestCarrierFactory? factory = null)
        => CreateCoreAsync(CompileRealExitPolicy(policyKind), options, factory);

    public static Task<RealExitHostBuild> CreateWithPolicyAsync(
        CompiledPolicySnapshot policy,
        ClientHostOptions? options = null,
        RealExitTestCarrierFactory? factory = null)
        => CreateCoreAsync(policy, options, factory);

    private static async Task<RealExitHostBuild> CreateCoreAsync(
        CompiledPolicySnapshot policy,
        ClientHostOptions? options,
        RealExitTestCarrierFactory? factory)
    {
        ArgumentNullException.ThrowIfNull(policy);
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostPlan plan = ClientHostTestData.LoadPlan(port);
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();
        factory ??= new RealExitTestCarrierFactory();
        var gate = new TestOnlyAuthenticationGate();
        ClientHost host = ClientHost.Create(
            plan,
            policy,
            [new ClientHostExit(ClientHostTestData.NodeId, [factory], gate)],
            secrets,
            options ?? ClientHostTestData.CreateOptions());
        return new RealExitHostBuild
        {
            Host = host,
            Factory = factory,
            Gate = gate,
            Resolver = resolver,
            Secrets = secrets,
            Plan = plan,
            Port = port,
        };
    }

    /// <summary>
    /// The policy evaluator classifies loopback destinations as platform protected and always
    /// sends them Direct. These relay tests therefore route documentation-only TEST-NET addresses
    /// explicitly and use the test connectors' MapRequest seam to reach real loopback echo sockets.
    /// Every other destination is blocked; this is not a production routing policy.
    /// </summary>
    private static CompiledPolicySnapshot CompileRealExitPolicy(TestPolicyKind kind)
    {
        if (kind != TestPolicyKind.RouteAll)
            return ClientHostTestData.CompilePolicy(kind);
        PolicyActionDefinition route = PolicyActionDefinition.Route("route-primary");
        var document = new PolicyDocument
        {
            Id = "clienthost-real-exit-testnet-policy",
            Rules =
            [
                new PolicyRuleDefinition(
                    PolicyMatcher.DestinationPrefix("198.51.100.0/24"), route, "route-ipv4-testnet"),
                new PolicyRuleDefinition(
                    PolicyMatcher.DestinationPrefix("2001:db8::/32"), route, "route-ipv6-documentation"),
                new PolicyRuleDefinition(
                    PolicyMatcher.MatchAll(), PolicyActionDefinition.Block(), "block-unlisted"),
            ],
            ExitPools =
            [
                new ExitPoolDefinition(ClientHostTestData.PoolId,
                    [new ExitCandidateDefinition(ClientHostTestData.NodeId)]),
            ],
            RoutePolicies =
            [
                new RoutePolicyDefinition("route-primary", ClientHostTestData.PoolId, ExitSelector.Auto()),
            ],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded,
            "Real-exit policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }
}

internal sealed record Socks5UdpReply(IPAddress Address, int Port, byte[] Payload);
internal sealed record Socks5UdpDomainReply(string Host, int Port, byte[] Payload);

/// <summary>Test-only SOCKS5 UDP ASSOCIATE client using a real loopback control TCP connection and UDP socket.</summary>
internal sealed class Socks5UdpTestAssociation : IDisposable
{
    private readonly TcpClient _control;
    private readonly Socket _datagram;

    private Socks5UdpTestAssociation(TcpClient control, Socket datagram, IPEndPoint relay)
    {
        _control = control;
        _datagram = datagram;
        Relay = relay;
    }

    public IPEndPoint Relay { get; }

    public static async Task<Socks5UdpTestAssociation> CreateAsync(int proxyPort, CancellationToken cancellationToken = default)
    {
        TcpClient? control = null;
        Socket? datagram = null;
        try
        {
            control = await ClientHostWireClient.ConnectSocks5Async(proxyPort, cancellationToken);
            NetworkStream stream = control.GetStream();
            await stream.WriteAsync(
                ClientHostWireClient.BuildSocks5Request(3, IPAddress.Any, null, 0), cancellationToken);
            IPEndPoint relay = await ReadBoundEndpointAsync(stream, cancellationToken);
            if (relay.Address.Equals(IPAddress.Any) || relay.Address.Equals(IPAddress.IPv6Any) || relay.Port == 0)
                throw new InvalidDataException("The SOCKS5 UDP ASSOCIATE reply did not contain a bound endpoint.");
            datagram = new Socket(relay.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            datagram.Bind(new IPEndPoint(relay.Address, 0));
            datagram.Connect(relay);
            return new Socks5UdpTestAssociation(control, datagram, relay);
        }
        catch
        {
            datagram?.Dispose();
            control?.Dispose();
            throw;
        }
    }

    private static async Task<IPEndPoint> ReadBoundEndpointAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        byte[] head = new byte[4];
        await ClientHostWireClient.ReadExactlyAsync(stream, head, cancellationToken);
        if (head[0] != 5)
            throw new InvalidDataException($"Unexpected SOCKS5 reply version: {head[0]}.");
        if (head[1] != 0)
            throw new InvalidDataException($"SOCKS5 UDP ASSOCIATE was refused with reply {head[1]}.");
        int trailerLength = head[3] switch
        {
            1 => 6,
            4 => 18,
            _ => throw new InvalidDataException($"Unexpected SOCKS5 bound address type: {head[3]}."),
        };
        byte[] trailer = new byte[trailerLength];
        await ClientHostWireClient.ReadExactlyAsync(stream, trailer, cancellationToken);
        byte[] addressBytes = trailer[..(trailerLength - 2)];
        IPAddress address = new(addressBytes);
        int port = (trailer[^2] << 8) | trailer[^1];
        return new IPEndPoint(address, port);
    }

    public static byte[] BuildDatagram(IPAddress destination, int port, ReadOnlySpan<byte> payload)
    {
        if (destination.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("The numeric test destination must be IPv4 or IPv6.", nameof(destination));
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port));
        byte[] header = new byte[4 + (destination.AddressFamily == AddressFamily.InterNetwork ? 4 : 16) + 2];
        header[3] = destination.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
        destination.GetAddressBytes().CopyTo(header, 4);
        header[^2] = (byte)(port >> 8);
        header[^1] = (byte)port;
        byte[] datagram = new byte[header.Length + payload.Length];
        header.CopyTo(datagram, 0);
        payload.CopyTo(datagram.AsSpan(header.Length));
        return datagram;
    }

    public async ValueTask SendAsync(
        IPAddress destination, int port, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        byte[] datagram = BuildDatagram(destination, port, payload.Span);
        await _datagram.SendAsync(datagram, SocketFlags.None, cancellationToken);
    }

    public static byte[] BuildDomainDatagram(string destination, int port, ReadOnlySpan<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port));
        int hostLength = Encoding.UTF8.GetByteCount(destination);
        if (hostLength is 0 or > 255)
            throw new ArgumentException("The SOCKS5 domain must be 1-255 UTF-8 bytes.", nameof(destination));
        byte[] header = new byte[7 + hostLength];
        header[3] = 3;
        header[4] = (byte)hostLength;
        Encoding.UTF8.GetBytes(destination, header.AsSpan(5));
        header[^2] = (byte)(port >> 8);
        header[^1] = (byte)port;
        byte[] datagram = new byte[header.Length + payload.Length];
        header.CopyTo(datagram, 0);
        payload.CopyTo(datagram.AsSpan(header.Length));
        return datagram;
    }

    public async ValueTask SendDomainAsync(
        string destination, int port, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        byte[] datagram = BuildDomainDatagram(destination, port, payload.Span);
        await _datagram.SendAsync(datagram, SocketFlags.None, cancellationToken);
    }

    public async ValueTask<Socks5UdpReply> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[65536];
        int received = await _datagram.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);
        return ParseReply(buffer.AsSpan(0, received));
    }

    public async Task<Socks5UdpReply?> TryReceiveAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            return await ReceiveAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    public async ValueTask<Socks5UdpDomainReply> ReceiveDomainReplyAsync(CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[65536];
        int received = await _datagram.ReceiveAsync(buffer, SocketFlags.None, cancellationToken);
        return ParseDomainReply(buffer.AsSpan(0, received));
    }

    public async Task<Socks5UdpDomainReply?> TryReceiveDomainReplyAsync(
        TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            return await ReceiveDomainReplyAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    private static Socks5UdpReply ParseReply(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0)
            throw new InvalidDataException("The SOCKS5 UDP reply header was malformed.");
        int offset;
        IPAddress address;
        switch (datagram[3])
        {
            case 1:
                if (datagram.Length < 10)
                    throw new InvalidDataException("The SOCKS5 UDP IPv4 reply was truncated.");
                address = new IPAddress(datagram.Slice(4, 4));
                offset = 8;
                break;
            case 4:
                if (datagram.Length < 22)
                    throw new InvalidDataException("The SOCKS5 UDP IPv6 reply was truncated.");
                address = new IPAddress(datagram.Slice(4, 16));
                offset = 20;
                break;
            default:
                throw new InvalidDataException($"Unexpected SOCKS5 UDP reply address type: {datagram[3]}.");
        }
        int port = (datagram[offset] << 8) | datagram[offset + 1];
        return new Socks5UdpReply(address, port, datagram[(offset + 2)..].ToArray());
    }

    private static Socks5UdpDomainReply ParseDomainReply(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 7 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 || datagram[3] != 3)
            throw new InvalidDataException("The SOCKS5 UDP domain reply header was malformed.");
        int hostLength = datagram[4];
        if (hostLength == 0 || datagram.Length < 7 + hostLength)
            throw new InvalidDataException("The SOCKS5 UDP domain reply was truncated.");
        int offset = 5 + hostLength;
        string host = Encoding.UTF8.GetString(datagram.Slice(5, hostLength));
        int port = (datagram[offset] << 8) | datagram[offset + 1];
        return new Socks5UdpDomainReply(host, port, datagram[(offset + 2)..].ToArray());
    }

    public void Dispose()
    {
        _control.Dispose();
        _datagram.Dispose();
    }
}

/// <summary>Test-only loopback IPv4 UDP echo server; it is never part of any production path.</summary>
internal sealed class ExitLoopbackUdpEchoServer : IAsyncDisposable
{
    private readonly Socket _socket;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _echoTask;
    private int _disposed;

    private ExitLoopbackUdpEchoServer(Socket socket)
    {
        _socket = socket;
        EndPoint = (IPEndPoint)socket.LocalEndPoint!;
        _echoTask = Task.Run(EchoLoopAsync);
    }

    public IPEndPoint EndPoint { get; }

    public static ExitLoopbackUdpEchoServer Start(IPAddress loopback)
    {
        var socket = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (loopback.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            socket.Bind(new IPEndPoint(loopback, 0));
            return new ExitLoopbackUdpEchoServer(socket);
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
        IPAddress any = _socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
        try
        {
            while (true)
            {
                SocketReceiveFromResult received = await _socket.ReceiveFromAsync(
                    buffer, SocketFlags.None, new IPEndPoint(any, 0), _lifetime.Token).ConfigureAwait(false);
                await _socket.SendToAsync(
                    buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None,
                    received.RemoteEndPoint, _lifetime.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (SocketException) when (_lifetime.IsCancellationRequested)
        {
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _lifetime.Cancel();
        _socket.Dispose();
        try
        {
            await _echoTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            _lifetime.Dispose();
        }
    }
}

/// <summary>Test-only loopback IPv4 TCP echo server used to exercise a concurrent reliable-bytes flow.</summary>
internal sealed class ExitLoopbackTcpEchoServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly Task _acceptTask;
    private int _disposed;

    private ExitLoopbackTcpEchoServer(TcpListener listener)
    {
        _listener = listener;
        EndPoint = (IPEndPoint)listener.LocalEndpoint;
        _acceptTask = Task.Run(AcceptLoopAsync);
    }

    public IPEndPoint EndPoint { get; }

    public static ExitLoopbackTcpEchoServer Start()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return new ExitLoopbackTcpEchoServer(listener);
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (true)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(_lifetime.Token);
                _ = EchoAsync(client);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (SocketException) when (_lifetime.IsCancellationRequested)
        {
        }
    }

    private async Task EchoAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[4096];
                while (true)
                {
                    int read = await stream.ReadAsync(buffer, _lifetime.Token);
                    if (read == 0)
                        return;
                    await stream.WriteAsync(buffer.AsMemory(0, read), _lifetime.Token);
                }
            }
            catch (OperationCanceledException)
            {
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
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        _lifetime.Cancel();
        _listener.Stop();
        try
        {
            await _acceptTask.WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception)
        {
        }
        finally
        {
            _lifetime.Dispose();
        }
    }
}
