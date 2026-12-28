using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Exit.Hosting;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ServerHost.Tests;

/// <summary>
/// Composition evidence: one authenticated synthetic TS1 session serves TCP reliable-bytes and UDP
/// unreliable-messages exit flows together. Sockets are loopback-only; no production authorizer is relaxed.
/// </summary>
public sealed class TcpUdpExitHttpLaneSessionHandlerTests
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(30);
    private static readonly Ts1SessionOptions SessionOptions = new()
    {
        PingIdleMs = 600_000,
        PingTimeoutMs = 600_000,
        AcceptTimeoutMs = 30_000,
    };

    private static TcpExitServiceOptions FastTcpOptions() => new()
    {
        CleanupTimeout = TimeSpan.FromSeconds(2),
        PollInterval = TimeSpan.FromMilliseconds(2),
    };

    private static UdpExitServiceOptions FastUdpOptions() => new()
    {
        CleanupTimeout = TimeSpan.FromSeconds(2),
        PollInterval = TimeSpan.FromMilliseconds(2),
    };

    private static TcpUdpExitHttpLaneSessionHandler CreateComposite(
        ITcpExitAuthorizer tcpAuthorizer,
        ITcpExitConnector tcpConnector,
        IUdpExitAuthorizer udpAuthorizer,
        IUdpExitConnector udpConnector,
        TcpExitServiceOptions? tcpOptions = null,
        UdpExitServiceOptions? udpOptions = null)
        => new(
            tcpAuthorizer,
            tcpConnector,
            udpAuthorizer,
            udpConnector,
            tcpOptions ?? FastTcpOptions(),
            udpOptions ?? FastUdpOptions());

    private static bool IsKindClaimed(Ts1Session session, FlowKind kind)
    {
        Type registry = typeof(TcpExitService).Assembly.GetType(
            "TsubasaSharp.V1.Exit.ExitFlowKindRegistry", throwOnError: true)!;
        MethodInfo claimed = registry.GetMethod(
            "IsClaimed", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)!;
        return (bool)claimed.Invoke(null, [session, kind])!;
    }

    private static void AssertNoKindClaims(Ts1Session session)
    {
        Assert.False(IsKindClaimed(session, FlowKind.ReliableBytes));
        Assert.False(IsKindClaimed(session, FlowKind.UnreliableMessages));
    }

    private static async Task WriteAllAsync(Ts1Flow flow, byte[] data, CancellationToken ct)
    {
        int written = 0;
        while (written < data.Length)
        {
            int count = await flow.WriteAsync(data.AsMemory(written), ct);
            if (count == 0)
            {
                await Task.Delay(5, ct);
                continue;
            }
            Assert.InRange(count, 1, data.Length - written);
            written += count;
        }
    }

    private static async Task<byte[]> ReadExactAsync(Ts1Flow flow, int count, CancellationToken ct)
    {
        byte[] data = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await flow.ReadAsync(data.AsMemory(read), ct);
            if (n == 0)
            {
                await Task.Delay(5, ct);
                continue;
            }
            Assert.InRange(n, 1, count - read);
            read += n;
        }
        return data;
    }

    private static async Task SendUnreliableAsync(Ts1Flow flow, byte[] message, CancellationToken ct)
    {
        Assert.True(await flow.TrySendMessageAsync(message, ct), "The test peer could not queue an unreliable TS1 message.");
    }

    private static async Task<UdpExitServerMessage> ReceiveUdpMessageAsync(Ts1Flow flow, CancellationToken ct)
    {
        while (true)
        {
            byte[]? raw = await flow.ReceiveMessageAsync(ct);
            if (raw is not null)
            {
                Assert.True(UdpExitProtocol.TryDecodeServerMessage(raw, out UdpExitServerMessage? message, out UdpExitProtocolError error),
                    $"The server sent an invalid UDP exit message: {error}.");
                Assert.NotNull(message);
                return message!;
            }
            if (flow.IsClosed)
                throw new IOException("The TS1 flow closed before the expected unreliable message arrived.");
            await Task.Delay(5, ct);
        }
    }

    private static async Task WaitForClosedAsync(Ts1Flow flow, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        await flow.WaitUntilClosedAsync(timeout.Token);
        Assert.True(flow.IsClosed);
    }

    private static async Task CancelAndAwaitAsync(Task run, CancellationTokenSource cancellation, CancellationToken ct)
    {
        cancellation.Cancel();
        try
        {
            await run.WaitAsync(TimeSpan.FromSeconds(10), ct);
        }
        catch (OperationCanceledException) when (run.IsCompleted)
        {
        }
    }

    [Fact]
    public async Task Composite_serves_simultaneous_pending_tcp_and_udp_flows_with_real_loopback_echo()
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        CancellationToken ct = timeout.Token;
        await using var pair = ExitTestPair.Create(SessionOptions);
        await using var tcpEcho = LoopbackTcpEchoServer.Start();
        await using var udpEcho = LoopbackUdpEchoServer.Start(IPAddress.Loopback);

        var tcpAuthorizer = new DelegateTcpExitAuthorizer(c =>
            c.Request.DestinationAddress.Equals(IPAddress.Loopback) && c.Request.DestinationPort == tcpEcho.Port);
        var udpAuthorizer = new DelegateUdpExitAuthorizer(c =>
            c.Request.DestinationAddress.Equals(IPAddress.Loopback) && c.Request.DestinationPort == udpEcho.EndPoint.Port);
        var tcpConnector = new CountingTcpConnector(new SocketTcpExitConnector());
        var udpConnector = new CountingUdpConnector(new SocketUdpExitConnector());
        var handler = CreateComposite(tcpAuthorizer, tcpConnector, udpAuthorizer, udpConnector);

        // Both exit kinds are claimed by the constructed composite. Open both flows before RunAsync
        // starts accepting so neither service can race ahead and the pre-existing claims must keep them apart.
        Ts1Flow tcpFlow = await pair.ClientSession.OpenReliableBytesAsync(cancellationToken: ct);
        Ts1Flow udpFlow = await pair.ClientSession.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000),
            cancellationToken: ct);

        using var runCancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task run = handler.RunAsync(pair.ServerSession, runCancellation.Token).AsTask();
        await Task.WhenAll(tcpFlow.WaitUntilEstablishedAsync(ct), udpFlow.WaitUntilEstablishedAsync(ct));

        await WriteAllAsync(tcpFlow, TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, tcpEcho.Port)), ct);
        Assert.Equal(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), await ReadExactAsync(tcpFlow, 2, ct));
        await SendUnreliableAsync(udpFlow, UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Loopback, udpEcho.EndPoint.Port)), ct);
        var udpOpen = Assert.IsType<UdpExitServerMessage.StatusMessage>(await ReceiveUdpMessageAsync(udpFlow, ct));
        Assert.Equal(UdpExitStatus.Success, udpOpen.Status);

        byte[] tcpPayload = Encoding.ASCII.GetBytes("composite-tcp-loopback-echo");
        byte[] udpPayload = Encoding.ASCII.GetBytes("composite-udp-loopback-echo");
        await WriteAllAsync(tcpFlow, tcpPayload, ct);
        await SendUnreliableAsync(udpFlow, UdpExitProtocol.EncodeData(udpPayload), ct);
        Assert.Equal(tcpPayload, await ReadExactAsync(tcpFlow, tcpPayload.Length, ct));
        var udpData = Assert.IsType<UdpExitServerMessage.Data>(await ReceiveUdpMessageAsync(udpFlow, ct));
        Assert.Equal(udpPayload, udpData.Payload.ToArray());
        Assert.Equal(1, tcpConnector.Calls);
        Assert.Equal(1, udpConnector.Calls);
        Assert.Equal(1, tcpAuthorizer.Calls);
        Assert.Equal(1, udpAuthorizer.Calls);

        await SendUnreliableAsync(udpFlow, UdpExitProtocol.EncodeClose(), ct);
        await udpFlow.FinishAsync(ct);
        await WaitForClosedAsync(udpFlow, ct);
        await tcpFlow.FinishAsync(ct);
        await WaitForClosedAsync(tcpFlow, ct);

        await CancelAndAwaitAsync(run, runCancellation, ct);
        AssertNoKindClaims(pair.ServerSession);
    }

    [Fact]
    public async Task Udp_policy_denies_tcp_allowlisted_destination_without_calling_its_connector()
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        CancellationToken ct = timeout.Token;
        await using var pair = ExitTestPair.Create(SessionOptions);
        await using var udpEcho = LoopbackUdpEchoServer.Start(IPAddress.Loopback);

        // The TCP rule allows this exact destination, while the separate UDP rule names another port.
        var tcpAuthorizer = new HttpLaneTcpExitAllowlistAuthorizer(
        [
            new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [udpEcho.EndPoint.Port] },
        ]);
        int udpDeniedPort = udpEcho.EndPoint.Port == 65535 ? 65534 : udpEcho.EndPoint.Port + 1;
        var udpAuthorizer = new HttpLaneUdpExitAllowlistAuthorizer(
        [
            new HttpLaneAllowRuleConfig { Cidr = "127.0.0.1/32", Ports = [udpDeniedPort] },
        ]);
        var tcpConnector = new CountingTcpConnector(new SocketTcpExitConnector());
        var udpConnector = new CountingUdpConnector(new SocketUdpExitConnector());
        var handler = CreateComposite(tcpAuthorizer, tcpConnector, udpAuthorizer, udpConnector);
        using var runCancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task run = handler.RunAsync(pair.ServerSession, runCancellation.Token).AsTask();

        Ts1Flow udpFlow = await pair.ClientSession.OpenUnreliableMessagesAsync(
            receiveParameters: new FlowReceiveParameters(0, 0, 0, 0, 65536, 60_000),
            cancellationToken: ct);
        await udpFlow.WaitUntilEstablishedAsync(ct);
        await SendUnreliableAsync(udpFlow, UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Loopback, udpEcho.EndPoint.Port)), ct);
        var denied = Assert.IsType<UdpExitServerMessage.StatusMessage>(await ReceiveUdpMessageAsync(udpFlow, ct));
        Assert.Equal(UdpExitStatus.Denied, denied.Status);
        Assert.Equal(0, udpConnector.Calls);
        Assert.Equal(0, tcpConnector.Calls);

        await CancelAndAwaitAsync(run, runCancellation, ct);
        AssertNoKindClaims(pair.ServerSession);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Failed_composition_disposes_already_constructed_service_and_releases_claims(bool invalidateTcpOptions)
    {
        using var timeout = new CancellationTokenSource(TestTimeout);
        CancellationToken ct = timeout.Token;
        await using var pair = ExitTestPair.Create(SessionOptions);
        var tcpOptions = invalidateTcpOptions ? new TcpExitServiceOptions { PollInterval = TimeSpan.Zero } : FastTcpOptions();
        var udpOptions = invalidateTcpOptions ? FastUdpOptions() : new UdpExitServiceOptions { PollInterval = TimeSpan.Zero };
        var handler = CreateComposite(
            new DelegateTcpExitAuthorizer(static _ => false),
            new CountingTcpConnector(new SocketTcpExitConnector()),
            new DelegateUdpExitAuthorizer(static _ => false),
            new CountingUdpConnector(new SocketUdpExitConnector()),
            tcpOptions,
            udpOptions);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => handler.RunAsync(pair.ServerSession, ct).AsTask());
        AssertNoKindClaims(pair.ServerSession);

        // A new composite can claim both kinds and start after the failed construction.
        var retry = CreateComposite(
            new DelegateTcpExitAuthorizer(static _ => false),
            new CountingTcpConnector(new SocketTcpExitConnector()),
            new DelegateUdpExitAuthorizer(static _ => false),
            new CountingUdpConnector(new SocketUdpExitConnector()));
        using var retryCancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task retryRun = retry.RunAsync(pair.ServerSession, retryCancellation.Token).AsTask();
        await Task.Delay(50, ct);
        await CancelAndAwaitAsync(retryRun, retryCancellation, ct);
        AssertNoKindClaims(pair.ServerSession);
    }

    private sealed class DelegateTcpExitAuthorizer(Func<TcpExitAuthorizationContext, bool> allow) : ITcpExitAuthorizer
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public ValueTask<bool> AuthorizeAsync(TcpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(allow(context));
        }
    }

    private sealed class DelegateUdpExitAuthorizer(Func<UdpExitAuthorizationContext, bool> allow) : IUdpExitAuthorizer
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(allow(context));
        }
    }

    private sealed class CountingTcpConnector(ITcpExitConnector inner) : ITcpExitConnector
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public ValueTask<ITcpExitConnection> ConnectAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            return inner.ConnectAsync(request, cancellationToken);
        }
    }

    private sealed class CountingUdpConnector(IUdpExitConnector inner) : IUdpExitConnector
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            return inner.ConnectAsync(request, cancellationToken);
        }
    }

    private sealed class LoopbackTcpEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _lifetime = new();
        private readonly Task _acceptLoop;
        private int _disposed;

        private LoopbackTcpEchoServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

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
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (SocketException) when (_lifetime.IsCancellationRequested)
                {
                    return;
                }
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
                        if (read == 0)
                            return;
                        await stream.WriteAsync(buffer.AsMemory(0, read), _lifetime.Token);
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
                catch (IOException)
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
                await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch (OperationCanceledException)
            {
            }
            catch (SocketException)
            {
            }
            finally
            {
                _lifetime.Dispose();
            }
        }
    }

    private sealed class LoopbackUdpEchoServer : IAsyncDisposable
    {
        private readonly Socket _socket;
        private readonly CancellationTokenSource _lifetime = new();
        private readonly Task _echoTask;
        private int _disposed;

        private LoopbackUdpEchoServer(Socket socket)
        {
            _socket = socket;
            EndPoint = (IPEndPoint)socket.LocalEndPoint!;
            _echoTask = Task.Run(EchoLoopAsync);
        }

        public IPEndPoint EndPoint { get; }

        public static LoopbackUdpEchoServer Start(IPAddress loopback)
        {
            var socket = new Socket(loopback.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                socket.Bind(new IPEndPoint(loopback, 0));
                return new LoopbackUdpEchoServer(socket);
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
                    var received = await _socket.ReceiveFromAsync(
                        buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), _lifetime.Token).ConfigureAwait(false);
                    await _socket.SendToAsync(
                        buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None, received.RemoteEndPoint, _lifetime.Token).ConfigureAwait(false);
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

    private sealed class TestCarrierConnection : ITs1CarrierConnection
    {
        private readonly object _deliveryGate = new();
        private ITs1CarrierObserver? _observer;
        private int _closed;

        public TestCarrierConnection? Peer { get; set; }
        public Ts1CarrierKind Kind => Ts1CarrierKind.T1TlsHttp2;
        public int Mps => 256;
        public Ts1CarrierSecurityEvidence Security => Ts1CarrierSecurityEvidence.Tls13Authenticated;

        public void Attach(ITs1CarrierObserver observer)
        {
            ArgumentNullException.ThrowIfNull(observer);
            if (Interlocked.CompareExchange(ref _observer, observer, null) is not null)
                throw new InvalidOperationException("A carrier connection accepts exactly one observer.");
        }

        public int GetTxAllowanceBytes() => int.MaxValue;

        public async ValueTask<Ts1CarrierSendResult> SendPacketAsync(
            ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            TestCarrierConnection? peer = Peer;
            ITs1CarrierObserver? observer = peer is null ? null : Volatile.Read(ref peer._observer);
            if (IsClosed || peer is null || observer is null || peer.IsClosed)
                return Ts1CarrierSendResult.Closed;
            byte[] copy = packet.ToArray();
            lock (peer._deliveryGate)
            {
                if (peer.IsClosed)
                    return Ts1CarrierSendResult.Closed;
                observer.OnPacket(copy);
            }
            return Ts1CarrierSendResult.Accepted;
        }

        public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.CompletedTask;
        }

        public void Abort() => Interlocked.Exchange(ref _closed, 1);

        public ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref _closed, 1);
            return ValueTask.CompletedTask;
        }

        private bool IsClosed => Volatile.Read(ref _closed) != 0;
    }

    private sealed class ExitTestPair : IAsyncDisposable
    {
        private int _disposed;

        private ExitTestPair(TestCarrierConnection clientCarrier, TestCarrierConnection serverCarrier, Ts1Session client, Ts1Session server)
        {
            ClientCarrier = clientCarrier;
            ServerCarrier = serverCarrier;
            ClientSession = client;
            ServerSession = server;
        }

        public TestCarrierConnection ClientCarrier { get; }
        public TestCarrierConnection ServerCarrier { get; }
        public Ts1Session ClientSession { get; }
        public Ts1Session ServerSession { get; }

        public static ExitTestPair Create(Ts1SessionOptions options)
        {
            var clientCarrier = new TestCarrierConnection();
            var serverCarrier = new TestCarrierConnection { Peer = clientCarrier };
            clientCarrier.Peer = serverCarrier;
            var client = new Ts1Session(clientCarrier, options, tickIntervalMs: 5);
            var server = new Ts1Session(serverCarrier, options with { IsInitiator = false }, tickIntervalMs: 5);
            return new ExitTestPair(clientCarrier, serverCarrier, client, server);
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            try
            {
                await ClientSession.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            }
            finally
            {
                await ServerSession.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            }
        }
    }
}
