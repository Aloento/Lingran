using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.TunnelCore;

namespace Lingran.TlsTcp.Tests;

internal sealed class TestUdpExitAuthorizer : IUdpExitAuthorizer
{
    public Func<UdpExitAuthorizationContext, CancellationToken, ValueTask<bool>> Handler { get; set; } = static (_, _) => ValueTask.FromResult(true);
    public int Calls;
    public async ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        return await Handler(context, cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class TestUdpExitConnector : IUdpExitConnector
{
    private readonly object _gate = new();
    public readonly List<TestUdpExitConnection> Connections = new();
    public readonly List<UdpExitRequest> Requests = new();
    public Func<UdpExitRequest, CancellationToken, ValueTask<IUdpExitConnection>>? Handler { get; set; }
    public int Calls;
    public int Disposed;
    internal void Track(TestUdpExitConnection connection) { lock (_gate) Connections.Add(connection); }
    internal void NoteDisposed() => Interlocked.Increment(ref Disposed);
    public TestUdpExitConnection LastConnection { get { lock (_gate) return Connections[^1]; } }
    public async ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        lock (_gate) Requests.Add(request);
        if (Handler is not null) return await Handler(request, cancellationToken).ConfigureAwait(false);
        return new TestUdpExitConnection(this);
    }
}

internal sealed class TestUdpExitConnection : IUdpExitConnection
{
    private readonly TestUdpExitConnector _owner;
    private readonly Func<TestUdpExitConnection, ReadOnlyMemory<byte>, CancellationToken, ValueTask>? _sendHandler;
    private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
    private int _oversizedNext;
    public int SendCalls;
    public EndPoint LocalEndPoint => new IPEndPoint(IPAddress.Loopback, 45123);

    internal TestUdpExitConnection(TestUdpExitConnector owner, Func<TestUdpExitConnection, ReadOnlyMemory<byte>, CancellationToken, ValueTask>? sendHandler = null)
    {
        _owner = owner;
        _sendHandler = sendHandler;
        owner.Track(this);
    }

    public void ReturnOversizedOnce() => Interlocked.Exchange(ref _oversizedNext, 1);

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref SendCalls);
        if (_sendHandler is not null) return _sendHandler(this, datagram, cancellationToken);
        return EchoAsync(datagram, cancellationToken);
    }

    public ValueTask EchoAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (datagram.Length > UdpExitProtocol.MaxDatagramPayloadBytes) throw new ArgumentOutOfRangeException(nameof(datagram));
        if (!_inbound.Writer.TryWrite(datagram.ToArray())) throw new IOException("The fake UDP connection is closed.");
        return ValueTask.CompletedTask;
    }

    public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _oversizedNext, 0) != 0) return new UdpExitReceiveResult(0, true);
        while (true)
        {
            if (_inbound.Reader.TryRead(out byte[]? datagram))
            {
                if (datagram.Length > buffer.Length) return new UdpExitReceiveResult(0, true);
                datagram.CopyTo(buffer.Span);
                return new UdpExitReceiveResult(datagram.Length, false);
            }
            if (!await _inbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
        }
    }

    public ValueTask DisposeAsync()
    {
        _inbound.Writer.TryComplete();
        _owner.NoteDisposed();
        return ValueTask.CompletedTask;
    }
}

internal sealed class TestIcmpExitAuthorizer : IIcmpExitAuthorizer
{
    public Func<IcmpExitAuthorizationContext, CancellationToken, ValueTask<bool>> Handler { get; set; } = static (_, _) => ValueTask.FromResult(true);
    public int Calls;
    public async ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        return await Handler(context, cancellationToken).ConfigureAwait(false);
    }
}

internal sealed class TestIcmpExitConnector : IIcmpExitConnector
{
    private readonly object _gate = new();
    public readonly List<TestIcmpExitConnection> Connections = new();
    public readonly List<IcmpExitRequest> Requests = new();
    public Func<IcmpExitRequest, CancellationToken, ValueTask<IIcmpExitConnection>>? Handler { get; set; }
    public Func<TestIcmpExitConnection, ReadOnlyMemory<byte>, CancellationToken, ValueTask<IcmpEchoReply>>? EchoHandler { get; set; }
    public int Calls;
    public int Disposed;
    internal void Track(TestIcmpExitConnection connection) { lock (_gate) Connections.Add(connection); }
    internal void NoteDisposed() => Interlocked.Increment(ref Disposed);
    public TestIcmpExitConnection LastConnection { get { lock (_gate) return Connections[^1]; } }
    public async ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        lock (_gate) Requests.Add(request);
        if (Handler is not null) return await Handler(request, cancellationToken).ConfigureAwait(false);
        return new TestIcmpExitConnection(this);
    }
}

internal sealed class TestIcmpExitConnection : IIcmpExitConnection
{
    private readonly TestIcmpExitConnector _owner;
    public int EchoCalls;
    public int ActiveEchoes;
    public int MaxConcurrentEchoes;

    internal TestIcmpExitConnection(TestIcmpExitConnector owner)
    {
        _owner = owner;
        owner.Track(this);
    }

    public async ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref EchoCalls);
        int active = Interlocked.Increment(ref ActiveEchoes);
        int observed;
        while (active > (observed = Volatile.Read(ref MaxConcurrentEchoes)))
            Interlocked.CompareExchange(ref MaxConcurrentEchoes, active, observed);
        try
        {
            if (_owner.EchoHandler is { } handler) return await handler(this, payload, cancellationToken).ConfigureAwait(false);
            return new IcmpEchoReply(true, payload.ToArray());
        }
        finally
        {
            Interlocked.Decrement(ref ActiveEchoes);
        }
    }

    public ValueTask DisposeAsync()
    {
        _owner.NoteDisposed();
        return ValueTask.CompletedTask;
    }
}

public sealed class TlsTcpDatagramTests
{
    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (!condition())
        {
            if (Environment.TickCount64 >= deadline) throw new TimeoutException("The expected condition was not reached in time.");
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    private static async Task<byte[]> ReadFrameAsync(TunnelFlow flow, CancellationToken cancellationToken)
    {
        (TunnelMessageReadStatus status, byte[]? message) = await TunnelMessageFraming.ReadMessageAsync(flow, cancellationToken).ConfigureAwait(false);
        Assert.Equal(TunnelMessageReadStatus.Message, status);
        return Assert.IsType<byte[]>(message);
    }

    private static UdpExitStatus DecodeUdpStatus(byte[] message)
    {
        Assert.True(UdpExitProtocol.TryDecodeServerMessage(message, out UdpExitServerMessage? decoded, out _));
        return Assert.IsType<UdpExitServerMessage.StatusMessage>(decoded).Status;
    }

    private static UdpExitStatus DecodeIcmpStatus(byte[] message)
    {
        Assert.True(IcmpExitProtocol.TryDecodeServerMessage(message, out IcmpExitServerMessage? decoded, out _));
        return Assert.IsType<IcmpExitServerMessage.StatusMessage>(decoded).Status;
    }

    private static async Task<TunnelFlow> OpenRawAsync(TlsTcpExitSession session, TunnelFlowKind kind, byte[] openMessage, CancellationToken cancellationToken)
    {
        TunnelClientSession raw = session.SharedSessionForTests ?? throw new InvalidOperationException("The test session is not connected.");
        return await raw.OpenFlowAsync(TunnelFlowOpenEnvelope.Encode(kind, openMessage), cancellationToken).ConfigureAwait(false);
    }

    [Fact]
    public async Task Bounded_message_queue_drops_oldest_never_blocks_and_honors_cancellation_and_dispose()
    {
        using var queue = new TlsTcpBoundedMessageQueue(2);
        Assert.True(queue.Enqueue([1]));
        Assert.True(queue.Enqueue([2]));
        Assert.True(queue.Enqueue([3]));
        Assert.Equal(1, queue.Dropped);
        Assert.Equal(2, queue.QueuedCount);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Assert.Equal([2], await queue.DequeueAsync(timeout.Token));
        Assert.Equal([3], await queue.DequeueAsync(timeout.Token));
        Assert.True(queue.Enqueue([4]));
        Assert.Equal(1, queue.QueuedCount);
        Assert.Equal([4], await queue.DequeueAsync(timeout.Token));
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await queue.DequeueAsync(cancel.Token));
        Assert.True(queue.Enqueue([4]));
        Assert.Equal([4], await queue.DequeueAsync(timeout.Token));
        queue.Dispose();
        Assert.False(queue.Enqueue([5]));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await queue.DequeueAsync(timeout.Token));
    }

    [Fact]
    public void Datagram_options_validate_bounds()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var client = new TlsTcpClientOptions { TrustRoots = [cert.Root] };
        Assert.Throws<ArgumentOutOfRangeException>(() => new TlsTcpClientOptions { TrustRoots = [cert.Root], UdpSendQueueCapacity = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new TlsTcpClientOptions { TrustRoots = [cert.Root], UdpReceiveQueueCapacity = 4097 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new TlsTcpClientOptions { TrustRoots = [cert.Root], IcmpEchoTimeout = TimeSpan.Zero }.Validate());
        client.Validate();
        TlsTcpServerOptions Make(TimeSpan? idle = null, TimeSpan? lifetime = null, TimeSpan? echoTimeout = null,
            int concurrency = 64, TimeSpan? interval = null) => new()
        {
            BindAddress = IPAddress.Loopback,
            CertificateProvider = _ => throw new InvalidOperationException(),
            DatagramFlowIdleTimeout = idle ?? TimeSpan.FromSeconds(120),
            DatagramFlowLifetimeTimeout = lifetime ?? TimeSpan.FromMinutes(10),
            IcmpEchoTimeout = echoTimeout ?? TimeSpan.FromSeconds(5),
            IcmpMaxConcurrentEchoes = concurrency,
            IcmpMinEchoInterval = interval ?? TimeSpan.FromMilliseconds(50),
        };
        Make().Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => Make(idle: TimeSpan.Zero).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Make(lifetime: TimeSpan.FromHours(25)).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Make(echoTimeout: TimeSpan.FromSeconds(61)).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Make(concurrency: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Make(interval: TimeSpan.FromSeconds(6)).Validate());
        Assert.Throws<ArgumentNullException>(() => new TlsTcpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            CertificateProvider = _ => throw new InvalidOperationException(),
            UdpAuthorizer = null!,
        }.Validate());
        Assert.Throws<ArgumentNullException>(() => new TlsTcpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            CertificateProvider = _ => throw new InvalidOperationException(),
            IcmpAuthorizer = null!,
        }.Validate());
    }

    [Fact]
    public async Task TlsTcp_udp_roundtrip_preserves_datagram_boundaries_and_keeps_tcp_working()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var udpConnector = new TestUdpExitConnector();
        var udpAuthorizer = new TestUdpExitAuthorizer();
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            flowWindow: 128 * 1024, udpAuthorizer: udpAuthorizer, udpConnector: udpConnector);
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance, flowWindow: 128 * 1024);
        Assert.False(session.IsUdpEnabled);
        Assert.False(session.IsIcmpEnabled);
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Assert.True(session.IsUdpEnabled);
        Assert.True(session.IsIcmpEnabled);
        var request = new UdpExitRequest(IPAddress.Parse("203.0.113.10"), 5353);
        await using IEntryUdpFlow udp = await session.OpenUdpExitAsync(request, timeout.Token);
        Assert.Equal(1, udpAuthorizer.Calls);
        Assert.Equal(1, udpConnector.Calls);
        Assert.Equal(request, Assert.Single(udpConnector.Requests));
        byte[][] payloads =
        [
            [],
            [7],
            TlsTcpTestData.Payload(137, 1),
            TlsTcpTestData.Payload(1400, 2),
            TlsTcpTestData.Payload(65507, 3),
        ];
        foreach (byte[] payload in payloads) await udp.SendAsync(payload, timeout.Token);
        foreach (byte[] expected in payloads)
        {
            EntryDatagram? received = await udp.ReceiveAsync(timeout.Token);
            Assert.NotNull(received);
            Assert.Equal(expected, received.Value.Payload.ToArray());
        }
        Assert.Equal(1, udpConnector.Calls);
        Assert.Equal(payloads.Length, udpConnector.LastConnection.SendCalls);
        byte[] pushed = TlsTcpTestData.Payload(2222, 9);
        await udpConnector.LastConnection.EchoAsync(pushed, timeout.Token);
        EntryDatagram? serverInitiated = await udp.ReceiveAsync(timeout.Token);
        Assert.NotNull(serverInitiated);
        Assert.Equal(pushed, serverInitiated.Value.Payload.ToArray());
        await using (IEntryTcpFlow tcp = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token))
        {
            byte[] tcpPayload = TlsTcpTestData.Payload(64 * 1024 + 77, 4);
            await tcp.WriteAsync(tcpPayload, timeout.Token);
            await tcp.CompleteWritesAsync(timeout.Token);
            Assert.Equal(tcpPayload, await TlsTcpTestData.ReadExactlyFlowAsync(tcp, tcpPayload.Length, timeout.Token));
            Assert.Equal(0, await tcp.ReadAsync(new byte[1], timeout.Token));
        }
        await udp.DisposeAsync();
        await WaitUntilAsync(() => udpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
        await session.CloseAsync();
        Assert.False(session.IsUdpEnabled);
        Assert.False(session.IsIcmpEnabled);
        EntryFlowDispatchException closed = await Assert.ThrowsAsync<EntryFlowDispatchException>(() => session.OpenUdpExitAsync(request, timeout.Token).AsTask());
        Assert.Equal(EntryFlowFailure.Unavailable, closed.Failure);
    }

    [Fact]
    public async Task TlsTcp_udp_send_queue_overflow_does_not_block_shared_tcp_session()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var udpConnector = new TestUdpExitConnector();
        udpConnector.Handler = (_, _) =>
        {
            var connection = new TestUdpExitConnection(udpConnector, async (self, payload, cancellationToken) =>
            {
                ready.TrySetResult();
                await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                await self.EchoAsync(payload, cancellationToken).ConfigureAwait(false);
            });
            return ValueTask.FromResult<IUdpExitConnection>(connection);
        };
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            flowWindow: 8192, udpAuthorizer: new TestUdpExitAuthorizer(), udpConnector: udpConnector);
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance,
            flowWindow: 64 * 1024, udpSendQueueCapacity: 4, udpReceiveQueueCapacity: 4);
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var udp = (TlsTcpUdpFlow)await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token);
        byte[] datagram = TlsTcpTestData.Payload(5000, 1);
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        for (int i = 0; i < 200; i++) await udp.SendAsync(datagram, budget.Token);
        await ready.Task.WaitAsync(timeout.Token);
        await WaitUntilAsync(() => udp.SendDroppedCount > 0, TimeSpan.FromSeconds(5));
        Assert.True(udp.SendDroppedCount > 0);
        Assert.InRange(udp.SendQueuedCount, 0, 4);
        await using (IEntryTcpFlow tcp = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token))
        {
            byte[] tcpPayload = TlsTcpTestData.Payload(32 * 1024, 2);
            await tcp.WriteAsync(tcpPayload, timeout.Token);
            await tcp.CompleteWritesAsync(timeout.Token);
            Assert.Equal(tcpPayload, await TlsTcpTestData.ReadExactlyFlowAsync(tcp, tcpPayload.Length, timeout.Token));
        }
        release.TrySetResult();
        await udp.DisposeAsync();
        await WaitUntilAsync(() => udpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task TlsTcp_udp_receive_queue_is_bounded_and_counts_dropped_datagrams()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var udpConnector = new TestUdpExitConnector();
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            flowWindow: 128 * 1024, udpAuthorizer: new TestUdpExitAuthorizer(), udpConnector: udpConnector);
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance,
            flowWindow: 128 * 1024, udpReceiveQueueCapacity: 2);
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var udp = (TlsTcpUdpFlow)await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token);
        byte[][] payloads = Enumerable.Range(0, 20).Select(i => TlsTcpTestData.Payload(200, (byte)i)).ToArray();
        foreach (byte[] payload in payloads) await udp.SendAsync(payload, timeout.Token);
        await WaitUntilAsync(() => udp.ReceiveDroppedCount > 0, TimeSpan.FromSeconds(5));
        Assert.True(udp.ReceiveDroppedCount > 0);
        EntryDatagram? first = await udp.ReceiveAsync(timeout.Token);
        EntryDatagram? second = await udp.ReceiveAsync(timeout.Token);
        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.Equal(payloads[0], first.Value.Payload.ToArray());
        Assert.Equal(payloads[1], second.Value.Payload.ToArray());
        await udp.DisposeAsync();
        await WaitUntilAsync(() => udpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task TlsTcp_icmp_echo_roundtrip_serializes_concurrent_requests_and_maps_unreachable()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var icmpConnector = new TestIcmpExitConnector();
        var icmpAuthorizer = new TestIcmpExitAuthorizer();
        icmpConnector.EchoHandler = async (_, payload, cancellationToken) =>
        {
            await Task.Delay(15, cancellationToken).ConfigureAwait(false);
            return new IcmpEchoReply(true, payload.ToArray());
        };
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            icmpAuthorizer: icmpAuthorizer, icmpConnector: icmpConnector, icmpMinEchoInterval: TimeSpan.Zero);
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance, icmpEchoTimeout: TimeSpan.FromSeconds(5));
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using IEntryIcmpFlow icmp = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token);
        Assert.Equal(1, icmpAuthorizer.Calls);
        Assert.Equal(1, icmpConnector.Calls);
        byte[][] payloads = Enumerable.Range(0, 6).Select(i => TlsTcpTestData.Payload(64 + i, (byte)i)).ToArray();
        Task<ReadOnlyMemory<byte>?>[] calls = payloads.Select(payload => icmp.EchoAsync(payload, timeout.Token).AsTask()).ToArray();
        ReadOnlyMemory<byte>?[] replies = await Task.WhenAll(calls);
        for (int i = 0; i < payloads.Length; i++)
        {
            Assert.NotNull(replies[i]);
            Assert.Equal(payloads[i], replies[i]!.Value.ToArray());
        }
        TestIcmpExitConnection connection = icmpConnector.LastConnection;
        Assert.Equal(payloads.Length, connection.EchoCalls);
        Assert.Equal(1, connection.MaxConcurrentEchoes);
        byte[] tcpPayload = TlsTcpTestData.Payload(16 * 1024, 7);
        await using (IEntryTcpFlow tcp = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token))
        {
            await tcp.WriteAsync(tcpPayload, timeout.Token);
            await tcp.CompleteWritesAsync(timeout.Token);
            Assert.Equal(tcpPayload, await TlsTcpTestData.ReadExactlyFlowAsync(tcp, tcpPayload.Length, timeout.Token));
        }
        icmpConnector.EchoHandler = static (_, _, _) => ValueTask.FromResult(new IcmpEchoReply(false, ReadOnlyMemory<byte>.Empty));
        Assert.Null(await icmp.EchoAsync(new byte[] { 1, 2, 3 }, timeout.Token));
        Assert.Null(await icmp.EchoAsync(new byte[] { 1, 2, 3 }, timeout.Token));
        await icmp.DisposeAsync();
        await WaitUntilAsync(() => icmpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task TlsTcp_icmp_timeout_returns_null_and_releases_the_connector()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var icmpConnector = new TestIcmpExitConnector();
        icmpConnector.EchoHandler = static async (_, _, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return default;
        };
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            icmpAuthorizer: new TestIcmpExitAuthorizer(), icmpConnector: icmpConnector, icmpEchoTimeout: TimeSpan.FromSeconds(5), icmpMinEchoInterval: TimeSpan.Zero);
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance, icmpEchoTimeout: TimeSpan.FromMilliseconds(250));
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using IEntryIcmpFlow icmp = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token);
        Task<ReadOnlyMemory<byte>?> first = icmp.EchoAsync(new byte[] { 9, 8, 7 }, timeout.Token).AsTask();
        Task<ReadOnlyMemory<byte>?> second = icmp.EchoAsync(new byte[] { 6, 5, 4 }, timeout.Token).AsTask();
        ReadOnlyMemory<byte>?[] timeoutReplies = await Task.WhenAll(first, second).WaitAsync(TimeSpan.FromSeconds(5));
        Assert.All(timeoutReplies, reply => Assert.Null(reply));
        Assert.Null(await icmp.EchoAsync(new byte[] { 1 }, timeout.Token));
        Assert.Equal(1, icmpConnector.LastConnection.MaxConcurrentEchoes);
        await icmp.DisposeAsync();
        await WaitUntilAsync(() => icmpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task TlsTcp_server_icmp_timeout_returns_unreachable_without_hanging()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var icmpConnector = new TestIcmpExitConnector();
        icmpConnector.EchoHandler = static async (_, _, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return default;
        };
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            icmpAuthorizer: new TestIcmpExitAuthorizer(), icmpConnector: icmpConnector,
            icmpEchoTimeout: TimeSpan.FromMilliseconds(200), icmpMinEchoInterval: TimeSpan.Zero);
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance, icmpEchoTimeout: TimeSpan.FromSeconds(5));
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using IEntryIcmpFlow icmp = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token);
        ReadOnlyMemory<byte>? reply = await icmp.EchoAsync(new byte[] { 1, 2, 3, 4 }, timeout.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Null(reply);
        await icmp.DisposeAsync();
        await WaitUntilAsync(() => icmpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task TlsTcp_datagram_opens_fail_closed_for_denied_throwing_and_missing_connectors()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var allowUdp = new TestUdpExitAuthorizer();
        var allowIcmp = new TestIcmpExitAuthorizer();
        var udpConnector = new TestUdpExitConnector();
        var icmpConnector = new TestIcmpExitConnector();
        var deniedUdp = new TestUdpExitAuthorizer { Handler = static (_, _) => ValueTask.FromException<bool>(new IOException("authorizer-secret")) };
        var deniedIcmp = new TestIcmpExitAuthorizer { Handler = static (_, _) => ValueTask.FromResult(false) };
        await using (TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            udpAuthorizer: deniedUdp, udpConnector: udpConnector, icmpAuthorizer: deniedIcmp, icmpConnector: icmpConnector))
        {
            await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance);
            await session.StartAsync();
            EntryFlowDispatchException udpError = await Assert.ThrowsAsync<EntryFlowDispatchException>(() =>
                session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Denied, udpError.Failure);
            Assert.DoesNotContain("authorizer-secret", udpError.ToString(), StringComparison.Ordinal);
            Assert.Equal(0, udpConnector.Calls);
            EntryFlowDispatchException icmpError = await Assert.ThrowsAsync<EntryFlowDispatchException>(() =>
                session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Denied, icmpError.Failure);
            Assert.Equal(0, icmpConnector.Calls);
            await using IEntryTcpFlow tcp = await session.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), timeout.Token);
            byte[] data = TlsTcpTestData.Payload(2048, 5);
            await tcp.WriteAsync(data, timeout.Token);
            await tcp.CompleteWritesAsync(timeout.Token);
            Assert.Equal(data, await TlsTcpTestData.ReadExactlyFlowAsync(tcp, data.Length, timeout.Token));
            Assert.True(server.Server.GetStats().FlowsOpened >= 1);
            Assert.True(server.Server.GetStats().FlowsRefused >= 2);
        }
        var throwingConnector = new TestUdpExitConnector
        {
            Handler = static (_, _) => ValueTask.FromException<IUdpExitConnection>(new IOException("connector-secret")),
        };
        await using (TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            udpAuthorizer: allowUdp, udpConnector: throwingConnector, icmpAuthorizer: allowIcmp))
        {
            await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance);
            await session.StartAsync();
            EntryFlowDispatchException udpError = await Assert.ThrowsAsync<EntryFlowDispatchException>(() =>
                session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Unavailable, udpError.Failure);
            Assert.DoesNotContain("connector-secret", udpError.ToString(), StringComparison.Ordinal);
            EntryFlowDispatchException icmpError = await Assert.ThrowsAsync<EntryFlowDispatchException>(() =>
                session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Unavailable, icmpError.Failure);
        }
        await using (TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            udpAuthorizer: allowUdp, icmpAuthorizer: allowIcmp))
        {
            await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance);
            await session.StartAsync();
            EntryFlowDispatchException udpError = await Assert.ThrowsAsync<EntryFlowDispatchException>(() =>
                session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Unavailable, udpError.Failure);
            EntryFlowDispatchException icmpError = await Assert.ThrowsAsync<EntryFlowDispatchException>(() =>
                session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Unavailable, icmpError.Failure);
        }
    }

    [Fact]
    public async Task TlsTcp_datagram_malformed_and_oversized_messages_return_terminal_status()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var udpConnector = new TestUdpExitConnector();
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            udpAuthorizer: new TestUdpExitAuthorizer(), udpConnector: udpConnector,
            icmpAuthorizer: new TestIcmpExitAuthorizer(), icmpConnector: new TestIcmpExitConnector());
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance, icmpEchoTimeout: TimeSpan.FromSeconds(5));
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        byte[] udpOpen = UdpExitProtocol.EncodeOpen(new UdpExitRequest(IPAddress.Loopback, 5353));
        TunnelFlow flow = await OpenRawAsync(session, TunnelFlowKind.Udp, udpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await TunnelMessageFraming.WriteMessageAsync(flow, new byte[] { 9 }, timeout.Token);
        Assert.Equal(UdpExitStatus.InvalidRequest, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();

        flow = await OpenRawAsync(session, TunnelFlowKind.Udp, udpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.WriteAsync(new byte[4], timeout.Token);
        Assert.Equal(UdpExitStatus.InvalidRequest, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();

        flow = await OpenRawAsync(session, TunnelFlowKind.Udp, udpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.WriteAsync(new byte[] { 0, 0, 0, 0 }, timeout.Token);
        Assert.Equal(UdpExitStatus.InvalidRequest, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();

        flow = await OpenRawAsync(session, TunnelFlowKind.Udp, udpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.WriteAsync(new byte[6], timeout.Token);
        byte[] partial = new byte[6];
        BinaryPrimitives.WriteUInt32BigEndian(partial, 10);
        await flow.WriteAsync(partial, timeout.Token);
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(UdpExitStatus.InvalidRequest, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();

        flow = await OpenRawAsync(session, TunnelFlowKind.Udp, udpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        byte[] oversizedHeader = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(oversizedHeader, (uint)(TunnelMessageFraming.MaxMessageBytes + 1));
        await flow.WriteAsync(oversizedHeader, timeout.Token);
        Assert.Equal(UdpExitStatus.LimitExceeded, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();

        byte[] icmpOpen = IcmpExitProtocol.EncodeOpen(new IcmpExitRequest(IPAddress.Loopback));
        flow = await OpenRawAsync(session, TunnelFlowKind.Icmp, icmpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeIcmpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await TunnelMessageFraming.WriteMessageAsync(flow, new byte[] { 9 }, timeout.Token);
        Assert.Equal(UdpExitStatus.InvalidRequest, DecodeIcmpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();

        flow = await OpenRawAsync(session, TunnelFlowKind.Icmp, icmpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeIcmpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.WriteAsync(oversizedHeader, timeout.Token);
        Assert.Equal(UdpExitStatus.LimitExceeded, DecodeIcmpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();

        udpConnector.Handler = (request, _) =>
        {
            var oversized = new TestUdpExitConnection(udpConnector);
            oversized.ReturnOversizedOnce();
            return ValueTask.FromResult<IUdpExitConnection>(oversized);
        };
        flow = await OpenRawAsync(session, TunnelFlowKind.Udp, udpOpen, timeout.Token);
        Assert.Equal(UdpExitStatus.Success, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        Assert.Equal(UdpExitStatus.LimitExceeded, DecodeUdpStatus(await ReadFrameAsync(flow, timeout.Token)));
        await flow.CompleteWritesAsync(timeout.Token);
        Assert.Equal(TunnelMessageReadStatus.EndOfStream, (await TunnelMessageFraming.ReadMessageAsync(flow, timeout.Token)).Status);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task TlsTcp_datagram_idle_and_lifetime_timeouts_close_flows_and_dispose_connectors()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var udpConnector = new TestUdpExitConnector();
        await using (TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            udpAuthorizer: new TestUdpExitAuthorizer(), udpConnector: udpConnector,
            datagramIdleTimeout: TimeSpan.FromMilliseconds(250), datagramLifetimeTimeout: TimeSpan.FromSeconds(30)))
        {
            await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance);
            await session.StartAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await using IEntryUdpFlow udp = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token);
            await udp.SendAsync(new byte[] { 1, 2, 3 }, timeout.Token);
            EntryDatagram? echoed = await udp.ReceiveAsync(timeout.Token);
            Assert.NotNull(echoed);
            await WaitUntilAsync(() => udpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
            Assert.Null(await udp.ReceiveAsync(timeout.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
        }
        var lifetimeUdp = new TestUdpExitConnector();
        var lifetimeIcmp = new TestIcmpExitConnector();
        await using (TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            udpAuthorizer: new TestUdpExitAuthorizer(), udpConnector: lifetimeUdp,
            icmpAuthorizer: new TestIcmpExitAuthorizer(), icmpConnector: lifetimeIcmp, icmpMinEchoInterval: TimeSpan.Zero,
            datagramIdleTimeout: TimeSpan.FromSeconds(30), datagramLifetimeTimeout: TimeSpan.FromMilliseconds(800)))
        {
            await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance);
            await session.StartAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await using IEntryUdpFlow udp = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token);
            await using IEntryIcmpFlow icmp = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token);
            int echoed = 0;
            while (lifetimeUdp.Disposed == 0)
            {
                try
                {
                    await udp.SendAsync(new byte[] { 4, 5, 6 }, timeout.Token);
                    EntryDatagram? datagram = await udp.ReceiveAsync(timeout.Token);
                    if (datagram is null) break;
                    echoed++;
                }
                catch (IOException)
                {
                    break;
                }
                await Task.Delay(20, timeout.Token);
            }
            Assert.True(echoed >= 1);
            await WaitUntilAsync(() => lifetimeUdp.Disposed == 1 && lifetimeIcmp.Disposed == 1, TimeSpan.FromSeconds(5));
            Assert.Null(await udp.ReceiveAsync(timeout.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
        }
    }

    [Fact]
    public async Task TlsTcp_client_close_releases_datagram_flows_and_connectors()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var udpConnector = new TestUdpExitConnector();
        var icmpConnector = new TestIcmpExitConnector();
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            udpAuthorizer: new TestUdpExitAuthorizer(), udpConnector: udpConnector,
            icmpAuthorizer: new TestIcmpExitAuthorizer(), icmpConnector: icmpConnector, icmpMinEchoInterval: TimeSpan.Zero);
        var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance);
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        IEntryUdpFlow udp = await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token);
        IEntryIcmpFlow icmp = await session.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), timeout.Token);
        await udp.SendAsync(new byte[] { 1, 2, 3 }, timeout.Token);
        Assert.NotNull(await udp.ReceiveAsync(timeout.Token));
        await session.CloseAsync();
        Assert.Null(await udp.ReceiveAsync(timeout.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Null(await icmp.EchoAsync(new byte[] { 1, 2 }, timeout.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
        await udp.DisposeAsync();
        await icmp.DisposeAsync();
        await WaitUntilAsync(() => udpConnector.Disposed == 1 && icmpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
        await session.DisposeAsync();
    }

    [Fact]
    public async Task TlsTcp_udp_burst_coalesces_flow_writes_preserves_order_and_bounded_queues()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var udpConnector = new TestUdpExitConnector();
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, PassthroughStreamFactory.Instance,
            flowWindow: 128 * 1024, udpAuthorizer: new TestUdpExitAuthorizer(), udpConnector: udpConnector);
        await using var session = TlsTcpTestData.Session(server, cert, PassthroughStreamFactory.Instance,
            flowWindow: 256 * 1024, udpSendQueueCapacity: 512, udpReceiveQueueCapacity: 512);
        await session.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var udp = (TlsTcpUdpFlow)await session.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), timeout.Token);
        byte[][] payloads = new byte[180][];
        for (int i = 0; i < payloads.Length; i++)
            payloads[i] = i == 90 ? TlsTcpTestData.Payload(65507, (byte)i) : TlsTcpTestData.Payload(i == 0 ? 0 : 1000 + (i % 200), (byte)i);
        Task receiver = Task.Run(async () =>
        {
            for (int i = 0; i < payloads.Length; i++)
            {
                EntryDatagram? received = await udp.ReceiveAsync(timeout.Token);
                Assert.NotNull(received);
                Assert.Equal(payloads[i], received.Value.Payload.ToArray());
            }
        }, timeout.Token);
        for (int i = 0; i < payloads.Length; i++)
        {
            await udp.SendAsync(payloads[i], timeout.Token);
            if (i % 16 == 15) await Task.Yield();
        }
        await receiver;
        Assert.Equal(payloads.Length, udp.WrittenMessageCount);
        Assert.InRange(udp.WriteBatchCount, 1, payloads.Length - 1);
        Assert.Equal(0, udp.SendDroppedCount);
        Assert.Equal(0, udp.ReceiveDroppedCount);
        Assert.Equal(0, udp.SendQueuedCount);
        await udp.DisposeAsync();
        await WaitUntilAsync(() => udpConnector.Disposed == 1, TimeSpan.FromSeconds(5));
    }
}
