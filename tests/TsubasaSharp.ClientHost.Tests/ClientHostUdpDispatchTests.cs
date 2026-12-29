using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;

namespace TsubasaSharp.ClientHost.Tests;

public sealed class ClientHostUdpDispatchTests
{
    private static readonly IPAddress TestDestination = IPAddress.Parse(ClientHostTestData.TestDestination);

    private static async Task<(ClientHost Host, TestUdpDirectExit Direct, int Port, TestOnlySecretResolver Resolver)> CreateUdpHostAsync(
        TestPolicyKind policyKind = TestPolicyKind.RouteAll, ClientHostOptions? options = null)
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostPlan plan = ClientHostTestData.LoadPlan(port);
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();
        var direct = new TestUdpDirectExit();
        ClientHost host = ClientHost.Create(
            plan,
            ClientHostTestData.CompilePolicy(policyKind),
            [new ClientHostExit(ClientHostTestData.NodeId, direct)],
            secrets,
            options ?? ClientHostTestData.CreateOptions());
        return (host, direct, port, resolver);
    }

    private static byte[] BuildUdpPacket(IPAddress address, int port, byte[] payload)
    {
        byte[] addressBytes = address.GetAddressBytes();
        byte[] packet = new byte[3 + 1 + addressBytes.Length + 2 + payload.Length];
        packet[3] = (byte)(address.AddressFamily == AddressFamily.InterNetwork ? 1 : 4);
        addressBytes.CopyTo(packet, 4);
        int portOffset = 4 + addressBytes.Length;
        packet[portOffset] = (byte)(port >> 8);
        packet[portOffset + 1] = (byte)port;
        payload.CopyTo(packet, portOffset + 2);
        return packet;
    }

    private static async Task<IPEndPoint> ReadSocks5ReplyAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        byte[] head = new byte[4];
        await stream.ReadExactlyAsync(head, cancellationToken);
        Assert.Equal((byte)5, head[0]);
        Assert.Equal((byte)0, head[1]);
        Assert.Equal((byte)0, head[2]);
        int addressLength = head[3] switch
        {
            1 => 4,
            4 => 16,
            _ => throw new Xunit.Sdk.XunitException("Unexpected SOCKS5 reply ATYP: " + head[3]),
        };
        byte[] rest = new byte[addressLength + 2];
        await stream.ReadExactlyAsync(rest, cancellationToken);
        int port = (rest[addressLength] << 8) | rest[addressLength + 1];
        return new IPEndPoint(new IPAddress(rest.AsSpan(0, addressLength)), port);
    }

    [Fact]
    public async Task Socks5_udp_associate_roundtrips_through_a_udp_capable_direct_exit()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        (ClientHost host, TestUdpDirectExit direct, int port, _) = await CreateUdpHostAsync();
        await using (host)
        {
            await host.StartAsync(ct);
            Assert.Equal(ClientHostState.Running, host.Status.State);
            using TcpClient tcp = new();
            await tcp.ConnectAsync(IPAddress.Loopback, port, ct);
            NetworkStream stream = tcp.GetStream();
            await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct);
            byte[] greeting = new byte[2];
            await stream.ReadExactlyAsync(greeting, ct);
            Assert.Equal(new byte[] { 0x05, 0x00 }, greeting);
            await stream.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, ct);
            IPEndPoint relay = await ReadSocks5ReplyAsync(stream, ct);

            using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
            byte[] payload = "clienthost-udp-payload"u8.ToArray();
            byte[] packet = BuildUdpPacket(TestDestination, 5353, payload);
            await udp.SendAsync(packet, packet.Length, relay);
            using var receiveTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            receiveTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            UdpReceiveResult received = await udp.ReceiveAsync(receiveTimeout.Token);
            Assert.Equal(relay, received.RemoteEndPoint);
            Assert.Equal(packet, received.Buffer);

            UdpExitRequest request = Assert.Single(direct.Requests);
            Assert.Equal(TestDestination, request.DestinationAddress);
            Assert.Equal(5353, request.DestinationPort);
            Assert.Equal(1, direct.OpenUdpCalls);
            TestUdpFlow flow = Assert.Single(direct.Flows);
            Assert.Equal(payload, (await flow.Forwarded.ReadAsync(ct)).ToArray());

            tcp.Close();
            Assert.True(await ClientHostTestData.WaitUntilAsync(() => flow.IsDisposed, TimeSpan.FromSeconds(5)));
        }
    }

    [Fact]
    public async Task Udp_dispatch_resolves_a_domain_before_policy_and_dialling()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver((domain, _) =>
        {
            Assert.Equal("Udp.Example.Test", domain);
            return ValueTask.FromResult(ClientHostDomainResolution.Resolved(
                [IPAddress.Parse("192.0.2.55"), IPAddress.Parse("203.0.113.20")]));
        });
        (ClientHost host, TestUdpDirectExit direct, _, _) = await CreateUdpHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: resolver));
        await using (host)
        {
            await host.StartAsync(ct);
            var request = new EntryFlowRequest(
                EntryProtocol.Socks5UdpAssociate,
                EntryTransportProtocol.Udp,
                EntryDestination.FromDomain("Udp.Example.Test", 5353),
                new IPEndPoint(IPAddress.Loopback, 41000),
                new IPEndPoint(IPAddress.Loopback, host.Status.LocalProxyEndPoint!.Port));
            await using IEntryUdpFlow flow = await host.DispatchUdpAsync(request, ct);
            Assert.Equal(1, resolver.Calls);
            UdpExitRequest exitRequest = Assert.Single(direct.Requests);
            Assert.Equal(IPAddress.Parse("192.0.2.55"), exitRequest.DestinationAddress);
            Assert.Equal(5353, exitRequest.DestinationPort);
            Assert.Equal(1, direct.OpenUdpCalls);
        }
    }

    [Fact]
    public async Task Udp_dispatch_denies_blocked_policy_without_resolution_or_dialling()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver((_, _) =>
            ValueTask.FromResult(ClientHostDomainResolution.Resolved([TestDestination])));
        (ClientHost host, TestUdpDirectExit direct, _, _) = await CreateUdpHostAsync(
            TestPolicyKind.BlockAll,
            ClientHostTestData.CreateOptions(domainResolver: resolver));
        await using (host)
        {
            await host.StartAsync(ct);
            var domainRequest = new EntryFlowRequest(
                EntryProtocol.Socks5UdpAssociate,
                EntryTransportProtocol.Udp,
                EntryDestination.FromDomain("udp.example.test", 5353),
                new IPEndPoint(IPAddress.Loopback, 41000),
                new IPEndPoint(IPAddress.Loopback, host.Status.LocalProxyEndPoint!.Port));
            EntryFlowDispatchException domainFailure = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await host.DispatchUdpAsync(domainRequest, ct));
            Assert.Equal(EntryFlowFailure.Denied, domainFailure.Failure);
            var numericRequest = new EntryFlowRequest(
                EntryProtocol.Socks5UdpAssociate,
                EntryTransportProtocol.Udp,
                EntryDestination.FromAddress(TestDestination, 5353),
                new IPEndPoint(IPAddress.Loopback, 41000),
                new IPEndPoint(IPAddress.Loopback, host.Status.LocalProxyEndPoint!.Port));
            EntryFlowDispatchException numericFailure = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await host.DispatchUdpAsync(numericRequest, ct));
            Assert.Equal(EntryFlowFailure.Denied, numericFailure.Failure);
            Assert.Equal(0, resolver.Calls);
            Assert.Equal(0, direct.OpenUdpCalls);
            Assert.Empty(direct.Requests);
        }
    }

    [Fact]
    public async Task Udp_dispatch_maps_direct_timeout_and_unexpected_failure_to_entry_failures()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        (ClientHost host, TestUdpDirectExit direct, _, _) = await CreateUdpHostAsync(
            options: ClientHostTestData.CreateOptions(flowEstablishTimeout: TimeSpan.FromMilliseconds(100)));
        await using (host)
        {
            await host.StartAsync(ct);
            var request = new EntryFlowRequest(
                EntryProtocol.Socks5UdpAssociate,
                EntryTransportProtocol.Udp,
                EntryDestination.FromAddress(TestDestination, 5353),
                new IPEndPoint(IPAddress.Loopback, 41000),
                new IPEndPoint(IPAddress.Loopback, host.Status.LocalProxyEndPoint!.Port));
            direct.OpenGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            EntryFlowDispatchException timedOut = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await host.DispatchUdpAsync(request, ct));
            Assert.Equal(EntryFlowFailure.Timeout, timedOut.Failure);

            direct.OpenGate = null;
            direct.OpenFailure = new IOException("unexpected socket failure");
            EntryFlowDispatchException unavailable = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await host.DispatchUdpAsync(request, ct));
            Assert.Equal(EntryFlowFailure.Unavailable, unavailable.Failure);

            direct.OpenFailure = new EntryFlowDispatchException(EntryFlowFailure.Denied, "The exit denied this UDP destination.");
            EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                async () => await host.DispatchUdpAsync(request, ct));
            Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
        }
    }
}

internal sealed class TestUdpDirectExit : IClientHostDirectTcpExit, IClientHostDirectUdpExit
{
    private readonly object _sync = new();
    private readonly List<TestUdpFlow> _flows = [];
    private int _openUdpCalls;
    private int _state = (int)ClientRuntimeState.Idle;

    public string NodeId => ClientHostTestData.NodeId;
    public ClientCarrierKind CarrierKind => ClientCarrierKind.QuicStream;
    public ClientRuntimeState State
    {
        get => (ClientRuntimeState)Volatile.Read(ref _state);
        set => Volatile.Write(ref _state, (int)value);
    }
    public bool IsUdpEnabled => true;
    public ConcurrentQueue<UdpExitRequest> Requests { get; } = new();
    public int OpenUdpCalls => Volatile.Read(ref _openUdpCalls);
    public TaskCompletionSource? OpenGate { get; set; }
    public Exception? OpenFailure { get; set; }

    public IReadOnlyList<TestUdpFlow> Flows
    {
        get { lock (_sync) return _flows.ToArray(); }
    }

    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (State == ClientRuntimeState.Idle)
            State = ClientRuntimeState.Connected;
        return ValueTask.CompletedTask;
    }

    public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("The UDP dispatch test exit has no TCP flow implementation.");

    public async ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource? gate = OpenGate;
        if (gate is not null)
            await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        Interlocked.Increment(ref _openUdpCalls);
        if (State != ClientRuntimeState.Connected)
            throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "The direct UDP exit is not connected.");
        if (OpenFailure is { } failure)
            throw failure;
        Requests.Enqueue(request);
        var flow = new TestUdpFlow();
        lock (_sync)
            _flows.Add(flow);
        return flow;
    }

    public ValueTask CloseAsync()
    {
        State = ClientRuntimeState.Closed;
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

internal sealed class TestUdpFlow : IEntryUdpFlow
{
    private readonly Channel<ReadOnlyMemory<byte>> _echo = Channel.CreateUnbounded<ReadOnlyMemory<byte>>();
    private readonly Channel<ReadOnlyMemory<byte>> _forwarded = Channel.CreateUnbounded<ReadOnlyMemory<byte>>();
    private int _disposed;

    public ChannelReader<ReadOnlyMemory<byte>> Forwarded => _forwarded.Reader;
    public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (IsDisposed) throw new IOException("The fake UDP flow is disposed.");
        byte[] copy = datagram.ToArray();
        _forwarded.Writer.TryWrite(copy);
        _echo.Writer.TryWrite(copy);
        return ValueTask.CompletedTask;
    }

    public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        while (await _echo.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_echo.Reader.TryRead(out ReadOnlyMemory<byte> payload))
                return new EntryDatagram(payload);
        }
        return null;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _echo.Writer.TryComplete();
            _forwarded.Writer.TryComplete();
        }
        return ValueTask.CompletedTask;
    }
}
