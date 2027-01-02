using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Channels;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Nodes;
using Lingran.Policy;
using Lingran.Config;
using Lingran.StreamCore.Client;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.TlsTcp.Tests;

internal sealed class FakeEchoFlow : IEntryTcpFlow
{
    private readonly Channel<byte[]> _data = Channel.CreateUnbounded<byte[]>();
    private byte[]? _current; private int _offset;
    public int Disposed;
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
    public ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!source.IsEmpty) _data.Writer.TryWrite(source.ToArray());
        return ValueTask.CompletedTask;
    }
    public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default) { _data.Writer.TryComplete(); return ValueTask.CompletedTask; }
    public ValueTask DisposeAsync() { Interlocked.Increment(ref Disposed); _data.Writer.TryComplete(); return ValueTask.CompletedTask; }
}

internal sealed class FakeCarrierExit : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostDirectUdpExit
{
    private int _state;
    public FakeCarrierExit(string nodeId, ClientCarrierKind kind, bool udpEnabled = false, ClientRuntimeState startState = ClientRuntimeState.Connected)
    {
        NodeId = nodeId; CarrierKind = kind; UdpEnabled = udpEnabled; StartState = startState; _state = (int)ClientRuntimeState.Idle;
    }
    public string NodeId { get; }
    public ClientCarrierKind CarrierKind { get; }
    public bool UdpEnabled { get; set; }
    public ClientRuntimeState StartState { get; set; }
    public bool IsUdpEnabled => UdpEnabled && State == ClientRuntimeState.Connected;
    public ClientRuntimeState State { get => (ClientRuntimeState)Volatile.Read(ref _state); set => Volatile.Write(ref _state, (int)value); }
    public IPEndPoint? ConnectedRemoteEndPoint => new(IPAddress.Loopback, 443);
    public int StartCount; public int OpenCount; public int UdpOpenCount; public int DisposeCount;
    public Exception? OpenFailure { get; set; }
    public TimeSpan StartDelay { get; set; }
    public Exception? StartFailure { get; set; }
    public TaskCompletionSource? OpenGate { get; set; }
    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref StartCount);
        cancellationToken.ThrowIfCancellationRequested();
        if (StartFailure is not null) throw StartFailure;
        if (StartDelay > TimeSpan.Zero) return DelayedStartAsync(cancellationToken);
        State = StartState;
        return ValueTask.CompletedTask;
    }
    private async ValueTask DelayedStartAsync(CancellationToken ct)
    {
        await Task.Delay(StartDelay, ct).ConfigureAwait(false);
        State = StartState;
    }
    public async ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref OpenCount);
        if (OpenGate is not null) await OpenGate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        if (OpenFailure is not null) throw OpenFailure;
        if (State != ClientRuntimeState.Connected) throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "fake carrier not connected");
        return new FakeEchoFlow();
    }
    public ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref UdpOpenCount);
        if (!IsUdpEnabled) throw new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "fake UDP disabled");
        return ValueTask.FromResult<IEntryUdpFlow>(new FakeUdpFlow());
    }
    public ValueTask CloseAsync() { State = ClientRuntimeState.Closed; return ValueTask.CompletedTask; }
    public ValueTask DisposeAsync() { Interlocked.Increment(ref DisposeCount); State = ClientRuntimeState.Closed; return ValueTask.CompletedTask; }
}

internal sealed class FakeUdpFlow : IEntryUdpFlow
{
    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
    public ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult<EntryDatagram?>(null);
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

public sealed class ClientHostFallbackTests
{
    private static readonly byte[] Request = TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));

    private static async Task<byte[]> ReadFlowExactlyAsync(IEntryTcpFlow flow, int count, CancellationToken ct)
    {
        byte[] buffer = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await flow.ReadAsync(buffer.AsMemory(read), ct);
            if (n == 0) throw new EndOfStreamException("flow ended before expected bytes");
            read += n;
        }
        return buffer;
    }

    private static ClientHostCompositeExitOptions FastOptions() => new()
    {
        MaintenanceInterval = TimeSpan.FromMilliseconds(10),
        InitialProbeDelay = TimeSpan.FromMilliseconds(500),
        ProbeBackoffMultiplier = 1.0,
        MaxProbeDelay = TimeSpan.FromSeconds(1),
        AttemptTimeout = TimeSpan.FromSeconds(2),
    };

    private static async Task<byte[]> ReadReplyAsync(NetworkStream stream, int count, CancellationToken ct)
    {
        byte[] buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer, ct).ConfigureAwait(false);
        return buffer;
    }

    private static async Task<Stream> SocksConnectAsync(IPEndPoint proxy, byte command, IPAddress address, int port, CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await socket.ConnectAsync(proxy, ct).ConfigureAwait(false);
        NetworkStream stream = new(socket, ownsSocket: true);
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct).ConfigureAwait(false);
        Assert.Equal(new byte[] { 5, 0 }, await ReadReplyAsync(stream, 2, ct));
        byte[] ip = address.GetAddressBytes();
        byte[] request = new byte[6 + ip.Length];
        request[0] = 5; request[1] = command; request[2] = 0; request[3] = ip.Length == 4 ? (byte)1 : (byte)4;
        ip.CopyTo(request, 4); request[^2] = (byte)(port >> 8); request[^1] = (byte)port;
        await stream.WriteAsync(request, ct).ConfigureAwait(false);
        byte[] reply = await ReadReplyAsync(stream, 4, ct);
        Assert.Equal(5, reply[0]); Assert.Equal(0, reply[1]);
        int rest = reply[3] == 1 ? 6 : reply[3] == 4 ? 18 : throw new InvalidOperationException("Unexpected SOCKS address type.");
        await ReadReplyAsync(stream, rest, ct);
        return stream;
    }

    private static ClientHostOptions HostOptions() => new()
    {
        PolicyContext = new PolicyEvaluationContext
        {
            Health = new ExitHealthSnapshot([new ExitObservation(TlsTcpTestData.NodeId, ExitHealth.Healthy, TimeSpan.FromMilliseconds(1), 1.0)]),
        },
        FlowEstablishTimeout = TimeSpan.FromSeconds(5),
        RelayPollInterval = TimeSpan.FromMilliseconds(5),
        RelayBufferSize = 4096,
        MaxConnections = 16,
        MaxConnectionsPerSource = 8,
    };

    [Fact]
    public async Task Primary_connected_never_creates_fallback_and_keeps_udp_enabled()
    {
        int primaryCreated = 0, fallbackCreated = 0;
        FakeCarrierExit primary = new(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId,
            () => { primaryCreated++; return primary; },
            () => { fallbackCreated++; return new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp); },
            FastOptions());
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.QuicStream, composite.CarrierKind);
            Assert.True(composite.IsUdpEnabled);
            Assert.Equal(1, primaryCreated); Assert.Equal(0, fallbackCreated);
            await using IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
            Assert.Equal(1, primary.OpenCount);
            await using IEntryUdpFlow udp = await composite.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353));
            Assert.Equal(1, primary.UdpOpenCount);
            Assert.Equal(0, fallbackCreated);
        }
        finally { await composite.DisposeAsync(); }
    }

    [Fact]
    public async Task Primary_unavailable_uses_TlsTcp_fallback_and_udp_fails_closed()
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, FastOptions());
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            Assert.False(composite.IsUdpEnabled);
            Assert.Equal(1, primary.StartCount); Assert.Equal(1, fallback.StartCount);
            await using IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
            Assert.Equal(0, primary.OpenCount); Assert.Equal(1, fallback.OpenCount);
            Assert.Equal(0, primary.UdpOpenCount);
            // UDP ASSOCIATE is refused while the TCP-only fallback is active: datagrams are never tunnelled over TCP.
            await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => { await composite.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353)); });
            var snapshot = composite.GetSnapshot();
            Assert.False(snapshot.UsingPrimary); Assert.Equal(ClientCarrierKind.TlsTcp, snapshot.ActiveCarrier);
        }
        finally { await composite.DisposeAsync(); }
    }

    [Fact]
    public async Task Both_carriers_unavailable_fails_closed_without_direct_or_udp_path()
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp, startState: ClientRuntimeState.Faulted);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, FastOptions());
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientRuntimeState.Faulted, composite.State);
            Assert.False(composite.IsUdpEnabled);
            EntryFlowDispatchException error = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            { await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080)); });
            Assert.Equal(EntryFlowFailure.Unavailable, error.Failure);
            Assert.Equal(0, primary.OpenCount); Assert.Equal(0, fallback.OpenCount);
            Assert.Equal(0, primary.UdpOpenCount);
        }
        finally { await composite.DisposeAsync(); }
    }

    [Fact]
    public async Task Primary_open_failure_fails_over_explicitly_and_recovery_switches_only_new_flows()
    {
        var createdPrimary = new List<FakeCarrierExit>();
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        var options = FastOptions();
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId,
            () => { var p = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true); createdPrimary.Add(p); return p; },
            () => fallback, options);
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientCarrierKind.QuicStream, composite.CarrierKind);
            Assert.Single(createdPrimary);
            var openGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            createdPrimary[0].OpenGate = openGate;
            ValueTask<IEntryTcpFlow> pendingOpen = composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
            Assert.True(await TlsTcpTestData.WaitUntilAsync(() => createdPrimary[0].OpenCount >= 1, TimeSpan.FromSeconds(4)));
            createdPrimary[0].State = ClientRuntimeState.Faulted;
            openGate.SetResult();
            // The first open fails and is never replayed on the fallback.
            await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => await pendingOpen);
            Assert.Equal(0, fallback.OpenCount);
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            await using (IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080)))
                Assert.Equal(1, fallback.OpenCount);
            // Bounded recovery probe creates a fresh primary session and switches only subsequent flows back.
            Assert.True(await TlsTcpTestData.WaitUntilAsync(() => composite.CarrierKind == ClientCarrierKind.QuicStream && createdPrimary.Count >= 2, TimeSpan.FromSeconds(4)));
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            await using (IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8081)))
            { }
            Assert.Equal(1, createdPrimary[^1].OpenCount);
            Assert.Equal(1, fallback.OpenCount);
            var snapshot = composite.GetSnapshot();
            Assert.True(snapshot.UsingPrimary);
            Assert.True(snapshot.PrimaryProbeCount >= 1);
        }
        finally { await composite.DisposeAsync(); }
        Assert.True(createdPrimary[0].DisposeCount >= 1);
    }

    [Fact]
    public async Task ClientHost_dispatches_SOCKS5_flow_through_fallback_and_refuses_UDP_ASSOCIATE()
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, FastOptions());
        ClientHostNode node = TlsTcpTestData.Node(new IPEndPoint(IPAddress.Loopback, 443));
        using ClientHostSecrets secrets = TlsTcpTestData.Secrets(new string('A', 43));
        await using var host = ClientHostType.Create(TlsTcpTestData.Plan(node), TlsTcpTestData.CompilePolicy(), [new ClientHostExit(TlsTcpTestData.NodeId, composite)], secrets, HostOptions());
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            await host.StartAsync(timeout.Token);
            ClientHostStatus status = host.Status;
            Assert.Equal(ClientHostState.Running, status.State);
            Assert.Equal(ClientRuntimeState.Connected, status.Exits[0].State);
            Assert.Equal(ClientCarrierKind.TlsTcp, status.Exits[0].CurrentCarrier);
            IPEndPoint proxy = host.Status.LocalProxyEndPoint!;
            await using (NetworkStream stream = (NetworkStream)await SocksConnectAsync(proxy, 1, IPAddress.Parse("203.0.113.10"), 8080, timeout.Token))
            {
                byte[] payload = Encoding.ASCII.GetBytes("socks-to-tlsTcp-fake-fallback");
                await stream.WriteAsync(payload, timeout.Token);
                byte[] echoed = await TlsTcpTestData.ReadExactlyAsync(stream, payload.Length, timeout.Token);
                Assert.Equal(payload, echoed);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("second"), timeout.Token);
                Assert.Equal("second", Encoding.ASCII.GetString(await TlsTcpTestData.ReadExactlyAsync(stream, 6, timeout.Token)));
            }
            Assert.Equal(0, primary.OpenCount);
            Assert.True(fallback.OpenCount >= 1);
            // UDP ASSOCIATE must be rejected while the active carrier is the TCP-only TLS-TCP fallback.
            using var udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await udpSocket.ConnectAsync(proxy, timeout.Token);
            NetworkStream udpStream = new(udpSocket, ownsSocket: false);
            await udpStream.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token);
            Assert.Equal(new byte[] { 5, 0 }, await ReadReplyAsync(udpStream, 2, timeout.Token));
            await udpStream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, timeout.Token);
            byte[] reply = await ReadReplyAsync(udpStream, 10, timeout.Token);
            Assert.Equal(5, reply[0]); Assert.Equal(7, reply[1]);
        }
        finally { await host.StopAsync(); }
    }

    [Theory]
    [InlineData("timeout")]
    [InlineData("failure")]
    public async Task Primary_start_timeout_or_failure_uses_fallback_before_first_flow(string failureKind)
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true)
        {
            StartFailure = failureKind == "timeout"
                ? new TimeoutException("simulated UDP start timeout")
                : new InvalidOperationException("simulated UDP handshake failure"),
        };
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, FastOptions());
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            Assert.False(composite.IsUdpEnabled);
            Assert.Equal(1, primary.StartCount);
            Assert.Equal(1, fallback.StartCount);
            Assert.Equal(0, primary.OpenCount);
            await using IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
            Assert.Equal(1, fallback.OpenCount);
            Assert.Equal(0, primary.OpenCount);
            Assert.True(composite.GetSnapshot().FailoverCount == 0);
        }
        finally { await composite.DisposeAsync(); }
    }

    [Fact]
    public async Task Primary_lost_keeps_existing_flow_on_its_carrier_and_routes_only_new_flows_to_fallback()
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true);
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, FastOptions());
        try
        {
            await composite.StartAsync();
            await using IEntryTcpFlow existing = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
            byte[] payload = Encoding.ASCII.GetBytes("existing-flow-stays-on-primary");
            await existing.WriteAsync(payload, CancellationToken.None);
            primary.State = ClientRuntimeState.Faulted;
            Assert.True(await TlsTcpTestData.WaitUntilAsync(
                () => composite.CarrierKind == ClientCarrierKind.TlsTcp && composite.State == ClientRuntimeState.Connected,
                TimeSpan.FromSeconds(4)));
            // The existing flow is neither replayed nor migrated: its bytes are still owned by the primary flow object.
            Assert.Equal(payload, await ReadFlowExactlyAsync(existing, payload.Length, CancellationToken.None));
            Assert.Equal(0, fallback.OpenCount);
            await using IEntryTcpFlow next = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
            await next.WriteAsync(Encoding.ASCII.GetBytes("new-flow"), CancellationToken.None);
            Assert.Equal("new-flow", Encoding.ASCII.GetString(await ReadFlowExactlyAsync(next, 8, CancellationToken.None)));
            Assert.Equal(1, fallback.OpenCount);
            Assert.Equal(1, primary.OpenCount);
            var snapshot = composite.GetSnapshot();
            Assert.False(snapshot.UsingPrimary);
            Assert.Equal(ClientCarrierKind.TlsTcp, snapshot.ActiveCarrier);
            Assert.True(snapshot.FailoverCount >= 1);
        }
        finally { await composite.DisposeAsync(); }
        Assert.Equal(1, fallback.DisposeCount);
        Assert.Equal(1, primary.DisposeCount);
    }

    [Fact]
    public async Task Fallback_unavailable_after_primary_loss_fails_closed_then_recovers_when_listener_returns()
    {
        var options = FastOptions();
        options = new ClientHostCompositeExitOptions
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromMilliseconds(80),
            ProbeBackoffMultiplier = 2.0,
            MaxProbeDelay = TimeSpan.FromMilliseconds(320),
            AttemptTimeout = TimeSpan.FromSeconds(2),
        };
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true);
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp, startState: ClientRuntimeState.Unavailable);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, options);
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientCarrierKind.QuicStream, composite.CarrierKind);
            // The simulated UDP listener stays down for future recovery probes.
            primary.StartState = ClientRuntimeState.Unavailable;
            primary.State = ClientRuntimeState.Faulted;
            EntryFlowDispatchException first = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            { await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080)); });
            Assert.Equal(EntryFlowFailure.Unavailable, first.Failure);
            Assert.Equal(0, fallback.OpenCount);
            Assert.True(await TlsTcpTestData.WaitUntilAsync(
                () => composite.State == ClientRuntimeState.Unavailable && fallback.StartCount >= 1,
                TimeSpan.FromSeconds(4)));
            EntryFlowDispatchException whileDown = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            { await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080)); });
            Assert.Equal(EntryFlowFailure.Unavailable, whileDown.Failure);
            // The first failed open either reached the still-active primary or was rejected by a concurrent supervisor
            // failover; neither result replays a flow or opens the fallback. Freeze the count before the UDP refusal so
            // the assertion does not depend on that scheduling.
            int primaryOpensWhileDown = primary.OpenCount;
            Assert.InRange(primaryOpensWhileDown, 0, 1);
            Assert.Equal(0, fallback.OpenCount);
            // No DIRECT path and no UDP path appear while both carriers are down.
            Assert.Throws<EntryFlowDispatchException>(() => composite.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353)).AsTask().GetAwaiter().GetResult());
            Assert.Equal(primaryOpensWhileDown, primary.OpenCount);
            Assert.Equal(0, fallback.OpenCount);
            fallback.StartState = ClientRuntimeState.Connected;
            Assert.True(await TlsTcpTestData.WaitUntilAsync(
                () => composite.State == ClientRuntimeState.Connected && composite.CarrierKind == ClientCarrierKind.TlsTcp,
                TimeSpan.FromSeconds(4)));
            await using IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
            Assert.True(fallback.OpenCount >= 1);
            var snapshot = composite.GetSnapshot();
            Assert.True(snapshot.FallbackAttemptCount >= 2);
            Assert.Equal(ClientCarrierKind.TlsTcp, snapshot.ActiveCarrier);
            Assert.False(composite.IsUdpEnabled);
        }
        finally { await composite.DisposeAsync(); }
    }

    [Fact]
    public async Task Fallback_active_does_not_probe_primary_per_flow_or_on_each_packet()
    {
        var options = new ClientHostCompositeExitOptions
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromSeconds(5),
            ProbeBackoffMultiplier = 2.0,
            MaxProbeDelay = TimeSpan.FromSeconds(10),
            AttemptTimeout = TimeSpan.FromSeconds(2),
        };
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, options);
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            for (int i = 0; i < 32; i++)
            {
                await using IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080));
                await flow.WriteAsync(new byte[] { (byte)i }, CancellationToken.None);
            }
            await Task.Delay(150);
            Assert.Equal(1, primary.StartCount);
            Assert.Equal(1, fallback.StartCount);
            Assert.Equal(32, fallback.OpenCount);
            Assert.Equal(0, primary.OpenCount);
            Assert.Equal(0, composite.GetSnapshot().PrimaryProbeCount);
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
        }
        finally { await composite.DisposeAsync(); }
    }

    [Fact]
    public async Task Start_cancellation_closes_composite_without_starting_fallback_or_allowing_open()
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true)
        {
            StartDelay = TimeSpan.FromSeconds(5),
        };
        int fallbackCreated = 0;
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary,
            () => { fallbackCreated++; return new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp); }, FastOptions());
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(40));
        try
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => composite.StartAsync(cts.Token).AsTask());
            Assert.True(await TlsTcpTestData.WaitUntilAsync(() => composite.State == ClientRuntimeState.Closed, TimeSpan.FromSeconds(2)));
            Assert.Equal(0, fallbackCreated);
            Assert.Equal(1, primary.StartCount);
            await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            { await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080)); });
            await composite.DisposeAsync();
            await composite.DisposeAsync();
            Assert.Equal(1, primary.DisposeCount);
        }
        finally { await composite.DisposeAsync(); }
    }

    [Fact]
    public async Task Real_TlsTcp_fallback_serves_an_echo_flow_after_primary_start_failure()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var echoListener = new TcpListener(TlsTcpTestData.LocalNonLoopbackIPv4(), 0);
        echoListener.Start();
        IPEndPoint echoEndpoint = (IPEndPoint)echoListener.LocalEndpoint;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = cts.Token;
        Task echoTask = Task.Run(async () =>
        {
            using Socket socket = await echoListener.AcceptSocketAsync(ct).ConfigureAwait(false);
            await using var network = new NetworkStream(socket, ownsSocket: false);
            byte[] buffer = new byte[128 * 1024];
            while (true)
            {
                int read = await network.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read == 0) break;
                await network.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            }
        }, ct);
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, TlsTcpTestData.RealStreamFactory,
            connector: new SocketTcpExitConnector(), flowWindow: 1024 * 1024, idleTimeout: TimeSpan.FromMinutes(1));
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true)
        {
            StartFailure = new IOException("UDP transport is unavailable in this test."),
        };
        TlsTcpExitSession? fallback = null;
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary,
            () => fallback = TlsTcpTestData.Session(server, cert, TlsTcpTestData.RealStreamFactory, flowWindow: 1024 * 1024, maxFlows: 8), FastOptions());
        try
        {
            await composite.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            Assert.False(composite.IsUdpEnabled);
            Assert.NotNull(fallback);
            byte[] payload = TlsTcpTestData.Payload(512 * 1024, seed: 3);
            await using IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(echoEndpoint.Address, echoEndpoint.Port), ct);
            await flow.WriteAsync(payload, ct);
            await flow.CompleteWritesAsync(ct);
            byte[] echoed = await ReadFlowExactlyAsync(flow, payload.Length, ct);
            Assert.Equal(payload, echoed);
            Assert.Equal(0, await flow.ReadAsync(new byte[1], ct));
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            await Assert.ThrowsAsync<EntryFlowDispatchException>(() => composite.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353)).AsTask());
            // Closing the real fallback must not create a DIRECT path: the next open fails closed.
            await fallback!.CloseAsync();
            EntryFlowDispatchException error = await Assert.ThrowsAsync<EntryFlowDispatchException>(() => composite.OpenTcpExitAsync(new TcpExitRequest(echoEndpoint.Address, echoEndpoint.Port), ct).AsTask());
            Assert.Equal(EntryFlowFailure.Unavailable, error.Failure);
            Assert.Equal(0, primary.OpenCount);
        }
        finally
        {
            await composite.DisposeAsync();
            cts.Cancel();
            echoListener.Stop();
            try { await echoTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        }
    }

    [Fact]
    public async Task Real_TlsTcp_fallback_multiple_flows_fail_closed_then_recover_after_server_restart()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        var echoListener = new TcpListener(TlsTcpTestData.LocalNonLoopbackIPv4(), 0);
        echoListener.Start();
        IPEndPoint echoEndpoint = (IPEndPoint)echoListener.LocalEndpoint;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = cts.Token;
        var echoTasks = new List<Task>();
        Task echoAccept = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                Socket socket;
                try { socket = await echoListener.AcceptSocketAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                catch (SocketException) when (cts.IsCancellationRequested) { break; }
                Task echo = Task.Run(async () =>
                {
                    using (socket)
                    await using (var network = new NetworkStream(socket, ownsSocket: false))
                    {
                        byte[] buffer = new byte[128 * 1024];
                        while (true)
                        {
                            int read = await network.ReadAsync(buffer, ct).ConfigureAwait(false);
                            if (read == 0) break;
                            await network.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                        }
                    }
                }, CancellationToken.None);
                lock (echoTasks) echoTasks.Add(echo);
            }
        }, CancellationToken.None);
        int port = TlsTcpTestData.ReserveLoopbackPort();
        TlsTcpTestServer? server = await TlsTcpTestServer.StartAsync(cert, TlsTcpTestData.RealStreamFactory,
            connector: new SocketTcpExitConnector(), flowWindow: 1024 * 1024, maxFlows: 8,
            idleTimeout: TimeSpan.FromMinutes(1), port: port);
        TlsTcpTestServer? replacement = null;
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true)
        {
            StartFailure = new IOException("UDP transport is unavailable in this test."),
        };
        TlsTcpExitSession? lastFallback = null;
        var options = new ClientHostCompositeExitOptions
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromMilliseconds(60),
            ProbeBackoffMultiplier = 1.5,
            MaxProbeDelay = TimeSpan.FromMilliseconds(250),
            // A cold portable TLS 1.3 handshake on Windows 10 takes about 2.5 s, so allow a bounded 6 s probe.
            AttemptTimeout = TimeSpan.FromSeconds(6),
        };
        var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary,
            () => lastFallback = TlsTcpTestData.Session(server!, cert, TlsTcpTestData.RealStreamFactory,
                flowWindow: 1024 * 1024, maxFlows: 8), options);
        async Task VerifyConcurrentFlowsAsync(int seedBase)
        {
            var flows = new List<Task>();
            for (int index = 0; index < 4; index++)
            {
                int seed = seedBase + index;
                flows.Add(Task.Run(async () =>
                {
                    await using IEntryTcpFlow flow = await composite.OpenTcpExitAsync(
                        new TcpExitRequest(echoEndpoint.Address, echoEndpoint.Port), ct).ConfigureAwait(false);
                    byte[] payload = TlsTcpTestData.Payload(384 * 1024, (byte)seed);
                    await flow.WriteAsync(payload, ct).ConfigureAwait(false);
                    await flow.CompleteWritesAsync(ct).ConfigureAwait(false);
                    Assert.Equal(payload, await ReadFlowExactlyAsync(flow, payload.Length, ct).ConfigureAwait(false));
                    Assert.Equal(0, await flow.ReadAsync(new byte[1], ct).ConfigureAwait(false));
                }, CancellationToken.None));
            }
            await Task.WhenAll(flows).ConfigureAwait(false);
        }
        try
        {
            await composite.StartAsync(ct);
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            Assert.False(composite.IsUdpEnabled);
            Assert.NotNull(lastFallback);
            // Four concurrent new flows share the one real TLS/TCP fallback session; the failed primary receives no opens.
            await VerifyConcurrentFlowsAsync(seedBase: 10);
            Assert.Equal(0, primary.OpenCount);
            Assert.True(primary.StartCount >= 1);
            // Losing the real fallback makes both carriers unavailable. No flow is replayed on a hidden path or DIRECT.
            await server!.DisposeAsync();
            server = null;
            Assert.True(await TlsTcpTestData.WaitUntilAsync(
                () => composite.State == ClientRuntimeState.Unavailable, TimeSpan.FromSeconds(5)));
            Assert.False(composite.IsUdpEnabled);
            Assert.Equal(0, primary.OpenCount);
            await Assert.ThrowsAsync<EntryFlowDispatchException>(() => composite.OpenTcpExitAsync(
                new TcpExitRequest(echoEndpoint.Address, echoEndpoint.Port), ct).AsTask());
            await Assert.ThrowsAsync<EntryFlowDispatchException>(() => composite.OpenUdpExitAsync(
                new UdpExitRequest(IPAddress.Loopback, 5353), ct).AsTask());
            // A replacement real TLS-TCP listener on the same port is discovered by the bounded background fallback probe.
            replacement = await TlsTcpTestServer.StartAsync(cert, TlsTcpTestData.RealStreamFactory,
                connector: new SocketTcpExitConnector(), flowWindow: 1024 * 1024, maxFlows: 8,
                idleTimeout: TimeSpan.FromMinutes(1), port: port);
            server = replacement;
            Assert.True(await TlsTcpTestData.WaitUntilAsync(
                () => composite.State == ClientRuntimeState.Connected && composite.CarrierKind == ClientCarrierKind.TlsTcp,
                TimeSpan.FromSeconds(12)));
            Assert.False(composite.IsUdpEnabled);
            Assert.Equal(0, primary.OpenCount);
            await VerifyConcurrentFlowsAsync(seedBase: 50);
            // Startup fallback is not counted as a recovery attempt; the successful background restart is counted.
            Assert.True(composite.GetSnapshot().FallbackAttemptCount >= 1);
            Assert.Equal(0, primary.OpenCount);
        }
        finally
        {
            await composite.DisposeAsync();
            if (server is not null) await server.DisposeAsync();
            if (replacement is not null && !ReferenceEquals(replacement, server)) await replacement.DisposeAsync();
            cts.Cancel();
            echoListener.Stop();
            try { await echoAccept.WaitAsync(TimeSpan.FromSeconds(3)); } catch (Exception) { }
            Task[] pending;
            lock (echoTasks) pending = echoTasks.ToArray();
            try { await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(3)); } catch (Exception) { }
        }
    }

    [Fact]
    public async Task Real_StreamCore_probe_failure_falls_back_to_real_TlsTcp_echo_through_ClientHost()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        await using TlsTcpTestServer server = await TlsTcpTestServer.StartAsync(cert, TlsTcpTestData.RealStreamFactory,
            flowWindow: 1024 * 1024, maxFlows: 8);
        using var udpBlackhole = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        udpBlackhole.Bind(new IPEndPoint(IPAddress.Loopback, server.EndPoint.Port));
        ClientHostNode node = TlsTcpTestData.Node(server.EndPoint);
        ClientHostPlan plan = TlsTcpTestData.Plan(node);
        using ClientHostSecrets secrets = TlsTcpTestData.Secrets(server.Token);
        var primaryOptions = new StreamCoreClientOptions
        {
            TrustRoots = [cert.Root],
            HandshakeTimeout = TimeSpan.FromMilliseconds(350),
            AdmissionTimeout = TimeSpan.FromMilliseconds(350),
        };
        var fallbackOptions = new TlsTcpClientOptions
        {
            TrustRoots = [cert.Root],
            StreamFactory = TlsTcpTestData.RealStreamFactory,
            FlowReceiveWindowBytes = 1024 * 1024,
            MaxConcurrentFlows = 8,
            FlowOpenTimeout = TimeSpan.FromSeconds(5),
        };
        var compositeOptions = new ClientHostCompositeExitOptions
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(20),
            InitialProbeDelay = TimeSpan.FromMilliseconds(250),
            ProbeBackoffMultiplier = 2.0,
            MaxProbeDelay = TimeSpan.FromSeconds(1),
            AttemptTimeout = TimeSpan.FromSeconds(1),
        };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        await using ClientHostType host = StreamCoreTcpFallbackClientHostComposer.CreateHost(
            plan, TlsTcpTestData.CompilePolicy(), secrets, primaryOptions, fallbackOptions, compositeOptions,
            HostOptions(), out IReadOnlyList<StreamCoreTcpFallbackNodeBinding> bindings);
        StreamCoreTcpFallbackNodeBinding binding = Assert.Single(bindings);
        ClientHostCompositeExit composite = binding.Composite;
        try
        {
            await host.StartAsync(timeout.Token);
            ClientHostStatus status = host.Status;
            Assert.Equal(ClientHostState.Running, status.State);
            var exitStatus = Assert.Single(status.Exits);
            Assert.Equal(ClientRuntimeState.Connected, exitStatus.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, exitStatus.CurrentCarrier);
            ClientHostCompositeSnapshot snapshot = composite.GetSnapshot();
            Assert.False(snapshot.UsingPrimary);
            Assert.Equal(ClientCarrierKind.TlsTcp, snapshot.ActiveCarrier);
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.False(composite.IsUdpEnabled);
            Assert.All(host.Status.Exits, exit => Assert.Equal(ClientCarrierKind.TlsTcp, exit.CurrentCarrier));

            IPEndPoint proxy = host.Status.LocalProxyEndPoint!;
            await using (NetworkStream stream = (NetworkStream)await SocksConnectAsync(proxy, 1, IPAddress.Parse("203.0.113.10"), 8080, timeout.Token))
            {
                byte[] payload = Encoding.ASCII.GetBytes("real-streamcore-probe-failure-to-real-tlsTcp-echo");
                await stream.WriteAsync(payload, timeout.Token);
                Assert.Equal(payload, await TlsTcpTestData.ReadExactlyAsync(stream, payload.Length, timeout.Token));
                await stream.WriteAsync(Encoding.ASCII.GetBytes("second"), timeout.Token);
                Assert.Equal("second", Encoding.ASCII.GetString(await TlsTcpTestData.ReadExactlyAsync(stream, 6, timeout.Token)));
            }
            Assert.True(server.Connector.Calls >= 1);

            using var udpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await udpSocket.ConnectAsync(proxy, timeout.Token);
            NetworkStream udpStream = new(udpSocket, ownsSocket: false);
            await udpStream.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token);
            Assert.Equal(new byte[] { 5, 0 }, await ReadReplyAsync(udpStream, 2, timeout.Token));
            await udpStream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, timeout.Token);
            byte[] reply = await ReadReplyAsync(udpStream, 10, timeout.Token);
            Assert.Equal(5, reply[0]); Assert.Equal(7, reply[1]);

            // Background recovery probes keep trying the UDP primary, fail against the black hole, and never
            // displace the active TLS-TCP carrier or replay/migrate the established flow.
            Assert.True(await TlsTcpTestData.WaitUntilAsync(() => composite.GetSnapshot().PrimaryProbeCount >= 1, TimeSpan.FromSeconds(8)));
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            Assert.False(composite.GetSnapshot().UsingPrimary);
            await using (NetworkStream next = (NetworkStream)await SocksConnectAsync(proxy, 1, IPAddress.Parse("203.0.113.11"), 8080, timeout.Token))
            {
                byte[] payload = Encoding.ASCII.GetBytes("new-flow-after-recovery-probe");
                await next.WriteAsync(payload, timeout.Token);
                Assert.Equal(payload, await TlsTcpTestData.ReadExactlyAsync(next, payload.Length, timeout.Token));
            }
            Assert.True(server.Connector.Calls >= 2);
            Assert.Equal(ClientCarrierKind.TlsTcp, Assert.Single(host.Status.Exits).CurrentCarrier);
        }
        finally
        {
            await host.StopAsync();
        }
    }
}
