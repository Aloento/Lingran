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
    public TaskCompletionSource? OpenGate { get; set; }
    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref StartCount);
        cancellationToken.ThrowIfCancellationRequested();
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
            Health = new ExitHealthSnapshot([new ExitObservation(T1TestData.NodeId, ExitHealth.Healthy, TimeSpan.FromMilliseconds(1), 1.0)]),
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
        FakeCarrierExit primary = new(T1TestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true);
        var composite = new ClientHostCompositeExit(T1TestData.NodeId,
            () => { primaryCreated++; return primary; },
            () => { fallbackCreated++; return new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.TlsTcp); },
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
    public async Task Primary_unavailable_uses_T1_fallback_and_udp_fails_closed()
    {
        var primary = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.TlsTcp);
        var composite = new ClientHostCompositeExit(T1TestData.NodeId, () => primary, () => fallback, FastOptions());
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
        var primary = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.TlsTcp, startState: ClientRuntimeState.Faulted);
        var composite = new ClientHostCompositeExit(T1TestData.NodeId, () => primary, () => fallback, FastOptions());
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
        var fallback = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.TlsTcp);
        var options = FastOptions();
        var composite = new ClientHostCompositeExit(T1TestData.NodeId,
            () => { var p = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true); createdPrimary.Add(p); return p; },
            () => fallback, options);
        try
        {
            await composite.StartAsync();
            Assert.Equal(ClientCarrierKind.QuicStream, composite.CarrierKind);
            Assert.Single(createdPrimary);
            createdPrimary[0].State = ClientRuntimeState.Faulted;
            // The first open fails and is never replayed on the fallback.
            await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            { await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080)); });
            Assert.Equal(0, fallback.OpenCount);
            Assert.Equal(ClientRuntimeState.Connected, composite.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
            await using (IEntryTcpFlow flow = await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080)))
                Assert.Equal(1, fallback.OpenCount);
            // Bounded recovery probe creates a fresh primary session and switches only subsequent flows back.
            Assert.True(await T1TestData.WaitUntilAsync(() => composite.CarrierKind == ClientCarrierKind.QuicStream && createdPrimary.Count >= 2, TimeSpan.FromSeconds(4)));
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
        var primary = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.QuicStream, udpEnabled: true, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(T1TestData.NodeId, ClientCarrierKind.TlsTcp);
        var composite = new ClientHostCompositeExit(T1TestData.NodeId, () => primary, () => fallback, FastOptions());
        ClientHostNode node = T1TestData.Node(new IPEndPoint(IPAddress.Loopback, 443));
        using ClientHostSecrets secrets = T1TestData.Secrets(new string('A', 43));
        await using var host = ClientHostType.Create(T1TestData.Plan(node), T1TestData.CompilePolicy(), [new ClientHostExit(T1TestData.NodeId, composite)], secrets, HostOptions());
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
                byte[] payload = Encoding.ASCII.GetBytes("socks-to-t1-fake-fallback");
                await stream.WriteAsync(payload, timeout.Token);
                byte[] echoed = await T1TestData.ReadExactlyAsync(stream, payload.Length, timeout.Token);
                Assert.Equal(payload, echoed);
                await stream.WriteAsync(Encoding.ASCII.GetBytes("second"), timeout.Token);
                Assert.Equal("second", Encoding.ASCII.GetString(await T1TestData.ReadExactlyAsync(stream, 6, timeout.Token)));
            }
            Assert.Equal(0, primary.OpenCount);
            Assert.True(fallback.OpenCount >= 1);
            // UDP ASSOCIATE must be rejected while the active carrier is the TCP-only T1 fallback.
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
}
