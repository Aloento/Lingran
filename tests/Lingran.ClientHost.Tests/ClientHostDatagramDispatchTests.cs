using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.ClientHost.Tests;

public sealed class ClientHostDatagramDispatchTests
{
    private static async Task<(ClientHost Host, TestDatagramExit Direct)> CreateHostAsync(
        TestPolicyKind policy = TestPolicyKind.RouteAll, bool udp = true, bool icmp = true)
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostPlan plan = ClientHostTestData.LoadPlan(port);
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        var direct = new TestDatagramExit { IsUdpEnabled = udp, IsIcmpEnabled = icmp };
        ClientHost host = ClientHost.Create(
            plan,
            ClientHostTestData.CompilePolicy(policy),
            [new ClientHostExit(ClientHostTestData.NodeId, direct)],
            secretResult.GetSecretsOrThrow(),
            ClientHostTestData.CreateOptions());
        return (host, direct);
    }

    [Fact]
    public async Task Tun_udp_dispatch_passes_both_endpoints_and_roundtrips()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        (ClientHost host, TestDatagramExit direct) = await CreateHostAsync();
        await using (host)
        {
            await host.StartAsync(timeout.Token);
            var source = new IPEndPoint(IPAddress.Parse("10.77.0.1"), 53000);
            var destination = new IPEndPoint(IPAddress.Parse("203.0.113.10"), 5353);
            await using IEntryUdpFlow flow = await host.DispatchTunUdpAsync(source, destination, timeout.Token);
            Assert.Equal(destination.Address, Assert.Single(direct.UdpRequests).DestinationAddress);
            Assert.Equal(5353, direct.UdpRequests.First().DestinationPort);
            byte[] payload = "tun-udp"u8.ToArray();
            await flow.SendAsync(payload, timeout.Token);
            EntryDatagram? received = await flow.ReceiveAsync(timeout.Token);
            Assert.NotNull(received);
            Assert.Equal(payload, received.Value.Payload.ToArray());
        }
    }

    [Fact]
    public async Task Tun_udp_dispatch_denies_blocked_policy_and_wrong_family()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        (ClientHost host, TestDatagramExit direct) = await CreateHostAsync(TestPolicyKind.BlockAll);
        await using (host)
        {
            await host.StartAsync(timeout.Token);
            EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
                await host.DispatchTunUdpAsync(
                    new IPEndPoint(IPAddress.Parse("10.77.0.1"), 53000),
                    new IPEndPoint(IPAddress.Parse("203.0.113.10"), 5353),
                    timeout.Token));
            Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
            Assert.Equal(0, direct.OpenUdpCalls);
            EntryFlowDispatchException mismatch = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
                await host.DispatchTunUdpAsync(
                    new IPEndPoint(IPAddress.IPv6Loopback, 53000),
                    new IPEndPoint(IPAddress.Parse("203.0.113.10"), 5353),
                    timeout.Token));
            Assert.Equal(EntryFlowFailure.InvalidTarget, mismatch.Failure);
        }
    }

    [Fact]
    public async Task Tun_icmp_dispatch_echoes_ipv4_and_ipv6_through_capable_exit()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        (ClientHost host, TestDatagramExit direct) = await CreateHostAsync();
        await using (host)
        {
            await host.StartAsync(timeout.Token);
            byte[] payload = [1, 2, 3, 4, 5];
            await using IEntryIcmpFlow v4 = await host.DispatchTunIcmpAsync(
                new IPEndPoint(IPAddress.Parse("10.77.0.1"), 0), IPAddress.Parse("203.0.113.10"), timeout.Token);
            ReadOnlyMemory<byte>? reply = await v4.EchoAsync(payload, timeout.Token);
            Assert.Equal(payload, reply!.Value.ToArray());
            await using IEntryIcmpFlow v6 = await host.DispatchTunIcmpAsync(
                new IPEndPoint(IPAddress.Parse("fd00::1"), 0), IPAddress.Parse("2001:db8::10"), timeout.Token);
            reply = await v6.EchoAsync(payload, timeout.Token);
            Assert.Equal(payload, reply!.Value.ToArray());
            IcmpExitRequest[] icmpRequests = direct.IcmpRequests.ToArray();
            Assert.Equal(2, icmpRequests.Length);
            Assert.Equal(IPAddress.Parse("203.0.113.10"), icmpRequests[0].DestinationAddress);
            Assert.Equal(IPAddress.Parse("2001:db8::10"), icmpRequests[1].DestinationAddress);
        }
    }

    [Fact]
    public async Task Tun_icmp_dispatch_requires_capable_exit_and_policy_permission()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        (ClientHost host, TestDatagramExit direct) = await CreateHostAsync(icmp: false);
        await using (host)
        {
            await host.StartAsync(timeout.Token);
            EntryFlowDispatchException unavailable = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
                await host.DispatchTunIcmpAsync(
                    new IPEndPoint(IPAddress.Parse("10.77.0.1"), 0), IPAddress.Parse("203.0.113.10"), timeout.Token));
            Assert.Equal(EntryFlowFailure.Unavailable, unavailable.Failure);
            Assert.Equal(0, direct.OpenIcmpCalls);
        }
        (ClientHost blockedHost, TestDatagramExit blockedDirect) = await CreateHostAsync(TestPolicyKind.BlockAll);
        await using (blockedHost)
        {
            await blockedHost.StartAsync(timeout.Token);
            EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
                await blockedHost.DispatchTunIcmpAsync(
                    new IPEndPoint(IPAddress.Parse("10.77.0.1"), 0), IPAddress.Parse("203.0.113.10"), timeout.Token));
            Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
            Assert.Equal(0, blockedDirect.OpenIcmpCalls);
        }
    }
}

internal sealed class TestDatagramExit : IClientHostDirectTcpExit, IClientHostDirectUdpExit, IClientHostDirectIcmpExit
{
    private int _state = (int)ClientRuntimeState.Idle;
    public string NodeId => ClientHostTestData.NodeId;
    public ClientCarrierKind CarrierKind => ClientCarrierKind.QuicStream;
    public ClientRuntimeState State { get => (ClientRuntimeState)Volatile.Read(ref _state); set => Volatile.Write(ref _state, (int)value); }
    public bool IsUdpEnabled { get; set; } = true;
    public bool IsIcmpEnabled { get; set; } = true;
    public ConcurrentQueue<UdpExitRequest> UdpRequests { get; } = new();
    public ConcurrentQueue<IcmpExitRequest> IcmpRequests { get; } = new();
    public int OpenUdpCalls => Volatile.Read(ref _openUdpCalls);
    public int OpenIcmpCalls => Volatile.Read(ref _openIcmpCalls);
    private int _openUdpCalls;
    private int _openIcmpCalls;

    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        State = ClientRuntimeState.Connected;
        return ValueTask.CompletedTask;
    }

    public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException();

    public ValueTask<IEntryUdpFlow> OpenUdpExitAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _openUdpCalls);
        UdpRequests.Enqueue(request);
        return ValueTask.FromResult<IEntryUdpFlow>(new EchoUdpFlow());
    }

    public ValueTask<IEntryIcmpFlow> OpenIcmpExitAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Interlocked.Increment(ref _openIcmpCalls);
        IcmpRequests.Enqueue(request);
        return ValueTask.FromResult<IEntryIcmpFlow>(new EchoIcmpFlow());
    }

    public ValueTask CloseAsync() { State = ClientRuntimeState.Closed; return ValueTask.CompletedTask; }
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    private sealed class EchoUdpFlow : IEntryUdpFlow
    {
        private readonly ConcurrentQueue<byte[]> _echo = new();
        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _echo.Enqueue(datagram.ToArray());
            return ValueTask.CompletedTask;
        }
        public ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<EntryDatagram?>(_echo.TryDequeue(out byte[]? value) ? new EntryDatagram(value) : null);
        }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class EchoIcmpFlow : IEntryIcmpFlow
    {
        public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult<ReadOnlyMemory<byte>?>(payload.ToArray());
        }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
