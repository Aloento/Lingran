using System.Net;
using System.Net.Sockets;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.Policy;

namespace Lingran.ClientHost.Tests;

public sealed class ClientHostDirectExitTests
{
    [Fact]
    public async Task Socks5_connect_echoes_through_the_injected_direct_exit()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        ClientHostStatus status = build.Host.Status;
        Assert.Equal(ClientHostState.Running, status.State);
        Assert.Equal(build.Port, status.LocalProxyEndPoint!.Port);
        ClientHostExitStatus exit = Assert.Single(status.Exits);
        Assert.Equal(ClientHostTestData.NodeId, exit.NodeId);
        Assert.Equal(ClientRuntimeState.Connected, exit.State);
        Assert.Equal(ClientCarrierKind.StreamCore, exit.CurrentCarrier);
        Assert.Equal(ExitHealth.Healthy, exit.Health);
        Assert.Equal(1, build.Factory.StartCalls);
        Assert.Equal(1, build.Resolver.Calls);

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        byte[] payload = ClientHostWireClient.CreatePayload(8193);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);
        }

        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Equal(payload.Length, build.Factory.EchoedBytes);
        TcpExitRequest destination = Assert.IsType<TcpExitRequest>(build.Factory.LastExitRequest);
        Assert.Equal(IPAddress.Parse(ClientHostTestData.TestDestination), destination.DestinationAddress);
        Assert.Equal(ClientHostTestData.TestDestinationPort, destination.DestinationPort);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Http_connect_echoes_and_preserves_a_half_close()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        string authority = ClientHostTestData.TestDestination + ":" + ClientHostTestData.TestDestinationPort;

        (TcpClient client, string header) = await ClientHostWireClient.HttpConnectAsync(build.Port, authority, cancellationToken);
        byte[] payload = ClientHostWireClient.CreatePayload(6000);
        using (client)
        {
            Assert.StartsWith("HTTP/1.1 200 Connection Established\r\n", header);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            client.Client.Shutdown(SocketShutdown.Send);
            byte[] echoed = await ClientHostWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(payload, echoed);
        }

        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Equal(payload.Length, build.Factory.EchoedBytes);
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.LastAcceptedFlow is { IsClosed: true }, TimeSpan.FromSeconds(3)));
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Socks5_entry_sends_a_numeric_ipv6_destination_in_the_exit_request()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        IPAddress destination = IPAddress.Parse("2001:db8::10");
        const int destinationPort = 8443;

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, destination, destinationPort: destinationPort, cancellationToken: cancellationToken);
        using (client)
            Assert.Equal(0, reply);

        TcpExitRequest request = Assert.IsType<TcpExitRequest>(build.Factory.LastExitRequest);
        Assert.Equal(AddressFamily.InterNetworkV6, request.DestinationAddress.AddressFamily);
        Assert.Equal(destination, request.DestinationAddress);
        Assert.Equal(destinationPort, request.DestinationPort);
        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Theory]
    [InlineData(TcpExitStatus.Denied, (byte)2)]
    [InlineData(TcpExitStatus.ConnectionRefused, (byte)3)]
    [InlineData(TcpExitStatus.ConnectFailed, (byte)3)]
    [InlineData(TcpExitStatus.Timeout, (byte)6)]
    [InlineData(TcpExitStatus.LimitExceeded, (byte)3)]
    [InlineData(TcpExitStatus.InvalidRequest, (byte)8)]
    [InlineData(TcpExitStatus.Unavailable, (byte)3)]
    public async Task Socks5_entry_maps_direct_exit_failures_to_fixed_replies(
        TcpExitStatus exitStatus, byte expectedReply)
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        build.Factory.ExitStatus = exitStatus;

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: timeout.Token);
        using (client)
        {
            if (reply != expectedReply)
            {
                Assert.Fail($"Expected SOCKS5 reply {expectedReply}, but got {reply} for {exitStatus}. "
                    + $"ClientHost diagnostic: {build.Host.LastTcpDispatchDiagnostic ?? "<none>"}");
            }
        }

        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Equal(0, build.Factory.EchoedBytes);
        Assert.Null(build.Factory.LastAcceptedFlow);
        Assert.Empty(build.Factory.ServerErrors);
        Assert.Equal(ClientRuntimeState.Connected, build.Host.Status.Exits[0].State);
    }

    [Fact]
    public async Task Exit_status_is_awaited_before_the_entry_replies()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        TaskCompletionSource gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        build.Factory.ExitStatus = TcpExitStatus.Denied;
        build.Factory.ExitStatusGate = gate;
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        Task<(TcpClient Client, byte Reply)> pending = ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: timeout.Token);
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.LastAcceptedFlow is null && build.Factory.AcceptedFlowCount == 0, TimeSpan.FromMilliseconds(250)));
        Assert.False(pending.IsCompleted);

        gate.SetResult();
        (TcpClient client, byte reply) = await pending;
        using (client)
            Assert.Equal(2, reply);
        Assert.Equal(1, build.Factory.AcceptedFlowCount);
    }

    [Theory]
    [InlineData(ClientRuntimeState.Closed, "client_host.no_eligible_carrier")]
    [InlineData(ClientRuntimeState.Faulted, "client_host.authentication_or_security_fault")]
    public async Task Start_refuses_without_a_connected_direct_exit(ClientRuntimeState state, string expectedCode)
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        build.Factory.State = state;

        ClientHostStartException failure = await Assert.ThrowsAsync<ClientHostStartException>(() => build.Host.StartAsync());

        Assert.Equal(expectedCode, failure.Code);
        Assert.Equal(ClientHostState.Faulted, build.Host.Status.State);
        Assert.Null(build.Host.Status.LocalProxyEndPoint);
        Assert.Equal(1, build.Factory.StartCalls);
        Assert.Equal(1, build.Factory.CloseCalls);
        EntryFlowDispatchException dispatch = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await build.Host.DispatchTcpAsync(TcpRequest(build.Port), CancellationToken.None));
        Assert.Equal(EntryFlowFailure.Unavailable, dispatch.Failure);
    }

    [Fact]
    public async Task Stop_closes_the_direct_exit_and_releases_the_loopback_port()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();

        await build.Host.StopAsync();

        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
        Assert.Equal(1, build.Factory.CloseCalls);
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await build.Host.DispatchTcpAsync(TcpRequest(build.Port), CancellationToken.None));
    }

    [Fact]
    public async Task Blocked_policy_never_calls_the_direct_exit()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(TestPolicyKind.BlockAll);
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(2, reply);

        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
    }

    [Fact]
    public async Task DispatchUdp_fails_closed_because_the_thin_profile_carries_no_datagrams()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        EntryFlowRequest request = new(
            EntryProtocol.Socks5UdpAssociate,
            EntryTransportProtocol.Udp,
            EntryDestination.FromAddress(IPAddress.Parse(ClientHostTestData.TestDestination), 53),
            new IPEndPoint(IPAddress.Loopback, 41000),
            new IPEndPoint(IPAddress.Loopback, build.Port));

        EntryFlowDispatchException failure = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => await build.Host.DispatchUdpAsync(request, timeout.Token));

        Assert.Equal(EntryFlowFailure.Unavailable, failure.Failure);
        Assert.Contains("unavailable", failure.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
    }

    [Fact]
    public async Task Socks5_udp_associate_is_refused_by_the_entry_without_a_flow()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: 53,
            command: 3,
            cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(7, reply); // Entry rejects UDP ASSOCIATE with command-not-supported when disabled.

        Assert.Equal(0, build.Factory.AcceptedFlowCount);
    }

    [Fact]
    public async Task Tun_dispatch_opens_an_entry_flow_for_numeric_ipv4_tcp_and_echoes_bytes()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        var source = new IPEndPoint(IPAddress.Parse("10.77.0.1"), 40000);
        var destination = new IPEndPoint(IPAddress.Parse("203.0.113.10"), 443);

        IEntryTcpFlow flow = await build.Host.DispatchTunTcpAsync(source, destination, cancellationToken);
        await using (flow)
        {
            TcpExitRequest request = Assert.IsType<TcpExitRequest>(build.Factory.LastExitRequest);
            Assert.Equal(destination.Address, request.DestinationAddress);
            Assert.Equal(destination.Port, request.DestinationPort);
            Assert.Equal(1, build.Factory.AcceptedFlowCount);
            byte[] payload = ClientHostWireClient.CreatePayload(4097);
            await flow.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            int received = 0;
            while (received < echoed.Length)
                received += await flow.ReadAsync(echoed.AsMemory(received), cancellationToken);
            Assert.Equal(payload, echoed);
            Assert.Equal(payload.Length, build.Factory.EchoedBytes);
        }
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Tun_dispatch_opens_an_entry_flow_for_numeric_ipv6_tcp_and_echoes_bytes()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        var source = new IPEndPoint(IPAddress.Parse("fd00::1"), 40000);
        var destination = new IPEndPoint(IPAddress.Parse("2001:db8::10"), 443);

        IEntryTcpFlow flow = await build.Host.DispatchTunTcpAsync(source, destination, cancellationToken);
        await using (flow)
        {
            TcpExitRequest request = Assert.IsType<TcpExitRequest>(build.Factory.LastExitRequest);
            Assert.Equal(destination.Address, request.DestinationAddress);
            Assert.Equal(destination.Port, request.DestinationPort);
            Assert.Equal(1, build.Factory.AcceptedFlowCount);
            byte[] payload = ClientHostWireClient.CreatePayload(4099);
            await flow.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            int received = 0;
            while (received < echoed.Length)
                received += await flow.ReadAsync(echoed.AsMemory(received), cancellationToken);
            Assert.Equal(payload, echoed);
            Assert.Equal(payload.Length, build.Factory.EchoedBytes);
        }
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Connected_direct_exit_endpoints_are_reported_only_while_the_exit_is_connected()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        build.Factory.ConnectedRemoteEndPoint = new IPEndPoint(IPAddress.Parse("203.0.113.50"), 9443);
        await build.Host.StartAsync();

        IPEndPoint endpoint = Assert.Single(build.Host.GetConnectedDirectExitEndPoints());
        Assert.Equal(new IPEndPoint(IPAddress.Parse("203.0.113.50"), 9443), endpoint);
        Assert.NotSame(build.Factory.ConnectedRemoteEndPoint, endpoint);

        await build.Host.StopAsync();
        Assert.Empty(build.Host.GetConnectedDirectExitEndPoints());
    }

    [Theory]
    [InlineData("10.77.0.1", "2001:db8::10", 443)]
    [InlineData("10.77.0.1", "203.0.113.10", 0)]
    [InlineData("::1", "203.0.113.10", 443)]
    public async Task Tun_dispatch_rejects_invalid_numeric_targets_without_calling_the_exit(
        string sourceAddress, string destinationAddress, int destinationPort)
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();

        EntryFlowDispatchException failure = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
            await build.Host.DispatchTunTcpAsync(
                new IPEndPoint(IPAddress.Parse(sourceAddress), 40000),
                new IPEndPoint(IPAddress.Parse(destinationAddress), destinationPort)));

        Assert.Equal(EntryFlowFailure.InvalidTarget, failure.Failure);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
    }

    private static EntryFlowRequest TcpRequest(int port) => new(
        EntryProtocol.Socks5Connect,
        EntryTransportProtocol.Tcp,
        EntryDestination.FromAddress(
            IPAddress.Parse(ClientHostTestData.TestDestination),
            ClientHostTestData.TestDestinationPort),
        new IPEndPoint(IPAddress.Loopback, 41000),
        new IPEndPoint(IPAddress.Loopback, port));
}