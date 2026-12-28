using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ClientHost.Tests;

public sealed class ClientHostUdpExitTests
{
    private static readonly TimeSpan PollTimeout = TimeSpan.FromSeconds(8);
    private static readonly IPAddress Ipv4DocumentationAddress = IPAddress.Parse("198.51.100.10");
    private static readonly IPAddress Ipv4DocumentationAddressB = IPAddress.Parse("198.51.100.11");
    private static readonly IPAddress Ipv6DocumentationAddress = IPAddress.Parse("2001:db8::10");

    private static RealExitTestCarrierFactory CreateMappedFactory(UdpExitServiceOptions? udpOptions = null)
    {
        var factory = new RealExitTestCarrierFactory(udpOptions: udpOptions);
        factory.UdpConnector.MapRequest = request => new UdpExitRequest(
            request.DestinationAddress.AddressFamily == AddressFamily.InterNetwork
                ? IPAddress.Loopback
                : IPAddress.IPv6Loopback,
            request.DestinationPort);
        factory.TcpConnector.MapRequest = request => new TcpExitRequest(
            request.DestinationAddress.AddressFamily == AddressFamily.InterNetwork
                ? IPAddress.Loopback
                : IPAddress.IPv6Loopback,
            request.DestinationPort);
        return factory;
    }

    private static Task<RealExitHostBuild> CreateMappedHostAsync(
        TestPolicyKind policyKind = TestPolicyKind.RouteAll,
        ClientHostOptions? options = null,
        RealExitTestCarrierFactory? factory = null)
        => RealExitTestHost.CreateAsync(policyKind, options, factory ?? CreateMappedFactory());

    private static async Task WaitForAsync(Func<bool> condition, string because)
    {
        Assert.True(await ClientHostTestData.WaitUntilAsync(condition, PollTimeout), because);
    }

    private static string DescribeUdpState(RealExitHostBuild build)
    {
        UdpExitService? exit = build.Factory.LastUdpService;
        string stats = exit is null ? "no exit service" : exit.Statistics.ToString();
        string errors = string.Join(" | ", build.Factory.ServerErrors.Select(error => error.ToString()));
        Ts1Session? session = build.Factory.LastServerSession;
        string pending = session is null ? "no session" :
            string.Join(",", session.PendingAcceptFlows.Select(item => item.FlowId + ":" + item.Kind));
        return $"UdpExitService: {stats}; LastError={exit?.LastError}; UdpCalls={build.Factory.Authorizer.UdpCalls}; " +
            $"ConnectorCalls={build.Factory.UdpConnector.Calls}; ConnectCalls={build.Factory.ConnectCalls}; ServerErrors={errors}; " +
            $"SessionClosed={session?.IsClosed}; Pending={pending}; ClientSends={build.Factory.LastClientConnection?.SendCount}; " +
            $"HostStatus={build.Host.Status}";
    }

    [Fact]
    public async Task Tcp_echo_works_through_real_exit_harness()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using RealExitHostBuild build = await CreateMappedHostAsync();
        build.Factory.Authorizer.AllowTcp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackTcpEchoServer echo = ExitLoopbackTcpEchoServer.Start();
        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, Ipv4DocumentationAddress, destinationPort: echo.EndPoint.Port, cancellationToken: ct);
        using (client)
        {
            Assert.True(reply == 0, "TCP SOCKS5 reply=" + reply + "; " + DescribeUdpState(build) +
                $"; TcpCalls={build.Factory.Authorizer.TcpCalls}; TcpConnectorCalls={build.Factory.TcpConnector.Calls}; " +
                $"LastTcpError={build.Factory.LastTcpService?.LastError}; TcpStats={build.Factory.LastTcpService?.Statistics}");
            byte[] payload = System.Text.Encoding.ASCII.GetBytes("real-exit-tcp-echo");
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, ct);
            byte[] replyPayload = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, replyPayload, ct);
            Assert.Equal(payload, replyPayload);
        }
        Assert.Equal(1, build.Factory.TcpConnector.Calls);
        Assert.Equal(1, build.Factory.Authorizer.TcpCalls);
        Assert.Equal(new TcpExitRequest(Ipv4DocumentationAddress, echo.EndPoint.Port),
            Assert.Single(build.Factory.TcpConnector.Requests));
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Socks5_udp_associate_relays_ipv4_datagrams_to_multiple_destinations_through_real_ts1_exit()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = timeout.Token;
        await using RealExitHostBuild build = await CreateMappedHostAsync();
        build.Factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echoA = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        await using ExitLoopbackUdpEchoServer echoB = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService exit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);

        byte[] payloadA = System.Text.Encoding.ASCII.GetBytes("socks5-udp-ipv4-echo-a");
        byte[] payloadB = System.Text.Encoding.ASCII.GetBytes("socks5-udp-ipv4-echo-b");
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            await association.SendAsync(Ipv4DocumentationAddress, echoA.EndPoint.Port, payloadA, ct);
            await association.SendAsync(Ipv4DocumentationAddressB, echoB.EndPoint.Port, payloadB, ct);

            var expected = new Dictionary<int, (byte[] Payload, IPAddress Address)>
            {
                [echoA.EndPoint.Port] = (payloadA, Ipv4DocumentationAddress),
                [echoB.EndPoint.Port] = (payloadB, Ipv4DocumentationAddressB),
            };
            for (int index = 0; index < 2; index++)
            {
                Socks5UdpReply reply = await association.ReceiveAsync(ct);
                Assert.True(expected.Remove(reply.Port, out (byte[] Payload, IPAddress Address) entry),
                    $"Unexpected SOCKS5 UDP reply source port {reply.Port}.");
                Assert.Equal(entry.Address, reply.Address);
                Assert.Equal(entry.Payload, reply.Payload);
            }
            Assert.Empty(expected);

            // 65507 bytes is the largest UDP payload for IPv4. The SOCKS5 UDP header is 10
            // bytes, so 65497 is the largest payload accepted by the default entry limit.
            byte[] boundary = ClientHostWireClient.CreatePayload(65_497);
            await association.SendAsync(Ipv4DocumentationAddress, echoA.EndPoint.Port, boundary, ct);
            Socks5UdpReply boundaryReply = await association.ReceiveAsync(ct);
            Assert.Equal(Ipv4DocumentationAddress, boundaryReply.Address);
            Assert.Equal(echoA.EndPoint.Port, boundaryReply.Port);
            Assert.Equal(boundary, boundaryReply.Payload);

            Assert.Equal(2, build.Factory.UdpConnector.Calls);
            Assert.Equal(2, build.Factory.Authorizer.UdpCalls);
            Assert.Equal(new UdpExitRequest(Ipv4DocumentationAddress, echoA.EndPoint.Port), build.Factory.UdpConnector.Requests[0]);
            Assert.Equal(new UdpExitRequest(Ipv4DocumentationAddressB, echoB.EndPoint.Port), build.Factory.UdpConnector.Requests[1]);
            Assert.Equal(1, build.Factory.ConnectCalls);
            Assert.Equal(2L, exit.Statistics.AcceptedFlows);
            Assert.Equal(2L, exit.Statistics.CompletedFlows + exit.Statistics.ActiveFlows);
            Assert.Equal(0L, exit.Statistics.RefusedFlows);
            Assert.Equal(0L, exit.Statistics.RejectedFlows);
            Assert.Empty(build.Factory.ServerErrors);
            Assert.Null(exit.LastError);
        }
        finally
        {
            association.Dispose();
        }

        await WaitForAsync(
            () => exit.Statistics.CompletedFlows == 2 && exit.Statistics.ActiveFlows == 0,
            "Closing the SOCKS5 control connection did not complete and dispose both UDP exit flows.");
        Assert.Equal(3L, exit.Statistics.DatagramsToDestination);
        Assert.Equal(3L, exit.Statistics.DatagramsFromDestination);
        Assert.Equal(0L, exit.Statistics.DroppedDatagrams);
        Assert.Equal(2, build.Factory.UdpConnector.Calls);
        Assert.Equal(2, build.Factory.UdpConnector.OpenedConnections);
        Assert.Equal(2, build.Factory.UdpConnector.DisposedConnections);
        Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
        Assert.Equal(2, build.Factory.Authorizer.UdpCalls);
        Assert.Empty(build.Factory.ServerErrors);
        Assert.Null(exit.LastError);
    }

    [Fact]
    public async Task Socks5_udp_associate_relays_ipv6_datagram_through_real_ts1_exit_to_loopback_echo()
    {
        if (!Socket.OSSupportsIPv6)
            return;
        ExitLoopbackUdpEchoServer ipv6Echo;
        try
        {
            ipv6Echo = ExitLoopbackUdpEchoServer.Start(IPAddress.IPv6Loopback);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressFamilyNotSupported
            or SocketError.ProtocolNotSupported or SocketError.AddressNotAvailable)
        {
            return;
        }
        await using (ipv6Echo)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            CancellationToken ct = timeout.Token;
            await using RealExitHostBuild build = await CreateMappedHostAsync();
            build.Factory.Authorizer.AllowUdp = true;
            await build.Host.StartAsync(ct);
            UdpExitService exit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);
            byte[] payload = System.Text.Encoding.ASCII.GetBytes("socks5-udp-ipv6-echo");
            Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
            try
            {
                await association.SendAsync(Ipv6DocumentationAddress, ipv6Echo.EndPoint.Port, payload, ct);
                Socks5UdpReply? received = await association.TryReceiveAsync(TimeSpan.FromSeconds(3), ct);
                Assert.True(received is not null, DescribeUdpState(build));
                Socks5UdpReply reply = received!;
                Assert.Equal(Ipv6DocumentationAddress, reply.Address);
                Assert.Equal(ipv6Echo.EndPoint.Port, reply.Port);
                Assert.Equal(payload, reply.Payload);
                Assert.Equal(1, build.Factory.UdpConnector.Calls);
                var expected = new UdpExitRequest(Ipv6DocumentationAddress, ipv6Echo.EndPoint.Port);
                Assert.Equal(expected, Assert.Single(build.Factory.UdpConnector.Requests));
                Assert.Equal(1L, exit.Statistics.AcceptedFlows);
                Assert.Equal(0L, exit.Statistics.RejectedFlows);
            }
            finally
            {
                association.Dispose();
            }

            await WaitForAsync(
                () => exit.Statistics.CompletedFlows == 1 && exit.Statistics.ActiveFlows == 0,
                "Closing the IPv6 UDP association did not complete and dispose the exit flow.");
            Assert.Equal(1L, exit.Statistics.DatagramsToDestination);
            Assert.Equal(1L, exit.Statistics.DatagramsFromDestination);
            Assert.Equal(0L, exit.Statistics.DroppedDatagrams);
            Assert.Equal(1, build.Factory.UdpConnector.OpenedConnections);
            Assert.Equal(1, build.Factory.UdpConnector.DisposedConnections);
            Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
            Assert.Empty(build.Factory.ServerErrors);
            Assert.Null(exit.LastError);
        }
    }

    [Fact]
    public async Task Tcp_and_multiple_udp_flows_share_one_ts1_session_and_complete_concurrently()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        CancellationToken ct = timeout.Token;
        await using RealExitHostBuild build = await CreateMappedHostAsync();
        build.Factory.Authorizer.AllowTcp = true;
        build.Factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackTcpEchoServer tcpEcho = ExitLoopbackTcpEchoServer.Start();
        await using ExitLoopbackUdpEchoServer udpEchoA = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        await using ExitLoopbackUdpEchoServer udpEchoB = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        TcpExitService tcpExit = Assert.IsType<TcpExitService>(build.Factory.LastTcpService);
        UdpExitService udpExit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);
        Socks5UdpTestAssociation? association = null;
        try
        {
            (TcpClient tcpClient, byte reply) = await ClientHostWireClient.Socks5Async(
                build.Port, Ipv4DocumentationAddress, destinationPort: tcpEcho.EndPoint.Port, cancellationToken: ct);
            using (tcpClient)
            {
                Assert.True(reply == 0, "TCP SOCKS5 reply=" + reply + "; " + DescribeUdpState(build));
                NetworkStream tcpStream = tcpClient.GetStream();
                byte[] tcpWarmup = Encoding.ASCII.GetBytes("udp-entry-concurrent-tcp-warmup");
                await tcpStream.WriteAsync(tcpWarmup, ct);
                byte[] tcpWarmupReply = new byte[tcpWarmup.Length];
                await ClientHostWireClient.ReadExactlyAsync(tcpStream, tcpWarmupReply, ct);
                Assert.Equal(tcpWarmup, tcpWarmupReply);

                Socks5UdpTestAssociation udpAssociation = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
                association = udpAssociation;
                byte[] payloadA = Encoding.ASCII.GetBytes("udp-entry-concurrent-udp-a");
                byte[] payloadB = Encoding.ASCII.GetBytes("udp-entry-concurrent-udp-b");
                await udpAssociation.SendAsync(Ipv4DocumentationAddress, udpEchoA.EndPoint.Port, payloadA, ct);
                await udpAssociation.SendAsync(Ipv4DocumentationAddressB, udpEchoB.EndPoint.Port, payloadB, ct);
                var expected = new Dictionary<int, (byte[] Payload, IPAddress Address)>
                {
                    [udpEchoA.EndPoint.Port] = (payloadA, Ipv4DocumentationAddress),
                    [udpEchoB.EndPoint.Port] = (payloadB, Ipv4DocumentationAddressB),
                };
                for (int index = 0; index < 2; index++)
                {
                    Socks5UdpReply udpReply = await udpAssociation.ReceiveAsync(ct);
                    Assert.True(expected.Remove(udpReply.Port, out (byte[] Payload, IPAddress Address) entry),
                        "Unexpected SOCKS5 UDP reply source port " + udpReply.Port + ".");
                    Assert.Equal(entry.Address, udpReply.Address);
                    Assert.Equal(entry.Payload, udpReply.Payload);
                }
                Assert.Empty(expected);

                await WaitForAsync(
                    () => tcpExit.Statistics.AcceptedFlows == 1 && tcpExit.Statistics.ActiveFlows == 1
                        && udpExit.Statistics.AcceptedFlows == 2 && udpExit.Statistics.ActiveFlows == 2,
                    "Both TCP and both UDP flows must be active on the one shared TS1 session. " + DescribeUdpState(build));
                Assert.Equal(1, build.Factory.ConnectCalls);
                Assert.Equal(1, build.Factory.Authorizer.TcpCalls);
                Assert.Equal(2, build.Factory.Authorizer.UdpCalls);
                Assert.Equal(0L, tcpExit.Statistics.RefusedFlows);
                Assert.Equal(0L, udpExit.Statistics.RefusedFlows);
                Assert.Equal(0L, udpExit.Statistics.RejectedFlows);

                async Task RunTcpEchoesAsync()
                {
                    for (int index = 0; index < 64; index++)
                    {
                        byte[] payload = Encoding.ASCII.GetBytes("udp-entry-concurrent-tcp-" + index.ToString("D3"));
                        await tcpStream.WriteAsync(payload, ct);
                        byte[] echoed = new byte[payload.Length];
                        await ClientHostWireClient.ReadExactlyAsync(tcpStream, echoed, ct);
                        Assert.Equal(payload, echoed);
                    }
                }

                async Task RunUdpEchoesAsync()
                {
                    for (int index = 0; index < 32; index++)
                    {
                        byte[] udpPayloadA = Encoding.ASCII.GetBytes("udp-entry-concurrent-udp-a-" + index.ToString("D3"));
                        byte[] udpPayloadB = Encoding.ASCII.GetBytes("udp-entry-concurrent-udp-b-" + index.ToString("D3"));
                        await udpAssociation.SendAsync(Ipv4DocumentationAddress, udpEchoA.EndPoint.Port, udpPayloadA, ct);
                        Socks5UdpReply replyA = await udpAssociation.ReceiveAsync(ct);
                        Assert.Equal(Ipv4DocumentationAddress, replyA.Address);
                        Assert.Equal(udpEchoA.EndPoint.Port, replyA.Port);
                        Assert.Equal(udpPayloadA, replyA.Payload);
                        await udpAssociation.SendAsync(Ipv4DocumentationAddressB, udpEchoB.EndPoint.Port, udpPayloadB, ct);
                        Socks5UdpReply replyB = await udpAssociation.ReceiveAsync(ct);
                        Assert.Equal(Ipv4DocumentationAddressB, replyB.Address);
                        Assert.Equal(udpEchoB.EndPoint.Port, replyB.Port);
                        Assert.Equal(udpPayloadB, replyB.Payload);
                    }
                }

                await Task.WhenAll(RunTcpEchoesAsync(), RunUdpEchoesAsync());
                Assert.Equal(1, build.Factory.ConnectCalls);
                Assert.Equal(1L, tcpExit.Statistics.ActiveFlows);
                Assert.Equal(2L, udpExit.Statistics.ActiveFlows);
            }

            await WaitForAsync(
                () => tcpExit.Statistics.CompletedFlows == 1 && tcpExit.Statistics.ActiveFlows == 0,
                "Closing the SOCKS5 TCP client did not complete the TCP flow. " + DescribeUdpState(build));
            Assert.True(udpExit.Statistics.CompletedFlows == 0 && udpExit.Statistics.ActiveFlows == 2,
                "Closing the SOCKS5 TCP flow must not complete UDP flows. " + DescribeUdpState(build) +
                "; TcpStats=" + tcpExit.Statistics + "; LastTcpError=" + tcpExit.LastError);
        }
        finally
        {
            association?.Dispose();
        }

        await WaitForAsync(
            () => udpExit.Statistics.CompletedFlows == 2 && udpExit.Statistics.ActiveFlows == 0,
            "Closing the SOCKS5 UDP association did not complete both UDP exit flows.");
        Assert.Equal(66L, udpExit.Statistics.DatagramsToDestination);
        Assert.Equal(66L, udpExit.Statistics.DatagramsFromDestination);
        Assert.Equal(0L, udpExit.Statistics.DroppedDatagrams);
        Assert.Equal(2, build.Factory.UdpConnector.Calls);
        Assert.Equal(2, build.Factory.UdpConnector.OpenedConnections);
        Assert.Equal(2, build.Factory.UdpConnector.DisposedConnections);
        Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
        Assert.Equal(1, build.Factory.TcpConnector.Calls);
        Assert.Equal(1, build.Factory.Authorizer.TcpCalls);
        Assert.Equal(2, build.Factory.Authorizer.UdpCalls);
        Assert.Equal(1, build.Factory.ConnectCalls);
        Assert.Equal(1L, tcpExit.Statistics.CompletedFlows);
        Assert.Equal(0L, tcpExit.Statistics.ActiveFlows);
        Assert.Equal(2L, udpExit.Statistics.CompletedFlows);
        Assert.Equal(0L, udpExit.Statistics.ActiveFlows);
        Assert.Null(tcpExit.LastError);
        Assert.Null(udpExit.LastError);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Theory]
    [InlineData("BlockAll", false)]
    [InlineData("DirectAll", false)]
    [InlineData("RouteAll", true)]
    public async Task Udp_policy_gate_fails_closed_before_authorizer_or_socket(string policyName, bool missingHealth)
    {
        TestPolicyKind policyKind = Enum.Parse<TestPolicyKind>(policyName);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        ClientHostOptions options = missingHealth
            ? ClientHostTestData.CreateOptions(context: PolicyEvaluationContext.Empty)
            : ClientHostTestData.CreateOptions();
        await using RealExitHostBuild build = await CreateMappedHostAsync(policyKind, options);
        build.Factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echo = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService? exit = build.Factory.LastUdpService;
        using Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        byte[] payload = Encoding.ASCII.GetBytes("udp-entry-policy-blocked");
        await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, payload, ct);
        Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
        Assert.Equal(0, build.Factory.Authorizer.UdpCalls);
        Assert.Equal(0, build.Factory.UdpConnector.Calls);
        Assert.Equal(0, build.Factory.UdpConnector.OpenedConnections);
        if (exit is not null)
        {
            Assert.Equal(0L, exit.Statistics.AcceptedFlows);
            Assert.Equal(0L, exit.Statistics.ActiveFlows);
            Assert.Null(exit.LastError);
        }
        Assert.Empty(build.Factory.ServerErrors);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Fact]
    public async Task Udp_authorizer_denial_is_closed_without_connector_or_retry()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeout.Token;
        await using RealExitHostBuild build = await CreateMappedHostAsync();
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echo = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService exit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            byte[] payload = Encoding.ASCII.GetBytes("udp-entry-authorizer-denied");
            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, payload, ct);
            await WaitForAsync(
                () => build.Factory.Authorizer.UdpCalls == 1 && exit.Statistics.CompletedFlows == 1 && exit.Statistics.ActiveFlows == 0,
                "The default-deny UDP authorizer did not terminate the flow. " + DescribeUdpState(build));
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(0, build.Factory.UdpConnector.Calls);
            Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
            Assert.Equal(1L, exit.Statistics.CompletedFlows);
            Assert.Equal(0L, exit.Statistics.RefusedFlows);
            Assert.Equal(0L, exit.Statistics.RejectedFlows);
            Assert.Equal(0L, exit.Statistics.DatagramsToDestination);
            Assert.Equal(0L, exit.Statistics.DatagramsFromDestination);
            Assert.Null(exit.LastError);
            Assert.Empty(build.Factory.ServerErrors);
            Assert.Equal(ClientHostState.Running, build.Host.Status.State);

            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, payload, ct);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1, build.Factory.Authorizer.UdpCalls);
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
            Assert.Equal(0, build.Factory.UdpConnector.Calls);
        }
        finally
        {
            association.Dispose();
        }
    }

    [Fact]
    public async Task Udp_connector_failure_after_authorization_closes_flow_and_is_not_retried()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeout.Token;
        RealExitTestCarrierFactory factory = CreateMappedFactory();
        factory.UdpConnector.ConnectFailure = _ => new SocketException((int)SocketError.ConnectionRefused);
        await using RealExitHostBuild build = await CreateMappedHostAsync(factory: factory);
        factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echo = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService exit = Assert.IsType<UdpExitService>(factory.LastUdpService);
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            byte[] payload = Encoding.ASCII.GetBytes("udp-entry-connector-refused");
            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, payload, ct);
            await WaitForAsync(
                () => factory.Authorizer.UdpCalls == 1 && factory.UdpConnector.Calls == 1
                    && exit.Statistics.CompletedFlows == 1 && exit.Statistics.ActiveFlows == 0,
                "The refused UDP connector did not terminate its exit flow. " + DescribeUdpState(build));
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
            Assert.Equal(1L, exit.Statistics.CompletedFlows);
            Assert.Equal(0L, exit.Statistics.RefusedFlows);
            Assert.Equal(0L, exit.Statistics.RejectedFlows);
            Assert.Equal(0L, exit.Statistics.DatagramsToDestination);
            Assert.Equal(0L, exit.Statistics.DatagramsFromDestination);
            Assert.Equal(0, factory.UdpConnector.OpenedConnections);
            Assert.Equal(0, factory.UdpConnector.OpenConnections);
            var expected = new UdpExitRequest(Ipv4DocumentationAddress, echo.EndPoint.Port);
            Assert.Equal(expected, Assert.Single(factory.UdpConnector.Requests));
            Assert.Null(exit.LastError);
            Assert.Empty(factory.ServerErrors);
            Assert.Equal(ClientHostState.Running, build.Host.Status.State);

            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, payload, ct);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1, factory.Authorizer.UdpCalls);
            Assert.Equal(1, factory.UdpConnector.Calls);
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
        }
        finally
        {
            association.Dispose();
        }
    }

    [Fact]
    public async Task Udp_send_queue_exhaustion_resets_flow_without_false_success_and_discards_pending_datagram()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        Ts1SessionOptions sessionOptions = ClientHostTestData.CreateSessionOptions() with { MaxUnreliableTxQueueMessages = 3 };
        ClientHostOptions options = ClientHostTestData.CreateOptions(sessionOptions: sessionOptions);
        RealExitTestCarrierFactory factory = CreateMappedFactory();
        await using RealExitHostBuild build = await CreateMappedHostAsync(options: options, factory: factory);
        factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echo = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService exit = Assert.IsType<UdpExitService>(factory.LastUdpService);
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            byte[] warmup = Encoding.ASCII.GetBytes("udp-entry-backpressure-warmup");
            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, warmup, ct);
            Socks5UdpReply warmupReply = await association.ReceiveAsync(ct);
            Assert.Equal(warmup, warmupReply.Payload);

            TestOnlyCarrierConnection connection =
                Assert.IsType<TestOnlyCarrierConnection>(factory.LastClientConnection);
            int baselineWaits = connection.AllowanceWaitCalls;
            connection.Allowance = 0;
            byte[] stalled = Encoding.ASCII.GetBytes("udp-entry-backpressure-stalled");
            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, stalled, ct);
            await WaitForAsync(
                () => connection.AllowanceWaitCalls > baselineWaits,
                "The TS1 carrier never waited for send credit after the allowance became zero. " + DescribeUdpState(build));

            byte[] overflow = Encoding.ASCII.GetBytes("udp-entry-backpressure-overflow");
            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, overflow, ct);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1, factory.Authorizer.UdpCalls);
            Assert.Equal(1, factory.UdpConnector.Calls);

            connection.Allowance = int.MaxValue;
            await WaitForAsync(
                () => exit.Statistics.CompletedFlows == 1 && exit.Statistics.ActiveFlows == 0,
                "Exhausting the TS1 send queue did not reset and complete the UDP exit flow. " + DescribeUdpState(build));
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
            Assert.Equal(1L, exit.Statistics.DatagramsToDestination);
            Assert.Equal(1L, exit.Statistics.DatagramsFromDestination);
            Assert.Equal(0L, exit.Statistics.DroppedDatagrams);
            Assert.Equal(1, factory.UdpConnector.OpenedConnections);
            Assert.Equal(1, factory.UdpConnector.DisposedConnections);
            Assert.Equal(0, factory.UdpConnector.OpenConnections);
            Assert.Null(exit.LastError);
            Assert.Empty(factory.ServerErrors);

            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, overflow, ct);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1, factory.Authorizer.UdpCalls);
            Assert.Equal(1, factory.UdpConnector.Calls);
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
        }
        finally
        {
            association.Dispose();
        }
    }

    [Fact]
    public async Task Udp_carrier_abort_and_idle_cleanup_complete_old_flow_without_retry_or_leaks()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        CancellationToken ct = timeout.Token;
        var udpOptions = new UdpExitServiceOptions
        {
            OpenTimeout = TimeSpan.FromSeconds(5),
            AuthorizationTimeout = TimeSpan.FromSeconds(2),
            ConnectTimeout = TimeSpan.FromSeconds(3),
            IdleTimeout = TimeSpan.FromMilliseconds(800),
            MaxFlowLifetime = TimeSpan.FromSeconds(10),
            CleanupTimeout = TimeSpan.FromMilliseconds(600),
            PollInterval = TimeSpan.FromMilliseconds(2),
        };
        RealExitTestCarrierFactory factory = CreateMappedFactory(udpOptions);
        await using RealExitHostBuild build = await CreateMappedHostAsync(factory: factory);
        factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echo = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService exit = Assert.IsType<UdpExitService>(factory.LastUdpService);
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            byte[] warmup = Encoding.ASCII.GetBytes("udp-entry-abort-warmup");
            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, warmup, ct);
            Socks5UdpReply warmupReply = await association.ReceiveAsync(ct);
            Assert.Equal(warmup, warmupReply.Payload);

            TestOnlyCarrierConnection connection =
                Assert.IsType<TestOnlyCarrierConnection>(factory.LastClientConnection);
            connection.Abort();
            Assert.True(connection.IsClosed);
            byte[] afterAbort = Encoding.ASCII.GetBytes("udp-entry-abort-after");
            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, afterAbort, ct);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            await WaitForAsync(
                () => exit.Statistics.CompletedFlows == 1 && exit.Statistics.ActiveFlows == 0,
                "The aborted TS1 carrier did not complete the old UDP flow through idle cleanup. " + DescribeUdpState(build));
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
            Assert.Equal(1L, exit.Statistics.DatagramsToDestination);
            Assert.Equal(1L, exit.Statistics.DatagramsFromDestination);
            Assert.Equal(0L, exit.Statistics.DroppedDatagrams);
            Assert.Equal(1, factory.UdpConnector.Calls);
            Assert.Equal(1, factory.UdpConnector.OpenedConnections);
            Assert.Equal(1, factory.UdpConnector.DisposedConnections);
            Assert.Equal(0, factory.UdpConnector.OpenConnections);
            Assert.Equal(1, factory.Authorizer.UdpCalls);
            Assert.Null(exit.LastError);
            Assert.Empty(factory.ServerErrors);

            await association.SendAsync(Ipv4DocumentationAddress, echo.EndPoint.Port, afterAbort, ct);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1, factory.Authorizer.UdpCalls);
            Assert.Equal(1, factory.UdpConnector.Calls);
            Assert.Equal(1L, exit.Statistics.AcceptedFlows);
        }
        finally
        {
            association.Dispose();
        }
    }
}
