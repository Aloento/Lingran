using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Exit;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost.Tests;

public sealed class ClientHostIntegrationTests
{
    [Fact]
    public async Task Socks5_connect_echoes_through_the_real_entry_and_session_runtime()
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
        Assert.True(build.Factory.HealthCalls >= 1);
        Assert.Equal(1, build.Factory.ConnectCalls);
        Assert.True(build.Gate.Calls >= 1);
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
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.EchoedBytes >= payload.Length, TimeSpan.FromSeconds(3)));
        Assert.Equal(payload.Length, build.Factory.EchoedBytes);
        TcpExitRequest destination = Assert.IsType<TcpExitRequest>(build.Factory.LastExitRequest);
        Assert.Equal(IPAddress.Parse(ClientHostTestData.TestDestination), destination.DestinationAddress);
        Assert.Equal(ClientHostTestData.TestDestinationPort, destination.DestinationPort);
        Assert.Equal(0, build.Factory.InvalidExitHeaderCount);
        Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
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
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.EchoedBytes >= payload.Length, TimeSpan.FromSeconds(3)));
        Assert.Equal(payload.Length, build.Factory.EchoedBytes);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Stop_releases_the_port_the_active_connection_secrets_and_the_ts1_session()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();
            byte[] payload = ClientHostWireClient.CreatePayload(512);
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => build.Host.Status.ActiveConnections == 1, TimeSpan.FromSeconds(3)));
            Ts1Session? serverSession = build.Factory.LastServerSession;
            Assert.NotNull(serverSession);
            Assert.False(serverSession.IsClosed);
            Ts1Flow? acceptedFlow = build.Factory.LastAcceptedFlow;
            Assert.NotNull(acceptedFlow);
            Assert.False(acceptedFlow.IsClosed);

            await build.Host.StopAsync().WaitAsync(TimeSpan.FromSeconds(15));
            ClientHostStatus stopped = build.Host.Status;
            Assert.Equal(ClientHostState.Stopped, stopped.State);
            Assert.Null(stopped.LocalProxyEndPoint);
            Assert.Equal(0, stopped.ActiveConnections);
            Assert.Equal(0, build.Secrets.Count);
            Assert.False(build.Secrets.TryGetCredential(ClientHostTestData.NodeId, out _));
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => serverSession.IsClosed, TimeSpan.FromSeconds(5)));
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => acceptedFlow.IsClosed, TimeSpan.FromSeconds(5)));
            ClientHostTestData.AssertLoopbackPortAvailable(build.Port);

            using var readTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                int read = await stream.ReadAsync(new byte[1], readTimeout.Token);
                Assert.Equal(0, read);
            }
            catch (IOException)
            {
                // A reset is also an acceptable closed-client outcome on Windows.
            }
            catch (SocketException)
            {
                // A reset is also an acceptable closed-client outcome on Windows.
            }
        }

        await build.Host.StopAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(ClientHostState.Stopped, build.Host.Status.State);
        await Assert.ThrowsAsync<InvalidOperationException>(() => build.Host.StartAsync());
    }

    [Fact]
    public async Task Abortive_client_close_resets_its_flow_and_the_host_accepts_another_connection()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        (TcpClient first, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (first)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = first.GetStream();
            byte[] payload = ClientHostWireClient.CreatePayload(1024);
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);

            Ts1Flow? firstFlow = build.Factory.LastAcceptedFlow;
            Assert.NotNull(firstFlow);
            Assert.False(firstFlow.IsClosed);

            // Abort the client side rather than sending FIN, forcing the relay's cancellation path.
            first.Client.LingerState = new LingerOption(true, 0);
            first.Close();
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => firstFlow.IsClosed, TimeSpan.FromSeconds(10)));
        }

        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Host.Status.ActiveConnections == 0, TimeSpan.FromSeconds(5)));
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);

        (TcpClient second, byte secondReply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (second)
        {
            Assert.Equal(0, secondReply);
            NetworkStream stream = second.GetStream();
            byte[] payload = ClientHostWireClient.CreatePayload(2048);
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);
        }

        Assert.Equal(2, build.Factory.AcceptedFlowCount);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Unhealthy_carrier_fails_without_binding_or_any_direct_fallback()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        build.Factory.Healthy = false;

        ClientHostStartException ex = await Assert.ThrowsAsync<ClientHostStartException>(() => build.Host.StartAsync());

        Assert.Equal("client_host.no_eligible_carrier", ex.Code);
        Assert.Equal(ClientHostState.Faulted, build.Host.Status.State);
        Assert.Null(build.Host.Status.LocalProxyEndPoint);
        Assert.Equal(0, build.Host.Status.ActiveConnections);
        Assert.True(build.Factory.HealthCalls >= 1);
        Assert.Equal(0, build.Factory.ConnectCalls);
        Assert.Equal(0, build.Gate.Calls);
        Assert.Empty(build.Factory.ClientConnections);
        Assert.Equal(0, build.Secrets.Count);
        Assert.False(build.Secrets.TryGetCredential(ClientHostTestData.NodeId, out _));
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
    }

    [Fact]
    public async Task Authentication_gate_failure_is_fatal_without_leaking_the_failure_detail()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        build.Gate.Failure = new InvalidOperationException("synthetic-auth-gate-detail");

        ClientHostStartException ex = await Assert.ThrowsAsync<ClientHostStartException>(() => build.Host.StartAsync());

        Assert.Equal("client_host.authentication_or_security_fault", ex.Code);
        Assert.DoesNotContain("synthetic-auth-gate-detail", ex.ToString(), StringComparison.Ordinal);
        Assert.Equal(ClientHostState.Faulted, build.Host.Status.State);
        Assert.Null(build.Host.Status.LocalProxyEndPoint);
        Assert.Equal(0, build.Host.Status.ActiveConnections);
        Assert.True(build.Gate.Calls >= 1);
        Assert.True(build.Factory.HealthCalls >= 1);
        Assert.Equal(0, build.Factory.ConnectCalls);
        Assert.Empty(build.Factory.ClientConnections);
        Assert.Equal(0, build.Secrets.Count);
        Assert.False(build.Secrets.TryGetCredential(ClientHostTestData.NodeId, out _));
        ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
    }

    [Theory]
    [InlineData("BlockAll")]
    [InlineData("DirectAll")]
    public async Task Non_ts1_policy_decisions_are_denied_at_both_entry_protocols(string policyName)
    {
        TestPolicyKind policyKind = Enum.Parse<TestPolicyKind>(policyName);
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(policyKind);
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        string authority = ClientHostTestData.TestDestination + ":" + ClientHostTestData.TestDestinationPort;

        (TcpClient socksClient, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (socksClient)
            Assert.Equal(2, reply);

        (TcpClient httpClient, string header) = await ClientHostWireClient.HttpConnectAsync(build.Port, authority, cancellationToken);
        using (httpClient)
            Assert.StartsWith("HTTP/1.1 403 Forbidden\r\n", header);

        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Equal(0, build.Factory.EchoedBytes);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Domain_targets_are_denied_without_dns_or_a_ts1_flow()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        (TcpClient socksClient, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            domain: "example.invalid",
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (socksClient)
            Assert.Equal(2, reply);

        (TcpClient httpClient, string header) = await ClientHostWireClient.HttpConnectAsync(
            build.Port, "example.invalid:443", cancellationToken);
        using (httpClient)
            Assert.StartsWith("HTTP/1.1 403 Forbidden\r\n", header);

        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Equal(0, build.Factory.EchoedBytes);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Udp_associate_is_accepted_without_creating_a_ts1_flow_until_a_datagram_arrives()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        using Socks5UdpTestAssociation association =
            await Socks5UdpTestAssociation.CreateAsync(build.Port, timeout.Token);
        Assert.True(IPAddress.IsLoopback(association.Relay.Address));
        Assert.InRange(association.Relay.Port, 1, ushort.MaxValue);

        // The legacy test carrier only handles TCP exit flows; an idle UDP association
        // must not create a TS1 flow or reach any exit before the first datagram.
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Equal(0, build.Factory.EchoedBytes);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Caller_supplied_missing_health_is_replaced_by_live_runtime_health()
    {
        ClientHostOptions options = ClientHostTestData.CreateOptions(PolicyEvaluationContext.Empty);
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(options: options);
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        ClientHostExitStatus exit = Assert.Single(build.Host.Status.Exits);
        Assert.Equal(ExitHealth.Healthy, exit.Health);
        Assert.Equal(ExitHealth.Healthy, Assert.Single(build.Host.CaptureExitHealth().Observations).Health);

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (client)
            Assert.Equal(0, reply);

        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.AcceptedFlowCount == 1, TimeSpan.FromSeconds(5)));
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Zero_carrier_credit_backpressures_the_flow_and_resumes_after_credit_returns()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            TestOnlyCarrierConnection carrier = build.Factory.LastClientConnection
                ?? throw new InvalidOperationException("The test carrier did not record its client connection.");
            int waitsBefore = carrier.AllowanceWaitCalls;
            carrier.Allowance = 0;
            byte[] payload = ClientHostWireClient.CreatePayload(8192);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, cancellationToken);

            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => carrier.AllowanceWaitCalls > waitsBefore, TimeSpan.FromSeconds(10)));
            Assert.Equal(0, build.Factory.EchoedBytes);

            carrier.Allowance = int.MaxValue;
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);
        }

        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.EchoedBytes >= 8192, TimeSpan.FromSeconds(3)));
        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Disposing_a_never_started_host_closes_its_runtimes_and_secrets()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        Assert.Equal(ClientHostState.Created, build.Host.Status.State);
        Assert.Equal(ClientRuntimeState.Idle, Assert.Single(build.Host.Status.Exits).State);
        Assert.Equal(1, build.Secrets.Count);

        await build.Host.DisposeAsync();

        ClientHostStatus status = build.Host.Status;
        Assert.Equal(ClientHostState.Stopped, status.State);
        Assert.Null(status.LocalProxyEndPoint);
        Assert.Equal(ClientRuntimeState.Closed, Assert.Single(status.Exits).State);
        Assert.Equal(0, build.Secrets.Count);
        Assert.Equal(0, build.Factory.ConnectCalls);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
    }
}
