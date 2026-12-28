using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Exit;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost.Tests;

public sealed class ClientHostTcpExitTests
{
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
        byte[] payload = ClientHostWireClient.CreatePayload(2048);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);
        }

        TcpExitRequest request = Assert.IsType<TcpExitRequest>(build.Factory.LastExitRequest);
        Assert.Equal(AddressFamily.InterNetworkV6, request.DestinationAddress.AddressFamily);
        Assert.Equal(destination, request.DestinationAddress);
        Assert.Equal(destinationPort, request.DestinationPort);
        Assert.Equal(0, build.Factory.InvalidExitHeaderCount);
        Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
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
    public async Task Socks5_entry_maps_exit_failures_to_fixed_replies(
        TcpExitStatus exitStatus, byte expectedReply)
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        build.Factory.ExitStatus = exitStatus;

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        using (client)
        {
            if (reply != expectedReply)
            {
                Assert.Fail($"Expected SOCKS5 reply {expectedReply}, but got {reply} for {exitStatus}. "
                    + $"ClientHost diagnostic: {build.Host.LastTcpDispatchDiagnostic ?? "<none>"}");
            }
        }

        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.LastAcceptedFlow is { IsClosed: true }, TimeSpan.FromSeconds(5)));
        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Equal(0, build.Factory.InvalidExitHeaderCount);
        Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
        Assert.Equal(0, build.Factory.EchoedBytes);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Theory]
    [InlineData(TcpExitStatus.Denied, "HTTP/1.1 403 Forbidden")]
    [InlineData(TcpExitStatus.ConnectionRefused, "HTTP/1.1 503 Service Unavailable")]
    [InlineData(TcpExitStatus.Timeout, "HTTP/1.1 504 Gateway Timeout")]
    [InlineData(TcpExitStatus.InvalidRequest, "HTTP/1.1 400 Bad Request")]
    public async Task Http_connect_maps_exit_failures_to_gateway_statuses(
        TcpExitStatus exitStatus, string expectedStatusLine)
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        build.Factory.ExitStatus = exitStatus;
        string authority = ClientHostTestData.TestDestination + ":" + ClientHostTestData.TestDestinationPort;

        (TcpClient client, string header) = await ClientHostWireClient.HttpConnectAsync(
            build.Port, authority, cancellationToken);
        using (client)
            Assert.StartsWith(expectedStatusLine + "\r\n", header);

        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.LastAcceptedFlow is { IsClosed: true }, TimeSpan.FromSeconds(5)));
        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Equal(0, build.Factory.InvalidExitHeaderCount);
        Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Exit_status_timeout_resets_the_flow_and_a_fresh_connection_still_echoes()
    {
        ClientHostOptions options = ClientHostTestData.CreateOptions(
            flowEstablishTimeout: TimeSpan.FromSeconds(2));
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(options: options);
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken cancellationToken = timeout.Token;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        build.Factory.ExitStatusGate = gate;
        try
        {
            (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
                build.Port,
                IPAddress.Parse(ClientHostTestData.TestDestination),
                destinationPort: ClientHostTestData.TestDestinationPort,
                cancellationToken: cancellationToken);
            using (client)
                Assert.Equal(6, reply);

            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => build.Factory.LastAcceptedFlow is { IsClosed: true }, TimeSpan.FromSeconds(5)));
            Assert.Equal(1, build.Factory.AcceptedFlowCount);
            Assert.Equal(0, build.Factory.InvalidExitHeaderCount);
            Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
        }
        finally
        {
            build.Factory.ExitStatusGate = null;
            gate.TrySetResult();
        }

        (TcpClient nextClient, byte nextReply) = await ClientHostWireClient.Socks5Async(
            build.Port,
            IPAddress.Parse(ClientHostTestData.TestDestination),
            destinationPort: ClientHostTestData.TestDestinationPort,
            cancellationToken: cancellationToken);
        byte[] payload = ClientHostWireClient.CreatePayload(256);
        using (nextClient)
        {
            Assert.Equal(0, nextReply);
            NetworkStream stream = nextClient.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);
        }

        Assert.Equal(2, build.Factory.AcceptedFlowCount);
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Factory.EchoedBytes >= payload.Length, TimeSpan.FromSeconds(3)));
        Assert.Equal(payload.Length, build.Factory.EchoedBytes);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Pipelined_payload_is_not_relayed_until_the_exit_accepts_the_request()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        build.Factory.ExitStatusGate = gate;
        TcpClient? client = null;
        try
        {
            client = await ClientHostWireClient.ConnectSocks5Async(build.Port, cancellationToken);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(
                ClientHostWireClient.BuildSocks5Request(
                    1,
                    IPAddress.Parse(ClientHostTestData.TestDestination),
                    null,
                    ClientHostTestData.TestDestinationPort),
                cancellationToken);
            byte[] payload = ClientHostWireClient.CreatePayload(1024);
            await stream.WriteAsync(payload, cancellationToken);

            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => build.Factory.AcceptedFlowCount == 1 && build.Factory.LastExitRequest is not null,
                TimeSpan.FromSeconds(5)));
            await Task.Delay(200, cancellationToken);
            Ts1Flow exitFlow = Assert.IsType<Ts1Flow>(build.Factory.LastAcceptedFlow);
            Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
            Assert.Equal(0, exitFlow.ReadableBytes);
            Assert.Equal(0, build.Factory.EchoedBytes);

            gate.TrySetResult();
            Assert.Equal(0, await ClientHostWireClient.ReadSocks5ReplyAsync(stream, cancellationToken));
            byte[] echoed = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            Assert.Equal(payload, echoed);
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => build.Factory.EchoedBytes >= payload.Length, TimeSpan.FromSeconds(3)));
            Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
            Assert.Equal(0, build.Factory.InvalidExitHeaderCount);
            Assert.Empty(build.Factory.ServerErrors);
        }
        finally
        {
            client?.Dispose();
            build.Factory.ExitStatusGate = null;
            gate.TrySetResult();
        }
    }

    [Fact]
    public async Task Entry_handshake_cancellation_resets_a_flow_still_waiting_for_exit_status()
    {
        // The test exercises the server waiting for exit status until the handshake timer expires.
        // Use generous budgets so a loaded CI runner does not expire the handshake before the
        // request is even observed at the fake exit.
        ClientHostOptions options = ClientHostTestData.CreateOptions(
            flowEstablishTimeout: TimeSpan.FromSeconds(10),
            handshakeTimeout: TimeSpan.FromSeconds(5));
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(options: options);
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        CancellationToken cancellationToken = timeout.Token;
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        build.Factory.ExitStatusGate = gate;
        TcpClient? client = null;
        try
        {
            client = await ClientHostWireClient.ConnectSocks5Async(build.Port, cancellationToken);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(
                ClientHostWireClient.BuildSocks5Request(
                    1,
                    IPAddress.Parse(ClientHostTestData.TestDestination),
                    null,
                    ClientHostTestData.TestDestinationPort),
                cancellationToken);
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => build.Factory.AcceptedFlowCount == 1 && build.Factory.LastExitRequest is not null,
                TimeSpan.FromSeconds(15)));

            using var readTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            readTimeout.CancelAfter(TimeSpan.FromSeconds(15));
            int read;
            try
            {
                read = await stream.ReadAsync(new byte[1], readTimeout.Token);
            }
            catch (IOException)
            {
                read = -1;
            }
            catch (SocketException)
            {
                read = -1;
            }

            Assert.True(read <= 0);
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => build.Factory.LastAcceptedFlow is { IsClosed: true }, TimeSpan.FromSeconds(5)));
            Assert.True(await ClientHostTestData.WaitUntilAsync(
                () => build.Host.Status.ActiveConnections == 0, TimeSpan.FromSeconds(5)));
            Assert.Equal(1, build.Factory.AcceptedFlowCount);
            Assert.Equal(0, build.Factory.InvalidExitHeaderCount);
            Assert.False(build.Factory.SawPrematurePayloadBeforeStatus);
            Assert.Equal(ClientHostState.Running, build.Host.Status.State);
        }
        finally
        {
            client?.Dispose();
            build.Factory.ExitStatusGate = null;
            gate.TrySetResult();
        }
    }
}
