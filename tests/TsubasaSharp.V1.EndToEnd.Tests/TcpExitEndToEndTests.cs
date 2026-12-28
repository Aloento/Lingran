using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.ClientHost;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.EndToEnd.Tests;

public sealed class TcpExitEndToEndTests
{
    private static readonly TimeSpan NetworkTimeout = TimeSpan.FromSeconds(30);

    [Tls13PlatformFact]
    public async Task Socks5_echo_traverses_real_tls_http2_lane_to_loopback_socket_exit()
    {
        await using TcpExitEndToEndHost host = await TcpExitEndToEndHost.StartAsync();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        ClientHostExitStatus exit = Assert.Single(host.Client.Status.Exits);
        Assert.Equal(Ts1RuntimeState.Connected, exit.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, exit.CurrentCarrier);
        Assert.Equal(ClientHostState.Running, host.Client.Status.State);
        Assert.True(host.Server.HttpLaneEnabled);
        Assert.Equal(1, host.Server.ActiveHttpLaneSessions);

        byte[] payload = EndToEndWireClient.CreatePayload(8197);
        (TcpClient client, byte reply) = await EndToEndWireClient.Socks5Async(
            host.ProxyPort, TcpExitEndToEndHost.RoutedDestination, host.UpstreamPort, cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();

            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

            await TestWait.AssertEventuallyAsync(
                () => host.Connector.Calls == 1,
                "The exit connector was not called through the real host path.",
                cancellationToken: cancellationToken);
            TcpExitRequest request = Assert.Single(host.Connector.Requests);
            Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
            Assert.Equal(host.UpstreamPort, request.DestinationPort);
            Assert.Equal(1, host.Authorizer.Calls);

            Task write = stream.WriteAsync(payload, cancellationToken).AsTask();
            byte[] echoed = new byte[payload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(payload, echoed);

            EndToEndWireClient.ShutdownSend(client);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        await TestWait.AssertEventuallyAsync(
            () => host.Upstream.ReceivedBytes == payload.Length,
            "The loopback upstream did not receive exactly the bytes sent by the entry client.",
            cancellationToken: cancellationToken);
        Assert.Equal(1, host.Upstream.AcceptedConnections);

        ObservedTcpExitConnection connection = Assert.Single(host.Connector.Connections);
        Assert.True(connection.CompleteWritesCount >= 1);
        await TestWait.AssertEventuallyAsync(
            () => connection.IsDisposed,
            "The exit connection was not disposed after the flow finished.",
            cancellationToken: cancellationToken);
        await TestWait.AssertEventuallyAsync(
            () => host.Client.Status.ActiveConnections == 0,
            "The client host did not release the completed local connection.",
            cancellationToken: cancellationToken);
        Assert.Null(host.Upstream.UnexpectedError);
    }

    [Tls13PlatformFact]
    public async Task Http_connect_echo_traverses_the_same_real_exit_path()
    {
        await using TcpExitEndToEndHost host = await TcpExitEndToEndHost.StartAsync();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        string authority = TcpExitEndToEndHost.RoutedDestination + ":" + host.UpstreamPort;
        (TcpClient client, string header) = await EndToEndWireClient.HttpConnectAsync(
            host.ProxyPort, authority, cancellationToken);
        byte[] payload = EndToEndWireClient.CreatePayload(4099);
        using (client)
        {
            Assert.StartsWith("HTTP/1.1 200 Connection Established\r\n", header);
            NetworkStream stream = client.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

            Task write = stream.WriteAsync(payload, cancellationToken).AsTask();
            byte[] echoed = new byte[payload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(payload, echoed);

            EndToEndWireClient.ShutdownSend(client);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        TcpExitRequest request = Assert.Single(host.Connector.Requests);
        Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
        Assert.Equal(host.UpstreamPort, request.DestinationPort);
        await TestWait.AssertEventuallyAsync(
            () => host.Upstream.ReceivedBytes == payload.Length,
            "The HTTP CONNECT echo payload did not reach the loopback upstream unchanged.",
            cancellationToken: cancellationToken);
        Assert.Null(host.Upstream.UnexpectedError);
    }

    [Tls13PlatformFact]
    public async Task Denied_destination_maps_to_socks_not_allowed_and_the_host_recovers()
    {
        await using TcpExitEndToEndHost host = await TcpExitEndToEndHost.StartAsync();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        host.Authorizer.SetPolicy(static _ => false);
        (TcpClient denied, byte reply) = await EndToEndWireClient.Socks5Async(
            host.ProxyPort, TcpExitEndToEndHost.RoutedDestination, host.UpstreamPort, cancellationToken);
        using (denied)
        {
            if (reply != 2)
            {
                Assert.Fail($"Expected SOCKS5 not-allowed (2) for a denied destination but got {reply}. " +
                    $"Authorizer calls={host.Authorizer.Calls}; connector calls={host.Connector.Calls}; " +
                    $"client diagnostic: {host.Client.LastTcpDispatchDiagnostic ?? "<none>"}");
            }
        }

        Assert.Equal(1, host.Authorizer.Calls);
        Assert.Equal(0, host.Connector.Calls);
        Assert.Empty(host.Connector.Requests);
        Assert.Equal(ClientHostState.Running, host.Client.Status.State);
        await TestWait.AssertEventuallyAsync(
            () => host.Client.Status.ActiveConnections == 0,
            "The denied entry connection was not released.",
            cancellationToken: cancellationToken);

        host.Authorizer.SetPolicy(AllowRoutedPort(host.UpstreamPort));
        (TcpClient recovered, byte recoveredReply) = await EndToEndWireClient.Socks5Async(
            host.ProxyPort, TcpExitEndToEndHost.RoutedDestination, host.UpstreamPort, cancellationToken);
        using (recovered)
        {
            Assert.Equal(0, recoveredReply);
            NetworkStream stream = recovered.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));
        }

        Assert.Equal(2, host.Authorizer.Calls);
        await TestWait.AssertEventuallyAsync(
            () => host.Connector.Calls == 1,
            "The exit connector was not called after the authorizer allowed the destination.",
            cancellationToken: cancellationToken);
        Assert.Equal(1, host.Upstream.AcceptedConnections);
    }

    [Tls13PlatformFact]
    public async Task Real_socket_connector_failure_maps_to_socks_unavailable_and_the_host_recovers()
    {
        await using TcpExitEndToEndHost host = await TcpExitEndToEndHost.StartAsync();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int refusedPort = ReserveLoopbackPort();
        host.Authorizer.SetPolicy(AllowRoutedPort(refusedPort));
        (TcpClient refused, byte reply) = await EndToEndWireClient.Socks5Async(
            host.ProxyPort, TcpExitEndToEndHost.RoutedDestination, refusedPort, cancellationToken);
        using (refused)
        {
            Assert.Equal(3, reply);
        }

        Assert.Equal(1, host.Authorizer.Calls);
        await TestWait.AssertEventuallyAsync(
            () => host.Connector.Calls == 1,
            "The real socket connector did not attempt the refused loopback destination.",
            cancellationToken: cancellationToken);
        TcpExitRequest request = Assert.Single(host.Connector.Requests);
        Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
        Assert.Equal(refusedPort, request.DestinationPort);
        Assert.Empty(host.Connector.Connections);
        Assert.Equal(ClientHostState.Running, host.Client.Status.State);
        await TestWait.AssertEventuallyAsync(
            () => host.Client.Status.ActiveConnections == 0,
            "The failed entry connection was not released.",
            cancellationToken: cancellationToken);

        host.Authorizer.SetPolicy(AllowRoutedPort(host.UpstreamPort));
        (TcpClient recovered, byte recoveredReply) = await EndToEndWireClient.Socks5Async(
            host.ProxyPort, TcpExitEndToEndHost.RoutedDestination, host.UpstreamPort, cancellationToken);
        using (recovered)
        {
            Assert.Equal(0, recoveredReply);
            NetworkStream stream = recovered.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));
        }

        Assert.Equal(2, host.Authorizer.Calls);
    }

    [Tls13PlatformFact]
    public async Task Abrupt_entry_close_disposes_the_exit_connection_and_the_host_remains_usable()
    {
        await using TcpExitEndToEndHost host = await TcpExitEndToEndHost.StartAsync();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        (TcpClient first, byte reply) = await EndToEndWireClient.Socks5Async(
            host.ProxyPort, TcpExitEndToEndHost.RoutedDestination, host.UpstreamPort, cancellationToken);
        Assert.Equal(0, reply);
        NetworkStream firstStream = first.GetStream();
        byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
        await EndToEndWireClient.ReadExactlyAsync(firstStream, banner, cancellationToken);
        Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

        byte[] firstPayload = EndToEndWireClient.CreatePayload(512);
        await firstStream.WriteAsync(firstPayload, cancellationToken);
        byte[] firstEcho = new byte[firstPayload.Length];
        await EndToEndWireClient.ReadExactlyAsync(firstStream, firstEcho, cancellationToken);
        Assert.Equal(firstPayload, firstEcho);

        await TestWait.AssertEventuallyAsync(
            () => host.Connector.Connections.Count == 1,
            "The first exit connection was not established before the abrupt close.",
            cancellationToken: cancellationToken);
        first.Client.LingerState = new LingerOption(true, 0);
        first.Dispose();

        ObservedTcpExitConnection connection = Assert.Single(host.Connector.Connections);
        await TestWait.AssertEventuallyAsync(
            () => connection.IsDisposed,
            "The exit connection was not disposed after the entry connection reset.",
            cancellationToken: cancellationToken);
        await TestWait.AssertEventuallyAsync(
            () => host.Client.Status.ActiveConnections == 0,
            "The client host did not release the abruptly closed connection.",
            cancellationToken: cancellationToken);
        Assert.Equal(ClientHostState.Running, host.Client.Status.State);

        byte[] secondPayload = EndToEndWireClient.CreatePayload(1025);
        (TcpClient second, byte secondReply) = await EndToEndWireClient.Socks5Async(
            host.ProxyPort, TcpExitEndToEndHost.RoutedDestination, host.UpstreamPort, cancellationToken);
        using (second)
        {
            Assert.Equal(0, secondReply);
            NetworkStream secondStream = second.GetStream();
            await EndToEndWireClient.ReadExactlyAsync(secondStream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));
            await secondStream.WriteAsync(secondPayload, cancellationToken);
            byte[] secondEcho = new byte[secondPayload.Length];
            await EndToEndWireClient.ReadExactlyAsync(secondStream, secondEcho, cancellationToken);
            Assert.Equal(secondPayload, secondEcho);
            EndToEndWireClient.ShutdownSend(second);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(secondStream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        Assert.Equal(2, host.Connector.Calls);
        Assert.Equal(2, host.Upstream.AcceptedConnections);
        Assert.Null(host.Upstream.UnexpectedError);
    }

    private static Func<TcpExitAuthorizationContext, bool> AllowRoutedPort(int port) =>
        context => context.Request.DestinationAddress.Equals(TcpExitEndToEndHost.RoutedDestination)
            && context.Request.DestinationPort == port;

    private static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        finally
        {
            listener.Stop();
        }
    }
}
