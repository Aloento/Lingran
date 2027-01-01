using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Lingran.StreamCore.Carrier.Tests;

public sealed class StreamCoreUdpServerLoopbackTests
{
    private static async Task<Socket> ConnectClientAsync(IPEndPoint serverEndPoint)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        socket.Connect(serverEndPoint);
        await Task.Yield();
        return socket;
    }

    private static async Task<byte[]> ReceiveAsync(Socket socket, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[2048];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        int received = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
        return buffer[..received].ToArray();
    }

    private static async Task HandshakeAsync(Socket socket, StreamCoreSessionId sessionId, CancellationToken cancellationToken)
    {
        byte[] hello = TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 16, sequence: 1);
        await socket.SendAsync(hello, SocketFlags.None, cancellationToken);
        byte[] retry = await ReceiveAsync(socket, cancellationToken);
        Assert.True(StreamCoreWire.TryParsePacketInfo(retry, out StreamCorePacketInfo retryInfo));
        Assert.Equal(StreamCorePacketKind.Retry, retryInfo.Kind);
        Assert.Equal(sessionId, retryInfo.SessionId);
        Assert.Equal(StreamCoreRole.Responder, retryInfo.Direction);
        Assert.True(retry.Length <= hello.Length * 3);
        Assert.Equal(56, retry.Length);

        byte[] cookieHello = TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 32, sequence: 1);
        await socket.SendAsync(cookieHello, SocketFlags.None, cancellationToken);
        byte[] accept = await ReceiveAsync(socket, cancellationToken);
        Assert.True(StreamCoreWire.TryParsePacketInfo(accept, out StreamCorePacketInfo acceptInfo));
        Assert.Equal(StreamCorePacketKind.Accept, acceptInfo.Kind);
        Assert.Equal(sessionId, acceptInfo.SessionId);
        Assert.Equal(StreamCoreRole.Responder, acceptInfo.Direction);
        Assert.True(accept.Length <= cookieHello.Length * 3);
        Assert.Equal(88, accept.Length);
    }

    private static async Task<byte[]> SendDataExpectEchoAsync(Socket socket, StreamCoreSessionId sessionId, byte[] payload, CancellationToken cancellationToken)
    {
        byte[] data = TestWire.PacketWithPayload(StreamCorePacketKind.Data, sessionId, StreamCoreRole.Initiator, payload);
        await socket.SendAsync(data, SocketFlags.None, cancellationToken);
        byte[] echo = await ReceiveAsync(socket, cancellationToken);
        Assert.True(StreamCoreWire.TryParsePacketInfo(echo, out StreamCorePacketInfo info));
        Assert.Equal(StreamCorePacketKind.Data, info.Kind);
        Assert.Equal(StreamCoreRole.Responder, info.Direction);
        Assert.Equal(sessionId, info.SessionId);
        return echo.AsSpan(StreamCoreWire.HeaderBytes).ToArray();
    }

    [Fact]
    public async Task Loopback_multiple_clients_are_demuxed_isolated_and_echoed_through_one_shared_socket()
    {
        var probe = new SessionProbe();
        probe.Behavior = async (call, cancellationToken) =>
        {
            byte[] buffer = new byte[2048];
            try
            {
                while (true)
                {
                    int n = await call.Transport.ReceiveAsync(buffer, cancellationToken);
                    if (n < StreamCoreWire.HeaderBytes) continue;
                    if (!StreamCoreWire.TryParsePacketInfo(buffer.AsSpan(0, n), out StreamCorePacketInfo info)) continue;
                    if (info.Kind != StreamCorePacketKind.Data) continue;
                    byte[] payload = buffer.AsSpan(StreamCoreWire.HeaderBytes, n - StreamCoreWire.HeaderBytes).ToArray();
                    byte[] reply = TestWire.PacketWithPayload(StreamCorePacketKind.Data, call.Context.SessionId, StreamCoreRole.Responder, payload);
                    await call.Transport.SendAsync(reply, cancellationToken);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        };
        var handshake = new FakeHandshakeProcessor();
        var options = TestOptions.Create(probe.Handler, maxSessions: 8, maxPendingSessions: 8, maxSessionsPerIp: 8, maxPendingPerIp: 8, handshakeProcessor: handshake);
        await using var server = new StreamCoreUdpServer(options);
        Assert.Equal(AddressFamily.InterNetwork, server.LocalEndPoint.AddressFamily);
        Assert.Equal(IPAddress.Loopback, server.LocalEndPoint.Address);
        Assert.NotEqual(0, server.LocalEndPoint.Port);
        Task runTask = server.RunAsync();

        using var testCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var clients = new List<Socket>();
        StreamCoreSessionId[] sessionIds = [TestWire.SessionId(1), TestWire.SessionId(2), TestWire.SessionId(3)];
        Socket? rogue = null;
        try
        {
            foreach (StreamCoreSessionId sessionId in sessionIds)
            {
                Socket client = await ConnectClientAsync(server.LocalEndPoint);
                clients.Add(client);
                await HandshakeAsync(client, sessionId, testCts.Token);
            }
            await TestWait.UntilAsync(() => server.GetStats() is { ActiveSessions: 3, SessionsAccepted: 3 }, 5000, "three active sessions");

            for (int i = 0; i < clients.Count; i++)
            {
                for (int j = 0; j < 2; j++)
                {
                    byte[] payload = Encoding.ASCII.GetBytes($"client-{i}-message-{j}");
                    byte[] echoed = await SendDataExpectEchoAsync(clients[i], sessionIds[i], payload, testCts.Token);
                    Assert.Equal(payload, echoed);
                }
            }

            // A packet bearing client 0's session id from a different remote port must never enter client 0's session.
            rogue = await ConnectClientAsync(server.LocalEndPoint);
            await rogue.SendAsync(TestWire.Packet(StreamCorePacketKind.Data, sessionIds[0], StreamCoreRole.Initiator, 8, fill: 0x77), SocketFlags.None, testCts.Token);
            // A packet from the right remote endpoint with the responder direction must also be rejected.
            await clients[0].SendAsync(TestWire.Packet(StreamCorePacketKind.Data, sessionIds[0], StreamCoreRole.Responder, 8, fill: 0x66), SocketFlags.None, testCts.Token);
            await TestWait.UntilAsync(() => server.GetStats() is { DroppedForeignSession: 1, DroppedWrongDirection: 1 }, 5000, "foreign and wrong-direction drops");

            byte[] finalPayload = Encoding.ASCII.GetBytes("still-delivered");
            Assert.Equal(finalPayload, await SendDataExpectEchoAsync(clients[0], sessionIds[0], finalPayload, testCts.Token));

            StreamCoreUdpServerStats stats = server.GetStats();
            Assert.Equal(3, stats.ActiveSessions);
            Assert.Equal(3, stats.SessionsAccepted);
            Assert.Equal(3, stats.HandshakeRetryResponses);
            Assert.Equal(3, stats.HandshakeAcceptResponses);
            Assert.Equal(0, stats.SessionsFaulted);
            Assert.Equal(0, stats.DroppedQueueFullPackets);
            Assert.Equal(0, stats.DroppedQueueFullBytes);
            Assert.True(stats.TxDatagrams >= 6, "handshake responses plus echoes expected");
            Assert.True(stats.TxBytes > 0);
            Assert.Equal(15, stats.RxDatagrams);
            Assert.Equal(6, handshake.ProcessCalls);
            Assert.Equal(3, probe.Calls.Count);
        }
        finally
        {
            foreach (Socket client in clients) client.Dispose();
            rogue?.Dispose();
            await server.DisposeAsync();
            await runTask.WaitAsync(TimeSpan.FromSeconds(10));
        }

        StreamCoreUdpServerStats final = server.GetStats();
        Assert.Equal(0, final.ActiveSessions);
        Assert.Equal(0, final.PendingSessions);
        Assert.Equal(0, final.QueuedDatagrams);
        Assert.Equal(0, final.QueuedBytes);
        Assert.Equal(1, handshake.DisposeCalls);
    }

    [Fact]
    public async Task RunAsync_token_cancellation_drains_cancellable_callbacks_and_disposes_once()
    {
        var probe = new SessionProbe
        {
            Behavior = async (_, cancellationToken) => await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false),
        };
        var handshake = new FakeHandshakeProcessor();
        await using var server = new StreamCoreUdpServer(TestOptions.Create(
            probe.Handler, maxSessions: 2, maxPendingSessions: 2, maxSessionsPerIp: 2, maxPendingPerIp: 2, handshakeProcessor: handshake));
        using var runCts = new CancellationTokenSource();
        Task runTask = server.RunAsync(runCts.Token);
        using var testCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using Socket client = await ConnectClientAsync(server.LocalEndPoint);
        await HandshakeAsync(client, TestWire.SessionId(1), testCts.Token);
        await TestWait.UntilAsync(() => server.GetStats() is { ActiveSessions: 1, SessionsAccepted: 1 }, 5000, "accepted session");

        runCts.Cancel();
        await runTask.WaitAsync(TimeSpan.FromSeconds(10));
        StreamCoreUdpServerStats stats = server.GetStats();
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(1, stats.SessionsCancelled);
        Assert.Equal(0, stats.SessionsForcedClosed);
        Assert.Equal(1, handshake.DisposeCalls);

        await server.DisposeAsync();
        await server.DisposeAsync();
        Assert.Equal(1, handshake.DisposeCalls);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.RunAsync());
    }

    [Fact]
    public async Task DisposeAsync_is_bounded_when_handler_ignores_cancellation_and_clears_state()
    {
        var probe = new SessionProbe();
        var never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        probe.Behavior = async (_, _) => await never.Task.ConfigureAwait(false);
        var handshake = new FakeHandshakeProcessor();
        await using var server = new StreamCoreUdpServer(TestOptions.Create(
            probe.Handler, maxSessions: 2, maxPendingSessions: 2, maxSessionsPerIp: 2, maxPendingPerIp: 2, shutdownTimeoutMs: 150, handshakeProcessor: handshake));
        Task runTask = server.RunAsync();
        using var testCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using Socket client = await ConnectClientAsync(server.LocalEndPoint);
        await HandshakeAsync(client, TestWire.SessionId(1), testCts.Token);
        await TestWait.UntilAsync(() => server.GetStats().ActiveSessions == 1, 5000, "active session");

        var stopwatch = Stopwatch.StartNew();
        await server.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        stopwatch.Stop();
        Assert.True(stopwatch.ElapsedMilliseconds < 3000, $"bounded dispose took {stopwatch.ElapsedMilliseconds} ms");
        await runTask.WaitAsync(TimeSpan.FromSeconds(5));

        StreamCoreUdpServerStats stats = server.GetStats();
        Assert.Equal(0, stats.ActiveSessions);
        Assert.Equal(0, stats.PendingSessions);
        Assert.Equal(1, stats.SessionsForcedClosed);
        Assert.Equal(0, stats.QueuedDatagrams);
        Assert.Equal(1, handshake.DisposeCalls);
        await server.DisposeAsync();
        Assert.Equal(1, handshake.DisposeCalls);

        never.TrySetResult();
        await Task.Delay(100);
        stats = server.GetStats();
        Assert.Equal(1, stats.SessionsForcedClosed);
        Assert.Equal(0, stats.SessionsCompleted);
        Assert.Equal(0, stats.SessionsCancelled);
        Assert.Equal(0, stats.ActiveSessions);
    }

    [Fact]
    public async Task Dispose_without_RunAsync_is_idempotent_and_disposes_handshake_once()
    {
        var probe = new SessionProbe();
        var handshake = new FakeHandshakeProcessor();
        var server = new StreamCoreUdpServer(TestOptions.Create(probe.Handler, handshakeProcessor: handshake));
        IPEndPoint local = server.LocalEndPoint;
        await server.DisposeAsync();
        await server.DisposeAsync();
        Assert.Equal(1, handshake.DisposeCalls);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.RunAsync());
        local.Port = 1;
        Assert.NotEqual(1, server.LocalEndPoint.Port);
    }

    [Fact]
    public void Options_validate_enforces_caps_bounds_and_required_handler()
    {
        var probe = new SessionProbe();
        TestOptions.Create(probe.Handler).Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, maxSessions: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, maxSessions: 1025).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, maxPendingSessions: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, maxPendingSessions: 1025).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, maxSessionsPerIp: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, maxPendingPerIp: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, pendingHandshakeTimeoutMs: 99).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, pendingHandshakeTimeoutMs: 600_001).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, inboundQueueMaxDatagrams: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, inboundQueueMaxBytes: 0).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, OutboundQueueMaxDatagrams = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, OutboundQueueMaxDatagrams = 65_537 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, OutboundQueueMaxBytes = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, OutboundQueueMaxBytes = (256 << 20) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => TestOptions.Create(probe.Handler, shutdownTimeoutMs: 0).Validate());
        var bufferDefaults = new StreamCoreUdpServerOptions();
        Assert.Equal(8 << 20, bufferDefaults.SocketReceiveBufferBytes);
        Assert.Equal(4 << 20, bufferDefaults.SocketSendBufferBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, SocketReceiveBufferBytes = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, SocketReceiveBufferBytes = (1 << 30) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, SocketSendBufferBytes = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, SocketSendBufferBytes = (1 << 30) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreUdpServerOptions { SessionHandler = probe.Handler, Port = 70000 }.Validate());
        Assert.Throws<ArgumentException>(() => new StreamCoreUdpServerOptions().Validate());
    }

    [Fact]
    public async Task Real_handshake_server_cookie_flow_establishes_session_over_loopback()
    {
        var probe = new SessionProbe();
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        probe.Behavior = async (_, _) => await gate.Task.ConfigureAwait(false);
        var options = TestOptions.Create(probe.Handler, maxSessions: 4, maxPendingSessions: 4, maxSessionsPerIp: 4, maxPendingPerIp: 4, handshakeProcessor: null);
        await using var server = new StreamCoreUdpServer(options);
        Task runTask = server.RunAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using Socket client = await ConnectClientAsync(server.LocalEndPoint);
        StreamCoreSessionId sessionId = TestWire.SessionId(1);
        byte[] nonce = new byte[16];
        for (int i = 0; i < nonce.Length; i++) nonce[i] = (byte)(0xA0 + i);
        byte[] hello = TestWire.PacketWithPayload(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, nonce, sequence: 1);
        await client.SendAsync(hello, SocketFlags.None, timeout.Token);
        byte[] retry = await ReceiveAsync(client, timeout.Token);
        Assert.True(StreamCoreWire.TryParsePacketInfo(retry, out StreamCorePacketInfo retryInfo));
        Assert.Equal(StreamCorePacketKind.Retry, retryInfo.Kind);
        Assert.Equal(StreamCoreRole.Responder, retryInfo.Direction);
        Assert.Equal(sessionId, retryInfo.SessionId);
        Assert.Equal(16, retryInfo.PayloadLength);
        byte[] cookie = retry.AsSpan(StreamCoreWire.HeaderBytes).ToArray();
        byte[] payload = new byte[32];
        nonce.CopyTo(payload, 0);
        cookie.CopyTo(payload, 16);
        byte[] helloWithCookie = TestWire.PacketWithPayload(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, payload, sequence: 1);
        await client.SendAsync(helloWithCookie, SocketFlags.None, timeout.Token);
        byte[] accept = await ReceiveAsync(client, timeout.Token);
        Assert.True(StreamCoreWire.TryParsePacketInfo(accept, out StreamCorePacketInfo acceptInfo));
        Assert.Equal(StreamCorePacketKind.Accept, acceptInfo.Kind);
        Assert.Equal(StreamCoreRole.Responder, acceptInfo.Direction);
        Assert.Equal(sessionId, acceptInfo.SessionId);
        await TestWait.UntilAsync(() => probe.Calls.Count == 1, 5000, "real handshake session accepted");

        byte[] data = TestWire.PacketWithPayload(StreamCorePacketKind.Data, sessionId, StreamCoreRole.Initiator, "hello"u8.ToArray());
        await client.SendAsync(data, SocketFlags.None, timeout.Token);
        HandlerCall call = Assert.Single(probe.Calls);
        byte[] buffer = new byte[256];
        int read = await call.Transport.ReceiveAsync(buffer, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(data, buffer[..read].ToArray());
        Assert.Equal(0, server.GetStats().PendingSessions);
        gate.TrySetResult();
        await server.DisposeAsync();
        await runTask.WaitAsync(TimeSpan.FromSeconds(10));
    }
}
