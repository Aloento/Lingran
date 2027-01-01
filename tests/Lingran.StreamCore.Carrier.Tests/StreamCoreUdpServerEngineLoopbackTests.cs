using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier.Tests;

/// <summary>
/// Loopback proof that a real <see cref="StreamCoreUdpServer"/> (shared socket plus bounded demux queue) can carry
/// full <see cref="StreamCoreDuplexSession"/> engine sessions in both directions, including the synchronous send path
/// that the server exposes to per-session transports.
/// </summary>
public sealed class StreamCoreUdpServerEngineLoopbackTests
{
    private static ProtocolConfig EngineConfig() => new()
    {
        AdaptiveParity = false,
        K = 16,
        SymbolBytes = 512,
        BaseParityRows = 4,
        MaxExtraRepairRows = 2,
        WindowBlocks = 64,
        FlowWindowBytes = 4 << 20,
        PrequeuePackets = 192,
        BurstPackets = 32,
        ReportIntervalMs = 5,
        MaxReportEntries = 32,
        InitialRateMbps = 1000.0,
        FloorMbps = 100.0,
        TailFlushMs = 1,
        KeepAliveIntervalMs = 100,
        WarmupDurationMs = 0,
        MaxSendBufferBytes = 1 << 20,
        MaxReceiveBufferBytes = 1 << 20,
        CloseTimeoutMs = 2000,
        EnableLinuxBatchIo = false,
    };

    private static byte[] Pattern(int seed, int length)
    {
        byte[] bytes = new byte[length];
        uint state = (uint)(seed * 2654435761u + 1u);
        for (int i = 0; i < length; i++)
        {
            state ^= state << 13; state ^= state >> 17; state ^= state << 5;
            bytes[i] = (byte)state;
        }
        return bytes;
    }

    private static async Task<byte[]> ReceiveAsync(Socket socket, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[2048];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        int received = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
        return buffer[..received];
    }

    private static async Task HandshakeAsync(Socket socket, StreamCoreSessionId sessionId, CancellationToken cancellationToken)
    {
        await socket.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 16, sequence: 1), SocketFlags.None, cancellationToken);
        byte[] retry = await ReceiveAsync(socket, cancellationToken);
        Assert.True(StreamCoreWire.TryParsePacketInfo(retry, out StreamCorePacketInfo retryInfo));
        Assert.Equal(StreamCorePacketKind.Retry, retryInfo.Kind);
        Assert.Equal(sessionId, retryInfo.SessionId);
        Assert.Equal(StreamCoreRole.Responder, retryInfo.Direction);
        await socket.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 32, sequence: 1), SocketFlags.None, cancellationToken);
        byte[] accept = await ReceiveAsync(socket, cancellationToken);
        Assert.True(StreamCoreWire.TryParsePacketInfo(accept, out StreamCorePacketInfo acceptInfo));
        Assert.Equal(StreamCorePacketKind.Accept, acceptInfo.Kind);
        Assert.Equal(sessionId, acceptInfo.SessionId);
        Assert.Equal(StreamCoreRole.Responder, acceptInfo.Direction);
    }

    private static async Task<byte[]> ReadToEndAsync(Stream stream)
    {
        using var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer);
        return buffer.ToArray();
    }

    [Fact]
    public async Task Real_shared_socket_server_forwards_engine_session_bidirectionally()
    {
        ProtocolConfig cfg = EngineConfig();
        StreamCoreSessionId sessionId = StreamCoreSessionId.CreateRandom();
        byte[] request = Pattern(5, 96_000);
        byte[] response = Pattern(6, 64_000);
        var probe = new SessionProbe();
        var responseWritten = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var testFinished = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool handlerFaulted = false;
        probe.Behavior = async (call, cancellationToken) =>
        {
            try
            {
                await using var session = new StreamCoreDuplexSession(call.Transport, call.Context, cfg, leaveTransportOpen: true);
                byte[] atServer = await ReadToEndAsync(session.Stream).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
                Assert.Equal(request, atServer);
                await session.Stream.WriteAsync(response, cancellationToken);
                await session.Stream.CompleteWritingAsync();
                responseWritten.TrySetResult();
                await testFinished.Task.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken);
            }
            catch (Exception ex)
            {
                handlerFaulted = true;
                responseWritten.TrySetException(ex);
                throw;
            }
        };
        var handshake = new FakeHandshakeProcessor();
        var options = TestOptions.Create(probe.Handler, maxSessions: 4, maxPendingSessions: 4, maxSessionsPerIp: 4, maxPendingPerIp: 4, handshakeProcessor: handshake);
        await using var server = new StreamCoreUdpServer(options);
        Task runTask = server.RunAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Socket? socket = null;
        StreamCoreDuplexSession? client = null;
        bool clientDisposed = false;
        try
        {
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            socket.Connect(server.LocalEndPoint);
            await HandshakeAsync(socket, sessionId, cts.Token);
            client = new StreamCoreDuplexSession(socket, new StreamCoreSessionContext(sessionId, StreamCoreRole.Initiator), cfg);
            await client.Stream.WriteAsync(request, cts.Token);
            await client.Stream.CompleteWritingAsync();
            byte[] atClient = await ReadToEndAsync(client.Stream).WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
            Assert.Equal(response, atClient);
            await responseWritten.Task.WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
            Assert.False(handlerFaulted);
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            clientDisposed = true;
            testFinished.TrySetResult();
            await TestWait.UntilAsync(() => server.GetStats() is { ActiveSessions: 0, SessionsAccepted: 1 }, 5000, "server session finishes after handler returns");
            StreamCoreUdpServerStats stats = server.GetStats();
            Assert.Equal(0, stats.SessionsFaulted);
            Assert.Equal(0, stats.DroppedQueueFullPackets);
            Assert.Equal(0, stats.DroppedQueueFullBytes);
            Assert.True(stats.TxDatagrams >= 2, "handshake responses plus engine datagrams expected");
            Assert.True(stats.TxBytes > 0);
            Assert.Single(probe.Calls);
            Assert.Equal(0, handshake.PendingHandshakes);
        }
        finally
        {
            testFinished.TrySetResult();
            if (client is not null && !clientDisposed)
            {
                try { await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)); }
                catch (Exception) { }
            }
            socket?.Dispose();
            await server.DisposeAsync();
            await runTask.WaitAsync(TimeSpan.FromSeconds(10));
        }
    }
}
