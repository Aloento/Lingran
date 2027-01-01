using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier.Tests;

/// <summary>
/// Real shared-socket regressions for the per-session outbound queue: concurrent sessions, the synchronous engine send
/// path, exact wire echoes and conservation between receive/send counters.
/// </summary>
public sealed class StreamCoreUdpServerOutboundQueueTests
{
    private static async Task<byte[]> ReceiveAsync(Socket socket, byte[] buffer, CancellationToken cancellationToken)
    {
        int n = await socket.ReceiveAsync(buffer.AsMemory(0, buffer.Length), SocketFlags.None, cancellationToken).ConfigureAwait(false);
        return buffer[..n];
    }

    private static async Task<int> RunEchoClientAsync(IPEndPoint server, int seed, int datagrams, int payloadLength, int window, CancellationToken cancellationToken)
    {
        StreamCoreSessionId sessionId = TestWire.SessionId((byte)seed);
        using Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.ReceiveBufferSize = 4 << 20;
        socket.SendBufferSize = 4 << 20;
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        socket.Connect(server);
        byte[] receiveBuffer = new byte[2048];
        await socket.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 16, sequence: 1), SocketFlags.None, cancellationToken).ConfigureAwait(false);
        byte[] retry = await ReceiveAsync(socket, receiveBuffer, cancellationToken).ConfigureAwait(false);
        Assert.True(StreamCoreWire.TryParsePacketInfo(retry, out StreamCorePacketInfo retryInfo));
        Assert.Equal(StreamCorePacketKind.Retry, retryInfo.Kind);
        await socket.SendAsync(TestWire.Packet(StreamCorePacketKind.Hello, sessionId, StreamCoreRole.Initiator, 32, sequence: 1), SocketFlags.None, cancellationToken).ConfigureAwait(false);
        byte[] accept = await ReceiveAsync(socket, receiveBuffer, cancellationToken).ConfigureAwait(false);
        Assert.True(StreamCoreWire.TryParsePacketInfo(accept, out StreamCorePacketInfo acceptInfo));
        Assert.Equal(StreamCorePacketKind.Accept, acceptInfo.Kind);
        using var windowGate = new SemaphoreSlim(window, window);
        bool[] seen = new bool[datagrams + 1];
        int received = 0;
        Task receiveTask = Task.Run(async () =>
        {
            while (Volatile.Read(ref received) < datagrams)
            {
                byte[] echo = await ReceiveAsync(socket, receiveBuffer, cancellationToken).ConfigureAwait(false);
                Assert.True(StreamCoreWire.TryParsePacketInfo(echo, out StreamCorePacketInfo info));
                Assert.Equal(StreamCorePacketKind.Data, info.Kind);
                Assert.Equal(sessionId, info.SessionId);
                Assert.InRange(info.Sequence, 1u, (uint)datagrams);
                Assert.False(seen[info.Sequence]);
                seen[info.Sequence] = true;
                byte[] expected = TestWire.Packet(
                    StreamCorePacketKind.Data, sessionId, StreamCoreRole.Initiator, payloadLength,
                    sequence: info.Sequence, blockId: info.BlockId, aux: info.Aux, index: info.Index,
                    dataCount: info.DataCount, baseParityRows: info.BaseParityRows);
                Assert.Equal(expected, echo);
                Interlocked.Increment(ref received);
                windowGate.Release();
            }
        });
        for (int i = 0; i < datagrams; i++)
        {
            await windowGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            byte[] packet = TestWire.Packet(
                StreamCorePacketKind.Data, sessionId, StreamCoreRole.Initiator, payloadLength,
                sequence: (uint)(i + 1), blockId: (uint)(i / 16), aux: 0, index: (ushort)(i % 16), dataCount: 16);
            await socket.SendAsync(packet, SocketFlags.None, cancellationToken).ConfigureAwait(false);
        }
        await receiveTask.ConfigureAwait(false);
        Assert.Equal(datagrams, Volatile.Read(ref received));
        return received;
    }

    [Fact]
    public async Task Real_shared_socket_server_serves_concurrent_echo_sessions_with_conserved_counters()
    {
        var handshake = new FakeHandshakeProcessor();
        var server = new StreamCoreUdpServer(new StreamCoreUdpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            MaxSessions = 16,
            MaxPendingSessions = 16,
            MaxSessionsPerIp = 16,
            MaxPendingPerIp = 16,
            SocketReceiveBufferBytes = 1 << 20,
            SocketSendBufferBytes = 1 << 20,
            InboundQueueMaxDatagrams = 512,
            InboundQueueMaxBytes = 1 << 20,
            HandshakeProcessor = handshake,
            SessionHandler = async (transport, context, remoteEndPoint, cancellationToken) =>
            {
                var sync = (IStreamCoreSyncSendTransport)transport;
                byte[] buffer = new byte[2048];
                try
                {
                    while (true)
                    {
                        int n = await transport.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
                        sync.Send(buffer.AsSpan(0, n));
                    }
                }
                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException)
                {
                }
            },
        });
        Task runTask = server.RunAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        try
        {
            const int sessions = 4;
            const int datagrams = 200;
            const int payloadLength = 256;
            var results = await Task.WhenAll(Enumerable.Range(0, sessions).Select(i =>
                RunEchoClientAsync(server.LocalEndPoint, i + 1, datagrams, payloadLength, window: 16, cts.Token)));
            Assert.All(results, count => Assert.Equal(datagrams, count));
            await TestWait.UntilAsync(() => server.GetStats() is { OutboundQueuedDatagrams: 0, QueuedDatagrams: 0 }, 5000, "queues drain");
            StreamCoreUdpServerStats stats = server.GetStats();
            long expectedData = (long)sessions * datagrams;
            Assert.Equal(sessions, stats.ActiveSessions);
            Assert.Equal(sessions, stats.SessionsAccepted);
            Assert.Equal(0, stats.SessionsFaulted);
            Assert.Equal(0, stats.SessionsCancelled);
            Assert.Equal(expectedData + 2L * sessions, stats.RxDatagrams);
            Assert.Equal(expectedData + 2L * sessions, stats.TxDatagrams);
            Assert.Equal(stats.RxBytes + 16L * sessions, stats.TxBytes);
            Assert.Equal(0, stats.TxFailures);
            Assert.Equal(0, stats.DroppedQueueFullPackets);
            Assert.Equal(0, stats.DroppedQueueFullBytes);
            Assert.Equal(0, stats.OutboundDiscardedClosedDatagrams);
            Assert.Equal(0, stats.OutboundRejectedCanceledDatagrams);
            Assert.Equal(0, stats.OutboundQueuedBytes);
            Assert.Equal(0, stats.ReceiveSocketErrors);
            Assert.Equal(0, handshake.PendingHandshakes);
        }
        finally
        {
            await server.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            await runTask.WaitAsync(TimeSpan.FromSeconds(10));
        }
    }
}
