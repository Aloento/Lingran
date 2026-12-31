using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class SharedListenerDemuxTests
{
    private static long RejectionTotal(StreamCoreSessionStats s)
        => s.InvalidPackets + s.InvalidReports + s.RejectedVersion + s.RejectedForeignPackets + s.RejectedWrongDirection + s.ReplayReports;

    private static async Task DisposeQuietlyAsync(StreamCoreDuplexSession? session)
    {
        if (session is null) return;
        try
        {
            await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception)
        {
        }
    }

    [Fact]
    public async Task SharedListener_DemuxesByRemoteEndpointAndSessionId_WithConcurrentLoopbackClients()
    {
        ProtocolConfig config = TestConfigs.Small();
        await using var listener = new SharedUdpDemuxListener();
        StreamCoreSessionId sharedId = StreamCoreSessionId.CreateRandom();
        StreamCoreSessionId otherId = StreamCoreSessionId.CreateRandom();
        const int clientCount = 3;

        var sockets = new List<Socket>();
        var clientSessions = new List<StreamCoreDuplexSession>();
        var serverSessions = new List<StreamCoreDuplexSession>();
        try
        {
            for (int i = 0; i < clientCount; i++)
            {
                StreamCoreSessionId id = i < 2 ? sharedId : otherId;
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                sockets.Add(socket);
                socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                socket.Connect(listener.EndPoint);
                var local = (IPEndPoint)socket.LocalEndPoint!;

                UdpSessionTransport transport = listener.Register(local, id);
                var serverSession = new StreamCoreDuplexSession(
                    transport,
                    new StreamCoreSessionContext(id, StreamCoreRole.Responder),
                    config,
                    leaveTransportOpen: true);
                serverSessions.Add(serverSession);
                var clientSession = new StreamCoreDuplexSession(
                    socket,
                    new StreamCoreSessionContext(id, StreamCoreRole.Initiator),
                    config);
                clientSessions.Add(clientSession);
            }

            // Demux must include the remote 5-tuple, not just SessionId: two routes share sharedId.
            long[] rejectionBefore = serverSessions.Select(s => RejectionTotal(s.GetStats())).ToArray();

            byte[] unknownRouteFromThird = WireTestPackets.DataPacket(sharedId, StreamCoreRole.Initiator, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows);
            await sockets[2].SendAsync(unknownRouteFromThird, SocketFlags.None);

            byte[] unknownRouteFromFirst = WireTestPackets.DataPacket(otherId, StreamCoreRole.Initiator, 1, 0, 0, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows);
            await sockets[0].SendAsync(unknownRouteFromFirst, SocketFlags.None);

            byte[] malformed = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
            await sockets[1].SendAsync(malformed, SocketFlags.None);

            await TestWait.UntilAsync(() => listener.DemuxDrops >= 3, TestWait.Short, "three demux drops (wrong 5-tuple or malformed)");

            // A routed but invalid packet for the first client's sharedId must reach only session 0.
            byte[] routedInvalid = WireTestPackets.DataPacket(sharedId, StreamCoreRole.Initiator, 1, 0, (ushort)config.K, config.SymbolBytes, (byte)config.K, (byte)config.BaseParityRows);
            await sockets[0].SendAsync(routedInvalid, SocketFlags.None);

            await TestWait.UntilAsync(
                () => RejectionTotal(serverSessions[0].GetStats()) > rejectionBefore[0],
                TestWait.Short,
                "invalid routed packet counted by session 0");
            Assert.Equal(rejectionBefore[1], RejectionTotal(serverSessions[1].GetStats()));
            Assert.Equal(rejectionBefore[2], RejectionTotal(serverSessions[2].GetStats()));

            byte[][] payloads = new byte[clientCount][];
            for (int i = 0; i < clientCount; i++)
            {
                payloads[i] = StreamIo.RandomBytes(2048 + i * 333, 900 + i);
            }

            Task[] serverTasks = new Task[clientCount];
            Task[] clientTasks = new Task[clientCount];
            for (int i = 0; i < clientCount; i++)
            {
                int index = i;
                byte[] payload = payloads[index];
                serverTasks[index] = Task.Run(async () =>
                {
                    byte[] received = await StreamIo.ReadExactlyAsync(serverSessions[index].Stream, payload.Length, TestWait.Default);
                    StreamIo.AssertBytesEqual(payload, received, $"server receive client {index}");
                    Assert.Equal(0, await StreamIo.ReadEofAsync(serverSessions[index].Stream, TestWait.Short));
                    await StreamIo.WriteChunksAsync(serverSessions[index].Stream, received, StreamIo.Chunks(received.Length, 300 + index, 700, includeTinyWrites: false), TestWait.Default);
                    await serverSessions[index].CompleteWritingAsync().WithDeadline(TestWait.Short, $"server {index} half-close");
                });
                clientTasks[index] = Task.Run(async () =>
                {
                    await StreamIo.WriteChunksAsync(clientSessions[index].Stream, payload, StreamIo.Chunks(payload.Length, 500 + index, 600), TestWait.Default);
                    await clientSessions[index].CompleteWritingAsync().WithDeadline(TestWait.Short, $"client {index} half-close");
                    byte[] echoed = await StreamIo.ReadExactlyAsync(clientSessions[index].Stream, payload.Length, TestWait.Default);
                    StreamIo.AssertBytesEqual(payload, echoed, $"client {index} echo");
                    Assert.Equal(0, await StreamIo.ReadEofAsync(clientSessions[index].Stream, TestWait.Short));
                });
            }

            await Task.WhenAll(serverTasks.Concat(clientTasks)).WithDeadline(TestWait.Long, "3 concurrent loopback demux sessions");
            for (int i = 0; i < clientCount; i++)
            {
                Assert.Equal(payloads[i].Length, serverSessions[i].GetStats().AppBytesReceived);
                Assert.Equal(payloads[i].Length, clientSessions[i].GetStats().AppBytesReceived);
                Assert.True(clientSessions[i].GetStats().EndReceived, $"client {i} must observe peer END.");
                Assert.True(serverSessions[i].GetStats().EndReceived, $"server {i} must observe peer END.");
            }
        }
        finally
        {
            foreach (StreamCoreDuplexSession session in clientSessions)
            {
                await DisposeQuietlyAsync(session);
            }
            foreach (StreamCoreDuplexSession session in serverSessions)
            {
                await DisposeQuietlyAsync(session);
            }
            foreach (Socket socket in sockets)
            {
                socket.Dispose();
            }
        }
    }
}
