using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;
using Xunit.Abstractions;

namespace Lingran.StreamCore.Blackbox.Tests;

public sealed class ResourceAndConcurrencyTests
{
    private readonly ITestOutputHelper _output;

    public ResourceAndConcurrencyTests(ITestOutputHelper output)
    {
        _output = output;
    }

    private static (StreamCoreDuplexSession Session, SimulatedDatagramTransport Transport) CreateIdle(ProtocolConfig config, int seed)
    {
        var transport = new SimulatedDatagramTransport(seed);
        try
        {
            var context = new StreamCoreSessionContext(StreamCoreSessionId.CreateRandom(), StreamCoreRole.Initiator);
            var session = new StreamCoreDuplexSession(transport, context, config);
            return (session, transport);
        }
        catch
        {
            transport.DisposeAsync().AsTask().GetAwaiter().GetResult();
            throw;
        }
    }

    private static long ManagedMemoryAfterGc()
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        return GC.GetTotalMemory(true);
    }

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
    public async Task IdleDefaultSessions_DoNotPreallocateLargeWindows_AndReleaseAfterDispose()
    {
        ProtocolConfig config = TestConfigs.DefaultQuiet();
        long baseline = ManagedMemoryAfterGc();
        long rssBaseline = Process.GetCurrentProcess().WorkingSet64;
        var sessions = new List<StreamCoreDuplexSession>();
        var transports = new List<SimulatedDatagramTransport>();
        try
        {
            for (int i = 0; i < 4; i++)
            {
                (StreamCoreDuplexSession session, SimulatedDatagramTransport transport) = CreateIdle(config, 1000 + i);
                sessions.Add(session);
                transports.Add(transport);
            }
            long afterCreate = ManagedMemoryAfterGc();
            long rssAfter = Process.GetCurrentProcess().WorkingSet64;
            long managedDelta = afterCreate - baseline;
            long rssDelta = rssAfter - rssBaseline;
            _output.WriteLine($"Idle sessions=4 default-config: managed delta={managedDelta} B ({managedDelta / 1024.0 / 1024.0:0.00} MiB), RSS delta={rssDelta} B");
            Assert.True(managedDelta < 48L * 1024 * 1024, $"4 idle default-config sessions allocated {managedDelta / 1024.0 / 1024.0:0.00} MiB managed memory; eager full-window allocation is not lazy.");
            Assert.True(rssDelta < 256L * 1024 * 1024, $"4 idle sessions increased process RSS by {rssDelta / 1024.0 / 1024.0:0.00} MiB.");

            await Task.WhenAll(sessions.Select(s => s.DisposeAsync().AsTask())).WithDeadline(TestWait.Default, "disposing 4 idle sessions");
            foreach (SimulatedDatagramTransport transport in transports)
            {
                await transport.WaitForQuiescenceAsync(TestWait.Short);
            }
            long afterDispose = ManagedMemoryAfterGc();
            long retained = afterDispose - baseline;
            _output.WriteLine($"After disposing idle sessions: retained managed={retained} B ({retained / 1024.0:0.0} KiB)");
            Assert.True(retained < 16L * 1024 * 1024, $"Retained managed memory after idle-session dispose is {retained / 1024.0 / 1024.0:0.00} MiB.");
        }
        finally
        {
            foreach (StreamCoreDuplexSession session in sessions)
            {
                await DisposeQuietlyAsync(session);
            }
            foreach (SimulatedDatagramTransport transport in transports)
            {
                await transport.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task CreateDisposeChurn_64SmallSessions_DoesNotLeakMemoryOrLoops()
    {
        ProtocolConfig config = TestConfigs.Small(keepAliveIntervalMs: 0, closeTimeoutMs: 100);
        // Warm up JIT/static caches before taking the baseline.
        for (int i = 0; i < 4; i++)
        {
            (StreamCoreDuplexSession warmSession, SimulatedDatagramTransport warmTransport) = CreateIdle(config, 50 + i);
            await warmSession.DisposeAsync().WithDeadline(TestWait.Short, "warmup dispose");
            await warmTransport.DisposeAsync();
        }
        long managedBaseline = ManagedMemoryAfterGc();
        long rssBaseline = Process.GetCurrentProcess().WorkingSet64;
        int total = 0;
        for (int batch = 0; batch < 4; batch++)
        {
            var sessions = new List<StreamCoreDuplexSession>();
            var transports = new List<SimulatedDatagramTransport>();
            for (int i = 0; i < 16; i++)
            {
                (StreamCoreDuplexSession session, SimulatedDatagramTransport transport) = CreateIdle(config, 2000 + batch * 16 + i);
                sessions.Add(session);
                transports.Add(transport);
            }
            total += sessions.Count;
            await Task.WhenAll(sessions.Select(s => s.DisposeAsync().AsTask())).WithDeadline(TestWait.Default, $"batch {batch} dispose");
            foreach (SimulatedDatagramTransport transport in transports)
            {
                await transport.WaitForQuiescenceAsync(TestWait.Short);
            }
            long managedNow = ManagedMemoryAfterGc();
            _output.WriteLine($"After {total} create/dispose cycles: managed={managedNow} B, delta={managedNow - managedBaseline} B, RSS delta={Process.GetCurrentProcess().WorkingSet64 - rssBaseline} B");
            long growth = managedNow - managedBaseline;
            Assert.True(growth < 12L * 1024 * 1024, $"Managed memory grew by {growth / 1024.0 / 1024.0:0.00} MiB after {total} create/dispose cycles.");
        }
        long managedFinal = ManagedMemoryAfterGc();
        long managedGrowthFinal = managedFinal - managedBaseline;
        long rssGrowth = Process.GetCurrentProcess().WorkingSet64 - rssBaseline;
        _output.WriteLine($"Final 64-session churn: managed growth={managedGrowthFinal} B, RSS growth={rssGrowth} B");
        Assert.True(managedGrowthFinal < 12L * 1024 * 1024, $"64 create/dispose sessions retained {managedGrowthFinal / 1024.0 / 1024.0:0.00} MiB managed memory.");
        Assert.True(rssGrowth < 160L * 1024 * 1024, $"64 create/dispose sessions grew RSS by {rssGrowth / 1024.0 / 1024.0:0.00} MiB.");
    }

    [Fact]
    public async Task ConcurrentSimulatedSessions_8_AreByteExactInBothDirections()
    {
        const int count = 8;
        var pairs = new List<SessionPair>();
        try
        {
            for (int i = 0; i < count; i++)
            {
                pairs.Add(SessionPair.Create(TestConfigs.Medium(), seed: 300 + i));
            }
            Task[] tasks = new Task[count];
            for (int i = 0; i < count; i++)
            {
                int index = i;
                SessionPair pair = pairs[index];
                byte[] fromA = StreamIo.RandomBytes(32_768 + index * 257, 400 + index);
                byte[] fromB = StreamIo.RandomBytes(20_480 + index * 191, 500 + index);
                tasks[index] = Task.Run(async () =>
                {
                    Task writeA = Task.Run(async () =>
                    {
                        await StreamIo.WriteChunksAsync(pair.A.Stream, fromA, StreamIo.Chunks(fromA.Length, 600 + index, 2048), TestWait.Long);
                        await pair.A.CompleteWritingAsync().WithDeadline(TestWait.Default, $"session {index} A half-close");
                    });
                    Task writeB = Task.Run(async () =>
                    {
                        await StreamIo.WriteChunksAsync(pair.B.Stream, fromB, StreamIo.Chunks(fromB.Length, 700 + index, 2048), TestWait.Long);
                        await pair.B.CompleteWritingAsync().WithDeadline(TestWait.Default, $"session {index} B half-close");
                    });
                    Task readAtB = Task.Run(async () =>
                    {
                        byte[] got = await StreamIo.ReadExactlyAsync(pair.B.Stream, fromA.Length, TestWait.Long);
                        StreamIo.AssertBytesEqual(fromA, got, $"concurrent session {index} A->B");
                        Assert.Equal(0, await StreamIo.ReadEofAsync(pair.B.Stream, TestWait.Default));
                    });
                    Task readAtA = Task.Run(async () =>
                    {
                        byte[] got = await StreamIo.ReadExactlyAsync(pair.A.Stream, fromB.Length, TestWait.Long);
                        StreamIo.AssertBytesEqual(fromB, got, $"concurrent session {index} B->A");
                        Assert.Equal(0, await StreamIo.ReadEofAsync(pair.A.Stream, TestWait.Default));
                    });
                    await Task.WhenAll(writeA, writeB, readAtB, readAtA);
                    Assert.Equal(fromA.Length, pair.B.GetStats().AppBytesReceived);
                    Assert.Equal(fromB.Length, pair.A.GetStats().AppBytesReceived);
                });
            }
            await Task.WhenAll(tasks).WithDeadline(TimeSpan.FromSeconds(60), "8 concurrent full-duplex simulated sessions");
        }
        finally
        {
            foreach (SessionPair pair in pairs)
            {
                await pair.DisposeAsync();
            }
        }
        foreach (SessionPair pair in pairs)
        {
            await pair.TransportA.WaitForQuiescenceAsync(TestWait.Short);
            await pair.TransportB.WaitForQuiescenceAsync(TestWait.Short);
        }
    }

    [Fact]
    public async Task ConcurrentLoopbackSessions_16_AreByteExactInBothDirections()
    {
        const int count = 16;
        ProtocolConfig config = TestConfigs.Small();
        var sockets = new List<Socket>();
        var sessions = new List<StreamCoreDuplexSession>();
        try
        {
            var pairs = new List<(StreamCoreDuplexSession A, StreamCoreDuplexSession B)>();
            for (int i = 0; i < count; i++)
            {
                var socketA = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                var socketB = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                sockets.Add(socketA);
                sockets.Add(socketB);
                socketA.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                socketB.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                socketA.Connect(socketB.LocalEndPoint!);
                socketB.Connect(socketA.LocalEndPoint!);
                StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
                var sessionA = new StreamCoreDuplexSession(socketA, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), config);
                sessions.Add(sessionA);
                var sessionB = new StreamCoreDuplexSession(socketB, new StreamCoreSessionContext(id, StreamCoreRole.Responder), config);
                sessions.Add(sessionB);
                pairs.Add((sessionA, sessionB));
            }

            Task[] tasks = new Task[count];
            for (int i = 0; i < count; i++)
            {
                int index = i;
                (StreamCoreDuplexSession a, StreamCoreDuplexSession b) = pairs[index];
                byte[] fromA = StreamIo.RandomBytes(4096 + index * 131, 800 + index);
                byte[] fromB = StreamIo.RandomBytes(3072 + index * 97, 900 + index);
                tasks[index] = Task.Run(async () =>
                {
                    Task writeA = Task.Run(async () =>
                    {
                        await StreamIo.WriteChunksAsync(a.Stream, fromA, StreamIo.Chunks(fromA.Length, 1000 + index, 512), TestWait.Long);
                        await a.CompleteWritingAsync().WithDeadline(TestWait.Default, $"loopback {index} A half-close");
                    });
                    Task writeB = Task.Run(async () =>
                    {
                        await StreamIo.WriteChunksAsync(b.Stream, fromB, StreamIo.Chunks(fromB.Length, 1100 + index, 512), TestWait.Long);
                        await b.CompleteWritingAsync().WithDeadline(TestWait.Default, $"loopback {index} B half-close");
                    });
                    Task readAtB = Task.Run(async () =>
                    {
                        byte[] got = await StreamIo.ReadExactlyAsync(b.Stream, fromA.Length, TestWait.Long);
                        StreamIo.AssertBytesEqual(fromA, got, $"loopback session {index} A->B");
                        Assert.Equal(0, await StreamIo.ReadEofAsync(b.Stream, TestWait.Default));
                    });
                    Task readAtA = Task.Run(async () =>
                    {
                        byte[] got = await StreamIo.ReadExactlyAsync(a.Stream, fromB.Length, TestWait.Long);
                        StreamIo.AssertBytesEqual(fromB, got, $"loopback session {index} B->A");
                        Assert.Equal(0, await StreamIo.ReadEofAsync(a.Stream, TestWait.Default));
                    });
                    await Task.WhenAll(writeA, writeB, readAtB, readAtA);
                });
            }
            await Task.WhenAll(tasks).WithDeadline(TimeSpan.FromSeconds(60), "16 concurrent loopback sessions");
            for (int i = 0; i < count; i++)
            {
                Assert.True(pairs[i].A.GetStats().IsFullyDelivered, $"loopback session {i} A not fully delivered.");
                Assert.True(pairs[i].B.GetStats().IsFullyDelivered, $"loopback session {i} B not fully delivered.");
            }
        }
        finally
        {
            foreach (StreamCoreDuplexSession session in sessions)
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
