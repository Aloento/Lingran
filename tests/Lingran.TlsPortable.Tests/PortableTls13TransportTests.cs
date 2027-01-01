using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Xunit.Abstractions;

namespace Lingran.TlsPortable.Tests;

public sealed class PortableTls13TransportTests : IClassFixture<TestPki>
{
    private readonly TestPki _pki;
    private readonly ITestOutputHelper _output;

    public PortableTls13TransportTests(TestPki pki, ITestOutputHelper output)
    {
        _pki = pki;
        _output = output;
    }

    [Fact]
    public async Task FullDuplex_ConcurrentBidirectionalTransfer_4MiBEachDirection_IsByteExact()
    {
        const int size = 4 * 1024 * 1024;
        byte[] clientToServer = TestHelpers.DeterministicBytes(size, 1);
        byte[] serverToClient = TestHelpers.DeterministicBytes(size, 2);
        byte[] receivedByServer = new byte[size];
        byte[] receivedByClient = new byte[size];

        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        try
        {
            Assert.Equal(0, await client.ReadAsync(Memory<byte>.Empty));
            await Task.WhenAll(
                    TestHelpers.WriteAllAsync(client, clientToServer, 16384),
                    TestHelpers.WriteAllAsync(server, serverToClient, 16384),
                    TestHelpers.ReadExactlyAsync(client, receivedByClient, 0, size),
                    TestHelpers.ReadExactlyAsync(server, receivedByServer, 0, size))
                .WaitAsync(TimeSpan.FromSeconds(60));
            Assert.True(clientToServer.AsSpan().SequenceEqual(receivedByServer), "client->server bytes differ");
            Assert.True(serverToClient.AsSpan().SequenceEqual(receivedByClient), "server->client bytes differ");
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task SynchronousAndSpanOverloads_AreByteExact()
    {
        byte[] clientToServer = TestHelpers.DeterministicBytes(256 * 1024, 3);
        byte[] serverToClient = TestHelpers.DeterministicBytes(256 * 1024 + 17, 4);

        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        try
        {
            Task serverReadTask = Task.Run(() =>
            {
                byte[] buffer = new byte[clientToServer.Length];
                int offset = 0;
                while (offset < buffer.Length)
                {
                    int read = server.Read(buffer.AsSpan(offset));
                    if (read <= 0)
                        throw new EndOfStreamException();
                    offset += read;
                }
                Assert.True(clientToServer.AsSpan().SequenceEqual(buffer));
            });
            await Task.Run(() =>
            {
                for (int offset = 0; offset < clientToServer.Length; offset += 1024)
                {
                    int count = Math.Min(1024, clientToServer.Length - offset);
                    client.Write(clientToServer, offset, count);
                }
                client.Flush();
            });
            await serverReadTask.WaitAsync(TimeSpan.FromSeconds(30));

            Task serverWriteTask = Task.Run(() =>
            {
                for (int offset = 0; offset < serverToClient.Length; offset += 2048)
                {
                    int count = Math.Min(2048, serverToClient.Length - offset);
                    server.Write(serverToClient.AsSpan(offset, count));
                }
                server.Flush();
            });
            await Task.Run(() =>
            {
                byte[] buffer = new byte[serverToClient.Length];
                int offset = 0;
                while (offset < buffer.Length)
                {
                    int read = client.Read(buffer, offset, buffer.Length - offset);
                    if (read <= 0)
                        throw new EndOfStreamException();
                    offset += read;
                }
                Assert.True(serverToClient.AsSpan().SequenceEqual(buffer));
            });
            await serverWriteTask.WaitAsync(TimeSpan.FromSeconds(30));
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task ConcurrentWriteAwaitsAndConcurrentReadAwaits_AreSerializedByTheStream()
    {
        const int writers = 4;
        const int blocksPerWriter = 48;
        const int blockSize = 4096;
        int totalBytes = writers * blocksPerWriter * blockSize;

        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        try
        {
            Task[] writeTasks = Enumerable.Range(0, writers)
                .Select(tag => Task.Run(async () =>
                {
                    byte[] block = new byte[blockSize];
                    Array.Fill(block, (byte)(0x40 + tag));
                    for (int index = 0; index < blocksPerWriter; index++)
                        await client.WriteAsync(block);
                }))
                .ToArray();
            Task[] writeCompletionTasks = writeTasks.Append(Task.Run(async () =>
            {
                byte[] buffer = new byte[totalBytes];
                int offset = 0;
                while (offset < buffer.Length)
                {
                    int read = await server.ReadAsync(buffer.AsMemory(offset, Math.Min(8192, buffer.Length - offset)));
                    if (read <= 0)
                        throw new EndOfStreamException();
                    offset += read;
                }
                var counts = new int[writers];
                for (int block = 0; block < totalBytes / blockSize; block++)
                {
                    byte tag = buffer[block * blockSize];
                    Assert.InRange(tag, (byte)0x40, (byte)(0x40 + writers - 1));
                    for (int index = 0; index < blockSize; index++)
                        Assert.Equal(tag, buffer[block * blockSize + index]);
                    counts[tag - 0x40]++;
                }
                Assert.All(counts, count => Assert.Equal(blocksPerWriter, count));
                return true;
            })).ToArray();
            await Task.WhenAll(writeCompletionTasks).WaitAsync(TimeSpan.FromSeconds(30));

            // A uniform payload: concurrent readers may complete in any order, so byte order across readers is
            // not meaningful here; the sequential tests verify ordering. This verifies no loss, duplication or corruption.
            byte[] serverPayload = new byte[totalBytes];
            Array.Fill(serverPayload, (byte)0x6D);
            Task serverWriteTask = Task.Run(async () =>
            {
                for (int offset = 0; offset < serverPayload.Length; offset += 4096)
                    await server.WriteAsync(serverPayload.AsMemory(offset, Math.Min(4096, serverPayload.Length - offset)));
            });
            byte[] received = new byte[totalBytes];
            int totalRead = 0;
            Task[] readTasks = Enumerable.Range(0, 4)
                .Select(_ => Task.Run(async () =>
                {
                    byte[] temp = new byte[8192];
                    while (Volatile.Read(ref totalRead) < received.Length)
                    {
                        int read;
                        try
                        {
                            read = await client.ReadAsync(temp);
                        }
                        catch (IOException) when (Volatile.Read(ref totalRead) >= received.Length)
                        {
                            return;
                        }
                        if (read == 0)
                            return;
                        int destination = Interlocked.Add(ref totalRead, read) - read;
                        if (destination + read > received.Length)
                            throw new InvalidOperationException("Received more bytes than expected.");
                        temp.AsSpan(0, read).CopyTo(received.AsSpan(destination));
                    }
                }))
                .ToArray();
            await serverWriteTask.WaitAsync(TimeSpan.FromSeconds(30));
            // close_notify lets reader tasks that are still waiting inside ReadAsync exit cleanly.
            await server.DisposeAsync();
            await Task.WhenAll(readTasks).WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal(totalBytes, totalRead);
            Assert.True(serverPayload.AsSpan().SequenceEqual(received), "concurrent reads corrupted or reordered bytes");
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task Dispose_Default_LeavesTransportOpen_PeerReadsEof_AndDisposeIsIdempotent()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var clientTransport = new TrackingStream(pair.ClientStream);
        var serverTransport = new TrackingStream(pair.ServerStream);
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            clientTransport, serverTransport, _pki.ClientOptions(), _pki.ServerOptions());

        await client.WriteAsync("hello"u8.ToArray());
        byte[] hello = new byte[5];
        await TestHelpers.ReadExactlyAsync(server, hello, 0, hello.Length);
        Assert.Equal("hello", Encoding.UTF8.GetString(hello));
        Assert.True(((PortableTls13Stream)client).LeavesTransportOpen);
        Assert.True(((PortableTls13Stream)server).LeavesTransportOpen);

        await client.DisposeAsync();
        Assert.False(clientTransport.IsDisposed);
        Assert.Equal(0, clientTransport.DisposeCount);
        int eof = await server.ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, eof);
        await client.DisposeAsync();
        Assert.Equal(0, clientTransport.DisposeCount);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ReadAsync(new byte[1]).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.WriteAsync("x"u8.ToArray()).AsTask());

        await server.DisposeAsync();
        Assert.False(serverTransport.IsDisposed);
        Assert.Equal(0, serverTransport.DisposeCount);
        await server.DisposeAsync();
        Assert.Equal(0, serverTransport.DisposeCount);
    }

    [Fact]
    public async Task Dispose_WithLeaveTransportOpenFalse_DisposesOwnedTransportExactlyOnce()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var clientTransport = new TrackingStream(pair.ClientStream);
        var serverTransport = new TrackingStream(pair.ServerStream);
        PortableTls13ClientOptions clientOptions = new()
        {
            TargetHost = TestConstants.Host,
            TrustRoots = [_pki.Root],
            AlpnProtocol = TestConstants.Alpn,
            LeaveTransportOpen = false,
            HandshakeTimeout = TestConstants.DefaultTimeout,
        };
        PortableTls13ServerOptions serverOptions = new()
        {
            ServerCertificate = _pki.LeafRsa,
            IntermediateCertificates = _pki.Intermediates,
            AlpnProtocol = TestConstants.Alpn,
            LeaveTransportOpen = false,
            HandshakeTimeout = TestConstants.DefaultTimeout,
        };
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            clientTransport, serverTransport, clientOptions, serverOptions);
        Assert.False(((PortableTls13Stream)client).LeavesTransportOpen);
        Assert.False(((PortableTls13Stream)server).LeavesTransportOpen);

        await client.WriteAsync("owned"u8.ToArray());
        byte[] payload = new byte[5];
        await TestHelpers.ReadExactlyAsync(server, payload, 0, payload.Length);
        Assert.Equal("owned", Encoding.UTF8.GetString(payload));

        await client.DisposeAsync();
        Assert.True(clientTransport.IsDisposed);
        Assert.Equal(1, clientTransport.DisposeCount);
        await client.DisposeAsync();
        Assert.Equal(1, clientTransport.DisposeCount);

        await server.DisposeAsync();
        Assert.True(serverTransport.IsDisposed);
        Assert.Equal(1, serverTransport.DisposeCount);
    }

    [Fact]
    public async Task Dispose_WithPendingRead_UnblocksReadAndDisposesTransportEvenWhenLeftOpenByDefault()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var clientTransport = new TrackingStream(pair.ClientStream);
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            clientTransport, pair.ServerStream, _pki.ClientOptions(), _pki.ServerOptions());
        try
        {
            Task<int> pendingRead = client.ReadAsync(new byte[16]).AsTask();
            await Task.Delay(150);
            Assert.False(pendingRead.IsCompleted, "The read should be blocked waiting for server data.");
            await client.DisposeAsync();
            Exception? exception = await TestHelpers.CaptureExceptionAsync(() => pendingRead, TimeSpan.FromSeconds(10));
            Assert.NotNull(exception);
            Assert.True(
                exception is IOException or ObjectDisposedException,
                $"Unexpected exception type {exception.GetType().FullName}: {exception.Message}");
            Assert.True(clientTransport.IsDisposed);
            Assert.Equal(1, clientTransport.DisposeCount);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Handshake_CanceledByCaller_ThrowsOperationCanceledException_AndDisposesTransport(bool serverSide)

    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var tracking = new TrackingStream(serverSide ? pair.ServerStream : pair.ClientStream);
        using var cts = new CancellationTokenSource();
        Task<Stream> handshakeTask = serverSide
            ? PortableTls13.AcceptAsync(tracking, _pki.ServerOptions(), cts.Token)
            : PortableTls13.ConnectAsync(tracking, _pki.ClientOptions(), cts.Token);
        await Task.Delay(150);
        var stopwatch = Stopwatch.StartNew();
        cts.Cancel();
        Exception? exception = await TestHelpers.CaptureExceptionAsync(() => handshakeTask, TimeSpan.FromSeconds(10));
        stopwatch.Stop();

        var canceled = Assert.IsType<OperationCanceledException>(exception);
        Assert.Equal(cts.Token, canceled.CancellationToken);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"Cancellation took {stopwatch.Elapsed}.");
        Assert.True(tracking.IsDisposed);
        Assert.Equal(1, tracking.DisposeCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Handshake_Timeout_ThrowsTimeoutException_AndDisposesTransport(bool serverSide)
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var tracking = new TrackingStream(serverSide ? pair.ServerStream : pair.ClientStream);
        TimeSpan timeout = TimeSpan.FromMilliseconds(250);
        Task<Stream> handshakeTask = serverSide
            ? PortableTls13.AcceptAsync(tracking, _pki.ServerOptions(timeout: timeout))
            : PortableTls13.ConnectAsync(tracking, _pki.ClientOptions(timeout: timeout));
        var stopwatch = Stopwatch.StartNew();
        Exception? exception = await TestHelpers.CaptureExceptionAsync(() => handshakeTask, TimeSpan.FromSeconds(10));
        stopwatch.Stop();

        var timeoutException = Assert.IsType<TimeoutException>(exception);
        Assert.Contains("250 ms", timeoutException.Message, StringComparison.Ordinal);
        Assert.True(stopwatch.Elapsed >= TimeSpan.FromMilliseconds(200), $"Timeout fired too early: {stopwatch.Elapsed}.");
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"Timeout took too long: {stopwatch.Elapsed}.");
        Assert.True(tracking.IsDisposed);
        Assert.Equal(1, tracking.DisposeCount);
    }

    [Fact]
    public async Task Handshake_PreCanceledToken_ThrowsOperationCanceledException_AndDisposesTransport()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var tracking = new TrackingStream(pair.ClientStream);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Exception? exception = await TestHelpers.CaptureExceptionAsync(
            () => PortableTls13.ConnectAsync(tracking, _pki.ClientOptions(), cts.Token));

        var canceled = Assert.IsType<OperationCanceledException>(exception);
        Assert.Equal(cts.Token, canceled.CancellationToken);
        Assert.True(tracking.IsDisposed);
        Assert.Equal(1, tracking.DisposeCount);
    }

    [Fact]
    public async Task ReadAsync_CancelPendingRead_ThrowsOperationCanceledException_AbortsAndDisposesTransport()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var clientTransport = new TrackingStream(pair.ClientStream);
        var serverTransport = new TrackingStream(pair.ServerStream);
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            clientTransport, serverTransport, _pki.ClientOptions(), _pki.ServerOptions());
        try
        {
            using var cts = new CancellationTokenSource();
            Task<int> readTask = client.ReadAsync(new byte[16], cts.Token).AsTask();
            await Task.Delay(100);
            cts.Cancel();
            Exception? exception = await TestHelpers.CaptureExceptionAsync(() => readTask, TimeSpan.FromSeconds(10));

            var canceled = Assert.IsType<OperationCanceledException>(exception);
            Assert.Equal(cts.Token, canceled.CancellationToken);
            Assert.True(clientTransport.IsDisposed);
            Assert.Equal(1, clientTransport.DisposeCount);
            await Assert.ThrowsAsync<IOException>(() => client.ReadAsync(new byte[1], CancellationToken.None).AsTask());
            await client.DisposeAsync();
            await server.DisposeAsync();
            Assert.False(serverTransport.IsDisposed);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task WriteAsync_CancelBlockedWrite_ThrowsOperationCanceledException_AndDisposesTransport()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var clientTransport = new TrackingStream(pair.ClientStream);
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            clientTransport, pair.ServerStream, _pki.ClientOptions(), _pki.ServerOptions());
        try
        {
            using var cts = new CancellationTokenSource();
            byte[] payload = new byte[16 * 1024 * 1024];
            Array.Fill(payload, (byte)0x5A);
            Task writeTask = client.WriteAsync(payload, cts.Token).AsTask();
            await Task.Delay(100);
            if (!writeTask.IsCompleted)
            {
                cts.Cancel();
                Exception? exception = await TestHelpers.CaptureExceptionAsync(() => writeTask, TimeSpan.FromSeconds(10));
                var canceled = Assert.IsType<OperationCanceledException>(exception);
                Assert.Equal(cts.Token, canceled.CancellationToken);
                Assert.True(clientTransport.IsDisposed);
                Assert.Equal(1, clientTransport.DisposeCount);
            }
            else
            {
                // If the loopback socket buffered the whole payload, cancellation is a no-op; the write must still succeed.
                await writeTask;
                Assert.False(clientTransport.IsDisposed);
            }
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task ReadAsync_PreCanceledToken_ThrowsWithoutAbortingAndStreamRemainsUsable()
    {
        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        var clientTransport = new TrackingStream(pair.ClientStream);
        (Stream client, Stream server) = await TestHelpers.HandshakeAsync(
            clientTransport, pair.ServerStream, _pki.ClientOptions(), _pki.ServerOptions());
        try
        {
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            var canceled = await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => client.ReadAsync(new byte[4], cts.Token).AsTask());
            Assert.Equal(cts.Token, canceled.CancellationToken);
            Assert.False(clientTransport.IsDisposed);

            await client.WriteAsync("still-alive"u8.ToArray());
            byte[] received = new byte[11];
            await TestHelpers.ReadExactlyAsync(server, received, 0, received.Length);
            Assert.Equal("still-alive", Encoding.UTF8.GetString(received));
            await server.WriteAsync("yes"u8.ToArray());
            byte[] reply = new byte[3];
            await TestHelpers.ReadExactlyAsync(client, reply, 0, reply.Length);
            Assert.Equal("yes", Encoding.UTF8.GetString(reply));
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task ThroughputAndCpuSmoke_OverRealLoopbackTcp()
    {
        const int size = 16 * 1024 * 1024;
        byte[] clientToServer = TestHelpers.DeterministicBytes(size, 101);
        byte[] serverToClient = TestHelpers.DeterministicBytes(size, 102);

        // Warm up BouncyCastle and the JIT on a separate connection.
        using (LoopbackPair warmupPair = await LoopbackPair.CreateAsync())
        {
            (Stream warmupClient, Stream warmupServer) = await TestHelpers.HandshakeLoopbackAsync(warmupPair, _pki);
            byte[] warm = TestHelpers.DeterministicBytes(1024 * 1024, 99);
            byte[] warmReceived = new byte[warm.Length];
            await Task.WhenAll(
                TestHelpers.WriteAllAsync(warmupClient, warm),
                TestHelpers.ReadExactlyAsync(warmupServer, warmReceived, 0, warmReceived.Length)).WaitAsync(TimeSpan.FromSeconds(30));
            await warmupClient.DisposeAsync();
            await warmupServer.DisposeAsync();
        }

        using LoopbackPair pair = await LoopbackPair.CreateAsync();
        (Stream client, Stream server) = await TestHelpers.HandshakeLoopbackAsync(pair, _pki);
        byte[] receivedByServer = new byte[size];
        byte[] receivedByClient = new byte[size];
        try
        {
            var negotiated = (PortableTls13Stream)client;
            using Process process = Process.GetCurrentProcess();
            TimeSpan cpuBefore = process.TotalProcessorTime;
            var stopwatch = Stopwatch.StartNew();
            await Task.WhenAll(
                    TestHelpers.WriteAllAsync(client, clientToServer, 65536),
                    TestHelpers.WriteAllAsync(server, serverToClient, 65536),
                    TestHelpers.ReadExactlyAsync(client, receivedByClient, 0, size),
                    TestHelpers.ReadExactlyAsync(server, receivedByServer, 0, size))
                .WaitAsync(TimeSpan.FromSeconds(120));
            stopwatch.Stop();
            TimeSpan cpuUsed = process.TotalProcessorTime - cpuBefore;

            Assert.True(clientToServer.AsSpan().SequenceEqual(receivedByServer), "client->server bytes differ");
            Assert.True(serverToClient.AsSpan().SequenceEqual(receivedByClient), "server->client bytes differ");

            double seconds = stopwatch.Elapsed.TotalSeconds;
            double mibPerDirection = size / (1024.0 * 1024.0);
            double totalMib = 2 * mibPerDirection;
            double aggregateMibPerSecond = totalMib / seconds;
            double cpuRatio = cpuUsed.TotalSeconds / seconds;
            _output.WriteLine(
                $"Throughput smoke: {totalMib:0} MiB aggregate ({mibPerDirection:0} MiB each direction), elapsed={seconds:0.000}s, aggregate={aggregateMibPerSecond:0.0} MiB/s, per-direction~{mibPerDirection / seconds:0.0} MiB/s, CPU={cpuUsed.TotalSeconds:0.000}s, CPU/elapsed={cpuRatio:0.00} cores, cipher={negotiated.NegotiatedCipherSuite}, tls={negotiated.NegotiatedTlsVersion}, alpn={negotiated.NegotiatedApplicationProtocol}");
            _output.WriteLine(
                $"Environment: OS={RuntimeInformation.OSDescription}; Framework={RuntimeInformation.FrameworkDescription}; Arch={RuntimeInformation.ProcessArchitecture}; LogicalProcessors={Environment.ProcessorCount}; transport=TCP loopback (127.0.0.1), no delay");

            Assert.True(seconds < 60, $"16 MiB per direction took too long: {seconds:0.000}s");
            Assert.True(aggregateMibPerSecond > 1.0, $"Throughput below smoke floor: {aggregateMibPerSecond:0.0} MiB/s");
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }
}
