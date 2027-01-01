using System.Buffers;
using System.Diagnostics;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class SharedReceiveBatchTests
{
    private sealed class SharedBatchTransport : IStreamCoreDatagramTransport, IStreamCoreSyncSendTransport, IStreamCoreSyncBatchReceiveTransport
    {
        private readonly object _gate = new();
        private readonly Queue<byte[]> _queue = new();
        private bool _closed;
        public SharedBatchTransport? Peer;
        private int _outstanding;
        public int MaxObservedBatch;
        public long Batches;
        public long ReceivedDatagrams;
        public long SentDatagrams;
        public int Outstanding => Volatile.Read(ref _outstanding);

        public void Send(ReadOnlySpan<byte> datagram)
        {
            SharedBatchTransport peer = Peer ?? throw new InvalidOperationException("no peer");
            peer.Enqueue(datagram);
            Interlocked.Increment(ref SentDatagrams);
        }

        private void Enqueue(ReadOnlySpan<byte> datagram)
        {
            byte[] copy = datagram.ToArray();
            lock (_gate)
            {
                if (_closed) return;
                _queue.Enqueue(copy);
                Monitor.PulseAll(_gate);
            }
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Send(datagram.Span);
            return ValueTask.CompletedTask;
        }

        public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            byte[] item;
            lock (_gate)
            {
                while (!_closed && _queue.Count == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    Monitor.Wait(_gate);
                }
                if (_closed) throw new ObjectDisposedException(nameof(SharedBatchTransport));
                item = _queue.Dequeue();
            }
            if (item.Length > buffer.Length) throw new IOException("test datagram too large");
            item.CopyTo(buffer);
            return ValueTask.FromResult(item.Length);
        }

        public int ReceiveBatch(StreamCoreInboundDatagram[] destination, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                while (!_closed && _queue.Count == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    Monitor.Wait(_gate);
                }
                if (_closed) throw new ObjectDisposedException(nameof(SharedBatchTransport));
                int count = 0;
                while (count < destination.Length && _queue.Count > 0)
                {
                    byte[] data = _queue.Dequeue();
                    byte[] rented = ArrayPool<byte>.Shared.Rent(data.Length);
                    data.CopyTo(rented, 0);
                    destination[count++] = new StreamCoreInboundDatagram(this, rented, data.Length);
                    Interlocked.Increment(ref ReceivedDatagrams);
                }
                Interlocked.Increment(ref Batches);
                _outstanding += count;
                if (count > MaxObservedBatch) MaxObservedBatch = count;
                return count;
            }
        }

        public void Release(StreamCoreInboundDatagram datagram)
        {
            Interlocked.Decrement(ref _outstanding);
            byte[]? buffer = datagram.Buffer;
            if (buffer is not null) ArrayPool<byte>.Shared.Return(buffer);
        }

        public ValueTask DisposeAsync()
        {
            lock (_gate)
            {
                _closed = true;
                _queue.Clear();
                Monitor.PulseAll(_gate);
            }
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public async Task SharedBatchReceive_path_carries_bidirectional_stream_exactly_and_releases_leases()
    {
        var cfg = TestSupport.LoopbackConfig();
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var clientT = new SharedBatchTransport();
        var serverT = new SharedBatchTransport();
        clientT.Peer = serverT;
        serverT.Peer = clientT;
        StreamCoreDuplexSession.EnableSharedReceiveFastPathForTests = true;
        try
        {
            await using var client = new StreamCoreDuplexSession(clientT, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
            await using var server = new StreamCoreDuplexSession(serverT, new StreamCoreSessionContext(id, StreamCoreRole.Responder), cfg);
            byte[] clientData = TestSupport.MakePattern(11, 300_000);
            byte[] serverData = TestSupport.MakePattern(12, 180_000);
            Task clientRead = Task.Run(async () => Assert.Equal(serverData, await TestSupport.ReadToEndAsync(client.Stream)));
            Task serverRead = Task.Run(async () => Assert.Equal(clientData, await TestSupport.ReadToEndAsync(server.Stream)));
            Task sendC = Task.Run(async () => { await WriteChunksAsync(client.Stream, clientData); await client.Stream.CompleteWritingAsync(); });
            Task sendS = Task.Run(async () => { await WriteChunksAsync(server.Stream, serverData); await server.Stream.CompleteWritingAsync(); });
            await Task.WhenAll(sendC, sendS, clientRead, serverRead).WaitAsync(TimeSpan.FromSeconds(25));
            var clientStats = client.GetStats();
            var serverStats = server.GetStats();
            Assert.Equal(0, clientStats.InvalidPackets + clientStats.DuplicatePackets + clientStats.InvalidReports + clientStats.ReceiveErrors);
            Assert.Equal(0, serverStats.InvalidPackets + serverStats.DuplicatePackets + serverStats.InvalidReports + serverStats.ReceiveErrors);
            Assert.True(serverT.ReceivedDatagrams >= 1);
            Assert.True(clientT.ReceivedDatagrams >= 1);
            var sw = Stopwatch.StartNew();
            while ((clientT.Outstanding != 0 || serverT.Outstanding != 0) && sw.ElapsedMilliseconds < 5000) await Task.Delay(10);
            Assert.Equal(0, clientT.Outstanding);
            Assert.Equal(0, serverT.Outstanding);
        }
        finally
        {
            StreamCoreDuplexSession.EnableSharedReceiveFastPathForTests = false;
        }
    }

    [Fact]
    public async Task Product_default_uses_batch_receive_when_transport_supports_it_without_test_seam()
    {
        // EnableSharedBatchReceive defaults to true: fake shared transports implementing the batch interface must take
        // the zero-copy batch path with no static test seam set.
        var cfg = TestSupport.LoopbackConfig();
        Assert.True(cfg.EnableSharedBatchReceive);
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var clientT = new SharedBatchTransport();
        var serverT = new SharedBatchTransport();
        clientT.Peer = serverT;
        serverT.Peer = clientT;
        await using var client = new StreamCoreDuplexSession(clientT, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
        await using var server = new StreamCoreDuplexSession(serverT, new StreamCoreSessionContext(id, StreamCoreRole.Responder), cfg);
        byte[] payload = TestSupport.MakePattern(31, 96_000);
        Task read = Task.Run(async () => Assert.Equal(payload, await TestSupport.ReadToEndAsync(server.Stream)));
        await WriteChunksAsync(client.Stream, payload);
        await client.Stream.CompleteWritingAsync();
        await read.WaitAsync(TimeSpan.FromSeconds(20));
        StreamCoreSessionStats stats = server.GetStats();
        Assert.True(stats.BatchReceivePackets >= 10, $"batch packets {stats.BatchReceivePackets}");
        Assert.True(stats.BatchReceiveCalls > 0);
        Assert.InRange(stats.BatchReceiveMaxBatch, 1, 32);
        Assert.True(stats.BatchReceivePackets >= 32 && stats.BatchReceiveMaxBatch >= 2, $"expected multi-packet batches, max={stats.BatchReceiveMaxBatch} packets={stats.BatchReceivePackets}");
        var sw = Stopwatch.StartNew();
        while ((clientT.Outstanding != 0 || serverT.Outstanding != 0) && sw.ElapsedMilliseconds < 5000) await Task.Delay(10);
        Assert.Equal(0, clientT.Outstanding);
        Assert.Equal(0, serverT.Outstanding);
    }

    [Fact]
    public async Task Disabling_shared_batch_receive_keeps_async_receive_fallback()
    {
        var cfg = TestSupport.LoopbackConfig(enableSharedBatchReceive: false);
        StreamCoreSessionId id = StreamCoreSessionId.CreateRandom();
        var clientT = new SharedBatchTransport();
        var serverT = new SharedBatchTransport();
        clientT.Peer = serverT;
        serverT.Peer = clientT;
        await using var client = new StreamCoreDuplexSession(clientT, new StreamCoreSessionContext(id, StreamCoreRole.Initiator), cfg);
        await using var server = new StreamCoreDuplexSession(serverT, new StreamCoreSessionContext(id, StreamCoreRole.Responder), cfg);
        byte[] payload = TestSupport.MakePattern(32, 32_000);
        Task read = Task.Run(async () => Assert.Equal(payload, await TestSupport.ReadToEndAsync(server.Stream)));
        await WriteChunksAsync(client.Stream, payload);
        await client.Stream.CompleteWritingAsync();
        await read.WaitAsync(TimeSpan.FromSeconds(20));
        StreamCoreSessionStats stats = server.GetStats();
        Assert.Equal(0, stats.BatchReceiveCalls);
        Assert.Equal(0, stats.BatchReceivePackets);
        Assert.True(stats.DatagramsReceived > 0);
    }

    private static async Task WriteChunksAsync(Stream stream, byte[] data)
    {
        using var cts = new CancellationTokenSource(20000);
        int offset = 0;
        int[] chunks = [1000, 1400, 64, 9000, 7];
        int ci = 0;
        while (offset < data.Length)
        {
            int n = Math.Min(chunks[ci++ % chunks.Length], data.Length - offset);
            await stream.WriteAsync(data.AsMemory(offset, n), cts.Token);
            offset += n;
        }
    }
}
