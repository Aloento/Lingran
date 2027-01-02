using System.Collections.Concurrent;
using System.Diagnostics;
using Lingran.FastTcp.NativeIo;
using Lingran.FastTcp.Raw;
using Xunit.Abstractions;

namespace Lingran.FastTcp.Tests;

public sealed class RawPacketPoolingTests
{
    private readonly ITestOutputHelper _output;
    public RawPacketPoolingTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public async Task NativeProviderAdapter_BoundedQueueBackpressuresAndPreservesOrderWithPoolReuse()
    {
        const int packetCount = 300;
        var provider = new QueuedNativeProvider();
        var expected = new List<(byte[] Data, NativePacketMetadata Metadata)>();
        for (int i = 0; i < packetCount; i++)
        {
            int length = 64 + (i % 31);
            byte[] data = new byte[length];
            for (int j = 0; j < length; j++) data[j] = (byte)((i * 37 + j) & 0xff);
            var metadata = new NativePacketMetadata { InterfaceIndex = (uint)(i % 7), ProviderTimestamp = i, OriginalLength = length };
            expected.Add((data, metadata));
            provider.Enqueue(new NativePacketView(data, metadata));
        }
        await using var device = new NativePacketProviderFastTcpDevice(provider, receiveBatchSize: 4, pollMilliseconds: 5);
        // channel capacity is max(64, batch*16)=64; after producer fills it, ReceiveLoop blocks on WriteAsync
        // after delivering at most one additional batch (<=68 packets) to the provider.
        var wait = Stopwatch.StartNew();
        while (Volatile.Read(ref provider.Delivered) < 64 && wait.Elapsed < TimeSpan.FromSeconds(5)) await Task.Delay(5);
        await Task.Delay(60);
        int deliveredWhilePaused = Volatile.Read(ref provider.Delivered);
        Assert.InRange(deliveredWhilePaused, 64, 68);
        var destination = new FastTcpRawPacket[7];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        int total = 0;
        while (total < packetCount)
        {
            int count = await device.ReceiveBatchAsync(destination, cts.Token);
            Assert.True(count > 0, "bounded receive queue closed early");
            for (int k = 0; k < count; k++)
            {
                var exp = expected[total + k];
                Assert.Equal(exp.Data, destination[k].Data.ToArray());
                Assert.Equal(exp.Metadata.InterfaceIndex, destination[k].Metadata.InterfaceIndex);
                Assert.Equal(exp.Metadata.ProviderTimestamp, destination[k].Metadata.ProviderTimestamp);
                Assert.Equal(exp.Metadata.OriginalLength, destination[k].Metadata.OriginalLength);
            }
            total += count;
        }
        Assert.Equal(packetCount, total);
        await device.DisposeAsync();
        Assert.True(provider.Disposed);
    }

    [Fact]
    public async Task RawDevicePump_PooledOutboundCopiesSpans_AndPreservesOrderAndMetadata()
    {
        const int packetCount = 500;
        var sink = new CountingSinkDevice();
        await using var pump = new FastTcpRawDevicePump(sink, static _ => { }, receiveBatchSize: 4, sendBatchSize: 16, outboundCapacity: 1024);
        pump.Start();
        byte[] scratch = new byte[256];
        var expected = new List<byte[]>();
        for (int i = 0; i < packetCount; i++)
        {
            int length = 32 + (i % 97);
            for (int j = 0; j < length; j++) scratch[j] = (byte)((i * 53 + j * 17) & 0xff);
            byte[] copy = scratch.AsSpan(0, length).ToArray();
            expected.Add(copy);
            pump.Enqueue(scratch.AsSpan(0, length));
        }
        var wait = Stopwatch.StartNew();
        while (pump.PacketsSent < packetCount && wait.Elapsed < TimeSpan.FromSeconds(10)) await Task.Delay(5);
        Assert.True(sink.TrySnapshot(out var sent), "sink did not receive all packets");
        Assert.Equal(packetCount, sent.Count);
        for (int i = 0; i < packetCount; i++)
        {
            Assert.Equal(expected[i], sent[i].Data);
            Assert.Equal(expected[i].Length, sent[i].Metadata.OriginalLength);
        }
        Assert.True(pump.PacketsSent >= packetCount);
        await pump.DisposeAsync();
        Assert.True(sink.Disposed);
    }

    [Fact]
    public async Task RawPacketPooling_LocalMicrobenchmark()
    {
        const int count = 10000;
        const int length = 512;
        // Native adapter receive path: pre-generate immutable provider payloads before timing.
        var provider = new QueuedNativeProvider();
        for (int i = 0; i < count; i++)
        {
            byte[] data = new byte[length];
            data[0] = (byte)i; data[length - 1] = (byte)(i >> 8);
            provider.Enqueue(new NativePacketView(data, NativePacketMetadata.FromPacket(data)));
        }
        await using var device = new NativePacketProviderFastTcpDevice(provider, receiveBatchSize: 32, pollMilliseconds: 5);
        var destination = new FastTcpRawPacket[32];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        long allocBefore = GC.GetTotalAllocatedBytes(precise: true);
        long start = Stopwatch.GetTimestamp();
        int received = 0;
        long lengthSum = 0;
        while (received < count)
        {
            int n = await device.ReceiveBatchAsync(destination, cts.Token);
            received += n;
            for (int k = 0; k < n; k++) lengthSum += destination[k].Data.Length;
        }
        double receiveMs = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        long allocReceive = GC.GetTotalAllocatedBytes(precise: true) - allocBefore;
        Assert.Equal((long)count * length, lengthSum);
        await device.DisposeAsync();

        // Pump outbound path: synchronous zero-copy sink consumes each batch before returning.
        var sink = new CountingSinkDevice();
        await using var pump = new FastTcpRawDevicePump(sink, static _ => { }, receiveBatchSize: 32, sendBatchSize: 32, outboundCapacity: 4096);
        pump.Start();
        byte[] scratch = new byte[length];
        long pumpAllocBefore = GC.GetTotalAllocatedBytes(precise: true);
        long pumpStart = Stopwatch.GetTimestamp();
        int enqueued = 0;
        for (int i = 0; i < count; i++)
        {
            pump.Enqueue(scratch);
            enqueued++;
            // Pace in 128-packet windows so the benchmark measures steady-state pooled reuse instead of
            // intentionally exceeding the bounded channel (which drops packets by design).
            if (enqueued % 128 == 0)
            {
                while (pump.PacketsSent < enqueued) Thread.Yield();
            }
        }
        var wait = Stopwatch.StartNew();
        while (Volatile.Read(ref sink.SentCount) < count && wait.Elapsed < TimeSpan.FromSeconds(15)) await Task.Delay(2);
        double pumpMs = Stopwatch.GetElapsedTime(pumpStart).TotalMilliseconds;
        long pumpAlloc = GC.GetTotalAllocatedBytes(precise: true) - pumpAllocBefore;
        Assert.Equal(count, sink.SentCount);
        double receiveMbps = count * length * 8.0 / Math.Max(0.001, receiveMs) / 1000.0;
        double pumpMbps = count * length * 8.0 / Math.Max(0.001, pumpMs) / 1000.0;
        _output.WriteLine($"MICROBENCH native-receive count={count} bytes={length} ms={receiveMs:F1} allocBytes={allocReceive} allocPerPacket={allocReceive / (double)count:F1} Mbps={receiveMbps:F1}");
        _output.WriteLine($"MICROBENCH pump-outbound count={count} bytes={length} ms={pumpMs:F1} allocBytes={pumpAlloc} allocPerPacket={pumpAlloc / (double)count:F1} Mbps={pumpMbps:F1}");
        await pump.DisposeAsync();
    }

    private sealed class QueuedNativeProvider : INativePacketProvider
    {
        private readonly ConcurrentQueue<NativePacketView> _queue = new();
        private int _disposed;
        public int Delivered;
        public bool Disposed => Volatile.Read(ref _disposed) != 0;
        public string Name => "queued-fake";
        public NativePacketProviderCapabilities Capabilities => NativePacketProviderCapabilities.Layer3 | NativePacketProviderCapabilities.Ipv4;
        public int MaxPacketBytes => 2048;
        public void Enqueue(NativePacketView view) => _queue.Enqueue(view);
        public int ReceiveBatch(Span<NativePacketBuffer> destination, int timeoutMilliseconds, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Disposed) return 0;
            int count = 0;
            while (count < destination.Length && _queue.TryDequeue(out NativePacketView view))
            {
                view.Data.Span.CopyTo(destination[count].Storage.Span);
                destination[count].Length = view.Data.Length;
                destination[count].Metadata = view.Metadata;
                count++;
            }
            if (count > 0)
            {
                Interlocked.Add(ref Delivered, count);
                return count;
            }
            Thread.Sleep(1);
            return 0;
        }
        public int SendBatch(ReadOnlySpan<NativePacketView> packets, CancellationToken cancellationToken = default) => packets.Length;
        public void Dispose() => Interlocked.Exchange(ref _disposed, 1);
    }

    private sealed class CountingSinkDevice : IFastTcpPacketDevice
    {
        private readonly ConcurrentQueue<(byte[] Data, FastTcpRawPacketMetadata Metadata)> _sent = new();
        private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int SentCount;
        public bool Disposed => _closed.Task.IsCompleted;
        public ValueTask<int> ReceiveBatchAsync(FastTcpRawPacket[] destination, CancellationToken cancellationToken = default)
            => AwaitClosed(cancellationToken);
        private async ValueTask<int> AwaitClosed(CancellationToken cancellationToken)
        {
            await _closed.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return 0;
        }
        public ValueTask SendBatchAsync(ReadOnlyMemory<FastTcpRawPacket> packets, CancellationToken cancellationToken = default)
        {
            for (int i = 0; i < packets.Length; i++)
            {
                FastTcpRawPacket p = packets.Span[i];
                // Copy for verification only in the ordering tests; microbenchmark sink sees length 0 above.
                if (p.Data.Length <= 256) _sent.Enqueue((p.Data.ToArray(), p.Metadata));
                Interlocked.Increment(ref SentCount);
            }
            return ValueTask.CompletedTask;
        }
        public bool TrySnapshot(out List<(byte[] Data, FastTcpRawPacketMetadata Metadata)> snapshot)
        {
            snapshot = _sent.ToList();
            return snapshot.Count == Volatile.Read(ref SentCount);
        }
        public ValueTask DisposeAsync()
        {
            _closed.TrySetResult();
            return ValueTask.CompletedTask;
        }
    }
}
