using System.Net;
using Lingran.Exit;

namespace Lingran.TunnelCore.Tests;

public sealed class TunnelDatagramBatchTests
{
    private static byte[] OpenPayload() => TcpExitProtocol.EncodeRequest(new TcpExitRequest(IPAddress.Loopback, 8080));

    private static async Task EchoRelayAsync(TunnelFlow flow, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[64 * 1024];
        try
        {
            while (true)
            {
                int read = await flow.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0) { await flow.CompleteWritesAsync(cancellationToken).ConfigureAwait(false); return; }
                await flow.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
        }
        catch (IOException) { }
        catch (OperationCanceledException) { }
    }

    private static ValueTask<TunnelServerOpenOutcome> OpenAsync(TunnelFlow flow, uint flowId, TcpExitRequest request)
        => ValueTask.FromResult(new TunnelServerOpenOutcome(TcpExitStatus.Success, EchoRelayAsync));

    private static async Task<byte[]> ReadExactlyAsync(TunnelFlow flow, int length, CancellationToken cancellationToken)
    {
        byte[] result = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            int read = await flow.ReadAsync(result.AsMemory(offset, length - offset), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new IOException("Unexpected EOF after " + offset + " bytes.");
            offset += read;
        }
        return result;
    }

    [Fact]
    public void Batch_frames_contiguously_rejects_overflow_and_stays_bounded()
    {
        using var batch = new TunnelMessageBatch(40);
        Assert.True(batch.TryAppend([1, 2, 3]));
        Assert.True(batch.TryAppend(new byte[20]));
        Assert.False(batch.TryAppend(new byte[10]));
        Assert.Equal(2, batch.Count);
        Assert.Equal(31, batch.Length);
        Assert.True(batch.TryAppend([4, 5, 6, 7, 8]));
        Assert.Equal(40, batch.Length);
        Assert.Equal(3, batch.Count);
        Assert.False(batch.TryAppend([9]));
        Assert.Equal(40, batch.Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => batch.TryAppend([]));
        Assert.Equal(40, batch.Length);
    }

    [Fact]
    public async Task Batch_flush_writes_identical_framing_in_order()
    {
        var options = new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 256 * 1024, MaxConcurrentFlows = 4, FlowOpenTimeout = TimeSpan.FromSeconds(5), IdleTimeout = TimeSpan.FromSeconds(30) };
        (Stream a, Stream b) = DuplexStream.CreatePair();
        await using var server = new TunnelFlowMuxConnection(b, isClient: false, options, OpenAsync);
        await using var client = new TunnelFlowMuxConnection(a, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
        byte[][] messages = [[1], Enumerable.Range(0, 1200).Select(static i => (byte)i).ToArray(), new byte[65509]];
        using var batch = new TunnelMessageBatch(2000);
        Assert.True(batch.TryAppend(messages[0]));
        Assert.True(batch.TryAppend(messages[1]));
        Assert.False(batch.TryAppend(messages[2]));
        await batch.FlushAsync(flow, timeout.Token);
        Assert.Equal(0, batch.Count);
        Assert.Equal(0, batch.Length);
        using var largeBatch = new TunnelMessageBatch(65536);
        Assert.True(largeBatch.TryAppend(messages[2]));
        await largeBatch.FlushAsync(flow, timeout.Token);
        byte[] expected = messages.SelectMany(static message => TunnelMessageFraming.EncodeFrame(message)).ToArray();
        byte[] echoed = await ReadExactlyAsync(flow, expected.Length, timeout.Token);
        Assert.Equal(expected, echoed);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task High_latency_concurrent_flows_recycle_window_credit_without_stalls_or_reordering()
    {
        var options = new TunnelFlowMuxOptions
        {
            FlowReceiveWindowBytes = 16 * 1024,
            WindowUpdateThresholdBytes = 4 * 1024,
            MaxConcurrentFlows = 8,
            FlowOpenTimeout = TimeSpan.FromSeconds(5),
            IdleTimeout = TimeSpan.FromSeconds(30),
        };
        (Stream a, Stream b) = DuplexStream.CreatePair();
        await using Stream clientStream = new DelayWriteStream(a, TimeSpan.FromMilliseconds(15));
        await using Stream serverStream = new DelayWriteStream(b, TimeSpan.FromMilliseconds(15));
        await using var server = new TunnelFlowMuxConnection(serverStream, isClient: false, options, OpenAsync);
        await using var client = new TunnelFlowMuxConnection(clientStream, isClient: true, options);
        server.Start();
        client.Start();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        const int flowCount = 4;
        async Task RunFlowAsync(int index)
        {
            TunnelFlow flow = await client.OpenClientFlowAsync(OpenPayload(), timeout.Token);
            byte[] payload = new byte[64 * 1024 + index * 137];
            for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 37 + index * 17 + 11) % 251);
            Task writer = Task.Run(async () =>
            {
                for (int offset = 0; offset < payload.Length; offset += 8192)
                    await flow.WriteAsync(payload.AsMemory(offset, Math.Min(8192, payload.Length - offset)), timeout.Token).ConfigureAwait(false);
                await flow.CompleteWritesAsync(timeout.Token).ConfigureAwait(false);
            }, timeout.Token);
            byte[] echoed = await ReadExactlyAsync(flow, payload.Length, timeout.Token);
            await writer;
            Assert.Equal(payload, echoed);
            await flow.DisposeAsync();
        }
        await Task.WhenAll(Enumerable.Range(0, flowCount).Select(index => RunFlowAsync(index)));
    }

    private sealed class DelayWriteStream(Stream inner, TimeSpan delay) : Stream
    {
        public override bool CanRead => inner.CanRead;
        public override bool CanWrite => inner.CanWrite;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default) => inner.ReadAsync(destination, cancellationToken);
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> source, CancellationToken cancellationToken = default)
        {
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            await inner.WriteAsync(source, cancellationToken).ConfigureAwait(false);
        }
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
        public override ValueTask DisposeAsync() => inner.DisposeAsync();
    }
}
