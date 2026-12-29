using System.Buffers.Binary;
using System.Net;
using System.Security.Authentication;
using System.Threading.Channels;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace TsubasaSharp.HttpLane.Tests;

public sealed class HttpLaneTransportTuningTests
{
    private const int MiB = 1024 * 1024;
    private const string RuntimeMaxStreamWindowEnvironmentVariable =
        "DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_FLOWCONTROL_MAXSTREAMWINDOWSIZE";

    [Fact]
    public void OwnedClientHandler_UsesLargeStreamWindowAndKeepsHttp2TlsGuards()
    {
        var options = new HttpLaneClientOptions();
        Assert.Equal(16 * MiB, HttpLaneClientOptions.DefaultInitialHttp2StreamWindowSize);
        Assert.Equal(16 * MiB, options.InitialHttp2StreamWindowSize);
        using SocketsHttpHandler handler = HttpLaneClient.CreateDefaultHttpHandler(
            options.InitialHttp2StreamWindowSize, trustRoots: null, out var roots);

        Assert.Null(roots);
        Assert.Equal(16 * MiB, handler.InitialHttp2StreamWindowSize);
        Assert.False(handler.EnableMultipleHttp2Connections);
        Assert.True(handler.SslOptions.EnabledSslProtocols == SslProtocols.Tls13);
    }

    [Fact]
    public void OwnedClientHandler_AcceptsTheMinimumWindowAndRuntimeCeiling()
    {
        using SocketsHttpHandler minimum = HttpLaneClient.CreateDefaultHttpHandler(
            HttpLaneKestrelWindows.MinimumWindowSize, trustRoots: null, out _);
        Assert.Equal(HttpLaneKestrelWindows.MinimumWindowSize, minimum.InitialHttp2StreamWindowSize);

        // The active runtime ceiling is 16 MiB unless this test process (or the operator's process)
        // opted in externally before runtime initialization with the 32 MiB environment value.
        string? configured = Environment.GetEnvironmentVariable(RuntimeMaxStreamWindowEnvironmentVariable);
        bool optedIn = string.Equals(configured, "33554432", StringComparison.Ordinal);
        if (configured is not null && !optedIn)
        {
            // Another operator-selected ceiling is outside this test's two prescribed arms.
            return;
        }

        int maximum = optedIn ? 32 * MiB : 16 * MiB;
        using (SocketsHttpHandler accepted = HttpLaneClient.CreateDefaultHttpHandler(maximum, trustRoots: null, out _))
        {
            Assert.Equal(maximum, accepted.InitialHttp2StreamWindowSize);
        }

        if (optedIn)
        {
            using SocketsHttpHandler between = HttpLaneClient.CreateDefaultHttpHandler(16 * MiB + 1, trustRoots: null, out _);
            Assert.Equal(16 * MiB + 1, between.InitialHttp2StreamWindowSize);
            using SocketsHttpHandler thirtyTwo = HttpLaneClient.CreateDefaultHttpHandler(32 * MiB, trustRoots: null, out _);
            Assert.Equal(32 * MiB, thirtyTwo.InitialHttp2StreamWindowSize);
        }
        else
        {
            ArgumentOutOfRangeException denied = Assert.Throws<ArgumentOutOfRangeException>(
                () => HttpLaneClient.CreateDefaultHttpHandler(32 * MiB, trustRoots: null, out _));
            Assert.Equal("InitialHttp2StreamWindowSize", denied.ParamName);
        }

        ArgumentOutOfRangeException error = Assert.Throws<ArgumentOutOfRangeException>(
            () => HttpLaneClient.CreateDefaultHttpHandler(maximum + 1, trustRoots: null, out _));
        Assert.Equal("InitialHttp2StreamWindowSize", error.ParamName);
        Assert.Contains(maximum.ToString(System.Globalization.CultureInfo.InvariantCulture), error.Message, StringComparison.Ordinal);
        Assert.Equal(configured, Environment.GetEnvironmentVariable(RuntimeMaxStreamWindowEnvironmentVariable));
    }

    [Fact]
    public void KestrelWindowHelper_SetsRecommendedDefaultsAndValidatesInputs()
    {
        var options = new KestrelServerOptions();
        options.UseHttpLaneHttp2Windows();

        Assert.Equal(32 * MiB, options.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(64 * MiB, options.Limits.Http2.InitialConnectionWindowSize);

        Assert.Throws<ArgumentOutOfRangeException>(() => options.UseHttpLaneHttp2Windows(65_534, 64 * MiB));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.UseHttpLaneHttp2Windows(32 * MiB, 65_535));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.UseHttpLaneHttp2Windows(65_535, 65_534));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.UseHttpLaneHttp2Windows(64 * MiB, 32 * MiB));
        options.UseHttpLaneHttp2Windows(4 * MiB, 32 * MiB);
        Assert.Equal(4 * MiB, options.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(32 * MiB, options.Limits.Http2.InitialConnectionWindowSize);
        options.UseHttpLaneHttp2Windows(65_535, 65_535);
        Assert.Equal(65_535, options.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(65_535, options.Limits.Http2.InitialConnectionWindowSize);
        options.UseHttpLaneHttp2Windows(int.MaxValue, int.MaxValue);
        Assert.Equal(int.MaxValue, options.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(int.MaxValue, options.Limits.Http2.InitialConnectionWindowSize);
    }

    [Fact]
    public void KestrelWindowHelper_RejectedValuesDoNotMutateEarlierWindows()
    {
        var options = new KestrelServerOptions();
        options.UseHttpLaneHttp2Windows();
        int stream = options.Limits.Http2.InitialStreamWindowSize;
        int connection = options.Limits.Http2.InitialConnectionWindowSize;

        Assert.Throws<ArgumentOutOfRangeException>(() => options.UseHttpLaneHttp2Windows(64 * MiB, 32 * MiB));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.UseHttpLaneHttp2Windows(65_534, 64 * MiB));

        Assert.Equal(stream, options.Limits.Http2.InitialStreamWindowSize);
        Assert.Equal(connection, options.Limits.Http2.InitialConnectionWindowSize);
    }

    [Fact]
    public async Task FrameBatcher_CoalescesQueuedFramesAndPreservesWireOrder()
    {
        const int packetSize = 16 * 1024;
        const int frameSize = Ts1FrameCodec.HeaderSize + packetSize;
        int maxBatchBytes = 4 * frameSize;
        var codec = new Ts1FrameCodec(packetSize);
        var channel = Channel.CreateBounded<PooledFrame>(16);
        var expected = new List<byte[]>();
        for (int index = 0; index < 9; index++)
        {
            byte[] payload = new byte[packetSize];
            BinaryPrimitives.WriteInt32BigEndian(payload, index);
            payload[^1] = (byte)index;
            expected.Add(codec.EncodePacket(payload));
            Assert.True(channel.Writer.TryWrite(codec.EncodePacketPooled(payload)));
        }
        channel.Writer.Complete();
        var stream = new RecordingStream();

        await HttpLaneFrameBatcher.WriteAsync(
            channel.Reader, stream, maxBatchBytes, flushBeforeFirstFrame: true, stopBeforeWrite: null, CancellationToken.None);

        Assert.Equal(3, stream.WriteCount);
        Assert.Equal(4, stream.FlushCount);
        Assert.Equal(expected.SelectMany(static frame => frame).ToArray(), stream.ToArray());
        Assert.All(stream.WriteSizes, size => Assert.InRange(size, 1, maxBatchBytes));
    }

    [Fact]
    public async Task FrameBatcher_WritesFirstFrameImmediatelyWithoutWaitingForMoreFramesOrQueueCompletion()
    {
        var codec = new Ts1FrameCodec();
        var channel = Channel.CreateBounded<PooledFrame>(8);
        var stream = new RecordingStream();
        Task writeTask = HttpLaneFrameBatcher.WriteAsync(
            channel.Reader, stream, 256 * 1024, flushBeforeFirstFrame: true, stopBeforeWrite: null, CancellationToken.None).AsTask();

        await Task.Delay(20);
        Assert.False(writeTask.IsCompleted);
        Assert.Equal(1, stream.FlushCount);
        Assert.Equal(0, stream.WriteCount);

        byte[] payload = new byte[32];
        payload[0] = 0x5A;
        byte[] expected = codec.EncodePacket(payload);
        Assert.True(channel.Writer.TryWrite(codec.EncodePacketPooled(payload)));
        await stream.FirstWrite.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(expected, stream.ToArray());
        Assert.False(writeTask.IsCompleted);

        channel.Writer.Complete();
        await writeTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, stream.WriteCount);
        Assert.Equal(2, stream.FlushCount);
    }

    [Fact]
    public async Task FrameBatcher_StopBeforeWriteSuppressesQueuedFramesAndDrainsWithoutHanging()
    {
        var codec = new Ts1FrameCodec();
        var channel = Channel.CreateBounded<PooledFrame>(8);
        byte[] payload = new byte[32];
        Assert.True(channel.Writer.TryWrite(codec.EncodePacketPooled(payload)));
        Assert.True(channel.Writer.TryWrite(codec.EncodePacketPooled(payload)));
        channel.Writer.Complete();
        var stream = new RecordingStream();

        await HttpLaneFrameBatcher.WriteAsync(
            channel.Reader, stream, 256 * 1024, flushBeforeFirstFrame: true, stopBeforeWrite: () => true, CancellationToken.None);

        Assert.Equal(0, stream.WriteCount);
        Assert.Equal(1, stream.FlushCount);
        Assert.Empty(stream.ToArray());
        Assert.False(channel.Reader.TryRead(out _));
    }

    private sealed class RecordingStream : Stream
    {
        private readonly MemoryStream _inner = new();
        private readonly object _gate = new();

        public TaskCompletionSource FirstWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int WriteCount { get; private set; }
        public int FlushCount { get; private set; }
        public List<int> WriteSizes { get; } = new();

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => throw new NotSupportedException(); }

        public byte[] ToArray() { lock (_gate) return _inner.ToArray(); }
        public override void Flush() { lock (_gate) FlushCount++; }
        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Flush();
            return Task.CompletedTask;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            lock (_gate)
            {
                _inner.Write(buffer, offset, count);
                WriteCount++;
                WriteSizes.Add(count);
            }
            FirstWrite.TrySetResult();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Write(buffer.ToArray(), 0, buffer.Length);
            return ValueTask.CompletedTask;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
