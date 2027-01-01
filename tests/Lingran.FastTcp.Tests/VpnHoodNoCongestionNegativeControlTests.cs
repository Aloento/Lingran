using System.Buffers;
using System.IO.Pipelines;
using System.Net;
using System.Threading.Channels;
using Lingran.Client.Net;
using Lingran.TcpStack;
using Xunit.Abstractions;

namespace Lingran.FastTcp.Tests;

internal sealed class PipeDuplexStream : Stream
{
    private readonly Pipe _inbound;
    private readonly Pipe _outbound;

    public PipeDuplexStream()
    {
        PipeOptions options = new(pauseWriterThreshold: 8 << 20, resumeWriterThreshold: 4 << 20, useSynchronizationContext: false);
        _inbound = new Pipe(options);
        _outbound = new Pipe(options);
    }

    private PipeDuplexStream(Pipe inbound, Pipe outbound)
    {
        _inbound = inbound;
        _outbound = outbound;
    }

    public PipeDuplexStream CreatePeer() => new(_outbound, _inbound);

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            ReadResult result = await _inbound.Reader.ReadAsync(cancellationToken);
            if (result.Buffer.Length > 0)
            {
                int count = (int)Math.Min(buffer.Length, result.Buffer.Length);
                result.Buffer.Slice(0, count).CopyTo(buffer.Span);
                _inbound.Reader.AdvanceTo(result.Buffer.GetPosition(count));
                return count;
            }

            _inbound.Reader.AdvanceTo(result.Buffer.End);
            if (result.IsCompleted)
            {
                return 0;
            }
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        _outbound.Writer.Write(buffer.Span);
        await _outbound.Writer.FlushAsync(cancellationToken);
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

internal sealed class CollectingSink : ITcpPacketSink
{
    private readonly Channel<byte[]> _packets = Channel.CreateUnbounded<byte[]>();
    private int _disposed;

    public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) == 0)
        {
            _packets.Writer.TryWrite(packet.ToArray());
        }

        await Task.CompletedTask;
    }

    public async Task<FastTcpPacket> ReadPacketAsync(int timeoutMs = 1000)
    {
        byte[] raw = await _packets.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(timeoutMs));
        if (!FastTcpPacketCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error))
        {
            throw new InvalidOperationException("VpnHood emitted an unparsable packet: " + error);
        }

        return packet;
    }

    public bool TryReadPacket(out FastTcpPacket? packet)
    {
        if (_packets.Reader.TryRead(out byte[]? raw) && FastTcpPacketCodec.TryParse(raw, out FastTcpPacket parsed, out _))
        {
            packet = parsed;
            return true;
        }

        packet = null;
        return false;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _packets.Writer.TryComplete();
        }

        return ValueTask.CompletedTask;
    }
}

internal sealed class ReturningHandler : ITcpConnectionHandler
{
    private readonly Stream _upstream;

    public ReturningHandler(Stream upstream)
    {
        _upstream = upstream;
    }

    public ValueTask<Stream> HandleAsync(TcpFlowContext context, CancellationToken cancellationToken)
        => ValueTask.FromResult(_upstream);
}

public sealed class VpnHoodNoCongestionNegativeControlTests(ITestOutputHelper output)
{
    private static async Task<TcpTerminationResult> DeliverAsync(VpnHoodTcpTerminator terminator, byte[] raw)
    {
        if (!IpPacketCodec.TryParse(raw, out ParsedIpPacket ip, out PacketError ipError))
        {
            throw new InvalidOperationException("IP parse failed: " + ipError);
        }

        if (!TcpCodec.TryParse(raw, ip, out ParsedTcpSegment tcp, out PacketError tcpError))
        {
            throw new InvalidOperationException("TCP parse failed: " + tcpError);
        }

        return await terminator.HandlePacketAsync(new TcpPacketInfo(raw, ip, tcp));
    }

    [Fact]
    public async Task VpnHoodStack_BurstsBeyondInitialCwnd_WithoutCongestionControl_WhenPeerDoesNotAck()
    {
        const int mss = 1460;
        const int writeBytes = 512 * 1024;
        IPAddress clientIp = IPAddress.Parse("10.0.0.2");
        IPAddress serverIp = IPAddress.Parse("203.0.113.10");
        PipeDuplexStream handlerSide = new();
        PipeDuplexStream upstreamSide = handlerSide.CreatePeer();
        CollectingSink sink = new();
        VpnHoodTcpTerminator terminator = new(
            new ReturningHandler(handlerSide),
            sink,
            new VpnHoodTcpTerminatorOptions());
        try
        {
            byte[] syn = FastTcpPacketWriter.Build(clientIp, 40000, serverIp, 443, 1000, 0, FastTcpFlags.Syn, 65535, default, FastTcpPacketWriter.BuildSynOptions(mss, -1, true));
            await DeliverAsync(terminator, syn);
            FastTcpPacket synAck = await sink.ReadPacketAsync();
            Assert.True(synAck.HasFlag(FastTcpFlags.Syn | FastTcpFlags.Ack));
            Assert.Equal(1001u, synAck.AcknowledgmentNumber);
            Assert.Equal(-1, synAck.WindowScale); // VpnHood.Net.TcpStack does not negotiate window scaling.
            Assert.True(synAck.Mss is 1460 or 0);

            byte[] thirdAck = FastTcpPacketWriter.Build(clientIp, 40000, serverIp, 443, 1001, synAck.SequenceNumber + 1, FastTcpFlags.Ack, 65535);
            await DeliverAsync(terminator, thirdAck);

            Task writeTask = Task.Run(async () =>
            {
                try
                {
                    await upstreamSide.WriteAsync(new byte[writeBytes]);
                }
                catch (Exception)
                {
                    // The withholder deliberately never acknowledges data, so the stack may block or reset eventually.
                }
            });

            long payloadBytes = 0;
            DateTime deadline = DateTime.UtcNow.AddMilliseconds(600);
            while (DateTime.UtcNow < deadline)
            {
                if (!sink.TryReadPacket(out FastTcpPacket? emitted) || emitted is null)
                {
                    await Task.Delay(10);
                    continue;
                }

                if (emitted.Payload.Length > 0)
                {
                    payloadBytes += emitted.Payload.Length;
                }
            }

            FastTcpStatistics fastTcpStats;
            long fastTcpBytes = 0;
            using (TestHarness fastHarness = new())
            {
                TestClient fastClient = TestClient.Connect(fastHarness, windowScale: false, windowBytes: 65535);
                fastClient.Accepted.Stream.Write(new byte[writeBytes]);
                FastTcpPacket[] fastBurst = [.. fastHarness.DrainOutbox()];
                fastTcpBytes = fastBurst.Sum(packet => packet.Payload.Length);
                fastTcpStats = fastHarness.Stack.GetStatistics();
                Assert.Equal(10 * mss, fastTcpBytes); // initial cwnd only, despite a 65535-byte peer window
            }

            output.WriteLine($"VpnHoodTcpTerminator (Lingran.TcpStack adapter over VpnHood.Net.TcpStack): {payloadBytes} payload bytes emitted in 600 ms with no peer ACKs (SYN-ACK WindowScale={synAck.WindowScale}); FastTcp prototype: {fastTcpBytes} bytes (initial cwnd {10 * mss} bytes).");
            Assert.True(payloadBytes > 10 * mss, $"VpnHood emitted only {payloadBytes} bytes; expected more than the 10-MSS initial cwnd of FastTcp.");
            Assert.True(payloadBytes >= 40_000, $"Expected VpnHood to burst toward the 64 KiB peer window without ACKs; observed {payloadBytes} bytes.");
            Assert.False(writeTask.IsCompleted && writeTask.IsFaulted);
            _ = fastTcpStats;
        }
        finally
        {
            await terminator.DisposeAsync();
            await sink.DisposeAsync();
            handlerSide.Dispose();
            upstreamSide.Dispose();
        }
    }
}
