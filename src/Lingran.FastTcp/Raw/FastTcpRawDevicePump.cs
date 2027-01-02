using System.Threading.Channels;
using System.Buffers;
using System.Runtime.InteropServices;

namespace Lingran.FastTcp.Raw;

/// <summary>
/// Batch pump shared by the raw carrier and raw listener. It drains the device receive batches into a synchronous
/// packet callback and coalesces outbound packets from that callback into bounded device send batches. The pump
/// owns and disposes the device.
/// </summary>
internal sealed class FastTcpRawDevicePump : IAsyncDisposable
{
    private readonly IFastTcpPacketDevice _device;
    private readonly Action<FastTcpRawPacket> _onPacket;
    private readonly Channel<FastTcpRawPacket> _outbound;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly int _receiveBatchSize;
    private readonly int _sendBatchSize;
    private Task _receiveTask = Task.CompletedTask;
    private Task _sendTask = Task.CompletedTask;
    private int _started;
    private int _disposed;
    private long _packetsReceived, _packetsSent, _bytesReceived, _bytesSent, _receiveBatches, _sendBatches;
    private long _receiveFailures, _sendFailures, _outboundDroppedPackets;
    private Exception? _lastError;

    internal FastTcpRawDevicePump(IFastTcpPacketDevice device, Action<FastTcpRawPacket> onPacket,
        int receiveBatchSize, int sendBatchSize, int outboundCapacity)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(onPacket);
        if (receiveBatchSize is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(receiveBatchSize));
        if (sendBatchSize is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(sendBatchSize));
        if (outboundCapacity is < 1 or > 1_000_000) throw new ArgumentOutOfRangeException(nameof(outboundCapacity));
        _device = device;
        _onPacket = onPacket;
        _receiveBatchSize = receiveBatchSize;
        _sendBatchSize = sendBatchSize;
        _outbound = Channel.CreateBounded<FastTcpRawPacket>(new BoundedChannelOptions(outboundCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
    }

    internal void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) != 0) return;
        _receiveTask = Task.Run(ReceiveLoopAsync);
        _sendTask = Task.Run(SendLoopAsync);
    }

    internal long PacketsReceived => Interlocked.Read(ref _packetsReceived);
    internal long PacketsSent => Interlocked.Read(ref _packetsSent);
    internal long BytesReceived => Interlocked.Read(ref _bytesReceived);
    internal long BytesSent => Interlocked.Read(ref _bytesSent);
    internal long ReceiveBatches => Interlocked.Read(ref _receiveBatches);
    internal long SendBatches => Interlocked.Read(ref _sendBatches);
    internal long ReceiveFailures => Interlocked.Read(ref _receiveFailures);
    internal long SendFailures => Interlocked.Read(ref _sendFailures);
    internal long OutboundDroppedPackets => Interlocked.Read(ref _outboundDroppedPackets);
    internal Exception? LastError => Volatile.Read(ref _lastError);

    internal void Enqueue(ReadOnlySpan<byte> packet)
    {
        if (packet.Length == 0 || Volatile.Read(ref _disposed) != 0) return;
        byte[] copy = ArrayPool<byte>.Shared.Rent(packet.Length);
        packet.CopyTo(copy);
        var outgoing = new FastTcpRawPacket(new ReadOnlyMemory<byte>(copy, 0, packet.Length),
            FastTcpRawPacketMetadata.FromPacket(copy.AsSpan(0, packet.Length)));
        if (!_outbound.Writer.TryWrite(outgoing))
        {
            ArrayPool<byte>.Shared.Return(copy);
            Interlocked.Increment(ref _outboundDroppedPackets);
        }
    }

    private async Task ReceiveLoopAsync()
    {
        CancellationToken cancellationToken = _lifetime.Token;
        var batch = new FastTcpRawPacket[_receiveBatchSize];
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int count = await _device.ReceiveBatchAsync(batch, cancellationToken).ConfigureAwait(false);
                if (count == 0) break;
                if (count < 0 || count > batch.Length)
                    throw new InvalidOperationException($"The packet device returned an invalid receive batch count {count}.");
                Interlocked.Increment(ref _receiveBatches);
                for (int i = 0; i < count; i++)
                {
                    FastTcpRawPacket packet = batch[i];
                    batch[i] = default;
                    Interlocked.Increment(ref _packetsReceived);
                    Interlocked.Add(ref _bytesReceived, packet.Data.Length);
                    _onPacket(packet);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastError, exception);
            Interlocked.Increment(ref _receiveFailures);
        }
        finally
        {
            _lifetime.Cancel();
        }
    }

    private async Task SendLoopAsync()
    {
        CancellationToken cancellationToken = _lifetime.Token;
        var batch = new FastTcpRawPacket[_sendBatchSize];
        try
        {
            while (await _outbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                int count = 0;
                while (count < batch.Length && _outbound.Reader.TryRead(out FastTcpRawPacket packet))
                    batch[count++] = packet;
                if (count == 0) continue;
                try
                {
                    await _device.SendBatchAsync(batch.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                    Interlocked.Increment(ref _sendBatches);
                    for (int i = 0; i < count; i++)
                    {
                        Interlocked.Increment(ref _packetsSent);
                        Interlocked.Add(ref _bytesSent, batch[i].Data.Length);
                    }
                }
                finally
                {
                    for (int i = 0; i < count; i++)
                    {
                        ReturnPooledBuffer(batch[i]);
                        batch[i] = default;
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception exception)
        {
            Volatile.Write(ref _lastError, exception);
            Interlocked.Increment(ref _sendFailures);
            _lifetime.Cancel();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _lifetime.Cancel();
        _outbound.Writer.TryComplete();
        try
        {
            await Task.WhenAll(_receiveTask, _sendTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        try { await _device.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        while (_outbound.Reader.TryRead(out FastTcpRawPacket pending)) ReturnPooledBuffer(pending);
        _lifetime.Dispose();
    }

    private static void ReturnPooledBuffer(FastTcpRawPacket packet)
    {
        if (MemoryMarshal.TryGetArray(packet.Data, out ArraySegment<byte> segment) && segment.Array is not null)
            ArrayPool<byte>.Shared.Return(segment.Array);
    }
}
