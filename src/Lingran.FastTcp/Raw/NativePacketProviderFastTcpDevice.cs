using Lingran.FastTcp.NativeIo;

namespace Lingran.FastTcp.Raw;

/// <summary>
/// Adapts a synchronous batch <see cref="INativePacketProvider"/> (Linux TUN / WinDivert from Lingran.FastTcp.NativeIo)
/// to the async batch <see cref="IFastTcpPacketDevice"/> boundary. A dedicated worker thread drains native receive
/// batches into a queue; full provider metadata is mapped one-to-one and send batches are mapped back and injected
/// serially. The adapter owns the provider by default and disposes it when this device is disposed.
/// </summary>
public sealed class NativePacketProviderFastTcpDevice : IFastTcpPacketDevice
{
    private readonly INativePacketProvider _provider;
    private readonly bool _ownsProvider;
    private readonly int _receiveBatchSize;
    private readonly int _pollMilliseconds;
    private readonly int _storageBytes;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly System.Threading.Channels.Channel<FastTcpRawPacket> _received = System.Threading.Channels.Channel.CreateUnbounded<FastTcpRawPacket>(
        new System.Threading.Channels.UnboundedChannelOptions { SingleReader = true, SingleWriter = true, AllowSynchronousContinuations = false });
    private readonly Task _receiveTask;
    private int _disposed;
    private Exception? _receiveError;
    private long _packetsReceived, _packetsSent, _bytesReceived, _bytesSent;

    public NativePacketProviderFastTcpDevice(INativePacketProvider provider, int receiveBatchSize = 32,
        int pollMilliseconds = 50, bool ownsProvider = true)
    {
        ArgumentNullException.ThrowIfNull(provider);
        if (receiveBatchSize is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(receiveBatchSize));
        if (pollMilliseconds is < 1 or > 5000) throw new ArgumentOutOfRangeException(nameof(pollMilliseconds));
        if (provider.MaxPacketBytes is < 20 or > 1_000_000) throw new ArgumentException("The native provider reported an unsupported MaxPacketBytes value.", nameof(provider));
        _provider = provider;
        _ownsProvider = ownsProvider;
        _receiveBatchSize = receiveBatchSize;
        _pollMilliseconds = pollMilliseconds;
        _storageBytes = provider.MaxPacketBytes;
        _receiveTask = Task.Run(ReceiveLoopAsync);
    }

    public INativePacketProvider Provider => _provider;
    public string ProviderName => _provider.Name;
    public long PacketsReceived => Interlocked.Read(ref _packetsReceived);
    public long PacketsSent => Interlocked.Read(ref _packetsSent);
    public long BytesReceived => Interlocked.Read(ref _bytesReceived);
    public long BytesSent => Interlocked.Read(ref _bytesSent);
    public Exception? LastReceiveError => Volatile.Read(ref _receiveError);

    private async Task ReceiveLoopAsync()
    {
        var buffers = new NativePacketBuffer[_receiveBatchSize];
        for (int i = 0; i < buffers.Length; i++) buffers[i] = new NativePacketBuffer(new byte[_storageBytes]);
        try
        {
            while (!_lifetime.IsCancellationRequested)
            {
                int count = _provider.ReceiveBatch(buffers, _pollMilliseconds, _lifetime.Token);
                if (count == 0) continue;
                if (count < 0 || count > buffers.Length)
                    throw new InvalidOperationException($"The native packet provider returned an invalid batch count {count}.");
                for (int i = 0; i < count; i++)
                {
                    ref NativePacketBuffer buffer = ref buffers[i];
                    if (buffer.Length < 0 || buffer.Length > buffer.Storage.Length)
                        throw new InvalidOperationException("The native packet provider returned an out-of-range packet length.");
                    byte[] data = buffer.Packet.ToArray();
                    FastTcpRawPacketMetadata metadata = FromNative(buffer.Metadata);
                    Interlocked.Increment(ref _packetsReceived);
                    Interlocked.Add(ref _bytesReceived, data.Length);
                    if (!_received.Writer.TryWrite(new FastTcpRawPacket(data, metadata)))
                        throw new InvalidOperationException("The receive queue was closed while the native provider was running.");
                }
            }
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
        catch (Exception exception)
        {
            if (Volatile.Read(ref _disposed) == 0)
            {
                Volatile.Write(ref _receiveError, exception);
                _received.Writer.TryComplete(exception);
            }
        }
        finally
        {
            if (Volatile.Read(ref _disposed) == 0) _received.Writer.TryComplete();
        }
    }

    public async ValueTask<int> ReceiveBatchAsync(FastTcpRawPacket[] destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.Length == 0) throw new ArgumentException("A receive batch must have at least one slot.", nameof(destination));
        try
        {
            while (await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                int count = 0;
                while (count < destination.Length && _received.Reader.TryRead(out FastTcpRawPacket packet))
                    destination[count++] = packet;
                if (count > 0) return count;
            }
        }
        catch (System.Threading.Channels.ChannelClosedException exception)
        {
            Exception? error = Volatile.Read(ref _receiveError) ?? exception.InnerException;
            if (error is not null) throw new IOException("The native packet provider receive loop failed.", error);
        }
        Exception? remaining = Volatile.Read(ref _receiveError);
        if (remaining is not null) throw new IOException("The native packet provider receive loop failed.", remaining);
        return 0;
    }

    public ValueTask SendBatchAsync(ReadOnlyMemory<FastTcpRawPacket> packets, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (packets.Length == 0) return ValueTask.CompletedTask;
        var views = new NativePacketView[packets.Length];
        for (int i = 0; i < views.Length; i++)
        {
            FastTcpRawPacket packet = packets.Span[i];
            views[i] = new NativePacketView(packet.Data, ToNative(packet.Metadata));
        }
        int sent = _provider.SendBatch(views, cancellationToken);
        if (sent != views.Length)
            throw new IOException($"The native packet provider accepted {sent} of {views.Length} packets.");
        Interlocked.Increment(ref _packetsSent);
        for (int i = 0; i < views.Length; i++) Interlocked.Add(ref _bytesSent, views[i].Data.Length);
        return ValueTask.CompletedTask;
    }

    private static FastTcpRawPacketMetadata FromNative(NativePacketMetadata metadata) => new(
        Loopback: metadata.Loopback, Outbound: metadata.Outbound, IsIpv6: metadata.IsIpv6, Truncated: metadata.Truncated,
        InterfaceIndex: metadata.InterfaceIndex, OriginalLength: metadata.OriginalLength,
        ProviderTimestamp: metadata.ProviderTimestamp, ProviderFlags: metadata.ProviderFlags);

    private static NativePacketMetadata ToNative(FastTcpRawPacketMetadata metadata) => new()
    {
        Loopback = metadata.Loopback, Outbound = metadata.Outbound, IsIpv6 = metadata.IsIpv6, Truncated = metadata.Truncated,
        InterfaceIndex = metadata.InterfaceIndex, OriginalLength = metadata.OriginalLength,
        ProviderTimestamp = metadata.ProviderTimestamp, ProviderFlags = metadata.ProviderFlags,
    };

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _lifetime.Cancel();
        if (_ownsProvider)
        {
            try { _provider.Dispose(); } catch (Exception) { }
        }
        try { await _receiveTask.ConfigureAwait(false); } catch (Exception) { }
        _received.Writer.TryComplete();
        _lifetime.Dispose();
    }
}
