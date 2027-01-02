using System.Buffers.Binary;
using System.Net;
using System.Threading.Channels;
using Lingran.FastTcp.Transparent;

namespace Lingran.FastTcp.Raw;

/// <summary>Provider-neutral metadata carried with a raw IP packet, aligned with Lingran.FastTcp.NativeIo.NativePacketMetadata.</summary>
public readonly record struct FastTcpRawPacketMetadata(
    bool Loopback = false, bool Outbound = false, bool IsIpv6 = false, bool Truncated = false,
    uint InterfaceIndex = 0, int OriginalLength = 0, long ProviderTimestamp = 0, uint ProviderFlags = 0)
{
    public static FastTcpRawPacketMetadata FromPacket(ReadOnlySpan<byte> packet, bool loopback = false) => new(
        Loopback: loopback,
        IsIpv6: packet.Length > 0 && (packet[0] >> 4) == 6,
        OriginalLength: packet.Length);
}

/// <summary>One raw L3 IPv4/IPv6 packet and its provider-neutral metadata exchanged with a FastTCP packet device.</summary>
public readonly record struct FastTcpRawPacket(ReadOnlyMemory<byte> Data, FastTcpRawPacketMetadata Metadata)
{
    public bool Loopback => Metadata.Loopback;
}

/// <summary>
/// Provider-neutral raw L3 packet I/O boundary for FastTCP raw carriers. Implementations receive and inject raw
/// IPv4/IPv6 packets (IPv4 header first, or IPv6 header first) in bounded batches. Platform code (TUN, WinDivert)
/// lives behind this interface and never inside the appearance protocol layer. ReceiveBatchAsync returns 0 only
/// when the device is closed; the caller owns the destination array and each returned slot until the next receive
/// on that slot. SendBatchAsync consumes the packets before its ValueTask completes; producers may reuse buffers
/// afterwards. Implementations must be safe for one concurrent receiver and one concurrent sender.
/// </summary>
public interface IFastTcpPacketDevice : IAsyncDisposable
{
    /// <summary>Receives one or more raw IP packets into <paramref name="destination"/>; returns 0 when closed.</summary>
    ValueTask<int> ReceiveBatchAsync(FastTcpRawPacket[] destination, CancellationToken cancellationToken = default);

    /// <summary>Injects one or more raw IP packets; throws IOException/OperationCanceledException on failure.</summary>
    ValueTask SendBatchAsync(ReadOnlyMemory<FastTcpRawPacket> packets, CancellationToken cancellationToken = default);
}

/// <summary>
/// In-memory L3 packet network for privilege-free tests and loopback embedding. Devices are addressed by their
/// local IPv4/IPv6 address and route each sent raw IP packet by its IP destination address; packets with no
/// matching device are counted as dropped.
/// </summary>
public sealed class InMemoryFastTcpPacketNetwork
{
    private readonly object _gate = new();
    private readonly List<InMemoryFastTcpPacketDevice> _devices = [];
    private long _routedPackets;
    private long _droppedPackets;

    public long RoutedPackets => Interlocked.Read(ref _routedPackets);
    public long DroppedPackets => Interlocked.Read(ref _droppedPackets);

    public InMemoryFastTcpPacketDevice CreateDevice(IPAddress localAddress)
    {
        ArgumentNullException.ThrowIfNull(localAddress);
        if (localAddress.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6))
            throw new ArgumentException("The device address must be IPv4 or IPv6.", nameof(localAddress));
        var device = new InMemoryFastTcpPacketDevice(this, localAddress);
        lock (_gate) _devices.Add(device);
        return device;
    }

    internal void Route(InMemoryFastTcpPacketDevice sender, FastTcpRawPacket packet)
    {
        ReadOnlyMemory<byte> data = packet.Data;
        if (!TryGetDestination(data, out IPAddress? destination))
        {
            Interlocked.Increment(ref _droppedPackets);
            return;
        }
        List<InMemoryFastTcpPacketDevice>? targets = null;
        lock (_gate)
        {
            foreach (InMemoryFastTcpPacketDevice device in _devices)
            {
                if (!ReferenceEquals(device, sender) && device.LocalAddress.Equals(destination)) (targets ??= []).Add(device);
            }
        }
        if (targets is null)
        {
            Interlocked.Increment(ref _droppedPackets);
            return;
        }
        foreach (InMemoryFastTcpPacketDevice target in targets)
        {
            // Copy once per delivered package so senders can reuse their buffer after SendBatchAsync returns.
            if (target.TryDeliver(packet with { Data = data.ToArray() })) Interlocked.Increment(ref _routedPackets);
            else Interlocked.Increment(ref _droppedPackets);
        }
    }

    internal void Remove(InMemoryFastTcpPacketDevice device)
    {
        lock (_gate) _devices.Remove(device);
    }

    private static bool TryGetDestination(ReadOnlyMemory<byte> data, out IPAddress? destination)
    {
        destination = null;
        ReadOnlySpan<byte> span = data.Span;
        if (span.Length < 20) return false;
        int version = span[0] >> 4;
        if (version == 4)
        {
            int totalLength = BinaryPrimitives.ReadUInt16BigEndian(span[2..4]);
            if (totalLength < 20 || totalLength > span.Length) return false;
            destination = new IPAddress(span.Slice(16, 4));
            return true;
        }
        if (version == 6)
        {
            if (span.Length < 40) return false;
            int payloadLength = BinaryPrimitives.ReadUInt16BigEndian(span[4..6]);
            if (40 + payloadLength > span.Length) return false;
            destination = new IPAddress(span.Slice(24, 16));
            return true;
        }
        return false;
    }
}

/// <summary>One in-memory packet device endpoint bound to a local IP address.</summary>
public sealed class InMemoryFastTcpPacketDevice : IFastTcpPacketDevice
{
    private readonly InMemoryFastTcpPacketNetwork _network;
    private readonly Channel<FastTcpRawPacket> _incoming = Channel.CreateUnbounded<FastTcpRawPacket>(new UnboundedChannelOptions
    {
        SingleReader = true,
        SingleWriter = false,
        AllowSynchronousContinuations = false,
    });
    private long _packetsReceived, _packetsSent, _bytesReceived, _bytesSent, _batchesReceived, _batchesSent, _droppedPackets;
    private int _disposed;

    internal InMemoryFastTcpPacketDevice(InMemoryFastTcpPacketNetwork network, IPAddress localAddress)
    {
        _network = network;
        LocalAddress = localAddress;
    }

    public IPAddress LocalAddress { get; }
    public long PacketsReceived => Interlocked.Read(ref _packetsReceived);
    public long PacketsSent => Interlocked.Read(ref _packetsSent);
    public long BytesReceived => Interlocked.Read(ref _bytesReceived);
    public long BytesSent => Interlocked.Read(ref _bytesSent);
    public long BatchesReceived => Interlocked.Read(ref _batchesReceived);
    public long BatchesSent => Interlocked.Read(ref _batchesSent);
    public long DroppedPackets => Interlocked.Read(ref _droppedPackets);

    public async ValueTask<int> ReceiveBatchAsync(FastTcpRawPacket[] destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.Length == 0) throw new ArgumentException("A receive batch must have at least one slot.", nameof(destination));
        while (await _incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            int count = 0;
            while (count < destination.Length && _incoming.Reader.TryRead(out FastTcpRawPacket packet))
            {
                destination[count++] = packet;
            }
            if (count == 0) continue;
            for (int i = 0; i < count; i++)
            {
                Interlocked.Increment(ref _packetsReceived);
                Interlocked.Add(ref _bytesReceived, destination[i].Data.Length);
            }
            Interlocked.Increment(ref _batchesReceived);
            return count;
        }
        return 0;
    }

    public ValueTask SendBatchAsync(ReadOnlyMemory<FastTcpRawPacket> packets, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        int sent = 0;
        for (int i = 0; i < packets.Length; i++)
        {
            FastTcpRawPacket packet = packets.Span[i];
            _network.Route(this, packet);
            Interlocked.Increment(ref _packetsSent);
            Interlocked.Add(ref _bytesSent, packet.Data.Length);
            sent++;
        }
        if (sent > 0) Interlocked.Increment(ref _batchesSent);
        return ValueTask.CompletedTask;
    }

    internal bool TryDeliver(FastTcpRawPacket packet)
    {
        if (Volatile.Read(ref _disposed) != 0) return false;
        if (_incoming.Writer.TryWrite(packet)) return true;
        Interlocked.Increment(ref _droppedPackets);
        return false;
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        _network.Remove(this);
        _incoming.Writer.TryComplete();
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Adapter from the legacy single-packet <see cref="IPacketChannel"/> (existing Linux TUN/WinDivert channels) to
/// the batch device boundary. It returns at most one packet per receive call; this preserves compatibility with
/// providers that only expose per-packet async receive while letting the rest of the raw path use batch APIs.
/// </summary>
public sealed class PacketChannelFastTcpPacketDevice : IFastTcpPacketDevice
{
    private readonly IPacketChannel _channel;
    private int _disposed;

    public PacketChannelFastTcpPacketDevice(IPacketChannel channel)
    {
        ArgumentNullException.ThrowIfNull(channel);
        _channel = channel;
    }

    public async ValueTask<int> ReceiveBatchAsync(FastTcpRawPacket[] destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.Length == 0) throw new ArgumentException("A receive batch must have at least one slot.", nameof(destination));
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        CapturedPacket captured = await _channel.ReceiveAsync(cancellationToken).ConfigureAwait(false);
        destination[0] = new FastTcpRawPacket(captured.Data, new FastTcpRawPacketMetadata(
            Loopback: captured.Loopback, IsIpv6: captured.Data.Length > 0 && (captured.Data[0] >> 4) == 6,
            OriginalLength: captured.Data.Length));
        return 1;
    }

    public async ValueTask SendBatchAsync(ReadOnlyMemory<FastTcpRawPacket> packets, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        for (int i = 0; i < packets.Length; i++)
        {
            FastTcpRawPacket packet = packets.Span[i];
            await _channel.SendReplyAsync(packet.Data.ToArray(), packet.Loopback, cancellationToken).ConfigureAwait(false);
        }
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return ValueTask.CompletedTask;
        return _channel.DisposeAsync();
    }
}
